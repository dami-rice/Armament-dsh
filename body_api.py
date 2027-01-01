# -*- coding: utf-8 -*-
"""body_api —— 躯体 API 的纯函数实现（v6.0）。

外部 agent 通过 `body.py` 调这些函数；内置大脑也用同一套，保证两层一致。
不在这里做决策：只读状态、给候选、过闸门、记证据。
"""
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import evidence_store  # noqa: E402
import goals  # noqa: E402
import graph  # noqa: E402
import ledger  # noqa: E402
import pii_scan  # noqa: E402
import read_context  # noqa: E402
import secretscan  # noqa: E402
import legacy_gate  # noqa: E402
import routes  # noqa: E402
import scope_util  # noqa: E402
import skill_broker  # noqa: E402
import state as state_db  # noqa: E402
import target_paths  # noqa: E402
from agent import hypothesis  # noqa: E402
from agent import prompt as prompt_mod  # noqa: E402
from agent import rotation  # noqa: E402
from core.contracts import Action, Target  # noqa: E402
from recon.model import ReconGraph  # noqa: E402

READ_METHODS = {"GET", "HEAD", "OPTIONS"}
BLOCKING_GAPS = {"endpoint-untested", "login-surface-unprobed", "api-prefix-unverified",
                 "login-page-chunk-undiscovered"}



_MSYS_PREFIX_RE = re.compile(
    r"(?i)\b[A-Za-z]:/(?:[^\"'<>\r\n]*?/)?"
    r"(?:PortableGit|Git|msys64|msys32|cygwin64|cygwin)/(?:usr/)?(?=[^\s\"'<>])")


def _sanitize_cygwin_path(text):
    """P1-6：Git Bash/MSYS 把 `/login/verify` 转成 `D:/.../PortableGit/login/verify`，
    写进任务书会污染 directions/攻击面。这里只还原已知 MSYS/Git 根前缀，不动正常 Windows 路径文本。"""
    s = str(text or "")
    if not s:
        return s
    # 跳过 http(s):// 里的 host 路径；只处理以盘符开头的伪路径片段
    return _MSYS_PREFIX_RE.sub("/", s)


def _msg(target, kind, sender, to, text, ref="", data=None):
    """v7.8.0：消息总线钩子。失败不影响主流程（消息不是证据）。

    v8.4：同时追加平台内事件，供 Planner/Worker 常驻循环低延迟唤醒。
    """
    try:
        import msg as msg_mod
        msg_mod.append(target, kind, sender or "system", to, text, ref=ref, data=data)
    except Exception:
        pass
    try:
        import events
        payload = dict(data or {})
        payload.update({"kind": str(kind or ""), "sender": str(sender or ""),
                        "to": str(to or ""), "text": str(text or "")[:400]})
        etype = "directive" if str(kind or "").lower() == "directive" else "message"
        events.append(target, etype, payload, actor=str(sender or ""),
                      ref=str(ref or ""))
    except Exception:
        pass

def _queue_facts_snapshot(target):
    """v8.4：读取当前队列/水位事实，事件与 watch-event 快照共用口径。"""
    try:
        import campaign
        ifacts = campaign._intent_facts(target)
        wl = campaign._worker_load_facts(target, ifacts)
        return {
            "queue_low": bool(wl.get("below_watermark")),
            "claimable": int(wl.get("claimable") or 0),
            "running": int(wl.get("running") or 0),
            "queue_depth": int(wl.get("queue_depth") or 0),
            "watermark": int(wl.get("watermark") or 0),
            "active_workers": int(wl.get("active") or 0),
            "idle_workers": list(wl.get("idle_workers") or []),
            "low_yield": bool(wl.get("low_yield")),
        }
    except Exception:
        return {"queue_low": False, "claimable": 0, "running": 0,
                "queue_depth": 0, "watermark": 0, "active_workers": 0,
                "idle_workers": [], "low_yield": False}


def _emit_queue_low(target, source, actor="", q=None):
    q = q or _queue_facts_snapshot(target)
    if not q.get("queue_low"):
        return
    try:
        import events
        events.append(target, "queue_low",
                      {"source": source, **q}, actor=str(actor or "system"),
                      ref="queue")
    except Exception:
        pass


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _sync_intent_projection(target):
    """intent 写路径后显式投影到 state.db；读路径不再 sync 写库。"""
    try:
        import state as _state_mod
        _state_mod.sync_intents(target)
    except Exception:
        pass


def _target(target):
    return Path(target_paths.target_dir(target))


def _sanitize_headers(headers):
    """v8.3.3 R5 PV-4：导入/记账 headers 统一脱敏；敏感头值统一 [redacted]。"""
    if not isinstance(headers, dict):
        return {}
    out = {}
    for k, v in headers.items():
        name = str(k)
        if name.lower() in secretscan.SENSITIVE_HEADERS:
            out[name] = "[redacted]"
        else:
            out[name] = evidence_store.sanitize_text(str(v))
    return out


def _payload_pii_texts(payload):
    """收集 record payload 里可能承载响应体的字段（供 PII 扫描）。"""
    texts = []
    if not isinstance(payload, dict):
        return texts
    for key in ("body", "response_body", "raw_body", "content", "html"):
        if isinstance(payload.get(key), str):
            texts.append(payload[key])
    for key in ("response", "http", "exchange", "request_response", "traffic"):
        sub = payload.get(key)
        if isinstance(sub, dict):
            for k2 in ("body", "response_body", "text", "content", "raw_body"):
                if isinstance(sub.get(k2), str):
                    texts.append(sub[k2])
            inner = sub.get("response")
            if isinstance(inner, dict) and isinstance(inner.get("body"), str):
                texts.append(inner["body"])
    return texts


def _append(target, row):
    p = _target(target) / "body-records.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        with ledger._FileLock(f):
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


def _safe_id(value, field="id"):
    text = str(value or "").strip()
    if not _ID_RE.match(text):
        raise ValueError("%s 非法（只允许 A-Za-z0-9_-，长度 1-80）: %r" % (field, value))
    return text


def _rid(prefix, blob):
    # P2-4：秒级时间会造成同 payload 同 ID；加进程内纳秒/随机后缀。
    import uuid
    return "%s-%s-%s" % (prefix, hashlib.sha256(
        json.dumps(blob, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:10],
                         uuid.uuid4().hex[:6])


def _scope(target):
    try:
        return json.loads(target_paths.scope_path(target).read_text(encoding="utf-8"))
    except Exception:
        return {}


def _int_or_none(value):
    try:
        return int(value)
    except Exception:
        return None


def _exchange_info(payload):
    """从 fact/evidence payload 里识别 HTTP 交换信息。

    v7.0 #1/#2：外脑常常把一次请求的 method/url/status 塞进 record payload；
    只要识别到完整交换，就同步 traffic.jsonl + ledger，避免报告漏统计。
    """
    if not isinstance(payload, dict):
        return None
    ex = None
    for key in ("exchange", "http", "traffic", "request_response"):
        cand = payload.get(key)
        if isinstance(cand, dict):
            ex = cand
            break
    if ex is None:
        ex = payload
    url = ex.get("url") or payload.get("url") or ""
    method = str(ex.get("method") or payload.get("method") or "").upper()
    status = _int_or_none(ex.get("status", payload.get("status")))
    if not url or not method or status is None:
        return None
    body = ex.get("body")
    if body is None:
        body = ex.get("response_body")
    if body is None:
        body = payload.get("body")
        if isinstance(payload.get("request"), dict):
            body = payload["request"].get("body", body)
    if isinstance(body, (dict, list)):
        body = json.dumps(body, ensure_ascii=False)
    raw = body if isinstance(body, str) else ""
    size = _int_or_none(ex.get("bytes", payload.get("bytes")))
    if size is None:
        size = len(raw.encode("utf-8", "ignore"))
    evidence = ex.get("evidence") or payload.get("evidence") or []
    if isinstance(evidence, (list, tuple)):
        evidence = ",".join(str(x) for x in evidence)
    return {"method": method, "url": str(url), "status": status, "bytes": size,
            "body": raw, "evidence": str(evidence or ""),
            "note": str(ex.get("note") or payload.get("note") or "")}


def _ledger_has_evidence(target, method, url, ev):
    """D1：同一次请求若已有同 evidence 的账本行，返回该行；用于阻止 2.0× 双记。"""
    tokens = {str(x).strip() for x in (ev or []) if str(x).strip()}
    if not tokens:
        return None
    method = str(method or "").upper()
    for r in ledger.read(target):
        if str(r.get("method") or "").upper() != method:
            continue
        if str(r.get("url") or "") != url:
            continue
        rtokens = {t.strip() for t in str(r.get("evidence") or "").split(",") if t.strip()}
        if rtokens & tokens:
            return r
    return None


def _append_traffic(target, rec):
    """traffic.jsonl -> ledger -> state.traffic，一条都不少。"""
    # P1-4/P2-8：ledger 是唯一预算来源，先落账本；失败不写 traffic，直接抛。
    ledger.append(target, rec)
    p = target_paths.traffic_path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        with ledger._FileLock(f):
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    try:
        state_db.import_traffic(target)
    except Exception as exc:
        # 账本已落；state 导入失败不能静默，audit 会按原始文件对账。
        with (Path(target) / "state-import-errors.log").open("a", encoding="utf-8") as f:
            f.write("%s state import failed: %s\n" % (rec.get("ts_iso"), exc))
    return rec


def record_dsh_usage(target, intent_id, agent, count=1, method="GET", url="",
                     status=None, via="dsh", note="", attempt_id=""):
    """记录 DSH Worker 原生工具（pwsh/web_fetch/浏览器等）的请求估算。

    2026-12-21 起记账口径拆分：DSH 工具调用不经本地直连脚本，插件通过
    tools/result 事件估算出的请求数只写入 probe-ledger.jsonl 并标记
    usage_kind=reported（仅对照/异常提示，**不扣意图配额**）；mproxy 旁路
    写入的 usage_kind=actual 才是唯一扣配额来源。这里只要求 intent 当前
    owner 与 agent 一致，避免把估算记到别人的意图上。
    """
    iid = str(intent_id or "").strip()
    who = str(agent or "").strip()
    if not iid or not who:
        raise ValueError("DSH 记账需要 intent_id 与 agent")
    graph.assert_owner(target, iid, who)
    node = graph.get(target, iid) or {}
    payload = node.get("payload") or {}
    expected_attempt = str(payload.get("attempt_id") or "").strip()
    provided_attempt = str(attempt_id or "").strip()
    if expected_attempt and provided_attempt != expected_attempt:
        raise ValueError(
            "STALE_ATTEMPT: intent 当前 attempt_id=%s，DSH 回传 %s；请重新 armament_claim 并使用新租约凭据"
            % (expected_attempt, provided_attempt or "(空)"))
    try:
        n = int(count or 1)
    except Exception:
        n = 1
    n = max(1, min(200, n))
    m = str(method or "GET").strip().upper()[:12] or "GET"
    if m not in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"):
        m = "GET"
    u = str(url or "").strip()[:1000]
    v = str(via or "dsh").strip()[:60] or "dsh"
    nt = str(note or "").strip()[:300]
    try:
        st = int(status) if status not in (None, "") else None
    except Exception:
        st = None
    now = time.time()
    iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    p = target_paths.traffic_path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    normalized = []
    for i in range(n):
        rec = {
            "ts": round(now + i * 0.001, 3),
            "ts_iso": iso,
            "method": m,
            "url": u,
            "status": st,
            "bytes": 0,
            "via": v,
            "source": "dsh",
            "intent_id": iid,
            "agent": who,
            "role": "Worker",
            "attribution": "intent",
            "class": "probe",
            "usage_kind": ledger.USAGE_KIND_REPORTED,
            "counts_budget": False,
            "attempt_id": provided_attempt,
            "note": nt or "DSH 原生工具发包估算（仅对照，不扣配额）",
        }
        normalized.append(ledger.append(target, rec))
    with p.open("a", encoding="utf-8") as f:
        with ledger._FileLock(f):
            for row in normalized:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
    try:
        state_db.import_traffic(target)
    except Exception as exc:
        with (Path(target) / "state-import-errors.log").open("a", encoding="utf-8") as f:
            f.write("%s dsh usage state import failed: %s\n" % (iso, exc))
    budget = ledger.intent_budget(target, iid)
    return {"schema": "body-dsh-usage/v1", "ok": True, "intent_id": iid,
            "agent": who, "recorded": n, "usage_kind": ledger.USAGE_KIND_REPORTED,
            "counts_budget": False, "attempt_id": provided_attempt, "budget": budget}


def _scope_info(target, url, method="GET", role=""):
    scope = _scope(target)
    hp = {"allowed": True, "code": "OK"}
    if scope_util.has_wildcard_scope(scope):
        parsed_scheme, endpoint, _err = scope_util.endpoint_from_url(url)
        chk = scope_util.check_url_v4(scope, url, method)
        allowed = bool(chk.get("allowed"))
        reason = "in-scope" if allowed else (chk.get("reason") or "URL 不在授权根域/端口范围")
        if allowed:
            try:
                import host_policy
                hp = host_policy.check(scope, url, method=method, role=role)
            except Exception as exc:
                hp = {"allowed": False, "code": "HOST_POLICY",
                      "reason": "host 策略评估失败：%s" % exc}
            if not hp.get("allowed"):
                allowed = False
                reason = hp.get("reason") or "host 策略拒绝"
        return {"allowed": allowed, "endpoint": endpoint, "scheme": parsed_scheme,
                "expected_scheme": parsed_scheme, "hosts": scope.get("hosts") or [],
                "host_policy": hp, "reason": reason}
    sch = scope_util.scheme_check(scope, url)
    endpoint = sch.get("endpoint") or ""
    hosts = scope_util.host_keys(scope)
    allowed = bool(endpoint) and endpoint in hosts and sch.get("ok")
    reason = "in-scope"
    if not endpoint:
        reason = sch.get("reason") or "URL 无法解析为精确 host:port"
    elif endpoint not in hosts:
        reason = "endpoint 不在 scope.json 精确 host:port: %s" % endpoint
    elif not sch.get("ok"):
        reason = sch.get("reason")
    else:
        try:
            import host_policy
            hp = host_policy.check(scope, url, method=method, role=role)
        except Exception as exc:
            hp = {"allowed": False, "code": "HOST_POLICY",
                  "reason": "host 策略评估失败：%s" % exc}
        if not hp.get("allowed"):
            allowed = False
            reason = hp.get("reason") or "host 策略拒绝"
    return {"allowed": allowed, "endpoint": endpoint, "scheme": sch.get("scheme", ""),
            "expected_scheme": sch.get("expected", ""), "hosts": scope.get("hosts") or [],
            "host_policy": hp, "reason": reason}


def read_candidates(target, rotate=True):
    """内部候选（与内置大脑同一套）；返回 (cands, plan)。

    cands: [{"type": "surface|gap|oracle", "c": {...}}]
    rotation 由 public_candidates 单独并入，避免改变内置循环的执行顺序。
    读上下文内按 target 复用：can_close / host next / 预览不再各算一遍
    decisions_from_gaps + hypothesis.plan。
    """
    key = ("body_api.read_candidates", read_context.target_key(target), str(target))
    hit = read_context.lookup(key)
    if hit is not read_context._MISSING:
        return hit
    out = []
    for c in __import__("surface").candidates(target):
        out.append({"type": "surface", "c": c})
    try:
        import gap_engine
        decisions, _ = gap_engine.decisions_from_gaps(target)
    except Exception:
        decisions = []
    for d in decisions:
        action = d.get("action") or {}
        params = action.get("params") or {}
        method = str(params.get("method") or "GET").upper()
        if action.get("kind") == "http" and method in READ_METHODS:
            out.append({"type": "gap", "c": d})
    plan = hypothesis.plan(target)
    for c in plan.get("candidates") or []:
        out.append({"type": "oracle", "c": c})
    result = (out, plan)
    read_context.put(key, result)
    return result


def _skill_hint(test_class, source=""):
    """candidates 的建议里带“该加载哪个包”（任务书第四部分）。"""
    tc = str(test_class or "").lower()
    src = str(source or "").lower()
    if tc.startswith("rotation-") or "login_surface" in tc or src == "surface":
        pkg = "auth-bypass" if "login" in tc else "recon-web"
    elif "oracle" in tc or src == "oracle":
        pkg = "vuln-verify"
    elif "api" in tc or "endpoint" in tc or src == "gap":
        pkg = "api-semantics"
    else:
        pkg = "recon-web"
    try:
        import skill_registry
        info = skill_registry.package(pkg)
        return {"package": pkg, "path": info["path"]}
    except Exception:
        return {"package": pkg, "path": "skills/%s/SKILL.md" % pkg}


def public_candidates(target, limit=50, rotate=True):
    """给外部大脑的标准候选列表：只读、同 scope、带来源和理由。"""
    out = []
    raw, _ = read_candidates(target, rotate=rotate)
    for item in raw:
        c = item["c"]
        if item["type"] == "surface":
            if c.get("kind") == "local_surface" or str(c.get("method") or "").upper() == "LOCAL":
                continue
            act = c.get("action") or c
            out.append({"id": c.get("candidate_id") or c.get("id"),
                        "source": "surface", "method": act.get("method") or "GET",
                        "url": act.get("url") or c.get("url") or "",
                        "why": c.get("why") or "登录面基线探测",
                        "test_class": c.get("test_class") or "login_surface",
                        "skill": _skill_hint(c.get("test_class") or "login_surface", "surface")})
        elif item["type"] == "gap":
            act = c.get("action") or {}
            params = act.get("params") or {}
            out.append({"id": c.get("candidate_id") or c.get("id") or c.get("gap_type"),
                        "source": "gap", "method": params.get("method") or "GET",
                        "url": params.get("url") or "",
                        "why": c.get("claim") or c.get("gap_type") or "gap 驱动",
                        "test_class": c.get("gap_type") or "gap",
                        "skill": _skill_hint(c.get("gap_type") or "gap", "gap")})
        else:
            out.append({"id": c.get("id"), "source": "oracle",
                        "method": "GET", "url": c.get("url") or "",
                        "why": "oracle:%s" % c.get("test_id"),
                        "test_class": c.get("test_class") or "oracle",
                        "skill": _skill_hint(c.get("test_class") or "oracle", "oracle")})
    # v7.7.3 FI-W02：candidates 以前只读 frontier profile / rotation，图里的
    # open/running intent 不进候选，Worker 打开就是 count=0（三轮复发）。
    # 这里直接按图派生：谁在待领、谁在跑，一眼能看见。
    try:
        import graph as graph_mod
        for n in graph_mod.load(target).values():
            if n.get("kind") != "intent" or n.get("state") not in ("open", "running"):
                continue
            pl = n.get("payload") or {}
            out.append({"id": n.get("id"), "source": "intent",
                        "state": n.get("state"), "owner": n.get("owner") or "",
                        "method": str(pl.get("method") or "GET").upper(),
                        "url": pl.get("url") or "",
                        "why": pl.get("why") or pl.get("summary") or "待领 intent",
                        "test_class": pl.get("test_class") or "",
                        "intent_id": n.get("id"),
                        "skill": _skill_hint(pl.get("test_class") or "", "intent")})
    except Exception:
        pass
    # v7.7.3 FI-05：全新 target 什么候选都没有时，至少给每个 scope host 一个
    # 根路径只读候选，让 --candidate-id 有 id 可用，而不是逼 Planner 直接 --cold-start。
    if not out:
        try:
            scope = json.loads(target_paths.scope_path(target).read_text(encoding="utf-8"))
            scheme = scope.get("scheme") or "http"
            for host in scope.get("hosts") or []:
                url = "%s://%s/" % (scheme, host)
                out.append({"id": "seed-%s" % str(host).replace(":", "_"),
                            "source": "seed", "method": "GET", "url": url,
                            "why": "冷启动：根路径基线观察", "test_class": "recon",
                            "skill": _skill_hint("recon", "seed")})
        except Exception:
            pass
    if rotate:
        for c in rotation.candidates(target, limit=max(1, limit)):
            out.append({"id": c["candidate_id"], "source": "rotation",
                        "method": c["method"], "url": c["url"],
                        "why": c["why"], "test_class": "rotation-%s" % c.get("family"),
                        "skill": _skill_hint("rotation-%s" % c.get("family"), "rotation")})
    # v8.3.3 R3（PL-3）：候选默认都带 candidate_id 字段，intent 默认带 --candidate-id。
    for item in out:
        if not item.get("candidate_id"):
            item["candidate_id"] = item.get("id") or ""
        cid = str(item.get("candidate_id") or "")
        if cid and not item.get("suggested_intent"):
            cls = str(item.get("test_class") or "recon")
            summ = "%s %s" % (cls, item.get("url") or "")
            item["suggested_intent"] = {
                "candidate_id": cid,
                "summary": summ.strip(),
                "test_class": cls,
                "why": item.get("why") or "",
                "command": ("body.py intent dispatch --candidate-id %s "
                            "--summary %s --test-class %s"
                            % (cid, json.dumps(summ.strip(), ensure_ascii=False), cls)),
            }
    # v8.3.3 R3（PL-4）：按统一优先级排序（同优先级保持生成顺序）
    out = sorted(out, key=lambda x: SOURCE_PRIORITY.get(str(x.get("source") or ""), 99))
    seen, dedup = set(), []
    for x in out:
        key = (x.get("source"), x.get("id") or x.get("url"), x.get("method"))
        if key in seen:
            continue
        seen.add(key)
        dedup.append(x)
    return dedup[:limit]


def trace_add(target, intent_id="", kind="observation", text="", evidence="", agent="worker"):
    text = str(text or "").strip()
    kind = str(kind or "observation").strip().lower()
    if not text:
        raise ValueError("trace add 需要 --text")
    if kind not in ("observation", "dead_end", "next_idea"):
        raise ValueError("trace kind 只能是 observation/dead_end/next_idea")
    intent_id = str(intent_id or "").strip()
    if intent_id:
        node = graph.get(target, intent_id)
        if node is None or node.get("kind") != "intent":
            raise ValueError("intent 不存在: %s" % intent_id)
    rec = state_db.trace_add(target, intent_id=intent_id, agent=agent, kind=kind,
                             text=text, evidence=evidence or "")
    return {"schema": "body-trace-add/v1", "ok": True, "trace": rec}


def trace_search(target, query="", limit=10):
    q = str(query or "").strip()
    limit = max(1, int(limit or 10))
    rows = state_db.trace_search(target, query=q, limit=limit)
    results = [{"source": "trace", **r} for r in rows]
    # evidence body 子串检索（大小写不敏感；只读文本，限制单文件大小）
    if q:
        root = _target(target) / "evidence"
        files = sorted(root.rglob("*")) if root.exists() else []
        for p in files:
            if len(results) >= limit:
                break
            try:
                if not p.is_file() or p.stat().st_size > 512_000:
                    continue
                data = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            idx = data.lower().find(q.lower())
            if idx < 0:
                continue
            start = max(0, idx - 60)
            results.append({"source": "evidence",
                            "path": p.relative_to(_target(target)).as_posix(),
                            "snippet": data[start:idx + len(q) + 60].replace("\n", " "),
                            "ts": ""})
    return {"schema": "body-trace-search/v1", "query": q,
            "count": len(results), "results": results[:limit]}


# v8.3.3 R3（PL-4）：所有决策源共用一份优先级表（数字越小越先）。
# next_actions / public_candidates / campaign tick 都按这张表解释顺序。
SOURCE_PRIORITY = {
    "expand": 0,
    "lead": 1,
    "hypothesis": 2,
    "gap": 3,
    "proposal": 4,
    "rotation": 5,
    "surface": 6,
    "intent": 7,
    "seed": 8,
}


def load_proposals(target, limit=5):
    """v8.3.3 R3（PL-6）：读取 strategist 落盘的 campaign-proposals.jsonl。

    返回合法、未执行的 http 提案（只读提示，不自动派单）；执行仍由
    Planner 显式 intent dispatch，保证可控。
    """
    p = _target(target) / "campaign-proposals.jsonl"
    if not p.exists():
        return []
    rows = []
    try:
        for i, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if rec.get("invalid"):
                continue
            act = rec.get("suggested_action")
            kind = (act or {}).get("kind") if isinstance(act, dict) else None
            params = (act or {}).get("params") if isinstance(act, dict) else {}
            if kind not in ("http", "local") or not isinstance(params, dict):
                continue
            method = str(params.get("method") or "GET").upper()
            url = str(params.get("url") or "")
            if kind == "http" and not url:
                continue
            rows.append({
                "id": "proposal-%d" % i,
                "candidate_id": "proposal-%d" % i,
                "source": "proposal",
                "source_priority": SOURCE_PRIORITY["proposal"],
                "kind": kind,
                "method": method,
                "url": url,
                "test_class": str((act or {}).get("test_class") or params.get("test_class") or ""),
                "why": str(rec.get("rationale") or rec.get("expected_signal") or "strategist 提案"),
                "expected_signal": str(rec.get("expected_signal") or ""),
                "proposed_by": str(rec.get("source") or "llm"),
                "ts": str(rec.get("ts") or ""),
                "action": act,
                "requires_approval": True,
            })
    except Exception:
        return []
    return rows[-int(limit):] if limit else rows


def decision_sources_summary(target):
    """v8.3.3 R3（PL-4）：各决策源的统一口径计数（只读）。"""
    nodes = graph.load(target)
    out = {
        "schema": "decision-sources/v1",
        "priority": dict(SOURCE_PRIORITY),
        "counts": {
            "expand": sum(1 for n in nodes.values()
                          if n.get("kind") == "expand" and n.get("state") == "pending"),
            "lead": sum(1 for n in nodes.values()
                        if n.get("kind") == "lead" and n.get("state") == "open"),
            "hypothesis": 0, "gap": 0, "proposal": len(load_proposals(target)),
        },
        "errors": [],
    }
    try:
        out["counts"]["hypothesis"] = len(hypothesis.plan(target).get("candidates") or [])
    except Exception as exc:
        out["errors"].append("hypothesis: %s" % str(exc)[:120])
    try:
        import gap_engine
        decs, _ = gap_engine.decisions_from_gaps(target)
        out["counts"]["gap"] = len([d for d in decs or []
                                    if ((d.get("action") or {}).get("kind") == "http")])
    except Exception as exc:
        out["errors"].append("gap: %s" % str(exc)[:120])
    return out


def _interleave_by_endpoint(items):
    """F8：假设候选按 endpoint 轮转，避免 next 前三条全压在同一个 URL。"""
    groups, order = {}, []
    for item in items:
        eid = str(item.get("endpoint_id") or item.get("id") or "")
        if eid not in groups:
            groups[eid] = []
            order.append(eid)
        groups[eid].append(item)
    out = []
    while any(groups[eid] for eid in order):
        for eid in order:
            if groups[eid]:
                out.append(groups[eid].pop(0))
    return out


def _budget_for_planner(target, budget):
    """v8.2.1 C-4：按 mission.planner.budget_view 裁剪给 Planner 的预算视图。

    只影响 `body next` 的输出，不改 ledger/预算判定。默认 full 保持现网行为。
    """
    try:
        import mission
        view = mission.budget_view(target).get("value") or "full"
    except Exception:
        view = "full"
    if view == "none":
        return {"hidden": True, "view": view}, view
    if view == "used_max":
        return ({"used": budget.get("used"), "max": budget.get("max"),
                 "view": view}, view)
    out = dict(budget)
    out["view"] = "full"
    return out, view


def next_actions(target, limit=3):
    """方向汇聚：expand > lead > hypothesis；并给出 must_dispatch / blockers。"""
    tf = Target.from_path(target)
    nodes = graph.load(target)
    expands = [n for n in nodes.values()
               if n.get("kind") == "expand" and n.get("state") == "pending"]
    expands.sort(key=lambda n: (-int(n.get("priority") or 0), n.get("created_at") or ""))
    leads = [n for n in nodes.values()
             if n.get("kind") == "lead" and n.get("state") == "open"]
    leads.sort(key=lambda n: (-int(n.get("priority") or 0), n.get("created_at") or ""))
    cands = []
    plan_error = ""
    try:
        cands = hypothesis.plan(target).get("candidates") or []
    except Exception as exc:              # noqa: BLE001
        # v8.3.2 R2-9（PL-2）：候选规划崩溃不能再伪装成“没料”（items=[]）。
        # 显式带出 PLAN_ERROR，调用方/审计能区分“0 候选”和“候选器坏了”。
        cands = []
        plan_error = "PLAN_ERROR %s: %s" % (type(exc).__name__, str(exc)[:300])
    items = []
    for n in expands:
        p = n.get("payload") or {}
        cid = p.get("candidate_id") or n.get("id")
        items.append({
            "source": "expand", "id": n.get("id"),
            "source_priority": SOURCE_PRIORITY["expand"],
            "candidate_id": cid,
            "why": p.get("why") or "confirmed finding 的下一步",
            "trigger": "finding:%s" % (p.get("parent_finding") or ""),
            "evidence": list(n.get("evidence") or []),
            "skill": p.get("skill") or "", "parent_ids": list(n.get("parent_ids") or []),
            "priority": n.get("priority") or 0,
            "suggested_command": "body expand dispatch --id %s --agent <worker>" % n.get("id")})
    for n in leads:
        p = n.get("payload") or {}
        text = p.get("text") or ""
        cid = p.get("candidate_id") or n.get("id")
        items.append({
            "source": "lead", "id": n.get("id"), "why": text,
            "source_priority": SOURCE_PRIORITY["lead"],
            "candidate_id": cid,
            "trigger": "lead:%s" % (p.get("source") or "evidence"),
            "evidence": list(n.get("evidence") or []),
            "skill": _skill_hint("lead"), "parent_ids": [n.get("id")],
            "priority": n.get("priority") or 0,
            "suggested_command": ("body intent dispatch --candidate-id %s --summary \"%s\" "
                                  "--parent-ids %s" % (cid, text[:60], n.get("id")))})
    hypotheses = []
    for c in cands:
        hypotheses.append({
            "source": "hypothesis", "id": c.get("id"),
            "source_priority": SOURCE_PRIORITY["hypothesis"],
            "endpoint_id": c.get("endpoint_id") or "",
            "candidate_id": c.get("id") or "",
            "test_class": c.get("test_class") or "",
            "why": c.get("rationale") or "",
            "trigger": "coverage-gap:%s" % (c.get("test_class") or ""),
            "evidence": [c.get("url")] if c.get("url") else [],
            "skill": _skill_hint(c.get("test_class"), "oracle"),
            "parent_ids": [],
            "priority": c.get("priority") or 0,
            "suggested_command": ("body intent dispatch --candidate-id %s "
                                  "--summary \"%s @ %s\""
                                  % (c.get("id"), c.get("test_class"),
                                     c.get("url")))})
    hyp_inter = _interleave_by_endpoint(hypotheses)
    # v8.3.3 R3（PL-4）：gap（只读）与 strategist 提案按统一优先级排在假设候选之后，
    # 不抢前面高优先源的展示位，但不再是“看不到”的孤岛。
    gaps_items = []
    try:
        import gap_engine
        decs, _ = gap_engine.decisions_from_gaps(target)
        for d in decs or []:
            act = d.get("action") or {}
            if act.get("kind") != "http":
                continue
            prm = act.get("params") or {}
            m = str(prm.get("method") or "GET").upper()
            if m not in READ_METHODS:
                continue
            gid = d.get("candidate_id") or d.get("id") or d.get("gap_type") or ""
            gaps_items.append({
                "source": "gap", "id": gid, "candidate_id": gid,
                "source_priority": SOURCE_PRIORITY["gap"],
                "method": m, "url": prm.get("url") or "",
                "test_class": d.get("gap_type") or "gap",
                "why": d.get("claim") or d.get("gap_type") or "gap 驱动",
                "trigger": "gap:%s" % (d.get("gap_type") or ""),
                "priority": int(d.get("priority") or 0),
                "suggested_command": ("body intent dispatch --candidate-id %s "
                                      "--summary \"%s\"" % (gid, d.get("gap_type") or "gap")),
            })
    except Exception:
        gaps_items = []
    proposal_items = []
    for pr in load_proposals(target):
        if pr.get("kind") != "http":
            continue
        proposal_items.append({
            "source": "proposal", "id": pr["id"], "candidate_id": pr["candidate_id"],
            "source_priority": SOURCE_PRIORITY["proposal"],
            "method": pr.get("method") or "GET", "url": pr.get("url") or "",
            "test_class": pr.get("test_class") or "",
            "why": pr.get("why") or "", "trigger": "proposal:%s" % pr.get("proposed_by"),
            "expected_signal": pr.get("expected_signal") or "",
            "priority": 0,
            "suggested_command": ("body intent dispatch --candidate-id %s --summary "
                                  "\"%s @ %s\"" % (pr["candidate_id"],
                                                   pr.get("test_class") or "proposal",
                                                   pr.get("url") or "")),
        })
    items = items + hyp_inter + gaps_items + proposal_items
    all_items = list(items)
    # 统一按 SOURCE_PRIORITY 稳定排序（同源保持原优先级顺序）
    items = sorted(items, key=lambda x: (x.get("source_priority", 99),
                                         -(int(x.get("priority") or 0))))[:max(1, int(limit or 3))]
    # P2-25：每个下一步必须能回答“为什么是它、还有哪条备选、备选代价”。
    for item in items:
        why = str(item.get("why") or "").strip()
        trigger = str(item.get("trigger") or "").strip()
        item["rationale"] = ("依据 %s：%s" % (trigger, why)).strip("：") if trigger else why
        alts = []
        for other in all_items:
            if other is item:
                continue
            if other.get("id") == item.get("id") and other.get("source") == item.get("source"):
                continue
            alts.append({
                "source": other.get("source"), "id": other.get("id"),
                "why": other.get("why") or "",
                "cost": "1 次只读探针" if str(other.get("source")) != "expand" else "1 次链式复核",
            })
            if len(alts) >= 2:
                break
        if not alts:
            alts.append({"source": "fallback", "id": "verify-or-record",
                         "why": "当前没有第二条候选：先补证据或复核已有结论",
                         "cost": "1 次 verify/record"})
        item["alternatives"] = alts
        if item.get("test_class"):
            try:
                import payload_registry
                item["payloads"] = payload_registry.recommend(
                    item["test_class"], limit=3).get("items") or []
            except Exception:
                item["payloads"] = []

    blockers = []
    if not tf.hosts:
        blockers.append("empty_scope")
    try:
        n_assets = len(ReconGraph(target).assets)
    except Exception:
        n_assets = 0
    if n_assets == 0:
        blockers.append("no_assets")
    if not items:
        blockers.append("no_candidates")
    if plan_error:
        blockers.append("PLAN_ERROR")
    # v7.7.2 P2-2：graph 是唯一事实源，state_db 只用于兼容旧数据。
    # 以前两套存储各读一遍再相加，同一条 intent 会被双算；某处只读一边时
    # 又会看到"队列为空"。改成按 id 去重合并。
    active_map = {}
    for n in nodes.values():
        if n.get("kind") == "intent" and n.get("state") in ("open", "running"):
            active_map[str(n.get("id") or "")] = n
    try:
        for i in state_db.intent_list(target):
            if i.get("status") in ("proposed", "approved", "running"):
                key = str(i.get("id") or "")
                if key and key not in active_map:
                    active_map[key] = i
    except Exception:
        pass
    active = list(active_map.values())
    open_goals = len(goals.unmet(target))
    budget_out, bview = _budget_for_planner(target, b)
    return {
        "schema": "body-next/v1", "target": str(_target(target)),
        "items": items, "count": len(items),
        "must_dispatch": bool(open_goals) and not active,
        "active_intents": len(active),
        "open_goals": open_goals,
        "open_leads": len(leads), "open_expands": len(expands),
        "blockers": blockers, "plan_error": plan_error,
        "plan_status": ("PLAN_ERROR" if plan_error else "ok"),
        "plan_candidates": len(cands), "plan_accepted": len(cands),
        "plan": {"candidates": len(cands), "accepted": len(cands),
                 "source_priority": dict(SOURCE_PRIORITY)},
        "budget": budget_out, "budget_view": bview,
    }


def intent_usage(target):
    """每条 intent 的配额/实跑/剩余；按 intent 预算模型统计非取证发包。"""
    try:
        import graph as graph_mod
        nodes = graph_mod.load(target)
    except Exception:
        nodes = {}
    out = []
    for n in nodes.values():
        if n.get("kind") != "intent" or n.get("state") == "deleted":
            continue
        iid = str(n.get("id") or "")
        pl = n.get("payload") or {}
        ib = ledger.intent_budget(target, iid)
        out.append({"id": iid, "state": n.get("state"),
                    "owner": n.get("owner") or "",
                    "test_class": pl.get("test_class") or "",
                    "summary": (pl.get("summary") or "")[:80],
                    "quota": int(ib.get("quota") or 0),
                    "used": int(ib.get("used_actual") or 0),
                    "used_actual": int(ib.get("used_actual") or 0),
                    "used_reported": int(ib.get("used_reported") or 0),
                    "reserved": int(ib.get("reserved") or 0),
                    "remaining": ib.get("remaining"),
                    "reconcile_warning": str(ib.get("reconcile_warning") or "")})
    return out


def state(target, rebuild_views=False):
    """一眼看懂当前态势；默认只读。P6 可显式 --rebuild-views 重建视图。"""
    if rebuild_views:
        try:
            state_db.export_views(target)
        except Exception:
            pass
    tf = Target.from_path(target)
    graph = ReconGraph(target)
    try:
        g = goals.summary(target)
    except Exception:
        g = {}
    try:
        r = routes.summary(target)
    except Exception:
        r = {}
    inv = [json.loads(x) for x in (target_paths.traffic_path(target)).read_text(
        encoding="utf-8", errors="ignore").splitlines() if x.strip()] \
        if target_paths.traffic_path(target).exists() else []
    # v7.3：没有审批、没有签认；旧字段保留为空，兼容旧脚本。
    pending_human = []
    try:
        nx = next_actions(target, limit=3)
    except Exception:
        nx = {}
    return {
        "schema": "body-state/v1", "target": str(_target(target)),
        "hosts": tf.hosts, "scope": tf.scope or {},
        "recon": {"assets": len(graph.assets), "endpoints": len(graph.endpoints),
                  "params": len(graph.params), "auth_surfaces": len(graph.auth_surfaces),
                  "gaps": len(graph.gaps)},
        "goals": g, "routes": r,
        "pending_human_actions": pending_human,
        "must_dispatch": bool(nx.get("must_dispatch")),
        "open_leads": int(nx.get("open_leads") or 0),
        "next_top3": nx.get("items") or [],
        "traffic": len(inv),
        "ledger": len(ledger.read(target)),
        # v7.7.3：per-intent 用量表，编排层不用再自己数 traffic.jsonl
        "intents": intent_usage(target),
        "session": _session_hosts(target),
    }


def _session_hosts(target):
    p = _target(target) / "auth" / "session.json"
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return sorted((data.get("sessions") or {}).keys())
    except Exception:
        return []


def auto_closable_goals(target):
    """v7.9.6：已具备关目标条件的 goal（只读，不改状态）。

    条件只有一条：存在 confirmed finding，复核结果为 confirm，
    且该 finding 通过 goal_id/goal_ids 明确指向这个 goal。
    没有显式绑定的 finding 一律不算，防止"同类漏洞误伤"。
    """
    try:
        nodes = graph.load(target)
    except Exception:
        nodes = {}
    by_goal = {}
    for n in nodes.values():
        if n.get("kind") not in ("find", "finding") or n.get("state") != "confirmed":
            continue
        if ((n.get("verification") or {}).get("result") != "confirm"):
            continue
        payload = n.get("payload") or {}
        raw = payload.get("goal_ids")
        if not raw:
            raw = payload.get("goal_id")
        if isinstance(raw, str):
            gids = [raw]
        elif isinstance(raw, (list, tuple, set)):
            gids = [str(x) for x in raw]
        else:
            gids = []
        for gid in [x.strip() for x in gids if str(x).strip()]:
            by_goal.setdefault(gid, []).append(str(n.get("id") or ""))
    goals_by_id = {str(g.get("id") or ""): g
                   for g in (goals.load(target).get("goals") or [])}
    out = []
    for g in goals_by_id.values():
        gid = str(g.get("id") or "")
        if g.get("status") != "open" or gid not in by_goal:
            continue
        valid_findings = []
        for n in nodes.values():
            if n.get("kind") not in ("find", "finding") or n.get("state") != "confirmed":
                continue
            if ((n.get("verification") or {}).get("result") != "confirm"):
                continue
            payload = n.get("payload") or {}
            gids = set(payload.get("goal_ids") or [])
            if payload.get("goal_id"):
                gids.add(payload["goal_id"])
            if gid not in gids:
                continue
            ok, _why = goals.finding_supports_goal(n, g)
            if ok:
                valid_findings.append(str(n.get("id") or ""))
        if valid_findings:
            out.append({"id": gid, "text": g.get("text") or "",
                        "findings": valid_findings})
    return out


def can_close(target, goal_text="", goal_id="", include_candidates=True):
    """收口闸门：目标、路线、未测面任一未清 → close=false。

    v7.3：不再有人工签认层。close 只看硬残项（open_goals / open_routes /
    blocking_gaps）；rotation/candidates 只作提示，不否决收口。

    v7.9.6：支持"按目标判定"。关闭单个目标时，只检查与它相关的
    未复核 find / gap；无关的 open 目标、全局空面 gap、其它路线不再连坐。

    v8.4.3：include_candidates=False 时跳过候选/rotation 构造（Dashboard
    与 host next 只读路径使用）；硬阻塞、verdict、close 完全一致。
    """
    with read_context.scope():
        return _can_close_impl(target, goal_text=goal_text, goal_id=goal_id,
                               include_candidates=include_candidates)


def can_close_summary(target, goal_text="", goal_id=""):
    """轻量收口摘要：同 can_close 的硬裁决，但不构造候选池。"""
    return can_close(target, goal_text=goal_text, goal_id=goal_id,
                     include_candidates=False)


def _can_close_impl(target, goal_text="", goal_id="", include_candidates=True):
    goals.ensure_default(target)
    all_goals = goals.load(target).get("goals") or []
    open_goals = [g for g in all_goals if g.get("status") == "open"]
    matched = []
    if goal_id:
        matched = [g for g in open_goals if str(g.get("id") or "") == str(goal_id)]
    elif goal_text:
        matched = [g for g in open_goals if goal_text.strip() in (g.get("text") or "")]
    # 匹配不到就仍看全部 open 目标，防绕过。
    # v7.9.6：按目标判定时，被关闭的目标本身不能再算“未达成”，否则
    # close-goal 永远被它自己拦住；其它 open 目标也不参与连坐。
    if matched:
        open_goals = []
    scoped = bool(matched)
    open_routes = routes.open_routes(target)
    # v7.9.6：按目标判定时，路线不是这个目标的残项，不参与连坐。
    if scoped:
        open_routes = []
    # P2-7：已测且有结论（404/410）的路线不再算“未探尽”；200/401/403 仍需继续。
    try:
        tested = ledger.tested_urls(target)
        def _concluded(route):
            entry = str(route.get("entry") or "")
            if not entry.startswith(("http://", "https://")):
                return False
            try:
                u = urlsplit(entry)
                key = "%s://%s%s" % (u.scheme.lower(), u.netloc.lower(), u.path or "/")
            except Exception:
                return False
            for turl, st in tested.items():
                try:
                    tu = urlsplit(turl)
                    tkey = "%s://%s%s" % (tu.scheme.lower(), tu.netloc.lower(), tu.path or "/")
                except Exception:
                    continue
                if tkey == key and st in (404, 410):
                    return True
            return False
        open_routes = [r for r in open_routes if not _concluded(r)]
    except Exception:
        pass
    gaps, soft_gaps = [], []
    try:
        import gap_engine
        for g in (gap_engine.infer_gaps(target).get("gaps") or []):
            if g.get("gap_type") not in BLOCKING_GAPS:
                continue
            if str(g.get("severity") or "hard").lower() == "soft":
                soft_gaps.append(g)
            else:
                gaps.append(g)
    except Exception:
        gaps, soft_gaps = [], []
    # v7.9.6：单目标判定时，与该目标无关的空面 gap 只算 soft，不再全局拦死。
    if scoped:
        gtext = (matched[0].get("text") or "") if matched else str(goal_text or "")
        keep, demoted = [], []
        for g in gaps:
            gt = str(g.get("gap_type") or "")
            relevant = True
            if gt == "login-page-chunk-undiscovered":
                relevant = any(k in gtext for k in ("登录", "认证", "login", "auth", "后台"))
            if relevant:
                keep.append(g)
            else:
                gg = dict(g)
                gg["severity"] = "soft"
                gg["demoted_reason"] = "single_goal_scope"
                demoted.append(gg)
        gaps = keep
        soft_gaps.extend(demoted)
    # v7.8.0：按需 Verifier。confirms 但没独立复核的 find 不算收口条件满足，
    # 否则 Worker 自己写一条 confirmed 就能把目标关掉，Verifier 永远不用拉。
    unverified = []
    try:
        for n in graph.load(target).values():
            if n.get("kind") != "find" or n.get("state") != "confirmed":
                continue
            verification = n.get("verification") or {}
            ver = verification.get("result")
            # v7.9.2 WP5：显式 independent=false 的“复核”不算复核。
            # 旧数据没有 verifier_agent/independent=false 时保持兼容。
            self_review = (verification.get("independent") is False
                           and bool(verification.get("verifier_agent")))
            if ver != "confirm" or self_review:
                if scoped:
                    payload = n.get("payload") or {}
                    raw = payload.get("goal_ids")
                    if not raw:
                        raw = payload.get("goal_id")
                    gids = [raw] if isinstance(raw, str) else list(raw or [])
                    if str(goal_id or (matched[0].get("id") if matched else "")) not in [
                            str(x) for x in gids if str(x).strip()]:
                        continue
                unverified.append(n.get("id"))
    except Exception:
        unverified = []
    # v8.1.3 P1-12：ruled_out 只有 strong 才允许支撑收口；weak 记录在案但拦关。
    weak_ruleouts = []
    try:
        target_gid = str(goal_id or (matched[0].get("id") if matched else ""))
        for n in graph.load(target).values():
            if n.get("kind") != "intent":
                continue
            payload = n.get("payload") or {}
            if str(payload.get("verdict") or "") != "ruled_out":
                continue
            if str(payload.get("ruled_out_strength") or "") != "weak":
                continue
            if scoped:
                gids = payload.get("goal_ids")
                if not gids:
                    raw = payload.get("goal_id")
                    gids = [raw] if isinstance(raw, str) else list(raw or [])
                if target_gid not in [str(x) for x in gids if str(x).strip()]:
                    continue
            weak_ruleouts.append({
                "id": n.get("id"),
                "observations": payload.get("ruled_out_observations"),
                "variants": payload.get("ruled_out_variants"),
            })
    except Exception:
        weak_ruleouts = []
    # v8.0.2：绑定当前目标的 inconclusive（pending + verification.result=inconclusive）
    # 升级为硬残项；孤立 gap 不拦，否则全局永远收不了口。
    proof_gaps = []
    try:
        target_gid = str(goal_id or (matched[0].get("id") if matched else ""))
        if scoped and target_gid:
            for n in graph.load(target).values():
                if n.get("kind") not in graph.FINDING_KINDS or n.get("state") != "pending":
                    continue
                verification = n.get("verification") or {}
                if str(verification.get("result") or "") != "inconclusive":
                    continue
                payload = n.get("payload") or {}
                raw = payload.get("goal_ids")
                if not raw:
                    raw = payload.get("goal_id")
                gids = [raw] if isinstance(raw, str) else list(raw or [])
                if target_gid in [str(x) for x in gids if str(x).strip()]:
                    proof_gaps.append(n.get("id"))
    except Exception:
        proof_gaps = []
    if include_candidates:
        rots = rotation.candidates(target, limit=20)
        cands = public_candidates(target, limit=30)
    else:
        rots, cands = [], []
    # v7.8.1：把“否决收口”和“只作提示”拆成机读字段。
    # 宿主只准看 hard_blockers 决定是否继续；soft_hints 不得阻塞收口。
    hard_blockers = []
    for g in open_goals:
        hard_blockers.append({
            "kind": "goal", "id": g.get("id") or "",
            "reason": "目标未达成：%s" % (g.get("text") or "")[:160],
            "next_command": "goal show --id %s" % (g.get("id") or ""),
        })
    for r in open_routes:
        hard_blockers.append({
            "kind": "route", "id": r.get("id") or "",
            "reason": "路线未探尽：%s" % (r.get("entry") or "")[:200],
            "next_command": "recon crawl",
        })
    for g in gaps:
        hard_blockers.append({
            "kind": "gap", "id": g.get("gap_type") or "",
            "reason": g.get("reason") or "",
            "next_command": "role rotate --role Verifier",
        })
    for fid in unverified:
        hard_blockers.append({
            "kind": "unverified", "id": fid,
            "reason": "confirmed 结论未独立复核",
            "next_command": "verify --finding %s" % fid,
        })
    for fid in proof_gaps:
        hard_blockers.append({
            "kind": "proof_gap", "id": fid,
            "reason": "结论证据不足（inconclusive）：需要补证或换判据，不能直接 dismiss",
            "next_command": "verify --finding %s（confirm 或 dismiss+--note）" % fid,
        })
    for item in weak_ruleouts:
        hard_blockers.append({
            "kind": "weak_ruleout", "id": item.get("id") or "",
            "reason": "ruled_out 强度不足（有效观测 %s 条 / 变体 %s 个，需 >=10 且 >=3）"
                      % (item.get("observations"), item.get("variants")),
            "next_command": "对该 intent 补探针后重跑 intent finish --verdict ruled_out",
        })
    # P1-13：基线不一致（余额/积分/库存等被改动未复原）直接拦收口。
    try:
        import resource_baseline
        _bg = resource_baseline.gate(target)
    except Exception as exc:              # noqa: BLE001
        _bg = {"code": "BASELINE_UNREADABLE", "error": str(exc)}
    if _bg:
        hard_blockers.append({
            "kind": "baseline", "id": _bg.get("code") or "BASELINE_DIRTY",
            "reason": "资源基线与当前不一致：%s" % (
                _bg.get("error") or "; ".join(
                    "%s %s→%s" % (x.get("resource"), x.get("before"), x.get("after"))
                    for x in (_bg.get("diff") or [])[:5])),
            "next_command": "body.py baseline diff（确认差异）→ 回滚资源 → 再 can-close",
        })
    # v8.3.1 P0-3：覆盖度不能再用“端点碰过”冒充“测过”。有侦察图但
    # 参数判据为 0，或一个端点都没到达时，直接拦收口，避免 25/25 的假覆盖。
    coverage_blocked = False
    coverage_waivers = []
    coverage_waived_ids = set()
    _cov = {}
    try:
        from recon import coverage as _cov_mod
        _cov = _cov_mod.compute(target)
    except Exception:
        _cov = {}
    _prof = _cov.get("profile") or {}
    _waived_map = {str(w.get("id") or ""): w for w in (_cov.get("waived_blockers") or [])
                   if isinstance(w, dict)}
    if _cov.get("endpoints_total"):
        if _cov.get("endpoints_reached", 0) == 0:
            coverage_blocked = True
            hard_blockers.append({
                "kind": "coverage", "id": "endpoints-reached-0",
                "reason": "侦察图有 %d 个端点，但账本里一个都没到达；"
                          "不能把“计划/发现”当覆盖" % _cov.get("endpoints_total"),
                "next_command": "recon.py crawl 或经 mproxy 发包后重跑 recon.py ingest",
            })
        elif _cov.get("params_total", 0) > 0 and _cov.get("params_tested", 0) == 0:
            if "params-tested-0" in _waived_map:
                coverage_waived_ids.add("params-tested-0")
                coverage_waivers.append(dict(_waived_map["params-tested-0"]))
            else:
                coverage_blocked = True
                hard_blockers.append({
                    "kind": "coverage", "id": "params-tested-0",
                    "reason": "侦察图有 %d 个参数，但参数级判据 0 条；"
                              "端点 200 不等于参数覆盖" % _cov.get("params_total"),
                    "next_command": "body.py candidates → oracles.py run；"
                                    "每个候选落 confirmed/ruled_out/open_proof_gap；"
                                    "若目标只是静态站/单表单登录页："
                                    "body.py coverage profile --set static --reason \"...\"",
                })
    # v8.4.2 R6 PL-7：按 test_class 覆盖位图（gap=1-tested/expected）。
    class_coverage_blocked = False
    class_untested = []
    if _cov.get("expected_classes") and _cov.get("class_gap", 0) > 0:
        class_untested = [c for c in (_cov.get("expected_classes") or [])
                          if c not in set(_cov.get("tested_classes") or [])]
        if class_untested:
            if "class-coverage" in _waived_map:
                coverage_waived_ids.add("class-coverage")
                coverage_waivers.append(dict(_waived_map["class-coverage"]))
            else:
                class_coverage_blocked = True
                hard_blockers.append({
                    "kind": "coverage", "id": "class-coverage",
                    "reason": "按类覆盖未完成：tested=%s/%s，class_gap=%.2f，未测类：%s"
                              % (_cov.get("classes_tested"), _cov.get("classes_total"),
                                 float(_cov.get("class_gap") or 0), ",".join(class_untested)),
                    "next_command": "对未测类补 confirmed/ruled_out 判据（body.py candidates → oracles.py run）；"
                                    "静态站口径可 body.py coverage profile --set static --reason \"...\"",
                })
    soft_hints = []
    for _w in coverage_waivers:
        soft_hints.append({
            "kind": "coverage_waiver", "id": _w.get("id") or "",
            "reason": "静态站/单表单覆盖口径已降级（不阻塞收口）：%s" % (_w.get("reason") or ""),
        })
    for g in soft_gaps:
        soft_hints.append({
            "kind": "gap", "id": g.get("gap_type") or "",
            "reason": g.get("reason") or "软提示；不阻塞收口",
        })
    for r in rots:
        soft_hints.append({"kind": "rotation", "id": r.get("id") or "",
                           "reason": r.get("why") or "只读 rotation 候选"})
    for c in cands:
        soft_hints.append({"kind": "candidate", "id": c.get("id") or "",
                           "reason": c.get("why") or "可执行只读候选"})
    # v8.1.1 P3：未归属探针不支撑任何结论，但必须让人看见（实测 74.6% 无归属）。
    try:
        _stats = ledger.stats(target)
        _un = int(_stats.get("unattributed") or 0)
    except Exception:
        _un = 0
    if _un:
        soft_hints.append({
            "kind": "attribution", "id": "unattributed",
            "reason": "有 %d 条探针没有 intent/manual 归属（不支撑任何结论）；"
                      "跑 python -m ledger stats 或后续用 --attribution manual --note 补齐" % _un})
    # v8.1.1 P9：solo 模式必须显式标注降级，不能让"角色不可见"被当成正常。
    try:
        _man = json.loads((Path(target) / "target.json").read_text(encoding="utf-8"))
        _mode = str(_man.get("role_mode") or "team").strip().lower()
    except Exception:
        _mode = "team"
    if _mode == "solo":
        soft_hints.append({
            "kind": "role_visibility", "id": "solo",
            "reason": "角色未在对话可见（solo 模式，degraded）；隔离仅由 PID 绑定证明，"
                      "交付时需在报告里写明这一降级"})
    # P2-23 / v8.3.2 R2-3：graph.jsonl 与 state.db 对账不一致 = 硬阻塞。
    # 旧版只当 soft_hint：DB-only 孤儿、投影漂移都能带着 close=true 出去。
    state_diff = {}
    reconcile_blocked = False
    try:
        import state as state_mod
        state_diff = state_mod.reconcile_readonly(target)
    except Exception as exc:              # noqa: BLE001
        state_diff = {"error": str(exc)}
    if state_diff.get("error"):
        reconcile_blocked = True
        hard_blockers.append({
            "kind": "reconcile", "id": "reconcile-error",
            "reason": "graph 与 state.db 对账失败：%s" % str(state_diff.get("error"))[:200],
            "next_command": "python state.py reconcile --target %s" % target,
        })
    else:
        _diffs = sum(len(state_diff.get(k) or []) for k in
                     ("db_only", "graph_only", "findings_db_only",
                      "intents_status_mismatch"))
        if _diffs:
            reconcile_blocked = True
            hard_blockers.append({
                "kind": "reconcile", "id": "graph-vs-state.db",
                "reason": "graph 与 state.db 有 %d 处不一致：db_only=%s graph_only=%s"
                          " findings_db_only=%s mismatch=%s（详见 state-reconcile.json；"
                          "不静默择一）"
                          % (_diffs, len(state_diff.get("db_only") or []),
                             len(state_diff.get("graph_only") or []),
                             len(state_diff.get("findings_db_only") or []),
                             len(state_diff.get("intents_status_mismatch") or [])),
                "next_command": "body.py repair --orphans（回收 DB-only 孤儿）"
                                " → 重跑 can-close",
            })
    # P1-16：链不能无限挂着；停滞的在收口时显式提示。
    chain_conv = {}
    try:
        chain_conv = chain_converge(target)
    except Exception as exc:              # noqa: BLE001
        chain_conv = {"error": str(exc)}
    for c in chain_conv.get("stalled") or []:
        soft_hints.append({
            "kind": "chain_stalled", "id": c.get("id") or "",
            "reason": "链 %s 已停滞 %s 小时（0/%s 步）；先推进或说明放弃"
                      % (c.get("id"), c.get("age_hours"), c.get("depth")),
            "next_command": c.get("next_command") or ""})
    # P1-5：覆盖矩阵只给建议，不硬闸（先跑两周再评估）。
    cov = {}
    try:
        import coverage_matrix
        cov = coverage_matrix.build(target)
        for s in (cov.get("suggestions") or [])[:5]:
            soft_hints.append({"kind": "coverage_suggestion",
                               "id": s.get("endpoint") or "",
                               "reason": s.get("suggest") or "",
                               "next_command": "body coverage matrix"})
    except Exception as exc:              # noqa: BLE001
        soft_hints.append({"kind": "coverage_error", "id": "matrix",
                           "reason": "覆盖矩阵生成失败：%s" % exc})
    tb = {}
    try:
        import timebox
        tb = timebox.allocate(target)
        if tb.get("phase") == "supplement":
            soft_hints.append({"kind": "timebox", "id": "supplement",
                               "reason": "%s（%.0f/%.0f 分钟）" %
                                         (tb.get("advice"), tb.get("elapsed_minutes"),
                                          tb.get("total_minutes")),
                               "next_command": "body timebox"})
    except Exception as exc:              # noqa: BLE001
        tb = {"error": str(exc)}
    # v8.4.2 R6 CL-5：campaign 冻结 / stale、attribution=none、severity 空均硬阻塞。
    campaign_blocked = False
    campaign_state = {}
    try:
        _cp = Path(target) / "campaign.json"
        if _cp.exists():
            _cd = json.loads(_cp.read_text(encoding="utf-8"))
            _cst = str(_cd.get("status") or "")
            campaign_state = {"status": _cst}
            if _cst in ("STOPPED", "DONE"):
                campaign_blocked = True
                campaign_state["frozen"] = True
                hard_blockers.append({
                    "kind": "campaign", "id": "campaign-frozen",
                    "reason": "campaign 已冻结（%s），不能带着冻结状态收口" % _cst,
                    "next_command": "campaign resume 或恢复运行后重跑 can-close",
                })
            else:
                try:
                    import campaign as _campaign_mod
                    _cs = _campaign_mod.status(target)
                    campaign_state.update({
                        "stale": bool(_cs.get("stale")),
                        "effective_status": _cs.get("effective_status") or "",
                        "needs_reconcile": bool(_cs.get("needs_reconcile")),
                    })
                    if _cs.get("stale") or _cs.get("effective_status") == "STALE":
                        campaign_blocked = True
                        hard_blockers.append({
                            "kind": "campaign", "id": "campaign-stale",
                            "reason": "campaign 停摆（effective_status=STALE，stale_seconds=%s）；"
                                      "先 tick/reconcile 再收口" % _cs.get("stale_seconds"),
                            "next_command": "body.py --target %s --role Leader host next 或 campaign reconcile" % target,
                        })
                except Exception:
                    pass
    except Exception as exc:
        campaign_state = {"error": str(exc)}
    attribution_blocked = False
    try:
        _astats = ledger.stats(target)
        _aun = int(_astats.get("unattributed") or 0)
    except Exception:
        _aun = 0
    if _aun:
        attribution_blocked = True
        hard_blockers.append({
            "kind": "attribution", "id": "unattributed",
            "reason": "有 %d 条探针 attribution=none（无 intent/manual 归属，不支撑收口）" % _aun,
            "next_command": "补 probe --intent 或 record-exchange --intent；"
                            "或 ledger attribution 标 manual 并写 note",
        })
    severity_blocked = False
    severity_missing_ids = []
    try:
        from reporting import standard as _std_mod
        _srows = []
        try:
            _sconn = state_db.connect_readonly(target)
        except FileNotFoundError:
            _sconn = None
        if _sconn is not None:
            try:
                _srows = [dict(r) for r in _sconn.execute(
                    "SELECT * FROM findings WHERE status='confirmed'").fetchall()]
            finally:
                _sconn.close()
        _seen_sev = {str(r.get("id") or "") for r in _srows}
        for n in graph.load(target).values():
            if n.get("kind") not in graph.FINDING_KINDS or n.get("state") != "confirmed":
                continue
            pl = n.get("payload") or {}
            fid2 = str(pl.get("find_id") or pl.get("finding_id") or n.get("id") or "")
            if fid2 in _seen_sev:
                continue
            _seen_sev.add(fid2)
            _srows.append({"id": fid2, "status": "confirmed",
                           "category": pl.get("category") or pl.get("vulnclass") or "",
                           "severity": pl.get("severity") or "",
                           "evidence_json": json.dumps(n.get("evidence") or [])})
        for f in _std_mod.enrich_findings(target, _srows):
            if f.get("status") == "confirmed" and not str(f.get("severity_final") or "").strip():
                severity_missing_ids.append(str(f.get("id") or ""))
        if severity_missing_ids:
            severity_blocked = True
            hard_blockers.append({
                "kind": "severity", "id": "severity-empty",
                "reason": "confirmed finding 缺少 severity_auto/severity_final：%s"
                          % ",".join(severity_missing_ids[:10]),
                "next_command": "python body.py --target %s --role Leader report 或 gate 重算定级" % target,
            })
    except Exception:
        pass
    hard_reasons = []
    if open_goals:
        hard_reasons.append("目标未达成：%d 个 open" % len(open_goals))
    if open_routes:
        hard_reasons.append("路线未探尽：%d 条 open" % len(open_routes))
    if gaps:
        hard_reasons.append("未测面：%s" % ",".join(sorted({g.get("gap_type") for g in gaps})))
    if unverified:
        hard_reasons.append("有 %d 条 confirmed 结论未独立复核（需要 Verifier）" % len(unverified))
    if proof_gaps:
        hard_reasons.append("有 %d 条结论证据不足（inconclusive，open_proof_gap）" % len(proof_gaps))
    if weak_ruleouts:
        hard_reasons.append("有 %d 条 ruled_out 强度不足（weak，不支撑收口）" % len(weak_ruleouts))
    if _bg:
        hard_reasons.append("资源基线与当前不一致（%s）" % (_bg.get("code") or "BASELINE_DIRTY"))
    if coverage_blocked:
        hard_reasons.append("侦察参数覆盖度为 0：端点可达不等于参数已测")
    if class_coverage_blocked:
        hard_reasons.append("按类覆盖未完成（%s/%s，未测类：%s）"
                            % (_cov.get("classes_tested"), _cov.get("classes_total"),
                               ",".join(class_untested)))
    if campaign_blocked:
        hard_reasons.append("campaign 冻结或停摆（如 campaign-frozen / campaign-stale）")
    if attribution_blocked:
        hard_reasons.append("有 %d 条探针 attribution=none（无归属不支撑收口）" % _aun)
    if severity_blocked:
        hard_reasons.append("confirmed finding 缺少 severity：%s"
                            % ",".join(severity_missing_ids[:10]))
    if reconcile_blocked:
        hard_reasons.append("graph 与 state.db 对账不一致（reconcile）：先 repair --orphans / 重投影")
    # P3：can-close 必须读 proto 三闸的真实退出态；三闸有 blocking 就不能关目标。
    gate_blockers = []
    gates_never_run = not (Path(target) / "gates.json").exists()
    try:
        from proto import bridge as proto_bridge
        gate_blockers = proto_bridge.gates_blockers(target)
        if gate_blockers:
            hard_reasons.append("%d 个门禁阻塞项（breadth/mining/convergence）" % len(gate_blockers))
            for b in gate_blockers:
                hard_blockers.append({
                    "kind": "gate", "id": "%s:%s" % (b.get("gate"), b.get("code")),
                    "reason": b.get("detail") or "",
                    "next_command": "python -m proto.cli --target %s gate check --gate %s --actor Leader" %
                                    (target, b.get("gate")),
                })
    except Exception as exc:
        # 三闸桥不可用时必须 fail-closed，不能再静默当成“无门禁阻塞”。
        detail = "%s: %s" % (type(exc).__name__, exc)
        gate_blockers = [{"gate": "proto", "code": "PROTO_BRIDGE_UNAVAILABLE", "detail": detail}]
        gates_never_run = True
        hard_reasons.append("三闸桥 proto.bridge 不可用，无法读取 gates.json 阻塞项（%s）" % type(exc).__name__)
        hard_blockers.append({
            "kind": "gate", "id": "proto-bridge-unavailable",
            "reason": "三闸桥 proto.bridge 不可用：%s" % detail,
            "next_command": "确认 proto/ 包随仓库完整发布或修复导入错误后重跑 can-close",
        })
    soft_reasons = []
    if soft_gaps:
        soft_reasons.append("提示：%d 个软 gap（不阻塞）" % len(soft_gaps))
    if rots:
        soft_reasons.append("提示：仍有 %d 条只读 rotation 候选" % len(rots))
    if cands:
        soft_reasons.append("提示：仍有 %d 条可执行只读候选（含 surface/gap）" % len(cands))

    # v7.3 / v8.3.2 R2-3：hard_blockers 是唯一收口裁决源，close 必须与它一致
    # （旧版另算一套公式，漏了 weak_ruleout/baseline/reconcile，会出现
    #  hard_blockers 非空但 close=true 的自相矛盾）。
    close = not hard_blockers
    residual = list(hard_reasons)
    if close:
        reason = "可收口（软提示：%s）" % ("；".join(soft_reasons) or "无")
    else:
        reason = "；".join(hard_reasons)
    return {
        "schema": "body-close/v1", "close": close,
        "signed_off": False, "signed_by": [],
        "goal": goal_text, "open_goals": len(open_goals),
        "open_goal_list": [
            {"id": g.get("id"), "text": g.get("text") or "",
             "status": g.get("status") or "open",
             "next_command": ("body.py --target %s --role Leader goal close --id %s "
                              "--status abandoned --reason \"结构性不可达/公开范围外，说明原因\""
                              % (target, g.get("id"))),
             "note": "若目标结构性不可达：--status abandoned 并写 reason；"
                     "若已由 confirmed finding 达成：--status met --reason \"finding_id\""}
            for g in open_goals],
        "open_routes": len(open_routes),
        "open_routes_list": [{"id": r.get("id"), "entry": r.get("entry"),
                              "class": r.get("class"), "status": r.get("status")}
                             for r in open_routes],
        "blocking_gaps": len(gaps),
        "soft_gaps": len(soft_gaps),
        "soft_gap_list": [{"gap_type": g.get("gap_type"), "reason": g.get("reason")}
                          for g in soft_gaps],
        "unverified_findings": unverified,
        "review_required": bool(unverified),
        "rotation_candidates": len(rots), "reason": reason,
        "residual_reasons": residual,
        "hard_reasons": hard_reasons,
        "soft_reasons": soft_reasons,
        # v7.8.1：机读收口裁决。宿主只准用 hard_blockers 判断是否继续。
        "verdict": "CAN_CLOSE" if close else "KEEP_GOING",
        "hard_blockers": hard_blockers,
        "soft_hints": soft_hints,
        "hard_total": len(hard_blockers),
        "soft_total": len(soft_hints),
        "gates_never_run": gates_never_run,
        "gate_blockers": gate_blockers,
        "state_diff": state_diff,
        "reconcile_blocked": reconcile_blocked,
        "class_coverage": {
            "expected_classes": _cov.get("expected_classes") or [],
            "tested_classes": _cov.get("tested_classes") or [],
            "tested_classes_bitmap": _cov.get("tested_classes_bitmap") or {},
            "classes_total": _cov.get("classes_total", 0),
            "classes_tested": _cov.get("classes_tested", 0),
            "class_gap": _cov.get("class_gap", 0.0),
            "untested_classes": class_untested,
            "blocked": bool(class_coverage_blocked),
        },
        "campaign_blocked": bool(campaign_blocked),
        "campaign_state": campaign_state,
        "attribution_blocked": bool(attribution_blocked),
        "severity_blocked": bool(severity_blocked),
        "chain_converge": chain_conv,
        "coverage": cov,
        "coverage_profile": _prof,
        "coverage_waivers": coverage_waivers,
        "timebox": tb,
        # 兼容旧脚本：字段保留，不再产生人工签认要求。
        "needs_human_signoff": False,
        "next_command": "",
        "next_candidates": cands[:20],
        "discipline": prompt_mod.CLOSE_DISCIPLINE.strip(),
        "note": "close=true 只表示“当前打法走完”，报告仍需人工验证；不代表目标无洞",
    }


def scope_check(target, url, method="GET", role=""):
    """v7.0 #10：scheme + 默认端口 + 精确 host:port 一起校验。"""
    sc = _scope_info(target, url, method=method, role=role)
    hp = sc.get("host_policy") or {}
    fix = ""
    if not sc["allowed"]:
        if hp.get("decision") == "deny" or (hp.get("allowed") is False and hp.get("code")):
            fix = hp.get("fix") or "调整 scope.host_policies 或换符合策略的请求"
        else:
            fix = ("body.py --target %s scope add --host <host:port>（或用当前 "
                   "scope 内的 URL/scheme）" % target)
    return {"schema": "body-scope/v1", "allowed": sc["allowed"],
            "host": urlsplit(str(url or "")).netloc.lower(),
            "endpoint": sc["endpoint"], "scheme": sc["scheme"],
            "expected_scheme": sc["expected_scheme"], "scope": sc["hosts"],
            "host_policy": hp,
            "reason": sc["reason"], "fix": fix}


def scope_policy_explain(target, url, method="GET", role=""):
    """v8.2.1 C-2：打印一次请求的裁决链。

    顺序与 core.policy.Policy.check 一致：
    scheme/host -> host_policy（allow/deny/unknown）-> constraints -> final。
    """
    scope = _scope(target)
    _wild = scope_util.has_wildcard_scope(scope)
    if _wild:
        _ps, endpoint, _pe = scope_util.endpoint_from_url(url)
        _v4 = scope_util.check_url_v4(scope, url, method)
        scope_ok = bool(_v4.get("allowed"))
        chain = [{"stage": "scope", "decision": "allow" if scope_ok else "deny",
                  "reason": _v4.get("reason") or ("URL 在根域/全端口授权内：%s" % endpoint)}]
    else:
        sch = scope_util.scheme_check(scope, url)
        endpoint = sch.get("endpoint") or ""
        hosts = scope_util.host_keys(scope)
        scope_ok = bool(endpoint and endpoint in hosts and sch.get("ok"))
        chain = []
        if not endpoint:
            chain.append({"stage": "scope", "decision": "deny",
                          "reason": sch.get("reason") or "URL 无法解析"})
        elif endpoint not in hosts:
            chain.append({"stage": "scope", "decision": "deny",
                          "reason": "endpoint 不在 scope.json: %s" % endpoint})
        else:
            chain.append({"stage": "scope", "decision": "allow",
                          "reason": "endpoint 在 scope.json: %s" % endpoint})

    host_dec = {"decision": "unknown", "allowed": True,
                "code": "NO_HOST_POLICY", "reason": "未执行"}
    method_u = str(method or "GET").upper()
    scope0 = _scope(target)
    methods_allowed = scope_util.effective_allowed_methods(scope0)
    if method_u not in methods_allowed:
        chain.append({"stage": "method", "decision": "deny", "code": "METHOD",
                      "reason": "方法 %s 不在 scope.allowed_methods（%s）" % (
                          method_u, "/".join(methods_allowed)),
                      "fix": "默认只读；写/上传/删除需用户明确授权后扩展 scope.allowed_methods"})
        final = {"decision": "deny", "code": "METHOD",
                 "reason": chain[-1]["reason"]}
        chain.append({"stage": "final", **final})
        return {"schema": "scope-policy-explain/v1", "ok": True,
                "url": url, "method": method_u, "role": role,
                "endpoint": endpoint, "allowed": False,
                "decision": "deny", "code": "METHOD",
                "method_policy": {"allowed_methods": methods_allowed,
                                  "methods_defaulted": scope_util.allowed_methods_defaulted(scope0)},
                "host_policy": host_dec, "constraints": {"decision": "not_evaluated"},
                "chain": chain}
    chain.append({"stage": "method", "decision": "allow", "code": "OK",
                  "methods_defaulted": scope_util.allowed_methods_defaulted(scope0),
                  "reason": ("scope 未声明 allowed_methods，已按默认只读收敛（%s）" % "/".join(methods_allowed))
                  if scope_util.allowed_methods_defaulted(scope0)
                  else ("allowed_methods=%s" % "/".join(methods_allowed))})
    if scope_ok:
        try:
            import host_policy
            host_dec = host_policy.adjudicate(scope, url, method=method, role=role)
        except Exception as exc:
            host_dec = {"decision": "deny", "allowed": False,
                        "code": "SCOPE_POLICY_DENIED",
                        "reason": "host 策略评估失败：%s" % exc}
        chain.append({"stage": "host_policy",
                      "decision": host_dec.get("decision"),
                      "code": host_dec.get("code"),
                      "reason": host_dec.get("reason"),
                      "host": host_dec.get("host"),
                      "rule": host_dec.get("rule") or {},
                      "fix": host_dec.get("fix") or ("调整 scope.host_policies 或换符合策略的请求"
                                                     if host_dec.get("decision") == "deny" else "")})

    cons_dec = {"decision": "allow", "allowed": True, "code": "OK",
                "reason": "未命中 constraints", "fix": ""}
    if scope_ok and host_dec.get("decision") != "deny":
        try:
            import constraints as _constraints
            act = {"kind": "http", "method": str(method or "GET").upper(),
                   "params": {"url": url, "method": str(method or "GET").upper(),
                              "role": role}}
            res = _constraints.evaluate(_target(target), act)
            cons_dec = {"decision": "allow" if res.get("allowed") else "deny",
                        "allowed": bool(res.get("allowed")),
                        "code": res.get("code") or ("OK" if res.get("allowed") else "CONSTRAINT"),
                        "reason": res.get("reason") or "",
                        "fix": res.get("fix") or ""}
            rule = res.get("rule") or {}
            if (not res.get("allowed") and res.get("code") == "CONSTRAINT_DENY"
                    and str(rule.get("kind") or "") == "method"
                    and host_dec.get("decision") == "allow"):
                cons_dec["conflict"] = "HOST_POLICY_ALLOWS_BUT_CONSTRAINTS_DENY"
                cons_dec["fix"] = (
                    "scope.host_policies 已允许 %s，但 constraints.deny 仍禁止；"
                    "若用户已确认，执行 body.py --target %s --role Leader constraint "
                    "authorize-scope --host %s --method %s --path %s --by <确认人> --quote <用户原话>"
                    % (method, target, host_dec.get("host") or "", method,
                       _scope(target).get("hosts") and str(urlsplit(url).path or "/")))
        except Exception as exc:
            cons_dec = {"decision": "deny", "allowed": False,
                        "code": "CONSTRAINT", "reason": "constraints 评估失败：%s" % exc,
                        "fix": "body.py --target %s constraint lint" % target}
        chain.append({"stage": "constraints", **cons_dec})

    final_allowed = bool(scope_ok
                         and host_dec.get("decision") != "deny"
                         and cons_dec.get("allowed"))
    final = {"decision": "allow" if final_allowed else "deny",
             "code": "OK" if final_allowed else (
                 "SCOPE_POLICY_DENIED" if host_dec.get("decision") == "deny"
                 else (cons_dec.get("code") or "SCOPE")),
             "reason": ("host_policy: %s; constraints: %s" % (
                 host_dec.get("reason") or "-", cons_dec.get("reason") or "-"))}
    chain.append({"stage": "final", **final})
    return {"schema": "scope-policy-explain/v1", "ok": True,
            "url": url, "method": str(method or "GET").upper(), "role": role,
            "endpoint": endpoint, "allowed": final_allowed,
            "decision": final["decision"], "code": final["code"],
            "host_policy": host_dec, "constraints": cons_dec,
            "chain": chain}


def gate(target, action):
    """敏感动作过闸门：只裁决，不执行。"""
    action = dict(action or {})
    act = Action(id=action.get("id") or "body-gate", kind=action.get("kind") or "http",
                 params=action.get("params") or {})
    # v8.4.6 默认只读硬闸：gate 与 core.policy 同口径，scope.allowed_methods 显式存在即拦截
    if act.kind in ("http", "fetch", "request"):
        _m = str((act.params or {}).get("method") or "GET").upper()
        _scope_doc = _scope(target)
        _methods = scope_util.effective_allowed_methods(_scope_doc)
        if _m not in _methods:
            return {"schema": "body-gate/v1", "decision": "deny", "code": "METHOD",
                    "reason": "方法 %s 不在 scope.allowed_methods（%s）" % (_m, "/".join(_methods)),
                    "fix": "默认只读 GET/HEAD/OPTIONS；写/上传/删除需用户明确授权后扩展 scope.allowed_methods",
                    "allowed_methods": _methods,
                    "methods_defaulted": scope_util.allowed_methods_defaulted(_scope_doc)}
    # P0-7：constraints 不是提示词，gate 阶段就要硬拒。
    try:
        from core.policy import Policy as _Policy
        from core.contracts import Target as _Target
        _p = _Policy(_Target.from_path(target), allow_write=True)
        _cres = _p._constraint_result(act)
        if _cres is not None and not _cres.get("allowed"):
            return {"schema": "body-gate/v1", "decision": "deny", "code": "CONSTRAINT",
                    "reason": _cres.get("reason") or "命中约束",
                    "fix": _cres.get("fix") or ("body.py --target %s constraint lint" % target),
                    "constraint": _cres}
    except Exception:
        pass
    import reviewer
    ruling = reviewer.review(target, act, risk=action.get("risk") or "high")
    method = str((act.params or {}).get("method") or "GET").upper()
    url = (act.params or {}).get("url") or ""
    sc = scope_check(target, url)
    if not sc["allowed"]:
        return {"schema": "body-gate/v1", "decision": "deny", "code": "SCOPE",
                "reason": sc["reason"], "scope": sc["scope"],
                "endpoint": sc.get("endpoint"),
                "fix": sc.get("fix") or ("body.py --target %s scope add --host <host:port>"
                                         % target)}
    # 2026-12-16：全局 max_probes 不再是闸门；预算只在 intent 级生效。
    # 这里仅校验动作声明的请求数 >=1，避免 0 预算“免费”绕过。
    b = ledger.budget(target)
    raw_need = action.get("budget", 1)
    if raw_need is None or raw_need == "":
        raw_need = 1
    try:
        need = int(raw_need)
    except Exception:
        need = 1
    if need < 1:
        return {"schema": "body-gate/v1", "decision": "deny", "code": "BUDGET",
                "reason": "动作预算必须 >=1（收到 %r）" % action.get("budget"),
                "fix": "把 action.budget 设为 >=1 的整数（通常 1 次请求）",
                "budget": b, "reviewer": ruling}
    if ruling["decision"] == "deny":
        return {"schema": "body-gate/v1", "decision": "deny", "code": "REVIEWER",
                "reason": ruling.get("comment") or "reviewer deny",
                "fix": "按 reviewer 意见改写 action（降风险/换编码、参数位置、方法或等价判据）后重试 gate",
                "reviewer": ruling}
    if method in READ_METHODS:
        return {"schema": "body-gate/v1", "decision": "allow", "code": "READ_ONLY",
                "reason": "scope 内读方法（不限制写方法/变体在授权内验证）", "reviewer": ruling}
    return {"schema": "body-gate/v1", "decision": "allow", "code": "WRITE_IN_SCOPE",
            "reason": "scope 内写操作；constraints/预算/速率仍由 Policy 硬拦",
            "reviewer": ruling}


def _journal_finish(path, status):
    """v7.5.0：record 日志收尾；writing 残留代表进程中断，audit 会报。"""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8") or "{}")
    except Exception:
        data = {"schema": "record-journal/v1"}
    data["status"] = status
    data["finished_at"] = _now()
    tmp = Path(path).with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, Path(path))


def _short_mode(target):
    """v8.2.1 C-1：短档由 role-plan.json 的 short_mode 标识。"""
    try:
        import roles_runtime
        return bool((roles_runtime.load_plan(target) or {}).get("short_mode"))
    except Exception:
        return False


def _actor_is_worker(agent, source, payload):
    """v8.4.0 P3-1：识别 Worker 自写结论（agent/source/role 任一含 worker）。"""
    bits = [agent, source, (payload or {}).get("role"),
            (payload or {}).get("finder_agent")]
    return any("worker" in str(x or "").strip().lower() for x in bits)


def _confirmed_evidence_problem(target, evidence):
    """confirmed 必须有真实存在且非空的本地产证；返回问题码，空串表示通过。"""
    ev = [str(x) for x in (evidence or []) if str(x).strip()]
    if not ev:
        return "confirmed_without_evidence"
    try:
        root = Path(target_paths.target_dir(target))
    except Exception:
        root = Path(target)
    missing = []
    for e in ev:
        p = Path(e)
        if not p.is_absolute():
            p = root / e
        try:
            if not p.exists() or p.stat().st_size <= 0:
                missing.append(e)
        except Exception:
            missing.append(e)
    if missing:
        return "confirmed_evidence_missing"
    return ""


def _require_verifier_for_confirmed(target, kind, payload, agent="", source=""):
    """P3-1：禁止 Worker 直接落 confirmed；必须有独立 Verifier 收据或走 verify。

    旧版只拦短档 finding；正常档 record --kind find/finding status=confirmed
    可以绕过 Verifier 直接写 confirmed，污染 dashboard/报告。现在对所有档位
    的 Worker 自证 confirmed 统一降级为 open_proof_gap（保留原始 status 供审计），
    真正的 confirmed 只能由 Verifier `verify --result confirm` 落图。
    """
    if kind not in ("find", "finding"):
        return
    if str((payload or {}).get("status") or "").strip().lower() not in ("confirmed", "true"):
        return
    if _short_mode(target):
        try:
            import roles_runtime
            receipt = roles_runtime.verifier_receipt(target)
        except Exception:
            receipt = None
        if not receipt and str(source or "").strip().lower() != "verifier" \
                and "verifier" not in str(agent or "").strip().lower():
            raise ValueError(
                "VERIFIER_REQUIRED: 短档 confirmed 必须有有效 Verifier 收据；"
                "先把 finding 记为 open_proof_gap，再由 Verifier 独立复核 "
                "`verify --result confirm --evidence ...`")
    if _actor_is_worker(agent, source, payload):
        payload["status_original"] = "confirmed"
        payload["status"] = "open_proof_gap"
        payload["audit_downgraded"] = "worker_confirmed_requires_verifier"


def append_finding_evidence(target, finding_id, items=None, segments=None,
                             note="", agent=""):
    """R6 CL-4：给已有 finding 追加证据路径与三段证据（entry/controllability/sink）。

    items 每项可为相对路径，或 `entry=...` / `controllability=...` / `sink=...`。
    追加后立刻按目标当前生效的 DSH 漏洞标准（内置或 vuln-standard.json）
    重算 reportable / severity / conclusion 并导出。
    """
    import re
    import target_paths
    from reporting import standard

    fid = str(finding_id or "").strip()
    if not fid:
        raise ValueError("finding id 不能为空")
    conn = state_db.connect(target)
    try:
        row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        if row is None:
            raise ValueError("finding 不存在: %s" % fid)
        row = dict(row)
        try:
            ev = json.loads(row.get("evidence_json") or "[]")
        except Exception:
            ev = []
        if not isinstance(ev, list):
            ev = [ev] if ev else []
        try:
            gate_obj = json.loads(row.get("gate_json") or "{}")
        except Exception:
            gate_obj = {}
        if not isinstance(gate_obj, dict):
            gate_obj = {}
        seg = dict(gate_obj.get("segments") or {})
        added_ev, added_seg = [], {}
        def _add_seg(k, v):
            k = str(k or "").strip().lower()
            v = str(v or "").strip()
            if k not in standard.SEGMENTS:
                raise ValueError("未知证据段 %s（允许 %s）" % (k, "/".join(standard.SEGMENTS)))
            if not v:
                raise ValueError("证据段 %s 的值不能为空" % k)
            seg[k] = v
            added_seg[k] = v
        seg_pat = r"^(%s)\s*[:=]\s*(.+)$" % "|".join(standard.SEGMENTS)
        for raw in (items or []):
            s = str(raw or "").strip()
            if not s:
                continue
            m = re.match(seg_pat, s, re.I)
            if m:
                _add_seg(m.group(1), m.group(2))
                continue
            norm = target_paths.safe_rel(target, s)
            if not norm or not (Path(target) / norm).exists():
                raise ValueError("追加证据文件不存在或越界: %s" % s)
            if norm not in ev:
                ev.append(norm)
                added_ev.append(norm)
        for raw in (segments or []):
            s = str(raw or "").strip()
            if not s:
                continue
            m = re.match(seg_pat, s, re.I)
            if not m:
                raise ValueError("--segment 格式应为 entry=... / controllability=... / sink=...")
            _add_seg(m.group(1), m.group(2))
        gate_obj["segments"] = seg
        new_note = str(note) if note else row.get("note")
        conn.execute(
            "UPDATE findings SET evidence_json=?, gate_json=?, note=?, updated_at=? WHERE id=?",
            (json.dumps(ev, ensure_ascii=False), json.dumps(gate_obj, ensure_ascii=False),
             new_note, _now(), fid))
        conn.commit()
    finally:
        conn.close()
    res = standard.gate(target, fid, write_state=True)
    return {
        "schema": "finding-append-evidence/v1",
        "ok": True,
        "id": fid,
        "agent": str(agent or ""),
        "added_evidence": added_ev,
        "added_segments": added_seg,
        "evidence_count": len(ev),
        "segments": res.get("segments") or {},
        "reportable": bool(res.get("reportable")),
        "missing_segments": res.get("missing_segments") or [],
        "missing_fix": res.get("missing_fix") or "",
        "gate": res,
    }


def _extract_payload_segments(payload):
    """从 record payload 提取三段证据（segments 对象 / gate.segments / 顶层同名键）。"""
    out = {}
    data = payload if isinstance(payload, dict) else {}
    sources = []
    raw = data.get("segments")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            raw = {}
    if isinstance(raw, dict):
        sources.append(raw)
    gate = data.get("gate")
    if isinstance(gate, dict) and isinstance(gate.get("segments"), dict):
        sources.append(gate.get("segments"))
    for src in sources:
        for k in ("entry", "controllability", "sink"):
            v = str(src.get(k) or "").strip()
            if v:
                out[k] = v
    for k in ("entry", "controllability", "sink"):
        v = str(data.get(k) or "").strip()
        if v and k not in out:
            out[k] = v
    return out


def _merge_segments_into_gate(target, finding_id, segments):
    """把新提交的三段证据合并进 finding 的 gate_json；不覆盖已有非空段。"""
    if not segments:
        return
    conn = state_db.connect(target)
    try:
        row = conn.execute("SELECT gate_json FROM findings WHERE id=?", (finding_id,)).fetchone()
        if row is None:
            return
        try:
            gate = json.loads((row["gate_json"] if row else "") or "{}")
        except Exception:
            gate = {}
        if not isinstance(gate, dict):
            gate = {}
        seg = dict(gate.get("segments") or {}) if isinstance(gate.get("segments"), dict) else {}
        for k, v in segments.items():
            if str(v or "").strip() and not str(seg.get(k) or "").strip():
                seg[k] = str(v).strip()
        gate["segments"] = seg
        conn.execute("UPDATE findings SET gate_json=?, updated_at=? WHERE id=?",
                     (json.dumps(gate, ensure_ascii=False), _now(), finding_id))
        conn.commit()
    finally:
        conn.close()


def record(target, kind, payload, source="external", intent_id="", agent="",
           goal_id="", related_intent_id="", role_pid=None):
    raw_kind = str(kind or "").strip().lower()
    # P1-2：DSH Worker 在 Node 插件进程里回写，通过 HTTP 显式传 agent_pid；
    # 普通 CLI 仍回退到 BODY_ROLE_PID 环境变量，未设置时为 0。
    if role_pid not in (None, ""):
        try:
            _finder_pid = int(role_pid or 0)
        except Exception:
            _finder_pid = 0
    else:
        try:
            _finder_pid = int(os.environ.get("BODY_ROLE_PID") or 0)
        except Exception:
            _finder_pid = 0
    # P1-3：fact 是观察/事实记录，不是 finding 结论。旧逻辑把它别名成 find，
    # 一旦带 evidence 就变成 confirmed find 污染 finding 计数与 can-close。
    # 现在 fact 只落 evidence/facts/ 文件 + fact_recorded 事件，绝不进图/结论账本。
    is_fact = raw_kind == "fact"
    kind = graph.KIND_ALIAS.get(raw_kind, raw_kind)
    if kind not in ("find", "finding", "evidence"):
        raise ValueError("kind 只能是 find/fact/finding/evidence")
    payload = dict(payload or {})
    _record_segments = _extract_payload_segments(payload)
    if _record_segments:
        payload["segments"] = _record_segments
    if is_fact:
        payload.setdefault("observation_only", True)
    # v8.3.3 R5 PV-5：响应体 PII 正则扫描并标 pii=true；只记 kind/count 不落原值。
    _pii_texts = _payload_pii_texts(payload)
    if _pii_texts:
        _pii = pii_scan.scan_text("\n".join(_pii_texts))
        payload["pii"] = bool(_pii.get("pii"))
        if _pii.get("pii"):
            payload["pii_hits"] = _pii.get("hits") or []
    _require_verifier_for_confirmed(target, kind, payload, agent=agent, source=source)
    # P1-11：finding/evidence 先记环境指纹，复核时可对比 drift。
    if kind in ("find", "finding", "evidence") and not payload.get("env"):
        _u = str(payload.get("url") or payload.get("endpoint") or "")
        if _u:
            try:
                import env_fingerprint
                payload["env"] = env_fingerprint.capture(_u)
            except Exception:
                pass
    # B2：related_intent_id 是纯归因字段（不校验 owner、不改 owner）；intent_id 仍走 owner 锁。
    related_intent_id = str(
        related_intent_id or payload.get("related_intent_id") or "").strip()
    if related_intent_id:
        payload["related_intent_id"] = related_intent_id
    goal_id = str(goal_id or payload.get("goal_id") or "").strip()
    intent_node = None
    attribution_intent = None
    if intent_id:
        # v7.0 第二部分血缘规则：Worker 只能写自己 claim 的 intent。
        intent_node = graph.assert_owner(target, intent_id, agent)
        attribution_intent = intent_node
    elif related_intent_id:
        # 归因意图只读查图（可继承 goal、写来源链），不做 owner 校验。
        attribution_intent = graph.get(target, related_intent_id)
        if attribution_intent is None or attribution_intent.get("kind") != "intent":
            raise ValueError("related_intent_id 不存在: %s" % related_intent_id)
    if attribution_intent is not None:
        # v7.9.6：没显式给 goal 时，从 intent 的 goal 父节点继承。
        # 这一步是"目标达成由账本判"的关键；没有它 finding 永远闭合不了 goal。
        node_map = graph.load(target)
        parents = [node_map.get(p) for p in (attribution_intent.get("parent_ids") or [])]
        goal_parents = [str((p.get("payload") or {}).get("goal_id") or "")
                        for p in parents
                        if p and p.get("kind") == "goal"]
        goal_parents = [g for g in goal_parents if g]
        if not goal_id:
            if len(goal_parents) == 1:
                goal_id = goal_parents[0]
            elif len(goal_parents) > 1:
                raise ValueError(
                    "intent 绑定多个 goal（%s）；record 请显式给 --goal-id"
                    % ",".join(goal_parents))
        elif goal_parents and goal_id not in goal_parents:
            raise ValueError(
                "goal_id=%s 与 intent 绑定的 goal（%s）不一致，拒绝张冠李戴"
                % (goal_id, ",".join(goal_parents)))
    if goal_id:
        payload["goal_id"] = goal_id
    # P0-2：payload.id 直接拼 path 曾可 ../../approvals/APR-... 伪造审批卡。
    # 只允许安全字符，且必须落在 evidence/ 根内。
    if payload.get("id"):
        rid = _safe_id(payload.get("id"), "payload.id")
    else:
        rid = _rid("BR", {"kind": kind, "payload": payload, "ts": _now()})
    # P2-1：操作日志；若进程在多文件写入中断，begin 会留下，repair/audit 可查。
    jp = _target(target) / "ops" / ("record-%s.json" % rid)
    jp.parent.mkdir(parents=True, exist_ok=True)
    jp.write_text(json.dumps({"schema": "record-journal/v1", "id": rid,
                              "kind": kind, "status": "writing", "ts": _now()},
                             ensure_ascii=False) + "\n", encoding="utf-8")
    rel = ""
    storage = ""
    deduped_into = ""
    if kind in ("find", "evidence") or is_fact:
        if is_fact:
            sub, schema = "facts", "body-fact/v1"
        else:
            sub = "finds" if kind == "find" else "body"
            schema = "body-%s/v1" % kind
        root = (_target(target) / "evidence").resolve()
        p = (root / sub / ("%s.json" % rid)).resolve()
        if root != p.parent and root not in p.parents:
            raise ValueError("记录路径越界: %r" % rid)
        p.parent.mkdir(parents=True, exist_ok=True)
        _sealed = evidence_store.write_json_file(
            p, {"schema": schema, "id": rid,
                "ts": _now(), "source": source, "data": payload},
            target=target, intent_id=intent_id or related_intent_id,
            role=str(payload.get("role") or "Body"),
            agent=str(agent or source or "body"), ts=_now())
        rel = p.relative_to(_target(target).resolve()).as_posix()
        storage = rel
    else:
        raw_status = str(payload.get("status") or "open_proof_gap").lower()
        # state.db 只认三态；dismissed 落库为 ruled_out，其余未确认一律 open_proof_gap。
        db_status = {"confirmed": "confirmed", "ruled_out": "ruled_out",
                     "dismissed": "ruled_out"}.get(raw_status, "open_proof_gap")
        # P7 预防闸：state.db 与图保持一致，没有证据/复核报告的 confirmed 不落 confirmed。
        ev0 = payload.get("evidence") or []
        if isinstance(ev0, str):
            ev0 = [ev0] if ev0 else []
        if db_status == "confirmed" and not (ev0 or payload.get("verification_report_id")):
            db_status = "open_proof_gap"
            payload["audit_downgraded"] = "confirmed_without_evidence"
        # A4：finding 幂等去重下沉到服务端，候选（open_proof_gap）与 confirmed 均生效。
        # 指纹 = 规范化 METHOD + path + category/root_cause；命中后只合并 DB/图证据与字段，
        # 跳过新建图节点、lifecycle、消息与事件副作用。
        f_method = str(payload.get("method") or payload.get("http_method") or "").strip()
        f_endpoint = str(payload.get("endpoint") or payload.get("url")
                         or payload.get("path") or "").strip()
        f_param = str(payload.get("param") or payload.get("param_id") or "").strip()
        f_points = state_db._affected_points_list(payload.get("affected_points"))
        force_new = bool(payload.get("force_new_finding"))
        if force_new:
            payload["dedupe_overridden_by"] = str(agent or source or "unknown")
            payload["dedupe_overridden_at"] = _now()
        dup = None
        if not force_new:
            try:
                dup = state_db.find_duplicate(
                    target,
                    payload.get("category") or payload.get("vulnclass")
                    or payload.get("test_class") or "",
                    note=payload, method=f_method, endpoint=f_endpoint,
                    param=f_param, affected_points=f_points)
            except Exception:
                dup = None
        if dup:
            merged = state_db.merge_evidence(
                target, dup["id"], ev0,
                severity=payload.get("severity") or "", status=db_status,
                method=f_method, endpoint=f_endpoint, param=f_param,
                affected_points=f_points,
                note=str(payload.get("note") or ""),
                title=str(payload.get("title") or ""))
            _merge_segments_into_gate(target, dup["id"], _record_segments)
            deduped_into = dup["id"]
            storage = "state.db#findings/%s" % dup["id"]
            rel = storage
            payload["deduped_into"] = dup["id"]
            payload["dedupe_evidence"] = merged.get("evidence")
            gnode = None
            try:
                nodes = graph.load(target)
            except Exception:
                nodes = {}
            for n in nodes.values():
                if n.get("kind") not in ("find", "finding"):
                    continue
                p = n.get("payload") or {}
                fid_n = str(p.get("finding_id") or p.get("find_id") or n.get("id") or "")
                if fid_n == dup["id"]:
                    gnode = n
                    break
            g_payload = dict((gnode or {}).get("payload") or {})
            payload_merge = {
                "method": merged.get("method") or f_method,
                "endpoint": merged.get("endpoint") or f_endpoint,
                "param": merged.get("param") or f_param,
                "affected_points": merged.get("affected_points") or f_points,
            }
            if _record_segments:
                _old_seg = g_payload.get("segments") if isinstance(g_payload.get("segments"), dict) else {}
                payload_merge["segments"] = {**_old_seg, **_record_segments}
            if related_intent_id:
                rel_ids = list(g_payload.get("related_intent_ids") or [])
                if related_intent_id not in rel_ids:
                    rel_ids.append(related_intent_id)
                payload_merge["related_intent_ids"] = rel_ids
                if not g_payload.get("related_intent_id"):
                    payload_merge["related_intent_id"] = related_intent_id
            merged_ids = list(g_payload.get("merged_finding_ids") or [])
            if rid not in merged_ids:
                merged_ids.append(rid)
            payload_merge["merged_finding_ids"] = merged_ids
            if gnode:
                gnode = graph.update_node(
                    target, gnode["id"], evidence_add=ev0,
                    payload_merge=payload_merge)
            try:
                state_db.export(target)
            except Exception:
                pass
            try:
                _append(target, {"ts": _now(), "kind": kind, "id": dup["id"],
                                 "deduped_from": rid, "path": storage,
                                 "source": source,
                                 "data": {"deduped": True}})
            except Exception:
                pass
            _journal_finish(jp, "merged")
            out = {"schema": "body-record/v1", "ok": True, "kind": kind,
                   "id": dup["id"], "path": storage, "storage": "state.db",
                   "table": "findings", "location": storage,
                   "deduped_into": dup["id"], "duplicate_of": dup["id"],
                   "merged": True, "dedupe": "merged"}
            if gnode:
                out["graph_id"] = gnode["id"]
                out["graph_state"] = gnode["state"]
            if payload.get("pii"):
                out["pii"] = True
                out["pii_hits"] = payload.get("pii_hits") or []
            if payload.get("audit_downgraded"):
                out["downgraded"] = payload["audit_downgraded"]
            if intent_node:
                out["intent"] = intent_node["id"]
            if related_intent_id:
                out["related_intent_id"] = related_intent_id
            return out
        else:
            # v8.4.2 P2-01：部分确认/边界说明（不得让局部证据被当成完整确认）。
            boundary = {
                "partial_confirm": bool(payload.get("partial_confirm")),
                "boundary": str(payload.get("boundary") or "").strip(),
                "confirmed_scope": payload.get("confirmed_scope") or "",
                "unconfirmed_scope": payload.get("unconfirmed_scope") or "",
                "split_from": str(payload.get("split_from") or ""),
            }
            if not any([boundary["partial_confirm"], boundary["boundary"],
                        boundary["confirmed_scope"], boundary["unconfirmed_scope"],
                        boundary["split_from"]]):
                boundary = {}
            state_db.add_finding(target, rid, payload.get("title") or "外部大脑记录",
                                  status=db_status,
                                  category=payload.get("category") or payload.get("vulnclass") or "",
                                  severity=payload.get("severity") or "",
                                  evidence=ev0,
                                  note=payload.get("note") or "recorded via body.record",
                                  boundary=boundary,
                                  method=f_method, endpoint=f_endpoint,
                                  param=f_param, affected_points=f_points)
            if _record_segments:
                _merge_segments_into_gate(target, rid, _record_segments)
            if boundary:
                payload["boundary"] = boundary
                payload["partial_confirm"] = boundary["partial_confirm"]
        # v7.0 #4：finding 不在文件里，明确返回 state.db 位置，而不是 path:""。
        storage = "state.db#findings/%s" % rid
        rel = storage

    # v7.0 第二部分：所有 fact/finding 都进统一探索图（有 intent 时带归属）。
    # P2-1：finding 落 state 后若图/账本写失败，回滚本次新建 finding/证据。
    created_finding = kind == "finding"
    graph_node = None
    goals_close = {"closed": []}
    try:
        evidence = payload.get("evidence") or []
        if isinstance(evidence, str):
            evidence = [evidence]
        if kind == "find" and not is_fact:
            # v7.7.3 FI-W03：以前除 dismissed/ruled_out 外一律 confirmed，
            # open_proof_gap 的侦察观察被写成"已确认"，can-close 与报告跟着失真。
            # 现在按 payload.status 三态映射；不写 status 仍按 confirmed（兼容旧调用）。
            _raw = str(payload.get("status") or "").strip().lower()
            _has_conclusion = bool(str(payload.get("title") or "").strip()
                                   or str(payload.get("summary") or "").strip())
            _has_evidence = bool(evidence)
            if _raw in ("dismissed", "ruled_out", "false"):
                gstate = "dismissed"
            elif _raw in ("", "confirmed", "true"):
                # P3-1：即使显式 status=confirmed，也必须同时有结论+证据，且证据文件
                # 真实存在非空；旧逻辑 `_raw` 为真就 confirmed，空证据也能污染计数。
                if _raw:
                    _evp = _confirmed_evidence_problem(target, evidence) if _has_evidence else "confirmed_without_evidence"
                    if not _has_conclusion or _evp:
                        gstate = "pending"
                        payload["audit_downgraded"] = (
                            _evp if _evp != "confirmed_without_evidence"
                            else "confirmed_without_evidence_or_title")
                    else:
                        gstate = "confirmed"
                else:
                    gstate = "confirmed" if (_has_conclusion and _has_evidence) else "pending"
            else:
                gstate = "pending"
            graph_node = graph.append_node(
                target, "find", state=gstate,
                payload={"find_id": rid,
                         "title": payload.get("title") or payload.get("summary") or "find",
                         "category": payload.get("category") or "",
                         # v7.7.2 P1-1：vulnclass 必须随节点落图，否则没法映射回 goal
                         "vulnclass": payload.get("vulnclass") or "",
                         "goal_id": payload.get("goal_id") or "",
                         "goal_ids": payload.get("goal_ids") or (
                             [goal_id] if goal_id else []),
                         "status": payload.get("status") or "",
                         "confidence": payload.get("confidence") or "observed",
                         "verification_report_id": payload.get("verification_report_id") or "",
                         "method": payload.get("method") or "",
                         "endpoint": payload.get("endpoint") or payload.get("url") or "",
                         "param": payload.get("param") or payload.get("param_id") or "",
                         "affected_points": payload.get("affected_points") or [],
                         "related_intent_id": payload.get("related_intent_id") or "",
                         "segments": _record_segments,
                         "finder_agent": str(agent or source or ""),
                         "finder_pid": _finder_pid},
                origin=agent or source,
                parent_ids=[intent_id or related_intent_id] if (intent_id or related_intent_id) else [],
                from_intent=intent_id or related_intent_id, evidence=evidence,
                confidence=payload.get("confidence") or "observed")
        elif kind == "finding":
            fstatus = str(payload.get("status") or "open_proof_gap").lower()
            # P7 预防闸：没有 evidence、也没有 verification_report_id 的 confirmed
            # 只算“记录”，不能直接进 confirmed；否则一条空标题就能抬高 can-close。
            if fstatus == "confirmed":
                reason = ""
                if not (evidence or payload.get("verification_report_id")):
                    reason = "confirmed_without_evidence"
                else:
                    if evidence:
                        _evp = _confirmed_evidence_problem(target, evidence)
                        if _evp:
                            reason = _evp
                    verification = payload.get("verification") or {}
                    if not reason and isinstance(verification, dict) and verification:
                        result = str(verification.get("result") or "").strip().lower()
                        if result and result not in ("confirm", "confirmed", "pass", "true"):
                            reason = "verification_not_confirmed"
                        elif verification.get("independent") is not True:
                            reason = "verification_not_independent"
                        elif verification.get("self_review") is True:
                            reason = "verification_self_review"
                if reason:
                    fstatus = "open_proof_gap"
                    payload["audit_downgraded"] = reason
            # v7.0.1：待验证 finding 也必须进图，否则 Verifier 从第一步就看不见。
            if fstatus == "confirmed":
                gstate = "confirmed"
            elif fstatus in ("dismissed", "ruled_out"):
                gstate = "dismissed"
            else:
                gstate = "pending"
            graph_node = graph.append_node(
                target, "finding", state=gstate,
                payload={"finding_id": rid,
                         "title": payload.get("title") or "外部大脑记录",
                         "summary": payload.get("summary") or "",
                         "category": payload.get("category") or "",
                         "vulnclass": payload.get("vulnclass") or "",
                         "goal_id": payload.get("goal_id") or "",
                         "goal_ids": payload.get("goal_ids") or (
                             [goal_id] if goal_id else []),
                         "severity": payload.get("severity") or "",
                         "status": fstatus,
                         "evidence": evidence,
                         "verification_report_id": payload.get("verification_report_id") or "",
                         "method": payload.get("method") or "",
                         "endpoint": payload.get("endpoint") or payload.get("url") or "",
                         "param": payload.get("param") or payload.get("param_id") or "",
                         "affected_points": payload.get("affected_points") or [],
                         "related_intent_id": payload.get("related_intent_id") or "",
                         "boundary": payload.get("boundary") or {},
                         "partial_confirm": bool(payload.get("partial_confirm")),
                         "segments": _record_segments,
                         "finder_agent": str(agent or source or ""),
                         "finder_pid": _finder_pid},
                origin=agent or source,
                parent_ids=[intent_id or related_intent_id] if (intent_id or related_intent_id) else [],
                from_intent=intent_id or related_intent_id, evidence=evidence)
            # B4：confirmed finding 自动扩线（最多 3 条 impact/chain 候选）。
            if gstate == "confirmed":
                try:
                    generate_expands(target, graph_node)
                except Exception:
                    pass

        if kind in ("finding", "find") and not is_fact:
            # P1-15：新 finding 从 open 开始；已 confirmed 的旧记录补 confirmed。
            try:
                import lifecycle
                if graph_node.get("state") == "confirmed":
                    lifecycle.transition(target, rid, "confirmed", by=agent or source,
                                         evidence=evidence, note="record confirmed")
                else:
                    lifecycle.transition(target, rid, "open", by=agent or source,
                                         evidence=evidence, note="record")
            except Exception:
                pass
            # P2-5：record finding 后立即导出 findings.json，避免 CLI 读陈旧 0 条。
            # v7.7.2 P0-3：v7.7.1 只改了 graph.FINDING_KINDS，这里漏了——
            # record --kind find 落图后 findings.json 永远是 0 条。
            state_db.export(target)
            # v7.7.2 P1-1：confirmed find 自动闭合同 vulnclass 的 open goal；
            # 否则漏洞坐实了、目标账本仍是 0/13，can-close 永远过不去。
            try:
                # v8：Worker 写 confirmed 只代表“发现已记录”，不等于独立复核完成。
                # 目标必须等 Verifier confirm 后才能自动 met，避免 Worker 自证即关目标。
                goals_close = goals.try_close_by_finding(
                    target, graph_node, require_verification=True)
            except Exception:
                goals_close = {"closed": []}
            # v7.8.0：Leader 盯漏洞库、Planner 据此排下一步；只发摘要和 id。
            _title = str((graph_node or {}).get("payload", {}).get("title") or rid)
            _status = str((graph_node or {}).get("payload", {}).get("status") or gstate)
            for _to in ("Leader", "Planner"):
                _msg(target, "find", agent or source or "Worker", _to,
                     "%s [%s] %s" % (_title, _status, rid),
                     ref=rid, data={"graph_id": (graph_node or {}).get("id"),
                                    "status": _status,
                                    "goal": str((graph_node or {}).get("payload", {}).get("vulnclass") or "")})
            try:
                import events
                events.append(target, "finding_created",
                              {"id": rid, "title": _title[:160],
                               "status": _status,
                               "kind": kind,
                               "verdict": verdict or "",
                               "intent_id": intent_id or "",
                               "graph_id": (graph_node or {}).get("id") or ""},
                              actor=agent or source or "Worker", ref=rid)
            except Exception:
                pass
    except Exception:
        # P2-1：finding 落 state 后图/导出失败 -> 回滚本次新建 finding，避免半条记录。
        if created_finding:
            try:
                state_db.delete_finding(target, rid)
                state_db.export(target)
            except Exception:
                pass
        _journal_finish(jp, "failed")
        raise
    # v7.0 #1：payload 里带 HTTP 交换 -> 同步 traffic.jsonl + ledger + state。
    # D2：默认不再从 payload 顶层嗅 url/method/status 记账；必须显式
    # accounting="explicit" 才落账，避免一次动作被 record 第三次记账。
    traffic = None
    ex = _exchange_info(payload)
    if ex and str(payload.get("accounting") or "").lower() != "explicit":
        out_exchange_ignored = {"ignored": True, "url": ex["url"],
                                "method": ex["method"], "status": ex["status"],
                                "reason": "record 不再隐式记账；请用 record-exchange 或 accounting=explicit"}
    else:
        out_exchange_ignored = None
    if ex and out_exchange_ignored is None:
        sc = _scope_info(target, ex["url"])
        rec = {"ts": round(time.time(), 3), "ts_iso": _now(),
               "method": ex["method"], "url": ex["url"], "status": ex["status"],
               "bytes": ex["bytes"], "evidence": ex["evidence"],
               "via": "body.record", "note": "record:%s%s" % (
                   rid, (";" + ex["note"]) if ex["note"] else "")}
        if not sc["allowed"]:
            rec["scope_violation"] = True
            rec["note"] += ";scope_violation"
        _append_traffic(target, rec)
        traffic = {"appended": True, "url": ex["url"], "method": ex["method"],
                   "status": ex["status"], "bytes": ex["bytes"],
                   "scope_allowed": sc["allowed"]}
    _append(target, {"ts": _now(), "kind": kind, "id": rid, "path": storage,
                     "source": source, "data": payload})
    _journal_finish(jp, "done")
    out = {"schema": "body-record/v1", "ok": True,
           "kind": ("fact" if is_fact else kind), "id": rid,
           "path": storage, "storage": "state.db" if kind == "finding" else "file"}
    if is_fact:
        out["observation_only"] = True
    if kind == "finding":
        out["table"] = "findings"
        out["location"] = storage
    if deduped_into:
        out["deduped_into"] = deduped_into
        out["dedupe"] = "merged"
    if out_exchange_ignored:
        out["exchange_ignored"] = out_exchange_ignored
    if payload.get("pii"):
        out["pii"] = True
        out["pii_hits"] = payload.get("pii_hits") or []
    if payload.get("audit_downgraded"):
        out["downgraded"] = payload["audit_downgraded"]
    if graph_node:
        out["graph_id"] = graph_node["id"]
        out["graph_state"] = graph_node["state"]
    if goals_close.get("closed"):
        out["goals_closed"] = goals_close["closed"]
    if traffic:
        out["traffic"] = traffic
    if intent_node:
        out["intent"] = intent_node["id"]
    if related_intent_id:
        out["related_intent_id"] = related_intent_id
    jp.write_text(json.dumps({"schema": "record-journal/v1", "id": rid,
                              "kind": kind, "status": "done", "ts": _now()},
                             ensure_ascii=False) + "\n", encoding="utf-8")
    if kind not in ("finding", "find") or is_fact:
        try:
            import events
            events.append(target, "fact_recorded",
                          {"id": rid, "kind": kind,
                           "title": str((payload or {}).get("title")
                                        or (payload or {}).get("text")
                                        or (payload or {}).get("name") or "")[:160],
                           "intent_id": intent_id or ""},
                          actor=agent or source or "Worker", ref=rid)
        except Exception:
            pass
    return out


def record_exchange(target, method, url, status, bytes_=None, body=None,
                    evidence=None, note="", via="external", intent_id="",
                    agent="", finding="", verification=False,
                    role="", role_source="", request_headers=None,
                    response_headers=None):
    """v7.0 #2/#5：外脑发包后的标准记账通道。

    一行完成：traffic.jsonl append + probe-ledger append + state.traffic import。
    越界/超预算不隐藏：如实落账并打 flag，由 audit 抓出来。

    D1：同 method/url/evidence 已经落过账本时不重复落，只补 exchange 血缘。
    D3：--finding/--verification 让 Verifier 的复现包挂在目标 finding 上。
    """
    # v7.9.2 WP2：补账也不能绕过 STOP；否则 stop 后仍能“只补账”污染预算/报告。
    try:
        import campaign as campaign_mod
        cg = campaign_mod.guard(target)
        if not cg.get("ok"):
            raise ValueError("%s: %s" % (cg.get("code") or "CAMPAIGN_STOPPED",
                                         cg.get("reason") or "campaign 已停止"))
    except ValueError:
        raise
    except Exception:
        pass
    lg = legacy_gate.problem(target, action="record-exchange")
    if lg:
        raise ValueError("%s: %s" % (lg.get("code") or "LEGACY_NO_PROOF",
                                     lg.get("reason") or "旧任务没有进程证明"))
    if intent_id:
        graph.assert_owner(target, intent_id, agent)
    # v8.3.2 R2-7：补账也必须有身份，不能落成 unknown_role。
    # role 解析优先级：显式参数 > 从 agent 前缀推导 > 缺省 Body（并标注 role_source）。
    role_s = str(role or "").strip()
    agent_s = str(agent or "").strip()
    role_src = str(role_source or "").strip()
    if not role_s:
        if agent_s:
            try:
                import role_policy as _rp
                base = _rp.base_role(agent_s)
                if base in _rp.ROLES:
                    role_s, role_src = base, "agent_inferred"
            except Exception:
                pass
        if not role_s:
            role_s = "Body"
            role_src = role_src or "default_body"
    elif not role_src:
        role_src = "arg"
    if not agent_s:
        agent_s = role_s.lower() or "body"
    if not role_src:
        role_src = "arg"
    method = str(method or "").upper()
    url = str(url or "").strip()
    status_i = _int_or_none(status)
    if not method or not url or status_i is None:
        raise ValueError("record-exchange 需要 method/url/status")
    if body is not None and not isinstance(body, str):
        body = json.dumps(body, ensure_ascii=False)
    raw_body = body if isinstance(body, str) else ""
    # v8.3.3 R5 PV-4/PV-5：响应体 PII 扫描；响应体/请求头/响应头统一过脱敏。
    _pii_res = (pii_scan.scan_text(raw_body) if body is not None
                else {"pii": False, "hits": []})
    _pii_hit = bool(_pii_res.get("pii"))
    req_h = _sanitize_headers(request_headers or {})
    resp_h = _sanitize_headers(response_headers or {})
    size = _int_or_none(bytes_)
    if size is None:
        size = len(raw_body.encode("utf-8", "ignore"))
    rid = _rid("BX", {"method": method, "url": url, "status": status_i,
                      "ts": time.time_ns()})
    body_rel = ""
    headers_rel = ""
    meta_rel = ""
    if body is not None:
        # v7.7.3 + R5：先 resolve 再算相对；落盘前过 secretscan（脱敏证据面）。
        bp = (_target(target) / "evidence" / "exchanges" / ("%s.body" % rid)).resolve()
        bp.parent.mkdir(parents=True, exist_ok=True)
        evidence_store.write_text_file(bp, raw_body)
        body_rel = bp.relative_to(_target(target).resolve()).as_posix()
    if req_h or resp_h:
        hp = (_target(target) / "evidence" / "exchanges" /
              ("%s.headers.txt" % rid)).resolve()
        lines = []
        if req_h:
            lines.append("[request headers]")
            lines.extend("%s: %s" % (k, v) for k, v in req_h.items())
        if resp_h:
            lines.append("[response headers]")
            lines.extend("%s: %s" % (k, v) for k, v in resp_h.items())
        # 每个 header 值已在 _sanitize_headers 过过 secretscan/敏感头替换，
        # 这里直接落盘，避免 "[redacted]" 被二次扫描成 "[redacted:[redacted]]"。
        evidence_store.write_text_file(hp, "\n".join(lines) + "\n", sanitize=False)
        headers_rel = hp.relative_to(_target(target).resolve()).as_posix()
    # 每次交换都写一份带 producer + sha256 的 meta 证据（可校验、防替换/跨 target 复制）。
    try:
        mp = (_target(target) / "evidence" / "exchanges" /
              ("%s.meta.json" % rid)).resolve()
        evidence_store.write_json_file(
            mp, {"schema": "exchange-meta/v1", "id": rid, "method": method,
                 "url": url, "status": status_i, "bytes": size,
                 "request_headers": req_h, "response_headers": resp_h,
                 "body_file": body_rel, "headers_file": headers_rel,
                 "pii": _pii_hit, "pii_hits": _pii_res.get("hits") or []},
            target=target, intent_id=intent_id, role=role_s, agent=agent_s,
            ts=_now())
        meta_rel = mp.relative_to(_target(target).resolve()).as_posix()
    except Exception:
        meta_rel = ""
    ev = evidence or []
    if isinstance(ev, str):
        ev = [ev]
    # v8.3.1 M1：证据引用只能是 target 内相对路径；绝对路径/../ 越界直接拒绝，
    # 不能把 target 外文件记成可复现证据。
    norm_ev = []
    for item in ev:
        for part in str(item or "").split(","):
            if not str(part).strip():
                continue
            try:
                rel = target_paths.safe_rel(target, part)
            except ValueError as exc:
                raise ValueError(str(exc))
            if rel:
                norm_ev.append(rel)
    ev = sorted(set(norm_ev))
    sc = _scope_info(target, url)
    # P1-11：证据环境指纹。DNS 失败/TLS 失败都如实落盘，不阻断记账。
    try:
        import env_fingerprint
        env_fp = env_fingerprint.capture(url) if url else {}
    except Exception as exc:
        env_fp = {"schema": "env-fingerprint/v1", "error": str(exc)}
    dup = None
    over_budget = False
    # B0：dedup 检查与记账必须原子；否则两个子代理同 evidence 会双记。
    with ledger.exclusive(target, "exchange"):
        # D1：已有同一 evidence 的账本行 -> 不再重复记账（预算只算一次真实请求）。
        dup = _ledger_has_evidence(target, method, url, ev)
        # 2026-12-16：不再按全局 max_probes 判超预算；只检查该 intent 配额并打标。
        ib_before = ledger.intent_budget(target, intent_id) if intent_id else {}
        over_budget = bool(ib_before and int(ib_before.get("quota") or 0) > 0
                           and int(ib_before.get("used") or 0) >= int(ib_before.get("quota") or 0))
        via_actual = "body.verify-exchange" if verification else "body.record-exchange"
        rec = {"ts": round(time.time(), 3), "ts_iso": _now(),
               "method": method, "url": url, "status": status_i, "bytes": size,
               "evidence": ",".join(str(x) for x in ev),
               "via": via_actual,
               "role": role_s, "agent": agent_s, "role_source": role_src,
               "pii": _pii_hit,
               "note": "exchange:%s%s" % (rid, (";" + note) if note else ""),
               "env": env_fp}
        try:
            _m = json.loads(target_paths.manifest_path(target).read_text(encoding="utf-8"))
            _fork = str((_m or {}).get("fork_id") or "").strip()
            if _fork:
                rec["fork_id"] = _fork
        except Exception:
            _fork = ""
        if _pii_hit:
            rec["note"] += ";pii"
        if dup is not None:
            rec["dedup_of"] = dup.get("ts_iso") or dup.get("ts")
            rec["note"] += ";dedup:same-evidence"
        if finding:
            rec["finding"] = str(finding)
        if not sc["allowed"]:
            rec["scope_violation"] = True
            rec["note"] += ";scope_violation"
        if over_budget:
            # P2-8：预算检查在落账前判定；请求已经发生，不能隐藏，落账并标记，
            # 由 audit 判 BUDGET_EXCEEDED，CLI 返回非 0。
            rec["budget_exceeded"] = True
            rec["note"] += ";budget_exceeded"
        if dup is None:
            _append_traffic(target, rec)
        _append(target, {"ts": _now(), "kind": "exchange", "id": rid, "path": body_rel,
                         "source": via_actual,
                         "data": {"method": method, "url": url, "status": status_i,
                                  "bytes": size, "evidence": ev, "note": note,
                                  "intent": intent_id, "agent": agent_s,
                                  "role": role_s, "role_source": role_src,
                                  "finding": finding, "verification": bool(verification),
                                  "dedup_of": (dup.get("ts_iso") if dup else ""),
                                  "scope_allowed": sc["allowed"],
                                  "headers": headers_rel, "meta": meta_rel,
                                  "pii": _pii_hit, "pii_hits": _pii_res.get("hits") or [],
                                  "fork_id": _fork}})
    budget = ledger.budget(target)
    if intent_id:
        try:
            import events
            ib = ledger.intent_budget(target, intent_id)
            quota = int(ib.get("quota") or 0)
            used = int(ib.get("used") or 0) + int(ib.get("reserved") or 0)
            if quota > 0:
                b_used = int((ib_before or {}).get("used") or 0)
                b_q = int((ib_before or {}).get("quota") or 0) or quota
                before_ratio = float(b_used) / float(b_q) if b_q else 0.0
                after_ratio = float(used) / float(quota)
                for threshold in (0.7, 0.9):
                    if before_ratio < threshold <= after_ratio:
                        events.append(target, "budget_threshold",
                                      {"intent_id": intent_id, "threshold": threshold,
                                       "ratio": round(after_ratio, 3), "used": used,
                                       "quota": quota,
                                       "source": "record_exchange"},
                                      actor=agent_s or "Worker", ref=intent_id)
        except Exception:
            pass
    warnings = []
    if not sc["allowed"]:
        warnings.append("OUT_OF_SCOPE")
    if str(sc.get("reason") or "").startswith("scheme 不匹配"):
        warnings.append("SCHEME_MISMATCH")
    if over_budget:
        warnings.append("INTENT_BUDGET_EXCEEDED")
    # 补账只做记录与告警，不因预算失败丢掉已经发生的请求证据。
    return {"schema": "body-record-exchange/v1", "ok": True, "id": rid,
            "error": "",
            "path": body_rel, "method": method, "url": url, "status": status_i,
            "bytes": size, "scope_allowed": sc["allowed"],
            "endpoint": sc["endpoint"], "budget": budget,
            "dedup": dup is not None, "finding": finding or "",
            "verification": bool(verification),
            "role": role_s, "agent": agent_s, "role_source": role_src,
            "warnings": warnings, "intent": intent_id or "",
            "pii": _pii_hit, "pii_hits": _pii_res.get("hits") or [],
            "headers_path": headers_rel, "meta_path": meta_rel}


def import_exchanges(target, path, fmt="auto", response_path="", dry_run=False,
                     intent_id="", agent=""):
    """B6：把 curl/HAR/raw 流量导入账本；越界也落账并打 flag。"""
    import importer
    # v7.7.3：--import 的相对路径先按 target 根解析（文档里的用法是
    # `--target ./eng --import ex.curl`），target 里没有才退回 cwd。
    _p = Path(str(path))
    if not _p.is_absolute() and not _p.exists():
        _alt = Path(str(target)) / _p
        if _alt.exists():
            path = str(_alt)
    if response_path:
        _r = Path(str(response_path))
        if not _r.is_absolute() and not _r.exists():
            _ra = Path(str(target)) / _r
            if _ra.exists():
                response_path = str(_ra)
    fmt, rows = importer.parse_file(path, fmt=fmt, response_path=response_path)
    base = Path(str(path)).name
    out = []
    for idx, r in enumerate(rows):
        item = {"index": idx, "method": r["method"], "url": r["url"],
                "status": r["status"], "bytes": len(
                    (r.get("response_body") or "").encode("utf-8", "ignore"))}
        if dry_run:
            item["dry_run"] = True
            out.append(item)
            continue
        marker = "import://%s#%d" % (base, idx)
        try:
            res = record_exchange(
                target, r["method"], r["url"], r["status"],
                body=r.get("response_body") or "",
                evidence=[marker], note="import:%s#%d" % (base, idx),
                via="import", intent_id=intent_id, agent=agent,
                request_headers=(r.get("headers") or {}),
                response_headers=(r.get("response_headers") or {}))
        except ValueError as exc:
            raise ValueError("第 %d 条导入失败（%s %s）：%s"
                             % (idx + 1, r["method"], r["url"], exc))
        item.update({"id": res.get("id"), "dedup": res.get("dedup"),
                     "scope_allowed": res.get("scope_allowed"),
                     "pii": res.get("pii"),
                     "headers_path": res.get("headers_path") or "",
                     "meta_path": res.get("meta_path") or "",
                     "warnings": res.get("warnings") or []})
        out.append(item)
    return {"schema": "body-import/v1", "ok": True, "format": fmt,
            "parsed": len(rows), "dry_run": bool(dry_run),
            "imported": sum(1 for x in out if x.get("id") and not x.get("dedup")),
            "dedup": sum(1 for x in out if x.get("dedup")),
            "results": out}


def close_gap(target, gap_type, evidence, by="", url="", note=""):
    """v7.0 #3/#9：显式消解 gap；记录谁消的、依据什么。"""
    import gap_engine
    gtype = str(gap_type or "").strip()
    if gtype not in gap_engine.DERIVED_GAP_TYPES:
        raise ValueError("未知 gap_type: %s（允许 %s）" % (
            gtype, ",".join(gap_engine.DERIVED_GAP_TYPES)))
    if isinstance(evidence, str):
        evidence = [evidence]
    evidence = [str(x) for x in (evidence or []) if str(x).strip()]
    if not evidence:
        raise ValueError("close-gap 必须给 --evidence（消解依据），不能空口关 gap")
    if not str(by or "").strip():
        raise ValueError("close-gap 必须记录 --by（谁消的）")
    row = {"schema": "gap-closure/v1", "ts": _now(), "gap_type": gtype,
           "evidence": evidence, "by": str(by).strip(), "url": str(url or ""),
           "note": note or ""}
    p = _target(target) / "gaps-closed.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
    gaps = gap_engine.infer_gaps(target).get("gaps") or []
    return {"schema": "body-close-gap/v1", "ok": True, "gap_type": gtype,
            "by": row["by"], "evidence": evidence,
            "remaining": [{"gap_type": g.get("gap_type"),
                           "reason": g.get("reason")} for g in gaps]}


def _candidate_key(item):
    """取候选条目对外暴露的 id（surface/oracle 用 candidate_id，gap 退化到 gap_type）。"""
    c = item.get("c") or {}
    key = c.get("candidate_id") or c.get("id")
    if not key and item.get("type") == "gap":
        key = c.get("gap_type")
    return str(key or "")


def _candidate_by_id(target, candidate_id):
    """从 surface/gap/oracle 候选里按 candidate id 找到原始条目。"""
    cid = str(candidate_id or "").strip()
    if not cid:
        return None
    raw, _ = read_candidates(target, rotate=False)
    for item in raw:
        if _candidate_key(item) == cid:
            return item
    # v7.7.1 P0-1：真实候选里没有，再把轮换候选并进来找一次。
    # candidates 默认已不并轮换，但用户可能用 --rotation 拿到 ROT-* 的 id 再来派单；
    # 这条兜底保证"列表里出现过的 id 一定能派"，不会出现"候选存在但查不到"。
    # 归一成 surface 形状（带 action），让 _materialize_candidate_lead 走同一条路径。
    for c in rotation.candidates(target, limit=200):
        if str(c.get("candidate_id") or "") != cid:
            continue
        url = str(c.get("url") or "")
        method = str(c.get("method") or "GET").upper()
        return {"type": "surface",
                "c": {"candidate_id": cid, "id": cid, "url": url, "method": method,
                      "test_class": "rotation-%s" % (c.get("family") or "probe"),
                      "why": c.get("why") or "轮换候选（兜底）",
                      "action": {"kind": "http",
                                 "params": {"url": url, "method": method}}}}
    # v7.7.3：seed-*（冷启动根路径）也必须是可派单的 id，否则 candidates 里
    # 看得到、dispatch 时又说"候选不存在"。
    if cid.startswith("seed-"):
        try:
            scope = json.loads(target_paths.scope_path(target).read_text(encoding="utf-8"))
            scheme = scope.get("scheme") or "http"
            for host in scope.get("hosts") or []:
                if cid != "seed-%s" % str(host).replace(":", "_"):
                    continue
                url = "%s://%s/" % (scheme, host)
                return {"type": "surface",
                        "c": {"candidate_id": cid, "id": cid, "url": url,
                              "method": "GET", "test_class": "recon",
                              "why": "冷启动：根路径基线观察",
                              "action": {"kind": "http",
                                         "params": {"url": url, "method": "GET"}}}}
        except Exception:
            pass
    return None


def _materialize_candidate_lead(target, candidate_id, summary=""):
    """F4：把候选物化成 lead 锚点；同一 candidate 幂等复用。

    Planner 不能写 fact，但可以创建 lead。lead 是合法 intent 锚点，
    这样冷启动不需要先等 Worker 写 fact。
    """
    cid = str(candidate_id or "").strip()
    if not cid:
        raise ValueError("candidate_id 不能为空")
    # 检查与写入放在同一把 graph 锁内，避免两个 Planner 并发各建一条 lead。
    with ledger.exclusive(target, "graph"):
        for n in graph.load(target).values():
            if n.get("kind") == "lead" and (n.get("payload") or {}).get("candidate_id") == cid:
                return n
        item = _candidate_by_id(target, cid)
        if item is None:
            raise ValueError("candidate 不存在: %s（先跑 body candidates）" % cid)
        c = item.get("c") or {}
        typ = str(item.get("type") or "")
        if typ == "gap":
            action = c.get("action") or {}
            params = action.get("params") or {}
            url = params.get("url") or ""
            method = str(params.get("method") or "GET").upper()
            test_class = c.get("gap_type") or ""
            asset_ids = [str(x) for x in (c.get("asset_ids") or []) if str(x).strip()]
            why = c.get("claim") or c.get("gap_type") or "gap 驱动"
            priority = int(c.get("priority") or 0)
        elif typ == "surface":
            action = c.get("action") or c
            url = action.get("url") or c.get("url") or ""
            method = str(action.get("method") or "GET").upper()
            test_class = c.get("test_class") or "login_surface"
            asset_ids = [str(x) for x in (c.get("asset_ids") or []) if str(x).strip()]
            why = c.get("why") or "登录面基线探测"
            priority = int(c.get("priority") or 0)
        else:
            url = c.get("url") or ""
            method = "GET"
            test_class = c.get("test_class") or "oracle"
            asset_ids = [str(c.get("asset_id"))] if c.get("asset_id") else []
            why = "oracle:%s" % (c.get("test_id") or "")
            priority = int(round(float(c.get("priority") or 0) * 100))
        payload = {"text": summary or ("验证候选 %s" % cid), "source": "candidate",
                   "candidate_id": cid, "candidate_type": typ,
                   "test_class": test_class, "url": url, "method": method,
                   "why": why, "asset_ids": asset_ids}
        return graph.append_node(
            target, "lead", state="open", priority=priority, origin="planner",
            parent_ids=[], payload=payload, locked=True)


def intent_dispatch(target, summary, parent_ids=None, asset_ids=None,
                    priority=0, test_class="", origin="planner", skill_refs=None,
                    candidate_id="", cold_start=False, budget=0,
                    source="planner", origin_directive="", dedupe_key="",
                    goal_id="", why="", falsify="", depends_on=None, produces=None,
                    details="", directions=None, acceptance=""):
    candidate_id = str(candidate_id or "").strip()
    # v8.3.3 R3（PL-3）：漏传 --candidate-id 时从父 lead 的 payload 继承；
    # lead 由候选物化而来，继承后 intent 与候选一一对应，不再出现 91 intent vs 15 候选。
    if not candidate_id and parent_ids:
        for pid in parent_ids:
            try:
                pn = graph.get(target, str(pid))
            except Exception:
                pn = None
            if pn and pn.get("kind") == "lead":
                candidate_id = str((pn.get("payload") or {}).get("candidate_id") or "").strip()
                if candidate_id:
                    break
    goal_id = str(goal_id or "").strip()
    source = str(source or "planner").strip().lower()
    origin_directive = str(origin_directive or "").strip()
    dedupe_key = str(dedupe_key or "").strip()
    lead = None
    if candidate_id:
        # F4：先把候选物化成 lead，再以 lead 为锚点派 intent。
        lead = _materialize_candidate_lead(target, candidate_id, summary=summary)
        parent_ids = list(parent_ids or [])
        if lead["id"] not in parent_ids:
            parent_ids = parent_ids + [lead["id"]]
        asset_ids = list(asset_ids or []) + list((lead.get("payload") or {}).get("asset_ids") or [])
        if not test_class:
            test_class = (lead.get("payload") or {}).get("test_class") or ""
        if not summary:
            summary = "验证候选 %s" % candidate_id
    summary = str(summary or "").strip()
    if not summary:
        raise ValueError("intent dispatch 需要 --summary（或 --candidate-id）")
    # P1-6：防 MSYS/Git Bash 路径翻译污染落库字段（--directions 等）
    summary = _sanitize_cygwin_path(summary)
    details = _sanitize_cygwin_path(details)
    acceptance = _sanitize_cygwin_path(acceptance)
    # 2026-12-16 R9：预算是按 intent 分配、按预计发包次数给的配额；未指定时
    # 给足默认值（200），且单个 intent 起步价 100，禁止再用 8/10/15 这种一轮就烧完的配额。
    budget = int(budget or 0)
    if budget <= 0:
        budget = int(ledger.DEFAULT_INTENT_BUDGET)
    min_budget = int(getattr(ledger, "MIN_INTENT_BUDGET", 100) or 100)
    if budget < min_budget:
        raise ValueError(
            "INTENT_BUDGET_TOO_SMALL: 单 intent 配额起步 %d（收到 %d）。"
            "按预计发包次数给足：常规侦察 100–150，利用/验证 150–300，利用链 300+；"
            "整个渗透没有全局预算上限。" % (min_budget, budget))
    details = str(details or "").strip()
    directions = [_sanitize_cygwin_path(str(x).strip())
                  for x in (directions or []) if str(x).strip()]
    acceptance = str(acceptance or "").strip()
    # R9 结构化任务书闸门 → v8.4 按规划 §3.1/§3.3：details / acceptance 必填，
    # directions 改为 1–3 个参考假设/起点（不再是“必做 3 条清单”）。
    taskbook_missing = []
    if len(details) < 20:
        taskbook_missing.append("details(至少20字符：具体URL/端点/步骤/停止条件)")
    if len(directions) < 1 or len(directions) > 3:
        taskbook_missing.append("directions(1–3个参考假设/起点，收到%d个)" % len(directions))
    if len(acceptance) < 8:
        taskbook_missing.append("acceptance(产出证据与验收标准)")
    if taskbook_missing:
        raise ValueError(
            "INTENT_TASKBOOK_INCOMPLETE: 任务书必须完整，缺少或不足：%s。"
            "请用 --details-file 写多方向详细任务书，--directions 传 1–3 个参考假设，"
            "--acceptance 写清证据与验收标准。" % "；".join(taskbook_missing))
    # v8.0.2：方向字段。brief._worker 一直在读 why/falsify，但 dispatch 以前
    # 不写，手写派单时 Worker 拿到的是空串——只知道"做什么"，不知道"为什么现在"
    # 和"什么算证伪"。
    #   why     ：优先用显式参数，其次继承候选 lead 的 why；
    #   falsify ：不让模型自由编，按 test_class 从 catalog 的 ruled_out_signal 派生。
    why = str(why or "").strip()
    falsify = str(falsify or "").strip()
    if not why and lead:
        why = str((lead.get("payload") or {}).get("why") or "").strip()
    if not falsify and test_class:
        try:
            import oracles.registry as oracle_registry
            signals = sorted({str(t.get("ruled_out_signal") or "").strip()
                              for t in oracle_registry.entries_for_class(test_class)
                              if str(t.get("ruled_out_signal") or "").strip()})
            falsify = "；".join(signals)
        except Exception:
            falsify = ""
    # v8.0.3：证伪判据（falsify）是硬信号；只有 why、没有 test_class 时
    # catalog 派生不出来，不能因为 why 有值就静默放行。
    direction_gaps = [name for name, value in (("why", why), ("falsify", falsify))
                      if not value]
    direction_missing = not falsify
    depends_on = [str(x).strip() for x in (depends_on or []) if str(x).strip()]
    produces = [str(x).strip() for x in (produces or []) if str(x).strip()]
    if depends_on:
        import intent_dag
        intent_dag.validate_dependencies(target, depends_on)
    parent_ids = [str(x) for x in (parent_ids or []) if str(x).strip()]
    skill_refs = [str(x) for x in (skill_refs or []) if str(x).strip()]
    nodes = graph.load(target)
    # v7.8.1：同一 dedupe_key 的 open/running intent 不允许重复派；
    # 这是 campaign 持续运行时的防重复烧预算第一道闸。
    if dedupe_key:
        for n in nodes.values():
            if n.get("kind") != "intent":
                continue
            if n.get("state") not in ("open", "running"):
                continue
            if str((n.get("payload") or {}).get("dedupe_key") or "") == dedupe_key:
                raise ValueError(
                    "DUPLICATE_INTENT: dedupe_key 已存在（%s，owner=%s）" % (
                        n.get("id") or "-", n.get("owner") or "-"))
    missing = [p for p in parent_ids if p not in nodes]
    if missing:
        raise ValueError("parent_ids 不存在: %s" % ",".join(missing))
    # v7.9.6：goal 必须显式存在；绑定后 finding 才能自动闭合目标。
    if goal_id:
        gnodes = [n for n in nodes.values()
                  if n.get("kind") == "goal"
                  and str((n.get("payload") or {}).get("goal_id") or "") == goal_id]
        if not gnodes:
            known = {str(g.get("id") or "") for g in
                     (goals.load(target).get("goals") or [])}
            if goal_id not in known:
                raise ValueError("goal 不存在: %s" % goal_id)
            gnode = graph.append_node(
                target, "goal", state="open", origin=origin,
                payload={"goal_id": goal_id, "text": ""})
            goal_node_id = gnode["id"]
            nodes[goal_node_id] = gnode
        else:
            goal_node_id = gnodes[0]["id"]
        if goal_node_id not in parent_ids:
            parent_ids.append(goal_node_id)
    # B4 方向闸：意图必须有锚点（find/finding/lead），不允许凭空派活。
    # v7.7.1 P0-2：冷启动豁免——全新 target 上还没有任何 find，闸门若一刀切
    # 会把唯一合法的启动路径也堵死（Planner 直接卡死在第一步）。
    # 用显式 --cold-start 开关，payload 里打 cold_start / anchor_kind 标记，
    # 让 audit 能区分"有锚的意图"和"冷启动意图"，而不是悄悄放宽。
    anchors = [p for p in parent_ids
               if nodes[p].get("kind") in ("find", "finding", "lead")]
    anchor_kind = "node" if anchors else ""
    if not anchors:
        # v8.0.6 修复：已有 confirmed finding 时自动挂它作锚点。
        # 旧版必须人肉传 --parent-ids，忘了就报 NO_ANCHOR，实际每个 target 都有 finding。
        auto = [n for n in nodes.values()
                if n.get("kind") == "finding"
                and str(n.get("state") or "") in ("confirmed", "pending")]
        if auto:
            pick = auto[-1]
            if pick["id"] not in parent_ids:
                parent_ids.append(pick["id"])
            anchors = [pick["id"]]
            anchor_kind = "auto"
        elif not cold_start:
            raise ValueError(
                "NO_ANCHOR: intent dispatch 至少需要一个 find/finding/lead 父节点。"
                "冷启动（全新 target 还没有任何发现）请加 --cold-start；"
                "若已有候选，用 --candidate-id <id> 自动物化 lead 作锚点。")
        else:
            anchor_kind = "asset" if [x for x in (asset_ids or []) if str(x).strip()] else "scope"
    skill_briefs = []
    for sid in skill_refs:
        info = skill_broker.resolve(target, sid)
        skill_briefs.append({
            "id": sid, "title": info.get("title") or sid,
            "kind": info.get("kind"), "risk": info.get("risk") or "unspecified",
        })
    node = graph.append_node(
        target, "intent", state="open", priority=priority, origin=origin,
        parent_ids=parent_ids,
        payload={"summary": summary,
                 "asset_ids": [str(x) for x in (asset_ids or []) if str(x).strip()],
                 "test_class": test_class or "",
                 "candidate_id": candidate_id,
                 "skill_refs": skill_refs,
                 "anchor_kind": anchor_kind,
                 "source": source,
                 "origin_directive": origin_directive,
                 "dedupe_key": dedupe_key,
                 "goal_id": goal_id,
                 "why": why,
                 "falsify": falsify,
                 # 2026-12-16：详细意图结构（多方向、执行步骤、验收标准）
                 "details": details,
                 "directions": directions,
                 "acceptance": acceptance,
                 "depends_on": depends_on,
                 "produces": produces,
                 "direction_missing": direction_missing,
                 "direction_gaps": direction_gaps,
                 "created_by": str(origin or "planner"),
                 # 意图级预算配额（quota_probes）；probe 出口按此硬拦。
                 "quota_probes": budget,
                 "budget_history": [],
                 "cold_start": bool(cold_start and not anchors)})
    _msg(target, "intent", "Planner", "Worker",
         "新 intent: %s" % str(summary or "")[:160], ref=node.get("id"),
         data={"test_class": test_class, "priority": priority,
               "quota": node.get("payload", {}).get("quota_probes")})
    try:
        import events
        events.append(target, "intent_dispatched",
                      {"id": node.get("id"), "summary": str(summary or "")[:200],
                       "priority": priority, "goal_id": goal_id,
                       "quota": node.get("payload", {}).get("quota_probes"),
                       "test_class": test_class},
                      actor=str(origin or "planner"), ref=str(node.get("id") or ""))
    except Exception:
        pass
    _sync_intent_projection(target)
    return {"schema": "body-intent-dispatch/v1", "ok": True, "node": node,
            "candidate_id": candidate_id,
            "cold_start": bool(cold_start and not anchors),
            "anchor_kind": anchor_kind,
            "why": why, "falsify": falsify,
            "depends_on": depends_on, "produces": produces,
            "direction_missing": direction_missing,
            "direction_gaps": direction_gaps,
            "source": source,
            "origin_directive": origin_directive,
            "dedupe_key": dedupe_key,
            "lead": graph.brief(lead) if lead else None,
            "parents": [graph.brief(nodes[p]) for p in parent_ids],
            "skills": skill_briefs}


def intent_show(target, intent_id):
    """P1-2：只读查看单条 intent 详情与当前配额用量。"""
    iid = str(intent_id or "").strip()
    if not iid:
        raise ValueError("intent show 需要 --id")
    node = graph.get(target, iid)
    if not node or node.get("kind") != "intent":
        raise ValueError("intent 不存在: %s" % iid)
    pl = node.get("payload") or {}
    ib = ledger.intent_budget(target, iid)
    budget = {
        "quota": int(ib.get("quota") or 0),
        "used": int(ib.get("used_actual") or 0),
        "used_actual": int(ib.get("used_actual") or 0),
        "used_reported": int(ib.get("used_reported") or 0),
        "reserved": int(ib.get("reserved") or 0),
        "remaining": ib.get("remaining"),
        "actual_capture_missing": bool(ib.get("actual_capture_missing")),
        "reconcile_warning": str(ib.get("reconcile_warning") or ""),
    }
    return {
        "schema": "body-intent-show/v1", "ok": True,
        "id": node.get("id"), "state": node.get("state"),
        "owner": node.get("owner") or "",
        "summary": pl.get("summary") or "",
        "test_class": pl.get("test_class") or "",
        "goal_id": pl.get("goal_id") or "",
        "source": pl.get("source") or "",
        "budget": budget,
        "node": graph.public_node(node),
    }


def intent_list(target, state="", goal="", owner=""):
    """只读列出 intent。v8.3.0：角色自查入口，不写图、不占租约。"""
    state = str(state or "").strip().lower()
    goal = str(goal or "").strip()
    owner = str(owner or "").strip()
    nodes = graph.load(target)
    order = {"running": 0, "open": 1, "paused": 2, "blocked": 3,
             "exhausted": 4, "stopped": 5, "done": 6, "deleted": 7}
    rows = []
    for node in nodes.values():
        if node.get("kind") != "intent":
            continue
        payload = node.get("payload") or {}
        node_state = str(node.get("state") or "")
        if state and node_state != state:
            continue
        node_goal = str(payload.get("goal_id") or payload.get("goal") or "")
        if goal and node_goal != goal:
            continue
        if owner and str(node.get("owner") or "") != owner:
            continue
        ib = ledger.intent_budget(target, str(node.get("id") or ""))
        rows.append({
            "id": str(node.get("id") or ""),
            "state": node_state,
            "owner": str(node.get("owner") or ""),
            "goal": node_goal,
            "summary": str(payload.get("summary") or payload.get("title") or ""),
            "attempts": int(payload.get("attempts") or 0),
            "quota": int(ib.get("quota") or 0),
            "used": int(ib.get("used_actual") or 0),
            "used_actual": int(ib.get("used_actual") or 0),
            "used_reported": int(ib.get("used_reported") or 0),
            "reserved": int(ib.get("reserved") or 0),
            "remaining": ib.get("remaining"),
            "reconcile_warning": str(ib.get("reconcile_warning") or ""),
            "paused_reason": str(payload.get("paused_reason") or ""),
            "held": bool((payload.get("hold") or {}).get("active")
                         if isinstance(payload.get("hold"), dict) else payload.get("held")),
            "hold_reason": str((payload.get("hold") or {}).get("reason") or "")
            if isinstance(payload.get("hold"), dict) else "",
            "blocked_by_scope": str(payload.get("blocked_by_scope") or ""),
            "lease_until": str(payload.get("lease_until") or ""),
            "blocked_by": str(payload.get("blocked_by")
                               or payload.get("blocked_by_dependency") or ""),
        })
    rows.sort(key=lambda r: (order.get(r["state"], 9), r["id"]))
    return {"schema": "intent-list/v1", "ok": True, "count": len(rows),
            "filters": {"state": state, "goal": goal, "owner": owner},
            "intents": rows}


def intent_budget_adjust(target, intent_id, set_value=None, extend=None,
                         reason="", by="Planner", resume=False):
    """2026-12-16：动态调整单个 intent 的预算配额。

    - --set N：直接设为 N；--extend N：在当前配额上追加 N；
    - 必须带 --reason（审计留痕）；--resume 可在调整后把 paused 恢复为 open；
    - 这是 per-intent 配额，不动全渗透任何"总预算"。
    """
    iid = str(intent_id or "").strip()
    if not iid:
        raise ValueError("intent budget 需要 --id")
    reason = str(reason or "").strip()
    if not reason:
        raise ValueError("调整 intent 预算必须给 --reason（审计留痕）")
    by = str(by or "").strip() or "Planner"
    set_v = None if set_value in (None, "") else int(set_value)
    ext_v = None if extend in (None, "") else int(extend)
    if set_v is None and ext_v is None:
        raise ValueError("intent budget 需要 --set N 或 --extend N")
    min_budget = int(getattr(ledger, "MIN_INTENT_BUDGET", 100) or 100)
    if set_v is not None and set_v <= 0:
        raise ValueError("--set 必须 > 0")
    if ext_v is not None and ext_v <= 0:
        raise ValueError("--extend 必须 > 0")
    if set_v is not None and int(set_v) < min_budget:
        raise ValueError(
            "INTENT_BUDGET_TOO_SMALL: --set 不得低于 %d（收到 %d）；"
            "接近突破时请直接给足预算或 --extend。" % (min_budget, int(set_v)))
    node = graph.get(target, iid)
    if node is None or node.get("kind") != "intent":
        raise ValueError("intent 不存在: %s" % iid)
    pl = dict(node.get("payload") or {})
    old = int(pl.get("quota_probes") or pl.get("budget") or 0)
    new = int(set_v) if set_v is not None else old + int(ext_v or 0)
    if new <= 0:
        raise ValueError("调整后配额必须 > 0")
    if new < min_budget:
        raise ValueError(
            "INTENT_BUDGET_TOO_SMALL: 调整后配额 %d 低于单意图下限 %d；"
            "如需追加请至少补到 %d（当前 %d，可 --extend %d）。"
            % (new, min_budget, min_budget, old, max(1, min_budget - old)))
    hist = list(pl.get("budget_history") or [])
    hist.append({"ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
                 "by": by, "reason": reason,
                 "old": old, "new": new, "delta": new - old,
                 "action": "set" if set_v is not None else "extend"})
    merge = {"quota_probes": new, "budget": new, "budget_history": hist}
    state_now = str(node.get("state") or "")
    kwargs = {}
    reopened = bool(resume and state_now in ("paused", "blocked"))
    if reopened:
        kwargs["state"] = "open"
        kwargs["owner"] = ""
        merge.update({"resumed_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                      "resumed_by": by})
        if state_now == "blocked":
            merge.update({"blocked_by": "", "unblocked_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                          "unblocked_by": by})
    node2 = graph.update_node(target, iid, payload_merge=merge, **kwargs)
    unblocked_downstream = []
    if reopened and state_now == "blocked":
        try:
            import intent_dag
            unblocked_downstream = intent_dag.unblock_downstream(target, iid, by=by)
        except Exception:
            unblocked_downstream = []
    try:
        import state as state_mod
        state_mod.sync_intents(target)
    except Exception:
        pass
    try:
        _msg(target, "intent", by, "Worker",
             "预算调整 %s：%d → %d（+%d）%s" % (
                 iid, old, new, new - old, "，并恢复为 open" if reopened else ""),
             ref=iid, data={"old": old, "new": new, "reason": reason,
                            "resumed": reopened})
    except Exception:
        pass
    try:
        import events
        events.append(target, "budget_adjusted" if not reopened
                      else "intent_resumed",
                      {"id": iid, "old": old, "new": new,
                       "reason": reason, "by": by},
                      actor=by, ref=iid)
    except Exception:
        pass
    return {"schema": "body-intent-budget/v1", "ok": True, "intent_id": iid,
            "old_quota": old, "quota": new, "delta": new - old,
            "state": str(node2.get("state") or ""), "reason": reason,
            "by": by, "node": node2,
            "unblocked_downstream": unblocked_downstream}


def intent_pause(target, intent_id, reason="", by="Planner"):
    """暂停一个 intent：如果遥遥无期/低收益，先暂停而不是把它判死。"""
    iid = str(intent_id or "").strip()
    if not iid:
        raise ValueError("intent pause 需要 --id")
    node = graph.get(target, iid)
    if node is None or node.get("kind") != "intent":
        raise ValueError("intent 不存在: %s" % iid)
    st = str(node.get("state") or "")
    if st in ("done", "exhausted", "stopped", "deleted", "blocked"):
        raise ValueError("终态/blocked intent 不能 pause（当前 state=%s）" % st)
    if st == "paused":
        return {"schema": "body-intent-pause/v1", "ok": True, "intent_id": iid,
                "node": node, "already": True}
    ts = time.strftime("%Y-%m-%dT%H:%M:%S")
    node2 = graph.update_node(
        target, iid, state="paused", owner="",
        payload_merge={"paused_reason": str(reason or ""),
                       "paused_by": str(by or "Planner"),
                       "paused_at": ts,
                       "lease_until": "", "lease_ts": 0, "heartbeat_at": ""})
    try:
        import state as state_mod
        state_mod.sync_intents(target)
    except Exception:
        pass
    try:
        _msg(target, "intent", str(by or "Planner"), "Planner",
             "暂停 %s：%s" % (iid, str(reason or "低收益/遥遥无期")[:200]),
             ref=iid, data={"reason": str(reason or ""), "by": by})
    except Exception:
        pass
    try:
        import events
        events.append(target, "intent_paused",
                      {"id": iid, "reason": str(reason or "")[:300], "by": by},
                      actor=str(by or "Planner"), ref=iid)
    except Exception:
        pass
    return {"schema": "body-intent-pause/v1", "ok": True, "intent_id": iid,
            "node": node2, "reason": str(reason or ""), "by": str(by or "Planner")}


def intent_resume(target, intent_id, reason="", by="Planner", extend=0):
    """恢复 paused intent 为 open；可同时追加预算（接近突破时直接续命）。"""
    iid = str(intent_id or "").strip()
    if not iid:
        raise ValueError("intent resume 需要 --id")
    if int(extend or 0) > 0:
        return intent_budget_adjust(target, iid, extend=extend,
                                    reason=(str(reason or "").strip() or "恢复并追加预算"),
                                    by=by, resume=True)
    node = graph.get(target, iid)
    if node is None or node.get("kind") != "intent":
        raise ValueError("intent 不存在: %s" % iid)
    st = str(node.get("state") or "")
    if st not in ("paused", "blocked"):
        raise ValueError("intent resume 只能恢复 paused/blocked（当前 state=%s）" % st)
    ts = time.strftime("%Y-%m-%dT%H:%M:%S")
    merge = {"resumed_at": ts, "resumed_by": str(by or "Planner"),
             "resume_reason": str(reason or "")}
    if st == "blocked":
        merge.update({"blocked_by": "", "unblocked_at": ts,
                      "unblocked_by": str(by or "Planner")})
    node2 = graph.update_node(
        target, iid, state="open", owner="", payload_merge=merge)
    unblocked_downstream = []
    if st == "blocked":
        try:
            import intent_dag
            unblocked_downstream = intent_dag.unblock_downstream(target, iid, by=by)
        except Exception:
            unblocked_downstream = []
    try:
        import state as state_mod
        state_mod.sync_intents(target)
    except Exception:
        pass
    try:
        _msg(target, "intent", str(by or "Planner"), "Worker",
             "恢复 %s：%s" % (iid, str(reason or "")[:200]), ref=iid,
             data={"reason": str(reason or ""), "by": by})
    except Exception:
        pass
    return {"schema": "body-intent-resume/v1", "ok": True, "intent_id": iid,
            "node": node2, "reason": str(reason or ""), "by": str(by or "Planner"),
            "unblocked_downstream": unblocked_downstream}


def intent_hold(target, intent_id, reason="", by="Planner", ref="", release=False):
    """v8.4.2 P1-02：结构化持守（禁止领取）硬闸。

    directive 里的“持守/禁止领单”以前只是文本，Worker claim-next 仍会领走。
    现在写入 intent payload.hold，graph.claim_intent / claim-next 硬过滤；
    --release 解除。范围裁决阻塞可用 reason 同时写 blocked_by_scope。
    """
    iid = str(intent_id or "").strip()
    if not iid:
        raise ValueError("intent hold 需要 --id")
    node = graph.get(target, iid)
    if node is None or node.get("kind") != "intent":
        raise ValueError("intent 不存在: %s" % iid)
    st = str(node.get("state") or "")
    if st in ("done", "exhausted", "stopped", "deleted"):
        raise ValueError("终态 intent 不能 hold（当前 state=%s）" % st)
    by = str(by or "Planner").strip() or "Planner"
    reason = str(reason or "").strip()
    ts = time.strftime("%Y-%m-%dT%H:%M:%S")
    pl = dict(node.get("payload") or {})
    if release:
        old = dict(pl.get("hold") or {}) if isinstance(pl.get("hold"), dict) else {}
        new_hold = {"active": False, "reason": reason or old.get("reason") or "",
                    "by": by, "released_at": ts, "released_by": by}
        merge = {"hold": new_hold, "held": False, "blocked_by_scope": ""}
        event_type = "intent_resumed"
    else:
        if not reason:
            raise ValueError("intent hold 需要 --reason")
        new_hold = {"active": True, "reason": reason, "by": by,
                    "ref": str(ref or ""), "at": ts}
        merge = {"hold": new_hold, "held": True,
                 "blocked_by_scope": ("scope:%s" % str(ref or iid)) if "scope" in reason.lower() or "范围" in reason else ""}
        event_type = "intent_held"
    # 保持 state 不变（open 仍 open 但 claim 被硬拦；running 不能被抢）。
    node2 = graph.update_node(target, iid, payload_merge=merge)
    try:
        import state as state_mod
        state_mod.sync_intents(target)
    except Exception:
        pass
    try:
        _msg(target, "directive", by, "Worker",
             ("解除持守 %s：%s" if release else "持守 %s（禁止领取）：%s") % (iid, reason[:200]),
             ref=str(ref or iid), data={"intent_id": iid, "hold": not release, "reason": reason})
    except Exception:
        pass
    try:
        import events
        events.append(target, event_type,
                      {"id": iid, "hold": not release, "reason": reason[:300],
                       "by": by, "ref": str(ref or "")},
                      actor=by, ref=iid)
    except Exception:
        pass
    return {"schema": "body-intent-hold/v1", "ok": True, "intent_id": iid,
            "held": not release, "hold": new_hold, "node": node2}


def intent_claim(target, intent_id, agent, ttl=None):
    agent = str(agent or "").strip()
    if not agent:
        raise ValueError("intent claim 需要 --agent")
    # P1-17：依赖未满足不派单（不把 Worker 的租约占住空等）。
    import intent_dag
    dag = intent_dag.status(target, intent_id)
    if dag.get("ok") and not dag.get("satisfied"):
        raise ValueError("DEPENDENCY_NOT_MET: %s 依赖未满足（%s）"
                         % (intent_id, ",".join(dag.get("missing") or [])))
    # B0：claim 的检查与写入放在同一把 graph 锁内；并发的另一个 Worker 会拿到明确错误。
    # B2：带 TTL；过期 running 可被接管。
    # ttl=None → graph 默认 300s；显式 0 才是"不设租约"。
    node = graph.claim_intent(target, intent_id, agent, ttl=ttl)
    _sync_intent_projection(target)
    _msg(target, "intent", agent, "Planner", "%s 领走 %s" % (agent, intent_id),
         ref=intent_id, data={"agent": agent})
    try:
        import events
        payload = (node or {}).get("payload") or {}
        events.append(target, "intent_claimed",
                      {"id": intent_id, "agent": agent,
                       "attempt_id": payload.get("attempt_id") or "",
                       "fencing_epoch": payload.get("fencing_epoch") or 0,
                       "summary": payload.get("summary") or ""},
                      actor=agent, ref=intent_id)
    except Exception:
        pass
    return {"schema": "body-intent-claim/v1", "ok": True, "node": node}


def intent_assign(target, intent_id, planner, request_id="", worker_hint="", intent_scope=None):
    """Planner 单写者派单：原子占用 open intent 并生成 assignment_id/派单凭证（支持 intent_scope 子集收窄）。"""
    planner_s = str(planner or "").strip()
    if not planner_s:
        raise ValueError("intent assign 需要 planner")
    import intent_dag
    dag = intent_dag.status(target, intent_id)
    if dag.get("ok") and not dag.get("satisfied"):
        raise ValueError("DEPENDENCY_NOT_MET: %s 依赖未满足（%s）"
                         % (intent_id, ",".join(dag.get("missing") or [])))
    node = graph.assign_intent(target, intent_id, planner_s,
                               request_id=request_id, worker_hint=worker_hint,
                               intent_scope=intent_scope)
    _sync_intent_projection(target)
    payload = (node or {}).get("payload") or {}
    _msg(target, "intent", planner_s, "Planner", "%s 派发 %s（等待 Worker attach）"
         % (planner_s, intent_id), ref=intent_id,
         data={"planner": planner_s, "assignment_id": payload.get("assignment_id") or ""})
    try:
        import events
        events.append(target, "intent_assigned",
                      {"id": intent_id, "planner": planner_s,
                       "assignment_id": payload.get("assignment_id") or "",
                       "attempt_id": payload.get("attempt_id") or "",
                       "request_id": payload.get("request_id") or "",
                       "summary": payload.get("summary") or ""},
                      actor=planner_s, ref=intent_id)
    except Exception:
        pass
    return {"schema": "body-intent-assign/v1", "ok": True, "node": node}


def intent_attach(target, intent_id, assignment_id, agent):
    """Worker 启动后绑定 Planner 派单，替换占位 owner 并下发 fencing 凭据。"""
    agent_s = str(agent or "").strip()
    if not agent_s:
        raise ValueError("intent attach 需要 --agent")
    node = graph.attach_intent(target, intent_id, assignment_id, agent_s)
    _sync_intent_projection(target)
    payload = (node or {}).get("payload") or {}
    _msg(target, "intent", agent_s, "Planner", "%s 绑定派单 %s" % (agent_s, intent_id),
         ref=intent_id, data={"agent": agent_s, "assignment_id": assignment_id})
    try:
        import events
        events.append(target, "intent_attached",
                      {"id": intent_id, "agent": agent_s,
                       "assignment_id": assignment_id,
                       "attempt_id": payload.get("attempt_id") or "",
                       "fencing_epoch": payload.get("fencing_epoch") or 0},
                      actor=agent_s, ref=intent_id)
    except Exception:
        pass
    return {"schema": "body-intent-attach/v1", "ok": True, "node": node}


def intent_assignment_close(target, intent_id, mode="quarantined", assignment_id="",
                            reason="", actor=""):
    """显式关闭/隔离/requeue Planner 派单；不自动把失联单放回 open。

    graph.close_assignment 的状态机只允许从 quarantined/blocked 迁移到 open(requeue)；
    因此 running 态直接 requeue 时先关闭为 quarantined 再 requeue 到 open，保证两步迁移完整留痕。
    """
    mode_s = str(mode or "quarantined").strip().lower()
    actor_s = str(actor or "").strip() or "dsh-armament"
    if mode_s == "requeue":
        try:
            cur = (graph.load(target) or {}).get(str(intent_id)) or {}
        except Exception:
            cur = {}
        if str(cur.get("state") or "") == "running":
            graph.close_assignment(target, intent_id, mode="quarantined",
                                   assignment_id=assignment_id, reason=reason, actor=actor_s)
    node = graph.close_assignment(target, intent_id, mode=mode_s,
                                  assignment_id=assignment_id, reason=reason, actor=actor_s)
    _sync_intent_projection(target)
    payload = (node or {}).get("payload") or {}
    event_type = {"requeue": "intent_requeued", "open": "intent_released"}.get(mode_s, "intent_quarantined")
    try:
        import events
        events.append(target, event_type,
                      {"id": intent_id, "mode": mode_s,
                       "assignment_id": assignment_id,
                       "state": (node or {}).get("state") or "",
                       "reason": str(reason or "")[:300],
                       "actor": actor_s},
                      actor=actor_s, ref=intent_id)
    except Exception:
        pass
    return {"schema": "body-intent-assignment-close/v1", "ok": True, "node": node,
            "mode": mode_s, "assignment_id": assignment_id}


def intent_claim_next(target, agent, ttl=None, test_class="", timeout=0, poll=0.5,
                      on_poll=None):
    """v7.9.7：自动领取下一条 open intent。

    与 intent_claim 的区别：claim-next 会按优先级扫当前 open 列表，遇到
    “已被别人领走”就跳过并试下一条，不需要 Worker 自己 sleep/重试同一条。
    每条 claim 仍在 graph 锁内原子完成；这里只做“换一条再试”的编排。
    """
    agent = str(agent or "").strip()
    if not agent:
        raise ValueError("intent claim-next 需要 --agent")
    try:
        timeout = max(0, int(timeout or 0))
    except Exception:
        timeout = 0
    try:
        poll = max(0.1, float(poll or 0.5))
    except Exception:
        poll = 0.5
    want = str(test_class or "").strip()
    deadline = time.time() + timeout
    skipped = []
    _last_poll = 0.0
    while True:
        if callable(on_poll) and (time.time() - _last_poll) >= 15:
            _last_poll = time.time()
            try:
                on_poll()
            except Exception:
                pass
        rows = [n for n in graph.load(target).values()
                if n.get("kind") == "intent" and n.get("state") == "open"
                and not (n.get("payload") or {}).get("planner_assignment")]
        if want:
            rows = [n for n in rows
                    if str((n.get("payload") or {}).get("test_class") or "") == want]
        rows.sort(key=lambda n: (-int(n.get("priority") or 0),
                                 n.get("created_at") or "", n.get("id") or ""))
        for n in rows:
            nid = str(n.get("id") or "")
            try:
                out = intent_claim(target, nid, agent, ttl=ttl)
                out["schema"] = "body-intent-claim-next/v1"
                out["found"] = True
                out["skipped"] = skipped[-20:]
                return out
            except ValueError as exc:
                text = str(exc)
                if ("已被" in text or "不可 claim" in text
                        or "不存在" in text or "DEPENDENCY_NOT_MET" in text
                        or "INTENT_ON_HOLD" in text):
                    skipped.append({"id": nid, "error": text[:160]})
                    continue
                raise
        if time.time() >= deadline:
            try:
                import events
                events.append(target, "idle_worker",
                              {"agent": agent, "waiting": timeout > 0,
                               "timeout": timeout, "test_class": want},
                              actor=agent, ref="queue")
            except Exception:
                pass
            return {"schema": "body-intent-claim-next/v1", "ok": True,
                    "found": False, "waiting": timeout > 0,
                    "skipped": skipped[-20:], "timeout": timeout,
                    "message": "暂无 claimable intent；保持等待，不退出"}
        time.sleep(min(poll, max(0.1, deadline - time.time())))


def intent_wait(target, timeout=60, poll=1.0, test_class="", on_poll=None):
    """v7.8.1：Worker 空闲时不退出，长轮询等 open intent。

    不 claim，只报告“有活/暂时没活”；Worker 拿到结果后再自行 claim。
    """
    try:
        timeout = max(0, int(timeout or 0))
    except Exception:
        timeout = 0
    try:
        poll = max(0.1, float(poll or 1.0))
    except Exception:
        poll = 1.0
    want = str(test_class or "").strip()
    deadline = time.time() + timeout
    _last_poll = 0.0
    while True:
        if callable(on_poll) and (time.time() - _last_poll) >= 15:
            _last_poll = time.time()
            try:
                on_poll()
            except Exception:
                pass
        rows = [n for n in graph.load(target).values()
                if n.get("kind") == "intent" and n.get("state") == "open"
                and not (n.get("payload") or {}).get("planner_assignment")]
        if want:
            rows = [n for n in rows
                    if str((n.get("payload") or {}).get("test_class") or "") == want]
        if rows:
            node = sorted(rows, key=lambda n: (-int(n.get("priority") or 0),
                                               n.get("created_at") or "",
                                               n.get("id") or ""))[0]
            return {"schema": "body-intent-wait/v1", "ok": True,
                    "found": True, "waiting": False, "node": node,
                    "timeout": timeout}
        if time.time() >= deadline:
            return {"schema": "body-intent-wait/v1", "ok": True,
                    "found": False, "waiting": True, "timeout": timeout,
                    "message": "暂无 open intent；Worker 保持等待，不退出"}
        time.sleep(min(poll, max(0.1, deadline - time.time())))


def intent_heartbeat(target, intent_id, agent, ttl=None):
    agent = str(agent or "").strip()
    if not agent:
        raise ValueError("intent heartbeat 需要 --agent")
    node = graph.heartbeat_intent(target, intent_id, agent, ttl=ttl)
    _sync_intent_projection(target)
    return {"schema": "body-intent-heartbeat/v1", "ok": True, "node": node}


def intent_release(target, intent_id, agent, force=False, reason="", role=""):
    agent = str(agent or "").strip()
    if not agent:
        raise ValueError("intent release 需要 --agent")
    if force and not str(reason or "").strip():
        raise ValueError("force release 必须给 --reason（留痕，禁止静默改账）")
    # v8.3.0：Planner 可以回收被误判 blocked 的 intent，但不能抢 Worker 正在跑的活。
    if force and str(role or "").strip().lower().startswith("planner"):
        node = graph.load(target).get(str(intent_id or ""))
        if node is None:
            raise ValueError("intent 不存在: %s" % intent_id)
        if str(node.get("state") or "") != "blocked":
            raise ValueError(
                "INTENT_RUNNING_RELEASE_FORBIDDEN: Planner 只能 force release "
                "blocked intent（当前 state=%s，owner=%s）"
                % (node.get("state") or "-", node.get("owner") or "-"))
    node = graph.release_intent(target, intent_id, agent, force=force)
    _sync_intent_projection(target)
    if force:
        _msg(target, "status", agent, "Leader",
             "FORCE_RELEASE %s: %s" % (intent_id, str(reason)[:300]),
             ref=intent_id, data={"agent": agent, "reason": str(reason)[:500]})
    return {"schema": "body-intent-release/v1", "ok": True, "node": node,
            "force": bool(force), "reason": str(reason or "")}


def intent_reap(target, intent_id="", max_attempts=3, force=False, reason="",
                by="Leader", role="Leader"):
    """v8.4.1 P0-4：Leader 可直接执行的僵尸 running intent 回收（带租约判断与审计）。

    - 默认只回收租约已过期或无租约的 running intent；
    - --id 精确回收一条；不传 --id 扫全部；
    - --force 仅 Leader 可用且必须给 --reason，用于租约仍挂着但 owner 已卡死的 intent；
    - 每次回收写 intent_released 事件并给 Planner 发 status 留痕。
    """
    role_l = str(role or "Leader").strip().lower()
    if role_l.startswith(("worker", "verifier")):
        raise ValueError("intent reap 只能由 Leader/Planner 执行")
    if force and not str(reason or "").strip():
        raise ValueError("intent reap --force 必须给 --reason（留痕，禁止静默改账）")
    if force and not role_l.startswith("leader"):
        raise ValueError("只有 Leader 可以 --force 回收未过期租约的 intent")
    iid = str(intent_id or "").strip()
    reclaimed, exhausted, skipped_live = [], [], []
    try:
        import events as events_mod
        import msg as msg_mod
    except Exception:  # pragma: no cover
        events_mod, msg_mod = None, None
    if iid:
        res = graph.reclaim_intent(target, iid, max_attempts=max_attempts, force=bool(force))
        if res.get("exhausted"):
            exhausted.append(res)
        else:
            reclaimed.append(res)
        db_only = []
    elif force:
        nodes = graph.load(target)
        db_only = []
        for n in list(nodes.values()):
            if n.get("kind") != "intent" or n.get("state") != "running":
                continue
            nid = str(n.get("id") or "")
            try:
                res = graph.reclaim_intent(target, nid, max_attempts=max_attempts, force=True)
            except Exception:
                continue
            if res.get("exhausted"):
                exhausted.append(res)
            else:
                reclaimed.append(res)
    else:
        out = graph.reclaim_orphans(target, max_attempts=max_attempts,
                                    skip_owners=_live_worker_agents(target)) or {}
        reclaimed = list(out.get("reclaimed") or [])
        exhausted = list(out.get("exhausted") or [])
        db_only = list(out.get("db_only") or [])
        skipped_live = list(out.get("skipped_live") or [])
    if events_mod is not None:
        for item in reclaimed:
            events_mod.append(target, "intent_released",
                              {"reason": "intent_reap", "owner": item.get("owner") or "",
                               "attempts": item.get("attempts") or 0,
                               "state": "open", "forced": bool(force),
                               "by": str(by or "Leader")},
                              actor=str(by or "Leader"), ref=str(item.get("id") or ""))
        for item in exhausted:
            events_mod.append(target, "intent_released",
                              {"reason": "intent_reap_exhausted",
                               "owner": item.get("owner") or "",
                               "attempts": item.get("attempts") or 0,
                               "state": "exhausted", "forced": bool(force),
                               "by": str(by or "Leader")},
                              actor=str(by or "Leader"), ref=str(item.get("id") or ""))
    if msg_mod is not None and (reclaimed or exhausted):
        try:
            msg_mod.append(
                target, "status", str(by or "Leader"), "Planner",
                ("REAP: 回收 %d 条（open）；%d 条耗尽（exhausted）；force=%s；%s"
                 % (len(reclaimed), len(exhausted), bool(force),
                    str(reason or "租约过期/无租约")[:200])),
                ref="intent-reap",
                data={"reclaimed": [x.get("id") for x in reclaimed],
                      "exhausted": [x.get("id") for x in exhausted],
                      "forced": bool(force)})
        except Exception:
            pass
    _sync_intent_projection(target)
    return {"schema": "body-intent-reap/v1", "ok": True,
            "reclaimed": reclaimed, "exhausted": exhausted,
            "skipped_live": skipped_live,
            "db_only": db_only, "forced": bool(force),
            "reason": str(reason or "")}


def _evidence_ok(target, ev):
    """R5 PV-6：路径安全 + 存在 + JSON 证据 producer/target/sha256 校验。"""
    return evidence_store.verify_evidence(target, ev)


_UNREACHABLE_STATUS = (502, 503, 504, 520, 521, 522, 523, 524)


def ruled_out_strength(target, intent_id):
    """v8.1.3 P1-12：ruled_out 的强度分级。

    - untested：该 intent 没有任何有效观测（全 503/连接失败/0 条）→ 不许排除
    - weak：有观测但不足（<10 条或关键变体 <3）→ 可以记录，但不能据此收口
    - strong：>=10 条有效观测且覆盖 >=3 个不同 (method, path) → 可支撑收口

    只认本 intent 的账本行；channel/evidence_fetch 不计（前者没打到，
    后者是事后抓证，不是排除依据）。
    """
    rows = ledger.read(target)
    n = 0
    variants = set()
    for r in rows:
        if str(r.get("intent_id") or "") != str(intent_id or ""):
            continue
        if str(r.get("class") or "") in ("channel", "evidence_fetch"):
            continue
        try:
            st = int(r.get("status") or 0)
        except Exception:
            st = 0
        if st == 0 or st in _UNREACHABLE_STATUS:
            continue
        n += 1
        try:
            variants.add((str(r.get("method") or "GET").upper(),
                          urlsplit(str(r.get("url") or "")).path or "/"))
        except Exception:
            pass
    if n == 0:
        strength = "untested"
    elif n >= 10 and len(variants) >= 3:
        strength = "strong"
    else:
        strength = "weak"
    return {"strength": strength, "observations": n,
            "variants": len(variants)}


def _idle_after_finish(target, agent, state, verdict):
    """v8.3.2 R2-6（ST-9）：finish 无 finding 自动记一轮空转；confirmed 清零。

    旧版 idle 只有手工 `body.py idle bump`，真实运行里没人调，空转计数恒 0。
    """
    try:
        import roles_runtime as _rr
        if str(state or "") == "done" and str(verdict or "").strip() == "confirmed":
            return _rr.reset_idle(target, role="Worker", agent=agent,
                                  reason="intent finish confirmed")
        return _rr.bump_idle(target, role="Worker", agent=agent,
                             note="finish:%s verdict=%s" % (state or "", verdict or "-"))
    except Exception as exc:              # noqa: BLE001
        return {"error": str(exc)}


def _finish_host_sync(target):
    """Worker 收口后立刻投影 intent 并刷新 campaign 状态，避免 host tick 停滞后队列空洞没人补。"""
    _sync_intent_projection(target)
    try:
        import campaign
        if not campaign.load(target):
            return {}
        res = campaign.tick(target) or {}
        return {"campaign_status": res.get("status") or "",
                "campaign_actions": [a.get("type") for a in (res.get("actions") or [])]}
    except Exception:
        return {}


COVERAGE_UNAVAILABLE_REASON = "A2 覆盖账尚未落地，coverage_refs 暂不可用（不造假返回）"


def _finish_evidence_summary(target, intent_id):
    """B3：服务端按 producer.intent_id 汇总 evidence/body|finds|facts 与图 finding 节点。"""
    iid = str(intent_id or "").strip()
    counts = {"body": 0, "finds": 0, "facts": 0}
    titles = []
    base = _target(target) / "evidence"
    for sub in ("body", "finds", "facts"):
        d = base / sub
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.json")):
            try:
                obj = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                continue
            prod = obj.get("producer") if isinstance(obj, dict) else {}
            if not isinstance(prod, dict) or str(prod.get("intent_id") or "") != iid:
                continue
            counts[sub] += 1
            data = obj.get("data") if isinstance(obj.get("data"), dict) else {}
            t = str(data.get("title") or data.get("summary") or obj.get("id") or p.stem)
            titles.append("%s(%s)" % (t[:80], sub))
    finding_rows = []
    lead_rows = []
    try:
        nodes = graph.load(target)
    except Exception:
        nodes = {}
    for n in nodes.values():
        if n.get("kind") not in ("find", "finding", "lead"):
            continue
        pl = n.get("payload") or {}
        belongs = (str(n.get("from_intent") or "") == iid
                   or str(pl.get("intent_id") or "") == iid
                   or str(pl.get("related_intent_id") or "") == iid
                   or iid in [str(x) for x in (pl.get("related_intent_ids") or [])])
        if not belongs:
            continue
        if n.get("kind") == "lead":
            lead_rows.append(str(pl.get("text") or n.get("id") or "")[:80])
        else:
            fid = str(pl.get("finding_id") or pl.get("find_id") or n.get("id") or "")
            finding_rows.append("%s[%s#%s]" % (
                str(pl.get("title") or pl.get("summary") or "finding")[:80],
                str(n.get("state") or pl.get("status") or ""), fid))
    parts = ["自动摘要：归属意图 %s 的证据文件 body=%d/finds=%d/facts=%d"
             % (iid or "-", counts["body"], counts["finds"], counts["facts"])]
    if finding_rows:
        parts.append("发现/图节点 %d 条：%s" % (
            len(finding_rows), "；".join(finding_rows[:8])
            + ("；等" if len(finding_rows) > 8 else "")))
    else:
        parts.append("发现/图节点 0 条")
    if lead_rows:
        parts.append("线索 %d 条：%s" % (
            len(lead_rows), "；".join(lead_rows[:5])
            + ("；等" if len(lead_rows) > 5 else "")))
    if titles:
        extra = [t for t in titles if t not in " ".join(finding_rows)]
        if extra:
            parts.append("证据标题：%s%s" % (
                "；".join(extra[:8]), "；等" if len(extra) > 8 else ""))
    return "；".join(parts)


def _coverage_refs_requested(value):
    if isinstance(value, (list, tuple)):
        raw = value
    else:
        raw = str(value or "").replace(",", "\n").replace("，", "\n").splitlines()
    out = []
    for item in raw:
        s = str(item or "").strip()
        if s and s not in out:
            out.append(s[:300])
    return out[:50]


def intent_finish(target, intent_id, state, reason="", agent="", verdict="",
                  evidence=None, tried=None, remaining="", blocked_by="",
                  summary="", coverage_refs=None):
    state = str(state or "").strip()
    if state not in ("done", "exhausted", "blocked", "stopped"):
        raise ValueError("intent finish 只允许 done/exhausted/blocked/stopped")
    node = graph.get(target, intent_id)
    if node is None or node.get("kind") != "intent":
        raise ValueError("intent 不存在: %s" % intent_id)
    if str(node.get("owner") or "") != str(agent or "").strip():
        raise ValueError("只有 claim 该 intent 的 agent 才能 finish：owner=%s agent=%s" % (
            node.get("owner") or "-", agent or "-"))
    evidence = [str(x) for x in (evidence or []) if str(x).strip()]
    tried = [str(x) for x in (tried or []) if str(x).strip()]
    assignment_cleanup = graph.finish_assignment_cleanup(node)
    verdict_s = str(verdict or "").strip()
    ro_stats = None
    if verdict_s == "ruled_out":
        ro_stats = ruled_out_strength(target, intent_id)
        if ro_stats["strength"] == "untested":
            raise ValueError(
                "ruled_out 被拒：该 intent 没有有效观测（全 503/连接失败或 0 条），"
                "不能把'没打到'当成'不存在'；先补探针或改 open_proof_gap")
    # B3：结构化收尾；Worker 未给 summary 时由服务端扫证据/图节点生成 fallback 摘要。
    _summary_text = str(summary or "").strip()
    if _summary_text:
        finish_summary = _summary_text[:4000]
        finish_summary_source = "worker"
    else:
        finish_summary = _finish_evidence_summary(target, intent_id)
        finish_summary_source = "auto"
    _cov_req = _coverage_refs_requested(coverage_refs)
    finish_meta = {
        "finish_summary": finish_summary,
        "finish_summary_source": finish_summary_source,
        "coverage_refs": [],
        "coverage_refs_requested": _cov_req,
        "coverage_unavailable": COVERAGE_UNAVAILABLE_REASON,
    }
    # B4 三态收口：done 必须有证据 + 结论；exhausted 必须写试过/剩余；blocked 必须有因有阻。
    if state == "done":
        if not evidence:
            raise ValueError("done 必须给 --evidence（存在的证据路径）")
        missing = [e for e in evidence if not _evidence_ok(target, e)]
        if missing:
            raise ValueError("evidence 不存在: %s" % ",".join(missing))
        if not str(verdict or "").strip():
            raise ValueError("done 必须给 --verdict（confirmed/ruled_out/open_proof_gap）")
        # v8.1.1 P3：ruled_out 是"排除"结论，证据必须真的属于这个 intent；
        # 拿一堆没归属的探针去支撑 ruled_out，等于用别人的数据给自己背书。
        if str(verdict or "").strip() == "ruled_out":
            rows = ledger.read(target)
            by_ev = {}
            for r in rows:
                ev = str(r.get("evidence") or "").replace("\\", "/")
                if ev:
                    by_ev[ev] = r
            bad = []
            for e in evidence:
                key = str(e).replace("\\", "/")
                r = by_ev.get(key)
                if not r:
                    continue                     # 人工取证文件不在账本，另行审计
                rid = str(r.get("intent_id") or "").strip()
                if rid != intent_id:
                    bad.append("%s(intent=%s)" % (e, rid or "-"))
            if bad:
                raise ValueError("证据不属于该 intent: %s；ruled_out 只能用本 intent 的探针"
                                 % ",".join(bad))
        reason = reason or "done:%s" % verdict
        if str(verdict or "").strip() == "ruled_out":
            stats = ro_stats or ruled_out_strength(target, intent_id)
            node = graph.update_node(
                target, intent_id, state=state,
                payload_merge={**assignment_cleanup,
                               "finish_reason": reason or "",
                               "verdict": verdict or "",
                               "tried": tried,
                               "remaining": str(remaining or ""),
                               "blocked_by": str(blocked_by or ""),
                               "ruled_out_strength": stats["strength"],
                               "ruled_out_observations": stats["observations"],
                               "ruled_out_variants": stats["variants"],
                               **finish_meta},
                evidence_add=evidence, origin=agent, completed=True,
                expect_owner=agent)
            _msg(target, "intent", agent, "Planner",
                 "%s 完成 %s：%s %s(%s)" % (agent, intent_id, state, verdict,
                                            stats["strength"]),
                 ref=intent_id, data={"state": state, "verdict": verdict or "",
                                      "tried": tried,
                                      "ruled_out": stats})
            try:
                import events
                q = _queue_facts_snapshot(target)
                events.append(target, "intent_finished",
                              {"id": intent_id, "agent": agent, "state": state,
                               "verdict": verdict or "",
                               "reason": str(reason or "")[:300],
                               "queue_low": q.get("queue_low"),
                               "queue": q,
                               "summary": str((node.get("payload") or {}).get("summary") or "")[:200]},
                              actor=agent, ref=intent_id)
                _emit_queue_low(target, "intent_finished", agent, q)
            except Exception:
                pass
            return dict({"schema": "body-intent-finish/v1", "ok": True, "node": node,
                         "ruled_out": stats,
                         "finish_summary": finish_summary,
                         "finish_summary_source": finish_summary_source,
                         "coverage_refs": [], "coverage_refs_requested": _cov_req,
                         "coverage_unavailable": COVERAGE_UNAVAILABLE_REASON,
                         "idle": _idle_after_finish(target, agent, state, verdict)},
                        **_finish_host_sync(target))
    elif state == "exhausted":
        if len(tried) < 2 and not str(remaining or "").strip():
            raise ValueError("exhausted 必须给 --tried（至少 2 条）或 --remaining")
    elif state == "blocked":
        if not str(reason or "").strip() or not str(blocked_by or "").strip():
            raise ValueError("blocked 必须给 --reason 和 --blocked-by")
    node = graph.update_node(target, intent_id, state=state,
                             payload_merge=dict({**assignment_cleanup,
                                 "finish_reason": reason or "",
                                 "verdict": verdict or "",
                                 "tried": tried,
                                 "remaining": str(remaining or ""),
                                 "blocked_by": str(blocked_by or ""),
                             }, **finish_meta, **({"ruled_out_strength": ro_stats["strength"],
                                    "ruled_out_observations": ro_stats["observations"],
                                    "ruled_out_variants": ro_stats["variants"]}
                                   if ro_stats else {})),
                             evidence_add=evidence, origin=agent, completed=True,
                             expect_owner=agent)
    blocked_downstream = []
    if state in ("blocked", "exhausted", "stopped"):
        import intent_dag
        blocked_downstream = intent_dag.block_downstream(target, intent_id)
    _msg(target, "intent", agent, "Planner",
         "%s 完成 %s：%s %s" % (agent, intent_id, state, verdict or ""),
         ref=intent_id, data={"state": state, "verdict": verdict or "",
                              "tried": tried,
                              "blocked_downstream": blocked_downstream})
    try:
        import events
        q = _queue_facts_snapshot(target)
        events.append(target, "intent_finished",
                      {"id": intent_id, "agent": agent, "state": state,
                       "verdict": verdict or "",
                       "reason": str(reason or "")[:300],
                       "blocked_downstream": blocked_downstream,
                       "queue_low": q.get("queue_low"),
                       "queue": q,
                       "summary": str((node.get("payload") or {}).get("summary") or "")[:200]},
                      actor=agent, ref=intent_id)
        _emit_queue_low(target, "intent_finished", agent, q)
    except Exception:
        pass
    return dict({"schema": "body-intent-finish/v1", "ok": True, "node": node,
                 "blocked_downstream": blocked_downstream,
                 "finish_summary": finish_summary,
                 "finish_summary_source": finish_summary_source,
                 "coverage_refs": [], "coverage_refs_requested": _cov_req,
                 "coverage_unavailable": COVERAGE_UNAVAILABLE_REASON,
                 "idle": _idle_after_finish(target, agent, state, verdict)},
                **({"ruled_out": ro_stats} if ro_stats else {}),
                **_finish_host_sync(target))


def lead_add(target, text, source="evidence", parent_ids=None, asset_ids=None,
             priority=0, origin="worker", note=""):
    """落一条线索：看到但还没挖的东西，必须落盘。"""
    text = str(text or "").strip()
    source = str(source or "evidence").strip().lower()
    if not text:
        raise ValueError("lead add 需要 --text")
    if source not in ("evidence", "fact", "finding", "action"):
        raise ValueError("lead source 只能是 evidence/fact/finding/action")
    parent_ids = [str(x) for x in (parent_ids or []) if str(x).strip()]
    nodes = graph.load(target)
    missing = [p for p in parent_ids if p not in nodes]
    if missing:
        raise ValueError("parent_ids 不存在: %s" % ",".join(missing))
    # 去重：同文本 + 同 source 的 open lead 只留一条。
    for n in nodes.values():
        if n.get("kind") == "lead" and n.get("state") == "open" \
                and (n.get("payload") or {}).get("text") == text \
                and (n.get("payload") or {}).get("source") == source:
            return {"schema": "body-lead-add/v1", "ok": True, "dedup": True, "node": n}
    node = graph.append_node(
        target, "lead", state="open", priority=priority, origin=origin,
        parent_ids=parent_ids,
        payload={"text": text, "source": source, "note": note or "",
                 "asset_ids": [str(x) for x in (asset_ids or []) if str(x).strip()]})
    try:
        import events
        events.append(target, "lead_created",
                      {"id": node.get("id"), "text": text[:200],
                       "source": source, "priority": priority},
                      actor=str(origin or "worker"), ref=str(node.get("id") or ""))
    except Exception:
        pass
    return {"schema": "body-lead-add/v1", "ok": True, "dedup": False, "node": node}


def lead_list(target, state="open", limit=200):
    want = str(state or "").strip().lower()
    rows = [n for n in graph.load(target).values() if n.get("kind") == "lead"
            and (not want or n.get("state") == want)]
    rows.sort(key=lambda n: (-int(n.get("priority") or 0), n.get("created_at") or ""))
    return {"schema": "body-lead-list/v1", "count": len(rows), "leads": rows[:limit]}


def lead_consume(target, lead_id, intent_id=""):
    node = graph.get(target, lead_id)
    if node is None or node.get("kind") != "lead":
        raise ValueError("lead 不存在: %s" % lead_id)
    if node.get("state") != "open":
        raise ValueError("lead 状态 %s 不可消费" % node.get("state"))
    if intent_id:
        inode = graph.get(target, intent_id)
        if inode is None or inode.get("kind") != "intent":
            raise ValueError("intent 不存在: %s" % intent_id)
    node = graph.update_node(target, lead_id, state="consumed",
                             payload_merge={"consumed_by": str(intent_id or "")},
                             origin="planner", completed=True)
    return {"schema": "body-lead-consume/v1", "ok": True, "node": node}


def lead_drop(target, lead_id, reason=""):
    reason = str(reason or "").strip()
    if not reason:
        raise ValueError("lead drop 需要 --reason")
    node = graph.get(target, lead_id)
    if node is None or node.get("kind") != "lead":
        raise ValueError("lead 不存在: %s" % lead_id)
    node = graph.update_node(target, lead_id, state="dropped",
                             payload_merge={"drop_reason": reason},
                             origin="planner", completed=True)
    return {"schema": "body-lead-drop/v1", "ok": True, "node": node}


def chain_add(target, title, goal_id="", steps=None, origin="planner"):
    title = str(title or "").strip()
    if not title:
        raise ValueError("chain add 需要 --title")
    steps = [str(s).strip() for s in (steps or []) if str(s).strip()]
    if not steps:
        raise ValueError("chain add 需要 --steps（a|b|c）")
    parent_ids = []
    if goal_id:
        for n in graph.load(target).values():
            if n.get("kind") == "goal" and (n.get("payload") or {}).get("goal_id") == goal_id:
                parent_ids = [n.get("id")]
                break
    node = graph.append_node(
        target, "chain", state="open", origin=origin, parent_ids=parent_ids,
        payload={"title": title, "goal_id": str(goal_id or ""),
                 "steps": [{"text": s, "status": "pending"} for s in steps],
                 "current_step": 0})
    return {"schema": "body-chain-add/v1", "ok": True, "node": node}


def chain_list(target, state=""):
    want = str(state or "").strip().lower()
    rows = [n for n in graph.load(target).values() if n.get("kind") == "chain"
            and (not want or n.get("state") == want)]
    rows.sort(key=lambda n: n.get("created_at") or "")
    return {"schema": "body-chain-list/v1", "count": len(rows), "chains": rows}


def chain_step(target, chain_id, done=False, index=None):
    """看当前步 / 完成当前步；不允许跳步。"""
    node = graph.get(target, chain_id)
    if node is None or node.get("kind") != "chain":
        raise ValueError("chain 不存在: %s" % chain_id)
    payload = dict(node.get("payload") or {})
    steps = list(payload.get("steps") or [])
    cur = int(payload.get("current_step") or 0)
    if index is not None and int(index) != cur:
        raise ValueError("chain 步骤顺序错误：当前第 %d 步，不能操作第 %d 步" % (cur + 1, int(index) + 1))
    if cur >= len(steps):
        return {"schema": "body-chain-step/v1", "ok": True, "done": True,
                "current_step": cur, "steps": steps}
    if not done:
        return {"schema": "body-chain-step/v1", "ok": True, "done": False,
                "current_step": cur, "current": steps[cur], "steps": steps}
    steps[cur]["status"] = "done"
    steps[cur]["done_at"] = _now()
    nxt = cur + 1
    state = "done" if nxt >= len(steps) else "active"
    node = graph.update_node(target, chain_id, state=state,
                             payload_merge={"steps": steps, "current_step": nxt},
                             completed=(state == "done"))
    return {"schema": "body-chain-step/v1", "ok": True, "done": True,
            "current_step": nxt, "steps": steps, "node": node}


def chain_export(target, chain_id, out=""):
    """P1-15：把链导出成可交付 Markdown；深度 <3 的链只给 JSON，不假装完整链。"""
    node = graph.get(target, chain_id)
    if node is None or node.get("kind") != "chain":
        raise ValueError("chain 不存在: %s" % chain_id)
    p = node.get("payload") or {}
    steps = list(p.get("steps") or [])
    depth = len(steps)
    lines = ["# 攻击链：%s" % (p.get("title") or chain_id), "",
             "- chain: `%s`" % chain_id,
             "- goal: `%s`" % (p.get("goal_id") or "-"),
             "- depth: %d" % depth,
             "- state: %s" % (node.get("state") or "-"), "",
             "## 步骤", ""]
    for i, s in enumerate(steps, 1):
        mark = "x" if str(s.get("status")) == "done" else " "
        lines.append("%d. [%s] %s%s" % (
            i, mark, s.get("text") or "",
            ("（%s）" % s.get("done_at")) if s.get("done_at") else ""))
    lines += ["", "## 证据", ""]
    ev = list(node.get("evidence") or [])
    lines += (["- `%s`" % e for e in ev] or ["- （无）"])
    markdown = "\n".join(lines) + "\n"
    rel = ""
    if out:
        root = Path(target).resolve()
        op = Path(out)
        if not op.is_absolute():
            op = root / op
        try:
            op.resolve().relative_to(root)
        except Exception:
            raise ValueError("导出路径必须位于 target 目录内: %s" % op)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(markdown, encoding="utf-8")
        rel = op.resolve().relative_to(root).as_posix()
    return {"schema": "chain-export/v1", "ok": True, "id": chain_id,
            "depth": depth, "exportable": depth >= 3,
            "path": rel, "markdown": markdown,
            "node": node}


def chain_converge(target, stale_hours=24):
    """P1-16：把 open/active 链往前收：已完成未关的自动关，停滞的显式列出来。"""
    from datetime import datetime
    now = datetime.now()
    rows = [n for n in graph.load(target).values()
            if n.get("kind") == "chain" and n.get("state") in ("open", "active")]
    auto_closed, stalled = [], []
    for n in rows:
        p = n.get("payload") or {}
        steps = list(p.get("steps") or [])
        cur = int(p.get("current_step") or 0)
        if steps and cur >= len(steps):
            graph.update_node(target, n.get("id"), state="done",
                              payload_merge={"converged_at": _now()},
                              completed=True)
            auto_closed.append(n.get("id"))
            continue
        if cur == 0 and steps:
            try:
                created = datetime.strptime(str(n.get("created_at") or ""),
                                            "%Y-%m-%dT%H:%M:%S")
                age_h = (now - created).total_seconds() / 3600.0
            except Exception:
                age_h = 0.0
            if age_h >= float(stale_hours or 24):
                stalled.append({"id": n.get("id"), "title": p.get("title") or "",
                                "age_hours": round(age_h, 1),
                                "current_step": cur, "depth": len(steps),
                                "next_command": "body chain step --id %s" % n.get("id")})
    return {"schema": "chain-converge/v1", "ok": True,
            "auto_closed": auto_closed, "stalled": stalled,
            "open_chains": len(rows), "stalled_count": len(stalled)}


EXPAND_MAP = {
    "sqli": [("schema_enum", "爆库名，证明可读到 schema", "sqli-impact"),
             ("table_enum", "爆表名，定位高价值数据", "sqli-impact"),
             ("db_fingerprint", "确认数据库类型/版本，决定后续提库路径", "sqli-impact")],
    "traversal": [("read_passwd", "读 /etc/passwd 证明任意文件读取", "traversal-file-read"),
                  ("read_app_config", "读应用配置，找凭据/内网入口", "traversal-file-read"),
                  ("read_source", "读源码，确认过滤与后续利用面", "traversal-file-read")],
    "ssrf": [("metadata", "读云元数据，确认云身份影响", "ssrf-impact"),
             ("internal_service", "探 scope 内可达内部服务，证明横向影响", "ssrf-impact")],
    "idor": [("other_object", "换对象 ID，确认越权读取范围", "idor-authz"),
             ("role_diff", "换角色，确认权限边界", "idor-authz")],
    "cmdi": [("id", "执行 id，证明命令执行", "cmdi-verify"),
             ("uname", "执行 uname -a，确认系统", "cmdi-verify"),
             ("env", "读环境变量，找凭据/路径", "cmdi-verify")],
    "xss": [("stored", "确认是否可存储型触发", "xss-verify"),
            ("csrf_token", "检查 CSRF token 是否可绕过", "xss-verify")],
}


def generate_expands(target, finding_node, limit=3):
    """confirmed finding → 按类别生成 impact/chain 候选（每个 finding 最多 3 条）。"""
    payload = finding_node.get("payload") or {}
    category = str(payload.get("category") or "").strip().lower()
    table = EXPAND_MAP.get(category) or []
    if not table:
        return []
    existing = {(n.get("payload") or {}).get("kind")
                for n in graph.load(target).values()
                if n.get("kind") == "expand"
                and (n.get("payload") or {}).get("parent_finding") == finding_node.get("id")}
    out = []
    for idx, (kind, why, skill) in enumerate(table[:limit]):
        if kind in existing:
            continue
        node = graph.append_node(
            target, "expand", state="pending", priority=100 - idx,
            origin="framework", parent_ids=[finding_node.get("id")],
            payload={"parent_finding": finding_node.get("id"),
                     "finding_id": payload.get("finding_id") or "",
                     "kind": kind, "why": why, "skill": skill})
        out.append(node)
    return out


def expand_list(target, finding=""):
    rows = [n for n in graph.load(target).values() if n.get("kind") == "expand"]
    if finding:
        rows = [n for n in rows
                if (n.get("payload") or {}).get("parent_finding") == finding
                or finding in (n.get("parent_ids") or [])]
    rows.sort(key=lambda n: (-int(n.get("priority") or 0), n.get("created_at") or ""))
    return {"schema": "body-expand-list/v1", "count": len(rows), "expands": rows}


def expand_dispatch(target, expand_id, agent="worker"):
    node = graph.get(target, expand_id)
    if node is None or node.get("kind") != "expand":
        raise ValueError("expand 不存在: %s" % expand_id)
    if node.get("state") != "pending":
        raise ValueError("expand 状态 %s 不可派发" % node.get("state"))
    p = node.get("payload") or {}
    parent = graph.get(target, p.get("parent_finding") or "")
    if parent is None or parent.get("kind") != "finding":
        raise ValueError("expand 的 parent_finding 不存在")
    if parent.get("state") != "confirmed":
        raise ValueError("expand 只能从 confirmed finding 派发")
    intent = graph.append_node(
        target, "intent", state="open", origin=str(agent or "worker"),
        parent_ids=[parent.get("id")],
        payload={"summary": "%s: %s" % (p.get("kind"), p.get("why") or ""),
                 "test_class": p.get("kind") or "", "asset_ids": []})
    node = graph.update_node(
        target, expand_id, state="dispatched", origin=str(agent or "worker"),
        payload_merge={"intent_id": intent.get("id"), "dispatched_by": str(agent or "")},
        completed=True)
    _sync_intent_projection(target)
    return {"schema": "body-expand-dispatch/v1", "ok": True,
            "expand": node, "intent": intent}


def hint_add(target, text, by="leader"):
    text = str(text or "").strip()
    if not text:
        raise ValueError("hint add 需要 --text")
    node = graph.append_node(target, "hint", state="active",
                             payload={"text": text}, origin=by or "leader")
    return {"schema": "body-hint-add/v1", "ok": True, "node": node}


def verify_finding(target, finding_ref, by, result, evidence, note="",
                   verifier_agent="", verifier_pid=0, severity="",
                   related_intent_id=""):
    result = str(result or "").strip().lower()
    related_intent_id = str(related_intent_id or "").strip()
    # v8.0.2：第三态。以前只有 confirm/dismiss，证据不足时 Verifier 只能二选一：
    # 勉强 confirm 就制造误报，dismiss 又把真洞判死。inconclusive 落 pending +
    # open_proof_gap，不关闭目标，也不写 ruled_out。
    if result not in ("confirm", "dismiss", "inconclusive"):
        raise ValueError("verify 只允许 --result confirm|dismiss|inconclusive")
    by = str(by or "").strip()
    if not by:
        raise ValueError("verify 需要 --by")
    evidence = [str(x) for x in (evidence or []) if str(x).strip()]
    if not evidence:
        raise ValueError("verify 必须给 --evidence（独立复现证据）")
    # v8.0.2：dismiss 会直接把节点置 ruled_out，必须写清"为什么能证伪"。
    # 没有理由的 dismiss 和"复现不了就当没洞"没有区别。
    if result == "dismiss" and not str(note or "").strip():
        raise ValueError("DISMISS_NEEDS_REASON: dismiss 必须给 --note（说明证伪依据）")
    node = graph.resolve_finding(target, finding_ref)
    payload0 = node.get("payload") or {}
    origin = str(node.get("origin") or "")
    owner = str(payload0.get("owner") or "")
    finder_agent = str(payload0.get("finder_agent") or origin or "")
    finder_pid = int(payload0.get("finder_pid") or 0)
    verifier_pid = int(verifier_pid or 0)
    if by in {origin, owner}:
        raise ValueError("Verifier 不能是 finding 的产出者/所有者（%s）" % by)
    # v7.9.2 WP5：sidecar 传入 verifier_agent/pid 时，必须与产出者不同。
    if verifier_agent and finder_agent and str(verifier_agent) == finder_agent:
        raise ValueError("SELF_REVIEW: Verifier agent 与 finder 相同（%s）" % verifier_agent)
    if verifier_pid and finder_pid and verifier_pid == finder_pid:
        raise ValueError("SELF_REVIEW: Verifier PID 与 finder 相同（%s）" % verifier_pid)
    original = [str(x) for x in (node.get("evidence") or [])]
    original += [str(x) for x in ((node.get("payload") or {}).get("evidence") or [])]
    overlap = [e for e in evidence if e in original]
    if overlap:
        raise ValueError("Verifier 不得共用 Worker 证据路径：%s" % ",".join(overlap))
    # v8.0.6：证据路径必须真实存在且非空，避免 verify 只写一串不存在的字符串。
    root = target_paths.target_dir(target)
    missing = []
    for e in evidence:
        p = Path(e)
        if not p.is_absolute():
            p = root / e
        if not p.exists() or p.stat().st_size <= 0:
            missing.append(e)
    if missing:
        raise ValueError("EVIDENCE_NOT_FOUND: 证据文件不存在或为空：%s" % ",".join(missing))
    state_name = {"confirm": "confirmed", "dismiss": "dismissed",
                  "inconclusive": "pending"}[result]
    independent = True
    if verifier_agent:
        independent = bool(verifier_agent != finder_agent and
                           (not verifier_pid or not finder_pid or verifier_pid != finder_pid))
    # P1-20261207：host 模式下 bound_pid=0，agent 不同只能证明“角色名不同”，
    # 不能证明不同进程/不同模型实例。把证明强度显式写进 verification，
    # 报告里不得再把 agent_id_only 写成“独立进程复核”。
    pid_bound = bool(verifier_pid > 0 and finder_pid > 0 and verifier_pid != finder_pid)
    proof = "pid+agent" if pid_bound else (
        "agent_id_only" if verifier_agent and verifier_agent != finder_agent else "none")
    verification = {"by": by, "result": result, "independent": independent,
                    "independence_proof": proof,
                    "verifier_agent": str(verifier_agent or ""),
                    "verifier_pid": verifier_pid,
                    "finder_agent": finder_agent, "finder_pid": finder_pid,
                    "legacy_no_pid": not bool(verifier_agent or verifier_pid),
                    "evidence": evidence, "ts": _now(), "note": note or ""}
    if related_intent_id:
        # B2：纯归因字段，记录复核来源意图；不做 owner 校验。
        verification["related_intent_id"] = related_intent_id
    _sev_rev = str(severity or "").strip().lower()
    if _sev_rev:
        if _sev_rev not in ("critical", "high", "medium", "low", "info"):
            raise ValueError("verify --severity 非法: %r" % severity)
        verification["severity_reviewed"] = _sev_rev
    # P1-11：复核前先比环境；不一致显式标 environment_drift，不静默复用旧证据。
    try:
        import env_fingerprint
        _url = str((node.get("payload") or {}).get("url")
                   or (node.get("payload") or {}).get("endpoint") or "")
        _old = (node.get("payload") or {}).get("env") or {}
        if _url and _old:
            _cur = env_fingerprint.capture(_url)
            _drift = env_fingerprint.compare(_old, _cur)
            verification["env"] = _cur
            verification["environment_drift"] = bool(_drift.get("drift"))
            verification["env_drift"] = _drift.get("fields") or []
    except Exception as exc:
        verification["env_error"] = str(exc)
    # P2-2：先落 state；落库失败直接报错，不能先改图造成静默分叉。
    db_status = ""
    payload = node.get("payload") or {}
    # v7.7.3 FI-V01：find 节点存的是 find_id，以前只读 finding_id，复核成功也
    # 不落库（db_status=""、state.db 无记录）。两个键都认。
    fid = str(payload.get("finding_id") or payload.get("find_id") or "")
    if fid:
        want = {"confirm": "confirmed", "dismiss": "ruled_out",
                "inconclusive": "open_proof_gap"}[result]
        try:
            state_db.set_finding_status(target, fid, want,
                                        note="verifier:%s" % by)
            db_status = want
            if _sev_rev:
                try:
                    _c = state_db.connect(target)
                    try:
                        _c.execute("UPDATE findings SET severity_reviewed=?, updated_at=? WHERE id=?",
                                   (_sev_rev, state_db.now(), fid))
                        _c.commit()
                    finally:
                        _c.close()
                except Exception:
                    pass
        except Exception:
            # find 是文件+图存储，state.db 里可能本来就没有这一行：补一行，
            # 而不是把"没有旧行"当成落库失败。
            try:
                state_db.add_finding(
                    target, fid, str(payload.get("title") or "find"),
                    status=want, category=str(payload.get("vulnclass") or payload.get("category") or ""),
                    severity=str(payload.get("severity") or ""),
                    evidence=[str(x) for x in (node.get("evidence") or [])],
                    note="verifier:%s" % by)
                db_status = want
            except Exception as exc:
                raise ValueError("finding 落库失败: %s" % exc)
    node = graph.update_node(target, node["id"], state=state_name,
                             verification=verification, completed=True,
                             payload_merge=({"related_intent_id": related_intent_id}
                                            if related_intent_id else None))
    # P1-15：生命周期事件跟着复核走，不让 finding 只停在"已验证"。
    try:
        import lifecycle
        if result == "confirm":
            lifecycle.transition(target, (node.get("payload") or {}).get("finding_id")
                                or (node.get("payload") or {}).get("find_id")
                                or node["id"], "confirmed", by=by,
                                evidence=evidence, note="verify confirm")
        else:
            lifecycle.transition(target, (node.get("payload") or {}).get("finding_id")
                                or (node.get("payload") or {}).get("find_id")
                                or node["id"], "open", by=by,
                                evidence=evidence, note="verify %s" % result,
                                force=True)
    except Exception:
        pass
    goals_close = {"closed": []}
    if result == "confirm":
        try:
            goals_close = goals.try_close_by_finding(target, node)
        except Exception:
            goals_close = {"closed": []}
        try:
            generate_expands(target, node)
        except Exception:
            pass
    # v7.7.3 FI-V04：复核后立即导出，避免 findings.json 与图/库不同步，
    # 还要人工 body repair 才对齐。
    try:
        state_db.export(target)
    except Exception:
        pass
    _msg(target, "verify", by or "Verifier", "Leader",
         "%s %s: %s" % (fid or node.get("id"), result, note or ""),
         ref=fid or node.get("id"), data={"result": result, "by": by})
    _msg(target, "verify", by or "Verifier", "Planner",
         "%s %s" % (fid or node.get("id"), result),
         ref=fid or node.get("id"), data={"result": result})
    return {"schema": "body-verify/v1", "ok": True, "node": node,
            "finding_id": fid or "", "db_status": db_status,
            "goals_closed": goals_close.get("closed") or [],
            "verification": verification}


def _live_worker_agents(target):
    """v8.4.6：在线 Worker 的 agent 列表，用于孤儿回收豁免（租约过期不误杀）。"""
    out = []
    try:
        import roles_runtime
        st = roles_runtime.status(target) or {}
        receipts = st.get("receipts") or {}
        now = time.time()
        for rec in receipts.values():
            if not isinstance(rec, dict):
                continue
            if str(rec.get("base_role") or rec.get("role") or "").strip().lower() != "worker":
                continue
            try:
                if float(rec.get("expires_at") or 0) <= now:
                    continue
            except Exception:
                continue
            agent = str(rec.get("agent") or "").strip()
            if agent and agent not in out:
                out.append(agent)
    except Exception:
        pass
    return out


def repair(target, orphans=False):
    """P2-8：官方修复入口，禁止手工删账；把 traffic/state/findings/tested-urls 同步。

    v7.9.6：orphans=True 时回收租约过期的 running intent（僵尸回收）。
    v8.4.6：在线 Worker 持有的 intent 即使租约过期也跳过（长任务不被误回收）。
    """
    result = {"schema": "body-repair/v1", "ok": True, "actions": []}
    if orphans:
        try:
            result["actions"].append({"orphans": graph.reclaim_orphans(
                target, skip_owners=_live_worker_agents(target))})
        except Exception as exc:
            result["ok"] = False
            result["actions"].append({"orphans_error": str(exc)})
    result["actions"].append({"import_traffic": state_db.import_traffic(target)})
    result["actions"].append({"export_findings": state_db.export(target)})
    try:
        result["actions"].append({"tested_urls": ledger.rebuild_tested_urls(target)})
    except Exception as exc:
        result["ok"] = False
        result["actions"].append({"tested_urls_error": str(exc)})
    result["verify"] = state_db.verify(target)
    if any(p.get("severity") == "FAIL" for p in result["verify"]):
        result["ok"] = False
    return result


def tools(target):
    import tools as tools_mod
    return {"schema": "body-tools/v1", "tools": tools_mod.load(target)}


def inject_auth(target, cookies=None, headers=None, host="", slot=""):
    import auth_context
    return auth_context.inject(target, cookies=cookies, headers=headers, host=host,
                              slot=slot)

