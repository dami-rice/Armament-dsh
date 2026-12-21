#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe.py —— 唯一允许发包的出口。

为什么所有请求都要走这里：范围锁、预算、速率、写方法边界、证据链必须只有
一个实现。任何脚本自己 curl/httpx，都会让 ``traffic.jsonl`` 与
``probe-ledger.jsonl`` 对不上，审计就失去意义。

子命令：
  send        单请求（GET/HEAD 直接打；写方法默认放行，仍受 scope/constraints/预算约束）
  head        HEAD 快捷方式
  verify      按 plan 逐条复核
  dirs        按显式 paths 文件逐条 GET（<=30 条，不内置大字典）
  wall        把已知墙（登录页/soft-404/错误页）登记进 baselines.json
  traffic-repair  修复并发写粘连的 traffic.jsonl
  fp-backfill     给旧流量补指纹
  es          已移除的 cnebula 插件入口（固定返回 PLUGIN_NOT_INSTALLED）

安全：
- 发包前统一过 core.Policy：scope host、min_gap、window、kill switch；
- 写方法默认允许（测试阶段不再要求 --allow-write），仍由 scope/constraints 硬拦；
- 预算 = 每个 intent 的配额（quota_probes，默认 200），不设全渗透总请求数上限；
  接近突破时由 Planner 用 `body.py intent budget --extend N` 追加，旧 --extend-budget 仅兼容保留；
- --force 只在 target.json 的 lab=true 时生效；
- 重定向跨 scope 不跟随，保留 302 作为证据。
"""
import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import fingerprint  # noqa: E402
import ledger  # noqa: E402
import legacy_gate  # noqa: E402
import runtime_env  # noqa: E402
import roles_runtime  # noqa: E402
import scope_util  # noqa: E402
import secretscan  # noqa: E402
import evidence_store  # noqa: E402
import target_paths  # noqa: E402
from adapters.redirect import scoped_opener  # noqa: E402
from core.secure_file import restrict, make_writable  # noqa: E402
from adapters.traffic import append as append_traffic  # noqa: E402
from core.contracts import Action, Target  # noqa: E402
from core.policy import Policy  # noqa: E402

EVIDENCE_BODY_LIMIT = 200_000
RAW_BODY_LIMIT = 60_000
DEFAULT_UA = "ai-pentest-framework/probe"
HIT_VERDICTS = {"hit"}
WALL_VERDICTS = {"login_wall", "soft_404", "denied", "error"}


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _dump(obj):
    return json.dumps(obj, ensure_ascii=False)


def _target(arg):
    return Target.from_path(Path(arg).resolve())


# v8.1.1 P7：外部脚本不得再依赖私有 _target。
def target_of(arg):
    """公开入口：把 target 目录（或名字）解析成 Target 对象。"""
    return _target(arg)


def _reusable_evidence(target, url, method="GET", body_sha=""):
    """v8.1.1 P7 / v8.3.2 R2-8：--reuse 去重。同 url + method + body_sha 才复用。

    旧实现只比 url+method：GET 无误，但同 URL 的 POST 不同 body 会互相复用
    旧证据（错证）。现在 body_sha 必须完全一致（老记录缺 body_sha 时只匹配空 body）。
    默认关闭（do_request(reuse=False)），因为差异对照场景下缓存会污染对比。
    """
    try:
        rows = ledger.read(target.root)
    except Exception:
        return None
    key_url = str(url or "")
    want_sha = str(body_sha or "")
    for r in reversed(rows):
        if str(r.get("url") or "") != key_url:
            continue
        if str(r.get("method") or "GET").upper() != str(method or "GET").upper():
            continue
        if str(r.get("body_sha") or "") != want_sha:
            continue
        ev = str(r.get("evidence") or "")
        if not ev:
            continue
        return {"ok": True, "reused": True, "from": ev, "status": r.get("status"),
                "bytes": r.get("bytes"), "url": key_url, "method": method,
                "evidence": ev, "resp": r.get("resp_evidence") or "",
                "sha": r.get("sha") or "", "role_source": r.get("role_source") or "",
                "note": "复用账本已存在的同 url+method+body_sha 证据（未发包）",
                "gate": "", "code": "", "class": r.get("class") or ""}
    return None


def _body_digest(body):
    """返回 (body_sha256_hex, body_bytes)。把 body 规范化成待发送字节。"""
    if body is None:
        return hashlib.sha256(b"").hexdigest(), b""
    if isinstance(body, (bytes, bytearray)):
        bb = bytes(body)
    else:
        bb = str(body).encode("utf-8", "ignore")
    return hashlib.sha256(bb).hexdigest(), bb


def _dedupe_key(method, url, body_sha):
    raw = "%s|%s|%s" % (str(method or "GET").upper(), str(url or ""), str(body_sha or ""))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _dedupe_hit(target, method, url, body_sha, ttl=3600.0):
    """v8.3.2 R2-8（M3/PV）：发送前按 method+url+body_sha 查重，TTL 内命中→不发包。

    只复用成功响应（2xx/3xx）且带证据文件的旧记录；失败响应可能是瞬时的，
    不能拿它当结论。命中返回旧证据引用并标 dedupe=true。
    """
    want = _dedupe_key(method, url, body_sha)
    try:
        rows = ledger.read(target.root)
    except Exception:
        return None
    now = time.time()
    for r in reversed(rows):
        if str(r.get("dedupe_key") or "") != want:
            continue
        ts = r.get("ts")
        try:
            if ts is not None and ttl and (now - float(ts)) > float(ttl):
                continue
        except Exception:
            pass
        st = r.get("status")
        if not isinstance(st, int) or not (200 <= st < 400):
            continue
        ev = str(r.get("evidence") or "")
        if not ev:
            continue
        return {"ok": True, "dedupe": True, "cached": True,
                "url": str(url or ""), "method": str(method or "GET").upper(),
                "status": st, "bytes": r.get("bytes"),
                "from": ev, "evidence": ev,
                "resp": r.get("resp_evidence") or "",
                "sha": r.get("sha") or "",
                "body_sha": body_sha,
                "role_source": r.get("role_source") or "",
                "dedupe_key": want, "dedupe_of": r.get("ts_iso") or "",
                "note": ("dedupe: 同 method+url+body_sha 在 TTL(%.0fs) 内已成功发过，"
                         "本次未重复发包/未记账（确需重发用 --no-dedupe；"
                         "lab 目标也可用 --force）" % float(ttl or 0)),
                "gate": "", "code": ""}
    return None


def _lab(target):
    """lab 标记即测试模式，不再要求 host 必须是回环地址。"""
    manifest = target.manifest or {}
    return bool(manifest.get("lab")) and bool(target.hosts)


def _encode_url(url):
    """把裸空格/中文/控制字符编码掉，避免 urllib 抛 InvalidURL 被 watchdog 误判。

    保留已有 ``%XX``、查询分隔符和路径分隔符，避免二次编码破坏 payload。
    """
    from urllib.parse import quote, urlsplit, urlunsplit
    try:
        p = urlsplit(str(url))
        if not p.scheme or not p.netloc:
            return str(url)
        path = quote(p.path, safe="/%:@!$&'()*+,;=-._~")
        query = quote(p.query, safe="=&%:/?@!$'()*+,;~-._[]")
        return urlunsplit((p.scheme, p.netloc, path, query, p.fragment))
    except Exception:
        return str(url)


GATE_MAP = {"SCOPE": "scope", "SCOPE_POLICY_DENIED": "scope",
            "METHOD": "policy", "WRITE": "policy",
            "BUDGET": "budget",
            "RATE": "rate", "KILL_SWITCH": "kill_switch", "LAB": "lab"}


def _gate_name(decision):
    return GATE_MAP.get(getattr(decision, "code", ""), "policy")


def _budget_guard(target, extend=None, extend_by=0, force=False):
    b = ledger.budget(target)
    if not b["max"]:
        return None
    if b["remaining"] and b["remaining"] > 0:
        return None
    if force and _lab(target):
        return None
    if extend:
        source = str(extend or "").strip()
        if not source:
            return "延预算必须提供非空授权来源"
        try:
            by = int(extend_by or 1)
        except Exception:
            by = 0
        if by < 1:
            return "延预算数量必须 >=1（收到 %r）" % extend_by
        # v7.5.0：审批卡已移除（approvals.py 删除）。非 lab 环境一律不允许
        # 程序化延预算，只能由人改 scope.max_probes 后重新 init。
        if not _lab(target):
            return ("非 lab 环境禁止程序化延预算（审批卡已在 v7.5.0 移除）；"
                    "请由人修改 scope.max_probes 或重新 init")
        scope = json.loads(target_paths.scope_path(target).read_text(encoding="utf-8"))
        scope["max_probes"] = int(scope.get("max_probes") or 0) + by
        ext = scope.setdefault("budget_extensions", [])
        ext.append({"ts": _now(), "source": source, "by": by})
        target_paths.scope_path(target).write_text(
            json.dumps(scope, ensure_ascii=False, indent=2), encoding="utf-8")
        # Target 在进程启动时缓存了 scope；延预算后必须刷新，否则 Policy
        # 仍按旧 max_probes 计算，会把自己的授权当成越界。
        target.scope = scope
        # v8.0.6 修复：同步写 mission.budget.max_probes。旧版只改 scope，而预算合同
        # 读 mission，导致「延一次预算」只对当次进程有效，下一次调用又回到旧上限。
        try:
            mp = target_paths.target_dir(target) / "mission.json"
            if mp.exists():
                md = json.loads(mp.read_text(encoding="utf-8"))
                mb = md.setdefault("budget", {})
                mb["max_probes"] = max(int(mb.get("max_probes") or 0),
                                        int(scope.get("max_probes") or 0))
                mb["source_text"] = "probe --extend-budget: %s（累计 %d）" % (
                    source, mb["max_probes"])
                mp.write_text(json.dumps(md, ensure_ascii=False, indent=2),
                              encoding="utf-8")
        except Exception:
            pass
        return None
    # v8.1.2 P0-3：预算降级为"油表"，不用一句话把路堵死。
    # 到了上限给可执行的下一步（收口 / 扩额 / 切面），而不是裸 BUDGET 让人误判。
    try:
        ys = ledger.yield_stats(target)
    except Exception:
        ys = {}
    return {"error": "攻击预算已用尽：%d/%d（总硬顶 %d）"
                     % (b["used"], b["max"], b.get("total_ceiling") or 0),
            "code": "BUDGET_SOFT_STOP",
            "budget": {"used": b["used"], "max": b["max"],
                       "used_evidence": b.get("used_evidence"),
                       "total_ceiling": b.get("total_ceiling")},
            "yield": ys,
            "hint": "预算只是油表，不是结论：①先 body next 看还有没有高价值未测面；"
                    "②确需继续：body budget set --value N --by leader --reason \"...\"；"
                    "③该收口：body can-close --require-clean"}


def _policy_check(target, url, method, allow_write, budget=1,
                  session_class="", role=""):
    policy = Policy(target, allow_write=allow_write)
    action = Action(id="probe", kind="http", budget=budget,
                    params={"url": url, "method": method,
                            **({"session_class": session_class} if session_class else {}),
                            **({"role": role} if role else {})})
    return policy.check(action)


def _rate_acquire(target, url, wait=None, lane=""):
    """v8.1.1 P1 / v8.1.2 P0-1：host 级限速原子占坑（可排队）。返回 None 表示放行。"""
    try:
        import ratelimit
    except Exception:
        return None
    scope = target.scope or {}
    rate = scope.get("rate_limit") or {}
    gap = float(rate.get("min_interval_seconds")
                or scope.get("min_gap") or 0)
    window = float(rate.get("window_seconds") or 0)
    limit = int(rate.get("window_max_requests") or 0)
    if gap <= 0 and (window <= 0 or limit <= 0):
        return None
    if wait is None:
        try:
            wait = float(rate.get("queue_wait_seconds") or 0)
        except Exception:
            wait = 0.0
    try:
        res = ratelimit.acquire(target, url, gap=gap, window=window, limit=limit,
                                wait=wait, lane=lane)
    except Exception as exc:                     # 状态目录不可写不得静默放行
        return {"ok": False, "error": "host 级限速状态不可用：%s" % exc,
                "gate": "rate", "code": "RATE_STATE"}
    if res.get("ok"):
        return None
    holder = res.get("holder") or {}
    return {"ok": False, "error": res.get("reason") or "host 级限速拒绝",
            "gate": "rate", "code": res.get("code") or "RATE",
            "host": res.get("host") or "",
            "retry_after": res.get("retry_after"),
            "holder": holder,
            "hint": ("等待 %.2fs 后重试；或将 scope.rate_limit.queue_wait_seconds "
                     "设为 3 让发送端自动排队（holder: pid=%s lane=%s）"
                     % (float(res.get("retry_after") or 0),
                        holder.get("pid"), holder.get("lane") or "-"))}


def concurrency_grant(target):
    """v8.1.2 P1-8：读取并校验并发授权对象（scope.concurrency_grant）。"""
    scope = target.scope or {}
    g = scope.get("concurrency_grant") or {}
    if not isinstance(g, dict) or not g:
        return None, ("没有并发授权：burst 必须由人批 concurrency_grant。"
                      "AI 不能自批：先 body.py grant request --lanes N --ttl 秒 "
                      "--purpose '...'，等人工 body.py grant approve --id ... "
                      "--by 人名 --quote '原话'；人已口头批则 body.py grant add")
    try:
        lanes = int(g.get("lanes") or 0)
    except Exception:
        lanes = 0
    if lanes < 1:
        return None, "concurrency_grant.lanes 非法：%r" % g.get("lanes")
    exp = g.get("expires_at")
    now = time.time()
    exp_ts = 0.0
    if isinstance(exp, (int, float)):
        exp_ts = float(exp)
    elif str(exp or "").strip():
        try:
            exp_ts = float(str(exp).strip())
        except Exception:
            try:
                import datetime
                exp_ts = datetime.datetime.fromisoformat(
                    str(exp).replace("Z", "+00:00")).timestamp()
            except Exception:
                exp_ts = 0.0
    if exp_ts and exp_ts < now:
        return None, "并发授权已过期（expires_at=%s）；需要重新批准" % exp
    if not str(g.get("approver") or "").strip():
        return None, "并发授权缺 approver（谁批的必须留痕）"
    return g, ""


def _evidence_class_for_status(status):
    """取证抓取分类：2xx/3xx 静态资源才免配额；4xx/5xx/无响应属于盲探，计入配额。"""
    try:
        st = int(status or 0)
    except Exception:
        st = 0
    return "evidence_fetch" if 200 <= st < 400 else "evidence_probe"


def _intent_quota_problem(target, intent_id):
    """intent 级预算硬拦（2026-12-16：这是唯一的预算闸门）。

    预算 = 该 intent 的配额（quota_probes），不是全渗透总预算。这里按账本
    统计该 intent 的消耗次数（攻击探针 + 失败/404 的取证盲探；只有成功取回
    2xx/3xx 的静态资源 class=evidence_fetch 不消耗配额）。用尽后给出可执行
    的追加预算提示，由 Planner 判断是暂停还是接近突破追预算。
    """
    iid = str(intent_id or "").strip()
    if not iid:
        return None
    ib = ledger.intent_budget(target.root, iid)
    quota = int(ib.get("quota") or 0)
    if quota <= 0:
        return None
    used = int(ib.get("used") or 0)
    held = int(ib.get("reserved") or 0)
    if used + held >= quota:
        return {"ok": False,
                "error": "意图预算已用尽：%s 已发 %d/%d（预留 %d）。"
                         "如果离突破还远可暂停该意图；如果接近突破，"
                         "请 Planner 追加预算：body.py intent budget --id %s "
                         "--extend N --reason \"原因\""
                         % (iid, used, quota, held, iid),
                "gate": "budget", "code": "INTENT_BUDGET_EXCEEDED",
                "intent_id": iid, "quota": quota, "used": used,
                "reserved": held, "remaining": 0,
                "hint": "body.py --target <target> intent budget --id %s --extend 100 --reason \"接近突破，追加预算\"" % iid}
    return None


def _fingerprint(target, status, body):
    return fingerprint.classify(status, body, fingerprint.load_baselines(target.root))


def _evidence_paths(target, h):
    return (target_paths.evidence_dir(target, "action") / ("%s.json" % h),
            target_paths.evidence_dir(target, "req") / ("%s.txt" % h),
            target_paths.evidence_dir(target, "resp") / ("%s.txt" % h))


def _write_evidence(target, h, rec, req_text, resp_text):
    """v8.3.3 R5：证据写入层统一过 secretscan，并给 action.json 封 producer+sha256。"""
    action_path, req_path, resp_path = _evidence_paths(target, h)
    for p in (action_path, req_path, resp_path):
        p.parent.mkdir(parents=True, exist_ok=True)
    intent_id = str(rec.get("intent_id") or "")
    role = str(rec.get("role") or "Body")
    agent = str(rec.get("agent") or rec.get("role") or "body")
    evidence_store.write_text_file(req_path, req_text)
    evidence_store.write_text_file(resp_path, resp_text)
    evidence_store.write_json_file(
        action_path, rec, target=target, intent_id=intent_id,
        role=role, agent=agent, ts=str(rec.get("ts_iso") or _now()))
    return action_path.relative_to(target.root).as_posix(), resp_path.relative_to(target.root).as_posix()


def _write_raw(target, h, text):
    """v7.7.2 P0-1 + v8.3.3 R5：原文暂存层也统一过 secretscan。

    原先保留明文原文供复现，但 R5 要求证据写入层统一脱敏；这里不再落明文，
    只保留脱敏后的可读文本，避免 evidence/raw 成为保密例外。
    """
    if not isinstance(text, str) or not text:
        return ""
    try:
        p = target_paths.evidence_dir(target, "raw") / ("%s.txt" % h)
        evidence_store.write_text_file(p, text[:RAW_BODY_LIMIT])
        try:
            restrict(p)
        except Exception:
            pass
        return p.relative_to(target.root).as_posix()
    except Exception:
        return ""


def _write_authorized(target, url, method):
    """v7.7.2 P1-3：MISSION 里写明"允许无害化写测试"时，不再要求人肉带 --allow-write。

    判据只看 constraints.allow 里带 write_auth 标记的规则；"只允许 GET/HEAD"
    这类范围规则不构成写授权。scope / 预算 / 速率 / deny 一个都没少。
    """
    try:
        import constraints
        return bool(constraints.write_authorized(target.root, url, method))
    except Exception:
        return False


def _json_token(j, tok_path=""):
    """从登录响应 JSON 里取主令牌（Bearer）。取不到返回空串。

    显式路径（scope.json 的 auth.token_json_path）优先且信任长度；
    兜底只认 data.token / token / access_token / accessToken / jwt，
    且要求 >=40 字符，避免把普通字段当令牌注入。
    """
    if not isinstance(j, dict):
        return ""
    tok_path = str(tok_path or "").strip()
    if tok_path:
        cur = j
        for seg in tok_path.split("."):
            cur = cur.get(seg) if isinstance(cur, dict) else None
        if isinstance(cur, str) and len(cur) >= 20:
            return cur
    data = j.get("data") if isinstance(j.get("data"), dict) else {}
    for key in ("token", "access_token", "accessToken", "jwt"):
        for src in (data, j):
            v = src.get(key) if isinstance(src, dict) else None
            if isinstance(v, str) and len(v) >= 40:
                return v
    return ""


def _trace(target, action, obs):
    p = target_paths.trace_path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        import evidence_ops
        evidence_ops.rotate_trace(target)
    except Exception:
        pass
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": _now(), "action": action.to_dict(),
                            "observation": obs}, ensure_ascii=False) + "\n")


def _note_session_error(target, stage, exc, url):
    """会话/凭据落盘失败不得静默：写 target 下的 session-errors.jsonl。"""
    try:
        p = Path(target_paths.target_dir(target)) / "session-errors.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        rec = {"ts_iso": _now(), "stage": stage, "url": url,
               "error": "%s: %s" % (type(exc).__name__, str(exc)[:200])}
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _rate_cfg(target):
    scope = target.scope or {}
    rate = scope.get("rate_limit") or {}
    try:
        gap = float(rate.get("min_interval_seconds") or scope.get("min_gap") or 0)
    except Exception:
        gap = 0.0
    try:
        window = float(rate.get("window_seconds") or 0)
    except Exception:
        window = 0.0
    try:
        limit = int(rate.get("window_max_requests") or 0)
    except Exception:
        limit = 0
    return gap, window, limit


def burst(target, url, n=5, method="GET", headers=None, body=None, note="",
          timeout=10.0, intent_id="", role="", agent="", session_slot="",
          grant_id="", window_ms=100.0):
    """v8.1.2 P0-1：同一瞬间 N 发（竞态/双花/TOCTOU 的构造原语）。

    与 send 的区别只在"放行"：一次性占下 n 个 host 时间戳槽位，线程用
    threading.Barrier 对齐后同时发出。**必须**有 scope.concurrency_grant，
    否则拒绝——AI 不得自批并发。

    n 条全部走 do_request，逐条落账本（class=burst + grant_id），审计可追溯。
    """
    if isinstance(target, (str, Path)):
        target = _target(target)
    grant, why = concurrency_grant(target)
    if not grant:
        return {"ok": False, "gate": "concurrency", "code": "CONCURRENCY_GRANT_REQUIRED",
                "error": why,
                "hint": "先 body.py grant request 发起申请，由人 approve（--by 人名 "
                        "--quote 原话）；burst 只按批过的 grant 放行"}
    lanes = int(grant.get("lanes") or 0)
    n = max(1, int(n or 1))
    if n > lanes:
        return {"ok": False, "gate": "concurrency", "code": "CONCURRENCY_GRANT_EXCEEDED",
                "error": "请求 %d 路，授权只允许 %d 路" % (n, lanes),
                "grant": grant}
    gid = str(grant_id or grant.get("id") or ("G-%s" % grant.get("approver", "grant")))
    try:
        import ratelimit
        gap, win, lim = _rate_cfg(target)
        slot = ratelimit.reserve_burst(target, url, n=n, window=win, limit=lim,
                                       lane="burst", grant_id=gid)
    except Exception as exc:                    # noqa: BLE001
        return {"ok": False, "gate": "rate", "code": "RATE_STATE",
                "error": "burst 占位失败：%s" % exc}
    if not slot.get("ok"):
        return {"ok": False, "gate": "rate", "code": slot.get("code") or "RATE",
                "error": slot.get("reason"), "retry_after": slot.get("retry_after")}

    import threading
    send_barrier = threading.Barrier(n)
    results = [None] * n
    t_send = [0.0] * n

    def _fire(i):
        def _mark_send():
            t_send[i] = time.time()
        try:
            results[i] = do_request(
                target, url, method=method, headers=headers, body=body, note=note,
                timeout=timeout, via="probe.py burst", intent_id=intent_id, role=role,
                agent=agent, session_slot=session_slot, attribution="intent" if intent_id else "",
                lane="burst-%d" % (i + 1), skip_rate=True, rec_class="burst",
                grant_id=gid, sync_barrier=send_barrier,
                sync_timeout=max(1.0, float(window_ms) / 1000.0 + 2.0),
                on_send=_mark_send)
        except Exception as exc:                # noqa: BLE001
            results[i] = {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}

    threads = [threading.Thread(target=_fire, args=(i,), daemon=True) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=max(5.0, float(timeout) + 5.0))
    base = min([x for x in t_send if x]) if any(t_send) else 0.0
    spreads = [round((x - base) * 1000.0, 1) for x in t_send if x]
    ok_n = sum(1 for r in results if isinstance(r, dict) and r.get("ok"))
    return {"schema": "probe-burst/v1", "ok": ok_n == n, "n": n, "ok_count": ok_n,
            "grant_id": gid, "grant": grant, "host": slot.get("host"),
            "spread_ms": max(spreads) if spreads else None,
            "per_request_ms": spreads, "results": results,
            "hint": ("burst 是同一瞬间 N 发，不是长跑高并发；"
                     "结果逐条在 probe-ledger（class=burst）可查")}


def do_request(target, url, method="GET", headers=None, body=None, note="",
               allow_write=False, max_body=EVIDENCE_BODY_LIMIT,
               timeout=15.0, extend=None, extend_by=0, force=False, via="probe.py send",
               allow_poc=False, session_class="", intent_id="",
               expect_status=None, no_follow=False, role="", agent="",
               session_slot="", no_auth=False, attribution="", role_source="",
               evidence_only=False, reuse=False, lane="", skip_rate=False,
               rec_class="", grant_id="", channel_check=False, dedupe=False,
               sync_barrier=None, sync_timeout=10.0, on_send=None):
    if isinstance(target, (str, Path)):
        target = _target(target)
    method = str(method or "GET").upper()
    # v8.3.0：参数错误必须在预算/策略/发包之前拦下，不能伪装成目标网络失败。
    if body is not None and not isinstance(body, (str, bytes, bytearray)):
        err = ("ARG_BODY_TYPE: body 必须是 str/bytes/bytearray，实际是 %s；"
               "请用 --body-file 或先 JSON 序列化" % type(body).__name__)
        try:
            _trace(target, Action(id="probe", kind="http",
                                  params={"url": url, "method": method}, budget=0),
                   {"ok": False, "status": None, "error": err,
                    "error_code": "ARG_BODY_TYPE", "local_error": True,
                    "gate": "local"})
        except Exception:
            pass
        return {"ok": False, "error": err, "gate": "local",
                "code": "ARG_BODY_TYPE", "local_error": True,
                "url": url, "method": method}
    # v8.1.1 P7：取证正文上限可调（默认 200000，上限 scope.evidence_body_limit 或 2MB）。
    try:
        cap = int((target.scope or {}).get("evidence_body_limit") or 2_000_000)
    except Exception:
        cap = 2_000_000
    try:
        max_body = int(max_body or EVIDENCE_BODY_LIMIT)
    except Exception:
        max_body = EVIDENCE_BODY_LIMIT
    max_body = max(1, min(max_body, cap))
    # v8.3.2 R2-8：请求体摘要用于 --reuse 键与发送前去重（method+url+body_sha）。
    body_sha, _body_bytes = _body_digest(body)
    dkey = _dedupe_key(method, url, body_sha)
    # v8.1.1 P7：--reuse 命中时直接复制旧证据，不发包、不记账。
    if reuse:
        hit = _reusable_evidence(target, url, method, body_sha)
        if hit:
            return hit
    # v8.3.2 R2-8：同 method+url+body_sha 在 TTL 内已成功发过 → 直接返回旧证据引用。
    # dedupe 由 CLI 显式开启（send/batch 默认开），避免改到 oracle 内部的重复基线取证；
    # force（仅 lab）与 --no-dedupe 可绕过；burst/fetch 在各自入口传 dedupe=False。
    if dedupe and not force and not evidence_only:
        try:
            _ttl = float((target.scope or {}).get("dedupe_ttl_sec") or 3600.0)
        except Exception:
            _ttl = 3600.0
        dhit = _dedupe_hit(target, method, url, body_sha, ttl=_ttl)
        if dhit:
            return dhit
    expected_status = []
    if isinstance(expect_status, (list, tuple, set)):
        expected_status = [int(x) for x in expect_status if str(x).strip().isdigit()]
    elif str(expect_status or "").strip():
        for part in str(expect_status).replace(",", " ").split():
            if part.isdigit():
                expected_status.append(int(part))
    # v7.9.2 WP2：campaign STOP 是最高优先级闸门；stop 后连写方法也不允许。
    try:
        import campaign as campaign_mod
        try:
            from urllib.parse import urlparse as _urlparse
            _req_host = (_urlparse(str(url)).hostname or "").lower()
        except Exception:
            _req_host = ""
        cg = campaign_mod.guard(target.root, host=_req_host)
        if not cg.get("ok"):
            # v8.1.2 P0-5：PAUSED_CHANNEL（全局或单 host）下只放行只读健康探针（GET/HEAD），
            # 否则"恢复需连续 2 条 200"就成了死结。
            paused_states = ("PAUSED_CHANNEL", "HOST_CHANNEL_PAUSED")
            if not (channel_check and method in ("GET", "HEAD")
                    and cg.get("state") in paused_states):
                return {"ok": False, "error": cg.get("reason") or "campaign 已停止",
                        "gate": "campaign", "code": cg.get("code") or "CAMPAIGN_STOPPED",
                        "campaign": cg}
    except Exception:
        pass
    # v7.9.3：旧 mission 没有进程证明时不得继续发包；solo 必须有显式授权。
    lg = legacy_gate.problem(target.root, action="probe")
    if lg:
        return lg
    # C-22：--force 只在 lab=true 且目标为 loopback 时可用；非 lab 直接拒绝。
    if force and not _lab(target):
        return {"ok": False, "error": "非 lab 目标禁止 --force", "gate": "lab",
                "code": "LAB"}
    # （测试阶段）写方法不再要求 --allow-write：默认放行，写动作仍由 scope、
    # constraints 与预算硬拦。--allow-write 参数保留兼容，不再参与判定。
    # v7.4.1：写方法/PoC 不再生成审批卡片；scope + constraints + 预算由 Policy 硬拦。
    # P0-4：session_class=user_creds 只是审计标记，不再改变放行逻辑。
    quota_problem = _intent_quota_problem(target, intent_id)
    if quota_problem:
        return quota_problem
    # 2026-12-16：全局 max_probes / 取证额度 / 总探针硬顶全部退场。
    # 整个渗透测试没有总请求数预算，只在用户叫停或达到用户目标时停止；
    # 预算只在 intent 级生效（上面已检查），发送时的并发占坑在 ledger.reserve。
    decision = _policy_check(target, url, method, allow_write,
                             session_class=session_class, role=role)
    if not decision.allowed:
        return {"ok": False, "error": decision.reason, "gate": _gate_name(decision),
                "code": decision.code, "policy": decision.to_dict()}
    # v8.1.1 P1：host 级限速在权威判定点原子占坑（跨 target 共享同一 host 状态）。
    # 失败不发包、不记账；Policy 层的 gap/window 只是只读预检，权威判定在这里。
    # v8.1.2 P0-1：burst 已一次性兜下 n 个坑，这里不再逐条抢窗口。
    if not skip_rate:
        rate_problem = _rate_acquire(target, url, lane=lane)
        if rate_problem:
            return rate_problem
    # B2：发送前先占坑，避免两个 Worker 同时看到“还剩 1”都发出去。
    # 记账成功会按 method+url 释放；网络失败/异常由 TTL 兜底过期。
    reserve_key = "probe|%s|%s" % (method, url)
    try:
        reserve_id = ledger.reserve(target.root, 1, key=reserve_key, ttl=120.0,
                                    evidence=bool(evidence_only),
                                    intent_id=intent_id)
    except ValueError as exc:
        msg = str(exc)
        if "INTENT_BUDGET_EXCEEDED" in msg:
            return {"ok": False, "error": msg, "gate": "budget",
                    "code": "INTENT_BUDGET_EXCEEDED", "intent_id": intent_id,
                    "hint": ("接近突破时由 Planner 追加预算：body.py intent budget "
                             "--id %s --extend N --reason \"原因\"" % intent_id)}
        return {"ok": False, "error": msg, "gate": "budget", "code": "BUDGET"}

    headers = dict(headers or {})
    try:
        if not no_auth:
            import auth_context
            headers = auth_context.apply_headers(target.root, url, headers,
                                                 slot=session_slot)
    except Exception:
        pass
    headers.setdefault("User-Agent", DEFAULT_UA)
    data = body.encode("utf-8") if isinstance(body, str) and body else body
    send_url = _encode_url(url)
    req = urllib.request.Request(send_url, data=data, headers=headers, method=method)
    opener, guard = scoped_opener(target.hosts, no_follow=no_follow)
    status, resp_headers, text, final_url = None, {}, "", url
    err = ""
    raw = b""
    binary = False
    # v8.2.1 C-3：burst 的真正“同刻”必须发生在所有前置检查之后。
    # 预算/限速/策略/鉴权/opener 准备都可能耗时；如果 Barrier 放在
    # do_request 之前，客户端 t_send 看起来很齐，socket 实际发出却被
    # 这些前置步骤拉开。这里把 Barrier 移到 open 前，只对齐真正的发包。
    if sync_barrier is not None:
        try:
            sync_barrier.wait(timeout=max(1.0, float(sync_timeout or 10.0)))
        except Exception:
            pass
    if on_send is not None:
        try:
            on_send()
        except Exception:
            pass
    t0 = time.time()
    try:
        with opener.open(req, timeout=timeout) as r:
            status = getattr(r, "status", None)
            resp_headers = dict(r.headers.items())
            final_url = r.geturl()
            raw = r.read(max_body)
    except urllib.error.HTTPError as e:
        status = e.code
        resp_headers = dict(e.headers.items()) if e.headers else {}
        raw = e.read(max_body)
        final_url = getattr(e, "url", url)
    except Exception as e:  # noqa: BLE001
        # v7.7.3 FI-A02：网络失败必须立即释放预留，否则代理抖动 120s 内
        # remaining 假性归零，接着触发"预算耗尽"的误判。
        try:
            ledger.release(target.root, reserve_id)
        except Exception:
            pass
        err = "%s: %s" % (type(e).__name__, str(e)[:300])
        # P1-6：连接失败也必须写 action-trace，否则 watchdog 永远看不到 error。
        try:
            _trace(target, Action(id="probe", kind="http",
                                  params={"url": url, "method": method,
                                          "expected_status": expected_status}, budget=1),
                   {"ok": False, "status": None, "error": err,
                    "gate": "network", "redirect_blocked": guard.blocked,
                    "expected": bool(expected_status and None in expected_status)})
        except Exception:
            pass
        # v8.1.2 P0-5：连接层失败也落一条 channel 行，否则"通道全挂"看不出来。
        try:
            append_traffic(target, Action(id="probe", kind="http",
                                          params={"url": url, "method": method}),
                           type("O", (), {"status": 0, "body": err, "evidence": ""})(),
                           via=via, note=note, redirect=guard.blocked,
                           role=role, agent=agent, attribution=attribution,
                           role_source=role_source, body_sha=body_sha, dedupe_key=dkey,
                           rec_class="channel", grant_id=grant_id)
        except Exception:
            pass
        return {"ok": False, "error": err, "gate": "network", "url": url,
                "method": method, "redirect_blocked": guard.blocked,
                "verdict": "unreachable", "unreachable": True}
    elapsed_ms = round((time.time() - t0) * 1000.0, 1)
    # v7.7.3 FI-A05：读满 max_body 时不再假装是完整响应，Content-Length 更大就标 truncated。
    truncated = False
    try:
        declared = int(resp_headers.get("Content-Length") or -1)
        if declared > len(raw or b""):
            truncated = True
    except Exception:
        truncated = False
    # v7.7.3 FI-V03：二进制（xlsx/zip/字体）不能按 utf-8 丢掉再落盘，
    # 先按 bytes 收，能解码才当文本；解不了就单独存 .bin。
    ctype = ""
    for _k, _v in (resp_headers or {}).items():
        if str(_k).lower() == "content-type":
            ctype = str(_v).lower()
            break
    binary = (b"\x00" in (raw or b"")[:8192]
              or ctype.startswith(("application/octet-stream", "application/zip",
                                   "application/pdf", "application/vnd.",
                                   "image/", "audio/", "video/", "font/")))
    try:
        text = raw.decode("utf-8")
    except Exception:
        text = raw.decode("utf-8", "ignore")
        binary = True

    # v5.3 scheme 自愈：明文 HTTP 打到 TLS 端口时自动换 https 重试一次
    autocorrected = ""
    if method == "GET" and scope_util.looks_like_scheme_error(status, text) and url.startswith("http://"):
        alt = "https://" + url[len("http://"):]
        try:
            req2 = urllib.request.Request(alt, headers=headers, method=method)
            opener2, guard2 = scoped_opener(target.hosts, no_follow=no_follow)
            t0 = time.time()
            with opener2.open(req2, timeout=timeout) as r:
                r2 = r.read(max_body)
                s2, h2, f2 = getattr(r, "status", None), dict(r.headers.items()), r.geturl()
            raw = r2
            try:
                t2 = r2.decode("utf-8")
            except Exception:
                t2, binary = r2.decode("utf-8", "ignore"), True
            elapsed_ms = round((time.time() - t0) * 1000.0, 1)
            status, resp_headers, text, final_url = s2, h2, t2, f2
            url = alt
            autocorrected = "http->https"
            try:
                scope_util.set_scheme(target.root, urlsplit(alt).netloc, "https")
            except Exception:
                pass
        except urllib.error.HTTPError as e:
            status, resp_headers = e.code, dict(e.headers.items()) if e.headers else {}
            raw = e.read(max_body)
            try:
                text = raw.decode("utf-8")
            except Exception:
                text, binary = raw.decode("utf-8", "ignore"), True
            url, autocorrected = alt, "http->https"
        except Exception:
            pass

    ts = round(time.time(), 3)
    safe_body, n_body = secretscan.redact_text(text)
    safe_headers = {k: ("[redacted]" if k.lower() in secretscan.SENSITIVE_HEADERS else v)
                    for k, v in resp_headers.items()}
    fp = fingerprint.classify(status, safe_body, fingerprint.load_baselines(target.root))
    h = hashlib.sha256(_dump([method, url, ts]).encode("utf-8")).hexdigest()[:12]
    # v7.7.3 FI-V03：二进制原文单独落 .bin，文本证据里只留占位与校验和，
    # 保证 xlsx/zip/字体这类响应可以原样回放。
    resp_bin_rel = ""
    raw_sha = hashlib.sha256(raw or b"").hexdigest()
    if binary:
        try:
            bp = target_paths.evidence_dir(target, "resp") / ("%s.bin" % h)
            bp.parent.mkdir(parents=True, exist_ok=True)
            bp.write_bytes(raw)
            resp_bin_rel = bp.relative_to(target.root).as_posix()
        except Exception:
            resp_bin_rel = ""

    if isinstance(body, (bytes, bytearray)):
        body_text = bytes(body).decode("utf-8", "ignore")
    else:
        body_text = str(body or "")
    req_text = "%s %s HTTP/1.1\n%s\n\n%s" % (
        method, url,
        "\n".join("%s: %s" % (k, "[redacted]" if k.lower() in secretscan.SENSITIVE_HEADERS else v)
                  for k, v in headers.items()),
        secretscan.redact_text(body_text)[0])
    if binary:
        safe_body_view = "[binary %d bytes, sha256=%s, raw=%s]" % (
            len(raw or b""), raw_sha[:16], resp_bin_rel or "(未落盘)")
    else:
        safe_body_view = safe_body
    resp_text = "HTTP %s\n%s\n\n%s" % (
        status, "\n".join("%s: %s" % (k, v) for k, v in safe_headers.items()), safe_body_view)
    intent_id = str(intent_id or "").strip()
    # v8.1.1 P3：归属强制化。manual = 人工侦察/取证；其余没 intent 的一律 none。
    attribution = str(attribution or "").strip().lower()
    if attribution not in ("", "intent", "manual"):
        attribution = ""
    if not attribution:
        attribution = "intent" if intent_id else "none"
    rec = {
        "ts": ts, "ts_iso": _now(), "kind": "probe",
        "request": {"method": method, "url": url,
                    "headers": {k: ("[redacted]" if k.lower() in secretscan.SENSITIVE_HEADERS else v)
                                for k, v in headers.items()},
                    "body": secretscan.redact_text(body_text)[0]},
        "response": {"status": status, "headers": safe_headers, "body": safe_body_view,
                     "final_url": final_url,
                     "encoding": "binary" if binary else "utf-8",
                     "size": len(raw or b""), "sha256": raw_sha,
                     "raw_ref": resp_bin_rel, "truncated": truncated},
        "duration_ms": elapsed_ms,
        "scheme_autocorrected": autocorrected,
        "fingerprint": fp, "redirect_blocked": guard.blocked,
        "policy": decision.to_dict(), "redaction": {"findings": n_body},
    }
    if session_slot:
        rec["session_slot"] = session_slot
    if intent_id:
        rec["intent_id"] = intent_id
    rec["attribution"] = attribution
    rec["role"] = str(role or "")
    rec["role_source"] = str(role_source or "")
    rec["agent"] = str(agent or "")
    rec["body_sha"] = body_sha
    rec["dedupe_key"] = dkey
    rec["request"]["body_sha256"] = body_sha
    # v8.1.1 P8：fork 出来的副本，账本行要带 fork_id，否则审计分不清谁发的包。
    fork_id = str((target.manifest or {}).get("fork_id") or "").strip()
    if fork_id:
        rec["fork_id"] = fork_id
    # v8.1.1 P7：取证抓取单列一类，budget 里不占 used_attack；
    # 但 404/5xx 不是“拿到证据”，而是盲猜路径/通道失败，必须计回配额。
    evidence_class_eff = _evidence_class_for_status(status) if evidence_only else ""
    if evidence_only:
        rec["class"] = evidence_class_eff
        rec["max_body"] = max_body
        if evidence_class_eff != "evidence_fetch":
            rec["evidence_only_failed"] = True
    # v7.7.2 P0-1：确实脱敏过才留原文，供凭据链回溯与复现。
    if n_body:
        raw_ref = _write_raw(target, h, text)
        if raw_ref:
            rec["raw_ref"] = raw_ref
    rel_action, rel_resp = _write_evidence(target, h, rec, req_text, resp_text)

    traffic_note = note or ""
    traffic_rec = {
        "ts": ts, "ts_iso": _now(), "method": method, "url": url, "status": status,
        "bytes": len(raw or b""), "evidence": rel_action, "duration_ms": elapsed_ms,
        "resp_evidence": rel_resp, "via": via,
        "location": final_url if final_url != url else "",
        "fingerprint": fp["sha"], "sha": fp["sha"], "wall": fp["wall"],
        "verdict": fp["verdict"], "title": fp["title"], "note": traffic_note,
        "redirect": guard.blocked,
    }
    if session_slot:
        traffic_rec["session_slot"] = session_slot
    if intent_id:
        traffic_rec["intent_id"] = intent_id
    traffic_rec["attribution"] = attribution
    traffic_rec["role"] = str(role or "")
    traffic_rec["role_source"] = str(role_source or "")
    traffic_rec["body_sha"] = body_sha
    traffic_rec["dedupe_key"] = dkey
    # 会话登录：Set-Cookie 在证据里会被脱敏，单独以 0600 暂存给 auth_context 读一次
    if session_class == "user_creds":
        raw_sc = ""
        for k, v in (resp_headers or {}).items():
            if str(k).lower() == "set-cookie":
                raw_sc = str(v)
                break
        if raw_sc:
            try:
                auth_dir = Path(target_paths.target_dir(target)) / "auth"
                auth_dir.mkdir(parents=True, exist_ok=True)
                pc = auth_dir / ".pending_cookie"
                make_writable(pc)
                if pc.exists():
                    restrict(pc)
                pc.write_text(raw_sc, encoding="utf-8")
                restrict(pc)
                # 登录成功即写入会话，后续 probe 自动带 Cookie；不靠 redacted 证据回读。
                pair = raw_sc.split(";", 1)[0]
                if "=" in pair:
                    ck, cv = pair.split("=", 1)
                    import auth_context
                    auth_context.put_session(
                        target.root, urlsplit(url).netloc.lower(),
                        {ck.strip(): cv.strip()}, evidence=rel_action,
                        status="verified", slot=session_slot)
            except Exception as exc:
                # v8.0.4：会话落盘失败不得静默。登录 200 但 session.json 没写进去，
                # 表现是后续请求全 401，必须留下可查的记录。
                _note_session_error(target, "cookie_session", exc, url)
        # 这里用的是内存里的原文 text，不依赖 evidence/resp 的脱敏版回读。
        tok = ""
        try:
            j = None
            if isinstance(text, str) and text.strip().startswith(("{", "[")):
                try:
                    j = json.loads(text)
                except Exception:
                    j = None
            tok_path = str(((target.scope or {}).get("auth") or {}).get("token_json_path") or "")
            tok = _json_token(j, tok_path)
            if tok:
                import auth_context
                auth_context.inject_bearer(target.root, tok,
                                          host=urlsplit(url).netloc.lower(),
                                          evidence=rel_action, slot=session_slot)
                rec.setdefault("session", {})["bearer_injected"] = True
                rec["session"]["token_len"] = len(tok)
                # 证据文件已在上一步落盘；补写一次让 action.json 记得"凭据在此捕获"
                evidence_store.write_json_file(
                    target_paths.evidence_dir(target, "action") / ("%s.json" % h),
                    rec, target=target, intent_id=intent_id,
                    role=str(role or "Body"),
                    agent=str(agent or role or "body"),
                    ts=str(rec.get("ts_iso") or _now()))
        except Exception as exc:
            tok = ""
            _note_session_error(target, "bearer_session", exc, url)
    # v7.7.3 FI-C01：出站代理故障会朝所有站点回同样的 503 小包（~98B），过去被当成
    # "目标不可达"写进结论。带 envoy 标记的固定形状响应单独标 channel_error，
    # 明确它证明的是本机出口有问题，不是目标状态。
    channel_error = False
    if status == 503:
        hdr_l = {str(k).lower(): str(v) for k, v in (resp_headers or {}).items()}
        proxy_mark = (hdr_l.get("server", "").lower() == "envoy"
                      or any(k.startswith("x-envoy-") for k in hdr_l))
        body_l = (text or "")[:600].lower()
        envoy_body = ("upstream connect error" in body_l
                      or "no healthy upstream" in body_l
                      or "reset reason:" in body_l)
        channel_error = bool(proxy_mark and envoy_body)
    # v8.1.2 P0-5：把"没打到"从"测过了"里剥出来。网关 5xx / 出口故障 / 连接层失败
    # 一律算 unreachable，进通道健康度统计，不参与 ruled_out。
    unreachable = bool(channel_error or status in (502, 503, 504, 520, 521, 522, 523, 524))
    rec_class_eff = ""
    if evidence_only:
        rec_class_eff = evidence_class_eff
    elif rec_class:
        rec_class_eff = rec_class
    elif unreachable:
        rec_class_eff = "channel"
    elif channel_check:
        rec_class_eff = "channel-probe"
    action_params = {"url": url, "method": method,
                     "expected_status": expected_status}
    expected_hit = bool(expected_status and status in expected_status)
    if intent_id:
        action_params["intent_id"] = intent_id
    if session_slot:
        action_params["session_slot"] = session_slot
    append_traffic(target, Action(id="probe", kind="http", params=action_params),
                   type("O", (), {"status": status, "body": text, "evidence": rel_action})(),
                   via=via, note=traffic_note, redirect=guard.blocked,
                   role=role, agent=agent, attribution=attribution,
                   role_source=role_source, body_sha=body_sha, dedupe_key=dkey,
                   rec_class=rec_class_eff,
                   grant_id=grant_id)
    _trace(target, Action(id="probe", kind="http", params=action_params,
                          budget=1, description=note),
           {"ok": True, "status": status, "evidence": rel_action,
            "error": "", "verdict": fp["verdict"], "wall": fp["wall"],
            "expected": expected_hit,
            "redirect_blocked": guard.blocked})
    return {
        "ok": True, "status": status, "method": method, "url": url,
        "final_url": final_url, "bytes": len(raw or b""),
        "time_ms": elapsed_ms, "elapsed_ms": elapsed_ms,
        "verdict": ("unreachable" if unreachable else
                    ("channel_error" if channel_error else fp["verdict"])),
        "wall": fp["wall"], "channel_error": channel_error,
        "unreachable": unreachable,
        "title": fp["title"], "sha": fp["sha"], "evidence": rel_action,
        "req": target_paths.evidence_dir(target, "req").joinpath("%s.txt" % h)
        .relative_to(target.root).as_posix(),
        "resp": rel_resp, "body_path": rel_resp, "resp_raw": resp_bin_rel,
        "resp_sha256": raw_sha, "binary": binary, "truncated": truncated,
        "redirect_blocked": guard.blocked, "note": note,
        "intent_id": intent_id, "expected": expected_hit,
        "scheme_autocorrected": autocorrected,
        "role": str(role or ""), "role_source": str(role_source or ""),
        "body_sha": body_sha, "dedupe_key": dkey, "dedupe": False,
        "class": evidence_class_eff if evidence_only else "",
        "max_body": max_body,
        "hint": ("目标返回 401：若你是子代理，先 body.py role refresh（宽限内）"
                 "或 role hello --resume 再重试；不要把 401 当结论"
                 if status == 401 else ""),
        "body_excerpt": ("" if binary else safe_body[:200]),
        "body_note": ("channel_error: 本机出口返回代理 503，不能据此判定目标状态"
                      if channel_error else ""),
    }


def _range_total(headers):
    for k, v in (headers or {}).items():
        if str(k).lower() != "content-range":
            continue
        m = re.search(r"/(\d+)\s*$", str(v))
        if m:
            return int(m.group(1))
    return 0


def _resp_bytes(target, rec):
    raw_ref = str(rec.get("resp_raw") or "")
    if raw_ref:
        p = Path(target.root) / raw_ref
        if p.exists():
            return p.read_bytes()
    rel = str(rec.get("resp") or "")
    if rel:
        p = Path(target.root) / rel
        if p.exists():
            raw = p.read_bytes()
            cut = raw.find(b"\r\n\r\n")
            if cut < 0:
                cut = raw.find(b"\n\n")
            if cut >= 0:
                return raw[cut + (4 if raw[cut:cut + 4] == b"\r\n\r\n" else 2):]
    return b""


def fetch(target, url, out="", chunk=262144, verify_sha="", max_bytes=0,
          intent_id="", timeout=30.0, allow_wall=False):
    """P1-10r：Range 分段取证下载。

    服务端支持 206 时按 chunk 逐段拉，边拉边写；不支持 Range 时退回单次 GET。
    每段都走 do_request，因此限速/预算/约束/账本一条不少。
    """
    if isinstance(target, (str, Path)):
        target = _target(target)
    try:
        chunk = max(4096, min(int(chunk or 262144), 2_000_000))
    except Exception:
        chunk = 262144
    try:
        max_bytes = int(max_bytes or 0)
    except Exception:
        max_bytes = 0
    # 输出路径必须在 target 内，防止把取证文件写到证据目录之外。
    root = Path(target.root).resolve()
    if not out:
        name = Path(urlsplit(url).path).name or "download.bin"
        out = str(target_paths.evidence_dir(target, "blob") / name)
    op = Path(out)
    if not op.is_absolute():
        op = root / op
    try:
        op.resolve().relative_to(root)
    except Exception:
        return {"ok": False, "error": "输出路径必须位于 target 目录内: %s" % op,
                "gate": "path", "code": "PATH_ESCAPE"}
    op.parent.mkdir(parents=True, exist_ok=True)
    tmp = op.with_suffix(op.suffix + ".part")
    total = 0
    start = 0
    chunks = 0
    sha = hashlib.sha256()
    range_supported = False
    last_status = 0
    with tmp.open("wb") as fh:
        while True:
            end = start + chunk - 1
            res = do_request(target, url, method="GET",
                             headers={"Range": "bytes=%d-%d" % (start, end)},
                             note="range:%d-%d" % (start, end),
                             max_body=max(chunk + 1, 2_000_000), timeout=timeout,
                             evidence_only=True, attribution="manual",
                             intent_id=intent_id)
            if not res.get("ok"):
                try:
                    tmp.unlink()
                except Exception:
                    pass
                return res
            status = int(res.get("status") or 0)
            last_status = status
            hdrs = res.get("headers") or {}
            # 404/5xx 不是取证成功；以前 fetch 对 404 也返回 ok=true，导致 Worker
            # 以为抓到了文件、在 404 路径清单上无限“取证”。必须硬失败并计配额。
            if status == 0 or (status >= 400 and status != 416):
                try:
                    tmp.unlink()
                except Exception:
                    pass
                return {"ok": False, "schema": "probe-fetch/v1", "url": url,
                        "status": status, "gate": "target",
                        "code": ("FETCH_HTTP_%d" % status) if status else "FETCH_FAILED",
                        "error": ("取证抓取失败：HTTP %d（未保存文件，失败取证已计入 intent 配额）" % status)
                                 if status else "取证抓取失败：无 HTTP 响应"}
            if status == 416:
                break
            # P1-4：登录/错误/拦截/软 404 页不是取证成功。以前只拦 HTTP>=400，
            # 200 的登录墙/软 404 被当文件保存，Worker 拿着“错误页.bin”继续分析。
            _verdict = str(res.get("verdict") or "")
            if not allow_wall and (_verdict in WALL_VERDICTS or res.get("unreachable")):
                try:
                    tmp.unlink()
                except Exception:
                    pass
                return {"ok": False, "schema": "probe-fetch/v1", "url": url,
                        "status": status, "gate": "target",
                        "code": "FETCH_WALL_PAGE", "verdict": _verdict,
                        "wall": res.get("wall"), "title": res.get("title") or "",
                        "error": "取证抓取拿到的是登录/错误/拦截页（verdict=%s），未保存为文件；"
                                 "确认确需保存该页面请加 --allow-wall" % (_verdict or "wall"),
                        "hint": "换真实资源 URL，或显式 --allow-wall 保存该页面作证据"}
            total = _range_total(hdrs) or total
            raw = _resp_bytes(target, res)
            if status == 206:
                range_supported = True
                if not raw:
                    break
                fh.write(raw)
                start += len(raw)
                chunks += 1
                sha.update(raw)
                if total and start >= total:
                    break
                if len(raw) < chunk:
                    break
            else:
                # 服务端忽略了 Range：这一份就是完整响应。
                for k, v in (hdrs or {}).items():
                    if str(k).lower() == "content-length":
                        try:
                            total = int(str(v).strip()) or total
                        except Exception:
                            pass
                if raw:
                    fh.write(raw)
                    sha.update(raw)
                    chunks += 1
                    start += len(raw)
                break
            if max_bytes and start >= max_bytes:
                break
            if chunks >= 1000:
                break
    got = sha.hexdigest()
    if verify_sha and str(verify_sha).lower() != got:
        try:
            tmp.unlink()
        except Exception:
            pass
        return {"ok": False, "error": "sha256 不匹配：期望 %s 实际 %s" % (verify_sha, got),
                "gate": "integrity", "code": "SHA256_MISMATCH",
                "size": start, "sha256": got}
    tmp.replace(op)
    return {"ok": True, "schema": "probe-fetch/v1", "path": str(op),
            "rel": op.resolve().relative_to(root).as_posix(),
            "url": url, "status": last_status,
            "size": start, "chunks": chunks, "sha256": got,
            "range_supported": range_supported,
            "content_length": total or start,
            "complete": (not total) or start >= total,
            "truncated": bool(total and start < total)}


def _parse_headers(items):
    out = {}
    for item in items or []:
        if ":" not in item:
            raise SystemExit("--header 需要 'Name: value' 格式: %r" % item)
        k, v = item.split(":", 1)
        out[k.strip()] = v.strip()
    return out


def _json_print(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _exit_for(res):
    if res.get("ok"):
        return 0
    gate = res.get("gate")
    if gate in ("scope", "policy", "budget", "rate", "kill_switch", "lab", "campaign"):
        return 2
    if gate == "human_gate":
        return 3
    return 1


def _build_multipart(fields, files):
    """v7.7.3 FI-W05：probe 没有 multipart，上传类测试只能靠外挂 curl。

    fields: [(name, value)]；files: [(name, path)]。返回 (bytes, content_type)。
    """
    boundary = "----BodyForm%s" % uuid.uuid4().hex
    chunks = []
    for name, value in fields or []:
        chunks.append(("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n"
                       % (boundary, name, value)).encode("utf-8"))
    for name, path in files or []:
        fp = Path(path)
        chunks.append(("--%s\r\nContent-Disposition: form-data; name=\"%s\"; filename=\"%s\"\r\n"
                       "Content-Type: application/octet-stream\r\n\r\n"
                       % (boundary, name, fp.name)).encode("utf-8"))
        chunks.append(fp.read_bytes())
        chunks.append(b"\r\n")
    chunks.append(("--%s--\r\n" % boundary).encode("utf-8"))
    return b"".join(chunks), "multipart/form-data; boundary=%s" % boundary


def _check_intent_for_probe(target, intent_id, agent="", attribution="", note=""):
    """v8.3.2 R2-7（PV-1..3）：探针必须挂在 running intent 上。

    - 显式 --intent：intent 必须存在且状态 running（open/blocked/done 一律拒），
      否则 probe 结果会挂到未领取的意图上，配额/归属/结论全失真；
    - 团队模式（target 有角色收据 receipts）下未给 --intent 直接拒绝；
      人工侦察用 --attribution manual --note 说明；无收据的 legacy/单测目标保持兼容。
    """
    iid = str(intent_id or "").strip()
    if iid:
        try:
            import graph as graph_mod
            node = graph_mod.get(target, iid)
        except Exception as exc:              # noqa: BLE001
            return {"ok": False, "schema": "probe-refused/v1", "gate": "intent",
                    "code": "INTENT_LOOKUP_FAILED",
                    "error": "intent 查询失败：%s" % str(exc)[:200],
                    "fix": "检查 graph.json 并重试：body.py --target %s intent list" % target}
        if node is None or node.get("kind") != "intent":
            return {"ok": False, "schema": "probe-refused/v1", "gate": "intent",
                    "code": "INTENT_NOT_FOUND",
                    "error": "intent %s 不存在于 graph（--intent 必须是已 dispatch 的 intent 节点）" % iid,
                    "fix": "body.py --target %s intent list 查有效 intent，再 --intent <id>" % target}
        st = str(node.get("state") or "")
        if st != "running":
            return {"ok": False, "schema": "probe-refused/v1", "gate": "intent",
                    "code": "INTENT_NOT_RUNNING",
                    "error": "intent %s 当前状态=%s，probe 只允许挂 running intent"
                             "（先 body.py intent claim --id %s --agent %s）"
                             % (iid, st, iid, str(agent or "<agent>")),
                    "fix": "先领取或换 running intent：body.py --target %s intent claim "
                           "--id %s --agent %s" % (target, iid,
                                                   str(agent or "<agent>"))}
        return None
    if str(attribution or "").strip().lower() == "manual" and str(note or "").strip():
        return None
    enforced = False
    try:
        receipts = roles_runtime.load_receipts(target).get("receipts") or {}
        enforced = bool(receipts)
    except Exception:
        enforced = False
    if enforced:
        return {"ok": False, "schema": "probe-refused/v1", "gate": "intent",
                "code": "INTENT_REQUIRED",
                "error": "团队模式下 probe send/batch 必须 --intent <running intent>；"
                         "人工侦察请加 --attribution manual --note ...",
                "fix": "body.py --target %s intent list 找 running intent 后加 --intent <id>"
                       % target}
    return None


def _intent_test_class(target, intent_id):
    """v8.3.3 R3（GT-7）：从 running intent 的 payload 取 test_class。"""
    iid = str(intent_id or "").strip()
    if not iid:
        return ""
    try:
        import graph as graph_mod
        node = graph_mod.get(target, iid) or {}
        return str((node.get("payload") or {}).get("test_class") or "")
    except Exception:
        return ""


def _check_requirements_for_probe(target, test_class, method, url, role="",
                                  two_accounts=False, intent_id="", baseline=False):
    """v8.3.3 R3（GT-7）：judge_only 条件化后，probe 对 requires 硬拦。

    以前 judge_only 只是 skill 表里的软标签，probe 完全不看；现在按
    write_auth / verifier / two_accounts 三个条件之一不满足即拒绝并给 fix。
    P1-5：--baseline 只对 GET/HEAD 豁免 two_accounts（只读对照），写请求/确认型仍需双账号。
    """
    tc = str(test_class or "").strip()
    if not tc:
        tc = _intent_test_class(target, intent_id)
    if not tc:
        return None
    try:
        import skill_broker
        res = skill_broker.check_requirements(
            target, tc, method=method, url=url, role=role,
            two_accounts=two_accounts, baseline=baseline)
    except Exception:
        return None
    if res.get("ok", True):
        return None
    return {"ok": False, "schema": "probe-refused/v1", "gate": "requirements",
            "code": "REQUIRES_NOT_MET", "test_class": tc,
            "requires": res.get("requires") or [],
            "missing": res.get("missing") or [],
            "error": "test_class=%s 的前置条件未满足：缺 %s（requires=%s）"
                     % (tc, "、".join(res.get("missing") or []),
                        "/".join(res.get("requires") or [])),
            "fix": res.get("fix") or "满足 requires 后重试，或改派其他 test_class"}


def _attach_role_source(args):
    """args.body_role 来自 --role / BODY_ROLE / 默认 Worker，并记录 role_source。"""
    passed = getattr(args, "body_role", None)
    if passed:
        args.role_source = "arg"
        return
    env_role = str(os.environ.get("BODY_ROLE", "") or "").strip()
    if env_role:
        args.body_role, args.role_source = env_role, "env"
    else:
        args.body_role, args.role_source = "Worker", "default"


def cmd_send(args):
    target = _target(args.target)
    # v8.1.1 P3：--attribution manual 必须写 --note（人工探针要能自证）
    attr = str(getattr(args, "attribution", "") or "").strip().lower()
    if attr == "manual" and not str(getattr(args, "note", "") or "").strip():
        _json_print({"ok": False, "code": "ATTRIBUTION_NOTE_REQUIRED",
                     "error": "--attribution manual 必须同时给 --note 说明这是人工侦察/取证"})
        return 2
    # v8.3.2 R2-7：--intent 必须存在且 running；团队模式无 --intent 拒绝
    iprob = _check_intent_for_probe(target, getattr(args, "intent", ""),
                                    agent=getattr(args, "agent", ""), attribution=attr,
                                    note=getattr(args, "note", ""))
    if iprob:
        _json_print(iprob)
        return 2
    # v8.3.3 R3（GT-7）：requires（write_auth/verifier/two_accounts）硬拦
    rprob = _check_requirements_for_probe(
        target, getattr(args, "test_class", ""), getattr(args, "method", "GET"),
        getattr(args, "url", ""), role=getattr(args, "body_role", ""),
        two_accounts=bool(getattr(args, "two_accounts", False)),
        intent_id=getattr(args, "intent", ""),
        baseline=bool(getattr(args, "baseline", False)))
    if rprob:
        _json_print(rprob)
        return 2
    # v7.5.0：看门狗前置——连续 5xx/429、连接失败率超阈值时直接拒绝发包。
    # 这是框架对 agent 的约束，不是自动扫描的一部分。
    try:
        from watchdog import Watchdog
        wd = Watchdog(args.target)
        stop, reason = wd.evaluate()
        if stop:
            _json_print({"ok": False, "schema": "probe-refused/v1",
                         "code": "WATCHDOG_STOP", "reason": reason,
                         "hint": "检查 action-trace、目标状态和网络；确认后重试"})
            return 2
    except Exception:  # 看门狗缺失不应阻断正常发包
        pass
    body = args.body
    if args.body_file:
        # v7.7.3 FI-W05：二进制请求体按 bytes 读，不能 utf-8 解码后再发。
        body = Path(args.body_file).read_bytes()
    headers = _parse_headers(args.header)
    forms = getattr(args, "form", None) or []
    files = getattr(args, "file", None) or []
    if forms or files:
        fields, file_fields = [], []
        for item in forms:
            if "=" not in item:
                return _json_print({"ok": False, "error": "--form 需要 name=value: %r" % item}) or 2
            k, v = item.split("=", 1)
            fields.append((k, v))
        for item in files:
            if "=" not in item:
                return _json_print({"ok": False, "error": "--file 需要 name=path: %r" % item}) or 2
            k, v = item.split("=", 1)
            file_fields.append((k, v))
        body, ctype = _build_multipart(fields, file_fields)
        headers.setdefault("Content-Type", ctype)
    res = do_request(target, args.url, args.method, headers, body,
                     note=args.note, allow_write=args.allow_write,
                     timeout=args.timeout, extend=args.extend_budget,
                     extend_by=args.extend_by, force=args.force,
                     via="probe.py send", allow_poc=bool(getattr(args, "allow_poc", False)),
                     session_class=getattr(args, "session_class", ""),
                     intent_id=getattr(args, "intent", ""),
                     expect_status=getattr(args, "expect_status", ""),
                     no_follow=bool(getattr(args, "no_follow", False)),
                     role=getattr(args, "body_role", ""),
                     agent=getattr(args, "agent", ""),
                     role_source=getattr(args, "role_source", ""),
                     session_slot=getattr(args, "session_slot", ""),
                     attribution=getattr(args, "attribution", ""),
                     evidence_only=bool(getattr(args, "evidence_only", False)),
                     reuse=bool(getattr(args, "reuse", False)),
                     dedupe=not bool(getattr(args, "no_dedupe", False)),
                     max_body=int(getattr(args, "max_body", 0)
                                  or EVIDENCE_BODY_LIMIT),
                     lane=str(getattr(args, "lane", "") or ""),
                     skip_rate=False,
                     channel_check=bool(getattr(args, "channel_check", False)))
    _json_print(res)
    return _exit_for(res)


def cmd_burst(args):
    """v8.1.2 P0-1：同一瞬间 N 发（需要 concurrency_grant）。"""
    target = _target(args.target)
    headers = _parse_headers(args.header)
    body = Path(args.body_file).read_bytes() if getattr(args, "body_file", None) else args.body
    res = burst(target, args.url, n=int(args.n or 5), method=args.method,
                headers=headers, body=body, note=args.note, timeout=args.timeout,
                intent_id=getattr(args, "intent", ""),
                role=getattr(args, "body_role", ""),
                agent=getattr(args, "agent", ""),
                session_slot=getattr(args, "session_slot", ""),
                grant_id=getattr(args, "grant", ""),
                window_ms=float(getattr(args, "window_ms", 100.0) or 100.0))
    _json_print(res)
    return 0 if res.get("ok") else 3


def cmd_batch(args):
    """v7.7.1 P2-3：一次进程发 N 条，省掉重复的启动 + 全量 import。

    实测单条 7.7 秒里，约 6.7 秒花在进程启动、模块加载和落证据上。
    batch 只省"启动成本"：每条仍然走 do_request，scope / 预算 / min_gap /
    写方法边界 / 证据链一个都不少——它不是一个绕过闸门的快速通道。
    """
    target = _target(args.target)
    try:
        from watchdog import Watchdog
        wd = Watchdog(args.target)
        stop, reason = wd.evaluate()
        if stop:
            _json_print({"ok": False, "schema": "probe-refused/v1",
                         "code": "WATCHDOG_STOP", "reason": reason,
                         "hint": "检查 action-trace、目标状态和网络；确认后重试"})
            return 2
    except Exception:
        pass
    path = Path(args.file)
    if not path.is_file():
        _json_print({"ok": False, "schema": "probe-batch/v1",
                     "code": "FILE_NOT_FOUND", "error": "文件不存在: %s" % path})
        return 2
    items, parse_errors = [], []
    text = path.read_text(encoding="utf-8", errors="ignore")
    for line_no, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            obj = json.loads(s)
        except Exception as exc:
            parse_errors.append({"line": line_no, "error": str(exc)})
            continue
        if isinstance(obj, dict) and obj.get("url"):
            items.append(obj)
        else:
            parse_errors.append({"line": line_no, "error": "缺少 url"})
    if getattr(args, "limit", 0) and args.limit > 0:
        items = items[:args.limit]
    if not items:
        _json_print({"ok": False, "schema": "probe-batch/v1",
                     "code": "NO_ITEMS", "error": "没有可发的请求",
                     "parse_errors": parse_errors[:20]})
        return 2
    results = []
    t0 = time.time()
    for i, it in enumerate(items, 1):
        one0 = time.time()
        item_attr = str(it.get("attribution") or getattr(args, "attribution", "") or "")
        item_intent = str(it.get("intent") or getattr(args, "intent", "") or "")
        iprob = _check_intent_for_probe(target, item_intent,
                                        agent=getattr(args, "agent", ""),
                                        attribution=item_attr,
                                        note=str(it.get("note") or ""))
        if iprob:
            results.append({
                "seq": i, "url": it.get("url"),
                "method": str(it.get("method") or "GET").upper(),
                "ok": False, "status": None, "gate": iprob.get("gate") or "intent",
                "code": iprob.get("code") or "INTENT_REJECTED",
                "evidence": "", "error": iprob.get("error") or "",
                "fix": iprob.get("fix") or "", "ms": 0,
            })
            if getattr(args, "stop_on_error", False):
                break
            continue
        rprob = _check_requirements_for_probe(
            target, str(it.get("test_class") or getattr(args, "test_class", "") or ""),
            str(it.get("method") or "GET"), str(it.get("url") or ""),
            role=getattr(args, "body_role", ""),
            two_accounts=bool(it.get("two_accounts",
                                     getattr(args, "two_accounts", False))),
            intent_id=item_intent,
            baseline=bool(it.get("baseline", getattr(args, "baseline", False))))
        if rprob:
            results.append({
                "seq": i, "url": it.get("url"),
                "method": str(it.get("method") or "GET").upper(),
                "ok": False, "status": None, "gate": "requirements",
                "code": rprob.get("code") or "REQUIRES_NOT_MET",
                "evidence": "", "error": rprob.get("error") or "",
                "fix": rprob.get("fix") or rprob.get("error") or "", "ms": 0,
            })
            if getattr(args, "stop_on_error", False):
                break
            continue
        headers = it.get("headers") or []
        if isinstance(headers, dict):
            headers = ["%s: %s" % (k, v) for k, v in headers.items()]
        res = do_request(
            target, str(it.get("url") or ""), str(it.get("method") or "GET"),
            _parse_headers(headers), it.get("body"),
            note=str(it.get("note") or ("batch #%d" % i)),
            allow_write=bool(it.get("allow_write", args.allow_write)),
            timeout=float(it.get("timeout") or args.timeout),
            extend=args.extend_budget, extend_by=args.extend_by,
            force=bool(it.get("force", args.force)),
            via="probe.py batch",
            allow_poc=bool(it.get("allow_poc", getattr(args, "allow_poc", False))),
            intent_id=item_intent,
            expect_status=it.get("expect_status", getattr(args, "expect_status", "")),
            no_follow=bool(it.get("no_follow", getattr(args, "no_follow", False))),
            role=getattr(args, "body_role", ""), agent=getattr(args, "agent", ""),
            role_source=getattr(args, "role_source", ""),
            session_slot=str(it.get("session_slot") or getattr(args, "session_slot", "")),
            attribution=item_attr,
            dedupe=not bool(it.get("no_dedupe", getattr(args, "no_dedupe", False))))
        results.append({
            "seq": i, "url": it.get("url"),
            "method": str(it.get("method") or "GET").upper(),
            "ok": bool(res.get("ok")), "status": res.get("status"),
            "gate": res.get("gate") or "", "code": res.get("code") or "",
            "evidence": res.get("evidence") or "",
            "ms": int((time.time() - one0) * 1000),
        })
        if getattr(args, "stop_on_error", False) and not res.get("ok"):
            break
    total = time.time() - t0
    ok_n = sum(1 for r in results if r["ok"])
    _json_print({
        "schema": "probe-batch/v1", "ok": ok_n == len(results),
        "total": len(results), "ok_count": ok_n, "failed": len(results) - ok_n,
        "elapsed_ms": int(total * 1000),
        "avg_ms": int(total * 1000 / max(1, len(results))),
        "results": results, "parse_errors": parse_errors[:20],
    })
    return 0 if ok_n == len(results) else 2


def _load_plan(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data.get("items") if isinstance(data, dict) else data
    if not isinstance(items, list) or not items:
        raise SystemExit("plan 必须是 {items:[...]} 或数组，且非空")
    return items


def _judge(item, res):
    exp = item.get("expected") or {}
    reasons, hit = [], True
    if not res.get("ok"):
        return False, [res.get("error") or "request failed"]
    status = int(res.get("status") or 0)
    wants = exp.get("status")
    if wants is not None:
        want = wants if isinstance(wants, list) else [wants]
        if status not in [int(w) for w in want]:
            hit = False
            reasons.append("status=%s 不在 %s" % (status, want))
    contains = exp.get("body_contains") or item.get("body_contains") or []
    if isinstance(contains, str):
        contains = [contains]
    text = res.get("body_excerpt") or ""
    for s in contains:
        if s not in text:
            hit = False
            reasons.append("body 不含 %r" % s)
    not_contains = exp.get("body_not_contains") or []
    if isinstance(not_contains, str):
        not_contains = [not_contains]
    for s in not_contains:
        if s in text:
            hit = False
            reasons.append("body 含 %r" % s)
    if res.get("verdict") in WALL_VERDICTS:
        hit = False
        reasons.append("verdict=%s（墙/拒绝），不算命中" % res.get("verdict"))
    if not reasons:
        reasons.append("status=%s verdict=%s" % (status, res.get("verdict")))
    return hit, reasons


def cmd_verify(args):
    target = _target(args.target)
    items = _load_plan(args.plan)[: min(20, max(1, args.max))]
    results = []
    for item in items:
        if isinstance(item, str):
            item = {"url": item}
        url = item.get("url") or ""
        method = str(item.get("method") or "GET").upper()
        res = do_request(target, url, method, item.get("headers") or {},
                         item.get("body"), note=item.get("note") or "verify",
                         allow_write=args.allow_write,
                         timeout=args.timeout, via="probe.py verify",
                         role=getattr(args, "body_role", ""), agent=getattr(args, "agent", ""))
        hit, reasons = _judge(item, res)
        results.append({
            "url": url, "method": method, "ok": bool(res.get("ok")),
            "status": res.get("status"), "verdict": res.get("verdict"),
            "wall": res.get("wall"), "hit": hit, "reasons": reasons,
            "evidence": res.get("evidence"), "error": res.get("error") or "",
        })
        if res.get("gate") == "budget":
            results.append({"ok": False, "error": "budget exhausted", "stop": True})
            break
    digest = hashlib.sha256(_dump([r.get("url") for r in results]).encode("utf-8")).hexdigest()[:12]
    out = target_paths.evidence_dir(target, "verify") / ("verify-%s.json" % digest)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = {"schema": "probe-verify/v1", "ts": _now(), "target": str(target.root),
               "plan": str(Path(args.plan).resolve()), "results": results}
    evidence_store.write_json_file(
        out, payload, target=target,
        intent_id=str(getattr(args, "intent", "") or ""),
        role=str(getattr(args, "body_role", "") or "Verifier"),
        agent=str(getattr(args, "agent", "") or "verifier"), ts=_now())
    _json_print({"ok": True, "hits": sum(1 for r in results if r.get("hit")),
                 "total": len([r for r in results if "url" in r]),
                 "evidence": out.relative_to(target.root).as_posix(), "results": results})
    return 0


def cmd_dirs(args):
    target = _target(args.target)
    paths = [ln.strip() for ln in Path(args.paths_file).read_text(encoding="utf-8").splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    if len(paths) > 30:
        _json_print({"ok": False, "error": "paths 超过 30 条；不内置大字典，请缩小到显式面"})
        return 2
    scope = json.loads(target_paths.scope_path(target).read_text(encoding="utf-8"))
    base = "%s://%s" % (scope.get("scheme") or "http", (scope.get("hosts") or [""])[0])
    results = []
    for p in paths:
        res = do_request(target, base + (p if p.startswith("/") else "/" + p), "GET",
                         note="dirs",
                         timeout=args.timeout, via="probe.py dirs",
                         role=getattr(args, "body_role", ""), agent=getattr(args, "agent", ""))
        results.append({"path": p, "ok": bool(res.get("ok")), "status": res.get("status"),
                        "verdict": res.get("verdict"), "wall": res.get("wall"),
                        "evidence": res.get("evidence")})
        if res.get("gate") == "budget":
            results.append({"ok": False, "error": "budget exhausted"})
            break
    _json_print({"ok": True, "total": len(results), "results": results})
    return 0


def cmd_wall(args):
    target = _target(args.target)
    if args.from_evidence:
        text = Path(args.from_evidence).read_text(encoding="utf-8", errors="ignore")
        fp = fingerprint.classify_evidence(text, fingerprint.load_baselines(target.root))
    elif args.sha:
        fp = {"sha": args.sha, "status": args.status or 200, "title": "", "len": 0}
    else:
        _json_print({"ok": False, "error": "需要 --from-evidence 或 --sha"})
        return 2
    bl = fingerprint.register(target, args.kind, fp, url=args.url or "", note=args.note or "")
    _json_print({"ok": True, "kind": args.kind, "sha": fp["sha"],
                 "registered": len(bl.get(args.kind) or {})})
    return 0


def cmd_repair(args):
    target = _target(args.target)
    res = fingerprint.repair_traffic(target, write=not args.dry_run)
    _json_print(res)
    return 0 if not res.get("unrecoverable") else 1


def cmd_backfill(args):
    target = _target(args.target)
    p = target_paths.traffic_path(target)
    total = filled = 0
    verdicts = {}
    rows = []
    if p.exists():
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            total += 1
            if "sha" not in o and o.get("evidence"):
                ep = target / o["evidence"]
                if ep.exists():
                    try:
                        rec = json.loads(ep.read_text(encoding="utf-8"))
                        fp = fingerprint.classify(
                            (rec.get("response") or {}).get("status"),
                            (rec.get("response") or {}).get("body") or "",
                            fingerprint.load_baselines(target.root))
                        o.update(sha=fp["sha"], title=fp["title"], wall=fp["wall"],
                                 verdict=fp["verdict"])
                        filled += 1
                    except Exception:
                        pass
            verdicts[o.get("verdict", "?")] = verdicts.get(o.get("verdict", "?"), 0) + 1
            rows.append(o)
    if rows and not args.dry_run and filled:
        tmp = p.with_suffix(".jsonl.tmp")
        tmp.write_text("\n".join(json.dumps(o, ensure_ascii=False) for o in rows) + "\n",
                       encoding="utf-8")
        tmp.replace(p)
    _json_print({"total": total, "filled": filled, "verdicts": verdicts,
                 "written": bool(filled and not args.dry_run)})
    return 0


def cmd_es(args):
    """v7.5.0：cnebula 私有插件已从主包移除，保留子命令给出明确错误。"""
    _json_print({"ok": False, "subcommand": "es", "plugin_api": 0,
                 "code": "PLUGIN_NOT_INSTALLED",
                 "error": "cnebula 插件不在本发行包内；本包只含通用框架"})
    return 2


def cmd_fetch(args):
    target = _target(args.target)
    res = fetch(target, args.url, out=args.out, chunk=args.chunk,
                verify_sha=args.sha256, max_bytes=args.max_bytes,
                intent_id=args.intent, timeout=args.timeout,
                allow_wall=bool(getattr(args, "allow_wall", False)))
    _json_print(res)
    return 0 if res.get("ok") else _exit_for(res)


def main():
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="唯一发包出口（scope/预算/速率/证据）")
    ap.add_argument("--target", default=os.environ.get("APF_TARGET") or "",
                    help="target 目录或共享库项目 slug（默认 APF_TARGET）")
    ap.add_argument("--project", default=os.environ.get("APF_PROJECT") or "",
                    help="共享项目库项目 slug（默认 APF_PROJECT）")
    ap.add_argument("--role", dest="body_role", default=None,
                    help="Leader/Planner/Worker/Worker-N/Verifier/Body；"
                         "缺省取 BODY_ROLE，再缺省 Worker 并标 role_source=default")
    ap.add_argument("--role-token", dest="role_token",
                    default=os.environ.get("BODY_ROLE_TOKEN", ""))
    ap.add_argument("--agent", default=os.environ.get("BODY_AGENT", ""))
    sub = ap.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("send")
    ps.add_argument("--url", required=True)
    ps.add_argument("--method", default="GET")
    ps.add_argument("--header", action="append", default=[])
    ps.add_argument("--body", default=None)
    ps.add_argument("--body-file", default=None)
    # v7.7.3 FI-W05：multipart 上传/文件差分
    ps.add_argument("--form", action="append", default=[], help="multipart 字段 name=value，可重复")
    ps.add_argument("--file", action="append", default=[], help="multipart 文件 name=path，可重复")
    ps.add_argument("--note", default="")
    ps.add_argument("--intent", default="")
    ps.add_argument("--attribution", default="", choices=["", "intent", "manual"],
                    help="归属：intent=挂在 --intent；manual=人工侦察/取证（必须 --note）")
    ps.add_argument("--timeout", type=float, default=15.0)
    ps.add_argument("--allow-write", action="store_true")
    ps.add_argument("--allow-poc", action="store_true",
                    help="最小证明；非 lab 仍需 --allow-write")
    ps.add_argument("--extend-budget", default=None)
    ps.add_argument("--extend-by", type=int, default=1)
    ps.add_argument("--force", action="store_true", help="仅 lab=true + 127.0.0.1")
    ps.add_argument("--session-class", dest="session_class", default="",
                    choices=["", "user_creds"],
                    help="登录请求标记 user_creds；成功时自动写入 auth/session.json")
    ps.add_argument("--session-slot", dest="session_slot", default="",
                    help="P4：使用 auth/session.json 中 host#slot 的会话；空=默认 host")
    ps.add_argument("--expect-status", default="",
                    help="计划内状态码（如 500），watchdog 不计入故障")
    ps.add_argument("--no-follow", action="store_true",
                    help="不跟随任何跳转，3xx 原样留作证据（验证类脚本用）")
    # v8.1.1 P7：取证抓取与攻击探针分开记账 / 分开额度。
    ps.add_argument("--max-body", dest="max_body", type=int, default=0,
                    help="证据正文上限字节（默认 200000，上限 scope.evidence_body_limit 或 2MB）")
    ps.add_argument("--evidence-only", dest="evidence_only", action="store_true",
                    help="标记为取证抓取（class=evidence_fetch，不占攻击预算）")
    ps.add_argument("--reuse", action="store_true",
                    help="同 url 已有证据时直接复用，不发包（差异对照场景勿用）")
    ps.add_argument("--no-dedupe", dest="no_dedupe", action="store_true",
                    help="v8.3.2：关闭发送前 method+url+body_sha 去重（默认开，lab 可用 --force）")
    ps.add_argument("--test-class", dest="test_class", default="",
                    help="v8.3.3 R3：测试类（缺省取 intent.test_class），用于 requires 条件闸")
    ps.add_argument("--two-accounts", dest="two_accounts", action="store_true",
                    help="v8.3.3 R3：声明已具备双账号材料（two_accounts 条件）")
    ps.add_argument("--baseline", action="store_true",
                    help="P1-5：GET/HEAD 只读基线标识；idor 的 two_accounts 前置可暂免，写请求仍需双账号")
    ps.add_argument("--lane", default="", help="v8.1.2：执行通道标识（审计/限速 holder 用）")
    ps.add_argument("--channel-check", dest="channel_check", action="store_true",
                    help="PAUSED_CHANNEL 下的只读健康探针（仅 GET/HEAD）")

    pfe = sub.add_parser("fetch", help="P1-10r：Range 分段取证下载 + sha256 校验")
    pfe.add_argument("--url", required=True)
    pfe.add_argument("--out", default="", help="输出路径（默认 evidence/blob/<文件名>）")
    pfe.add_argument("--chunk", type=int, default=262144, help="每段字节数（默认 256KB）")
    pfe.add_argument("--sha256", default="", help="期望 sha256；不匹配则失败并删临时文件")
    pfe.add_argument("--max-bytes", dest="max_bytes", type=int, default=0)
    pfe.add_argument("--allow-wall", dest="allow_wall", action="store_true",
                     help="P1-4：显式允许保存登录/错误/拦截页（默认一律判失败，不算取证成功）")
    pfe.add_argument("--intent", default="")
    pfe.add_argument("--timeout", type=float, default=30.0)

    pbu = sub.add_parser("burst")
    pbu.add_argument("--url", required=True)
    pbu.add_argument("--n", type=int, default=5)
    pbu.add_argument("--method", default="GET")
    pbu.add_argument("--header", action="append", default=[])
    pbu.add_argument("--body", default=None)
    pbu.add_argument("--body-file", default=None)
    pbu.add_argument("--note", default="burst")
    pbu.add_argument("--intent", default="")
    pbu.add_argument("--timeout", type=float, default=10.0)
    pbu.add_argument("--grant", default="", help="concurrency_grant id（缺省用 scope 里的）")
    pbu.add_argument("--window-ms", dest="window_ms", type=float, default=100.0,
                     help="线程对齐窗口（毫秒）")

    pb = sub.add_parser("batch")
    pb.add_argument("--file", required=True, help="jsonl，每行 {url, method?, headers?, body?, note?, intent?}")
    pb.add_argument("--limit", type=int, default=0)
    pb.add_argument("--timeout", type=float, default=15.0)
    pb.add_argument("--allow-write", action="store_true")
    pb.add_argument("--allow-poc", action="store_true")
    pb.add_argument("--extend-budget", default=None)
    pb.add_argument("--extend-by", type=int, default=1)
    pb.add_argument("--force", action="store_true", help="仅 lab=true + 127.0.0.1")
    pb.add_argument("--stop-on-error", action="store_true")
    pb.add_argument("--expect-status", default="",
                    help="计划内状态码（如 500），watchdog 不计入故障")
    pb.add_argument("--no-follow", action="store_true",
                    help="不跟随任何跳转（逐条可用 no_follow 覆盖）")
    pb.add_argument("--attribution", default="", choices=["", "intent", "manual"],
                    help="归属：逐条可用 attribution 覆盖；manual 要求 note")
    pb.add_argument("--no-dedupe", dest="no_dedupe", action="store_true",
                    help="v8.3.2：关闭发送前 method+url+body_sha 去重")
    pb.add_argument("--test-class", dest="test_class", default="",
                    help="v8.3.3 R3：测试类（逐条可用 test_class 覆盖）")
    pb.add_argument("--two-accounts", dest="two_accounts", action="store_true",
                    help="v8.3.3 R3：声明已具备双账号材料")
    pb.add_argument("--baseline", action="store_true",
                    help="P1-5：GET/HEAD 只读基线标识（逐条可用 baseline 覆盖）")

    ph = sub.add_parser("head")
    ph.add_argument("--url", required=True)
    ph.add_argument("--intent", default="")
    ph.add_argument("--timeout", type=float, default=15.0)
    ph.add_argument("--note", default="head")

    pv = sub.add_parser("verify")
    pv.add_argument("--plan", required=True)
    pv.add_argument("--max", type=int, default=10)
    pv.add_argument("--allow-write", action="store_true")
    pv.add_argument("--allow-probe", action="store_true", help=argparse.SUPPRESS)
    pv.add_argument("--timeout", type=float, default=15.0)

    pd = sub.add_parser("dirs")
    pd.add_argument("--paths-file", required=True)
    pd.add_argument("--allow-probe", action="store_true", help=argparse.SUPPRESS)
    pd.add_argument("--timeout", type=float, default=15.0)

    pw = sub.add_parser("wall")
    pw.add_argument("--register", dest="register", action="store_true")
    pw.add_argument("--kind", required=True, choices=list(fingerprint.WALL_KINDS))
    pw.add_argument("--from-evidence", default=None)
    pw.add_argument("--sha", default=None)
    pw.add_argument("--status", type=int, default=200)
    pw.add_argument("--url", default=None)
    pw.add_argument("--note", default="")

    pr = sub.add_parser("traffic-repair")
    pr.add_argument("--dry-run", action="store_true")

    pf = sub.add_parser("fp-backfill")
    pf.add_argument("--dry-run", action="store_true")

    pe = sub.add_parser("es")
    pe.add_argument("--self-test", action="store_true",
                    help="不访问网络：校验 plugin_api / schema / 常量")
    pe.add_argument("--profile-out", default=None,
                    help="把插件只读动作写成 frontier-profile JSON")

    args = ap.parse_args()
    raw_target = str(args.target or "").strip()
    raw_project = str(getattr(args, "project", "") or "").strip()
    if not raw_target and not raw_project:
        ap.error("必须给 --target 或 --project <共享库项目 slug>")
    resolved = runtime_env.resolve_target_arg(target=raw_target or None,
                                              project=raw_project or None)
    args.target = str(resolved)
    _attach_role_source(args)
    if args.cmd in ("send", "head", "verify", "dirs", "batch", "burst", "fetch"):
        gate = roles_runtime.require(args.target, "probe %s" % args.cmd,
                                     role=args.body_role, token=args.role_token,
                                     agent=args.agent)
        if not gate.get("ok"):
            _json_print(gate)
            return 3
    if args.cmd == "batch":
        return cmd_batch(args)
    if args.cmd == "send":
        return cmd_send(args)
    if args.cmd == "burst":
        return cmd_burst(args)
    if args.cmd == "fetch":
        return cmd_fetch(args)
    if args.cmd == "head":
        args.method = "HEAD"
        args.header, args.body, args.body_file, args.note = [], None, None, args.note
        args.allow_write = args.force = False
        args.extend_budget, args.extend_by = None, 1
        args.no_dedupe = True
        return cmd_send(args)
    if args.cmd == "verify":
        return cmd_verify(args)
    if args.cmd == "dirs":
        return cmd_dirs(args)
    if args.cmd == "wall":
        return cmd_wall(args)
    if args.cmd == "traffic-repair":
        return cmd_repair(args)
    if args.cmd == "fp-backfill":
        return cmd_backfill(args)
    if args.cmd == "es":
        return cmd_es(args)
    return 2


if __name__ == "__main__":
    runtime_env.maybe_redirect(__file__)
    sys.exit(main())
