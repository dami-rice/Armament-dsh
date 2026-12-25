#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""target.py —— 目标数据包入口（init / validate / adopt / intake）。

v5.3 定位：用户给出 URL / host:port 就是边界，也是授权依据。
- 只保留精确 host:port、scheme、预算、速率和 constraints；不要求外部授权引用。
- scheme 由端口自动推断（443/8443/9443 -> https，80/8080 -> http），
  显式 --scheme 仍然优先；
- 默认 max_probes=20、min_gap=1.0 只是低速建议，可调高/调低，不拒绝；
- 唯一硬边界仍是 scope.hosts 的精确 host:port；
- `init --auto` 一条命令完成 init + baseline + recon + plan。
"""
import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import frontier_profile as profile  # noqa: E402
import runtime_env  # noqa: E402
import state  # noqa: E402
import target_paths  # noqa: E402
import scope_util  # noqa: E402

READ_METHODS = ["GET", "HEAD", "OPTIONS"]
WRITE_METHODS = ["POST", "PUT", "PATCH", "DELETE"]


def _write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")


def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _is_loopback(host):
    h = str(host).split(":")[0].strip("[]").lower()
    return h in ("127.0.0.1", "localhost", "::1")


def _split_endpoint(value):
    """解析 host:port / [v6]:port；返回 (host, port, error)。只接受精确端点。"""
    s = str(value or "").strip().lower()
    if not s:
        return "", 0, "空端点"
    if s.startswith("http://") or s.startswith("https://"):
        from urllib.parse import urlsplit
        u = urlsplit(s)
        s = u.netloc
    if s.startswith("["):
        if "]:" not in s:
            return "", 0, "IPv6 端点必须写成 [addr]:port"
        host, port_s = s[1:].split("]:", 1)
    else:
        if s.count(":") != 1:
            return "", 0, "端点必须精确到 host:port"
        host, port_s = s.rsplit(":", 1)
    host = host.strip().lower()
    if not host:
        return "", 0, "host 为空"
    if any(c in host for c in "*?/") or ".." in host:
        return "", 0, "不允许通配/CIDR/路径: %s" % host
    try:
        port = int(port_s)
    except Exception:
        return "", 0, "端口不是整数: %s" % port_s
    if not (1 <= port <= 65535):
        return "", 0, "端口越界: %s" % port
    return host, port, ""


def _norm_endpoint(value):
    host, port, err = _split_endpoint(value)
    if err:
        return None, err
    if ":" in host:  # IPv6
        return "[%s]:%d" % (host, port), ""
    return "%s:%d" % (host, port), ""


def _read_scope_file(path):
    out = []
    for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        out.append(line.split("#", 1)[0].strip())
    return out


def _endpoint_from_url(url):
    """URL -> 精确 host:port；端口只在 URL 明确带 scheme 时按默认端口补齐。"""
    from urllib.parse import urlsplit
    u = urlsplit(str(url).strip())
    if not u.scheme or not u.netloc:
        return None, "URL 缺少 scheme 或 host"
    host = u.hostname or ""
    port = u.port
    if not port:
        port = 443 if u.scheme.lower() == "https" else 80
    if ":" in host:  # IPv6
        return "[%s]:%d" % (host.lower(), port), ""
    return "%s:%d" % (host.lower(), port), ""


def _extract_scope_text(text):
    """把自然语言里的端点抽成 draft；只抽明确写出的端点，不推断范围。

    这是 chat 层解析的兜底：真正语义解析由宿主 LLM 完成；本函数只识别
    URL、host:port、IP/域名、CIDR/通配，并把不确定项放进 unknown。
    """
    import re
    raw = str(text or "")
    will, not_test, unknown, notes = [], [], [], []
    seen = set()

    def add(lst, value):
        if value and value not in seen:
            seen.add(value)
            lst.append(value)

    for m in re.finditer(r"https?://[^\s，。；、)）]+", raw):
        norm, err = _endpoint_from_url(m.group(0))
        if err:
            unknown.append("%s（%s）" % (m.group(0), err))
        else:
            add(will, norm)

    for m in re.finditer(r"(?<![\w.-])((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:]+\]):(\d{1,5})(?![\d])", raw):
        norm, err = _norm_endpoint(m.group(0))
        if err:
            unknown.append("%s（%s）" % (m.group(0), err))
        else:
            add(will, norm)

    for m in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b", raw):
        add(not_test, m.group(0) + "（CIDR 不展开）")
        notes.append("检测到 CIDR：%s；框架不展开，已放入“不测”。" % m.group(0))

    for m in re.finditer(r"(?:\*[.\w-]+|[\w-]+\.[\w-]*\*)", raw):
        add(not_test, m.group(0) + "（通配不展开）")
        notes.append("检测到通配：%s；框架不做通配匹配。" % m.group(0))

    # 裸域名/裸 IP（没有 :port）只作为 unknown，绝不猜端口
    for m in re.finditer(r"(?<![\w.:/-])((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?![\w.:/-])", raw):
        token = m.group(1)
        if token not in seen and not any(token in x for x in will):
            unknown.append("%s（缺端口，需你指定 :80/:443/...）" % token)

    if re.search(r"整个|所有|全段|全部子域|子域|网段|企业范围", raw):
        notes.append("出现范围性描述；未自动展开，需你给出精确端点清单或资产映射。")

    return {"schema": "scope-draft/v1", "source_text": raw,
            "will_test": will, "not_test": not_test,
            "unknown": unknown, "notes": notes}


def default_profile(scheme, host):
    base = "%s://%s" % (scheme, host)
    return {
        "schema": "frontier-profile/v1",
        "actions": [
            {
                "id": "home-readonly",
                "node": "/",
                "type": "http",
                "when_status": ["open_proof_gap", "reachable_200"],
                "hypothesis": "根路径的基线观察：确认服务类型、标题与是否被登录墙/soft-404 包裹，后续按授权扩方法/参数/凭证；"
                              "它不是漏洞结论，只是下一跳的入口事实。",
                "preconditions": ["host 在 scope", "基线 GET，可按授权扩方法/参数"],
                "expected_signal": "status + fingerprint.verdict；登录墙/404 模板不计命中",
                "stop_if": "同一 URL 已测过；或预算为 0",
                "budget": 1,
                "priority": 4,
                "params": {"url": base + "/", "method": "GET"},
                "why_not_others": "没有事实时先取根观察，不猜端点。",
            }
        ],
        "warnings": [],
    }


def default_profile_multi(scheme, hosts, schemes=None):
    """企业清单模式：每个精确 host 一条根观察动作；单 host 时与原行为一致。"""
    schemes = schemes or {}
    if len(hosts) <= 1:
        h = hosts[0]
        return default_profile(schemes.get(h, scheme), h)
    prof = default_profile(scheme, hosts[0])
    template = prof["actions"][0]
    actions = []
    for i, h in enumerate(hosts):
        a = json.loads(json.dumps(template, ensure_ascii=False))
        a["id"] = "home-%d" % i
        a["params"] = {"url": "%s://%s/" % (schemes.get(h, scheme), h), "method": "GET"}
        a["preconditions"] = ["host 在 scope", "基线 GET，可按授权扩方法/参数"]
        actions.append(a)
    prof["actions"] = actions
    return prof


def cmd_init(args):
    target = Path(args.target)
    target.mkdir(parents=True, exist_ok=True)
    draft = None
    if getattr(args, "scope_text", None) or getattr(args, "scope_draft", None):
        if args.scope_text and args.scope_draft:
            print("target init: --scope-text 与 --scope-draft 只能给一个")
            return 2
        if args.scope_draft:
            try:
                draft = json.loads(Path(args.scope_draft).read_text(encoding="utf-8"))
            except Exception as e:
                print("target init: scope draft 读取失败: %s" % e)
                return 2
        else:
            draft = _extract_scope_text(args.scope_text)
        print(json.dumps(draft, ensure_ascii=False, indent=2))
        if draft.get("unknown") or draft.get("blocked"):
            print("target init: draft 有未解析项；先补齐再确认，不自动猜")
            return 2
        if not args.confirm_scope:
            print("target init: draft 待确认；确认后加 --confirm-scope 再执行")
            return 3
        raw_hosts = list(draft.get("will_test") or [])
        if not raw_hosts:
            print("target init: draft.will_test 为空")
            return 2
    else:
        raw_hosts = list(args.host or [])
        if getattr(args, "scope_file", None):
            raw_hosts.extend(_read_scope_file(args.scope_file))
    explicit_scheme = (getattr(args, "scheme", None) or "").strip().lower() or None
    hosts, host_errors = [], []
    for raw in raw_hosts:
        norm, err = _norm_endpoint(raw)
        if err:
            host_errors.append("%s: %s" % (raw, err))
        elif norm not in hosts:
            hosts.append(norm)
    if host_errors:
        print("target init: 非法端点：%s" % "; ".join(host_errors))
        return 2
    if not hosts:
        print("target init: 至少给一个 --host 或 --scope-file（精确 host:port）")
        return 2
    loopback = all(_is_loopback(h) for h in hosts)
    lab = bool(args.lab) or args.lab_auto and loopback
    schemes = scope_util.scheme_map(hosts, explicit_scheme)
    default_scheme = explicit_scheme or (schemes[hosts[0]] if len(set(schemes.values())) == 1
                                        else "http")

    max_probes = int(args.max_probes or (20 if not lab else 40))
    min_gap = float(args.min_gap if args.min_gap is not None else (0.2 if lab else 1.0))
    budget_cap = 200 if len(hosts) > 1 else 20
    warnings = []
    if not lab and (max_probes > budget_cap or min_gap < 1.0):
        warnings.append("max_probes=%d / min_gap=%.1f 高于低速建议（%d / 1.0）；"
                        "仍按你的参数执行，只是提醒对真实目标别打太快" % (
                            max_probes, min_gap, budget_cap))
    autonomy_mode = str(getattr(args, "autonomy_mode", None) or "auto").strip().lower()
    if autonomy_mode not in ("auto", "strict"):
        print("target init: --autonomy-mode 只能是 auto 或 strict")
        return 2
    # v8.1.1 P9：team=角色在对话里可见（默认）；solo=平台配额受限时的合规降级。
    role_mode = str(getattr(args, "role_mode", None) or "team").strip().lower()
    if role_mode not in ("team", "solo"):
        print("target init: --role-mode 只能是 team 或 solo")
        return 2

    manifest = {
        "schema": "target/v1",
        "name": args.name or target.resolve().name,
        "hosts": hosts,
        "scope_mode": "inventory" if len(hosts) > 1 else "single",
        "lab": lab,
        "owner": args.owner or "",
        "autonomy_mode": autonomy_mode,
        "role_mode": role_mode,
        "scope_source_sha256": (hashlib.sha256((draft or {}).get("source_text", "").encode("utf-8")).hexdigest()
                                if draft and (draft or {}).get("source_text") else ""),
        "adapters": args.adapters or ["http"],
        "reporting": args.reporting or "generic-json",
        "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "scope": "scope.json",
        "scope_file": "scope.json",
        "profile": "frontier-profile.json",
        "profile_file": "frontier-profile.json",
        "state_db": "state.db",
    }
    scope = {
        "schema": "scope/v1",
        "mode": "inventory" if len(hosts) > 1 else "single",
        "hosts": hosts,
        "hosts_digest": hashlib.sha256("\n".join(sorted(hosts)).encode("utf-8")).hexdigest(),
        "scheme": default_scheme,
        "scheme_by_host": schemes,
        "autonomy_mode": autonomy_mode,
        "allowed_methods": READ_METHODS + WRITE_METHODS if getattr(args, "allow_write", False) else list(READ_METHODS),
        "read_methods": READ_METHODS,
        "max_probes": max_probes,
        "min_gap": min_gap,
        "rate_limit": {"min_interval_seconds": min_gap,
                       "window_seconds": 60,
                       "window_max_requests": 30},
        "deny": [
            "scope 之外的 host（子域/CIDR/跨 host 3xx）一律拒绝",
            "默认仅允许只读方法（GET/HEAD/OPTIONS）；写/上传/删除与扩大 hosts 需 Scope Grant 授权（获批后在 scope.allowed_methods 或对应 Grant 中显式放行）",
            "速率、并发与配额按 scope.rate_limit/constraints 执行；授权内方法不设限，WAF 拦截换变体绕过",
        ],
        "kill_switch": False,
        "budget_extensions": [],
    }
    _write_json(target_paths.manifest_path(target), manifest)
    _write_json(target_paths.scope_path(target), scope)
    if not target_paths.profile_path(target).exists():
        _write_json(target_paths.profile_path(target),
                    default_profile_multi(default_scheme, hosts, schemes))
    state.init(target)
    conn = state.connect(target)
    try:
        prof = _read_json(target_paths.profile_path(target), {}) or {}
        for a in prof.get("actions") or []:
            node = str(a.get("node") or "")
            if node:
                row = conn.execute("SELECT node_id FROM primitives WHERE node_id=?", (node,)).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO primitives(node_id,status,kind,evidence,note,updated_at) "
                        "VALUES(?,?,?,?,?,?)",
                        (node, "open_proof_gap", "url", "", "seed from profile", state.now()))
        conn.commit()
    finally:
        conn.close()
    state.export(target)
    for d in ("evidence", "plans", "payloads", "source-review"):
        (target / d).mkdir(parents=True, exist_ok=True)
    register = bool(getattr(args, "project", "")) or runtime_env.is_in_library(target)
    if register:
        try:
            runtime_env.register_project(target, name=target.resolve().name)
        except Exception as exc:  # noqa: BLE001
            warnings.append("项目登记失败（不影响 init）：%s" % exc)
    print(json.dumps({"ok": True, "target": str(target.resolve()), "lab": lab,
                      "hosts": scope["hosts"], "scope_mode": scope["mode"],
                      "scope_digest": scope["hosts_digest"],
                      "scheme": default_scheme, "scheme_by_host": schemes,
                      "autonomy_mode": autonomy_mode,
                      "max_probes": max_probes,
                      "min_gap": min_gap,
                      "write_policy": "scope 内写操作仍受 constraints、预算和速率限制",
                      "warnings": warnings},
                     ensure_ascii=False, indent=2))
    if getattr(args, "auto", False):
        return _run_one_shot(target)
    return 0


def _run_one_shot(target):
    """init --auto：baseline + recon + plan 一条命令跑完（只读）。"""
    target = Path(target)
    out = {"baseline": None, "recon": None, "plan": None}
    try:
        import baseline as baseline_mod
        recs = baseline_mod.collect(target)
        p = target_paths.evidence_dir(target, "baseline") / "baseline.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        import evidence_store
        safe_lines = [evidence_store.sanitize_text(json.dumps(r, ensure_ascii=False))
                      for r in recs]
        p.write_text("\n".join(safe_lines) + "\n", encoding="utf-8")
        out["baseline"] = {"records": len(recs),
                           "body_saved": sum(1 for r in recs if r.get("body_saved"))}
    except Exception as e:  # noqa: BLE001
        out["baseline"] = {"error": "%s: %s" % (type(e).__name__, e)}
    try:
        from recon import crawl as crawl_mod
        from recon import ingest as ingest_mod
        ingest_mod.ingest(target)
        out["recon"] = crawl_mod.crawl(target, max_pages=20)
    except Exception as e:  # noqa: BLE001
        out["recon"] = {"error": "%s: %s" % (type(e).__name__, e)}
    try:
        from agent import hypothesis
        plan = hypothesis.plan(target)
        (target / "plan.json").write_text(
            json.dumps(plan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        out["plan"] = {"candidates": len(plan.get("candidates") or []),
                       "coverage": plan.get("coverage") or {}}
    except Exception as e:  # noqa: BLE001
        out["plan"] = {"error": "%s: %s" % (type(e).__name__, e)}
    print(json.dumps({"ok": True, "one_shot": out}, ensure_ascii=False, indent=2))
    return 0


def _host_name(entry):
    """v8.1.3 P0-6r：hosts[] 支持字符串或对象。"""
    if isinstance(entry, dict):
        entry = entry.get("host") or entry.get("hostname") or ""
    return str(entry or "").strip().lower()


def validate(target):
    target = Path(target)
    errors, warnings = [], []
    manifest = _read_json(target_paths.manifest_path(target), None)
    scope = _read_json(target_paths.scope_path(target), None)
    if not isinstance(manifest, dict):
        errors.append("target.json 缺失或不是对象")
        manifest = {}
    if not isinstance(scope, dict):
        errors.append("scope.json 缺失或不是对象")
        scope = {}
    hosts = [_host_name(h) for h in (scope.get("hosts") or []) if _host_name(h)]
    if not hosts:
        errors.append("scope.hosts 为空：Policy 会拒绝所有发包")
    normalized = []
    for h in hosts:
        norm, err = _norm_endpoint(h)
        if err:
            errors.append("scope.hosts 端点非法 %r: %s" % (h, err))
        elif norm != h:
            errors.append("scope.hosts 端点未规范化 %r（应为 %s）" % (h, norm))
        else:
            normalized.append(norm)
    digest = hashlib.sha256("\n".join(sorted(normalized or hosts)).encode("utf-8")).hexdigest()
    if scope.get("hosts_digest") and scope.get("hosts_digest") != digest:
        errors.append("scope.hosts_digest 与 hosts 不一致（scope 被改过）")
    lab = bool(manifest.get("lab"))
    if not lab:
        cap = 200 if len(hosts) > 1 else 20
        max_probes = int(scope.get("max_probes") or 0)
        if max_probes <= 0:
            errors.append("max_probes 必须 > 0")
        elif max_probes > cap:
            warnings.append("max_probes=%d 高于低速建议 %d；已按你的参数执行" % (max_probes, cap))
        if float(scope.get("min_gap") or 0) < 1.0:
            warnings.append("min_gap<1.0 高于默认速率；已按你的参数执行")
    methods = [str(m).upper() for m in (scope.get("allowed_methods") or [])]
    if any(m not in READ_METHODS for m in methods):
        warnings.append("allowed_methods 含写方法：写动作仍受 scope、constraints、预算和速率限制")
    if not target_paths.state_path(target).exists():
        errors.append("state.db 不存在；跑 target.py init 或 state.py init")
    try:
        profile.load(target)
    except profile.ProfileError as e:
        errors.append("frontier-profile 非法: %s" % e)
    if not (manifest.get("adapters") or []):
        warnings.append("manifest.adapters 为空")
    return {"ok": not errors, "errors": errors, "warnings": warnings,
            "lab": lab, "hosts": hosts}


def cmd_validate(args):
    res = validate(args.target)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res["ok"] else 1


def cmd_adopt(args):
    target = Path(args.target)
    if not (target / "scope.json").exists():
        print("target adopt: 目录里没有 scope.json，先用 init 新建")
        return 2
    scope = _read_json(target_paths.scope_path(target), {}) or {}
    manifest = _read_json(target_paths.manifest_path(target), None) or {}
    created = []
    if not isinstance(manifest, dict) or not manifest:
        manifest = {
            "schema": "target-manifest/v1",
            "name": target.resolve().name,
            "lab": all(_is_loopback(_host_name(h)) for h in (scope.get("hosts") or [])) if scope.get("hosts") else False,
            "owner": "",
            "adapters": ["http"],
            "reporting": "generic-json",
            "adopted": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "scope": "scope.json",
        }
        _write_json(target_paths.manifest_path(target), manifest)
        created.append("target.json")
    if not target_paths.profile_path(target).exists():
        scheme = scope.get("scheme") or "http"
        hosts = [_host_name(h) for h in (scope.get("hosts") or []) if _host_name(h)]
        if hosts:
            _write_json(target_paths.profile_path(target),
                        default_profile_multi(scheme, hosts, scope.get("scheme_by_host") or {}))
        created.append("frontier-profile.json")
    if not target_paths.state_path(target).exists():
        state.init(target)
        created.append("state.db")
    print(json.dumps({"ok": True, "created": created, "target": str(target.resolve())},
                     ensure_ascii=False, indent=2))
    return 0


def cmd_intake(args):
    target = Path(args.target)
    res = validate(str(target))
    scope = _read_json(target_paths.scope_path(target), {}) or {}
    manifest = _read_json(target_paths.manifest_path(target), {}) or {}
    hosts = scope.get("hosts") or []
    loopback = bool(hosts) and all(_is_loopback(h) for h in hosts)
    if not loopback and not str(manifest.get("owner") or "").strip():
        res["errors"].append("非 loopback 目标缺少 owner")
    if not loopback and "http" not in (manifest.get("adapters") or []):
        res["errors"].append("非 loopback 目标 adapters 必须包含 http")
    res.update({"intake": True, "loopback": loopback,
                "owner": manifest.get("owner") or "",
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S")})
    out = target_paths.evidence_dir(target, "intake") / "intake.json"
    import evidence_store
    evidence_store.write_json_file(out, res, target=target, intent_id="",
                                   role="Body", agent="target_intake")
    res["evidence"] = out.relative_to(target).as_posix()
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res["ok"] else 1


def cmd_scope_add(args):
    """新增 host/port：仍要求精确端点；不再要求授权引用/授权人。"""
    target = Path(args.target)
    host_raw = str(getattr(args, "host", "") or "").strip()
    if not host_raw:
        print("scope-add: 需要 --host host:port")
        return 2
    host, err = _norm_endpoint(host_raw)
    if err:
        print("scope-add: %s" % err)
        return 2
    scope = _read_json(target_paths.scope_path(target), {}) or {}
    manifest = _read_json(target_paths.manifest_path(target), {}) or {}
    if not scope:
        print("scope-add: scope.json 不存在；先 target init")
        return 2
    lab = bool(manifest.get("lab")) or bool(scope.get("lab")) or _is_loopback(host)
    hosts = [str(x) for x in (scope.get("hosts") or [])]
    if host in hosts:
        print(json.dumps({"ok": True, "already_present": True, "host": host}, ensure_ascii=False))
        return 0
    hosts.append(host)
    scope["hosts"] = hosts
    scope["hosts_digest"] = hashlib.sha256("\n".join(sorted(hosts)).encode("utf-8")).hexdigest()
    scope["mode"] = "inventory" if len(hosts) > 1 else "single"
    changes = scope.setdefault("scope_changes", [])
    changes.append({
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "host": host,
        "action": "add",
    })
    _write_json(target_paths.scope_path(target), scope)
    # v8.0.7 修复：scope add 必须同步 manifest.hosts。Policy.check 用 target.hosts
    # （来自 target.json）做 host 精确校验，旧版只改 scope.json 和 scope_mode，
    # 结果是「scope.json 里有新 host，Policy 仍按旧清单判越界」，扩范围等于没扩。
    manifest["hosts"] = hosts
    manifest["scope_mode"] = scope["mode"]
    _write_json(target_paths.manifest_path(target), manifest)
    return print(json.dumps({"schema": "scope-add/v1", "ok": True, "host": host,
                             "hosts": hosts},
                            ensure_ascii=False, indent=2)) or 0


def main():
    ap = argparse.ArgumentParser(description="目标数据包：init / validate / adopt / intake")
    ap.add_argument("--target", default=None,
                    help="target 目录或共享库项目 slug；也可设置 APF_TARGET")
    ap.add_argument("--project", default=None,
                    help="共享库项目 slug（等价于 --target <共享库>/<slug>）；也可设置 APF_PROJECT")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("init")
    pi.add_argument("--target", dest="target_sub", default=None)
    pi.add_argument("--project", dest="project_sub", default=None,
                    help="在共享项目库下创建/初始化项目 <slug>")
    pi.add_argument("--host", action="append", default=None,
                    help="精确 host:port；可重复，或用 --scope-file")
    pi.add_argument("--scope-file", default=None,
                    help="每行一个精确 host:port（# 注释）；企业清单模式")
    pi.add_argument("--scope-text", default=None,
                    help="自然语言范围描述；只抽明确端点，未解析项不猜")
    pi.add_argument("--scope-draft", default=None,
                    help="scope-draft/v1 JSON；chat 解析后交用户确认")
    pi.add_argument("--confirm-scope", action="store_true",
                    help="确认 draft；不加只打印待确认")
    pi.add_argument("--scheme", default=None,
                    help="显式 scheme；不给则按端口推断（443/8443/9443 -> https，其它 -> http）")
    pi.add_argument("--max-probes", type=int, default=None)
    pi.add_argument("--min-gap", type=float, default=None)
    pi.add_argument("--allow-write", action="store_true",
                    help="显式允许写方法 POST/PUT/PATCH/DELETE（默认只读 GET/HEAD/OPTIONS；写/上传/删除与扩大 hosts 需 Scope Grant 授权）")
    pi.add_argument("--lab", action="store_true")
    pi.add_argument("--lab-auto", action="store_true", help="loopback 自动标 lab")
    pi.add_argument("--autonomy-mode", choices=["auto", "strict"], default="auto",
                    help="auto=scope 内读/写动作按 constraints/预算执行（方法不设限，不强制只读）")
    pi.add_argument("--role-mode", choices=["team", "solo"], default="team",
                    help="team=角色在对话可见（默认）；solo=配额受限降级，需 sidecar PID 绑定")
    pi.add_argument("--auto", action="store_true",
                    help="一条命令完成 init + baseline + recon + plan")
    pi.add_argument("--owner", default="")
    pi.add_argument("--adapters", nargs="*", default=None)
    pi.add_argument("--reporting", default="generic-json")
    pi.add_argument("--name", default=None)
    psa = sub.add_parser("scope-add")
    psa.add_argument("--target", dest="target_sub", default=None)
    psa.add_argument("--project", dest="project_sub", default=None)
    psa.add_argument("--host", required=True)
    for name in ("validate", "adopt", "intake"):
        sp = sub.add_parser(name)
        sp.add_argument("--target", dest="target_sub", default=None)
        sp.add_argument("--project", dest="project_sub", default=None)
    args = ap.parse_args()
    # 同时支持 `--target X init`、`init --target X` 与 `init --project <slug>`
    raw_target = args.target_sub or args.target
    project = (getattr(args, "project_sub", None) or args.project
               or os.environ.get("APF_PROJECT") or "").strip()
    args.project = project
    if raw_target:
        resolved = runtime_env.resolve_target_arg(target=raw_target)
    elif project:
        resolved = runtime_env.resolve_target_arg(project=project)
    else:
        ap.error("必须给 --target 或 --project <共享库项目 slug>")
    if not resolved:
        ap.error("无法解析 target 路径")
    args.target = str(resolved)
    if args.cmd == "init":
        return cmd_init(args)
    if args.cmd == "validate":
        return cmd_validate(args)
    if args.cmd == "adopt":
        return cmd_adopt(args)
    if args.cmd == "intake":
        return cmd_intake(args)
    if args.cmd == "scope-add":
        return cmd_scope_add(args)
    return 2


if __name__ == "__main__":
    runtime_env.maybe_redirect(__file__)
    sys.exit(main())
