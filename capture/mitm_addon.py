# -*- coding: utf-8 -*-
"""capture.mitm_addon —— mitmproxy addon：旁路流量落盘。

由 `capture.py --target T ensure/start` 以 `mitmdump -s capture/mitm_addon.py`
启动。每次 HTTP 交互写一行 flows.jsonl（轻量索引），正文经 secretscan 脱敏后
按 sha256 去重存到 blobs/；cookie / authorization 等敏感头不落原文。

环境变量：
- APF_TARGET              目标目录（必填）
- APF_RECORDER_RUN_ID     本次录制 run id
- APF_CAPTURE_HOSTS       允许记录的 host 列表（逗号分隔，可选；
                          mitmproxy 侧还会用 allow_hosts 忽略范围外主机）
"""
import asyncio
import concurrent.futures
import gzip
import hmac
import http.server
import io
import json
import os
import re
import sys
import threading
import time
import types
from pathlib import Path
from urllib.parse import parse_qs, urlparse, urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) in sys.path:
    sys.path.remove(str(ROOT))
sys.path.insert(0, str(ROOT))

from capture import guard as _guard, param_extract, recorder as _recorder, store  # noqa: E402

TARGET = Path(os.environ.get("APF_TARGET", ".")).resolve()
RUN_ID = os.environ.get("APF_RECORDER_RUN_ID", "")
LOG_DIR = TARGET / "inventory" / "proxy-logs"
URL_INDEX = LOG_DIR / "url_index.jsonl"
FAILED_INDEX = LOG_DIR / "failed_index.jsonl"
BLOCKED_INDEX = LOG_DIR / "blocked_index.jsonl"
PARAMS_DIR = LOG_DIR / "params"
REQUESTS_DIR = LOG_DIR / "requests"
SCOPED_HOSTS = {
    h.strip().lower() for h in str(os.environ.get("APF_CAPTURE_HOSTS") or "").split(",")
    if h.strip()
}
_STATE = {}
_SEQ = [0]
_INTENT_CACHE = {"ts": 0.0, "rows": []}
_UNATTR_ALERT = {"ts": 0.0}
_BLOCKED_FLOWS = set()
_STATIC_CATEGORIES = _guard.STATIC_CATEGORIES
def _runtime_holder():
    """跨单文件热重载常驻的内存运行时状态（存于 sys.modules，不随 mitm_addon 模块重建）。

    安全边界：仅驻留进程内存，绝不写盘。bridge_key 与已签发浏览器票据在热重载后继续有效；
    mproxy 整进程退出/重启后自然失效，符合“会话票据不落盘”的安全契约。
    """
    key = "apf_mitm_runtime_state"
    h = sys.modules.get(key)
    if h is None:
        h = types.ModuleType(key)
        sys.modules[key] = h
    if getattr(h, "bridge_key_box", None) is None:
        h.bridge_key_box = [""]
    if getattr(h, "tickets", None) is None:
        h.tickets = {}
    if getattr(h, "tickets_lock", None) is None:
        h.tickets_lock = threading.RLock()
    if getattr(h, "stdin_done", None) is None:
        h.stdin_done = [False]
    return h


_HOLDER = _runtime_holder()
_BRIDGE_KEY = _HOLDER.bridge_key_box
_TICKETS = _HOLDER.tickets
_TICKETS_LOCK = _HOLDER.tickets_lock


def _local_json_response(flow, status, obj):
    """本地控制面/票据失败直接本地应答：打本地标记，绝不写 flows/blocked/lease_gate、不结算、不转发。"""
    meta = _flow_meta(flow)
    try:
        meta["apf_local_control"] = True
        meta["apf_selfcheck"] = True
    except Exception:
        pass
    _set_json_response(flow, status, obj)


def _active_target():
    raw = str(os.environ.get("APF_TARGET") or "").strip()
    return Path(raw).resolve() if raw else TARGET


def _header_ci(headers, name):
    want = str(name).lower()
    for key, val in (headers or {}).items():
        if str(key).lower() == want:
            return str(val or "").strip()
    return ""


def _running_intent_rows():
    now = time.time()
    tgt = _active_target()
    if (now - float(_INTENT_CACHE.get("ts") or 0.0) < 1.5
            and str(_INTENT_CACHE.get("target") or "") == str(tgt)):
        return _INTENT_CACHE.get("rows") or []
    rows = []
    try:
        import graph as _graph
        nodes = _graph.load(tgt) or {}
        if isinstance(nodes, dict):
            for nid, node in nodes.items():
                if not isinstance(node, dict):
                    continue
                if str(node.get("kind") or "") != "intent":
                    continue
                if str(node.get("state") or "") != "running":
                    continue
                r = dict(node)
                r.setdefault("id", nid)
                rows.append(r)
    except Exception:
        rows = []
    _INTENT_CACHE["ts"] = now
    _INTENT_CACHE["target"] = str(tgt)
    _INTENT_CACHE["rows"] = rows
    return rows


def _intent_for_request(req_headers, category):
    """返回 (intent_id, owner, attribution_mode)。

    归因顺序：请求头 X-APF-Intent 显式指定 → 若当前恰有 1 条 running intent
    则自动归给它；多条 running 且没带头时不猜（只进流量库，不记配额）。
    注意：归因不受静态类别、X-APF-No-Ledger 或记账开关影响，保证 fencing/配额不丢归因。
    """
    explicit = _header_ci(req_headers, "x-apf-intent")
    if explicit:
        return explicit[:120], "", "header"
    rows = _running_intent_rows()
    if len(rows) == 1:
        r = rows[0] or {}
        iid = str(r.get("id") or r.get("intent_id") or "").strip()
        if iid:
            return iid, str(r.get("owner") or ""), "single-running"
    if len(rows) > 1:
        # v8.4.2 P0-04：多条 running 且没带 X-APF-Intent。不静默丢弃——
        # 返回 unattributed 让调用方记未归因流量 + 节流告警。
        return "", "", "unattributed"
    return "", "", ""


def _log_unattributed(method, url, category, flow_id):
    """多条 running 却无 X-APF-Intent：落未归因索引 + 节流事件（30s 一条）。"""
    now = time.time()
    if now - float(_UNATTR_ALERT.get("ts") or 0.0) < 30.0:
        return
    _UNATTR_ALERT["ts"] = now
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        rec = {"ts": store.now_iso(), "flow_id": flow_id, "method": method,
               "url": url, "category": category,
               "reason": "MULTI_RUNNING_NO_INTENT_HEADER",
               "hint": "多 intent 并行时请为工具加请求头 X-APF-Intent: <intent_id>，"
                       "否则流量不计入该 intent 配额"}
        with (LOG_DIR / "unattributed_index.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        import events as _events
        _events.append(TARGET, "attribution_missing", {
            "flow_id": flow_id, "method": method, "url": url,
            "category": category, "running": len(_running_intent_rows()),
            "hint": rec["hint"]}, actor="capture-proxy", ref="attribution")
    except Exception:
        pass


def _sync_ledger(row, intent_id, owner, mode, attempt_id="", category=""):
    if str(os.environ.get("APF_CAPTURE_LEDGER_SYNC", "1")).strip().lower() in ("0", "false", "off", "no"):
        return
    if not intent_id:
        return
    try:
        import ledger as _ledger
        low = str(owner or "").lower()
        role = "Verifier" if "verifier" in low else ("Planner" if "planner" in low else "Worker")
        entry_class = "evidence_fetch" if (
            category in _guard.STATIC_CATEGORIES
            or _recorder.category(str(row.get("url") or "")) in _guard.STATIC_CATEGORIES
        ) else "probe"
        _ledger.append(_active_target(), {
            "ts": row.get("ts"), "ts_iso": str(row.get("seen_at") or "")[:19],
            "method": row.get("method"), "url": row.get("url"),
            "status": row.get("status"), "bytes": int(row.get("response_size") or 0),
            "via": "capture-proxy", "source": "capture", "intent_id": intent_id,
            "attribution": "intent", "role": role, "agent": owner or "",
            "class": entry_class, "usage_kind": "actual",
            "attempt_id": str(attempt_id or ""),
            "note": "旁路流量自动记账(%s)" % (mode or "auto"),
            "body_sha": row.get("response_body_sha") or "",
        })
    except Exception:
        pass


def _load_state():
    return _recorder._index_state_for_addon(TARGET)


def _headers_summary(headers):
    safe = store.sanitize_headers(headers)
    parts = []
    for key, val in safe.items():
        v = str(val).replace("\r", " ").replace("\n", " ")
        parts.append("%s=%s" % (key.lower(), v[:300]))
    return "; ".join(sorted(parts))


def _write_request(uid, row, method, url, status, req_headers, resp_headers, preview):
    REQUESTS_DIR.mkdir(parents=True, exist_ok=True)
    path = REQUESTS_DIR / ("%s.log" % uid)
    line = "%s\t%s\t%s\t%s\treq[%s]\tresp[%s]\t%s\n" % (
        row.get("seen_at") or time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        method, url, status,
        _headers_summary(req_headers), _headers_summary(resp_headers), preview)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line)
        # 普通请求详情日志只 flush 交给 OS，不逐条 os.fsync（预算预留/账本提交仍同步 fsync）
        fh.flush()


def _host_allowed(url):
    if not SCOPED_HOSTS:
        return True
    host = (urlparse(str(url)).hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in SCOPED_HOSTS)


def _record(flow, status, req, resp, sync_ledger=True):
    meta_chk = _flow_meta(flow)
    if meta_chk.get("apf_local_control"):
        return
    tgt = _active_target()
    log_dir = tgt / "inventory" / "proxy-logs"
    url = str(req.url)
    method = str(req.method or "GET").upper()
    uid = _recorder.url_id(method, url)
    now = store.now_iso()
    req_headers = dict(req.headers or {})
    resp_headers = dict(resp.headers or {}) if resp is not None else {}
    ctype = str((resp.headers.get("content-type", "") if resp is not None else "") or "")
    try:
        req_body = req.raw_content or b""
    except Exception:
        req_body = b""
    try:
        resp_body = (resp.raw_content or b"") if resp is not None else b""
    except Exception:
        resp_body = b""
    params = param_extract.extract(method, url, req_headers, req_body)
    names = param_extract.names(params)
    state = _STATE.setdefault(uid, {"request_count": 0, "status_codes": [],
                                    "first_seen": now, "last_seen": now})
    state["request_count"] = int(state.get("request_count") or 0) + 1
    state["last_seen"] = now
    try:
        code = int(status or 0)
    except Exception:
        code = 0
    state["status_codes"] = (state.get("status_codes") or [])[-7:] + [code]
    _SEQ[0] += 1
    flow_id = store.new_flow_id(RUN_ID, _SEQ[0])
    category = _recorder.category(url, ctype)
    meta_map = getattr(flow, "metadata", None)
    attr = meta_map.get("apf_attr") if isinstance(meta_map, dict) else None
    if isinstance(attr, (tuple, list)) and len(attr) >= 4:
        intent_id, intent_owner, intent_mode, attempt_id = attr
    else:
        intent_id, intent_owner, intent_mode = _intent_for_request(req_headers, category)
        attempt_id = (_header_ci(req_headers, "x-apf-attempt") or "").strip()[:160]
    meta = {
        "flow_id": flow_id, "uid": uid, "run_id": RUN_ID, "source": "mproxy",
        "url": url, "method": method, "status": code,
        "status_codes": state["status_codes"], "request_count": state["request_count"],
        "first_seen": state.get("first_seen") or now, "last_seen": now,
        "seen_at": now, "category": category,
        "intent_id": intent_id, "intent_attribution": intent_mode,
        "attempt_id": attempt_id,
        "params": names,
        "request_headers": req_headers, "response_headers": resp_headers,
        "error": str(getattr(flow, "error", "") or "") if resp is None else "",
    }
    row = store.record_exchange(tgt, meta, req_body=req_body, resp_body=resp_body,
                                content_type=ctype)
    if intent_mode == "unattributed":
        _log_unattributed(method, url, category, flow_id)
    if sync_ledger:
        _sync_ledger(row, intent_id, intent_owner, intent_mode, attempt_id=attempt_id, category=category)
    _recorder.append_jsonl((log_dir / "url_index.jsonl") if 200 <= code < 400 else (log_dir / "failed_index.jsonl"), row)
    if params:
        param_extract.merge_file((log_dir / "params") / ("%s.json" % uid), params)
    _write_request_to(log_dir, uid, row, method, url, code, req_headers, resp_headers,
                      row.get("response_preview") or "")


def _write_request_to(log_dir, uid, row, method, url, status, req_headers, resp_headers, preview):
    req_dir = Path(log_dir) / "requests"
    req_dir.mkdir(parents=True, exist_ok=True)
    path = req_dir / ("%s.log" % uid)
    line = "%s\t%s\t%s\t%s\treq[%s]\tresp[%s]\t%s\n" % (
        row.get("seen_at") or time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        method, url, status,
        _headers_summary(req_headers), _headers_summary(resp_headers), preview)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line)
        # 普通请求详情日志只 flush 交给 OS，不逐条 os.fsync（预算预留/账本提交仍同步 fsync）
        fh.flush()


def _flow_key(flow):
    fid = getattr(flow, "id", None)
    return str(fid) if fid is not None else "id:%d" % id(flow)


class _FallbackResponse:
    """测试/非 mitmproxy 环境下的最小响应对象；生产路径用 mitmproxy.http.Response.make。"""

    def __init__(self, status_code, content, headers):
        self.status_code = int(status_code)
        self.content = content
        self.headers = dict(headers or {})


def _set_block_response(flow, res):
    code = re.sub(r"[^A-Za-z0-9_]", "_", str(res.get("code") or "DENIED"))[:64] or "DENIED"
    try:
        status = int(res.get("status") or 403)
    except Exception:
        status = 403
    if status < 400 or status > 599:
        status = 403
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "X-APF-Guard": code,
        "X-APF-Fencing-Mode": str(res.get("fencing_mode") or ""),
        "Connection": "close",
    }
    try:
        body = _guard.block_body(res)
    except Exception:
        body = json.dumps({"ok": False, "blocked_by": "apf-capture-guard", "code": code}).encode("utf-8")
    try:
        from mitmproxy import http as _http
        flow.response = _http.Response.make(status, body, headers)
    except Exception:
        flow.response = _FallbackResponse(status, body, headers)
    _write_lease_gate_snapshot(flow, body, status)


def _write_lease_gate_snapshot(flow, body_bytes, status):
    """每次拦截最佳努力原子写 inventory/proxy-logs/lease_gate.json（不含请求体敏感内容）。"""
    try:
        req = getattr(flow, "request", None)
        meta = _flow_meta(flow)
        if meta.get("apf_local_control"):
            return
        tdir = meta.get("apf_target") or _active_target()
        if not tdir:
            return
        obj = {}
        try:
            obj = json.loads(bytes(body_bytes or b"{}").decode("utf-8", "replace"))
        except Exception:
            obj = {}
        if not isinstance(obj, dict):
            obj = {}
        code = str(obj.get("code") or meta.get("apf_guard_code") or "DENIED")
        action = str(obj.get("action") or "none")
        intent_id = str(obj.get("intent_id") or meta.get("apf_intent_id") or "")
        m_url = ""
        m_method = ""
        try:
            m_method = str(getattr(req, "method", "") or "")
            m_url = str(getattr(req, "pretty_url", None) or getattr(req, "url", "") or "")
        except Exception:
            pass
        rec = {
            "ts": time.time(),
            "intent_id": intent_id,
            "method": m_method,
            "url": m_url[:512],
            "code": code,
            "status": int(status),
            "reason": str(obj.get("reason") or "")[:500],
            "fix": str(obj.get("fix") or "")[:500],
            "action": action,
            "retryable": bool(obj.get("retryable", False)),
            "retry_after": obj.get("retry_after", 0) if isinstance(obj.get("retry_after"), (int, float)) else 0,
        }
        p = Path(tdir) / "inventory" / "proxy-logs" / "lease_gate.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name("lease_gate.json.tmp.%d.%d.%d" % (os.getpid(), threading.get_ident(), time.time_ns() % 1000000))
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(rec, fh, ensure_ascii=False)
        os.replace(str(tmp), str(p))
    except Exception:
        pass


def _strip_internal_headers(req):
    """剥离所有内部头（x-apf-* 与 proxy-authorization），绝不外泄给目标上游。"""
    try:
        keys = list(req.headers.keys())
    except Exception:
        return
    for key in keys:
        try:
            low = str(key).lower()
            if low.startswith("x-apf-") or low == "proxy-authorization":
                del req.headers[key]
        except Exception:
            pass


def _strip_fencing_header(req):
    _strip_internal_headers(req)


def _is_blocked(flow):
    try:
        if isinstance(getattr(flow, "metadata", None), dict) and flow.metadata.get("apf_blocked"):
            return True
    except Exception:
        pass
    return _flow_key(flow) in _BLOCKED_FLOWS


def _mark_blocked(flow):
    try:
        _BLOCKED_FLOWS.add(_flow_key(flow))
    except Exception:
        pass
    try:
        flow.metadata["apf_blocked"] = True
    except Exception:
        pass


def _loopback_control_allowed():
    return str(os.environ.get("APF_ALLOW_LOOPBACK_CONTROL") or "").strip() == "1"


def _control_plane_ports():
    ports = {8799}
    for tok in str(os.environ.get("APF_CONTROL_PORTS") or "").split(","):
        tok = tok.strip()
        if tok.isdigit():
            p = int(tok)
            if 0 < p <= 65535:
                ports.add(p)
    pac_p = str(os.environ.get("APF_PAC_PORT") or "").strip()
    if pac_p.isdigit() and int(pac_p) > 0:
        ports.add(int(pac_p))
    dirs = []
    try:
        dirs.append(Path(os.environ.get("APF_CONFIG_DIR") or (Path.home() / ".apf")) / "active-proxies")
        dirs.append(Path.home() / ".apf" / "active-proxies")
    except Exception:
        pass
    for d in dirs:
        try:
            if not d.is_dir():
                continue
            for p in list(d.glob("*.json"))[:200]:
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    pv = data.get("port") if isinstance(data, dict) else None
                    if isinstance(pv, int) and not isinstance(pv, bool) and 0 < pv <= 65535:
                        ports.add(pv)
                    elif isinstance(pv, str) and pv.strip().isdigit():
                        iv = int(pv.strip())
                        if 0 < iv <= 65535:
                            ports.add(iv)
                except Exception:
                    continue
        except Exception:
            continue
    return ports


def _authority_tuple(text, default_port):
    s = str(text or "").strip()
    if not s:
        return "", 0
    if "://" not in s:
        s = "//" + s
    try:
        u = urlsplit(s)
        host = (u.hostname or "").lower()
        port = int(u.port or default_port)
        return host, port
    except Exception:
        return "", 0


def _authority_mismatch(req, url):
    headers = getattr(req, "headers", {}) or {}
    host_hdr = _header_ci(headers, "Host")
    if not host_hdr:
        hh = getattr(req, "host_header", None)
        if isinstance(hh, str) and hh.strip():
            host_hdr = hh.strip()
    if not host_hdr:
        return False
    scheme = (urlsplit(str(url or "")).scheme or "http").lower()
    dp = 443 if scheme == "https" else 80
    hh_host, hh_port = _authority_tuple(host_hdr, dp)
    req_host = str(getattr(req, "host", "") or "").strip().lower()
    req_port = getattr(req, "port", None)
    if not req_host or not req_port:
        u_host, u_port = _authority_tuple(url, dp)
        req_host = req_host or u_host
        req_port = req_port or u_port
    try:
        req_port = int(req_port or dp)
    except Exception:
        req_port = dp
    if not hh_host or not req_host:
        return False
    return hh_host != req_host or hh_port != req_port


def _url_port_info(url, req):
    u = urlsplit(str(url or ""))
    scheme = (u.scheme or "http").lower()
    dp = 443 if scheme == "https" else 80
    try:
        port = int(u.port or getattr(req, "port", None) or dp)
    except Exception:
        port = dp
    host = (u.hostname or str(getattr(req, "host", "") or "")).lower()
    return host, port


def _scope_endpoint_allowed(host, port, target_dir):
    import scope_util as _su
    from core.contracts import Target as _T
    tgt = _T.from_path(target_dir)
    sc = tgt.scope if isinstance(tgt.scope, dict) else {}
    eps = set(_su.host_keys(sc))
    bare = {e for e in eps if ":" not in e}
    h = str(host or "").lower()
    hp = "%s:%d" % (h, int(port))
    if ":" in h and not h.startswith("["):
        hp = "[%s]:%d" % (h, int(port))
    if hp in eps:
        return True
    if h in bare and int(port) in (80, 443):
        return True
    return False


def _log_blocked_row(target_dir, method, url, host, category, res, extra=None):
    try:
        row = {
            "ts": store.now_iso(), "seen_at": store.now_iso(),
            "run_id": RUN_ID, "method": method, "url": url,
            "host": host or res.get("host") or "", "category": category or "",
            "code": res.get("code") or "DENIED",
            "status": int(res.get("status") or 403),
            "reason": str(res.get("reason") or "")[:300],
            "fix": str(res.get("fix") or "")[:200],
            "action": "blocked",
        }
        if extra:
            row.update(extra)
        _guard.log_blocked(target_dir, row)
    except Exception:
        pass


def _fail_closed(flow, exc, stage):
    res = {
        "allowed": False, "code": "GUARD_INTERNAL_ERROR",
        "reason": "旁路代理内部异常，已按 fail-closed 策略拒绝（未转发上游）",
        "fix": "检查 mproxy / guard 运行状态后重试；不要在未修复前直连目标",
        "status": 503,
    }
    _mark_blocked(flow)
    _log_blocked_row(_active_target(), str(getattr(getattr(flow, "request", None), "method", "") or ""),
                     str(getattr(getattr(flow, "request", None), "url", "") or ""), "",
                     "", res, {"stage": stage, "error_type": type(exc).__name__})
    try:
        _set_block_response(flow, res)
    except Exception:
        try:
            flow.response = _FallbackResponse(503, b'{"ok":false,"code":"GUARD_INTERNAL_ERROR"}',
                                              {"Content-Type": "application/json", "X-APF-Guard": "GUARD_INTERNAL_ERROR"})
        except Exception:
            try:
                flow.kill()
            except Exception:
                pass


_FILENAME_RE = re.compile(r'filename\*?\s*=\s*(?:"([^"]*)"|([^;\r\n]*))', re.I)
_MAX_BODY_INSPECT = 2 * 1024 * 1024


def _flow_meta(flow):
    m = getattr(flow, "metadata", None)
    if isinstance(m, dict):
        return m
    m = {}
    try:
        flow.metadata = m
    except Exception:
        pass
    return m


def _extract_filenames(raw_bytes, content_type="", content_encoding="", url=""):
    """提取 multipart / 表单 / query filename（同时返回原值与 basename；gzip 解压上限 8MB）。

    multipart 优先用标准库 email.parser.BytesParser(policy=default) 解析 part.get_filename()，
    非 multipart 的 form-urlencoded 与 URL query 用 parse_qs 提取精确 filename 值，正则仅作兜底补充。
    """
    out = []

    def _add(fn):
        fn_s = str(fn or "").strip()[:260]
        if not fn_s or len(out) >= 64:
            return
        base = re.split(r"[/\\]", fn_s)[-1].strip()[:260]
        for cand in (fn_s, base):
            if cand and cand not in out and len(out) < 64:
                out.append(cand)

    raw = bytes(raw_bytes or b"") if isinstance(raw_bytes, (bytes, bytearray)) else str(raw_bytes or "").encode("utf-8")
    if raw and "gzip" in str(content_encoding or "").lower():
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gf:
                raw = gf.read(8 * 1024 * 1024)
        except Exception:
            pass
    text = raw.decode("utf-8", "replace")
    ct_l = str(content_type or "").lower()
    ct_clean = str(content_type or "").replace("\r", "").replace("\n", "")

    # 1) query / form 精确 filename 参数优先（避免把 &other=1 吞进值里）
    try:
        for v in (parse_qs(urlsplit(str(url or "")).query or "").get("filename") or []):
            _add(v)
    except Exception:
        pass
    if "application/x-www-form-urlencoded" in ct_l and text:
        try:
            for v in (parse_qs(text, keep_blank_values=False) or {}).get("filename") or []:
                _add(v)
        except Exception:
            pass

    # 2) multipart 用标准库 MIME 解析器
    if "multipart/form-data" in ct_l and raw:
        try:
            import email.parser as _ep
            import email.policy as _epol
            hdr = ("Content-Type: %s\r\nMIME-Version: 1.0\r\n\r\n" % ct_clean).encode("utf-8", "replace")
            msg = _ep.BytesParser(policy=_epol.default).parsebytes(hdr + raw)
            for part in msg.walk():
                try:
                    fn = part.get_filename()
                except Exception:
                    fn = None
                if fn:
                    _add(fn)
        except Exception:
            pass

    # 3) 正则兜底补充（覆盖非标准分隔符等 MIME 解析未覆盖的情况）
    try:
        for m in _FILENAME_RE.finditer(text):
            fn = (m.group(1) if m.group(1) is not None else (m.group(2) or "").strip())
            _add(fn)
            if len(out) >= 64:
                break
    except Exception:
        pass
    return out[:64]


def _guard_contract_error():
    """检查 sys.modules 中已加载的 capture.guard 是否满足当前 mitm_addon 的最低契约。

    mitmproxy 热重载只重新执行 mitm_addon.py 单文件而不重载已 import 的子模块。若进程曾用旧版
    guard/recorder 启动，热重载后出现“新 addon + 旧子模块”时给出明确契约错配码并 fail-closed，
    避免只抛裸 TypeError 变成难以排障的笼统 GUARD_INTERNAL_ERROR。绝不降级参数绕过新版约束。
    """
    try:
        if not callable(getattr(_guard, "has_body_constraints", None)):
            return "capture.guard 缺少 has_body_constraints（疑似热重载后仍为旧版子模块）"
        ev = getattr(_guard, "evaluate", None)
        if not callable(ev):
            return "capture.guard.evaluate 不可调用"
        import inspect as _inspect
        try:
            params = _inspect.signature(ev).parameters
            has_var_kw = any(p.kind == _inspect.Parameter.VAR_KEYWORD for p in params.values())
            for required_kw in ("role", "body_text", "filenames", "content_type"):
                if required_kw not in params and not has_var_kw:
                    return "capture.guard.evaluate 不支持参数 %s（新旧版本不匹配）" % required_kw
        except (TypeError, ValueError):
            pass
        fk = getattr(_guard, "_check_fencing", None)
        if callable(fk):
            try:
                fparams = _inspect.signature(fk).parameters
                f_var_kw = any(p.kind == _inspect.Parameter.VAR_KEYWORD for p in fparams.values())
                if "nodes" not in fparams and not f_var_kw:
                    return "capture.guard._check_fencing 不支持参数 nodes（新旧版本不匹配）"
            except (TypeError, ValueError):
                pass
        return ""
    except Exception as exc:
        return "guard 契约自检异常：%s" % type(exc).__name__


def _run_guard_eval(target_dir, method, url, intent_id, intent_owner, category, attempt_id,
                    fencing_token, role, body_bytes, content_type, content_encoding=""):
    c_err = _guard_contract_error()
    if c_err:
        return {
            "allowed": False,
            "code": "ADDON_CONTRACT_MISMATCH",
            "reason": "mproxy 脚本与子模块版本不一致（%s）；已按 fail-closed 拒绝，未转发上游" % c_err,
            "fix": "请通过正常启动器整进程重启 mproxy（不要依赖单文件热重载），使 addon 与 guard/recorder 同版本加载",
            "status": 503,
            "intent_id": intent_id,
        }
    raw = bytes(body_bytes or b"")
    if raw and "gzip" in str(content_encoding or "").lower():
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gf:
                raw = gf.read(8 * 1024 * 1024)
        except Exception:
            pass
    # 总纲 667：有 body/keyword 约束时 >2MB fail-closed 413；无 body 约束时截断前 2MB 做普通审计放行
    if len(raw) > _MAX_BODY_INSPECT:
        if _guard.has_body_constraints(target_dir):
            return {"allowed": False, "code": "BODY_TOO_LARGE",
                    "reason": "项目存在 body/keyword 约束，请求体超过 2MB 无法完整安检，按 fail-closed 拒绝",
                    "fix": "减小请求体后重试", "status": 413, "intent_id": intent_id}
        raw = raw[:_MAX_BODY_INSPECT]
    try:
        body_text = raw.decode("utf-8", "replace") if raw else ""
    except Exception:
        body_text = ""
    filenames = _extract_filenames(raw, content_type, "", url)
    return _guard.evaluate(
        target_dir, method=method, url=url,
        intent_id=intent_id, intent_owner=intent_owner,
        category=category, attempt_id=attempt_id,
        fencing_token=fencing_token, role=role,
        body_text=body_text, filenames=filenames, content_type=content_type,
    )


def _set_json_response(flow, status, obj):
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    hdrs = {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"}
    try:
        from mitmproxy import http as mhttp
        flow.response = mhttp.Response.make(status, data, hdrs)
        return
    except Exception:
        pass
    flow.response = _FallbackResponse(status, data, hdrs)


def _selfcheck_sync(target_dir, intent_id, attempt_id, fencing_token):
    c_err = _guard_contract_error()
    if c_err:
        return 503, {"selfcheck": False, "ok": False, "code": "ADDON_CONTRACT_MISMATCH", "reason": c_err}
    import graph as _graph
    import lease_auth as _la
    if not intent_id or not attempt_id or not fencing_token:
        return 409, {"selfcheck": False, "ok": False, "code": "MISSING_LEASE_HEADERS"}
    try:
        nodes = _graph.load(target_dir) or {}
    except Exception:
        return 503, {"selfcheck": False, "ok": False, "code": "GRAPH_UNAVAILABLE"}
    node = nodes.get(intent_id) if isinstance(nodes, dict) else None
    if not isinstance(node, dict) or node.get("kind") != "intent" or node.get("state") != "running":
        return 409, {"selfcheck": False, "ok": False, "code": "INTENT_NOT_RUNNING"}
    _pl_sig = (node.get("payload") or {}) if isinstance(node, dict) else {}
    if str(_pl_sig.get("lease_sig") or "").strip():
        try:
            ok_sig, why_sig = _la.verify_lease(node)
        except Exception:
            ok_sig, why_sig = False, "verify_error"
        # 已签名租约一旦本进程无 lease_key（no_key_in_process）同样 fail-closed，绝不放行
        if not ok_sig:
            code_sc = "LEASE_KEY_MISSING" if why_sig == "no_key_in_process" else "LEASE_SIG_INVALID"
            return 409, {"selfcheck": False, "ok": False, "code": code_sc}
    owner = str(node.get("owner") or "")
    chk = _guard._check_fencing(target_dir, intent_id, owner, attempt_id, fencing_token, nodes=nodes)
    if chk is not None and not chk.get("allowed"):
        return 409, {"selfcheck": False, "ok": False, "code": str(chk.get("code") or "FENCING_DENIED")}
    pl = node.get("payload") if isinstance(node.get("payload"), dict) else {}
    exp_att = str(pl.get("attempt_id") or "")
    exp_tok = str(pl.get("fencing_token") or "")
    if exp_att and exp_att != attempt_id:
        return 409, {"selfcheck": False, "ok": False, "code": "ATTEMPT_MISMATCH"}
    if exp_tok and exp_tok != fencing_token:
        return 409, {"selfcheck": False, "ok": False, "code": "FENCING_MISMATCH"}
    return 200, {"selfcheck": True, "ok": True, "via": "mproxy", "service": "mproxy",
                 "fencing": "ok", "target": str(target_dir), "intent_id": intent_id}


try:
    _MITM_WORKERS = max(1, min(64, int(os.environ.get("APF_MITM_WORKERS") or "16")))
except Exception:
    _MITM_WORKERS = 16
_EXECUTOR = concurrent.futures.ThreadPoolExecutor(max_workers=_MITM_WORKERS, thread_name_prefix="apf-guard")


async def request(flow):
    """旁路硬闸：所有 HTTP 请求转发前在线程池执行 guard.evaluate，绝不阻塞 mitmproxy 事件循环。"""
    req = getattr(flow, "request", None)
    if req is None:
        return
    try:
        method = str(getattr(req, "method", "") or "GET").upper()
        if method == "CONNECT":
            return
        target_dir = _active_target()
        try:
            url = str(getattr(req, "pretty_url", None) or getattr(req, "url", "") or "")
        except Exception:
            url = str(getattr(req, "url", "") or "")
        category = _recorder.category(url)
        host, port = _url_port_info(url, req)
        ep_host = "%s:%d" % (host, port)
        headers = getattr(req, "headers", {}) or {}
        meta = _flow_meta(flow)

        # 内建本地控制端点（__ping / __ticket / __selfcheck / 其它 apf-control.internal）：绝不转发上游、不记账。
        if host == "apf-control.internal":
            path_local = urlsplit(url).path or "/"
            if path_local == "/__ping":
                if not callable(getattr(_recorder, "target_hash_for", None)) or _guard_contract_error():
                    _local_json_response(flow, 503, {
                        "ok": False, "apf_mproxy": False,
                        "code": "ADDON_CONTRACT_MISMATCH",
                        "reason": "mproxy 脚本热重载后子模块版本不一致，需通过启动器整进程重启 mproxy 恢复",
                    })
                    return
                _lk_hex_ping = ""
                try:
                    import lease_auth as _la_ping
                    _lk_hex_ping = str(_la_ping.get_lease_key_hex() or "")
                except Exception:
                    _lk_hex_ping = ""
                _lk_fp_ping = ""
                if _lk_hex_ping:
                    import hashlib as _hashlib_ping
                    _lk_fp_ping = _hashlib_ping.sha256(_lk_hex_ping.encode("utf-8")).hexdigest()[:16]
                _local_json_response(flow, 200, {
                    "ok": True, "apf_mproxy": True, "apf_ping": True,
                    "target_hash": _recorder.target_hash_for(target_dir),
                    "lease_ready": bool(_lk_hex_ping),
                    "lease_key_fp": _lk_fp_ping,
                })
                return
            if path_local == "/__ticket":
                if method not in ("POST", "DELETE"):
                    _local_json_response(flow, 405, {"ok": False, "code": "METHOD_NOT_ALLOWED"})
                    return
                hdr_bk = _header_ci(headers, "x-apf-bridge-key")
                exp_bk = str(_BRIDGE_KEY[0] or "")
                ok_bk = bool(exp_bk and hdr_bk)
                if ok_bk:
                    try:
                        ok_bk = hmac.compare_digest(hdr_bk.encode("utf-8"), exp_bk.encode("utf-8"))
                    except Exception:
                        ok_bk = False
                if not ok_bk:
                    _local_json_response(flow, 403, {"ok": False, "code": "BRIDGE_KEY_INVALID"})
                    return
                if method == "POST":
                    try:
                        raw_t = getattr(req, "raw_content", None)
                        if raw_t is None:
                            raw_t = getattr(req, "content", b"")
                        body_obj = json.loads(bytes(raw_t or b"{}").decode("utf-8", "replace"))
                    except Exception:
                        body_obj = {}
                    if not isinstance(body_obj, dict):
                        body_obj = {}
                    t_val = str(body_obj.get("ticket") or "").strip()
                    if not t_val:
                        _local_json_response(flow, 400, {"ok": False, "code": "TICKET_REQUIRED"})
                        return
                    try:
                        exp_ts = float(body_obj.get("exp") or (time.time() + 600))
                    except Exception:
                        exp_ts = time.time() + 600
                    rec_t = {
                        "intent_id": str(body_obj.get("intent_id") or ""),
                        "attempt_id": str(body_obj.get("attempt_id") or ""),
                        "fencing_token": str(body_obj.get("fencing_token") or ""),
                        "exp": exp_ts,
                    }
                    now_t = time.time()
                    with _TICKETS_LOCK:
                        for old_k in [k for k, v in _TICKETS.items() if float(v.get("exp") or 0) <= now_t - 3600]:
                            _TICKETS.pop(old_k, None)
                        _TICKETS[t_val] = rec_t
                    _local_json_response(flow, 200, {"ok": True, "ticket_exp": exp_ts})
                    return
                qs_t = parse_qs(urlsplit(url).query or "")
                t_del = str((qs_t.get("ticket") or [""])[0] or "").strip()
                if not t_del:
                    try:
                        raw_d = getattr(req, "raw_content", None) or b"{}"
                        t_del = str((json.loads(bytes(raw_d).decode("utf-8", "replace")) or {}).get("ticket") or "").strip()
                    except Exception:
                        t_del = ""
                with _TICKETS_LOCK:
                    _TICKETS.pop(t_del, None)
                _local_json_response(flow, 200, {"ok": True})
                return
            if path_local == "/__selfcheck":
                meta["apf_selfcheck"] = True
                meta["apf_local_control"] = True
                iid_h = (_header_ci(headers, "x-apf-intent") or "").strip()
                att_h = (_header_ci(headers, "x-apf-attempt") or "").strip()
                tok_h = (_header_ci(headers, "x-apf-fencing") or "").strip()
                loop_sc = asyncio.get_running_loop()
                try:
                    st_sc, obj_sc = await loop_sc.run_in_executor(
                        _EXECUTOR, _selfcheck_sync, target_dir, iid_h, att_h, tok_h)
                except Exception:
                    st_sc, obj_sc = 503, {"selfcheck": False, "ok": False, "code": "SELFCHECK_ERROR"}
                _set_json_response(flow, st_sc, obj_sc)
                return
            _local_json_response(flow, 404, {"ok": False, "code": "LOCAL_CONTROL_NOT_FOUND"})
            return

        # 会话票据（受管浏览器）：先剥离票据头并以票据表权威三元组覆盖伪造租约头，再走正常 guard 租约/scope/方法闸。
        ticket_hdr = (_header_ci(headers, "x-apf-session-ticket") or "").strip()
        if ticket_hdr:
            with _TICKETS_LOCK:
                t_ent = _TICKETS.get(ticket_hdr)
                expired_ticket = False
                if t_ent is not None and float(t_ent.get("exp") or 0) <= time.time():
                    _TICKETS.pop(ticket_hdr, None)
                    t_ent = None
                    expired_ticket = True
            if t_ent is None:
                _local_json_response(flow, 403, {
                    "ok": False,
                    "code": "BROWSER_TICKET_EXPIRED" if expired_ticket else "BROWSER_TICKET_INVALID",
                })
                return
            for hk in list(getattr(req, "headers", {}).keys()):
                lk = str(hk).lower()
                if lk in ("x-apf-intent", "x-apf-attempt", "x-apf-fencing",
                          "x-apf-session-ticket", "x-apf-no-ledger"):
                    try:
                        del req.headers[hk]
                    except Exception:
                        pass
            try:
                req.headers["X-APF-Intent"] = str(t_ent.get("intent_id") or "")
                req.headers["X-APF-Attempt"] = str(t_ent.get("attempt_id") or "")
                req.headers["X-APF-Fencing"] = str(t_ent.get("fencing_token") or "")
            except Exception:
                pass
            headers = getattr(req, "headers", headers) or headers

        # 1) 控制面端口：即便写进 scope 也一律 403（APF_ALLOW_LOOPBACK_CONTROL=1 人工显式豁免除外）。
        if port in _control_plane_ports() and not _loopback_control_allowed():
            res = {"allowed": False, "code": "SCOPE_CONTROL_PORT",
                   "reason": "控制面端口禁止经 mproxy 访问（防止 Worker 调控制面绕过闸）",
                   "fix": "只向 scope 内的目标端口发包", "status": 403, "host": ep_host}
            _mark_blocked(flow)
            _log_blocked_row(target_dir, method, url, ep_host, category, res)
            _set_block_response(flow, res)
            return

        # 2) URL authority 与 Host 头不一致 → 400 AUTHORITY_MISMATCH（防 Host 混淆走私）。
        if _authority_mismatch(req, url):
            res = {"allowed": False, "code": "AUTHORITY_MISMATCH",
                   "reason": "请求 URL authority 与 Host 头不一致",
                   "fix": "保持 Host 头与请求目标 URL 的 host:port 一致", "status": 400,
                   "host": ep_host}
            _mark_blocked(flow)
            _log_blocked_row(target_dir, method, url, ep_host, category, res)
            _set_block_response(flow, res)
            return

        # 3) 统一 guard 评估（scope/method/fencing/campaign/policy/rate/quota）在线程池执行。
        raw_body = getattr(req, "raw_content", None)
        if raw_body is None:
            raw_body = getattr(req, "content", None)
        if isinstance(raw_body, str):
            raw_body = raw_body.encode("utf-8", "replace")
        if not isinstance(raw_body, (bytes, bytearray)):
            raw_body = b""
        raw_body = bytes(raw_body)
        # >2MB 的分流（有 body/keyword 约束则 413 fail-closed，无约束则截断审计）在线程池 _run_guard_eval 内完成

        intent_id, intent_owner, intent_mode = _intent_for_request(headers, category)
        attempt_id = (_header_ci(headers, "x-apf-attempt") or "").strip()[:160]
        fencing_token = (_header_ci(headers, "x-apf-fencing") or "").strip()[:200]
        # 安全：绝不采信客户端 X-APF-Role 头；角色由 guard 按已验证租约 node.owner 权威推导
        role = "Worker"
        content_type = (_header_ci(headers, "content-type") or "").strip()[:200]
        content_encoding = (_header_ci(headers, "content-encoding") or "").strip()[:100]
        target_dir_str = str(target_dir)

        loop = asyncio.get_running_loop()
        try:
            res = await loop.run_in_executor(
                _EXECUTOR, _run_guard_eval, target_dir_str, method, url, intent_id, intent_owner,
                category, attempt_id, fencing_token, role, raw_body, content_type, content_encoding)
        except Exception as exc:
            _fail_closed(flow, exc, "guard.evaluate")
            return
        if not isinstance(res, dict):
            _fail_closed(flow, RuntimeError("non-dict guard result"), "guard.evaluate")
            return
        if res.get("allowed"):
            try:
                meta["apf_attr"] = (res.get("intent_id") or intent_id,
                                    res.get("intent_owner") or intent_owner,
                                    intent_mode, attempt_id)
            except Exception:
                pass
            rid = str(res.get("reservation_id") or "")
            meta["apf_reservation_id"] = rid
            meta["apf_rid"] = rid
            meta["apf_guard_reserved"] = True
            lc = str(res.get("ledger_class") or "")
            if not lc:
                lc = "evidence_fetch" if category in _STATIC_CATEGORIES else "probe"
            meta["apf_ledger_class"] = lc
            meta["apf_class"] = lc
            meta["apf_intent_id"] = str(res.get("intent_id") or intent_id or "")
            meta["apf_intent_owner"] = str(res.get("intent_owner") or intent_owner or "")
            meta["apf_attempt_id"] = str(attempt_id or "")
            try:
                _strip_internal_headers(req)
            except Exception:
                pass
            return

        _mark_blocked(flow)
        _log_blocked_row(target_dir, method, url, ep_host, category, res, {
            "intent_id": res.get("intent_id") or intent_id,
            "intent_owner": intent_owner,
            "attempt_id": "",
            "intent_mode": intent_mode,
        })
        _set_block_response(flow, res)
    except Exception as exc:
        _fail_closed(flow, exc, "request")


async def http_connect(flow):
    """CONNECT 隧道建立前检查：控制面端口、scope 外 endpoint、显式 CONNECT 方法隧道一律 403。"""
    try:
        req = getattr(flow, "request", None)
        if req is None:
            return
        host = str(getattr(req, "host", "") or "").strip().lower()
        try:
            port = int(getattr(req, "port", 0) or 443)
        except Exception:
            port = 443
        ep_host = "%s:%d" % (host, port)
        target_dir = _active_target()
        if port in _control_plane_ports() and not _loopback_control_allowed():
            res = {"allowed": False, "code": "SCOPE_CONTROL_PORT",
                   "reason": "控制面端口禁止建立 CONNECT 隧道",
                   "fix": "只向 scope 内目标端口建立隧道", "status": 403, "host": ep_host}
            _mark_blocked(flow)
            _log_blocked_row(target_dir, "CONNECT", "connect://%s" % ep_host, ep_host, "", res)
            _set_block_response(flow, res)
            return
        try:
            from core.contracts import Target as _T
            sc = _T.from_path(target_dir).scope
            sc = sc if isinstance(sc, dict) else {}
            raw_methods = [str(m or "").upper() for m in (sc.get("allowed_methods") or [])]
            if "CONNECT" in raw_methods:
                res = {"allowed": False, "code": "CONNECT_METHOD_DENIED",
                       "reason": "CONNECT 隧道方法被禁用（禁止用裸 TCP 隧道绕过 HTTP 方法/约束闸）",
                       "fix": "改用普通 HTTP 请求（GET/POST 等）并携带租约头", "status": 403, "host": ep_host}
                _mark_blocked(flow)
                _log_blocked_row(target_dir, "CONNECT", "connect://%s" % ep_host, ep_host, "", res)
                _set_block_response(flow, res)
                return
        except Exception as exc:
            _fail_closed(flow, exc, "http_connect.methods")
            return
        try:
            allowed = _scope_endpoint_allowed(host, port, target_dir)
        except Exception as exc:
            _fail_closed(flow, exc, "http_connect.scope")
            return
        if not allowed:
            res = {"allowed": False, "code": "SCOPE",
                   "reason": "CONNECT 目标 endpoint 不在 scope 内：%s" % ep_host,
                   "fix": "只向 scope.hosts 声明的精确 host:port 发起 CONNECT",
                   "status": 403, "host": ep_host}
            _mark_blocked(flow)
            _log_blocked_row(target_dir, "CONNECT", "connect://%s" % ep_host, ep_host, "", res,
                             {"port": port})
            _set_block_response(flow, res)
            return
    except Exception as exc:
        _fail_closed(flow, exc, "http_connect")


def tcp_start(flow):
    """TCP 层兜底：非 scope 或控制面端口的 TCP 流直接 kill（防 rawtcp 隧道穿透）。"""
    try:
        addr = getattr(getattr(flow, "server_conn", None), "address", None)
        if not addr or len(addr) < 2:
            return
        host, port = str(addr[0] or "").lower(), int(addr[1])
        target_dir = _active_target()
        bad = (port in _control_plane_ports() and not _loopback_control_allowed())
        if not bad:
            try:
                bad = not _scope_endpoint_allowed(host, port, target_dir)
            except Exception:
                bad = True
        if bad:
            flow.kill()
    except Exception:
        pass


def _settle_reservation(flow, status, req, resp, category=""):
    """对带预留 rid 的转发请求做 commit_and_release 精确结算（返回 True 表示账本已由本函数负责）。"""
    meta = _flow_meta(flow)
    if not meta.get("apf_guard_reserved"):
        return False
    rid = str(meta.get("apf_rid") or meta.get("apf_reservation_id") or "")
    if meta.get("apf_reservation_settled"):
        return True
    meta["apf_reservation_settled"] = True
    tgt = _active_target()
    if not rid:
        return False
    try:
        import ledger as _ledger
        sync_off = str(os.environ.get("APF_CAPTURE_LEDGER_SYNC", "1")).strip().lower() in ("0", "false", "off", "no")
        attr = meta.get("apf_attr") or ("", "", "", "")
        iid = str((attr[0] if len(attr) > 0 else "") or "")
        owner = str((attr[1] if len(attr) > 1 else "") or "")
        mode = str((attr[2] if len(attr) > 2 else "") or "")
        att_id = str((attr[3] if len(attr) > 3 else "") or "")
        if sync_off or not iid:
            _ledger.release(tgt, rid)
            return True
        low = owner.lower()
        role = "Verifier" if "verifier" in low else ("Planner" if "planner" in low else "Worker")
        lclass = str(meta.get("apf_class") or meta.get("apf_ledger_class") or "") or (
            "evidence_fetch" if (category in _STATIC_CATEGORIES
                                 or _recorder.category(str(getattr(req, "url", "") or "")) in _STATIC_CATEGORIES)
            else "probe")
        raw_c = getattr(resp, "raw_content", None) if resp is not None else None
        bsize = len(raw_c) if isinstance(raw_c, (bytes, bytearray)) else 0
        lrow = {
            "method": str(getattr(req, "method", "GET") or "GET"),
            "url": str(getattr(req, "pretty_url", None) or getattr(req, "url", "") or ""),
            "status": int(status or 0), "bytes": bsize,
            "via": "capture-proxy", "source": "capture", "intent_id": iid,
            "attribution": "intent", "role": role, "agent": owner or "",
            "class": lclass, "usage_kind": "actual",
            "attempt_id": str(att_id or ""),
            "note": "旁路流量预留结算(%s)" % (mode or "auto"),
            "body_sha": "",
        }
        try:
            cres = _ledger.commit_and_release(tgt, rid, lrow)
            if isinstance(cres, dict) and not cres.get("ok") and cres.get("code") == "RESERVATION_NOT_FOUND":
                # 预留已 TTL 过期释放（例如慢响应超过 ttl），但请求已真实发出：兜底记账防丢 actual。
                _ledger.append(tgt, lrow)
        except Exception:
            pass
    except Exception:
        pass
    return True


def response(flow):
    req = getattr(flow, "request", None)
    resp = getattr(flow, "response", None)
    if req is None or resp is None:
        return
    meta = getattr(flow, "metadata", None)
    if isinstance(meta, dict) and (meta.get("apf_selfcheck") or meta.get("apf_local_control")):
        return
    if str(req.method).upper() == "CONNECT" or _is_blocked(flow):
        _BLOCKED_FLOWS.discard(_flow_key(flow))
        return
    handled = _settle_reservation(flow, resp.status_code, req, resp)
    try:
        _record(flow, resp.status_code, req, resp, sync_ledger=not handled)
    except Exception:
        pass


def error(flow):
    """无响应/连接失败也进失败清单，status=0，并释放/结算对应预留。"""
    req = getattr(flow, "request", None)
    if req is None:
        return
    meta = getattr(flow, "metadata", None)
    if isinstance(meta, dict) and (meta.get("apf_selfcheck") or meta.get("apf_local_control")):
        return
    if str(req.method).upper() == "CONNECT" or _is_blocked(flow):
        _BLOCKED_FLOWS.discard(_flow_key(flow))
        return
    handled = _settle_reservation(flow, 0, req, None)
    try:
        _record(flow, 0, req, None, sync_ledger=not handled)
    except Exception:
        pass


def clientdisconnect(flow):
    """客户端断开连接：已过放行并扣预留的请求保守 commit 一次（标记 settled 防 error/response 重复结算）。"""
    try:
        req = getattr(flow, "request", None)
        if req is None:
            return
        meta = getattr(flow, "metadata", None)
        if isinstance(meta, dict) and (meta.get("apf_selfcheck") or meta.get("apf_local_control")):
            return
        if str(getattr(req, "method", "") or "").upper() == "CONNECT" or _is_blocked(flow):
            return
        _settle_reservation(flow, 0, req, None)
    except Exception:
        pass


_LEASE_KEY_STDIN_DONE = _HOLDER.stdin_done


def _read_lease_key_from_stdin():
    """mitmdump 启动时从父进程 stdin 读取一行 {"lease_key": hex}（非 TTY 且限时 0.5s，绝不阻塞启动）。"""
    if _LEASE_KEY_STDIN_DONE[0]:
        return
    _LEASE_KEY_STDIN_DONE[0] = True
    try:
        stdin = sys.stdin
        if stdin is None or stdin.closed or stdin.isatty():
            return
    except Exception:
        return
    import threading
    box = {}

    def _rd():
        try:
            line = sys.stdin.readline()
            if line and line.strip():
                obj = json.loads(line)
                if isinstance(obj, dict):
                    if obj.get("lease_key"):
                        box["key"] = str(obj["lease_key"])
                    if "bridge_key" in obj and obj.get("bridge_key") is not None:
                        box["bridge_key"] = str(obj["bridge_key"])
        except Exception:
            pass

    t = threading.Thread(target=_rd, daemon=True, name="apf-leasekey-stdin")
    try:
        t.start()
        t.join(timeout=0.5)
    except Exception:
        pass
    k = box.get("key")
    if k:
        try:
            import lease_auth
            lease_auth.set_lease_key(k)
        except Exception:
            pass
    if "bridge_key" in box:
        _BRIDGE_KEY[0] = str(box.get("bridge_key") or "")


def load(loader):
    """mitmproxy addon load 钩子：初始化内部状态；仅显式 APF_SYSTEM_PAC=1 时启动 PAC 服务。

    仅 import capture.mitm_addon（含子进程测试 import）绝不启动任何监听线程或端口。
    """
    _read_lease_key_from_stdin()
    _STATE.update(_load_state())
    try:
        _SEQ[0] = len(store.load_flows(TARGET))
    except Exception:
        _SEQ[0] = 0
    if (str(os.environ.get("APF_SYSTEM_PAC") or "").strip() == "1"
            and str(os.environ.get("APF_PAC_PORT") or "").strip() not in ("", "0")):
        _start_pac_server()


class _PacHandler(http.server.BaseHTTPRequestHandler):
    """PAC HTTP 读取器：文件存在返回 200；文件缺失/读取失败返回 503 + no-store（绝不返回 DIRECT 兜底）。"""

    def do_GET(self):
        path_only = str(getattr(self, "path", "") or "").split("?")[0]
        if path_only not in ("/proxy.pac", "/pac"):
            self.send_response(404)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        pac_file = str(getattr(self.server, "pac_file", "") or os.environ.get("APF_PAC_FILE") or "")
        data = None
        if pac_file:
            try:
                data = Path(pac_file).read_bytes()
            except Exception:
                data = None
        if data is None or not data.strip():
            body = b"PAC file temporarily unavailable (503)\n"
            self.send_response(503)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except Exception:
                pass
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ns-proxy-autoconfig")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def log_message(self, *args):
        pass


def _start_pac_server():
    """在 daemon 线程里提供 http://127.0.0.1:<pac_port>/proxy.pac（仅 APF_SYSTEM_PAC=1 时启动）。"""
    if str(os.environ.get("APF_SYSTEM_PAC") or "").strip() != "1":
        return
    try:
        port = int(os.environ.get("APF_PAC_PORT") or 0)
    except Exception:
        port = 0
    pac_file = str(os.environ.get("APF_PAC_FILE") or "")
    if not port or not pac_file:
        return
    import threading
    try:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), _PacHandler)
        srv.pac_file = pac_file
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True, name="apf-pac-http").start()
    except Exception:
        pass
