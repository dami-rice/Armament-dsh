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
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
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
_STATIC_CATEGORIES = ("resource", "js")


def _header_ci(headers, name):
    want = str(name).lower()
    for key, val in (headers or {}).items():
        if str(key).lower() == want:
            return str(val or "").strip()
    return ""


def _running_intent_rows():
    now = time.time()
    if now - float(_INTENT_CACHE.get("ts") or 0.0) < 1.5:
        return _INTENT_CACHE.get("rows") or []
    rows = []
    try:
        import state as _state
        rows = _state.intent_list(TARGET, status="running") or []
    except Exception:
        rows = []
    _INTENT_CACHE["ts"] = now
    _INTENT_CACHE["rows"] = rows
    return rows


def _intent_for_request(req_headers, category):
    """返回 (intent_id, owner, attribution_mode)。

    归因顺序：请求头 X-APF-Intent 显式指定 → 若当前恰有 1 条 running intent
    则自动归给它；多条 running 且没带头时不猜（只进流量库，不记配额）。
    资源类（图片/CSS/字体）不自动消耗配额。
    """
    if str(os.environ.get("APF_CAPTURE_LEDGER_SYNC", "1")).strip().lower() in ("0", "false", "off", "no"):
        return "", "", ""
    if _header_ci(req_headers, "x-apf-no-ledger"):
        return "", "", ""
    explicit = _header_ci(req_headers, "x-apf-intent")
    if explicit:
        return explicit[:120], "", "header"
    if category in _STATIC_CATEGORIES:
        return "", "", ""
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


def _sync_ledger(row, intent_id, owner, mode, attempt_id=""):
    if not intent_id:
        return
    try:
        import ledger as _ledger
        low = str(owner or "").lower()
        role = "Verifier" if "verifier" in low else ("Planner" if "planner" in low else "Worker")
        _ledger.append(TARGET, {
            "ts": row.get("ts"), "ts_iso": str(row.get("seen_at") or "")[:19],
            "method": row.get("method"), "url": row.get("url"),
            "status": row.get("status"), "bytes": int(row.get("response_size") or 0),
            "via": "capture-proxy", "source": "capture", "intent_id": intent_id,
            "attribution": "intent", "role": role, "agent": owner or "",
            "class": "probe", "usage_kind": "actual",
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
        fh.flush()
        os.fsync(fh.fileno())


def _host_allowed(url):
    if not SCOPED_HOSTS:
        return True
    host = (urlparse(str(url)).hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in SCOPED_HOSTS)


def _record(flow, status, req, resp):
    url = str(req.url)
    if not _host_allowed(url):
        return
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
    row = store.record_exchange(TARGET, meta, req_body=req_body, resp_body=resp_body,
                                content_type=ctype)
    if intent_mode == "unattributed":
        _log_unattributed(method, url, category, flow_id)
    _sync_ledger(row, intent_id, intent_owner, intent_mode, attempt_id=attempt_id)
    _recorder.append_jsonl(URL_INDEX if 200 <= code < 400 else FAILED_INDEX, row)
    if params:
        param_extract.merge_file(PARAMS_DIR / ("%s.json" % uid), params)
    _write_request(uid, row, method, url, code, req_headers, resp_headers,
                   row.get("response_preview") or "")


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
    code = str(res.get("code") or "DENIED")
    try:
        status = int(res.get("status") or 403)
    except Exception:
        status = 403
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "X-APF-Guard": code,
        "X-APF-Fencing-Mode": str(res.get("fencing_mode") or ""),
        "Connection": "close",
    }
    body = _guard.block_body(res)
    try:
        from mitmproxy import http as _http
        flow.response = _http.Response.make(status, body, headers)
    except Exception:
        flow.response = _FallbackResponse(status, body, headers)


def _strip_fencing_header(req):
    """fencing_token 是租约凭据，校验通过后剥离，绝不能转发给目标或落进请求日志。"""
    try:
        for key in list(req.headers.keys()):
            if str(key).lower() == "x-apf-fencing":
                del req.headers[key]
    except Exception:
        pass


def request(flow):
    """旁路硬闸：请求转发前执行 campaign/策略/限速/意图配额检查（v8.4.0 P2-3）。

    被拦请求直接合成 403 JSON + X-APF-Guard 头，不转发到上游；写一行
    blocked_index.jsonl 供审计；response/error 钩子会跳过被拦 flow，避免把
    合成 403 当作目标响应写进 flows/ledger。
    """
    req = getattr(flow, "request", None)
    if req is None:
        return
    method = str(getattr(req, "method", "") or "GET").upper()
    if method == "CONNECT":
        return
    if not _guard.enabled():
        return
    url = str(getattr(req, "url", "") or "")
    if not _host_allowed(url):
        return
    headers = dict(getattr(req, "headers", {}) or {})
    category = _recorder.category(url)
    intent_id, intent_owner, intent_mode = _intent_for_request(headers, category)
    attempt_id = (_header_ci(headers, "x-apf-attempt") or "").strip()[:160]
    fencing_token = (_header_ci(headers, "x-apf-fencing") or "").strip()[:200]
    res = _guard.evaluate(TARGET, method=method, url=url,
                          intent_id=intent_id, intent_owner=intent_owner,
                          category=category, attempt_id=attempt_id,
                          fencing_token=fencing_token)
    if res.get("allowed"):
        _strip_fencing_header(req)
        return
    _BLOCKED_FLOWS.add(_flow_key(flow))
    try:
        _guard.log_blocked(TARGET, {
            "ts": store.now_iso(), "seen_at": store.now_iso(),
            "run_id": RUN_ID, "method": method, "url": url,
            "host": res.get("host") or "", "category": category,
            "code": res.get("code") or "DENIED",
            "status": int(res.get("status") or 403),
            "reason": res.get("reason") or "",
            "fix": res.get("fix") or "",
            "intent_id": intent_id, "intent_owner": intent_owner,
            "attempt_id": attempt_id,
            "intent_mode": intent_mode, "action": "blocked",
        })
    except Exception:
        pass
    _set_block_response(flow, res)


def response(flow):
    req = getattr(flow, "request", None)
    resp = getattr(flow, "response", None)
    if req is None or resp is None:
        return
    if str(req.method).upper() == "CONNECT":
        return
    key = _flow_key(flow)
    if key in _BLOCKED_FLOWS:
        _BLOCKED_FLOWS.discard(key)
        return
    _record(flow, resp.status_code, req, resp)


def error(flow):
    """无响应/连接失败也进失败清单，status=0。"""
    req = getattr(flow, "request", None)
    if req is None or str(req.method).upper() == "CONNECT":
        return
    key = _flow_key(flow)
    if key in _BLOCKED_FLOWS:
        _BLOCKED_FLOWS.discard(key)
        return
    _record(flow, 0, req, None)


_STATE.update(_load_state())
try:
    _SEQ[0] = len(store.load_flows(TARGET))
except Exception:
    _SEQ[0] = 0


def _start_pac_server():
    """在 daemon 线程里提供 http://127.0.0.1:<pac_port>/proxy.pac。

    Windows/Chrome 对 file:// PAC 支持不稳定，HTTP PAC 兼容性最好；
    PAC 内容由 proxy_hooks 写入 APF_PAC_FILE，每次请求现读，stop 时随进程退出。
    """
    port = int(os.environ.get("APF_PAC_PORT") or 0)
    pac_file = str(os.environ.get("APF_PAC_FILE") or "")
    if not port or not pac_file:
        return
    import http.server
    import threading

    class _PacHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.split("?")[0] in ("/proxy.pac", "/pac"):
                try:
                    data = Path(pac_file).read_bytes()
                except Exception:
                    data = b"function FindProxyForURL(url, host){return 'DIRECT';}\n"
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ns-proxy-autoconfig")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *args):
            pass

    try:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), _PacHandler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True, name="apf-pac").start()
    except Exception:
        pass


_start_pac_server()