#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""runtime_http.py —— 框架内部辅助请求的唯一出口（强制经项目 mproxy）。

替代历史直连探针出口：
- 不直连目标；只读目标 `inventory/proxy-logs/recorder.json` 里的本机代理端口；
- 不写 ledger（账本由 mproxy 旁路统一记 actual，避免双记）；
- 保存与旧 probe 兼容的 evidence/resp 文件，供 retest / mutate / baseline 等读正文；
- 支持从环境变量读取 DSH 租约三头（APF_INTENT/APF_ATTEMPT/APF_FENCING），
  不把 fencing_token 写进证据文件。
"""
import hashlib
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _fail(code, error, status=None):
    return {"ok": False, "status": status, "code": code, "error": error}


def _root_of(target):
    return Path(getattr(target, "root", target)).resolve()


def _recorder(root):
    p = root / "inventory" / "proxy-logs" / "recorder.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _merge_lease_headers(headers):
    out = {}
    for k, v in (headers or {}).items():
        if v is not None:
            out[str(k)] = str(v)
    lower = {k.lower() for k in out}
    for env_name, hdr in (
        ("APF_INTENT", "X-APF-Intent"),
        ("APF_INTENT_ID", "X-APF-Intent"),
        ("APF_ATTEMPT", "X-APF-Attempt"),
        ("APF_ATTEMPT_ID", "X-APF-Attempt"),
        ("APF_FENCING", "X-APF-Fencing"),
        ("APF_FENCING_TOKEN", "X-APF-Fencing"),
    ):
        val = str(os.environ.get(env_name) or "").strip()
        if val and hdr.lower() not in lower:
            out[hdr] = val
            lower.add(hdr.lower())
    return out


def _safe_headers(headers):
    out = {}
    for k, v in (headers or {}).items():
        lk = str(k).lower()
        if lk in ("set-cookie", "authorization", "proxy-authorization"):
            continue
        out[str(k)] = str(v)
    return out


def do_request(target, url, method="GET", headers=None, body=None,
               timeout=15.0, note="", via="runtime_http", **kwargs):
    """通过项目 mproxy 发一条请求；保持 retest/mutate/baseline 所需的返回字段口径。"""
    root = _root_of(target)
    rec = _recorder(root)
    port = int(rec.get("port") or 0)
    if port <= 0:
        return _fail("PROXY_NOT_CONFIGURED",
                     "未找到项目 mproxy recorder.json，拒绝直连目标；先 capture.py ensure")
    proxy = "http://127.0.0.1:%d" % port
    ca_cert = str(rec.get("ca_cert") or "").strip()
    try:
        ctx = ssl.create_default_context(cafile=ca_cert) if ca_cert and Path(ca_cert).exists() \
            else ssl.create_default_context()
    except Exception as exc:
        return _fail("PROXY_CA_ERROR", "加载 mproxy CA 失败: %s" % exc)

    hdrs = _merge_lease_headers(headers)
    data = body
    if isinstance(data, str):
        data = data.encode("utf-8")
    req = urllib.request.Request(str(url), data=data, headers=hdrs,
                                 method=str(method or "GET").upper())
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
        urllib.request.HTTPSHandler(context=ctx),
    )
    status, rheaders, raw = None, {}, b""
    t0 = time.time()
    try:
        try:
            with opener.open(req, timeout=float(timeout or 15.0)) as resp:
                status = int(getattr(resp, "status", 0) or resp.getcode() or 0)
                rheaders = dict(resp.headers.items()) if resp.headers else {}
                raw = resp.read(2_000_000)
        except urllib.error.HTTPError as exc:
            status = int(exc.code or 0)
            rheaders = dict(exc.headers.items()) if exc.headers else {}
            raw = exc.read(2_000_000)
    except Exception as exc:
        return _fail("PROXY_REQUEST_FAILED",
                     "%s: %s" % (type(exc).__name__, exc))
    elapsed_ms = round((time.time() - t0) * 1000.0, 1)
    text = (raw or b"").decode("utf-8", "replace")
    guard_hdr = ""
    for k, v in rheaders.items():
        if str(k).lower() == "x-apf-guard":
            guard_hdr = str(v)
            break

    ev_dir = root / "evidence" / "action"
    ev_dir.mkdir(parents=True, exist_ok=True)
    tok = "%s-%s" % (time.strftime("%Y%m%d-%H%M%S"), uuid.uuid4().hex[:10])
    resp_rel = "evidence/action/%s.resp" % tok
    ev_rel = "evidence/action/%s.json" % tok
    resp_head = "\n".join("%s: %s" % (k, v) for k, v in _safe_headers(rheaders).items())
    resp_text = "HTTP %s\n%s\n\n%s" % (status, resp_head, text)
    (root / resp_rel).write_bytes(resp_text.encode("utf-8"))
    ev_obj = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "kind": "runtime_http",
        "request": {"method": str(method or "GET").upper(), "url": str(url),
                    "note": str(note or ""), "via": str(via or "runtime_http")},
        "response": {"status": status, "headers": _safe_headers(rheaders),
                     "body": text, "encoding": "utf-8"},
        "duration_ms": elapsed_ms,
    }
    (root / ev_rel).write_text(json.dumps(ev_obj, ensure_ascii=False), encoding="utf-8")
    sha = hashlib.sha256(raw or b"").hexdigest()
    out = {
        "ok": True, "status": status, "headers": _safe_headers(rheaders),
        "resp": resp_rel, "evidence": ev_rel,
        "body_excerpt": text[:4000], "bytes": len(raw or b""),
        "resp_sha256": sha, "elapsed_ms": elapsed_ms,
    }
    if guard_hdr:
        out.update({"ok": False, "code": guard_hdr[:60], "gate": "mproxy",
                    "error": "mproxy 拒绝请求（%s）: %s" % (guard_hdr[:60], text[:300])})
    return out