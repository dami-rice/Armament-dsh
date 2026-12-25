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
_SHARED = str(ROOT / "skills" / "_shared")
if _SHARED not in sys.path:
    sys.path.insert(0, _SHARED)

import http_lease  # noqa: E402  唯一租约头/强制代理共享实现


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
    return http_lease.lease_headers(headers)


def _safe_headers(headers):
    out = {}
    for k, v in (headers or {}).items():
        lk = str(k).lower()
        if lk in ("set-cookie", "authorization", "proxy-authorization"):
            continue
        out[str(k)] = str(v)
    return out


_LAST_PRUNE_MONO = 0.0


def _prune_runtime_http_evidence(ev_dir, keep=2000, max_age_seconds=14 * 86400, force=True, now=None):
    """清理 evidence/action 下本模块 runtime_http 证据（.json 与 .resp 成对处理）。

    严格保护其它模块/非 runtime_http kind 文件（先读 json kind 校验）；按文件名时间戳前缀排序保留最新 keep 组；
    按 mtime 清理超过 max_age_seconds 的超期组。使用 os.scandir 单次遍历。
    """
    import time as _t
    ev = Path(str(ev_dir))
    if not ev.is_dir():
        return {"removed": 0, "kept": 0}
    now_ts = float(_t.time() if now is None else now)
    cands = []
    try:
        entries = list(os.scandir(str(ev)))
    except OSError:
        return {"removed": 0, "kept": 0}
    names = {e.name for e in entries if e.is_file()}
    for e in entries:
        try:
            if not e.is_file():
                continue
        except OSError:
            continue
        name = e.name
        if not name.endswith(".json") or not name[:-5]:
            continue
        tok = name[:-5]
        if (tok + ".resp") not in names:
            continue
        jpath = ev / name
        try:
            with open(jpath, "r", encoding="utf-8") as fh:
                obj = json.loads(fh.read(65536))
            if not isinstance(obj, dict) or obj.get("kind") != "runtime_http":
                continue
            st = e.stat()
            mtime = float(st.st_mtime)
        except Exception:
            continue
        cands.append((tok, mtime, jpath))
    to_remove = []
    survivors = []
    for tok, mtime, jpath in cands:
        if max_age_seconds and (now_ts - mtime) > float(max_age_seconds):
            to_remove.append((tok, jpath))
        else:
            survivors.append((tok, mtime, jpath))
    survivors.sort(key=lambda x: x[0])
    if keep is not None and int(keep) >= 0 and len(survivors) > int(keep):
        excess = len(survivors) - int(keep)
        to_remove.extend((tok, jpath) for tok, _mt, jpath in survivors[:excess])
        survivors = survivors[excess:]
    removed = 0
    for tok, jpath in to_remove:
        for fp in (jpath, ev / (tok + ".resp")):
            try:
                if fp.exists():
                    fp.unlink()
            except OSError:
                pass
        removed += 1
    return {"removed": removed, "kept": len(survivors)}


def _maybe_prune_runtime_http_evidence(ev_dir, keep=2000, max_age_seconds=14 * 86400):
    """节流包装：默认 60 秒窗口内最多扫目录一次，避免每次 do_request 全目录扫描。"""
    global _LAST_PRUNE_MONO
    now_m = time.monotonic()
    if _LAST_PRUNE_MONO and (now_m - _LAST_PRUNE_MONO) < 60.0:
        return False
    _LAST_PRUNE_MONO = now_m
    try:
        _prune_runtime_http_evidence(ev_dir, keep=keep, max_age_seconds=max_age_seconds, force=True)
        return True
    except Exception:
        return False


def do_request(target, url, method="GET", headers=None, body=None,
               timeout=15.0, note="", via="runtime_http", **kwargs):
    """通过项目 mproxy 发一条请求；保持 retest/mutate/baseline 所需的返回字段口径。"""
    root = _root_of(target)
    proxy, ca_cert = http_lease.proxy_config(root)
    if not proxy:
        return _fail("PROXY_NOT_CONFIGURED",
                     "未配置可用的 mproxy 代理（env HTTP_PROXY 与 recorder.json 均无有效端口），拒绝直连目标")
    try:
        opener = http_lease.build_forced_proxy_opener(proxy, ca_cert)
    except Exception as exc:
        return _fail("PROXY_SETUP_ERROR", "构造 mproxy opener 失败: %s" % exc)

    hdrs = _merge_lease_headers(headers)
    data = body
    if isinstance(data, str):
        data = data.encode("utf-8")
    req = urllib.request.Request(str(url), data=data, headers=hdrs,
                                 method=str(method or "GET").upper())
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
    try:
        _maybe_prune_runtime_http_evidence(ev_dir)
    except Exception:
        pass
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