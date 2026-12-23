# -*- coding: utf-8 -*-
"""skills 脚本的唯一出网通道（强制经项目 mproxy）。

旧版直连探针已删除；所有请求强制经项目 mproxy 发送。
现在 fetch()/build_opener() 直接使用项目 recorder.json 记录的本机代理端口
和 mitm CA，经 mproxy 发送请求，由 mproxy 的统一硬闸完成 scope/配额/
campaign/fencing 校验与流量记账。没有任何直连兜底路径。

target 由 --target 或 APF_TARGET 提供；没有 target 或没有项目代理配置就拒绝出网。
"""
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import runtime_env  # noqa: E402

_TARGET = ""


class ProbeGateError(RuntimeError):
    """代理通道拒绝或失败：脚本应把它当成"没有观测"，不是"目标无漏洞"。"""


def configure(target=""):
    global _TARGET
    raw = str(target or "").strip()
    project = ""
    if not raw:
        project = str(os.environ.get("APF_PROJECT") or "").strip()
    resolved = runtime_env.resolve_target_arg(target=raw or None,
                                              project=project or None)
    _TARGET = str(resolved) if resolved else ""
    return _TARGET


def current_target():
    if not _TARGET:
        raise ProbeGateError(
            "技能脚本必须绑定 target：传 --target <target_dir>、--project <共享库 slug>，"
            "或设置 APF_TARGET / APF_PROJECT；没有 scope 的请求不允许出网")
    return _TARGET


class Response(object):
    """urllib response 的最小替身：status / headers / read(size) / 上下文管理。"""

    def __init__(self, status, headers, body, evidence, url):
        self.status = status
        self.code = status
        self.headers = headers or {}
        self._body = body or b""
        self.evidence = evidence
        self._url = url

    def read(self, size=-1):
        if size is None or size < 0:
            return self._body
        return self._body[:size]

    def getcode(self):
        return self.status

    def geturl(self):
        return self._url

    def info(self):
        return self.headers

    def close(self):
        return None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Opener(object):
    """urllib opener 替身：open(Request) 经项目 mproxy 发送。"""

    def __init__(self, no_follow=False):
        self.no_follow = no_follow

    def open(self, req, timeout=None, data=None):
        headers = dict(getattr(req, "header_items", lambda: [])())
        body = data if data is not None else getattr(req, "data", None)
        method = getattr(req, "get_method", lambda: "GET")()
        return fetch(getattr(req, "full_url", ""), method=method,
                     headers=headers, body=body, timeout=timeout,
                     no_follow=self.no_follow)


def build_opener(no_follow=False):
    current_target()
    return Opener(no_follow=no_follow)


class _NoFollow(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _proxy_config(target):
    p = Path(target) / "inventory" / "proxy-logs" / "recorder.json"
    try:
        rec = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        raise ProbeGateError(
            "未找到本项目 mproxy recorder.json；先执行 capture.py --target <T> ensure")
    port = int((rec or {}).get("port") or 0)
    if port <= 0:
        raise ProbeGateError("本项目 mproxy 未监听（recorder.json 无 port）；先检查 capture.py")
    return "http://127.0.0.1:%d" % port, str((rec or {}).get("ca_cert") or "")


def _lease_headers(headers):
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


def fetch(url, method="GET", headers=None, body=None, timeout=None, no_follow=False):
    """经项目 mproxy 发一条请求并返回最小响应对象。"""
    target = current_target()
    if not url:
        raise ProbeGateError("fetch 缺少 url")
    proxy, ca_cert = _proxy_config(target)
    if isinstance(body, str):
        data = body.encode("utf-8")
    elif isinstance(body, bytearray):
        data = bytes(body)
    else:
        data = body
    req = urllib.request.Request(
        str(url), data=data, headers=_lease_headers(headers),
        method=str(method or "GET").upper())
    try:
        ctx = ssl.create_default_context(cafile=ca_cert) if ca_cert and Path(ca_cert).exists() \
            else ssl.create_default_context()
    except Exception as exc:
        raise ProbeGateError("加载项目 mproxy CA 失败: %s" % exc)
    handlers = [
        urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
        urllib.request.HTTPSHandler(context=ctx),
    ]
    if no_follow:
        handlers.append(_NoFollow())
    opener = urllib.request.build_opener(*handlers)
    try:
        try:
            with opener.open(req, timeout=float(timeout or 15.0)) as r:
                status = int(getattr(r, "status", 0) or r.getcode() or 0)
                rh = dict(r.headers.items()) if r.headers else {}
                raw = r.read(2_000_000)
        except urllib.error.HTTPError as exc:
            status = int(exc.code or 0)
            rh = dict(exc.headers.items()) if exc.headers else {}
            raw = exc.read(2_000_000)
    except Exception as exc:
        raise ProbeGateError("mproxy 转发失败（%s）: %s" % (url, exc))
    if str(rh.get("X-APF-Guard") or rh.get("x-apf-guard") or ""):
        code = str(rh.get("X-APF-Guard") or rh.get("x-apf-guard"))
        detail = (raw or b"").decode("utf-8", "replace")[:300]
        raise ProbeGateError("mproxy 拒绝请求（%s）: %s" % (code, detail))
    return Response(status, rh, raw, "", url)