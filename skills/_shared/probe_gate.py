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

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
_ROOT = str(Path(__file__).resolve().parents[2])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import runtime_env  # noqa: E402
import http_lease  # noqa: E402  唯一租约头/强制代理共享实现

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
    raw = _TARGET
    if not raw:
        for en in ("APF_TARGET", "ARMAMENT_TARGET_DIR", "ARMAMENT_TARGET_DIR_WIN"):
            v = str(os.environ.get(en) or "").strip()
            if v:
                raw = v
                break
    if raw:
        return str(Path(raw).expanduser().resolve())
    project = str(os.environ.get("APF_PROJECT") or "").strip()
    if project:
        try:
            resolved = runtime_env.resolve_target_arg(project=project)
        except Exception:
            resolved = None
        if resolved:
            return str(Path(resolved).resolve())
    raise ProbeGateError(
        "技能脚本必须绑定 target：传 --target <target_dir>、--project <共享库 slug>，"
        "或设置 APF_TARGET / APF_PROJECT；没有 scope 的请求不允许出网")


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
    proxy, ca_cert = http_lease.proxy_config(target)
    if not proxy:
        raise ProbeGateError(
            "未配置可用的 mproxy 代理（env HTTP_PROXY 与项目 recorder.json 均无有效端口），"
            "拒绝直连目标；先执行 capture.py --target <T> ensure")
    return proxy, ca_cert


def _lease_headers(headers):
    return http_lease.lease_headers(headers)


def fetch(url, method="GET", headers=None, body=None, timeout=None, no_follow=False):
    """经项目 mproxy 发一条请求并返回最小响应对象（任何网络/代理失败抛 ProbeGateError）。"""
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
        opener = http_lease.build_forced_proxy_opener(proxy, ca_cert, no_follow=no_follow)
    except Exception as exc:
        raise ProbeGateError("构造 mproxy opener 失败: %s" % exc)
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