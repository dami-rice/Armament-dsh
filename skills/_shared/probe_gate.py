# -*- coding: utf-8 -*-
"""skills 脚本的统一出网通道（直连，遵守环境变量代理）。

- 不再强制经过 mproxy：在 Armament Worker 中由 armament_exec 按全局代理池注入
  HTTP(S)_PROXY / NO_PROXY 环境变量；直连时 NO_PROXY=*。
- 仍要求绑定 target（--target / APF_TARGET / APF_PROJECT），避免无项目上下文裸跑。
"""
import os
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

_TARGET = ""


class ProbeGateError(RuntimeError):
    """网络请求失败或缺少目标上下文：脚本应把它当成“没有观测”，不是“目标无漏洞”。"""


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
        "或设置 APF_TARGET / APF_PROJECT；没有项目上下文的请求不允许出网")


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
    """urllib opener 替身：open(Request) 直接发出 HTTP 请求。"""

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


def fetch(url, method="GET", headers=None, body=None, timeout=None, no_follow=False):
    """发一条 HTTP 请求并返回最小响应对象（网络失败抛 ProbeGateError）。"""
    current_target()
    if not url:
        raise ProbeGateError("fetch 缺少 url")
    if isinstance(body, str):
        data = body.encode("utf-8")
    elif isinstance(body, bytearray):
        data = bytes(body)
    else:
        data = body
    req = urllib.request.Request(
        str(url), data=data, headers=dict(headers or {}),
        method=str(method or "GET").upper())
    handlers = []
    if no_follow:
        handlers.append(_NoFollow())
    try:
        opener = urllib.request.build_opener(*handlers)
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
        raise ProbeGateError("请求失败（%s）: %s" % (url, exc))
    return Response(status, rh, raw, "", url)