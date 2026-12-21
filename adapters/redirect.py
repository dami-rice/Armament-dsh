#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""adapters.redirect —— scope 感知的重定向守卫（通用能力，不认目标）。

问题：urllib 默认自动跟随 302。Policy 只校验初始 URL 的 host，
跳转到 scope 外主机时请求照发、CookieJar 还会给新域种 cookie —— 范围锁被绕开。

本模块提供一个 HTTPRedirectHandler 子类：逐跳校验 newurl 的 netloc，
不在 scope.hosts 内就**不跟随**（返回 None），保留 302 响应作为证据，
并把拦截记录写进 handler.blocked，由 adapter 落到 Observation.meta。

用法：
    opener, guard = scoped_opener(target.hosts, cookiejar=None)
    with opener.open(req, timeout=...) as r: ...
    # guard.blocked -> [{"from":..., "to":..., "host":...}, ...]
"""
import urllib.request
from urllib.parse import urlsplit


class ScopeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """拒绝跨 scope host 的重定向；同域跳转正常跟随。"""

    def __init__(self, hosts):
        self.hosts = set(str(h).lower() for h in (hosts or []))
        self.blocked = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = urlsplit(newurl).netloc.lower()
        # hosts 为空时 Policy 已拒绝发包；这里不额外收紧，保持与 Policy 同语义。
        if self.hosts and host not in self.hosts:
            self.blocked.append({
                "from": getattr(req, "full_url", ""),
                "to": newurl,
                "host": host,
                "code": code,
            })
            return None  # 不跟随：302 响应原样留给上层判读
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class NoFollowHandler(urllib.request.HTTPRedirectHandler):
    """一律不跟随：3xx 原样返回，供需要判读原始状态码的场景使用。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def scoped_opener(hosts, cookiejar=None, no_follow=False):
    """构造带 scope 重定向守卫的 opener。

    传入 cookiejar 时复用它（跨请求保 cookie），否则不装 CookieProcessor。
    no_follow=True 时一律不跟随跳转（验证类脚本需要原始 3xx）。
    build_opener 会自动跳过默认的 HTTPRedirectHandler（因为本 handler 是它的子类）。
    """
    guard = ScopeRedirectHandler(hosts)
    # probe.py / 旧取证脚本自行记账且自己落流量与账本；显式禁用环境代理，
    # 避免旁路 mproxy（HTTP_PROXY 由 sitecustomize 注入）二次抓取导致重复记账。
    handlers = [urllib.request.ProxyHandler({})]
    handlers += [NoFollowHandler()] if no_follow else [guard]
    if cookiejar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cookiejar))
    opener = urllib.request.build_opener(*handlers)
    return opener, guard
