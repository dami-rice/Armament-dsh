#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""http_lease —— Python 侧租约头合并与强制走 mproxy 的唯一共享实现（卡 0-8）。

供 skills/_shared/probe_gate.py、runtime_http.py、portable_runtime sitecustomize 模板
等共同复用，统一保证：
1) 租约头优先级：APF_LEASE_HEADERS_JSON（权威，覆盖调用方同名租约头）> 调用方显式非空
   租约头 > 6 个单 env（APF_INTENT/APF_INTENT_ID、APF_ATTEMPT/APF_ATTEMPT_ID、
   APF_FENCING/APF_FENCING_TOKEN）补齐缺失；绝不输出 X-APF-No-Ledger。
2) 代理配置：env HTTP_PROXY/http_proxy/HTTPS_PROXY/https_proxy 优先于目标
   inventory/proxy-logs/recorder.json；两者皆无返回 ("", "")，由调用方 fail-closed
   抛错/拒绝，绝不回退直连。
3) NoBypassProxyHandler：忽略 urllib.request.proxy_bypass 与 Windows 注册表
   ProxyOverride，强制把请求交给指定 mproxy（HTTP 绝对 URI 与 HTTPS CONNECT 均生效）。
"""
import json
import os
import ssl
import urllib.error
import urllib.request
from pathlib import Path

CANON_LEASE = (
    ("X-APF-Intent", ("APF_INTENT", "APF_INTENT_ID")),
    ("X-APF-Attempt", ("APF_ATTEMPT", "APF_ATTEMPT_ID")),
    ("X-APF-Fencing", ("APF_FENCING", "APF_FENCING_TOKEN")),
)


class NoBypassProxyHandler(urllib.request.ProxyHandler):
    """强制走指定代理的 ProxyHandler：不调用 proxy_bypass（防系统/注册表豁免内网 IP）。"""

    def proxy_bypass(self, host):
        return False

    def proxy_open(self, req, proxy, type):
        from urllib.request import _parse_proxy
        orig_type = req.type
        proxy_type, user, password, hostport = _parse_proxy(proxy)
        if proxy_type is None:
            proxy_type = orig_type
        if user and password:
            import base64
            from urllib.parse import unquote
            user_pass = "%s:%s" % (unquote(user), unquote(password))
            creds = base64.b64encode(user_pass.encode()).decode("ascii")
            req.add_header("Proxy-authorization", "Basic " + creds)
        from urllib.parse import unquote
        hostport = unquote(hostport)
        req.set_proxy(hostport, proxy_type)
        if orig_type == proxy_type or orig_type == "https":
            return None
        return self.parent.open(req, timeout=req.timeout)


class _NoFollowRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _json_lease(env):
    raw = str((env or {}).get("APF_LEASE_HEADERS_JSON") or "").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    lowered = {}
    for k, v in data.items():
        if v is not None:
            lowered[str(k).strip().lower()] = str(v).strip()
    return lowered


def lease_headers(headers=None, env=None):
    """合并租约三头并剥离 X-APF-No-Ledger / 其它非标准 x-apf-* 注入头。"""
    e = os.environ if env is None else env
    js = _json_lease(e)
    caller = headers if isinstance(headers, dict) else {}
    out = {}
    for k, v in caller.items():
        if v is None:
            continue
        sk = str(k)
        if sk.lower().startswith("x-apf-") or sk.lower() == "proxy-authorization":
            continue
        out[sk] = str(v)

    # 调用方已有的三头显式非空值（同名只取一个，规范为 X-APF-* 标准大小写）
    caller_canon = {}
    for canon, _ in CANON_LEASE:
        for k, v in caller.items():
            if str(k).lower() == canon.lower() and v is not None and str(v).strip():
                caller_canon[canon] = str(v).strip()
                break

    for canon, env_names in CANON_LEASE:
        # 1) JSON 权威（JSON 中该头非空则强制胜出）
        val = str(js.get(canon.lower()) or "").strip()
        # 2) 调用方显式非空租约头
        if not val:
            val = caller_canon.get(canon, "")
        # 3) 6 个单 env 补齐缺失
        if not val:
            for en in env_names:
                ev = str(e.get(en) or "").strip()
                if ev:
                    val = ev
                    break
        if val:
            out[canon] = val
    return out


def proxy_config(target, env=None):
    """返回 (proxy_url, ca_cert)。env 代理优先；缺省读 recorder.json；都无返回 ("", "")。"""
    e = os.environ if env is None else env
    rec = {}
    try:
        p = Path(target) / "inventory" / "proxy-logs" / "recorder.json"
        if p.is_file():
            loaded = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                rec = loaded
    except Exception:
        rec = {}

    proxy = ""
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        v = str(e.get(name) or "").strip()
        if v:
            proxy = v
            break
    if not proxy:
        try:
            port = int(rec.get("port") or 0)
        except Exception:
            port = 0
        if port > 0:
            host = str(rec.get("host") or "127.0.0.1").strip() or "127.0.0.1"
            proxy = "http://%s:%d" % (host, port)

    ca_cert = ""
    for name in ("CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"):
        v = str(e.get(name) or "").strip()
        if v and Path(v).is_file():
            ca_cert = v
            break
    if not ca_cert:
        rc = str(rec.get("ca_cert_compat") or rec.get("ca_cert") or "").strip()
        if rc:
            ca_cert = rc
    return proxy, ca_cert


def _ssl_context(ca_cert=""):
    ca = str(ca_cert or "").strip()
    try:
        if ca and Path(ca).is_file():
            return ssl.create_default_context(cafile=ca)
    except Exception:
        pass
    try:
        return ssl.create_default_context()
    except Exception:
        return ssl._create_unverified_context()


def build_forced_proxy_opener(proxy, ca_cert="", no_follow=False):
    """构造强制经 proxy 的 urllib opener（禁止 proxy_bypass，HTTPS 走 CONNECT）。"""
    p = str(proxy or "").strip()
    if not p:
        raise ValueError("mproxy 代理地址为空，拒绝构造直连 opener")
    handlers = [
        NoBypassProxyHandler({"http": p, "https": p}),
        urllib.request.HTTPSHandler(context=_ssl_context(ca_cert)),
    ]
    if no_follow:
        handlers.append(_NoFollowRedirect())
    return urllib.request.build_opener(*handlers)
