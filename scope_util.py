#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scope_util —— 每个精确端点（host:port）自己的 scheme。

v5.3：`--scheme` 不再是必填项。端口本身就是线索：
  443 / 8443 / 9443 / 10443 -> https
  其它（80/8080/自定义）     -> http（默认，不猜）
显式 --scheme 仍然优先；单目标仍写 scope.scheme，多目标另存
scope.scheme_by_host，二者都可被 baseline 的自愈逻辑纠正。

只读写 scope.json；不发包、不判断漏洞。
"""
import json
import urllib.parse
from pathlib import Path
from urllib.parse import urlsplit

import target_paths

DEFAULT_ALLOWED_METHODS = ("GET", "HEAD", "OPTIONS")
FORBIDDEN_METHODS = ("TRACE", "TRACK", "CONNECT")

HTTPS_PORTS = {443, 8443, 9443, 10443}
HTTP_PORTS = {80, 8080, 8000, 8888}


def is_v4_scope(scope):
    return isinstance(scope, dict) and scope.get("schema_version") == "scope/v4"


def has_wildcard_scope(scope):
    """v4 scope 是否包含子域或全端口授权端点。"""
    if not is_v4_scope(scope):
        return False
    for ep in scope.get("endpoints") or []:
        if isinstance(ep, dict) and (ep.get("subdomains") or ep.get("all_ports")):
            return True
    return False


def check_url_v4(scope, url, method="GET"):
    """v4 scope 的统一 URL 裁决（含子域 / 全部端口 / endpoint 路径 / 方法）。"""
    try:
        import scope_schema
        return scope_schema.check_scope(url, scope, method)
    except Exception as exc:
        return {"allowed": False, "code": "SCOPE", "reason": "scope/v4 校验失败：%s" % exc}


def check_endpoint_v4(scope, url):
    try:
        import scope_schema
        return scope_schema.check_endpoint_scope(url, scope)
    except Exception as exc:
        return {"allowed": False, "code": "SCOPE", "reason": "scope/v4 校验失败：%s" % exc}


def _port_of(endpoint):
    s = str(endpoint or "").strip().lower()
    if s.startswith("["):
        if "]:" not in s:
            return None
        try:
            return int(s.split("]:", 1)[1])
        except Exception:
            return None
    if s.count(":") != 1:
        return None
    try:
        return int(s.rsplit(":", 1)[1])
    except Exception:
        return None


def infer_scheme(endpoint, default="http"):
    """按端口推断 scheme；未知端口回落到 default，不抛错。"""
    port = _port_of(endpoint)
    if port in HTTPS_PORTS:
        return "https"
    if port in HTTP_PORTS:
        return "http"
    return default


def scheme_map(hosts, explicit=None):
    """返回 {host:port: scheme}；explicit 非空时全部用显式值。"""
    out = {}
    for h in hosts:
        out[str(h).lower()] = (str(explicit).lower() if explicit else infer_scheme(h))
    return out


def scheme_for(scope, endpoint):
    scope = scope or {}
    host = str(endpoint or "").strip().lower()
    # P1-16：hosts 对象携带的 scheme 优先于全局 scheme。
    for entry in scope.get("hosts") or []:
        if not isinstance(entry, dict):
            continue
        raw = str(entry.get("host") or entry.get("hostname") or "").strip().lower()
        if not raw:
            continue
        key = raw if ":" in raw else "%s:%s" % (
            raw, 443 if str(entry.get("scheme") or "http").lower() == "https" else 80)
        if key == host and entry.get("scheme"):
            return str(entry.get("scheme")).lower()
    by_host = {str(k).lower(): str(v).lower() for k, v in (scope.get("scheme_by_host") or {}).items()}
    if host in by_host:
        return by_host[host]
    # 兼容：host 没带端口时按唯一 host 处理
    if ":" not in host and len(by_host) == 1:
        only = next(iter(by_host.values()))
        return only
    return str(scope.get("scheme") or "http").lower()


def base_url(scope, endpoint):
    return "%s://%s" % (scheme_for(scope, endpoint), endpoint)


def set_scheme(target, endpoint, scheme):
    """把某个端点的 scheme 写回 scope.json（自愈用）；返回更新后的 scope。"""
    target = Path(target)
    p = target_paths.scope_path(target)
    scope = json.loads(p.read_text(encoding="utf-8"))
    host = str(endpoint or "").strip().lower()
    by_host = dict(scope.get("scheme_by_host") or {})
    by_host[host] = str(scheme).lower()
    scope["scheme_by_host"] = by_host
    hosts = [str(h).lower() for h in (scope.get("hosts") or [])]
    if len(hosts) <= 1:
        scope["scheme"] = str(scheme).lower()
    scope.setdefault("scheme_corrections", []).append(
        {"ts": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
         "host": host, "scheme": str(scheme).lower(), "source": "auto-detect"})
    p.write_text(json.dumps(scope, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return scope


def looks_like_scheme_error(status, body):
    """服务器用明文 HTTP 打 HTTPS 端口的典型回显。"""
    text = str(body or "")[:4000].lower()
    if status == 400 and ("plain http request was sent to https port" in text
                          or "the plain http request was sent to https port" in text):
        return True
    if status in (400, 497) and "https" in text and "http" in text and "port" in text:
        return True
    return False


def alternate(scheme):
    return "https" if str(scheme).lower() == "http" else "http"


def endpoint_from_url(url):
    """URL -> (scheme, endpoint host:port, error)。

    v7.0：scope 校验必须把 scheme 和默认端口算进去。
    ``http://h/x`` 的 endpoint 是 ``h:80``，``https://h/x`` 是 ``h:443``；
    这样 ``scope.hosts`` 里的精确 host:port 才能和 URL 一一对应。
    """
    try:
        u = urlsplit(str(url or "").strip())
    except Exception as exc:
        return "", "", "URL 解析失败: %s" % exc
    scheme = str(u.scheme or "").lower()
    if scheme not in ("http", "https"):
        return scheme, "", "URL 必须带 http/https scheme"
    host = (u.hostname or "").lower()
    if not host:
        return scheme, "", "URL 缺少 host"
    try:
        port = u.port or (443 if scheme == "https" else 80)
    except Exception as exc:
        return scheme, "", "URL 端口非法: %s" % exc
    if ":" in host:  # IPv6
        return scheme, "[%s]:%d" % (host, port), ""
    return scheme, "%s:%d" % (host, port), ""


def host_keys(scope):
    """P1-16：scope.hosts 既支持 "h:p" 字符串，也支持 {host,scheme,...} 对象。

    统一归一成精确 endpoint（默认端口补齐），供 scope_check 与 host 策略共用。
    """
    out = []
    _h_list = (scope or {}).get("hosts") if isinstance(scope, dict) else []
    for entry in (_h_list if isinstance(_h_list, list) else []):
        if isinstance(entry, dict):
            host = str(entry.get("host") or entry.get("hostname") or "").strip().lower()
            if not host:
                continue
            if ":" not in host:
                scheme = str(entry.get("scheme") or "http").lower()
                host = "%s:%s" % (host, 443 if scheme == "https" else 80)
        else:
            host = str(entry or "").strip().lower()
        if host and host not in out:
            out.append(host)
    return out


def scheme_check(scope, url):
    """校验 URL 的 scheme 是否与 scope 对该端点的期望一致。

    返回 {ok, scheme, expected, endpoint, reason}。
    scope 是 https + 443 时，http:// 同 host:port 必须 deny（明文打 TLS 端口必 400）。
    """
    scheme, endpoint, err = endpoint_from_url(url)
    if err:
        return {"ok": False, "scheme": scheme, "expected": "", "endpoint": endpoint,
                "reason": err}
    expected = scheme_for(scope, endpoint)
    if scheme != expected:
        return {"ok": False, "scheme": scheme, "expected": expected,
                "endpoint": endpoint,
                "reason": "scheme 不匹配：scope 期望 %s://%s，实际 %s://%s" % (
                    expected, endpoint, scheme, endpoint)}
    return {"ok": True, "scheme": scheme, "expected": expected,
            "endpoint": endpoint, "reason": "scheme 一致"}


def effective_allowed_methods(scope) -> list:
    """统一允许方法集合：默认 GET/HEAD/OPTIONS；永久剔除 TRACE/TRACK/CONNECT。

    缺失 / None / [] / 非列表 / 清洗后为空 → 回退 ["GET", "HEAD", "OPTIONS"]。
    """
    raw = scope.get("allowed_methods") if isinstance(scope, dict) else None
    if not isinstance(raw, list) or not raw:
        return list(DEFAULT_ALLOWED_METHODS)
    cleaned = []
    for item in raw:
        m = str(item or "").strip().upper()
        if not m or m in FORBIDDEN_METHODS or m in cleaned:
            continue
        cleaned.append(m)
    return cleaned if cleaned else list(DEFAULT_ALLOWED_METHODS)


def allowed_methods_defaulted(scope) -> bool:
    """scope.allowed_methods 缺失/None/非列表/清洗后为空（含只含 TRACE/TRACK/CONNECT）时返回 True。"""
    raw = scope.get("allowed_methods") if isinstance(scope, dict) else None
    if not isinstance(raw, list) or not raw:
        return True
    for item in raw:
        m = str(item or "").strip().upper()
        if m and m not in FORBIDDEN_METHODS:
            return False
    return True


def _remove_dot_segments(path: str) -> str:
    """消除 `.` / `..` 点段（`..` 不出根），折叠重复斜杠，保留目录尾 /。"""
    trailing = path.endswith("/") or path.endswith("/.") or path.endswith("/..")
    out = []
    for seg in path.split("/"):
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if out:
                out.pop()
            continue
        out.append(seg)
    canon = "/" + "/".join(out)
    if trailing and canon != "/" and not canon.endswith("/"):
        canon += "/"
    return canon


def normalize_path_views(raw_path) -> dict:
    """返回 {ok, raw_path, canonical, suspicious}。

    - 反斜杠换 /，最多 3 轮严格 UTF-8 unquote（errors='strict'）。
    - 控制字符（ord<32 或 ==127）、NUL、非法 UTF-8 → ok=False。
    - 编码分隔符/点（%2f/%5c/%2e）、反斜杠、点段、超多层编码 → suspicious=True；
      普通未保留字符编码（如 %61）不算 suspicious。
    - canonical 不含 `..` 段。
    """
    raw = "" if raw_path is None else str(raw_path)
    if raw == "":
        return {"ok": True, "raw_path": raw, "canonical": "/", "suspicious": False}
    cur = raw.replace("\\", "/")
    states = [cur]
    suspicious = ("\\" in raw)
    decode_failed = False
    for _ in range(3):
        try:
            nxt = urllib.parse.unquote(cur, errors="strict")
        except Exception:
            decode_failed = True
            break
        cur = nxt.replace("\\", "/")
        states.append(cur)
    if not decode_failed:
        try:
            if urllib.parse.unquote(cur, errors="strict").replace("\\", "/") != cur:
                suspicious = True
        except Exception:
            decode_failed = True

    for st in states:
        low = st.lower()
        if "%2f" in low or "%5c" in low or "%2e" in low:
            suspicious = True
        for seg in st.split("/"):
            if seg in (".", ".."):
                suspicious = True

    bad_char = any(ord(ch) < 32 or ord(ch) == 127 for ch in (raw + cur))
    if bad_char or decode_failed:
        return {"ok": False, "raw_path": raw, "canonical": "", "suspicious": True}
    canon = _remove_dot_segments(cur)
    if ".." in canon.split("/"):
        return {"ok": False, "raw_path": raw, "canonical": "", "suspicious": True}
    return {"ok": True, "raw_path": raw, "canonical": canon, "suspicious": bool(suspicious)}


def path_prefix_matches(path, prefix) -> bool:
    """段边界前缀匹配：/app 匹配 /app 与 /app/...，不匹配 /application。

    入参任一 ok=False → False；prefix="/" 匹配一切；prefix 以 "*" 结尾按前缀匹配。
    """
    pv = normalize_path_views(path)
    if not pv.get("ok"):
        return False
    p = pv["canonical"]
    raw_prefix = "" if prefix is None else str(prefix).strip()
    if raw_prefix in ("*", "/*"):
        return True
    if raw_prefix.endswith("*"):
        base = normalize_path_views(raw_prefix[:-1].replace("\\", "/"))
        if not base.get("ok"):
            return False
        qb = str(base.get("canonical") or "").rstrip("/")
        if not qb:
            return True
        return p == qb or p.startswith(qb + "/")
    pp = normalize_path_views(raw_prefix)
    if not pp.get("ok"):
        return False
    q = pp["canonical"].rstrip("/")
    if not q:
        return True
    return p == q or p.startswith(q + "/")
