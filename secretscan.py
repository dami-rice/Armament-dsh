#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""secretscan.py —— 证据落盘前的敏感值脱敏（只认凭证，不改业务正文）。

只做三件事：
1. HTTP 头：Set-Cookie / Cookie / Authorization / X-Api-Key ... 的值换成 [redacted:<name>]；
2. 键值对：token / password / secret / session / api_key ... 的值换成 [redacted]；
3. 明显的 JWT 与私钥块整段替换。

返回 (safe_text, findings)；findings 只含 kind/key/offset，不含原值，
避免"脱敏日志自己又变成泄漏源"。
"""
import re

SENSITIVE_HEADERS = (
    "set-cookie", "cookie", "authorization", "proxy-authorization",
    "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
)

HEADER_RE = re.compile(
    r"(?im)^((" + "|".join(re.escape(h) for h in SENSITIVE_HEADERS) + r")\s*:\s*)([^\r\n]+)$")
KV_RE = re.compile(
    r'(?i)("(?:token|access_token|refresh_token|password|passwd|pwd|secret|'
    r'api_key|apikey|session|sessionid|authorization|cookie|csrf)"\s*:\s*")([^"]{3,})(")')
FORM_RE = re.compile(
    r"(?i)\b(token|access_token|refresh_token|password|passwd|pwd|secret|api_key|"
    r"sessionid)=([^&\s]{3,})")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----")


def _header_sub(m):
    name = m.group(2).lower()
    value = m.group(3)
    # 只记 cookie 名，不记值；Authorization 只记 scheme
    if name in ("set-cookie", "cookie"):
        cookie_name = value.split("=", 1)[0].strip()
        return "%s[redacted:%s]" % (m.group(1), cookie_name or "cookie")
    if name in ("authorization", "proxy-authorization"):
        scheme = value.split(" ", 1)[0] if " " in value else ""
        return "%s[redacted%s]" % (m.group(1), (":" + scheme) if scheme else "")
    return "%s[redacted]" % m.group(1)


def redact_text(text):
    text = text or ""
    findings = []
    safe = text

    def count(kind, key):
        findings.append({"kind": kind, "key": key})

    def header_repl(m):
        count("header", m.group(2).lower())
        return _header_sub(m)

    safe = HEADER_RE.sub(header_repl, safe)

    def kv_repl(m):
        count("kv", m.group(1).split('"')[1])
        return m.group(1) + "[redacted]" + m.group(3)

    safe = KV_RE.sub(kv_repl, safe)

    def form_repl(m):
        count("form", m.group(1).lower())
        return m.group(1) + "=[redacted]"

    safe = FORM_RE.sub(form_repl, safe)

    n = len(JWT_RE.findall(safe))
    if n:
        count("jwt", "jwt")
    safe = JWT_RE.sub("[redacted:jwt]", safe)

    n = len(PRIVATE_KEY_RE.findall(safe))
    if n:
        count("private_key", "private_key")
    safe = PRIVATE_KEY_RE.sub("[redacted:private_key]", safe)

    return safe, findings
