#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""redact.py —— v7.9.2 报告/对话交付前的统一脱敏层。

secretscan 负责 HTTP 头、token/password、JWT、私钥；这里补上报告里常见的
JDBC/数据库名/客户端口令字段。原始值只留在 evidence/raw，不进入报告。
"""
import math
import re

import secretscan

_HIGH_ENTROPY_RE = re.compile(r"(?<![A-Za-z0-9+/_=-])([A-Za-z0-9+/_=-]{24,})(?![A-Za-z0-9+/_=-])")
_HOST_PREFIX_RE = re.compile(r"(?i)\b([a-z0-9][a-z0-9_-]{2,})(?:\.|:)(?:prod|internal|corp|local)\b")

_DB_RE = re.compile(
    r"(?i)\b(jdbc:[a-z0-9]+://[^\s\"'<>]+|database(?:name)?\s*[:=]\s*[^\s,;\"']+)")
_DB_NAME_RE = re.compile(r"(?i)\b(db_name|database_name|dbname)\s*[:=]\s*[^\s,;\"']+")
_CLIENT_SECRET_RE = re.compile(
    r"(?i)\b(client_secret|client-secret|app_secret|appsecret|access_key|secret_key)"
    r"\s*[:=]\s*[^\s,;\"']+")


def _entropy(s):
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log(c / n, 2) for c in freq.values())


def _looks_secret(s, host=""):
    if len(s) < 24:
        return False
    if not (any(c.isupper() for c in s) and any(c.islower() for c in s)
            and any(c.isdigit() for c in s)):
        return False
    if _entropy(s) < 3.5:
        return False
    # 纯日期/长数字/常见单词重复不算
    if s.isdigit() or s.lower() in ("abcdefghijklmnopqrstuvwxyz",):
        return False
    if host:
        base = str(host).split(".")[0].lower()
        if base and base in s.lower():
            return True
    return True


def redact(text, host=""):
    safe, findings = secretscan.redact_text(text or "")
    extra = []

    def _sub(pattern, kind):
        nonlocal safe
        def repl(m):
            extra.append({"kind": kind, "key": (m.group(1) or kind)[:40]})
            if m.lastindex and m.lastindex >= 2:
                return "%s=[REDACTED]" % (m.group(1) or kind)
            return "[REDACTED:%s]" % kind
        safe = pattern.sub(repl, safe)

    _sub(_DB_RE, "database")
    _sub(_DB_NAME_RE, "database_name")
    _sub(_CLIENT_SECRET_RE, "client_secret")

    # P2-11：已知宿主前缀 + 高熵 token。只打码长且混合大小写/数字的串，
    # 避免把普通路径、时间戳、中文正文误伤。
    def _entropy_repl(m):
        val = m.group(1)
        if not _looks_secret(val, host):
            return val
        extra.append({"kind": "high_entropy", "key": val[:8],
                      "out_of_scope_secret": True})
        return "[REDACTED:high_entropy]"

    safe = _HIGH_ENTROPY_RE.sub(_entropy_repl, safe)
    for m in _HOST_PREFIX_RE.finditer(safe):
        extra.append({"kind": "host_prefix", "key": m.group(0)[:40],
                      "out_of_scope_secret": True})
    return safe, list(findings or []) + extra
