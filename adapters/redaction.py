#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""adapters.redaction —— 证据落盘前的最小敏感头脱敏。"""
SENSITIVE_HEADERS = {
    "set-cookie", "cookie", "authorization", "proxy-authorization",
    "x-api-key", "x-auth-token",
}


def redact_headers(headers):
    out = {}
    for k, v in (headers or {}).items():
        if str(k).lower() in SENSITIVE_HEADERS:
            out[k] = "[redacted]"
        else:
            out[k] = v
    return out


def redact_body(text):
    """响应体/请求体落盘前脱敏。

    必须同时用于 evidence/*.json 和 Observation.body —— 后者会被
    Executor._trace 写进 action-trace.jsonl，只洗 evidence 会漏。

    返回 (safe_text, findings_count)。findings 只含 key/kind，不含值。
    """
    try:
        import secretscan
        safe, findings = secretscan.redact_text(text or "")
        return safe, len(findings)
    except Exception:
        # 脱敏失败时宁可不给正文，也不落原文
        return "[redaction unavailable]", 0
