# -*- coding: utf-8 -*-
"""pii_scan —— 证据响应体 PII 正则扫描（v8.3.3 R5 / PV-5）。

只做标记与发现，不在这里改写证据内容；脱敏由 secretscan/redact 负责。
规则保守：邮箱、中国大陆手机号、18 位身份证、常见银行卡号。
"""
import re

PII_PATTERNS = {
    "email": re.compile(r"(?i)(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
    "phone_cn": re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    "id_card_cn": re.compile(
        r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])"
        r"(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"),
    "bank_card": re.compile(r"(?<!\d)(?:62|4\d|5[1-5])\d{14,17}(?!\d)"),
}


def scan_text(text):
    """返回 {"pii": bool, "hits": [{"kind","count"}]}；不返回命中的原值。"""
    text = str(text or "")
    hits = []
    for kind, pat in PII_PATTERNS.items():
        n = len(pat.findall(text))
        if n:
            hits.append({"kind": kind, "count": n})
    return {"pii": bool(hits), "hits": hits}


def has_pii(text):
    return bool(scan_text(text).get("pii"))