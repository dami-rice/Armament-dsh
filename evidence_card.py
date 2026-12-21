#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""evidence_card.py —— 把一次请求/响应压成 agent 友好的证据卡。

原则：磁盘保留全量（脱敏后），上下文只给卡片；需要细节时用 evidence.py get。
"""
import hashlib
import json
import re
from pathlib import Path

CARD_HEADERS = ("content-type", "server", "location", "www-authenticate",
                "content-length", "x-powered-by", "set-cookie")


def _pick_headers(headers):
    out = {}
    for k, v in (headers or {}).items():
        if str(k).lower() in CARD_HEADERS:
            out[str(k).lower()] = str(v)[:300]
    return out


def _title(text):
    m = re.search(r"<title[^>]*>(.*?)</title>", text or "", re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:160] if m else ""


def _preview(text, limit=200):
    t = re.sub(r"\s+", " ", str(text or "")).strip()
    return t[:limit]


def build_card(rec, evidence_id, paths=None):
    req = rec.get("request") or {}
    resp = rec.get("response") or {}
    body = resp.get("body") or ""
    card = {
        "schema": "evidence-card/v1",
        "id": evidence_id,
        "request": {
            "method": req.get("method"),
            "url": req.get("url"),
            "headers": _pick_headers(req.get("headers")),
            "body_len": len(req.get("body") or ""),
        },
        "response": {
            "status": resp.get("status"),
            "headers": _pick_headers(resp.get("headers")),
            "bytes": len(body),
            "body_sha256": hashlib.sha256(body.encode("utf-8", "ignore")).hexdigest(),
            "title": _title(body),
            "preview": _preview(body),
        },
        "signals": {
            "redirect_blocked": bool(rec.get("redirect_blocked")),
            "body_redacted": bool((rec.get("redaction") or {}).get("request_findings")
                                 or (rec.get("redaction") or {}).get("response_findings")),
            "redaction_count": int((rec.get("redaction") or {}).get("request_findings") or 0)
                               + int((rec.get("redaction") or {}).get("response_findings") or 0),
        },
        "paths": paths or {},
        "hint": "full request/response on disk; use `evidence.py get --id <id> --part resp` only when needed",
    }
    return card


def write_card(target_root, rec, evidence_id, paths):
    import evidence_store
    p = Path(target_root) / "evidence" / "card" / ("%s.json" % evidence_id)
    card = build_card(rec, evidence_id, paths)
    evidence_store.write_json_file(
        p, card, target=target_root,
        intent_id=str((rec or {}).get("intent_id") or ""),
        role=str((rec or {}).get("role") or "Body"),
        agent=str((rec or {}).get("agent") or "evidence_card"))
    return p
