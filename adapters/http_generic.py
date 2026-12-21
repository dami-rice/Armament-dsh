#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""adapters.http_generic —— 通用 HTTP adapter，不认任何产品协议。

Action.params:
  url / method / headers / body / timeout / max_body
只做请求与观测；判洞、定级、payload 由宿主 agent 或上层 action 决定。
"""
import hashlib
import json
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from core.contracts import Observation
from .base import Adapter
from .redirect import scoped_opener
from .redaction import redact_headers, redact_body
from .traffic import append as append_traffic
from evidence_card import write_card


class HttpGenericAdapter(Adapter):
    name = "http_generic"

    def supports(self, action):
        return action.kind == "http"

    def execute(self, action, target, decision, policy):
        # 只允许经 core.Executor/Policy 调用；直接调用 adapter 等于绕开范围锁。
        if decision is None or not getattr(decision, "allowed", False):
            return Observation(ok=False, kind=action.kind,
                               error="adapter 必须经 Executor/Policy 调用（decision 缺失或不允许）")
        p = action.params or {}
        url = p.get("url") or ""
        method = str(p.get("method") or "GET").upper()
        headers = dict(p.get("headers") or {})
        body = p.get("body")
        timeout = float(p.get("timeout") or 15)
        max_body = int(p.get("max_body") or 200_000)

        if body is not None and not isinstance(body, (bytes, bytearray)):
            body = str(body).encode("utf-8")
        if not headers.get("User-Agent"):
            headers["User-Agent"] = "ai-pentest-framework/http-generic"

        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        # scope 感知 opener：跨域 302 不跟随，保留响应作为证据
        opener, guard = scoped_opener(target.hosts)
        status, resp_headers, resp_body = None, {}, ""
        t0 = time.time()
        try:
            with opener.open(req, timeout=timeout) as r:
                status = getattr(r, "status", None)
                resp_headers = dict(r.headers.items())
                resp_body = r.read(max_body).decode("utf-8", "ignore")
        except urllib.error.HTTPError as e:
            status = e.code
            resp_headers = dict(e.headers.items()) if e.headers else {}
            resp_body = e.read(max_body).decode("utf-8", "ignore")
        except Exception as e:
            return Observation(ok=False, kind="http", error="%s: %s" % (type(e).__name__, e),
                               meta={"url": url, "method": method,
                                     "redirect_blocked": guard.blocked})
        elapsed_ms = round((time.time() - t0) * 1000.0, 1)

        # 请求体与响应体都脱敏：二者都会进 evidence 和 Observation.body
        req_body_raw = (body or b"").decode("utf-8", "ignore") if body else ""
        safe_req_body, req_n = redact_body(req_body_raw)
        safe_body, resp_n = redact_body(resp_body)

        rec = {
            "ts": datetime.now().isoformat(timespec="seconds"),
            "kind": "http_generic",
            "request": {"method": method, "url": url, "headers": redact_headers(headers),
                        "body": safe_req_body},
            "response": {"status": status, "headers": redact_headers(resp_headers),
                         "body": safe_body},
            "redaction": {"request_findings": req_n, "response_findings": resp_n},
            "redirect_blocked": guard.blocked,
            "duration_ms": elapsed_ms,
            "policy": decision.to_dict(),
        }
        raw = json.dumps(rec, ensure_ascii=False)
        h = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
        for sub in ("action", "req", "resp"):
            (Path(target.root) / "evidence" / sub).mkdir(parents=True, exist_ok=True)
        path = Path(target.root) / "evidence" / "action" / ("%s.json" % h)
        path.write_text(raw, encoding="utf-8")
        req_text = "%s %s HTTP/1.1\n%s\n\n%s" % (
            method, url,
            "\n".join("%s: %s" % (k, v) for k, v in redact_headers(headers).items()),
            safe_req_body)
        resp_text = "HTTP %s\n%s\n\n%s" % (
            status, "\n".join("%s: %s" % (k, v) for k, v in redact_headers(resp_headers).items()),
            safe_body)
        (Path(target.root) / "evidence" / "req" / ("%s.txt" % h)).write_text(
            req_text, encoding="utf-8")
        (Path(target.root) / "evidence" / "resp" / ("%s.txt" % h)).write_text(
            resp_text, encoding="utf-8")
        card_path = write_card(target.root, rec, h, {
            "action": "evidence/action/%s.json" % h,
            "req": "evidence/req/%s.txt" % h,
            "resp": "evidence/resp/%s.txt" % h,
        })

        obs = Observation(ok=status is not None, kind="http", status=status,
                          headers=resp_headers, body=safe_body,
                          evidence=str(path.relative_to(target.root)),
                          meta={"url": url, "method": method, "sha": h,
                                "elapsed_ms": elapsed_ms,
                                "req": "evidence/req/%s.txt" % h,
                                "resp": "evidence/resp/%s.txt" % h,
                                "card": str(card_path.relative_to(target.root)),
                                "redirect_blocked": guard.blocked,
                                "body_redacted": bool(resp_n or req_n),
                                "redaction_count": resp_n + req_n})
        append_traffic(target, action, obs, redirect=guard.blocked)
        return obs
