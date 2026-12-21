#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""adapters.http_session —— 带 cookie 的通用 HTTP 会话 adapter。

不是扫描器：只做请求与观测。登录、对象读取、越权判断仍由上层 Action 组合。
Cookie 只存在内存（一个 adapter 实例一个 session），证据里只记 cookie 名，不记值。
"""
import hashlib
import json
import urllib.error
import urllib.request
from datetime import datetime
from http.cookiejar import Cookie, CookieJar
from pathlib import Path

from core.contracts import Observation
from .base import Adapter
from .redirect import scoped_opener
from .redaction import redact_headers, redact_body
from .traffic import append as append_traffic
from evidence_card import write_card


class HttpSessionAdapter(Adapter):
    name = "http_session"

    def __init__(self):
        self.jar = CookieJar()
        # opener 在 execute 里按 target.hosts 构造（scope 守卫需要 host 列表），
        # jar 跨请求复用，cookie 行为不变。
        self.opener = None

    def supports(self, action):
        return action.kind == "http_session"

    def _import_cookies(self, target, params):
        """用户显式提供的 cookie 文件/列表；只进内存 jar，不进证据值。"""
        items = params.get("cookies")
        if items is None and params.get("session_file"):
            raw = Path(target.root) / str(params["session_file"])
            try:
                items = json.loads(raw.read_text(encoding="utf-8"))
            except Exception as e:  # noqa: BLE001
                return "session_file 读取失败: %s" % e
        if not isinstance(items, list):
            return ""
        for c in items:
            if not isinstance(c, dict) or not c.get("name"):
                continue
            try:
                self.jar.set_cookie(Cookie(
                    version=0, name=str(c["name"]), value=str(c.get("value") or ""),
                    port=None, port_specified=False,
                    domain=str(c.get("domain") or ""), domain_specified=bool(c.get("domain")),
                    domain_initial_dot=False,
                    path=str(c.get("path") or "/"), path_specified=True,
                    secure=bool(c.get("secure")), expires=None, discard=True,
                    comment=None, comment_url=None, rest={}, rfc2109=False))
            except Exception:
                continue
        return ""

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
            headers["User-Agent"] = "ai-pentest-framework/http-session"
        cookie_err = self._import_cookies(target, p)
        if cookie_err:
            return Observation(ok=False, kind="http_session", error=cookie_err,
                               meta={"url": url, "method": method})

        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        # 每次请求按当前 target.hosts 构造带 scope 守卫的 opener；jar 复用
        opener, guard = scoped_opener(target.hosts, self.jar)
        self.opener = opener
        status, resp_headers, resp_body, final_url = None, {}, "", url
        try:
            with opener.open(req, timeout=timeout) as r:
                status = getattr(r, "status", None)
                resp_headers = dict(r.headers.items())
                final_url = r.geturl()
                resp_body = r.read(max_body).decode("utf-8", "ignore")
        except urllib.error.HTTPError as e:
            status = e.code
            resp_headers = dict(e.headers.items()) if e.headers else {}
            resp_body = e.read(max_body).decode("utf-8", "ignore")
            final_url = getattr(e, "url", url)
        except Exception as e:
            return Observation(ok=False, kind="http_session",
                               error="%s: %s" % (type(e).__name__, e),
                               meta={"url": url, "method": method,
                                     "redirect_blocked": guard.blocked})

        req_body_raw = (body or b"").decode("utf-8", "ignore") if body else ""
        safe_req_body, req_n = redact_body(req_body_raw)
        safe_body, resp_n = redact_body(resp_body)

        cookies = [{"name": c.name, "domain": c.domain, "path": c.path}
                   for c in self.jar]
        rec = {
            "ts": datetime.now().isoformat(timespec="seconds"),
            "kind": "http_session",
            "request": {"method": method, "url": url, "headers": redact_headers(headers),
                        "body": safe_req_body},
            "response": {"status": status, "headers": redact_headers(resp_headers),
                         "body": safe_body, "final_url": final_url},
            "cookies": cookies,
            "redaction": {"request_findings": req_n, "response_findings": resp_n},
            "redirect_blocked": guard.blocked,
            "policy": decision.to_dict(),
        }
        raw = json.dumps(rec, ensure_ascii=False)
        h = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
        ev = Path(target.root) / "evidence" / "action"
        ev.mkdir(parents=True, exist_ok=True)
        path = ev / ("%s.json" % h)
        path.write_text(raw, encoding="utf-8")
        for sub in ("req", "resp"):
            (Path(target.root) / "evidence" / sub).mkdir(parents=True, exist_ok=True)
        req_text = "%s %s HTTP/1.1\n%s\n\n%s" % (
            method, url,
            "\n".join("%s: %s" % (k, v) for k, v in redact_headers(headers).items()),
            safe_req_body)
        resp_text = "HTTP %s\n%s\n\n%s" % (
            status, "\n".join("%s: %s" % (k, v) for k, v in redact_headers(resp_headers).items()),
            safe_body)
        (Path(target.root) / "evidence" / "req" / ("%s.txt" % h)).write_text(req_text, encoding="utf-8")
        (Path(target.root) / "evidence" / "resp" / ("%s.txt" % h)).write_text(resp_text, encoding="utf-8")
        card_path = write_card(target.root, rec, h, {
            "action": "evidence/action/%s.json" % h,
            "req": "evidence/req/%s.txt" % h,
            "resp": "evidence/resp/%s.txt" % h,
        })

        obs = Observation(ok=status is not None, kind="http_session", status=status,
                          headers=resp_headers, body=safe_body,
                          evidence=str(path.relative_to(target.root)),
                          meta={"url": url, "method": method, "final_url": final_url,
                                "cookies": cookies, "sha": h,
                                "card": str(card_path.relative_to(target.root)),
                                "redirect_blocked": guard.blocked,
                                "body_redacted": bool(resp_n or req_n),
                                "redaction_count": resp_n + req_n})
        append_traffic(target, action, obs)
        return obs
