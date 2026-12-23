#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""auth_context.py —— 认证上下文层（v5.4）。

登录框不是终点，是上下文入口：
  1. 从已抓 body 识别登录表单（recon.extract）；
  2. 可用用户提供或授权内测试账号/凭据登录（后续可扩展到多组口令/验证码/会话测试）；
  3. 成功则保存 cookie/会话，后续所有请求自动带上下文；
  4. 失败写 open_proof_gap 或换认证路径继续，不整体停。

凭据来源：
  - `target/auth/credentials.json`（用户提供）
  - `intelligence.py add-credential --source user`
  - 授权范围内的测试账号/自建账号或任务单明确允许的凭证测试。
LLM/正文抽取的凭据需过原文核对（intelligence 层）。

边界：
  - 历史默认每个 (credential, endpoint) 只尝试一次并标 invalid；授权内口令/验证码/会话测试可用 probe/脚本按约束多方向执行；
  - 登录 POST 标记 `session_class=user_creds`，所有请求仍经 scope/constraints 出口。
"""
import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import intelligence  # noqa: E402
import ledger  # noqa: E402
import target_paths  # noqa: E402
from core.contracts import Target  # noqa: E402
from recon import extract as extract_mod  # noqa: E402

SCHEMA = "auth-session/v1"
USER_FIELD_HINTS = ("user", "name", "account", "email", "login", "uid")
PASS_FIELD_HINTS = ("pass", "pwd", "secret")
FAIL_HINTS = ("invalid", "incorrect", "failed", "错误", "失败", "用户名或密码")


def _dir(target):
    return Path(target_paths.target_dir(target)) / "auth"


def _sessions_path(target):
    return _dir(target) / "session.json"


def _creds_path(target):
    return _dir(target) / "credentials.json"


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def load_sessions(target):
    return _read_json(_sessions_path(target), {"schema": SCHEMA, "sessions": {}}) or {
        "schema": SCHEMA, "sessions": {}}


def save_sessions(target, data):
    _dir(target).mkdir(parents=True, exist_ok=True)
    p = _sessions_path(target)
    from core.secure_file import restrict, make_writable
    # 原子替换：先写 .tmp 再加权限，最后 os.replace；Windows 上先清掉 8.0.3
    # 遗留的只读属性位，否则覆盖写与 replace 都会 PermissionError。
    tmp = p.with_suffix(".json.tmp")
    make_writable(p)
    make_writable(tmp)
    if p.exists():
        # 8.0.3/8.0.4 遗留的旧 ACL 只有 (R,W)，没有 DELETE，replace 会失败；
        # 先把目标本身的 ACL 升到 (R,W,D) 再替换。
        restrict(p)
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        restrict(tmp)
    except Exception:
        pass
    os.replace(tmp, p)


def _slot_key(host, slot=""):
    """P4：会话按 host#slot 存；slot 空时沿用旧 host 键。"""
    host = str(host or "").lower()
    slot = str(slot or "").strip()
    return "%s#%s" % (host, slot) if slot else host


def get_session(target, host_or_url, slot=""):
    host = urlsplit(host_or_url).netloc.lower() if "://" in str(host_or_url) else str(host_or_url).lower()
    data = load_sessions(target).get("sessions") or {}
    return data.get(_slot_key(host, slot))


def put_session(target, host, cookies, credential_id="", evidence="", status="verified",
                slot=""):
    data = load_sessions(target)
    key = _slot_key(host, slot)
    rec = {"host": str(host).lower(), "slot": str(slot or ""), "cookies": cookies,
           "credential_id": credential_id, "obtained_at": _now(),
           "evidence": evidence, "status": status}
    data["sessions"][key] = rec
    save_sessions(target, data)
    return rec


def inject(target, cookies=None, headers=None, host="", source="human",
           status="injected", slot=""):
    """注入登录态：框架只保存/注入，不发登录请求。

    cookies: {"sid":"..."} 或 ["sid=...", ...]；headers: {"X-CSRF":"..."}

    v7.7.2：source/status 可覆盖。人手工注入用默认值（human/injected）；
    probe 从登录响应体自动抓到的 token 用 source="login"，status="verified"。
    """
    tf = Target.from_path(target)
    host = str(host or (tf.hosts[0] if tf.hosts else "")).lower()
    if not host:
        raise ValueError("scope 没有 host；先 target init")
    jar = {}
    if isinstance(cookies, dict):
        jar.update({str(k): str(v) for k, v in cookies.items()})
    elif isinstance(cookies, (list, tuple)):
        for item in cookies:
            for part in str(item).split(";"):
                part = part.strip()
                if "=" in part:
                    k, v = part.split("=", 1)
                    jar[k.strip()] = v.strip()
    extra = dict(headers or {})
    data = load_sessions(target)
    key = _slot_key(host, slot)
    sess = data.setdefault("sessions", {}).setdefault(key, {"host": host, "slot": slot, "cookies": {}})
    sess.setdefault("cookies", {}).update(jar)
    sess.setdefault("headers", {}).update(extra)
    sess["source"] = source
    sess["status"] = status
    sess["obtained_at"] = sess.get("obtained_at") or _now()
    save_sessions(target, data)
    cookie_header = "; ".join("%s=%s" % (k, v) for k, v in sess["cookies"].items())
    return {"ok": True, "host": host, "slot": slot, "cookies": sorted(sess["cookies"]),
            "headers": sorted(sess.get("headers") or {}),
            "cookie_header": cookie_header,
            "note": "已保存；probe/body 后续请求自动注入"}


def inject_bearer(target, token, host="", evidence="", slot=""):
    """v7.7.2 P0-1：把登录响应体里的 token 直接接成 Authorization。

    现代前后端分离架构（.NET Core / Vue SPA / JWT）登录成功只回 body 里的
    data.token，不发 Set-Cookie；证据落盘又会把 token 脱敏成 [redacted]，
    这条凭据链以前是断的。这里在**请求内存里**取原文注入，不依赖回读证据。
    """
    token = str(token or "").strip()
    if len(token) < 20:
        raise ValueError("token 太短（%d 字符），拒绝注入" % len(token))
    res = inject(target, headers={"Authorization": "Bearer " + token}, host=host,
                 source="login", status="verified", slot=slot)
    res["scheme"] = "Bearer"
    res["token_len"] = len(token)
    if evidence:
        data = load_sessions(target)
        host_key = str(host or (Target.from_path(target).hosts[0] if
                               Target.from_path(target).hosts else "")).lower()
        sess = (data.get("sessions") or {}).get(_slot_key(host_key, slot))
        if isinstance(sess, dict):
            sess["evidence"] = str(evidence)
            save_sessions(target, data)
    return res


def apply_headers(target, url, headers=None, slot=""):
    """给请求注入该 host 的会话 cookie/头；已有同名头不覆盖。"""
    headers = dict(headers or {})
    sess = get_session(target, url, slot=slot)
    if not sess:
        return headers
    for k, v in (sess.get("headers") or {}).items():
        if not any(h.lower() == k.lower() for h in headers):
            headers[k] = v
    if not sess.get("cookies"):
        return headers
    if any(k.lower() == "cookie" for k in headers):
        return headers
    headers["Cookie"] = "; ".join("%s=%s" % (k, v) for k, v in sess["cookies"].items())
    return headers


def user_credentials(target):
    """用户显式给的凭据（文件优先，其次 intelligence source=user）。"""
    out = []
    data = _read_json(_creds_path(target), None)
    if isinstance(data, dict):
        rows = data.get("credentials") or []
        if isinstance(rows, list):
            for row in rows:
                if isinstance(row, dict):
                    item = dict(row)
                    item.setdefault("label", item.get("username") or "user-file")
                    item["source"] = "user"
                    item["status"] = item.get("status") or "unverified"
                    item["id"] = item.get("id") or (
                        "CRED-%s" % __import__("hashlib").sha256(
                            json.dumps(item, sort_keys=True).encode()).hexdigest()[:10])
                    out.append(item)
    for item in intelligence.credentials_for_auth(target):
        if item.get("source") == "user":
            out.append(item)
    # 去重：同 username+endpoint 只留一个
    seen, dedup = set(), []
    for c in out:
        key = (c.get("username"), c.get("endpoint"))
        if key in seen:
            continue
        seen.add(key)
        dedup.append(c)
    return dedup


def session_policy(target):
    tf = Target.from_path(target)
    return str((tf.scope or {}).get("session_policy") or "approve").lower()


def set_session_policy(target, policy):
    if policy not in ("auto", "approve", "off"):
        raise ValueError("session_policy 只能是 auto/approve/off")
    p = target_paths.scope_path(target)
    scope = _read_json(p, {}) or {}
    scope["session_policy"] = policy
    p.write_text(json.dumps(scope, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return scope


def _pick(fields, hints):
    for name in fields:
        low = str(name).lower()
        if any(h in low for h in hints):
            return name
    return ""


def _login_form(target, url=None):
    surfaces = extract_mod.login_surface(target)
    forms = surfaces.get("forms") or []
    if url:
        for f in forms:
            if str(f.get("action") or "").rstrip("/") == str(url).rstrip("/"):
                return f
    return forms[0] if forms else None


def attempt_login(target, form=None, credential=None, timeout=15.0):
    """一次登录；返回 {ok, status, session, evidence, reason}。"""
    target = Path(target)
    if session_policy(target) == "off":
        return {"ok": False, "reason": "session_policy=off", "status": None}
    form = form or _login_form(target)
    if not form:
        return {"ok": False, "reason": "没有识别到登录表单", "status": None}
    creds = [credential] if credential else user_credentials(target)
    if not creds:
        return {"ok": False, "reason": "没有用户提供的凭据（auth/credentials.json）", "status": None}
    cred = creds[0]
    url = form.get("action") or ""
    fields = [f for f in (form.get("fields") or []) if f]
    user_field = _pick(fields, USER_FIELD_HINTS) or (fields[0] if fields else "username")
    pass_field = _pick([f for f in fields if f != user_field], PASS_FIELD_HINTS) or (
        [f for f in fields if f != user_field] or ["password"])[0]

    # 先 GET 一次刷新 hidden token（只读）；统一经项目 mproxy 出站
    import runtime_http
    tf = Target.from_path(target)
    get_res = runtime_http.do_request(tf, url, "GET",
                                      note="auth: fetch login form", via="auth_context")
    body = ""
    if get_res.get("ok"):
        ev = get_res.get("evidence") or ""
        try:
            rec = json.loads((target / ev).read_text(encoding="utf-8"))
            body = (rec.get("response") or {}).get("body") or ""
        except Exception:
            body = ""
    hidden = {}
    if body:
        # 取 hidden 的 name+value（ASP.NET __VIEWSTATE 之类必须原样回填）
        for m in re.finditer(r"<input\b[^>]*>", body, re.I):
            tag = m.group(0)
            if "hidden" not in tag.lower():
                continue
            nm = re.search(r"""name\s*=\s*["']([^"']+)""", tag, re.I)
            vl = re.search(r"""value\s*=\s*["']([^"']*)""", tag, re.I)
            if nm:
                hidden[nm.group(1)] = vl.group(1) if vl else ""
    payload = dict(hidden)
    for f in fields:
        payload.setdefault(f, "")
    payload[user_field] = str(cred.get("username") or "")
    payload[pass_field] = str(cred.get("password") or "")
    body_str = "&".join("%s=%s" % (k, v) for k, v in payload.items())

    before = len(ledger.read(target))
    res = runtime_http.do_request(tf, url, "POST", body=body_str,
                                  headers={"Content-Type": "application/x-www-form-urlencoded"},
                                  allow_write=True, note="auth: single login attempt (user creds)",
                                  via="auth_context", session_class="user_creds")
    attempts = _dir(target) / "attempts.jsonl"
    attempts.parent.mkdir(parents=True, exist_ok=True)
    with attempts.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": _now(), "endpoint": url,
                            "credential_id": cred.get("id") or cred.get("label"),
                            "user_field": user_field, "pass_field": pass_field,
                            "requests": len(ledger.read(target)) - before,
                            "ok": bool(res.get("ok")),
                            "status": res.get("status"),
                            "evidence": res.get("evidence")}, ensure_ascii=False) + "\n")
    if not res.get("ok"):
        try:
            if cred.get("id"):
                intelligence.mark(target, cred["id"], "invalid")
        except Exception:
            pass
        return {"ok": False, "status": res.get("status"), "reason": res.get("error") or res.get("code"),
                "evidence": res.get("evidence"), "form": form}
    text = str(res.get("body_excerpt") or "").lower()
    status = int(res.get("status") or 0)
    ok = status in (200, 302, 303) and not any(h in text for h in FAIL_HINTS)
    cookies = {}
    pc = _dir(target) / ".pending_cookie"
    if pc.exists():
        try:
            pair = pc.read_text(encoding="utf-8").split(";", 1)[0]
            if "=" in pair:
                k, v = pair.split("=", 1)
                cookies[k.strip()] = v.strip()
        except Exception:
            pass
        finally:
            try:
                pc.unlink()
            except Exception:
                pass
    ev = res.get("evidence") or ""
    try:
        rec = json.loads((target / ev).read_text(encoding="utf-8"))
        raw = (rec.get("response") or {}).get("headers") or {}
        sc = raw.get("Set-Cookie") or raw.get("set-cookie") or ""
        if sc and sc != "[redacted]" and not cookies:
            pair = sc.split(";", 1)[0]
            if "=" in pair:
                k, v = pair.split("=", 1)
                cookies[k.strip()] = v.strip()
    except Exception:
        pass
    if ok and cookies:
        host = urlsplit(url).netloc.lower()
        sess = put_session(target, host, cookies, credential_id=cred.get("id") or "",
                           evidence=ev)
        if cred.get("id"):
            try:
                intelligence.mark(target, cred["id"], "verified")
            except Exception:
                pass
        return {"ok": True, "status": status, "session": sess, "evidence": ev,
                "form": form, "cookies": list(cookies)}
    if ok and not cookies:
        # 有的应用用 200 + 前端 token；没有会话可继承，记录 lead，不重试
        intelligence.record_lead(target, "登录返回成功但无 Set-Cookie，需人工确认会话机制",
                                 url=url, why="auth-context", source="auth_context")
    if not ok and cred.get("id"):
        try:
            intelligence.mark(target, cred["id"], "invalid")
        except Exception:
            pass
    return {"ok": False, "status": status, "reason": "登录未建立会话（可能是失败页/无 cookie）",
            "evidence": ev, "form": form, "cookies": list(cookies)}


def main():
    ap = argparse.ArgumentParser(description="认证上下文：status / login / set-policy")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    pl = sub.add_parser("login")
    pl.add_argument("--url", default=None)
    pp = sub.add_parser("set-policy")
    pp.add_argument("--policy", choices=["auto", "approve", "off"], required=True)
    pi = sub.add_parser("inject")
    pi.add_argument("--cookie", action="append", default=[],
                    help="k=v，可重复；也支持 'a=1; b=2'")
    pi.add_argument("--header", action="append", default=[],
                    help="K: V，可重复")
    pi.add_argument("--host", default="")
    args = ap.parse_args()
    if args.cmd == "status":
        print(json.dumps({"sessions": load_sessions(args.target).get("sessions") or {},
                          "credentials": [intelligence.mask_item(c) for c in user_credentials(args.target)],
                          "policy": session_policy(args.target)},
                         ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "set-policy":
        print(json.dumps({"ok": True, "policy": set_session_policy(args.target, args.policy)["session_policy"]},
                         ensure_ascii=False))
        return 0
    if args.cmd == "inject":
        hdrs = {}
        for h in args.header:
            if ":" in h:
                k, v = h.split(":", 1)
                hdrs[k.strip()] = v.strip()
        res = inject(args.target, cookies=args.cookie, headers=hdrs, host=args.host)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    res = attempt_login(args.target, _login_form(args.target, args.url))
    print(json.dumps({k: v for k, v in res.items() if k != "session"}, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
