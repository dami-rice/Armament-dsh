# -*- coding: utf-8 -*-
"""recon.extract —— 从已抓到的 body 自动抽事实，并自动生成登录面 chunk。

v5.3 新增，解决「页面没有 <a> 链接就什么都抽不到」「登录页要人工喂 chunk」：

- `facts_for()`：把一个响应体解析成 form/input/a/script 事实并落盘
  （evidence/facts/<id>.json），供 gap_engine/上层调用方直接复用；
- `build_login_chunk()`：从 baseline body 与 evidence/action/*.json 里
  自动找登录表单（password 输入 / login 字样），生成 target/login-chunk.json；
  人工 override 仍然优先（文件已存在就不覆盖）。

纯解析、0 请求；不执行 JS，不做 AST 求值。
"""
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urljoin

import html_facts
import target_paths

LOGIN_HINTS = ("login", "signin", "sign-in", "logon", "auth", "passport", "sso")


def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _read_jsonl(path):
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except Exception:
            continue
    return out


def _fact_id(url):
    return hashlib.sha256(str(url).encode("utf-8")).hexdigest()[:12]


def facts_for(target, url, body, status=None, content_type="text/html", source="", evidence=""):
    """解析一个 HTML/JS 响应，落一份 facts JSON；返回 facts dict。"""
    facts = html_facts.extract(body or "", url)
    facts["status"] = status
    facts["source"] = source
    facts["evidence"] = evidence
    facts["fact_id"] = _fact_id(url)
    out = Path(target_paths.target_dir(target)) / "evidence" / "finds" / (
        "%s.json" % facts["fact_id"])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(facts, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    facts["fact_path"] = out.relative_to(Path(target_paths.target_dir(target))).as_posix()
    return facts


def _is_loginish(text):
    low = str(text or "").lower()
    return any(h in low for h in LOGIN_HINTS)


def _login_forms(facts, base_url):
    out = []
    for form in facts.get("forms") or []:
        types = form.get("field_types") or form.get("input_types") or {}
        password = any(str(t).lower() == "password" for t in types.values())
        action = form.get("action") or base_url
        if password or _is_loginish(action) or _is_loginish(form.get("id")):
            out.append({
                "action": action,
                "method": str(form.get("method") or "get").upper(),
                "id": form.get("id") or "",
                "fields": list(form.get("fields") or []),
                "hidden_fields": [n for n, t in types.items()
                                  if str(t).lower() == "hidden"],
                "has_password": password,
                "source": base_url,
            })
    return out


def _js_login_forms(body, base_url, have_forms):
    """无 <form> 的 JS 登录页：有 password 输入框，但页面没有任何表单提交。

    v7.7.1 P1-2：这类站点的登录走 onclick / AJAX，只看 <form> 会报
    login_surfaces=0，而 fingerprint 的启发式（password 框 + 登录关键词）
    能看出它是登录墙。两套判定必须对齐，否则 recon 说"没有登录面"、
    probe 说"这就是 login_wall"，同一个页面给出两个互相打脸的结论。
    """
    if have_forms:
        return []
    text = body or ""
    if not re.search(r"<input[^>]*type\s*=\s*[\"']?password", text, re.I):
        return []
    return [{
        "action": base_url,
        "method": "JS",
        "id": "js-login",
        "fields": [],
        "hidden_fields": [],
        "has_password": True,
        "source": base_url,
        "js_login": True,
    }]


def _js_login_urls(body, base_url):
    """从 inline JS / 页面文本里找 login 字面路径（不执行 JS）。"""
    out = []
    for m in re.finditer(r"""["']((?:/|\.\.?/)[^"'\s<>]{0,120})["']""", body or ""):
        raw = m.group(1)
        if not _is_loginish(raw):
            continue
        if raw.startswith(("//", "http")):
            continue
        out.append(urljoin(base_url, raw.split("?")[0]))
    return out


def _iter_bodies(target):
    """产出 (url, body, status, evidence_rel)。"""
    target = Path(target_paths.target_dir(target))
    bl = _read_jsonl(target / "evidence/baseline/baseline.jsonl")
    for rec in bl:
        rel = rec.get("body_path") or ""
        if not rel:
            continue
        p = target / rel
        if not p.exists():
            continue
        yield (rec.get("url") or "", p.read_text(encoding="utf-8", errors="ignore"),
               rec.get("status"), rel)
    ev = target / "evidence" / "action"
    if ev.exists():
        for f in sorted(ev.glob("*.json")):
            rec = _read_json(f, {}) or {}
            resp = rec.get("response") or {}
            req = rec.get("request") or {}
            body = resp.get("body") or ""
            ct = ""
            for k, v in (resp.get("headers") or {}).items():
                if str(k).lower() == "content-type":
                    ct = v
            if body and "html" in str(ct).lower():
                yield (req.get("url") or "", body, resp.get("status"),
                       f.relative_to(target).as_posix())


def build_login_chunk(target, force=False):
    """自动生成 login-chunk.json；文件已存在且 force=False 时保持人工 override。"""
    target = Path(target_paths.target_dir(target))
    out = target / "login-chunk.json"
    if out.exists() and not force:
        return _read_json(out, {}) or {}
    forms, js_urls, sources = [], [], []
    for url, body, status, rel in _iter_bodies(target):
        facts = html_facts.extract(body, url)
        page_forms = _login_forms(facts, url)
        for f in page_forms:
            key = (f["action"], f["method"])
            if not any((x["action"], x["method"]) == key for x in forms):
                f["status"] = status
                f["evidence"] = rel
                forms.append(f)
        # v7.7.1 P1-2：补上"没有 <form> 的 JS 登录页"，让 login_surfaces 与指纹判定一致。
        for f in _js_login_forms(body, url, bool(page_forms)):
            key = (f["action"], f["method"])
            if not any((x["action"], x["method"]) == key for x in forms):
                f["status"] = status
                f["evidence"] = rel
                forms.append(f)
        for u in _js_login_urls(body, url):
            if u not in js_urls:
                js_urls.append(u)
        if forms or js_urls:
            sources.append(rel)
    login_urls = [{"resolved_url": f["action"], "method": f["method"],
                   "name": f.get("id") or "login-form", "fields": f["fields"],
                   "evidence": f.get("evidence")} for f in forms]
    for u in js_urls:
        if not any(x["resolved_url"] == u for x in login_urls):
            login_urls.append({"resolved_url": u, "method": "GET", "name": "js-literal",
                               "fields": [], "evidence": ""})
    selected = login_urls[0] if login_urls else {}
    chunk = {
        "schema": "login-chunk/v1",
        "generated_by": "recon.extract",
        "source": sources,
        "scan": {"login_urls": login_urls, "forms": forms},
        "selected": selected,
        "login_verification": {},
        "note": "自动从已抓 body 提取；人工 override 可覆盖本文件",
    }
    out.write_text(json.dumps(chunk, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return chunk


def login_surface(target):
    """登录面摘要：给 gap_engine / 上层调用方用。"""
    chunk = build_login_chunk(target)
    forms = (chunk.get("scan") or {}).get("forms") or []
    return {"forms": forms,
            "login_urls": (chunk.get("scan") or {}).get("login_urls") or [],
            "chunk_path": "login-chunk.json"}
