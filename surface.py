#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""surface.py —— 登录面 / 表单面的只读推进（v5.3）。

解决「登录墙 = 终点」：识别到登录表单后，先做不改变状态的探测：
  - GET / HEAD / OPTIONS 表单 action：端点是否存在、允许哪些方法；
  - 错误响应差分只在本地比较（例如 GET 200 HTML vs 无参数 400），不发凭据；
  - 表单里的 hidden 字段（__VIEWSTATE 等）只做「是否存在/长度」判断。

写操作（提交账号、空口令、默认口令、上传）不在这里执行：
`write_candidates()` 只生成候选；写动作不生成卡片，由 scope 闸门在出口处裁决。

所有只读请求走 runtime_http（经项目 mproxy 的 Policy → ledger → evidence → 三态）。
"""
import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import ledger  # noqa: E402
import target_paths  # noqa: E402
from core.contracts import Target
from recon import extract as extract_mod  # noqa: E402
from recon.model import endpoint_id, make_id  # noqa: E402

READ_PROBES = ("GET", "OPTIONS")
SURFACE_VERDICT_CLASS = "login_surface"


def _tested_pairs(target):
    """(url, method) 已由账本/verdict 覆盖的集合。"""
    tested = set()
    for r in ledger.read(target):
        tested.add((str(r.get("url") or ""), str(r.get("method") or "GET").upper()))
    p = Path(target) / "verdicts.jsonl"
    if p.exists():
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if rec.get("test_class") == SURFACE_VERDICT_CLASS:
                tested.add((str(rec.get("url") or ""), str(rec.get("method") or "GET").upper()))
    return tested


def _norm(url):
    try:
        u = urlsplit(str(url))
        return "%s://%s%s" % (u.scheme.lower(), u.netloc.lower(), u.path or "/")
    except Exception:
        return str(url)


def candidates(target):
    """只读候选：登录表单 action 的 GET/OPTIONS + 登录 URL 的 GET。"""
    target = Path(target)
    scope = json.loads(target_paths.scope_path(target).read_text(encoding="utf-8"))
    hosts = {str(h).lower() for h in (scope.get("hosts") or [])}
    tested = _tested_pairs(target)
    out, seen = [], set()
    surfaces = extract_mod.login_surface(target)

    def add(url, method, why, fields=None):
        parts = urlsplit(url)
        if parts.netloc.lower() not in hosts:
            return
        key = (_norm(url), method.upper())
        if key in tested or key in seen:
            return
        seen.add(key)
        out.append({
            "candidate_id": "S-%s-%s" % (make_id({"u": key[0]})[:8], method.upper()),
            "kind": "surface_probe",
            "url": url, "method": method.upper(),
            "test_class": SURFACE_VERDICT_CLASS,
            "why": why,
            "fields": list(fields or []),
            "endpoint_id": endpoint_id(url, method) or "",
            "risk": "low",
                    })

    for form in surfaces.get("forms") or []:
        action = form.get("action") or ""
        for method in READ_PROBES:
            add(action, method, "登录表单 action 的只读存在性检查", form.get("fields"))
        # hidden 字段只做本地检查（不发包）
        hidden = form.get("hidden_fields") or []
        if hidden:
            out.append({
                "candidate_id": "S-hidden-%s" % make_id({"u": _norm(action)})[:8],
                "kind": "local_surface",
                "url": action, "method": "LOCAL",
                "test_class": SURFACE_VERDICT_CLASS,
                "why": "hidden 字段（%s）是否必需：只看已抓 body，不发包" % ",".join(hidden[:6]),
                "fields": hidden, "endpoint_id": "", "risk": "low",
                            })
    for item in surfaces.get("login_urls") or []:
        add(item.get("resolved_url") or "", "GET", "登录端点存在性（只读）",
            item.get("fields"))
    return out


def write_candidates(target):
    """写类候选：只生成，不执行；执行前由 core.Policy 按 scope 裁决。"""
    target = Path(target)
    out = []
    for form in (extract_mod.login_surface(target).get("forms") or []):
        if str(form.get("method") or "GET").upper() not in ("POST", "PUT", "PATCH"):
            continue
        fields = [f for f in (form.get("fields") or []) if f]
        out.append({
            "candidate_id": "W-%s" % make_id({"u": _norm(form.get("action"))})[:8],
            "kind": "write",
            "url": form.get("action") or "",
            "method": str(form.get("method") or "POST").upper(),
            "test_class": "write",
            "why": "登录/表单提交会改变服务端状态（失败计数、会话、写入）；在 scope/constraints 内才执行",
            "fields": fields,
            "body": "&".join("%s=" % f for f in fields),
            "risk": "high",
                    })
    return out


def _append_verdict(target, rec):
    p = Path(target) / "verdicts.jsonl"
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def run(target, cand):
    """执行一个只读候选；返回 verdict 记录。"""
    target = Path(target)
    url = cand.get("url") or ""
    method = str(cand.get("method") or "GET").upper()
    if method == "LOCAL":
        rec = {"ts": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
               "test_class": SURFACE_VERDICT_CLASS, "url": url, "method": "LOCAL",
               "verdict": "open_proof_gap",
               "reason": "hidden 字段由本地 body 检查；字段存在不等于必需",
               "next": "如需确认是否必需，需一次受控提交（受 scope/constraints 限制）",
               "evidence": [], "requests": 0, "fields": cand.get("fields") or []}
        _append_verdict(target, rec)
        return rec
    import runtime_http
    tf = Target.from_path(target)
    res = runtime_http.do_request(tf, url, method, note="surface:%s" % cand.get("why", ""),
                                  via="surface.py")
    if not res.get("ok"):
        verdict, reason = "open_proof_gap", res.get("error") or res.get("code") or "请求失败"
    else:
        status = int(res.get("status") or 0)
        if status in (200, 401, 403, 405, 400):
            verdict = "open_proof_gap"
            reason = "端点存在（status=%s）；%s" % (
                status, "只读可访问，需人工确认业务语义" if status == 200
                else "方法/认证边界，需授权后才能验证")
        elif status in (404, 410):
            verdict = "ruled_out"
            reason = "端点不存在（status=%s）" % status
        else:
            verdict = "open_proof_gap"
            reason = "status=%s，未形成结论" % status
    rec = {"ts": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
           "test_class": SURFACE_VERDICT_CLASS, "url": url, "method": method,
           "verdict": verdict, "reason": reason,
           "evidence": [res.get("evidence")] if res.get("evidence") else [],
           "requests": 1 if res.get("ok") else 0,
           "fields": cand.get("fields") or []}
    _append_verdict(target, rec)
    return rec


def main():
    ap = argparse.ArgumentParser(description="登录面只读推进：candidates / run")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("candidates")
    sub.add_parser("writes")
    pr = sub.add_parser("run")
    pr.add_argument("--url", required=True)
    pr.add_argument("--method", default="GET")
    args = ap.parse_args()
    if args.cmd == "candidates":
        print(json.dumps({"ok": True, "candidates": candidates(args.target)},
                         ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "writes":
        print(json.dumps({"ok": True, "candidates": write_candidates(args.target)},
                         ensure_ascii=False, indent=2))
        return 0
    rec = run(args.target, {"url": args.url, "method": args.method})
    print(json.dumps(rec, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
