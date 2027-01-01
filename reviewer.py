#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""reviewer.py —— 动作快审（只保留 allow / deny）。

唯一硬边界是 scope/scheme：越界永远 deny；scope 内动作（含读/写/上传/删除/状态变更/PoC/WAF 绕过）
一律 allow，不再按关键词做保守 deny。只返回 allow / deny。
"""
import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import scope_util  # noqa: E402
import target_paths  # noqa: E402

READ_METHODS = {"GET", "HEAD", "OPTIONS"}


def _action_dict(action):
    """Action 对象或 dict 统一成可哈希的字段（不依赖 approvals.py）。"""
    if isinstance(action, dict):
        kind = action.get("kind") or "http"
        params = action.get("params") or {}
    else:
        kind = getattr(action, "kind", "http")
        params = getattr(action, "params", {}) or {}
    return {"kind": kind, "params": dict(params)}


def _preview_params(params):
    out = {}
    for k, v in (params or {}).items():
        if k in ("headers",):
            continue
        text = str(v)
        out[k] = text[:300] + ("…" if len(text) > 300 else "")
    return out



def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _sha(action):
    d = _action_dict(action)
    return hashlib.sha256(json.dumps(d, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()


def _scope(target):
    try:
        return json.loads(target_paths.scope_path(target).read_text(encoding="utf-8"))
    except Exception:
        return {}


def _scope_check(scope, url):
    """返回 (ok, code, detail)：scheme + 默认端口 + hosts 一起校验。"""
    if not url:
        return True, "", ""
    if scope_util.has_wildcard_scope(scope):
        chk = scope_util.check_endpoint_v4(scope, url)
        if not chk.get("allowed"):
            return False, "scope", chk.get("reason") or "URL 不在根域/全端口授权内"
        return True, "", ""
    sc = scope_util.scheme_check(scope, url)
    if not sc.get("ok"):
        return False, "scheme", sc.get("reason") or "scheme 不匹配"
    host = sc.get("endpoint") or ""
    if not host or host not in {str(h).lower() for h in (scope.get("hosts") or [])}:
        return False, "scope", "host 不在 scope: %s" % host
    return True, "", ""


def _log(target, rec):
    p = Path(target_paths.target_dir(target)) / "reviewer" / "decisions.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def review(target, action, risk="medium"):
    """返回 {decision, engine, rule, comment, action_sha256}；同时落盘。

    只有 allow / deny 两种结果；scope 与红线先判，写动作在 scope 内直接 allow。
    """
    scope = _scope(target)
    d = _action_dict(action)
    params = d.get("params") or {}
    method = str(params.get("method") or "GET").upper()
    url = params.get("url") or ""
    blob = json.dumps(d, ensure_ascii=False).lower()
    rec = {"ts": _now(), "action_sha256": _sha(d), "method": method, "url": url,
           "risk": risk,
           "input": {"kind": d.get("kind"), "params": _preview_params(params)}}
    ok, code, detail = _scope_check(scope, url)
    if not ok:
        rec.update(decision="deny", engine="rules", rule=code,
                   comment="%s；不猜子域、不扩范围、不换 scheme" % detail)
        _log(target, rec)
        return rec
    if method in READ_METHODS:
        rec.update(decision="allow", engine="rules", rule="read-method",
                   comment="scope 内动作，自主执行")
    else:
        rec.update(decision="allow", engine="rules", rule="in-scope",
                   comment="scope 内动作；constraints/预算/速率仍由 Policy 硬拦")
    _log(target, rec)
    return rec


def decisions(target, limit=50):
    p = Path(target_paths.target_dir(target)) / "reviewer" / "decisions.jsonl"
    if not p.exists():
        return []
    rows = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines()[-limit:]:
        try:
            rows.append(json.loads(line))
        except Exception:
            continue
    return rows


def main():
    import argparse
    ap = argparse.ArgumentParser(description="敏感动作快审：rule allow/deny + 留痕")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("decisions")
    pr = sub.add_parser("check")
    pr.add_argument("--url", required=True)
    pr.add_argument("--method", default="GET")
    pr.add_argument("--risk", default="medium")
    args = ap.parse_args()
    if args.cmd == "decisions":
        print(json.dumps(decisions(args.target), ensure_ascii=False, indent=2))
        return 0
    rec = review(args.target, {"kind": "http",
                               "params": {"url": args.url, "method": args.method}},
                 risk=args.risk)
    print(json.dumps(rec, ensure_ascii=False, indent=2))
    return 0 if rec["decision"] != "deny" else 2


if __name__ == "__main__":
    sys.exit(main())
