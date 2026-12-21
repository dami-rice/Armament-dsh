#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""findings.py —— Finding 规范化 / 去重 / 定级 / CWE 映射（P4-1）。

只映射 CWE，不猜 CVE；severity 走规则表（影响面 × 利用条件 × 认证要求）。
去重键：test_class + endpoint + param + root_cause；同根因合并证据，只出现一次。
"""
import json

CWE_MAP = {
    "sqli": "CWE-89",
    "xss": "CWE-79",
    "ssrf": "CWE-918",
    "idor": "CWE-639",
    "traversal": "CWE-22",
}

SEV_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# 规则表：默认影响面等级；需认证 / 利用条件苛刻时下调
SEVERITY_RULES = {
    "sqli": {"base": "high", "auth_required": "medium", "conditional": "medium"},
    "ssrf": {"base": "high", "auth_required": "medium", "conditional": "medium"},
    "idor": {"base": "high", "auth_required": "medium", "conditional": "medium"},
    "traversal": {"base": "high", "auth_required": "medium", "conditional": "medium"},
    "xss": {"base": "medium", "auth_required": "low", "conditional": "low"},
}

REQUIRED = ("id", "title", "status")


def severity_for(test_class, auth_required=False, conditional=False):
    rule = SEVERITY_RULES.get(test_class)
    if not rule:
        return "medium"
    if auth_required:
        return rule["auth_required"]
    if conditional:
        return rule["conditional"]
    return rule["base"]


def _cls(f):
    return f.get("test_class") or f.get("category") or ""


def _evidence(f):
    ev = f.get("evidence")
    if ev is None:
        ev = f.get("evidence_json") or []
    if isinstance(ev, str):
        try:
            ev = json.loads(ev)
        except Exception:
            ev = [ev] if ev else []
    return ev if isinstance(ev, list) else [ev]


def root_cause(f):
    return (f.get("cwe") or CWE_MAP.get(_cls(f), "") or _cls(f) or "unknown")


def normalize(f):
    """必填字段校验 + 补 CWE/severity；返回 (normalized, errors)。"""
    out = dict(f)
    cls = _cls(f)
    out["test_class"] = cls
    out["evidence"] = _evidence(f)
    if not out.get("cwe"):
        out["cwe"] = CWE_MAP.get(cls, "")
    if not out.get("severity"):
        out["severity"] = severity_for(cls, bool(f.get("auth_required")),
                                       bool(f.get("conditional")))
    errors = []
    for k in REQUIRED:
        if not str(out.get(k) or "").strip():
            errors.append("缺必填字段 %s" % k)
    if out.get("status") not in ("confirmed", "ruled_out", "open_proof_gap"):
        errors.append("status 非法: %s" % out.get("status"))
    if not out["evidence"] and out.get("status") == "confirmed":
        errors.append("confirmed 必须有 evidence")
    return out, errors


def dedupe(findings):
    """同 test_class+endpoint+param+root_cause 合并；保留最高等级，证据并集。"""
    seen = {}
    out = []
    for f in findings:
        nf, _ = normalize(f)
        key = (nf["test_class"], nf.get("endpoint_id") or "",
               nf.get("param_id") or "", root_cause(nf))
        if key in seen:
            cur = seen[key]
            cur["evidence"] = sorted(set(cur["evidence"]) | set(nf["evidence"]))
            if SEV_ORDER.get(nf["severity"], 0) > SEV_ORDER.get(cur["severity"], 0):
                cur["severity"] = nf["severity"]
            cur.setdefault("merged_ids", [])
            cur["merged_ids"].append(nf.get("id"))
        else:
            seen[key] = nf
            out.append(nf)
    return out


def main():
    import argparse
    from pathlib import Path
    ap = argparse.ArgumentParser(description="finding 规范化/去重（读 findings.json）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--write", action="store_true", help="写 findings-normalized.json")
    args = ap.parse_args()
    target = Path(args.target)
    data = json.loads((target / "findings.json").read_text(encoding="utf-8"))
    items = data.get("findings") or data.get("items") or []
    norm = []
    errors = []
    for f in items:
        nf, errs = normalize(f)
        norm.append(nf)
        errors.extend("%s: %s" % (f.get("id"), e) for e in errs)
    deduped = dedupe(norm)
    out = {"schema": "findings-normalized/v1", "before": len(norm),
           "after": len(deduped), "errors": errors, "findings": deduped}
    if args.write:
        (target / "findings-normalized.json").write_text(
            json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())