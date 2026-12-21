# -*- coding: utf-8 -*-
"""P7 假 confirmed 清洗：把没有证据/复核报告的 confirmed find 降级为 pending。

用法：
    python -m audit_findings --target <target>          # 只报告
    python -m audit_findings --target <target> --apply # 追加降级事件
"""
import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import graph  # noqa: E402


def scan(target):
    latest = {}
    downgraded = set()
    for row in graph.read_events(target):
        if row.get("kind") == "finding_dowgrade":
            p = row.get("payload") or {}
            if p.get("finding_id"):
                downgraded.add(str(p["finding_id"]))
            continue
        latest[str(row.get("id") or "")] = row
    bad = []
    for nid, n in latest.items():
        if n.get("kind") not in ("find", "finding", "fact") or n.get("state") != "confirmed":
            continue
        payload = n.get("payload") or {}
        fid = str(payload.get("find_id") or payload.get("finding_id") or nid)
        if fid in downgraded:
            continue
        ev = n.get("evidence") or payload.get("evidence") or []
        report = payload.get("verification_report_id") or ""
        verification = payload.get("verification") or {}
        reason = ""
        if not ev and not report:
            reason = "confirmed_without_evidence"
        elif isinstance(verification, dict) and verification:
            # 规划 P7 的四条判据：result 必须是 confirm，independent 必须为 true，
            # self_review=true 表示自查冒充复核，同样不算独立确认。
            result = str(verification.get("result") or "").strip().lower()
            independent = verification.get("independent")
            if result and result not in ("confirm", "confirmed", "pass", "true"):
                reason = "verification_not_confirmed"
            elif independent is not True:
                reason = "verification_not_independent"
            elif verification.get("self_review") is True:
                reason = "verification_self_review"
        if not reason:
            continue
        bad.append({"id": nid, "finding_id": fid,
                    "title": payload.get("title") or "",
                    "kind": n.get("kind"), "reason": reason})
    return bad


def run(target, apply=False):
    bad = scan(target)
    applied = []
    if apply:
        for item in bad:
            try:
                # graph 是 append-only：不修改原节点，追加 finding_dowgrade，
                # graph.load() 读时以最后一条降级事件覆盖状态。
                graph.append_node(str(target), "finding_dowgrade", state="confirmed",
                                  payload={"finding_id": item["finding_id"],
                                           "from": "confirmed", "to": "open_proof_gap",
                                           "reason": item["reason"],
                                           "audited_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                                           "audited_by": "audit_findings"},
                                  origin="audit_findings")
                applied.append(item["finding_id"])
            except Exception as exc:
                item["apply_error"] = str(exc)[:200]
    return {"schema": "finding-audit/v1", "ok": True, "found": len(bad),
            "downgraded": len(applied), "items": bad, "applied": applied}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--dry-run", action="store_true",
                    help="只打印 TSV，不写 finding_dowgrade")
    args = ap.parse_args(argv)
    if args.dry_run:
        print("id\tfinding_id\tkind\ttitle\treason")
        for item in scan(args.target):
            print("\t".join(str(item.get(k) or "").replace("\t", " ")
                            for k in ("id", "finding_id", "kind", "title", "reason")))
        return 0
    res = run(args.target, apply=args.apply)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

