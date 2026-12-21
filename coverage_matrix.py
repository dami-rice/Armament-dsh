# -*- coding: utf-8 -*-
"""coverage_matrix.py —— P1-5：端点 × 类 × 角色覆盖矩阵。

数据源重新定为 traffic.jsonl（全量旁路日志）+ graph.jsonl（intent/finding），
不再读已作废的 .artex.db 结论。只作为 can-close 的建议字段，不硬闸。
"""
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import coverage  # noqa: E402
import graph  # noqa: E402
import target_paths  # noqa: E402


def _traffic(target):
    p = target_paths.traffic_path(target)
    rows = []
    if not p.exists():
        return rows
    for line in p.read_text(encoding="utf-8").splitlines():
        try:
            r = json.loads(line)
        except Exception:
            continue
        if r.get("url"):
            rows.append(r)
    return rows


def build(target):
    traffic = _traffic(target)
    nodes = graph.load(target)
    intents = [n for n in nodes.values() if n.get("kind") == "intent"]
    findings = [n for n in nodes.values() if n.get("kind") in graph.FINDING_KINDS]
    endpoint_rows = defaultdict(lambda: {"methods": Counter(), "classes": Counter(),
                                         "roles": Counter(), "requests": 0})
    for r in traffic:
        pat = coverage.norm_path(str(r.get("url") or ""))
        row = endpoint_rows[pat]
        row["requests"] += 1
        row["methods"][str(r.get("method") or "GET").upper()] += 1
        if r.get("class"):
            row["classes"][str(r["class"])] += 1
        if r.get("role"):
            row["roles"][str(r["role"])] += 1
    # intent 的类/角色按 URL 前缀/摘要粗归到 endpoint；没有 URL 的只进全局。
    for it in intents:
        p = it.get("payload") or {}
        cls = str(p.get("test_class") or "")
        role = str(p.get("worker_role") or it.get("owner") or "")
        url = str(p.get("url") or p.get("endpoint") or "")
        if url:
            row = endpoint_rows.get(coverage.norm_path(url))
            if row is not None:
                if cls:
                    row["classes"][cls] += 1
                if role:
                    row["roles"][role] += 1
    planned_classes = Counter(str((n.get("payload") or {}).get("test_class"))
                              for n in intents
                              if str((n.get("payload") or {}).get("test_class") or ""))
    confirmed = Counter(str((n.get("payload") or {}).get("vulnclass")
                            or (n.get("payload") or {}).get("category") or "")
                        for n in findings if n.get("state") == "confirmed")
    rows = []
    suggestions = []
    for pat, r in sorted(endpoint_rows.items()):
        roles = dict(r["roles"])
        classes = dict(r["classes"])
        if not classes:
            suggestions.append({"endpoint": pat, "kind": "class",
                                "suggest": "该端点没有登记任何测试类；补一条 intent 或标 ruled_out"})
        if len(roles) <= 1 and r["requests"] >= 3:
            suggestions.append({"endpoint": pat, "kind": "role",
                                "suggest": "只覆盖了一个角色；补未登录/低权账号对照"})
        rows.append({"endpoint": pat, "requests": r["requests"],
                     "methods": dict(r["methods"]), "classes": classes,
                     "roles": roles})
    return {"schema": "coverage-matrix/v1", "ok": True,
            "source": "traffic.jsonl+graph.jsonl",
            "surfaces": len(rows), "requests": len(traffic),
            "rows": rows,
            "planned_classes": dict(planned_classes),
            "confirmed_classes": {k: v for k, v in confirmed.items() if k},
            "suggestions": suggestions,
            "note": "建议字段，不硬闸；跑两周再评估是否升级为 can-close 硬项"}