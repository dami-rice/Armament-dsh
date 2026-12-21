# -*- coding: utf-8 -*-
"""cost.py —— P1-19：按 intent 归因探针/字节/时延。

账本里每行已带 intent_id；没有归属的归到 none，不隐藏。
"""
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import graph  # noqa: E402
import ledger  # noqa: E402


def build(target):
    rows = ledger.read(target)
    by = defaultdict(lambda: {"probes": 0, "bytes": 0, "duration_ms": 0,
                              "statuses": {}, "evidence": 0})
    for r in rows:
        iid = str(r.get("intent_id") or "none")
        b = by[iid]
        b["probes"] += 1
        b["bytes"] += int(r.get("bytes") or 0)
        b["duration_ms"] += int(r.get("duration_ms") or 0)
        st = str(r.get("status") or "")
        b["statuses"][st] = b["statuses"].get(st, 0) + 1
        if r.get("resp_evidence"):
            b["evidence"] += 1
    nodes = graph.load(target)
    intents = []
    for n in nodes.values():
        if n.get("kind") != "intent":
            continue
        iid = str(n.get("id"))
        intents.append({"id": iid, "summary": (n.get("payload") or {}).get("summary"),
                        "state": n.get("state"),
                        "cost": by.get(iid, {"probes": 0, "bytes": 0,
                                             "duration_ms": 0, "statuses": {},
                                             "evidence": 0})})
    total = {"probes": len(rows),
             "bytes": sum(int(r.get("bytes") or 0) for r in rows),
             "duration_ms": sum(int(r.get("duration_ms") or 0) for r in rows)}
    return {"schema": "cost-attribution/v1", "ok": True,
            "total": total, "by_intent": dict(by), "intents": intents,
            "unattributed": by.get("none", {}).get("probes", 0)}