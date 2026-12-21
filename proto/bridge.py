# -*- coding: utf-8 -*-
"""P3 can-close 桥：只读 gates.json，不重跑门禁。"""
from . import gates


def gates_blockers(target):
    data = gates.status(target)
    out = []
    for gate in gates.GATE_NAMES:
        res = (data.get("gates") or {}).get(gate) or {}
        for b in res.get("blocking") or []:
            out.append({"gate": gate, "code": b.get("code"), "match": b.get("match"),
                        "detail": b.get("detail")})
    return out
