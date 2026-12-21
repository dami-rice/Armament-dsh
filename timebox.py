# -*- coding: utf-8 -*-
"""timebox.py —— P1-7r：时间盒自动分片（前 80% 铺面，后 20% 补证）。

不硬停；只把“现在该铺面还是补证”变成可执行建议，并在 can-close 里提示。
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import campaign  # noqa: E402


def allocate(target, now_ts=None):
    data = campaign.load(target) or {}
    total = int(data.get("max_minutes") or 0)
    if total <= 0:
        return {"schema": "timebox/v1", "ok": True, "phase": "unbounded",
                "advice": "未设置 max_minutes；按预算而不是时钟推进"}
    start = float(data.get("started_ts") or 0)
    now = float(now_ts if now_ts is not None else time.time())
    elapsed = max(0.0, (now - start) / 60.0) if start else 0.0
    ratio = min(1.0, elapsed / total)
    phase = "surface" if ratio < 0.8 else "supplement"
    return {"schema": "timebox/v1", "ok": True, "phase": phase,
            "elapsed_minutes": round(elapsed, 1),
            "total_minutes": total,
            "remaining_minutes": round(max(0.0, total - elapsed), 1),
            "ratio": round(ratio, 3),
            "surface_until_minutes": round(total * 0.8, 1),
            "advice": ("铺面：优先未登记的端点/角色，别深挖单点"
                       if phase == "surface" else
                       "补证：停止扩面，补齐 strongest 证据、对照与复测"),
            "note": "建议字段，不硬停；是否切段由 Leader 决定"}  # noqa: E501