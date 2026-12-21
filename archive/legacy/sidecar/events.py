# -*- coding: utf-8 -*-
"""append-only 事件总线。

为什么不直接复用 msg.py：
- msg.inbox 是「角色收件箱」，读一次会推进该角色的游标；
- sidecar 需要自己的游标，不能和 Planner 抢消息；
- 事件是运行时事实（AGENT_DEAD / INTENT_TERMINAL），不是聊天内容。

Phase 1 用 JSONL + 文件锁；事件量大了再换 SQLite。
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import ledger
import target_paths

SCHEMA = "sidecar-event/v1"


def _root(target: str) -> Path:
    return Path(target_paths.target_dir(target)) / ".sidecar"


def path(target: str) -> Path:
    return _root(target) / "events.jsonl"


def _now() -> float:
    return time.time()


def _iso(ts: Optional[float] = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts or _now()))


def _rows(target: str) -> List[Dict[str, Any]]:
    p = path(target)
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        if isinstance(row, dict) and row.get("seq"):
            out.append(row)
    return out


def append(target: str, event_type: str, payload: Optional[Dict[str, Any]] = None,
           actor: str = "") -> Dict[str, Any]:
    event_type = str(event_type or "").strip()
    if not event_type:
        raise ValueError("event type 不能为空")
    now = _now()
    with ledger.exclusive(target, "sidecar-events"):
        rows = _rows(target)
        seq = int(rows[-1].get("seq") or 0) + 1 if rows else 1
        rec = {
            "schema": SCHEMA,
            "seq": seq,
            "ts": round(now, 3),
            "ts_iso": _iso(now),
            "type": event_type,
            "actor": str(actor or ""),
            "payload": dict(payload or {}),
        }
        p = path(target)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def read(target: str, since: int = 0, limit: int = 200) -> Dict[str, Any]:
    start = max(0, int(since or 0))
    cap = max(1, int(limit or 200))
    rows = [r for r in _rows(target) if int(r.get("seq") or 0) > start]
    rows = rows[:cap]
    next_since = int(rows[-1]["seq"]) if rows else start
    return {
        "schema": "sidecar-events-page/v1",
        "since": start,
        "next_since": next_since,
        "count": len(rows),
        "events": rows,
    }


def wait(target: str, since: int = 0, timeout: float = 5.0,
         poll: float = 0.2) -> Dict[str, Any]:
    """等到有新事件或超时；返回找到的事件页。"""
    start = max(0, int(since or 0))
    deadline = _now() + max(0.0, float(timeout or 0.0))
    step = max(0.05, float(poll or 0.2))
    while True:
        page = read(target, since=start, limit=200)
        if page["count"]:
            return {"found": True, **page}
        if _now() >= deadline:
            return {"found": False, **page}
        time.sleep(min(step, max(0.0, deadline - _now())))


def last_seq(target: str) -> int:
    rows = _rows(target)
    return int(rows[-1].get("seq") or 0) if rows else 0
