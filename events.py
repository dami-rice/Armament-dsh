#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""events.py —— v8.4 平台内事件总线（append-only JSONL + 阻塞长轮询）。

目标：不依赖任何外部 API/消息队列，让 Planner / Worker / Verifier 之间
用本地事件日志做到“Worker 一完成，Planner 立刻接上”。

落盘位置：<target>/state/events.jsonl
每行一个事件：{seq, ts, ts_epoch, type, actor, ref, data}

设计约束：
  * 只追加，不修改历史；seq 单调递增（同 target 单写锁内分配）。
  * 写失败绝不影响业务主流程（调用方统一 try/except 包裹）。
  * 等待接口只读文件，不做后台线程/进程；不改变 target 状态。
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import ledger  # noqa: E402
import target_paths  # noqa: E402

SCHEMA = "body-events/v1"

# 事件类型（给 Planner/Worker 常驻循环过滤用；新增类型只需追加常量）
EVENT_TYPES = (
    "intent_dispatched",
    "intent_assigned",
    "intent_attached",
    "intent_quarantined",
    "intent_requeued",
    "intent_claimed",
    "intent_finished",
    "intent_released",
    "intent_paused",
    "intent_resumed",
    "intent_held",
    "budget_adjusted",
    "budget_threshold",
    "finding_created",
    "finding_recorded",
    "fact_recorded",
    "lead_created",
    "lead_added",
    "queue_low",
    "idle_worker",
    "role_changed",
    "role_rotated",
    "role_expired",
    "role_ready",
    "attribution_missing",
    "blocked_request",
    "verifier_needed",
    "directive",
    "message",
    "mission_updated",
    "worker_added",
    "fencing_header_missing",
    "fencing_violation_audit",
    "control",
)
# 默认“高价值唤醒事件”：Planner 长轮询默认只被这些事件唤醒，避免被
# 普通 message/trace 噪音反复叫醒仍在空转。需要全量时传 types=all。
WAKE_TYPES = (
    "intent_finished",
    "intent_claimed",
    "intent_released",
    "intent_resumed",
    "budget_adjusted",
    "budget_threshold",
    "finding_created",
    "finding_recorded",
    "fact_recorded",
    "lead_created",
    "lead_added",
    "queue_low",
    "idle_worker",
    "role_changed",
    "role_rotated",
    "role_expired",
    "role_ready",
    "attribution_missing",
    "blocked_request",
    "verifier_needed",
    "directive",
    "mission_updated",
    "worker_added",
    "control",
)


def path(target):
    return Path(target_paths.target_dir(target)) / "state" / "events.jsonl"


def _append(target, event_type, actor="", ref="", data=None):
    p = path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    event_type = str(event_type or "").strip()
    if not event_type:
        raise ValueError("event type 不能为空")
    if event_type not in EVENT_TYPES:
        event_type = "control" if not event_type else event_type
    with p.open("a+", encoding="utf-8") as fh:
        with ledger._FileLock(fh):
            fh.seek(0)
            seq = 0
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except Exception:
                    continue
                if isinstance(row, dict) and row.get("seq"):
                    try:
                        seq = max(seq, int(row.get("seq")))
                    except Exception:
                        pass
            now = time.time()
            try:
                import secret_guard
                _data = secret_guard.redact_obj(data if isinstance(data, dict) else {})
                _actor = secret_guard.redact_tokens(actor or "")
                _ref = secret_guard.redact_tokens(ref or "")
            except Exception:
                _data = data if isinstance(data, dict) else {}
                _actor, _ref = str(actor or ""), str(ref or "")
            row = {
                "schema": SCHEMA,
                "seq": seq + 1,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now)),
                "ts_epoch": round(now, 3),
                "type": event_type,
                "actor": str(_actor),
                "ref": str(_ref),
                "data": _data,
            }
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            fh.flush()
            return row


def append(target, event_type, data=None, actor="", ref=""):
    """安全追加事件；失败返回 None（事件不是证据，绝不破坏业务主流程）。

    v8.4：失败时写 <target>/ops/events-error.log，便于排障，但绝不向上抛错。
    """
    try:
        return _append(target, event_type, actor=actor, ref=ref, data=data)
    except Exception as exc:  # noqa: BLE001
        try:
            p = Path(target_paths.target_dir(target)) / "ops" / "events-error.log"
            p.parent.mkdir(parents=True, exist_ok=True)
            with p.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "type": str(event_type or ""),
                    "error": "%s: %s" % (type(exc).__name__, exc),
                }, ensure_ascii=False) + "\n")
        except Exception:
            pass
        return None


def read_after(target, after=0, limit=200, types=None):
    """读取 seq > after 的事件；types 为 None 时不过滤，为集合时只返回匹配类型。"""
    try:
        after = int(after or 0)
    except Exception:
        after = 0
    try:
        limit = max(1, min(1000, int(limit or 200)))
    except Exception:
        limit = 200
    type_set = None
    if types:
        if isinstance(types, str):
            raw = [x.strip() for x in types.replace(" ", ",").split(",") if x.strip()]
        else:
            raw = [str(x).strip() for x in types if str(x).strip()]
        if raw and ("wake" in raw or "default" in raw) and "all" not in raw and "*" not in raw:
            type_set = set(WAKE_TYPES)
        elif raw and "all" not in raw and "*" not in raw and "wake" not in raw and "default" not in raw:
            type_set = set(raw)
    p = path(target)
    if not p.exists():
        return []
    matches = []
    try:
        with p.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except Exception:
                    continue
                if not isinstance(row, dict):
                    continue
                try:
                    seq = int(row.get("seq") or 0)
                except Exception:
                    seq = 0
                if seq <= after:
                    continue
                if type_set is not None and str(row.get("type") or "") not in type_set:
                    continue
                matches.append(row)
                if len(matches) >= limit:
                    break
    except Exception:
        return matches
    return matches


def latest_seq(target):
    p = path(target)
    if not p.exists():
        return 0
    last = 0
    try:
        with p.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except Exception:
                    continue
                if isinstance(row, dict):
                    try:
                        last = max(last, int(row.get("seq") or 0))
                    except Exception:
                        pass
    except Exception:
        return last
    return last


def wait(target, after=0, timeout=30, poll=0.5, types=None):
    """阻塞长轮询：有新事件立即返回；超时返回空列表（不报错）。

    types 为空/None 时默认只等 WAKE_TYPES；传 "all" 时返回任意新事件。
    """
    try:
        timeout = max(0.0, float(timeout or 0))
    except Exception:
        timeout = 30.0
    try:
        poll = max(0.1, float(poll or 0.5))
    except Exception:
        poll = 0.5
    if types in (None, "", "wake", "default"):
        type_filter = list(WAKE_TYPES)
    else:
        type_filter = types
    deadline = time.time() + timeout
    while True:
        rows = read_after(target, after=after, limit=200, types=type_filter)
        if rows:
            return {"schema": "body-watch-event/v1", "ok": True,
                    "events": rows,
                    "latest_seq": max(int(r.get("seq") or 0) for r in rows),
                    "woke": True, "timeout": timeout,
                    "types": "wake" if types in (None, "", "wake", "default") else types}
        if time.time() >= deadline:
            return {"schema": "body-watch-event/v1", "ok": True,
                    "events": [], "latest_seq": latest_seq(target),
                    "woke": False, "timeout": timeout,
                    "types": "wake" if types in (None, "", "wake", "default") else types}
        time.sleep(min(poll, max(0.05, deadline - time.time())))


def situation(target, consumer="Planner", limit=10, inbox_limit=30, consume=True):
    """v8.4：watch-event 返回的紧凑态势快照（只读、全失败降级为空列表）。

    字段与 01-优化规划.md §2.3 对齐：
      goals / queue / idle_workers / recent_facts / new_leads /
      pending_findings / budget_owners / inbox_unread

    v8.4.1 P0-2：inbox 投递即已读——默认 consume=True 时调用 msg.deliver：
      - 不再 peek 导致游标永不前进、每次都返回最老的 10 条；
      - 积压超过 inbox_limit 时投递最新 inbox_limit 条并推进游标；
      - 附带 inbox_total / inbox_truncated / inbox_cursor，便于判断是否积压。
    """
    out = {
        "goals": [], "queue": {}, "idle_workers": [],
        "recent_facts": [], "new_leads": [], "pending_findings": [],
        "budget_owners": [], "inbox_unread": [],
        "inbox_total": 0, "inbox_truncated": False, "inbox_cursor": 0,
    }
    try:
        import goals as goals_mod
        rows = goals_mod.unmet(target) or []
        out["goals"] = [{"id": g.get("id"), "text": str(g.get("text") or "")[:200],
                         "metric": str(g.get("metric") or "")[:160],
                         "vulnclass": g.get("vulnclass") or ""}
                        for g in rows[:limit * 2]]
    except Exception:
        pass
    try:
        import campaign
        ifacts = campaign._intent_facts(target)
        wl = campaign._worker_load_facts(target, ifacts)
        out["queue"] = {
            "claimable": int(wl.get("claimable") or 0),
            "running": int(wl.get("running") or 0),
            "queue_depth": int(wl.get("queue_depth") or 0),
            "watermark": int(wl.get("watermark") or 0),
            "active_workers": int(wl.get("active") or 0),
            "below_watermark": bool(wl.get("below_watermark")),
            "all_busy": bool(wl.get("all_busy")),
            "needs_refill": bool(wl.get("needs_refill")),
            "low_yield": bool(wl.get("low_yield")),
        }
        out["idle_workers"] = list(wl.get("idle_workers") or [])
    except Exception:
        pass
    try:
        import graph
        nodes = list((graph.load(target) or {}).values())
        facts = []
        for n in nodes:
            k = str(n.get("kind") or "")
            st = str(n.get("state") or "")
            pl = n.get("payload") or {}
            item = {"id": n.get("id"), "kind": k,
                    "title": str(pl.get("title") or pl.get("summary") or
                                 pl.get("text") or pl.get("url") or "")[:160],
                    "state": st,
                    "created_at": str(n.get("created_at") or "")}
            if k in ("find", "fact", "asset", "note") and k != "intent":
                facts.append(item)
            if k == "lead" and st == "open":
                out["new_leads"].append(item)
            if k == "find":
                ver = n.get("verification") or {}
                if str(ver.get("result") or "") != "confirm" and st in ("open", "confirmed"):
                    out["pending_findings"].append(item)
        facts.sort(key=lambda x: x.get("created_at") or "", reverse=True)
        out["recent_facts"] = facts[:limit]
        out["new_leads"] = out["new_leads"][:limit]
        out["pending_findings"] = out["pending_findings"][:limit]
    except Exception:
        pass
    try:
        import ledger
        owners = []
        for it in ledger.intent_budgets(target) or []:
            quota = int(it.get("quota") or 0)
            used = int(it.get("used") or 0) + int(it.get("reserved") or 0)
            if quota <= 0:
                continue
            ratio = float(used) / float(quota)
            if ratio >= 0.7 or str(it.get("state") or "") == "running":
                owners.append({
                    "intent_id": it.get("intent_id"), "state": it.get("state"),
                    "owner": it.get("owner") or "", "quota": quota,
                    "used": int(it.get("used") or 0),
                    "reserved": int(it.get("reserved") or 0),
                    "remaining": it.get("remaining"),
                    "ratio": round(ratio, 3),
                    "summary": str(it.get("summary") or "")[:120],
                })
        owners.sort(key=lambda x: (-float(x.get("ratio") or 0), x.get("intent_id") or ""))
        out["budget_owners"] = owners[:limit]
    except Exception:
        pass
    try:
        import msg as msg_mod
        want = max(1, int(inbox_limit or 30))
        if consume:
            box = msg_mod.deliver(target, str(consumer or "Planner"), limit=want)
        else:
            box = msg_mod.unread(target, str(consumer or "Planner"), limit=want)
        msgs = box.get("messages") or []
        out["inbox_unread"] = [
            {"seq": m.get("seq"), "kind": m.get("kind"), "from": m.get("from"),
             "ref": m.get("ref") or "", "text": str(m.get("text") or "")[:300]}
            for m in msgs
        ]
        out["inbox_total"] = int(box.get("total_unread") or len(msgs))
        out["inbox_truncated"] = bool(box.get("truncated"))
        out["inbox_cursor"] = int(box.get("next_since") or 0)
    except Exception:
        pass
    return out


def tail(target, limit=50):
    """最近 limit 条事件（Dashboard 时间线用）。"""
    p = path(target)
    if not p.exists():
        return []
    from collections import deque
    buf = deque(maxlen=max(1, min(500, int(limit or 50))))
    try:
        with p.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except Exception:
                    continue
                if isinstance(row, dict):
                    buf.append(row)
    except Exception:
        return list(buf)
    return list(buf)