# -*- coding: utf-8 -*-
"""agent 注册表。

为什么不用 roles.json：
- roles.json 是「角色收据」，回答“这个角色有没有 token”；
- 本注册表是「进程账本」，回答“这个角色实例是谁、还活着吗、第几代”。

两者故意分开：收据失效不等于进程一定死了；进程死了也不代表收据必须立刻删。
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import ledger
import target_paths

SCHEMA = "sidecar-registry/v1"


def _root(target: str) -> Path:
    return Path(target_paths.target_dir(target)) / ".sidecar"


def path(target: str) -> Path:
    return _root(target) / "agents.json"


def _now() -> float:
    return time.time()


def _iso(ts: Optional[float] = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts or _now()))


def _empty() -> Dict[str, Any]:
    return {"schema": SCHEMA, "updated_at": "", "agents": {}}


def load(target: str) -> Dict[str, Any]:
    p = path(target)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return _empty()
    if not isinstance(data, dict):
        return _empty()
    if not isinstance(data.get("agents"), dict):
        data["agents"] = {}
    data.setdefault("schema", SCHEMA)
    return data


def _write(target: str, data: Dict[str, Any]) -> None:
    p = path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    data["updated_at"] = _iso()
    tmp = p.with_name(p.name + ".tmp.%d" % os.getpid())
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    tmp.replace(p)


def _guarded(target: str, fn):
    with ledger.exclusive(target, "sidecar-registry"):
        return fn()


def register(target: str, agent_id: str, role: str, slot: str = "",
             session: str = "", pid: int = 0, ttl: int = 60,
             parent: str = "leader", generation: int = 0) -> Dict[str, Any]:
    """登记一个角色实例；同一 agent_id 存活时幂等更新 pid/心跳。"""
    agent_id = str(agent_id or "").strip()
    role = str(role or "").strip()
    slot = str(slot or role or "").strip()
    if not agent_id:
        raise ValueError("register 需要 agent_id")
    if not role:
        raise ValueError("register 需要 role")
    ttl = max(0, int(ttl or 0))
    now = _now()

    def _do():
        data = load(target)
        agents = data.setdefault("agents", {})
        old = agents.get(agent_id)
        if isinstance(old, dict) and old.get("status") == "running" \
                and float(old.get("expires_at") or 0) > now:
            if str(old.get("role") or "") != role:
                raise ValueError("agent %s 已以角色 %s 存活，不能改成 %s"
                                 % (agent_id, old.get("role"), role))
            old["pid"] = int(pid or old.get("pid") or 0) or None
            old["last_seen"] = _iso(now)
            old["expires_at"] = now + ttl if ttl else 0.0
            if session:
                old["session"] = str(session)
            if parent:
                old["parent"] = str(parent)
            _write(target, data)
            return dict(old)
        gen = int(generation or 0)
        if gen <= 0:
            gen = int((old or {}).get("generation") or 0) + 1
        rec = {
            "agent_id": agent_id,
            "role": role,
            "slot": slot,
            "session": str(session or ""),
            "generation": gen,
            "status": "running",
            "pid": int(pid or 0) or None,
            "parent": str(parent or ""),
            "started_at": _iso(now),
            "last_seen": _iso(now),
            "expires_at": now + ttl if ttl else 0.0,
            "dead_at": "",
            "reason": "",
        }
        agents[agent_id] = rec
        _write(target, data)
        return dict(rec)

    return _guarded(target, _do)


def heartbeat(target: str, agent_id: str, ttl: int = 60) -> Dict[str, Any]:
    agent_id = str(agent_id or "").strip()
    if not agent_id:
        raise ValueError("heartbeat 需要 agent_id")
    ttl = max(0, int(ttl or 0))
    now = _now()

    def _do():
        data = load(target)
        rec = (data.get("agents") or {}).get(agent_id)
        if not isinstance(rec, dict):
            raise ValueError("agent 不存在: %s" % agent_id)
        if rec.get("status") != "running":
            raise ValueError("agent %s 状态为 %s，不能 heartbeat"
                             % (agent_id, rec.get("status")))
        rec["last_seen"] = _iso(now)
        rec["expires_at"] = now + ttl if ttl else 0.0
        _write(target, data)
        return dict(rec)

    return _guarded(target, _do)


def mark_dead(target: str, agent_id: str, reason: str = "") -> Dict[str, Any]:
    agent_id = str(agent_id or "").strip()
    if not agent_id:
        raise ValueError("mark_dead 需要 agent_id")
    now = _now()

    def _do():
        data = load(target)
        rec = (data.get("agents") or {}).get(agent_id)
        if not isinstance(rec, dict):
            raise ValueError("agent 不存在: %s" % agent_id)
        if rec.get("status") == "dead":
            return dict(rec)
        rec["status"] = "dead"
        rec["dead_at"] = _iso(now)
        rec["reason"] = str(reason or "")
        rec["expires_at"] = 0.0
        _write(target, data)
        return dict(rec)

    return _guarded(target, _do)


def get(target: str, agent_id: str) -> Optional[Dict[str, Any]]:
    rec = (load(target).get("agents") or {}).get(str(agent_id or ""))
    return dict(rec) if isinstance(rec, dict) else None


def rows(target: str, status: str = "") -> List[Dict[str, Any]]:
    want = str(status or "").strip()
    out = [dict(v) for v in (load(target).get("agents") or {}).values()
           if isinstance(v, dict) and (not want or v.get("status") == want)]
    out.sort(key=lambda r: (str(r.get("slot") or ""), int(r.get("generation") or 0)))
    return out


def alive(target: str, now: Optional[float] = None) -> List[Dict[str, Any]]:
    ts = _now() if now is None else float(now)
    return [r for r in rows(target, "running")
            if float(r.get("expires_at") or 0) > ts]


def expired(target: str, now: Optional[float] = None) -> List[Dict[str, Any]]:
    ts = _now() if now is None else float(now)
    return [r for r in rows(target, "running")
            if float(r.get("expires_at") or 0) <= ts]


def next_generation(target: str, slot: str) -> int:
    slot = str(slot or "").strip()
    gens = [int(r.get("generation") or 0) for r in rows(target)
            if str(r.get("slot") or "") == slot]
    return (max(gens) if gens else 0) + 1


def by_slot(target: str, slot: str, status: str = "running") -> Optional[Dict[str, Any]]:
    slot = str(slot or "").strip()
    want = str(status or "").strip()
    for rec in rows(target, want):
        if str(rec.get("slot") or "") == slot:
            return rec
    return None
