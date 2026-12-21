# -*- coding: utf-8 -*-
"""Sidecar 监工循环（Phase 1）。

它不做决策，只做四件事：
1. 读 campaign/tick 的 next_actions；
2. 确保对应角色实例存在（spawn/reuse）；
3. 定期检查心跳，判死、停进程、换新一代；
4. 把运行时事件写进事件总线。

真正的角色思考和发包在 Phase 2 的 role_runner 里。
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import events, registry
from .contracts import AgentSpec
from .host import FakeHostAdapter, HostAdapter


def _norm_slot(role: str, slot: str = "") -> str:
    slot = str(slot or "").strip()
    if slot:
        return slot
    role = str(role or "").strip()
    if role.lower() == "worker":
        return "Worker-1"
    return role


class SidecarSupervisor:
    def __init__(self, target: str, host: Optional[HostAdapter] = None,
                 tick_fn: Optional[Callable[[], Dict[str, Any]]] = None,
                 workers: int = 3, ttl: int = 60,
                 auto_replace: bool = True,
                 token_for: Optional[Callable[[AgentSpec], str]] = None,
                 report_fn: Optional[Callable[..., Any]] = None):
        self.target = str(Path(target).resolve())
        self.host = host or FakeHostAdapter()
        self.tick_fn = tick_fn
        self.workers = max(1, int(workers or 3))
        self.ttl = max(1, int(ttl or 60))
        self.auto_replace = bool(auto_replace)
        self.token_for = token_for
        self.report_fn = report_fn

    def _session(self, slot: str, generation: int) -> str:
        name = Path(self.target).name or "target"
        return "%s:%s:g%d" % (name, slot, generation)

    def ensure(self, role: str, slot: str = "") -> Dict[str, Any]:
        """确保某个槽位有存活实例；没有就 spawn 新一代。"""
        slot = _norm_slot(role, slot)
        for rec in registry.alive(self.target):
            if str(rec.get("slot") or "") == slot:
                return {"action": "reuse", "agent": rec}
        generation = registry.next_generation(self.target, slot)
        agent_id = "%s-g%d" % (slot.lower().replace("_", "-"), generation)
        spec = AgentSpec(
            agent_id=agent_id,
            role=str(role or slot),
            slot=slot,
            session=self._session(slot, generation),
            generation=generation,
            parent="leader",
        )
        if self.token_for is not None:
            try:
                token = self.token_for(spec)
                if token:
                    spec.metadata["role_token"] = token
            except Exception as exc:
                events.append(self.target, "ROLE_TOKEN_FAILED", {
                    "role": spec.role, "slot": spec.slot,
                    "generation": spec.generation, "error": str(exc),
                }, actor="supervisor")
        try:
            spawned = self.host.spawn(spec)
        except Exception as exc:
            events.append(self.target, "AGENT_SPAWN_FAILED",
                          {"role": spec.role, "slot": spec.slot,
                           "generation": spec.generation, "error": str(exc)},
                          actor="supervisor")
            return {"action": "spawn_failed", "error": str(exc),
                    "spec": spec.to_dict()}
        rec = registry.register(
            self.target, spec.agent_id, spec.role, slot=spec.slot,
            session=spec.session, pid=int(spawned.get("pid") or 0),
            ttl=self.ttl, parent=spec.parent, generation=spec.generation,
        )
        events.append(self.target, "AGENT_SPAWNED", {
            "agent": rec, "host": spawned,
        }, actor="supervisor")
        return {"action": "spawn", "agent": rec, "host": spawned}

    def ensure_workers(self, count: Optional[int] = None) -> List[Dict[str, Any]]:
        n = self.workers if count is None else max(1, int(count))
        out = []
        for i in range(1, n + 1):
            out.append(self.ensure("Worker-%d" % i, "Worker-%d" % i))
        return out

    def handle_tick(self, tick: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        tick = tick or {}
        actions = tick.get("actions") or []
        out = []
        for action in actions:
            if not isinstance(action, dict):
                continue
            typ = str(action.get("type") or "")
            if typ == "WAKE_PLANNER":
                out.append({"type": typ, **self.ensure("Planner", "Planner")})
            elif typ == "WAKE_WORKER":
                out.append({"type": typ, "workers": self.ensure_workers()})
            elif typ == "ROTATE_VERIFIER":
                out.append({"type": typ,
                            **self.ensure("Verifier", "Verifier")})
            elif typ == "REPORT_TO_USER":
                reason = str(action.get("reason") or "")
                if self.report_fn is not None:
                    try:
                        reported = self.report_fn(reason, reason=reason)
                        out.append({"type": typ, "report": reported})
                    except Exception as exc:
                        rec = events.append(self.target, "TICK_FAILED", {
                            "error": "report_fn: %s" % exc}, actor="supervisor")
                        out.append({"type": typ, "error": str(exc), "event": rec})
                else:
                    rec = events.append(self.target, "REPORT_TO_USER",
                                        {"reason": reason}, actor="supervisor")
                    out.append({"type": typ, "event": rec})
            else:
                rec = events.append(self.target, "TICK_ACTION_UNKNOWN",
                                    {"action": action}, actor="supervisor")
                out.append({"type": typ, "event": rec, "unknown": True})
        return out

    def check_heartbeats(self) -> Dict[str, Any]:
        dead = []
        replacements = []
        for rec in registry.expired(self.target):
            agent_id = str(rec.get("agent_id") or "")
            try:
                registry.mark_dead(self.target, agent_id, "heartbeat_expired")
                self.host.stop(agent_id)
                events.append(self.target, "AGENT_DEAD", {
                    "agent": rec, "reason": "heartbeat_expired",
                }, actor="supervisor")
                dead.append(rec)
            except Exception as exc:
                events.append(self.target, "AGENT_DEAD_FAILED", {
                    "agent": rec, "error": str(exc),
                }, actor="supervisor")
                continue
            if self.auto_replace:
                role = str(rec.get("role") or "")
                slot = str(rec.get("slot") or role)
                if slot:
                    replacements.append(self.ensure(role, slot))
        return {"dead": dead, "replacements": replacements}

    def step(self, tick: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        tick_error = ""
        if tick is None and self.tick_fn is not None:
            try:
                tick = self.tick_fn()
            except Exception as exc:
                tick_error = str(exc)
                events.append(self.target, "TICK_FAILED", {"error": tick_error},
                              actor="supervisor")
                tick = {}
        actions = self.handle_tick(tick)
        health = self.check_heartbeats()
        return {
            "schema": "sidecar-step/v1",
            "ok": not bool(tick_error),
            "target": self.target,
            "tick_error": tick_error,
            "tick_status": (tick or {}).get("status") or "",
            "actions": actions,
            "health": health,
            "agents": self.status(),
        }

    def run(self, iterations: Optional[int] = None, interval: float = 5.0,
            stop_event: Optional[Any] = None) -> List[Dict[str, Any]]:
        out = []
        count = 0
        while iterations is None or count < int(iterations):
            if stop_event is not None and getattr(stop_event, "is_set", lambda: False)():
                break
            out.append(self.step())
            count += 1
            if iterations is not None and count >= int(iterations):
                break
            time.sleep(max(0.05, float(interval or 5.0)))
        return out

    def status(self) -> Dict[str, Any]:
        rows = registry.rows(self.target)
        alive = registry.alive(self.target)
        expired = registry.expired(self.target)
        return {
            "schema": "sidecar-status/v1",
            "ok": True,
            "target": self.target,
            "workers": self.workers,
            "total": len(rows),
            "alive": len(alive),
            "expired": len(expired),
            "agents": rows,
        }

    def stop_all(self, reason: str = "supervisor_stop") -> Dict[str, Any]:
        stopped = []
        for rec in registry.alive(self.target):
            agent_id = str(rec.get("agent_id") or "")
            try:
                self.host.stop(agent_id)
                registry.mark_dead(self.target, agent_id, reason)
                events.append(self.target, "AGENT_STOPPED", {
                    "agent": rec, "reason": reason,
                }, actor="supervisor")
                stopped.append(agent_id)
            except Exception:
                continue
        events.append(self.target, "SUPERVISOR_STOPPED", {
            "reason": reason, "stopped": stopped,
        }, actor="supervisor")
        return {"ok": True, "stopped": stopped, "reason": reason}
