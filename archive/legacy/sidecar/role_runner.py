# -*- coding: utf-8 -*-
"""角色循环（Phase 3：可跑线程，也可由 role_main 跑进程）。

每个 RoleRunner 是一个独立循环、独立上下文、独立事件游标。
它只做：
  heartbeat -> build context -> backend.decide -> tool check -> execute -> emit event

不直接发 HTTP；所有动作经 BodyClient（Phase 3 换成带 token 的 body CLI）。
"""
from __future__ import annotations

import time
from typing import Any, Dict, Optional

from . import events, registry, tools
from .client import BodyClient
from .llm import Backend


class RoleToolForbidden(ValueError):
    pass


class RoleRunner:
    def __init__(self, target: str, role: str, agent_id: str,
                 backend: Backend, client: Optional[BodyClient] = None,
                 ttl: int = 60, interval: float = 0.2):
        self.target = target
        self.role = str(role or "")
        self.agent_id = str(agent_id or "")
        self.backend = backend
        self.client = client or BodyClient(target)
        self.ttl = max(1, int(ttl or 60))
        self.interval = max(0.05, float(interval or 0.2))
        self.event_since = 0
        self.steps = 0
        self.errors = 0
        self.last_error = ""

    def heartbeat(self) -> None:
        try:
            registry.heartbeat(self.target, self.agent_id, ttl=self.ttl)
        except Exception:
            # 进程可能比 supervisor 先启动；自登记一次，后续由 supervisor 接管。
            registry.register(self.target, self.agent_id, self.role,
                              slot=self.role, session="role-runner",
                              ttl=self.ttl, parent="sidecar")

    def step(self) -> Dict[str, Any]:
        self.heartbeat()
        context = self.client.context(self.role, self.agent_id, since=self.event_since)
        context["tools"] = list(tools.tools_for(self.role))
        action = self.backend.decide(self.role, context)
        tool = str((action or {}).get("tool") or "").strip()
        if not tool:
            raise ValueError("backend 返回缺少 tool: %s" % action)
        if tool not in ("wait", "stop") and not tools.is_allowed(self.role, tool):
            raise RoleToolForbidden(
                "角色 %s 不允许工具 %s；允许: %s"
                % (self.role, tool, ",".join(tools.tools_for(self.role))))
        result = self.client.execute(self.role, self.agent_id, action)
        event = self.client.event_for(self.role, self.agent_id, action, result)
        if event:
            events.append(self.target, event["type"], event.get("payload") or {},
                          actor=self.agent_id)
        self.event_since = int((context.get("events") or {}).get("next_since") or 0)
        self.steps += 1
        return {
            "schema": "sidecar-role-step/v1",
            "ok": True,
            "role": self.role,
            "agent": self.agent_id,
            "tool": tool,
            "action": action,
            "result": result,
            "event": event,
            "steps": self.steps,
        }

    def run(self, stop_event: Optional[Any] = None, iterations: Optional[int] = None,
            interval: Optional[float] = None) -> Dict[str, Any]:
        count = 0
        pause = self.interval if interval is None else max(0.05, float(interval))
        while iterations is None or count < int(iterations):
            if stop_event is not None and getattr(stop_event, "is_set", lambda: False)():
                break
            try:
                self.step()
            except Exception as exc:
                self.errors += 1
                self.last_error = str(exc)
                events.append(self.target, "ROLE_ERROR", {
                    "role": self.role, "agent": self.agent_id,
                    "error": str(exc),
                }, actor=self.agent_id)
            count += 1
            if iterations is not None and count >= int(iterations):
                break
            time.sleep(pause)
        return {
            "schema": "sidecar-role-run/v1",
            "ok": self.errors == 0,
            "role": self.role,
            "agent": self.agent_id,
            "steps": self.steps,
            "errors": self.errors,
            "last_error": self.last_error,
        }

    def status(self) -> Dict[str, Any]:
        return {
            "role": self.role,
            "agent": self.agent_id,
            "steps": self.steps,
            "errors": self.errors,
            "last_error": self.last_error,
            "event_since": self.event_since,
        }
