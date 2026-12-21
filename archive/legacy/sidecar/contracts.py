# -*- coding: utf-8 -*-
"""Sidecar 基础数据契约。

这里只放跨模块共享的轻量结构，不引入第三方依赖，也不碰 body/probe 的执行逻辑。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict


@dataclass
class AgentSpec:
    """一个待创建的角色实例。"""

    agent_id: str
    role: str
    slot: str
    session: str
    generation: int = 1
    parent: str = "leader"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "role": self.role,
            "slot": self.slot,
            "session": self.session,
            "generation": int(self.generation),
            "parent": self.parent,
            "metadata": dict(self.metadata or {}),
        }


@dataclass
class AgentRecord:
    """注册表里的一个角色实例。"""

    agent_id: str
    role: str
    slot: str
    session: str
    generation: int
    status: str
    pid: int | None = None
    parent: str = ""
    started_at: str = ""
    last_seen: str = ""
    expires_at: float = 0.0
    dead_at: str = ""
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "role": self.role,
            "slot": self.slot,
            "session": self.session,
            "generation": int(self.generation),
            "status": self.status,
            "pid": self.pid,
            "parent": self.parent,
            "started_at": self.started_at,
            "last_seen": self.last_seen,
            "expires_at": float(self.expires_at or 0.0),
            "dead_at": self.dead_at,
            "reason": self.reason,
        }


@dataclass
class Event:
    """事件总线的一条记录。"""

    seq: int
    type: str
    actor: str = ""
    payload: Dict[str, Any] = field(default_factory=dict)
    ts: float = 0.0
    ts_iso: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": "sidecar-event/v1",
            "seq": int(self.seq),
            "ts": float(self.ts or 0.0),
            "ts_iso": self.ts_iso,
            "type": self.type,
            "actor": self.actor,
            "payload": dict(self.payload or {}),
        }
