# -*- coding: utf-8 -*-
"""角色与框架之间的薄客户端。

Phase 2 先用 in-process body_api，保证 FakeLLM 能在无网络、无模型的情况下
把「Planner 派单 -> Worker 抢单 -> Worker 终态 -> 事件」跑通。
Phase 3 再把这里换成带 role token 的 body.py 子进程客户端，执行层不变。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional

import body_api
import graph
import goals
import msg

from . import events


def _brief_intent(node: Dict[str, Any]) -> Dict[str, Any]:
    payload = dict(node.get("payload") or {})
    return {
        "id": node.get("id"),
        "state": node.get("state"),
        "owner": node.get("owner") or "",
        "priority": int(node.get("priority") or 0),
        "summary": payload.get("summary") or "",
        "test_class": payload.get("test_class") or "",
        "quota_probes": int(payload.get("quota_probes") or 0),
        "parent_ids": list(node.get("parent_ids") or []),
        "created_at": node.get("created_at") or "",
        "updated_at": node.get("updated_at") or "",
        "payload": payload,
    }


class BodyClient:
    def __init__(self, target: str):
        self.target = str(Path(target).resolve())

    def context(self, role: str, agent: str, since: int = 0) -> Dict[str, Any]:
        nodes = graph.load(self.target)
        intents = [n for n in nodes.values() if n.get("kind") == "intent"]
        open_intents = [_brief_intent(n) for n in intents
                        if n.get("state") == "open"]
        running = [_brief_intent(n) for n in intents
                   if n.get("state") == "running"
                   and str(n.get("owner") or "") == str(agent or "")]
        terminal = [_brief_intent(n) for n in intents
                    if n.get("state") in ("done", "blocked", "exhausted", "stopped")]
        open_intents.sort(key=lambda x: (-int(x.get("priority") or 0),
                                         x.get("created_at") or "", x.get("id") or ""))
        terminal.sort(key=lambda x: x.get("updated_at") or "", reverse=True)
        inbox = msg.read(self.target, agent, limit=30, peek=True)
        event_page = events.read(self.target, since=since, limit=100)
        return {
            "target": self.target,
            "role": role,
            "agent": agent,
            "open_intents": open_intents,
            "my_running_intents": running,
            "terminal_intents": terminal[:10],
            "intent_total": len(intents),
            "inbox": inbox.get("messages") or [],
            "events": event_page,
            "goals": goals.load(self.target).get("goals") or [],
        }

    def execute(self, role: str, agent: str, action: Dict[str, Any]) -> Dict[str, Any]:
        tool = str((action or {}).get("tool") or "").strip()
        args = dict((action or {}).get("args") or {})
        if not tool:
            raise ValueError("action 缺少 tool")
        if tool == "wait":
            return {"ok": True, "tool": tool, "waited": True}
        if tool == "intent_dispatch":
            args.setdefault("origin", "planner")
            args.setdefault("source", "planner")
            return {"ok": True, "tool": tool,
                    "result": body_api.intent_dispatch(self.target, **args)}
        if tool == "intent_claim":
            args["agent"] = agent
            return {"ok": True, "tool": tool,
                    "result": body_api.intent_claim(self.target, **args)}
        if tool == "intent_finish":
            args["agent"] = agent
            return {"ok": True, "tool": tool,
                    "result": body_api.intent_finish(self.target, **args)}
        if tool == "verify":
            args.setdefault("by", agent)
            return {"ok": True, "tool": tool,
                    "result": body_api.verify_finding(self.target, **args)}
        if tool == "msg_send":
            args.setdefault("sender", agent)
            return {"ok": True, "tool": tool,
                    "result": msg.send(self.target, **args)}
        raise ValueError("角色 %s 没有实现工具: %s" % (role, tool))

    def event_for(self, role: str, agent: str, action: Dict[str, Any],
                  result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """把关键工具结果映射成 sidecar 事件。"""
        if not result.get("ok", True):
            return None
        tool = str((action or {}).get("tool") or "")
        payload = result.get("result") or {}
        if tool == "intent_dispatch":
            node = payload.get("node") or {}
            return {"type": "INTENT_DISPATCHED",
                    "payload": {"intent_id": node.get("id"),
                                "summary": (node.get("payload") or {}).get("summary") or "",
                                "agent": agent}}
        if tool == "intent_claim":
            node = payload.get("node") or {}
            return {"type": "INTENT_CLAIMED",
                    "payload": {"intent_id": node.get("id"),
                                "owner": node.get("owner") or agent}}
        if tool == "intent_finish":
            node = payload.get("node") or {}
            pl = node.get("payload") or {}
            return {"type": "INTENT_TERMINAL",
                    "payload": {"intent_id": node.get("id"),
                                "state": node.get("state"),
                                "verdict": pl.get("verdict") or "",
                                "tried": pl.get("tried") or [],
                                "blocked_by": pl.get("blocked_by") or "",
                                "agent": agent}}
        if tool == "verify":
            node = payload.get("node") or payload
            return {"type": "FIND_VERIFIED",
                    "payload": {"finding_id": node.get("id") or "",
                                "result": node.get("verification") or {},
                                "agent": agent}}
        return None


def context_json(context: Dict[str, Any]) -> str:
    return json.dumps(context, ensure_ascii=False, sort_keys=True)
