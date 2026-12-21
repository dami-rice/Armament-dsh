# -*- coding: utf-8 -*-
"""Leader 桥（headless 版）。

真实平台（豆包 / WorkBuddy）的私信/会话 API 不在这里硬编码；
sidecar 只约定两个文件：

- `.sidecar/leader-inbox.jsonl`：sidecar -> 人，JSON 行，含 text/reason/ts；
- `.sidecar/leader-outbox.jsonl`：人 -> sidecar，JSON 行，含 text；
- `.sidecar/leader-outbox.cursor`：已消费到的字符偏移。

平台适配器只要把用户消息追加到 outbox、把 inbox 推给用户即可。
本类只做文件协议，不假设豆包/WorkBuddy 的私信 API。
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List

from . import events


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())


class LeaderBridge:
    name = "base"

    def report(self, text: str, reason: str = "", **extra: Any) -> Dict[str, Any]:
        raise NotImplementedError

    def directives(self, consume: bool = True) -> List[Dict[str, Any]]:
        raise NotImplementedError


class FileLeaderBridge(LeaderBridge):
    name = "file"

    def __init__(self, target: str):
        self.target = str(Path(target).resolve())
        base = Path(self.target) / ".sidecar"
        self.inbox = base / "leader-inbox.jsonl"
        self.outbox = base / "leader-outbox.jsonl"
        self.cursor = base / "leader-outbox.cursor"

    def report(self, text: str, reason: str = "", **extra: Any) -> Dict[str, Any]:
        rec = {"ts": _now(), "text": str(text or ""), "reason": str(reason or "")}
        rec.update(extra or {})
        self.inbox.parent.mkdir(parents=True, exist_ok=True)
        with open(self.inbox, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        try:
            events.append(self.target, "REPORT_TO_USER", rec, actor="leader-bridge")
        except Exception:
            pass
        return {"ok": True, "path": str(self.inbox), "record": rec}

    def directives(self, consume: bool = True) -> List[Dict[str, Any]]:
        if not self.outbox.exists():
            return []
        try:
            offset = int(self.cursor.read_text(encoding="utf-8").strip() or 0)
        except Exception:
            offset = 0
        data = self.outbox.read_text(encoding="utf-8", errors="ignore")
        if offset < 0 or offset > len(data):
            offset = 0
        chunk = data[offset:]
        out = []
        last_nl = chunk.rfind("\n")
        if last_nl < 0:
            return out
        consumed = chunk[:last_nl + 1]
        for line in consumed.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if isinstance(rec, str):
                rec = {"text": rec}
            if isinstance(rec, dict) and str(rec.get("text") or "").strip():
                out.append(rec)
        if consume:
            self.cursor.parent.mkdir(parents=True, exist_ok=True)
            self.cursor.write_text(str(offset + len(consumed)),
                                   encoding="utf-8")
        return out


class LeaderRelay:
    """把 outbox 里的用户话转成 Planner 的 directive 消息。"""

    def __init__(self, target: str, bridge: LeaderBridge,
                 client, agent: str = "leader"):
        self.target = str(Path(target).resolve())
        self.bridge = bridge
        self.client = client
        self.agent = str(agent or "leader")

    def poll(self, limit: int = 20) -> Dict[str, Any]:
        sent = []
        for rec in self.bridge.directives(consume=True)[:max(1, int(limit))]:
            text = str(rec.get("text") or "").strip()
            if not text:
                continue
            try:
                result = self.client.execute(self.agent, self.agent, {
                    "tool": "msg_directive",
                    "args": {"text": text, "ref": rec.get("ref") or ""},
                })
                sent.append({"text": text, "result": result})
            except Exception as exc:
                sent.append({"text": text, "error": str(exc)})
        return {"ok": True, "sent": sent, "count": len(sent)}
