# -*- coding: utf-8 -*-
"""模型后端。

Phase 2 先提供：
- FakeBackend：无模型、无网络，验证角色循环和状态机；
- OpenAICompatBackend：任何 OpenAI-compatible /chat/completions 服务。

后端只负责“决定下一个工具调用”，不直接执行；执行仍由 BodyClient 完成。
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

from . import tools

PROMPT_DIR = Path(__file__).resolve().parent / "prompts"


def load_prompt(role: str) -> str:
    base = ""
    try:
        base = (PROMPT_DIR / "base.md").read_text(encoding="utf-8")
    except Exception:
        pass
    base_role = tools.base_role(role)
    name = {"Planner": "planner.md", "Worker": "worker.md",
            "Verifier": "verifier.md"}.get(base_role)
    if not name:
        return base
    try:
        extra = (PROMPT_DIR / name).read_text(encoding="utf-8")
    except Exception:
        extra = ""
    return (base + "\n\n" + extra).strip()


class Backend:
    def decide(self, role: str, context: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError


class FakeBackend(Backend):
    """确定性后端：只适合单测 / dry-run，不产生真实结论。"""

    def decide(self, role: str, context: Dict[str, Any]) -> Dict[str, Any]:
        base = tools.base_role(role)
        if base == "Planner":
            if context.get("open_intents"):
                return {"tool": "wait", "args": {},
                        "reason": "已有 open intent，等 Worker 抢单"}
            if int(context.get("intent_total") or 0) > 0:
                return {"tool": "wait", "args": {},
                        "reason": "FakeLLM 只派一条冷启动 intent，避免刷单"}
            return {
                "tool": "intent_dispatch",
                "args": {
                    "summary": "FakeLLM 冷启动：只读确认根路径可达性",
                    "cold_start": True,
                    "budget": 1,
                    "dedupe_key": "sidecar-fake-cold-start",
                    "test_class": "sidecar-fake",
                },
                "reason": "没有 intent，派一条最小只读 intent",
            }
        if base == "Worker":
            running = context.get("my_running_intents") or []
            if running:
                node = running[0]
                return {
                    "tool": "intent_finish",
                    "args": {
                        "intent_id": node.get("id"),
                        "state": "exhausted",
                        "reason": "FakeLLM 无真实发包，按 exhausted 收口",
                        "tried": ["fake-a", "fake-b"],
                    },
                    "reason": "FakeLLM 只验证循环，不伪造证据",
                }
            open_intents = context.get("open_intents") or []
            if open_intents:
                return {
                    "tool": "intent_claim",
                    "args": {"intent_id": open_intents[0].get("id"), "ttl": 300},
                    "reason": "抢一条 open intent",
                }
            return {"tool": "wait", "args": {}, "reason": "没有可领的 intent"}
        if base == "Verifier":
            return {"tool": "wait", "args": {}, "reason": "FakeLLM 不执行真实验证"}
        return {"tool": "wait", "args": {}, "reason": "无动作"}


class OpenAICompatBackend(Backend):
    def __init__(self, model: Optional[str] = None, api_key: Optional[str] = None,
                 base_url: Optional[str] = None, timeout: int = 60):
        self.model = model or os.environ.get("OPENAI_MODEL") or "gpt-4o-mini"
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY") or ""
        self.base_url = (base_url or os.environ.get("OPENAI_BASE_URL")
                         or "https://api.openai.com/v1").rstrip("/")
        self.timeout = max(5, int(timeout or 60))
        if not self.api_key:
            raise ValueError("OpenAICompatBackend 需要 OPENAI_API_KEY")

    def _system(self, role: str) -> str:
        tool_lines = []
        for name in tools.tools_for(role):
            tool_lines.append("- %s: %s" % (name, tools.TOOL_DESCRIPTIONS.get(name, "")))
        return (load_prompt(role) + "\n\n## 当前角色工具\n"
                + "\n".join(tool_lines) + "\n\n"
                + "只返回一个 JSON 对象，形如 {\"tool\":\"...\",\"args\":{},\"reason\":\"...\"}。")

    def decide(self, role: str, context: Dict[str, Any]) -> Dict[str, Any]:
        payload = {
            "model": self.model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": self._system(role)},
                {"role": "user", "content": json.dumps(context, ensure_ascii=False)},
            ],
        }
        req = urllib.request.Request(
            self.base_url + "/chat/completions",
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer " + self.api_key},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="ignore")[:1000]
            raise RuntimeError("LLM HTTP %s: %s" % (exc.code, body)) from exc
        data = json.loads(raw)
        text = ((data.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
        return self._parse_action(text)

    @staticmethod
    def _parse_action(text: str) -> Dict[str, Any]:
        raw = str(text or "").strip()
        if raw.startswith("```"):
            raw = raw.strip("`")
            if raw.lower().startswith("json"):
                raw = raw[4:].strip()
        start = raw.find("{")
        end = raw.rfind("}")
        if start < 0 or end <= start:
            raise ValueError("LLM 没有返回 JSON 对象: %s" % raw[:300])
        action = json.loads(raw[start:end + 1])
        if not isinstance(action, dict) or not action.get("tool"):
            raise ValueError("LLM action 缺少 tool: %s" % raw[:300])
        action.setdefault("args", {})
        if not isinstance(action.get("args"), dict):
            raise ValueError("LLM action.args 必须是对象")
        return action
