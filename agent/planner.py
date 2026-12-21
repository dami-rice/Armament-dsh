#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent.planner —— 候选选择与 Action proposal 的通用接口。

两种实现：
- RulePlanner：确定性选择第一个可执行 probe-verify；source-review 由 strategist 转 local，gate 留给宿主。
- LLMPlanner：注入一个 call(prompt)->JSON 的模型函数，模型只负责“选哪个候选/
  为什么”，输出必须经过结构校验；不把模型文本直接当 shell 命令。

执行由 core.Executor 负责；planner 不发包、不改状态。
"""
import json
from dataclasses import dataclass
from typing import Any, Dict, Optional


ALLOWED_KINDS = {"http", "http_session", "probe", "local", "gate"}
FORBIDDEN_KEYS = {"cmd", "shell", "exec", "command", "bash", "session_class"}
PAYLOAD_TEMPLATES = {"jjs_cc4", "ysoserial_cc4"}


def _payload_command_allowed(kind, params):
    """只给 payload 合成模板放行 command 业务参数。

    `command` 在这里是 gadget 要执行的命令文本（ysoserial/jjs 的参数），
    不是本地 shell。它只允许 local + task=payload_synthesize + 白名单模板；
    合成仍不发包，发送另需 --allow-probe。其它任何 action 出现 command 一律拒绝。

    v7.5.0：`adapters/payload_synth.py` 随自动驾驶一起移除，当前没有执行
    payload_synthesize 的 adapter。本函数保留为**白名单约束**：将来若有插件
    重新实现该 task，command 字段也只能走这三个模板。
    """
    return (kind == "local"
            and params.get("task") == "payload_synthesize"
            and params.get("template") in PAYLOAD_TEMPLATES)


@dataclass
class Proposal:
    candidate_id: Optional[str]
    action: Optional[Dict[str, Any]]
    rationale: str = ""
    source: str = "rule"
    confidence: float = 0.0
    ok: bool = True
    error: str = ""
    expected_signal: str = ""
    pivot_reason: str = ""
    pivot_override_reason: str = ""
    new_candidates: Optional[list] = None

    def to_dict(self):
        return {
            "candidate_id": self.candidate_id,
            "action": self.action,
            "rationale": self.rationale,
            "source": self.source,
            "confidence": self.confidence,
            "ok": self.ok,
            "error": self.error,
            "expected_signal": self.expected_signal,
            "pivot_reason": self.pivot_reason,
            "pivot_override_reason": self.pivot_override_reason,
            "new_candidates": self.new_candidates or [],
        }


class Planner:
    name = "base"

    def propose(self, context):
        raise NotImplementedError


class RulePlanner(Planner):
    """无模型 fallback：只选队首"带 action 的可执行候选"，不猜。

    v4.1：除 probe-verify 外，profile 展开的通用 http/http_session/local 动作
    也属于可执行候选；source-review/gate/stop/blocked 仍然只交宿主复核。
    """

    name = "rule"
    EXECUTABLE_TYPES = ("probe-verify", "http", "http_session", "local")

    def propose(self, context):
        # 只处理队首：不能越过 source-review/gate 去挑后面的 probe。
        top = (context.get("candidates") or [{}])[0]
        action = top.get("action")
        kind = (action or {}).get("kind") if isinstance(action, dict) else None
        executable = (top.get("type") in self.EXECUTABLE_TYPES
                      and isinstance(action, dict) and kind not in ("gate",))
        if executable:
            return Proposal(
                candidate_id=top.get("id"),
                action=action,
                rationale=top.get("hypothesis", "") or "队首是可执行验证动作",
                source=self.name,
                confidence=0.55,
            )
        return Proposal(
            candidate_id=top.get("id"),
            action=None,
            rationale="队首不是可自动执行的候选；留给宿主复核",
            source=self.name,
            confidence=0.0,
        )


def _find_candidate(context, cid):
    for c in context.get("candidates") or []:
        if c.get("id") == cid:
            return c
    return None


def validate_action(action):
    """结构校验；具体 scope/预算/写授权仍由 core.Policy 负责。"""
    if not isinstance(action, dict):
        raise ValueError("action 必须是对象")
    kind = action.get("kind")
    if kind not in ALLOWED_KINDS:
        raise ValueError("不支持 action.kind=%r" % (kind,))
    params = action.get("params") or {}
    if not isinstance(params, dict):
        raise ValueError("action.params 必须是对象")
    for key in params:
        if str(key).lower() in FORBIDDEN_KEYS:
            if (str(key).lower() == "command"
                    and _payload_command_allowed(kind, params)):
                continue
            raise ValueError("action.params 不允许命令字段: %s" % key)
    if kind == "probe":
        argv = params.get("argv")
        if not isinstance(argv, list) or not argv:
            raise ValueError("probe action 必须提供 argv 数组")
    if kind in ("http", "http_session") and not params.get("url"):
        raise ValueError("%s action 必须提供 url" % kind)
    return {
        "kind": kind,
        "params": params,
        "budget": int(action.get("budget") or 0),
        "description": action.get("description", ""),
        "judge": action.get("judge")
                 or ("http" if kind in ("http", "http_session")
                     else "local" if kind == "local"
                     else "gate" if kind == "gate" else "verify"),
    }


class LLMPlanner(Planner):
    """模型 planner 适配器：模型只做选择/解释，输出必须结构校验。

    call 的签名：call(prompt: str) -> str（JSON 文本）或 dict。
    返回格式：
      {"candidate_id": "...", "action": {...}?, "rationale": "...",
       "confidence": 0.0-1.0}
    如果不给 action，就沿用候选自带的 action。
    """

    name = "llm"

    def __init__(self, call, fallback=None):
        self.call = call
        self.fallback = fallback or RulePlanner()

    def propose(self, context):
        prompt = self._prompt(context)
        try:
            raw = self.call(prompt)
            data = raw if isinstance(raw, dict) else json.loads(raw)
            cid = data.get("candidate_id")
            if not cid:
                raise ValueError("模型没有返回 candidate_id")
            cand = _find_candidate(context, cid)
            if not cand:
                raise ValueError("模型选择了不存在的候选: %s" % cid)
            action = data.get("action") or cand.get("action")
            if not action:
                return Proposal(
                    candidate_id=cid, action=None,
                    rationale=data.get("rationale", "模型选择该候选但没有 action"),
                    source=self.name, confidence=float(data.get("confidence") or 0.0),
                )
            action = validate_action(action)
            return Proposal(
                candidate_id=cid, action=action,
                rationale=str(data.get("rationale") or "")[:500],
                source=self.name,
                confidence=min(1.0, max(0.0, float(data.get("confidence") or 0.0))),
            )
        except Exception as e:
            p = self.fallback.propose(context)
            p.source = "llm-fallback"
            p.error = "LLM planner 不可用: %s" % e
            return p

    @staticmethod
    def _prompt(context):
        return (
            "你是授权渗透测试的 planner。只从 candidates 里选一个下一步；"
            "没有合适候选就返回 candidate_id=null。只输出 JSON："
            '{"candidate_id":"...","action":{...}?,"rationale":"...","confidence":0.0}。\n'
            "约束：不得越出 hosts；scope/constraints 允许的读、写、上传、删除、状态变更、PoC 与绕过变体均可提案（写操作受 constraints/预算/速率约束，无需等人工审批）；"
            "source-review/gate 默认不自动执行；不要输出 shell 命令。\n"
            + json.dumps(context, ensure_ascii=False)
        )
