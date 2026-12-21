#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent.decision_planner —— 决策层可替换接口（v4.0）

GOAL.md 第 1 条：同一份 state.db，RuleDecisionPlanner 和 LLMDecisionPlanner
都能产出通过 validate_decision 的决策。

与 agent/planner.py 的分工：
- agent/planner.py：从 candidates 里"选一个"，返回 Proposal（单条）；
- 本模块：产出 brain-decision/v1 的 decisions 数组（一批）。

约束：
- propose() 只读 target 目录事实（gap 事实 / evidence / 账本），
  不发包、不执行、不写 state.db；
- 决策是否被执行，仍由 run_loop 的 --approve 和 core.Policy 决定。
"""
import hashlib
import json
import os
import re
import sys
from pathlib import Path

_ROOT_HINT = Path(__file__).resolve().parents[1]
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT  # noqa: E402

from agent import prompt as prompt_mod  # noqa: E402

DECISION_SCHEMA = "brain-decision/v1"
REQUIRED_FIELDS = (
    "candidate_id", "claim", "gap_type", "decision_basis", "action",
    "expected_signal", "risk", "confidence",
)
JUDGEABLE_RE = re.compile(
    r"(status=|body_contains=|body_not_contains=|header_exists=|content-type|"
    r"same_as_root|application/json|[23]0[0-9]|40[0-9])", re.I)


def metrics(decisions, ctx=None):
    ctx = ctx or {}
    total = len(decisions or [])
    schema_ok = [d for d in (decisions or []) if not any(
        k not in d for k in REQUIRED_FIELDS) and isinstance(d.get("action"), dict)
        and d.get("decision_basis")]
    expected_ok = [d for d in (decisions or [])
                   if JUDGEABLE_RE.search(str(d.get("expected_signal") or ""))]
    primary = (ctx.get("primary")
               or ((ctx.get("gaps") or [{}])[0].get("gap_type") if ctx.get("gaps") else ""))
    gap_ok = [d for d in (decisions or []) if d.get("gap_type") == primary]
    return {
        "propose_schema_rate": round(len(schema_ok) / total, 4) if total else 0.0,
        "expected_signal_judgeable_rate": round(len(expected_ok) / total, 4) if total else 0.0,
        "gap_follow_rate": round(len(gap_ok) / total, 4) if total else 0.0,
        "total": total,
        "schema_ok": len(schema_ok),
        "expected_ok": len(expected_ok),
        "gap_ok": len(gap_ok),
        "primary_gap": primary,
    }


def validate_decisions(decisions):
    errors = []
    if not isinstance(decisions, list) or not decisions:
        return ["decisions 必须是非空数组"]
    for i, d in enumerate(decisions):
        if not isinstance(d, dict):
            errors.append("decisions[%d] 必须是对象" % i)
            continue
        for key in REQUIRED_FIELDS:
            if key not in d:
                errors.append("decisions[%d] 缺 %s" % (i, key))
        if not isinstance(d.get("action"), dict):
            errors.append("decisions[%d] action 必须是对象" % i)
        if not isinstance(d.get("decision_basis"), list) or not d.get("decision_basis"):
            errors.append("decisions[%d] decision_basis 必须是非空数组" % i)
    return errors


def _input(target):
    """固定输入块；lazy import：brain_prompt 只在函数内调本模块，不成环。"""
    import brain_prompt
    return brain_prompt.build_input(target)


def _ctx(target):
    import gap_engine
    return gap_engine.infer_gaps(target)


def _doc(target, planner_name, decisions, ctx, note, status="ok", error=""):
    target = Path(target)
    input_data = _input(target)
    return {
        "schema": DECISION_SCHEMA,
        "target": str(target),
        "planner": planner_name,
        "mode": "propose",
        "engine": planner_name,
        "engine_note": note,
        "status": status,
        "ok": status == "ok",
        "error": error,
        "input_hash": hashlib.sha256(
            json.dumps(input_data, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()[:16],
        "decisions": decisions,
        "metrics": metrics(decisions, ctx),
    }


def _no_key(target, planner_name):
    return {
        "schema": DECISION_SCHEMA,
        "target": str(target),
        "planner": planner_name,
        "mode": "propose",
        "engine": planner_name,
        "status": "no_key",
        "ok": False,
        "error": "no_key",
        "message": "未配置 AIPENTEST_LLM_KEY；不生成假 decisions",
        "decisions": [],
        "metrics": metrics([], {}),
    }


def _not_implemented(target, planner_name):
    return {
        "schema": DECISION_SCHEMA,
        "target": str(target),
        "planner": planner_name,
        "mode": "propose",
        "engine": planner_name,
        "status": "not_implemented",
        "ok": False,
        "error": "not_implemented",
        "message": "LLM 接口已留位，但本版不调用 provider；不伪造决策",
        "decisions": [],
        "metrics": metrics([], {}),
    }


class DecisionPlanner:
    """决策生成器接口：给定 target 目录，产出 brain-decision/v1 文档。"""

    name = "base"

    def propose(self, target):
        raise NotImplementedError


class RuleDecisionPlanner(DecisionPlanner):
    """确定性规则：调 gap_engine 的 facts 归纳 + 候选生成，行为与 v3.9 一致。"""

    name = "rule"

    def propose(self, target):
        import gap_engine
        decisions, ctx = gap_engine.decisions_from_gaps(target)
        return _doc(target, self.name, decisions, ctx,
                    "确定性规则：gap_engine 事实归纳 + 候选生成（不发包）")


class LLMDecisionPlanner(DecisionPlanner):
    """模型决策：读固定输入块，调模型出 decisions；结构不合法降级到 rule。

    call 的签名：call(prompt: str) -> str(JSON) 或 dict。
    返回格式：{"decisions": [ ...REQUIRED_FIELDS... ]}
    """

    name = "llm"

    def __init__(self, call=None, fallback=None):
        self.call = call
        self.fallback = fallback or RuleDecisionPlanner()

    def propose(self, target):
        if self.call is None:
            if not str(os.environ.get("AIPENTEST_LLM_KEY") or "").strip():
                return _no_key(target, self.name)
            return _not_implemented(target, self.name)
        try:
            input_data = _input(target)
            raw = self.call(self._prompt(input_data))
            data = raw if isinstance(raw, dict) else json.loads(raw)
            decisions = data.get("decisions")
            if not isinstance(decisions, list) or not decisions:
                raise ValueError("模型没有返回非空 decisions 数组")
            errs = validate_decisions(decisions)
            if errs:
                raise ValueError("模型 decisions 结构不合法: %s" % "; ".join(errs[:3]))
            return _doc(target, self.name, decisions, _ctx(target),
                        "模型决策：LLMDecisionPlanner")
        except Exception as e:
            p = self.fallback.propose(target)
            p["engine"] = "rule-fallback"
            p["engine_error"] = "LLMDecisionPlanner 不可用: %s: %s" % (type(e).__name__, e)
            return p

    @staticmethod
    def _prompt(input_data):
        return (
            "你是授权渗透测试的决策 agent。只根据下面的输入块，产出 brain-decision/v1 "
            "的 decisions 数组。每个 decision 必须含：" + ", ".join(REQUIRED_FIELDS) + "。\n"
            "约束：不得越出 scope.hosts；写操作/上传/删除/状态变更受 scope/constraints/预算/速率约束；"
            "不得输出 shell 命令；不得编造证据，decision_basis 只能引用输入块里真实存在的文件或事实。\n"
            "只输出 JSON：{\"decisions\":[...]}。\n"
            + json.dumps(input_data, ensure_ascii=False, sort_keys=True)
            + "\n\n" + prompt_mod.OPSEC_BLOCK.strip()
        )
