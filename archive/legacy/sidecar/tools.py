# -*- coding: utf-8 -*-
"""按角色装配工具。

role_policy 是「调用时拒绝」，这里做「模型请求里根本看不到」。
两层叠加：
1. 工具装配：Worker 的 schema 里没有 intent dispatch；
2. role_policy：即使模型伪造调用，CLI 仍然拒绝。
"""
from __future__ import annotations

from typing import Dict, Tuple

import role_policy

# 工具名使用框架里的稳定命令名，后续 role_runner 再映射到 body/probe/agent_exec。
ROLE_TOOLS: Dict[str, Tuple[str, ...]] = {
    "Leader": (
        "msg_directive", "msg_stop", "status", "can_close", "report",
    ),
    "Planner": (
        "graph_show", "graph_neighbors", "candidates", "goals",
        "intent_dispatch", "msg_inbox", "msg_ack", "msg_send",
        "brief", "constraint_list",
    ),
    "Worker": (
        "intent_wait", "intent_claim", "intent_heartbeat", "intent_finish",
        "intent_release", "probe", "agent_exec", "gate", "scope_check",
        "record", "record_exchange", "msg_inbox", "msg_send", "brief",
    ),
    "Verifier": (
        "verify", "close_gap", "graph_show", "graph_neighbors",
        "msg_inbox", "msg_send", "can_close", "brief",
    ),
    "Body": (
        "status", "graph_show", "candidates", "intent_wait", "role_status",
    ),
}

TOOL_DESCRIPTIONS: Dict[str, str] = {
    "msg_directive": "把用户/Leader 的想法下发给 Planner",
    "msg_stop": "最高优先级停止所有角色",
    "status": "读 campaign/agent 状态摘要",
    "can_close": "只读判定当前能否收口",
    "report": "生成交付报告",
    "graph_show": "读探索图节点",
    "graph_neighbors": "读节点邻居与血缘",
    "candidates": "读当前候选/缺口",
    "goals": "读目标与状态",
    "intent_dispatch": "派一条可执行 intent（只 Planner）",
    "msg_inbox": "读本角色收件箱",
    "msg_ack": "Planner 对 directive 回执",
    "msg_send": "给其他角色发摘要消息",
    "brief": "读当前任务/意图的裁剪上下文",
    "constraint_list": "读任务约束",
    "intent_wait": "长轮询等待 open intent",
    "intent_claim": "CAS 抢一条 intent",
    "intent_heartbeat": "续 intent 租约",
    "intent_finish": "写 intent 终态",
    "intent_release": "主动释放 intent",
    "probe": "唯一 HTTP 发包出口",
    "agent_exec": "执行单条结构化 Action",
    "gate": "策略闸门预检",
    "scope_check": "scope 预检",
    "record": "写 find/finding/evidence",
    "record_exchange": "写请求/响应证据",
    "verify": "独立复核 finding（只 Verifier）",
    "close_gap": "用证据消解 gap（只 Verifier）",
    "role_status": "读角色收据状态",
}

# 明确不允许出现在请求里的高危工具；测试用它做负控。
FORBIDDEN_BY_ROLE: Dict[str, Tuple[str, ...]] = {
    "Planner": ("probe", "record", "record_exchange", "verify", "intent_claim",
                "intent_finish", "gate"),
    "Worker": ("intent_dispatch", "verify", "close_gap", "goal_close",
               "close_goal"),
    "Verifier": ("record", "record_exchange", "intent_dispatch", "probe",
                 "agent_exec", "gate"),
    "Leader": ("probe", "record", "intent_dispatch", "verify", "intent_claim"),
}


def base_role(role: str) -> str:
    return role_policy.base_role(role)


def tools_for(role: str) -> Tuple[str, ...]:
    """返回该角色可用的工具名；未知角色返回空元组。"""
    return tuple(ROLE_TOOLS.get(base_role(role), ()))


def is_allowed(role: str, tool: str) -> bool:
    return str(tool or "") in tools_for(role)


def assert_role_tools() -> None:
    """自检：不允许工具出现在对应角色的可装配列表里。"""
    for role, forbidden in FORBIDDEN_BY_ROLE.items():
        exposed = set(tools_for(role))
        bad = sorted(exposed.intersection(forbidden))
        if bad:
            raise AssertionError("%s 暴露了禁止工具: %s" % (role, ",".join(bad)))


def describe(role: str) -> Dict[str, object]:
    base = base_role(role)
    return {
        "role": role,
        "base_role": base,
        "tools": list(tools_for(role)),
        "descriptions": {t: TOOL_DESCRIPTIONS.get(t, "") for t in tools_for(role)},
    }
