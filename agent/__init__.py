#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent —— 通用 AI 编排层：上下文构建 + 候选选择 + Action proposal。

这层不执行请求，只把“事实/候选/约束”变成可审计的 Proposal；
执行仍由 core.Executor + adapters 完成。
"""
from .context import build, render  # noqa: F401
from .planner import Planner, RulePlanner, LLMPlanner, Proposal  # noqa: F401
from .host import OpenAICompatibleHost  # noqa: F401
from .strategist import HeuristicStrategist, LLMStrategist  # noqa: F401
