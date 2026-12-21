#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""human.py —— 统一的“人”判定（v7.1）。

三处旧口径（子串/词边界/engagement 列表）统一到这里：
- 词边界拒绝 ai / agent / doubao / bot / assistant / model，避免 "Cai" 被误伤；
- 若 scope.json 配置了 human_names，则必须精确匹配预登记人名；
- 空名字一律不是人。
"""
import json
import re
from pathlib import Path

import target_paths

# 用 ASCII 字母边界而不是 \b：中文紧邻 "AI助手" 也应命中。
_AI_RE = re.compile(r"(?i)(?<![a-z])(ai|agent|doubao|bot|assistant|model)(?![a-z])")
_AI_CN_RE = re.compile(r"(智能体|机器人|豆包|模型|助手)")
_RESERVED = {"operator", "admin", "root", "system", "unknown", "n/a",
             "user", "human", "owner", "tester"}


def _scope(target=None, scope=None):
    if isinstance(scope, dict):
        return scope
    if target is None:
        return {}
    try:
        return json.loads(target_paths.scope_path(Path(target)).read_text(encoding="utf-8"))
    except Exception:
        return {}


def is_human(name, target=None, scope=None):
    n = str(name or "").strip()
    if (not n or n.lower() in _RESERVED or _AI_RE.search(n)
            or _AI_CN_RE.search(n)):
        return False
    data = _scope(target=target, scope=scope)
    names = data.get("human_names") if isinstance(data, dict) else None
    if names:
        allowed = {str(x).strip() for x in names if str(x).strip()}
        if allowed and n not in allowed:
            return False
    return True


def require_human(name, target=None, scope=None, field="by"):
    if not is_human(name, target=target, scope=scope):
        raise ValueError("%s 必须是预登记的人名（不能是 AI/agent/bot，且需在 scope.human_names 内）" % field)
    return str(name).strip()
