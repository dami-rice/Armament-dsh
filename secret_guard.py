#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""secret_guard.py —— v8.4.6：框架内部日志/消息/checkpoint 的角色 token 兜底脱敏。

角色 token（rt_...）只能存在于子代理环境变量 BODY_ROLE_TOKEN 中；不得进入
events / messages / role-checkpoints / audit / 任务进度摘要。平台任务进度由宿主
维护，框架无法改写，因此另在提示词里要求“不把 token 写进进度/总结”。
"""
import re

_ROLE_TOKEN_RE = re.compile(r"rt_[A-Za-z0-9_-]{12,}")
_ROLE_TOKEN_FLAG_RE = re.compile(r"(--role-token\s+)(rt_[A-Za-z0-9_-]+)")
_MASK = "rt_[REDACTED]"


def redact_tokens(text):
    s = str(text or "")
    s = _ROLE_TOKEN_FLAG_RE.sub(lambda m: m.group(1) + _MASK, s)
    return _ROLE_TOKEN_RE.sub(_MASK, s)


def redact_obj(obj):
    if isinstance(obj, str):
        return redact_tokens(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(x) for x in obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    return obj