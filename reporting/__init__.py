#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""reporting —— 可插拔报告插件。

generic-json / generic-markdown 是框架自带；edusrc 只是其中一个平台插件，
core/agent/frontier 不引用任何平台定级口径。
"""
from .base import Reporter, collect, coverage, split  # noqa: F401
from .generic import (JsonReporter, MarkdownReporter, FullReporter,  # noqa: F401
                      SummaryReporter)
from .edusrc import EdusrcReporter  # noqa: F401

REPORTERS = {
    "generic-json": JsonReporter,
    "generic-markdown": MarkdownReporter,
    "json": JsonReporter,
    "markdown": MarkdownReporter,
    "generic-full": FullReporter,
    "generic-summary": SummaryReporter,
    "edusrc": EdusrcReporter,
}


def get_reporter(name=None):
    name = (name or "generic-json").lower()
    if name not in REPORTERS:
        raise KeyError("未知 reporting 插件: %s（可用: %s）"
                       % (name, ", ".join(sorted(REPORTERS))))
    return REPORTERS[name]()
