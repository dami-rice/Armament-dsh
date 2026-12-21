#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""adapters.base —— 协议适配器接口。

Adapter 只做“把 Action 变成 Observation”，不判断漏洞，不改状态。
target-specific 逻辑必须留在这里，不回流 core。
"""


class Adapter:
    name = "base"

    def supports(self, action):
        return False

    def execute(self, action, target, decision, policy):
        raise NotImplementedError
