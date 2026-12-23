# -*- coding: utf-8 -*-
"""capture —— 宿主工具流量采集适配器（mproxy / HAR）。

capture 负责把 agent 用浏览器 / curl / DevTools / 技能脚本产生的流量
记入 target 旁路库，并由 mitm_addon 统一执行 scope/限速/配额硬闸与自动记账；
正式 finding 证据由 mproxy 旁路流量 + evidence/verify 封签生成。
"""