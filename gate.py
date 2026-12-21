#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gate.py —— 兼容入口；真正的 EDUSRC 定级逻辑在 reporting/edusrc.py。

core 不再把 EDUSRC 五档当框架默认；换平台时换 reporting 插件。
"""
import sys

# 兼容旧调用：`import gate` 仍能拿到 CATEGORY_GRADE / GRADE / main。
from reporting.edusrc import *  # noqa: F401,F403
from reporting.edusrc import main  # noqa: F401

if __name__ == "__main__":
    sys.exit(main())
