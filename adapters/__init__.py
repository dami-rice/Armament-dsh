#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""adapters —— 通用协议适配器；target-specific 逻辑不在这里。

cnebula 私有插件已从主包移除（v7.5.0）；core-suite 只含通用适配器。
`probe.py es` 保留子命令，固定返回 PLUGIN_NOT_INSTALLED。
"""
from .base import Adapter  # noqa: F401
from .http_generic import HttpGenericAdapter  # noqa: F401
from .http_session import HttpSessionAdapter  # noqa: F401
from .probe_legacy import ProbeLegacyAdapter  # noqa: F401
