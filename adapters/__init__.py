#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""adapters —— 通用协议适配器；target-specific 逻辑不在这里。

cnebula 私有插件已从主包移除（v7.5.0）；core-suite 只含通用适配器。
历史直连探针与兼容出口已彻底移除，所有出站统一经 mproxy 旁路。
"""
from .base import Adapter  # noqa: F401
from .http_generic import HttpGenericAdapter  # noqa: F401
from .http_session import HttpSessionAdapter  # noqa: F401
