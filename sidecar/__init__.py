# -*- coding: utf-8 -*-
"""DEPRECATED（R6 CL-7）：sidecar 已归档到 archive/legacy/sidecar。

这里只保留兼容 shim（__path__ 指向归档目录）；新代码不要再依赖 sidecar/。
"""
from pathlib import Path

_ARCHIVE = Path(__file__).resolve().parent.parent / "archive" / "legacy" / "sidecar"
if _ARCHIVE.is_dir():
    __path__ = [str(_ARCHIVE)]