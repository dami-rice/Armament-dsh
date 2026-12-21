# -*- coding: utf-8 -*-
"""已废弃兼容 shim：recorder 主路径已迁到 `capture.recorder`。

保留本文件只为旧 `proto.cli ... recorder ...` 命令与历史测试可导入；
新流程请使用 `python capture.py --target T start|stop|status|ingest`。
"""
from capture.recorder import *  # noqa: F401,F403
from capture.recorder import main  # noqa: F401

if __name__ == "__main__":
    main()