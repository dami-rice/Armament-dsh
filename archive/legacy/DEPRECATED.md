# archive/legacy — 归档代码（R6 CL-7）

- `eval/`：原 `framework/eval/`（自动驱动、guardrails 门禁、lab_targets 等），由顶层 `eval/__init__.py` shim 兼容导入。
- `sidecar/`：原 `framework/sidecar/`（agentd、host、launcher、role_runner 等），由顶层 `sidecar/__init__.py` shim 兼容导入。
- 归档目录内 `eval/auto_driver.py`、`sidecar/host.py`、`sidecar/launcher.py` 的 ROOT 定位已改为向上查找 `runtime_env.py`，不依赖所在层级。
- `proto/` 暂留在顶层并标 `DEPRECATED.md`（见 CL-7 允许的“移出或标 DEPRECATED”）。