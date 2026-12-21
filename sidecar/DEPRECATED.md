# DEPRECATED — sidecar/ 已归档（R6 CL-7）

- 实际实现：`../archive/legacy/sidecar/`
- 本目录只剩 `__init__.py` 兼容 shim（`__path__` 指向归档目录），避免旧测试/旧命令立刻断裂。
- 新代码不要依赖 `sidecar/`。