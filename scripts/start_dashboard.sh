#!/usr/bin/env sh
# APF Dashboard 跨平台启动器（Linux / macOS / POSIX shell）
# 统一读取 ~/.apf/config.json（或 APF_CONFIG / APF_WORKSPACE），
# 复用同端口同 workspace 的全局仪表盘实例；不写死机器路径。
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
FRAMEWORK="$SCRIPT_DIR/../framework"
if [ ! -f "$FRAMEWORK/apf.py" ]; then
    FRAMEWORK="$SCRIPT_DIR/.."
fi

PY="${APF_PYTHON:-}"
if [ -z "$PY" ]; then
    for cand in python3 python; do
        if command -v "$cand" >/dev/null 2>&1; then
            PY=$(command -v "$cand")
            break
        fi
    done
fi
if [ -z "$PY" ]; then
    echo "Python not found. Set APF_PYTHON to a Python 3 executable." >&2
    exit 1
fi

PYTHONUTF8=1 PYTHONIOENCODING=utf-8 exec "$PY" "$FRAMEWORK/apf.py" dashboard "$@"