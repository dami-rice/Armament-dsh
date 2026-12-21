# -*- coding: utf-8 -*-
"""process_guard —— sidecar 子进程 argv 白名单（v8.3.3 R5 / SO-2）。

只允许「Python 解释器 + framework 内脚本 / 模块」：
- argv[0] 必须是 Python（runtime_env.PYTHON、sys.executable 或 PATH 下 python*）；
- 禁止 -c / -e / --command 等直接执行代码的参数；
- `-m module` 的模块文件必须解析到 framework 根内；
- 脚本路径必须 resolve 到 framework 根内且是存在的 .py 文件；
- 拒绝 NUL/换行注入与 shell 字符串（Popen 不走 shell）。
"""
import os
import shutil
import sys
from pathlib import Path

import runtime_env


class ArgvNotAllowed(ValueError):
    """子进程 argv 不在白名单内。"""


def _norm(path):
    try:
        return str(Path(path).resolve())
    except Exception:
        return str(path)


def _within(path, root):
    try:
        rp = Path(path).resolve()
        rr = Path(root).resolve()
    except Exception:
        return False
    return rp == rr or rr in rp.parents


def _is_python(exe):
    exe = str(exe or "")
    if not exe:
        return False
    cand = [_norm(exe)]
    for ref in (getattr(runtime_env, "PYTHON", ""), sys.executable):
        if ref:
            cand.append(_norm(ref))
    # PATH 里的 python / python3 / python.exe
    found = shutil.which(exe) or shutil.which("python") or ""
    if found:
        cand.append(_norm(found))
    base = os.path.basename(exe).lower()
    return base in ("python", "python.exe", "python3", "python3.exe",
                    "pythonw", "pythonw.exe", "py", "py.exe") and \
        (found or any(c == _norm(exe) for c in cand))


def validate_argv(argv, root=None):
    """校验并返回规范化 argv；不允许时抛 ArgvNotAllowed。"""
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ArgvNotAllowed("ARGV_EMPTY: argv 不能为空")
    args = []
    for a in argv:
        s = str(a)
        if "\x00" in s or "\n" in s or "\r" in s:
            raise ArgvNotAllowed("ARGV_INJECTION: argv 含控制字符")
        args.append(s)
    if not _is_python(args[0]):
        raise ArgvNotAllowed(
            "ARGV_NOT_ALLOWED: argv[0] 只允许 Python 解释器: %r" % args[0])

    root_p = Path(root or getattr(runtime_env, "ROOT", Path(__file__).resolve().parent)).resolve()
    rest = args[1:]
    if not rest:
        raise ArgvNotAllowed("ARGV_NOT_ALLOWED: 缺少 framework 内脚本或 -m 模块")
    first = rest[0]
    if first in ("-c", "-e", "--command", "-"):
        raise ArgvNotAllowed("ARGV_NOT_ALLOWED: 禁止直接执行代码参数 %s" % first)
    if first == "-m":
        if len(rest) < 2 or not rest[1] or rest[1].startswith("-"):
            raise ArgvNotAllowed("ARGV_NOT_ALLOWED: -m 后缺少模块名")
        mod = rest[1]
        if not all(part.isidentifier() for part in mod.split(".")):
            raise ArgvNotAllowed("ARGV_NOT_ALLOWED: 非法模块名 %r" % mod)
        rel = Path(*mod.split("."))
        # R6 CL-7：sidecar/eval 归档后，-m sidecar.agentd 解析到 archive/legacy/sidecar/agentd.py。
        candidates = [
            (root_p / rel).with_suffix(".py"),
            root_p / rel / "__init__.py",
            (root_p / "archive" / "legacy" / rel).with_suffix(".py"),
            root_p / "archive" / "legacy" / rel / "__init__.py",
        ]
        if not any(_within(c, root_p) and c.is_file() for c in candidates):
            raise ArgvNotAllowed(
                "ARGV_NOT_ALLOWED: 模块 %s 不在 framework 根 %s 内" % (mod, root_p))
        return args
    if first.startswith("-"):
        raise ArgvNotAllowed("ARGV_NOT_ALLOWED: 解释器参数只允许 -m: %s" % first)
    script = Path(first)
    if not script.is_absolute():
        # 允许相对 framework 根的脚本路径，但不依赖调用方 cwd
        script = root_p / script
    try:
        real = script.resolve()
    except Exception:
        raise ArgvNotAllowed("ARGV_NOT_ALLOWED: 无法解析脚本路径 %r" % first)
    if not _within(real, root_p):
        raise ArgvNotAllowed(
            "ARGV_NOT_ALLOWED: 脚本 %s 不在 framework 根 %s 内" % (real, root_p))
    if real.suffix.lower() != ".py" or not real.is_file():
        raise ArgvNotAllowed(
            "ARGV_NOT_ALLOWED: 只允许 framework 内存在的 .py 脚本: %s" % real)
    # 把脚本参数规范成绝对路径，避免 cwd 变化导致解析漂移
    args[1] = str(real)
    return args