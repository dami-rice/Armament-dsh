# -*- coding: utf-8 -*-
"""secure_file —— 落盘敏感文件的最小权限收口。

POSIX 用 chmod(0600)；Windows 用 icacls 去掉继承并只授予当前用户。
注意：Windows 的 chmod(S_IREAD) 是文件属性位（只读），不是权限位，
它会让 ACL 授予的 W 失效，导致后续覆盖写、os.replace、删除全部失败。
所以 Windows 分支绝不碰只读属性；历史遗留的只读文件用 make_writable()
在重写前清掉。失败一律 best-effort：调用方仍应把文件放在受控目录内。
"""
import getpass
import os
import stat
import subprocess
from pathlib import Path


def restrict(path, mode=0o600):
    """把文件收成当前用户可读写；返回实际采用的方式（便于写进证据）。"""
    p = Path(path)
    if os.name != "nt":
        os.chmod(p, mode)
        return "posix:%o" % mode

    # Windows：只做 ACL（去继承 + 仅当前用户 R,W,D）。
    # D=DELETE 是 os.replace/unlink/rmtree 的硬前提：(R,W) 看起来够用，
    # 但删目标文件那一秒会 WinError 5；父目录的 FILE_DELETE_CHILD 不该被依赖。
    user = os.environ.get("USERNAME") or getpass.getuser()
    try:
        r = subprocess.run(
            ["icacls", str(p), "/inheritance:r", "/grant:r", "%s:(R,W,D)" % user],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=10)
        return "windows:icacls" if r.returncode == 0 else "windows:acl-failed"
    except Exception:
        return "windows:acl-failed"


def make_writable(path):
    """清掉 Windows 只读属性（仅 8.0.3 遗留文件需要），POSIX 不动。"""
    if os.name != "nt":
        return False
    p = Path(path)
    if not p.exists():
        return False
    try:
        os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
        return True
    except OSError:
        return False
