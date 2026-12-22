#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""preflight.py —— 开工前环境自检。

为什么需要这个脚本：这套框架在 Windows 默认控制台（cp936/GBK）下，
多个模块的 read_text()/subprocess 文本模式会因为输出里含中文而崩。
实测不加 PYTHONUTF8=1 直接跑框架命令可能出现 UnicodeDecodeError traceback。
agent 第一次调用前必须先过这里，否则满屏 UnicodeDecodeError，
会被误判成“框架坏了”。

用法：
  python scripts/preflight.py                 # 自检
  python scripts/preflight.py --fix-env       # 输出需要设置的环境变量（供 shell eval）
  python scripts/preflight.py --target <T>    # additionally 检查某个 target 目录
"""
import argparse
import json
import locale
import os
import subprocess
import sys
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
FRAMEWORK = SKILL_ROOT / "framework"
if not (FRAMEWORK / "body.py").is_file() and (SKILL_ROOT / "body.py").is_file():
    FRAMEWORK = SKILL_ROOT  # 兼容 GitHub 仓库源码布局（根目录即 framework）
BODY = FRAMEWORK / "body.py"

OK = "OK"
WARN = "WARN"
FAIL = "FAIL"


def _check(name, status, detail="", hint=""):
    return {"name": name, "status": status, "detail": detail, "hint": hint}


def check_python():
    v = sys.version_info
    if v < (3, 8):
        return _check("python_version", FAIL, "%d.%d.%d" % v,
                      "框架要求 Python 3.8+")
    return _check("python_version", OK, "%d.%d.%d" % (v.major, v.minor, v.micro))


def check_framework():
    if not FRAMEWORK.is_dir():
        return _check("framework_present", FAIL, str(FRAMEWORK),
                      "framework/ 目录缺失，技能包不完整")
    if not BODY.is_file():
        return _check("framework_present", FAIL, "body.py 缺失",
                      "framework/ 里没有 body.py，副本损坏")
    ver = ""
    vf = FRAMEWORK / "VERSION"
    if vf.is_file():
        try:
            ver = vf.read_text(encoding="utf-8").strip()
        except OSError:
            pass
    npy = len(list(FRAMEWORK.rglob("*.py")))
    return _check("framework_present", OK, "VERSION=%s, %d 个 py 文件" % (ver or "?", npy))


def check_encoding():
    """这是本技能最重要的一项。

    UTF-8 模式关闭时，locale.getpreferredencoding() 返回 cp936，
    read_text() 与 subprocess 文本模式都会按 GBK 解码 → 中文原因字段直接崩。
    """
    utf8_flag = bool(getattr(sys.flags, "utf8_mode", 0))
    pref = locale.getpreferredencoding(False)
    env_utf8 = os.environ.get("PYTHONUTF8") == "1"
    detail = "PYTHONUTF8=%s, utf8_mode=%s, locale=%s" % (
        os.environ.get("PYTHONUTF8", "(未设)"), int(utf8_flag), pref)
    if utf8_flag or env_utf8:
        return _check("utf8_mode", OK, detail)
    return _check(
        "utf8_mode", FAIL, detail,
        "必须设置 PYTHONUTF8=1 再跑框架命令；否则测试与部分命令会 UnicodeDecodeError。"
        " 本脚本可用 --fix-env 输出设置语句。")


def check_importable():
    """不带 PYTHONUTF8 的子进程是否也能 import，用于确认框架本身能加载。"""
    code = "import sys; sys.path.insert(0, r'%s'); import runtime_env; print(runtime_env.ROOT)" % FRAMEWORK
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    try:
        r = subprocess.run([sys.executable, "-c", code], capture_output=True,
                           text=True, encoding="utf-8", errors="replace",
                           env=env, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        return _check("import_runtime_env", FAIL, str(exc), "框架无法导入")
    if r.returncode != 0:
        return _check("import_runtime_env", FAIL, (r.stderr or "").strip()[:300],
                      "框架导入失败，副本可能不完整")
    return _check("import_runtime_env", OK, (r.stdout or "").strip()[:200])


def check_body_runs():
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    try:
        r = subprocess.run([sys.executable, str(BODY), "--help"], capture_output=True,
                           text=True, encoding="utf-8", errors="replace",
                           env=env, timeout=60, cwd=str(FRAMEWORK))
    except (OSError, subprocess.SubprocessError) as exc:
        return _check("body_cli", FAIL, str(exc), "body.py 无法启动")
    if r.returncode != 0:
        return _check("body_cli", FAIL, (r.stderr or "").strip()[:300], "body.py 启动失败")
    return _check("body_cli", OK, "body.py --help 正常返回")


def check_target(target):
    """检查一个已初始化的 target 目录。"""
    if not target:
        return None
    t = Path(target)
    if not t.is_dir():
        return _check("target_dir", FAIL, str(t), "target 目录不存在，先跑 body.py init")
    missing = [n for n in ("target.json", "scope.json") if not (t / n).is_file()]
    if missing:
        return _check("target_dir", FAIL, "缺少 " + ",".join(missing),
                      "target 未初始化：python body.py --target <T> --role Leader init --scope host:port")
    mission = t / "mission.json"
    if not mission.is_file():
        return _check("target_dir", WARN, "已 init，未登记 MISSION",
                      "下一步：mission init --file <T>/MISSION.md --confirm")
    return _check("target_dir", OK, "已初始化且已登记 MISSION")


def main(argv=None):
    ap = argparse.ArgumentParser(description="APF 技能开工前自检")
    ap.add_argument("--target", default="", help="已初始化的 target 目录")
    ap.add_argument("--fix-env", action="store_true",
                    help="只输出需要的环境变量设置（powershell / bash 两种写法）")
    ap.add_argument("--json", action="store_true", help="以 JSON 输出")
    args = ap.parse_args(argv)

    if args.fix_env:
        print("# PowerShell")
        print('$env:PYTHONUTF8 = "1"')
        print('$env:PYTHONIOENCODING = "utf-8"')
        print("# bash / zsh")
        print('export PYTHONUTF8=1')
        print('export PYTHONIOENCODING=utf-8')
        return 0

    checks = [
        check_python(),
        check_framework(),
        check_encoding(),
        check_importable(),
        check_body_runs(),
    ]
    tc = check_target(args.target)
    if tc:
        checks.append(tc)

    failed = [c for c in checks if c["status"] == FAIL]
    warned = [c for c in checks if c["status"] == WARN]

    if args.json:
        print(json.dumps({"ok": not failed, "checks": checks}, ensure_ascii=False, indent=2))
        return 1 if failed else 0

    for c in checks:
        print("[%s] %s — %s" % (c["status"], c["name"], c["detail"]))
        if c["hint"] and c["status"] != OK:
            print("       -> %s" % c["hint"])

    print()
    if failed:
        print("结论：%d 项失败，先修再开工。" % len(failed))
        return 1
    print("结论：可以开工（%d 项提醒，不阻塞）。" % len(warned))
    return 0


if __name__ == "__main__":
    sys.exit(main())