# -*- coding: utf-8 -*-
"""run_suite.py —— 跑指定测试包（当前根目录 tests_v* 或 tests_archive/ 历史包）。

    python run_suite.py tests_v843
    python run_suite.py tests_v831   # 自动从 tests_archive/ 导入

它复用 selftest.py 的本地 lab 与 target 初始化，不改变任何业务状态；
测试包只需要暴露 run_all(env) 或 run(env)。仓库源码副本应同时携带
tests_v52 等保留包与 tests_archive/；未携带时本入口给出明确错误而非裸 traceback。
"""
import importlib
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
ARCHIVE_TESTS = ROOT / "tests_archive"
if ARCHIVE_TESTS.is_dir():
    sys.path.append(str(ARCHIVE_TESTS))

import selftest  # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name
          + ("" if cond else "  | " + str(detail)[:4000].replace("\n", " ").replace("\r", " ")))
    if not cond:
        fails.append(name)


def run_cli(args, timeout=60):
    r = selftest.run(args, timeout)
    if r.returncode != 0:
        print("  [cmd rc=%s] %s" % (r.returncode, " ".join(str(a) for a in args)[:180]))
        print("  stdout: %s" % (r.stdout or "")[:800].replace("\n", " "))
        print("  stderr: %s" % (r.stderr or "")[:800].replace("\n", " "))
    return r


def main():
    if len(sys.argv) < 2:
        print("usage: python run_suite.py <test_package>")
        return 2
    # 测试夹具隔离：即使本机 ~/.apf/config.json 配置了共享 app_home，也不把
    # 子进程透明重定向到另一份框架副本（保证测的是当前副本）。
    import os as _os
    _os.environ["APF_NO_HOME_REDIRECT"] = "1"
    srv, thread, port = selftest._serve()
    srv2, thread2, port2 = selftest._serve()
    srv.other = port2
    host, host2 = "127.0.0.1:%d" % port, "127.0.0.1:%d" % port2
    mod = sys.argv[1]
    try:
        with tempfile.TemporaryDirectory() as tmp:
            env = {"check": check, "run": run_cli, "init": selftest._init,
                   "profile": getattr(selftest, "_profile", None), "tmp": tmp,
                   "host": host, "host2": host2, "ROOT": ROOT, "srv": srv,
                   "srv2": srv2}
            try:
                m = importlib.import_module(mod)
            except ModuleNotFoundError as exc:
                if (exc.name or "") == mod or (exc.name or "").startswith(mod + "."):
                    print("ERROR: 找不到测试包 %s（已查找：%s 与 %s）"
                          % (mod, ROOT, ARCHIVE_TESTS))
                    return 2
                raise
            if hasattr(m, "run_all"):
                m.run_all(env)
            elif hasattr(m, "run"):
                m.run(env)
            else:
                print("FAIL %s: 既没有 run_all(env) 也没有 run(env)" % mod)
                fails.append(mod)
    finally:
        srv.shutdown()
        srv2.shutdown()
    print("\n%d failed" % len(fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())