# -*- coding: utf-8 -*-
"""win_file_check —— 敏感文件权限收口必须经得起真实文件操作。

静态扫描看不出 Windows ACL 缺 DELETE；只有真跑一遍
restrict → 覆盖写 → os.replace → unlink 才能暴露。8.0.3/8.0.4 两次
Windows 回归都是这一步漏掉的。

用法：
    python3 eval/win_file_check.py            # 失败退出码 1
    python3 eval/win_file_check.py --json
"""
import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = next((p for p in Path(__file__).resolve().parents if (p / "runtime_env.py").exists()), Path(__file__).resolve().parents[1])
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def run():
    from core.secure_file import restrict
    steps = {}
    err = ""
    d = Path(tempfile.mkdtemp(prefix="apf-file-semantics-"))
    try:
        p = d / "x.txt"
        p.write_text("first", encoding="utf-8")
        steps["mode"] = restrict(p)
        p.write_text("second", encoding="utf-8")
        steps["rewrite"] = p.read_text(encoding="utf-8") == "second"
        y = d / "y.txt"
        os.replace(p, y)
        steps["replace"] = y.exists()
        os.unlink(y)
        steps["unlink"] = not y.exists()
        d.rmdir()
    except Exception as exc:
        err = "%s: %s" % (type(exc).__name__, str(exc)[:200])
        # 尽力收回：旧 ACL 可能仍挡住删除，交给调用方看 detail
        try:
            for f in d.iterdir():
                restrict(f)
        except Exception:
            pass
    mode = steps.get("mode")
    mode_ok = mode in ("windows:icacls", "posix:600")
    ok = (not err and mode_ok
          and all(bool(v) for k, v in steps.items() if k != "mode"))
    return {"schema": "eval-win-file/v1", "ok": ok, "steps": steps,
            "error": err, "platform": os.name}


def main():
    ap = argparse.ArgumentParser(description="敏感文件权限真实操作检查")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    result = run()
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif result["ok"]:
        print("OK：restrict(%s) → 覆盖写 → replace → unlink 全通过（%s）"
              % (result["steps"].get("mode"), result["platform"]))
    else:
        print("FAIL：%s steps=%s" % (result["error"], json.dumps(result["steps"])))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
