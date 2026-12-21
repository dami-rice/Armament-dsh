#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selftest_gate.py —— 判断这份框架副本是否还值得信任。

框架会持续升级，所以这里**不写死门禁清单和测试条数**：
  - 门禁清单从 `framework/eval/` 实际存在的脚本动态发现
  - 自测条数从 selftest.py 的实际输出里解析

当前会跑的门禁（随版本增删，缺失即跳过，不算失败）：
  guardrails      —— 闸门是否真的拦得住（scope/预算/速率/角色边界）
  no_direct_http  —— 是否有人绕过唯一发包出口直连
  docs_check      —— 文档与代码是否还一致
  win_file_check  —— 仅 Windows：(R,W,D) 授权下 替换/删除 是否真能过

用法：
  python scripts/selftest_gate.py            # 跑门禁
  python scripts/selftest_gate.py --full     # 再跑一遍 selftest（耗时）
  python scripts/selftest_gate.py --json
"""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
FRAMEWORK = SKILL_ROOT / "framework"
if not (FRAMEWORK / "body.py").is_file() and (SKILL_ROOT / "body.py").is_file():
    FRAMEWORK = SKILL_ROOT  # 兼容 GitHub 仓库源码布局（根目录即 framework）

# 名字 -> (相对路径, 超时秒数)。路径不存在就跳过，不视为失败，
# 这样框架升级后删掉或改名某个门禁不会把这份 skill 卡死。
GATES = [
    ("guardrails", "eval/guardrails.py", 300),
    ("no_direct_http", "eval/no_direct_http.py", 120),
    ("docs_check", "eval/docs_check.py", 120),
    ("win_file_check", "eval/win_file_check.py", 120),
    ("encoding_check", "eval/encoding_check.py", 180),
]


def _framework_version():
    vf = FRAMEWORK / "VERSION"
    try:
        return vf.read_text(encoding="utf-8").strip() or "?"
    except OSError:
        return "?"


def _discover_extra_gates():
    """把 eval/（含 R6 归档路径 archive/legacy/eval/）下新增的 *_check.py 也带上。

    只认 "check" 结尾的：像 auto_driver.py / run_eval.py 这类是要传 --target 的工具，
    当成门禁跑会必然失败，白白报警。
    """
    listed = {p for _, p, _ in GATES}
    listed_stems = {name for name, _, _ in GATES}
    extra = []
    dirs = [(FRAMEWORK / "eval", "eval/"),
            (FRAMEWORK / "archive" / "legacy" / "eval", "archive/legacy/eval/")]
    for eval_dir, prefix in dirs:
        if not eval_dir.is_dir():
            continue
        for f in sorted(eval_dir.glob("*_check.py")):
            rel = prefix + f.name
            if rel in listed or f.stem in listed_stems:
                continue
            extra.append((f.stem, rel, 180))
    return extra


def _resolve_script(rel):
    """返回 (绝对路径, 实际相对路径)；R6 归档后允许 eval/ 落到 archive/legacy/eval/。"""
    p = FRAMEWORK / rel
    if p.is_file():
        return p, rel
    if rel.startswith("eval/"):
        alt = "archive/legacy/" + rel
        q = FRAMEWORK / alt
        if q.is_file():
            return q, alt
    return p, rel


def _run(rel_args, timeout):
    """rel_args 可以是单个相对路径字符串，也可以是列表（兼容旧调用）。"""
    if isinstance(rel_args, str):
        rel_args = [rel_args]
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env.setdefault("APF_NO_HOME_REDIRECT", "1")
    argv = [sys.executable] + [str(FRAMEWORK / a) for a in rel_args]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           env=env, cwd=str(FRAMEWORK), timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "rc": -1, "out": "", "err": "timeout after %ss" % timeout}
    except OSError as exc:
        return {"ok": False, "rc": -1, "out": "", "err": str(exc)}
    return {"ok": r.returncode == 0, "rc": r.returncode,
            "out": (r.stdout or "").strip(), "err": (r.stderr or "").strip()}


def _summarize_line(text, limit=300):
    """取最后一个不是 JSON 收尾括号的行作为摘要。"""
    tail = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    for ln in reversed(tail):
        if ln not in ("}", "]", "},", "],", "{"):
            return ln[:limit]
    return ""


_PASS_RE = re.compile(r"(\d+)\s*passed", re.I)
_FAIL_RE = re.compile(r"(\d+)\s*failed", re.I)


def _parse_selftest_summary(text):
    """从 selftest 输出里解析 'N passed / M failed'，条数随版本变，不写死。"""
    tail = [ln for ln in (text or "").splitlines() if ln.strip()]
    for ln in reversed(tail[-15:]):
        p = _PASS_RE.search(ln)
        f = _FAIL_RE.search(ln)
        if p or f:
            return (int(p.group(1)) if p else None,
                    int(f.group(1)) if f else None,
                    ln.strip()[:200])
    return None, None, ""


def main(argv=None):
    ap = argparse.ArgumentParser(description="APF 框架门禁快速校验")
    ap.add_argument("--full", action="store_true", help="额外跑一整套 selftest（耗时数分钟）")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    if not FRAMEWORK.is_dir():
        print("framework/ 目录缺失，技能包不完整")
        return 1

    gates = list(GATES) + _discover_extra_gates()
    results = []
    for name, rel, timeout in gates:
        script, real_rel = _resolve_script(rel)
        if not script.is_file():
            results.append({"name": name, "status": "SKIP", "detail": "本版本无 %s" % rel})
            continue
        res = _run(real_rel, timeout)
        results.append({
            "name": name,
            "status": "OK" if res["ok"] else "FAIL",
            "detail": _summarize_line(res["out"] or res["err"]),
            "rc": res["rc"],
        })

    if args.full:
        res = _run("selftest.py", 3600)
        out = res["out"] or res["err"]
        passed, failedn, summary = _parse_selftest_summary(out)
        if summary:
            detail = summary
            if passed is not None:
                detail = "%d passed / %s failed — %s" % (
                    passed, "0" if failedn is None else failedn, summary)
        else:
            detail = _summarize_line(out, 400) or "(未取到汇总行)"
        results.append({
            "name": "selftest_full",
            "status": "OK" if res["ok"] else "FAIL",
            "detail": detail,
            "rc": res["rc"],
        })

    failed = [r for r in results if r["status"] == "FAIL"]
    skipped = [r for r in results if r["status"] == "SKIP"]

    if args.json:
        print(json.dumps({"ok": not failed, "framework_version": _framework_version(),
                          "results": results}, ensure_ascii=False, indent=2))
        return 1 if failed else 0

    print("框架版本：%s（读自 framework/VERSION）" % _framework_version())
    print()
    for r in results:
        print("[%s] %-16s %s" % (r["status"], r["name"], r["detail"]))
    print()
    if skipped:
        print("（%d 项跳过：本版本或本平台没有对应门禁，不算失败）" % len(skipped))
    if failed:
        print("结论：%d 项门禁未通过。框架副本可能被改动过，先查清再用来对真实目标。" % len(failed))
        return 1
    print("结论：门禁全部通过，这份副本可以信任。")
    return 0


if __name__ == "__main__":
    sys.exit(main())