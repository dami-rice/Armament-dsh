# -*- coding: utf-8 -*-
"""docs_check —— 文档版本与目录声称必须与代码一致。

治的是已经反复出现的问题：VERSION=8.0.1，但 README / START_HERE /
使用说明 标题停在 v8.0.0，STATE.md 停在 v7.8.0，ACCEPTANCE.json 停在
7.8.0/874。状态文件一旦过期，下个会话就会按过期状态走。

检查项：
  1. VERSION 与 README / START_HERE / 使用说明 / STATE / ACCEPTANCE.json 一致
  2. 文档里不得残留真实人名与真实 IP（分发前必须中性化）
  3. docs/ORACLES.md 必须覆盖 catalog/test_catalog.json 里的每一个 test_class

用法：
    python3 eval/docs_check.py            # 不一致退出码 1
    python3 eval/docs_check.py --json
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

ROOT = next((p for p in Path(__file__).resolve().parents if (p / "runtime_env.py").exists()), Path(__file__).resolve().parents[1])

# 真实姓名/内网 IP 等禁用词不硬编码在分发仓库中；需要本地检查时用逗号分隔环境变量提供。
BANNED = [s.strip() for s in os.environ.get("APF_BANNED_TERMS", "").split(",") if s.strip()]
SCAN_SUFFIX = (".md", ".py", ".json", ".txt")
SCAN_SKIP_DIRS = {".git", "__pycache__", "dist", ".pytest_cache"}
# 检查器自身持有禁用词，扫描时跳过，避免自指误报。
SCAN_SKIP_FILES = {"eval/docs_check.py", "archive/legacy/eval/docs_check.py"}


def _read(rel):
    path = ROOT / rel
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""


def run():
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    checks = []

    readme_first = _read("README.md").splitlines()[0] if _read("README.md") else ""
    checks.append({
        "name": "version_readme",
        "ok": ("v" + version) in readme_first,
        "detail": readme_first[:80],
    })

    start_first = _read("START_HERE.md").splitlines()[0] if _read("START_HERE.md") else ""
    checks.append({
        "name": "version_start_here",
        "ok": ("v" + version) in start_first,
        "detail": start_first[:80],
    })

    usage_head = "\n".join(_read("使用说明.md").splitlines()[:8])
    checks.append({
        "name": "version_usage",
        "ok": ("适用版本：v" + version) in usage_head,
        "detail": usage_head.splitlines()[2] if len(usage_head.splitlines()) > 2 else "",
    })

    state_text = _read("STATE.md")
    checks.append({
        "name": "version_state",
        "ok": ("**v" + version + "**") in state_text,
        "detail": next((ln.strip() for ln in state_text.splitlines()
                        if "当前版本" in ln or ln.strip().startswith("**v")), "")[:80],
    })

    acceptance = {}
    try:
        acceptance = json.loads(_read("ACCEPTANCE.json") or "{}")
    except ValueError:
        acceptance = {}
    checks.append({
        "name": "version_acceptance_json",
        "ok": str(acceptance.get("version") or "") == version,
        "detail": "version=%s" % acceptance.get("version"),
    })

    leaks = []
    for path in sorted(ROOT.rglob("*")):
        if path.suffix not in SCAN_SUFFIX or not path.is_file():
            continue
        if any(part in SCAN_SKIP_DIRS for part in path.parts):
            continue
        if path.relative_to(ROOT).as_posix() in SCAN_SKIP_FILES:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for token in BANNED:
            if token in text:
                leaks.append({"file": path.relative_to(ROOT).as_posix(), "token": token})
    checks.append({
        "name": "identity_leaks",
        "ok": not leaks,
        "detail": "%d 处" % len(leaks),
        "leaks": leaks,
    })

    catalog = {}
    try:
        catalog = json.loads(_read("catalog/test_catalog.json") or "{}")
    except ValueError:
        catalog = {}
    classes = sorted({t.get("test_class") for t in (catalog.get("tests") or [])})
    oracles_doc = _read("docs/ORACLES.md")
    missing = [c for c in classes if c and c not in oracles_doc]
    checks.append({
        "name": "oracles_doc_covers_catalog",
        "ok": bool(classes) and not missing,
        "detail": "catalog_classes=%s missing=%s" % (len(classes), missing),
    })

    return {
        "schema": "eval-docs-check/v1",
        "version": version,
        "ok": all(c["ok"] for c in checks),
        "checks": checks,
    }


def main():
    ap = argparse.ArgumentParser(description="文档与代码一致性检查")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    result = run()
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        for c in result["checks"]:
            print("%s %-28s %s" % ("OK  " if c["ok"] else "FAIL", c["name"], c.get("detail", "")))
        print("结论：%s" % ("一致" if result["ok"] else "不一致"))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
