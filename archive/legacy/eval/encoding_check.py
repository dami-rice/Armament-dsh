# -*- coding: utf-8 -*-
"""encoding_check —— 文本读写与子进程都必须显式 UTF-8。

Windows 中文环境下默认编码是 GBK：
- `subprocess.run(..., text=True)` 不写 encoding 会在读取子进程输出时炸；
- `Path.read_text()` / `open(..., "r")` 不写 encoding 会在读含非 GBK 字符
  的文件时炸（v8.0.5 的 `rotation-attempts.jsonl` 就是实例）；
- `Path.write_text()` / `open(..., "w")` 不写 encoding 则会写出 GBK 文件，
  让下游读取方再次踩雷。

规则：
1. 带 `text=True` 的 subprocess 调用必须有 `encoding=`；
2. 文本模式的 `read_text` / `write_text` / `open` 必须有 `encoding=`；
   二进制模式（mode 含 "b"）不要求。

用法：
    python3 eval/encoding_check.py            # 有遗漏退出码 1
    python3 eval/encoding_check.py --json
"""
import argparse
import ast
import json
import sys
from pathlib import Path

ROOT = next((p for p in Path(__file__).resolve().parents if (p / "runtime_env.py").exists()), Path(__file__).resolve().parents[1])
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "dist"}
SKIP_FILES = {"eval/encoding_check.py", "archive/legacy/eval/encoding_check.py"}
# 这些对象的 open() 不接受 encoding，或本身就是二进制/低层 API
OPEN_SKIP_OBJECTS = {"os", "tarfile", "zipfile", "sqlite3", "mmap"}


def _const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_text_mode(mode_node):
    mode = _const_str(mode_node)
    if mode is None:
        return True          # 未写 mode，默认文本
    return "b" not in mode


def _has_kw(call, name):
    return any(kw.arg == name for kw in call.keywords)


def _positional_has(call, index):
    return len(call.args) > index


def _open_object_name(func):
    if not isinstance(func, ast.Attribute):
        return ""
    node = func.value
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _check_call(call):
    """返回 (rule, reason)；不需要检查时返回 None。"""
    func = call.func

    # Path.read_text / Path.write_text
    if isinstance(func, ast.Attribute) and func.attr in ("read_text", "write_text"):
        if _has_kw(call, "encoding"):
            return None
        encoding_index = 0 if func.attr == "read_text" else 1
        if _positional_has(call, encoding_index):
            return None
        return ("text-io", "%s() 未指定 encoding" % func.attr)

    # 内置 open() 或 Path.open()
    if isinstance(func, ast.Name) and func.id == "open":
        mode_node = call.args[1] if len(call.args) > 1 else None
        encoding_index = 3
    elif isinstance(func, ast.Attribute) and func.attr == "open":
        if _open_object_name(func) in OPEN_SKIP_OBJECTS:
            return None
        mode_node = call.args[0] if call.args else None
        # urllib / requests 的 opener.open(req) 不是文件；其首参不是模式字符串
        if call.args and _const_str(call.args[0]) is None:
            return None
        encoding_index = 2
    else:
        return None

    if not _is_text_mode(mode_node):
        return None
    if _has_kw(call, "encoding") or _positional_has(call, encoding_index):
        return None
    return ("text-io", "open() 文本模式未指定 encoding")


def _scan_ast(text):
    tree = ast.parse(text)
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        found = _check_call(node)
        if found:
            rule, reason = found
            out.append({"line": node.lineno, "rule": rule, "reason": reason})
    return out


def run():
    violations = []
    scanned = 0
    for path in sorted(ROOT.rglob("*.py")):
        rel = path.relative_to(ROOT).as_posix()
        if rel in SKIP_FILES or any(part in SKIP_DIRS for part in path.parts):
            continue
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        # 规则 1：subprocess text=True
        for lineno, line in enumerate(text.splitlines(), 1):
            if "text=True" in line and "encoding=" not in line:
                violations.append({"file": rel, "line": lineno, "rule": "subprocess",
                                   "text": line.strip()[:120]})
        # 规则 2：文本读写
        try:
            for item in _scan_ast(text):
                violations.append({"file": rel, "line": item["line"],
                                   "rule": item["rule"], "text": item["reason"]})
        except SyntaxError:
            continue
    return {"schema": "eval-encoding-check/v2", "ok": not violations,
            "scanned_files": scanned, "violations": violations}


def main():
    ap = argparse.ArgumentParser(description="文本读写 / subprocess 编码检查")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    result = run()
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        if result["ok"]:
            print("OK：%d 个 py 文件，文本读写与 subprocess 均显式 UTF-8"
                  % result["scanned_files"])
        else:
            print("FAIL：%d 处未显式 encoding" % len(result["violations"]))
            for v in result["violations"]:
                print("  %s:%s  [%s] %s" % (v["file"], v["line"],
                                             v["rule"], v["text"]))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
