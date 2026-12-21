#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""prompt_lint.py —— v8.4 提示词/文档一致性检查（§3.4）。

检查四件事：
  1. prompts/*.md 与自动生成的 agents/Planner|Worker|Verifier.md 完全同步；
  2. 提示词/agents/references/02-loop.md 里出现的每条 CLI 命令路径都能在
     body.py 的 argparse 里通过 `--help`（不存在/拼错的子命令直接报错）；
  3. 角色卡里声明该角色可用的命令，必须在 role_policy 白名单里放行；
  4. 禁止旧口径（--status done、20/30s 旧超时、必做 3 条清单）回流到模板。
输出 JSON，ok=false 时退出码 1。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import role_cards  # noqa: E402
import role_policy  # noqa: E402

GLOBAL_VALUE_OPTS = {"--target", "--role", "--role-token", "--agent"}
GROUP_CMDS = {
    "intent", "role", "graph", "trace", "lead", "chain", "hint", "skill",
    "goal", "goals", "mission", "constraint", "idle", "msg", "scope",
    "watchdog", "host", "recon", "payload", "finding", "baseline", "expand",
    "grant", "fixture",
}
_REFERENCES = ROOT.parent / "references"
if not _REFERENCES.is_dir() and (ROOT / "references").is_dir():
    _REFERENCES = ROOT / "references"  # 兼容 GitHub 仓库源码布局（根目录即 framework）
SCAN_FILES = [
    ROOT / "prompts" / "core.md",
    ROOT / "prompts" / "planner.md",
    ROOT / "prompts" / "worker.md",
    ROOT / "prompts" / "verifier.md",
    ROOT / "agents" / "Planner.md",
    ROOT / "agents" / "Worker.md",
    ROOT / "agents" / "Verifier.md",
    _REFERENCES / "02-loop.md",
]
ROLE_BY_FILE = {
    "planner.md": "Planner", "worker.md": "Worker", "verifier.md": "Verifier",
    "Planner.md": "Planner", "Worker.md": "Worker", "Verifier.md": "Verifier",
}

_HELP_CACHE = {}
_CMD_RE = re.compile(r"(?:^\s*|\$\(|\|\s*|;\s*|`|\b)(?:\$PY\s+\$B|body(?:\.py)?)\s+([^\n`|;&]+)")
_TOKEN_RE = re.compile(r"\"[^\"]*\"|'[^']*'|\S+")


def _parse_cmd_path(raw):
    """从一段命令行里抽出 body 命令路径（top 或 top sub）。"""
    text = raw.strip().replace("\\\n", " ")
    tokens = []
    for m in _TOKEN_RE.findall(text):
        tok = m.strip("\"'")
        if not tok:
            continue
        if tok in ("\\",):
            continue
        tokens.append(tok)
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in GLOBAL_VALUE_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        top = tok
        nxt = tokens[i + 1] if i + 1 < len(tokens) else ""
        sub = ""
        if (top in GROUP_CMDS and nxt and not nxt.startswith("-")
                and not nxt.startswith("<") and not nxt.startswith("$")):
            sub = nxt
        return (top + (" " + sub if sub else "")).strip()
    return ""


def _top_commands():
    p = subprocess.run([sys.executable, str(ROOT / "body.py"), "--help"],
                       cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=15)
    m = re.search(r"choose from ([^\n]+)", p.stdout or "")
    if not m:
        return set(GROUP_CMDS)
    return set(re.findall(r"'([^']+)'", m.group(1))) | GROUP_CMDS


_TOP_CACHE = None
_BACKTICK_RE = re.compile(r"`([^`\n]+)`")


def _extract_commands(path):
    global _TOP_CACHE
    if _TOP_CACHE is None:
        _TOP_CACHE = _top_commands()
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        return []
    out = []
    for line in text.splitlines():
        found = []
        if ("body.py" in line or re.search(r"`body\s", line) or "body --target" in line
                or "body brief" in line or "$PY $B" in line or "python body" in line):
            for m in _CMD_RE.finditer(line):
                cmd = _parse_cmd_path(m.group(1))
                if cmd:
                    found.append(cmd)
        # 反引号里的裸命令片段（role checkpoint / intent finish / watch-event ...）
        for m in _BACKTICK_RE.finditer(line):
            frag = m.group(1).strip()
            first = frag.split(None, 1)[0] if frag else ""
            if first in _TOP_CACHE:
                cmd = _parse_cmd_path(frag)
                if cmd:
                    found.append(cmd)
        seen = set()
        for cmd in found:
            if cmd in seen or any(ord(ch) > 127 for ch in cmd):
                continue
            seen.add(cmd)
            out.append((cmd, line.strip()[:220]))
    return out


def _help_ok(cmd_path, role="Body"):
    key = (cmd_path, role)
    if key in _HELP_CACHE:
        return _HELP_CACHE[key]
    argv = [sys.executable, str(ROOT / "body.py"), "--target",
            str(ROOT / "_nonexistent_lint_target"), "--role", role]
    argv.extend(cmd_path.split())
    argv.append("--help")
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        p = subprocess.run(argv, cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=15, env=env)
        ok = p.returncode == 0
        msg = (p.stderr or p.stdout or "")[:300]
    except Exception as exc:  # noqa: BLE001
        ok, msg = False, str(exc)
    _HELP_CACHE[key] = (ok, msg)
    return ok, msg


def lint():
    issues = []
    checked = 0
    # 1) agents/*.md 必须与 prompts 生成结果一致
    docs_synced = True
    for role, filename, _ in role_cards._AGENT_DOCS:
        p = ROOT / "agents" / filename
        want = role_cards.render_agent_doc(role)
        try:
            got = p.read_text(encoding="utf-8")
        except Exception:
            got = ""
        if got != want:
            docs_synced = False
            issues.append({"kind": "agents_doc_drift", "file": "agents/" + filename,
                           "fix": "python role_cards.py --sync-agents"})
    # 2) CLI 命令是否存在 + 角色白名单是否放行
    def _rel(path):
        try:
            return str(path.relative_to(ROOT))
        except ValueError:
            try:
                return str(path.relative_to(ROOT.parent))
            except ValueError:
                return str(path)

    for path in SCAN_FILES:
        if not path.exists():
            issues.append({"kind": "missing_file", "file": _rel(path)})
            continue
        role = ROLE_BY_FILE.get(path.name, "Body")
        for cmd, where in _extract_commands(path):
            checked += 1
            ok, msg = _help_ok(cmd, role=role)
            if not ok:
                issues.append({"kind": "bad_command", "file": _rel(path),
                               "cmd": cmd, "where": where, "error": msg.strip()[:200]})
                continue
            if role != "Body":
                pol = role_policy.check(role, cmd)
                if not pol.get("allowed"):
                    issues.append({"kind": "role_whitelist_missing",
                                   "file": _rel(path),
                                   "role": role, "cmd": cmd, "where": where})
    # 3) 禁止旧口径回流
    forbidden = {
        "planner.md": ["--timeout 30", "timeout 30", "至少 3 个", "--status done"],
        "worker.md": ["--timeout 30", "timeout 30", "至少 3 个", "--status done", "必做基线清单"],
        "verifier.md": ["--timeout 30", "timeout 30", "--status done"],
    }
    for name, bads in forbidden.items():
        txt = (ROOT / "prompts" / name).read_text(encoding="utf-8")
        for bad in bads:
            if bad in txt:
                issues.append({"kind": "stale_wording", "file": "prompts/" + name,
                               "needle": bad})
    return {"schema": "prompt-lint/v1", "ok": not issues, "checked": checked,
            "docs_synced": docs_synced, "prompt_rev": role_cards.prompt_rev(),
            "issues": issues}


if __name__ == "__main__":
    res = lint()
    print(json.dumps(res, ensure_ascii=False, indent=2))
    sys.exit(0 if res.get("ok") else 1)