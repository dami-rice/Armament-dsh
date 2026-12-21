#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""role_cards.py —— v8.4 角色卡提示词单一信源（Single Source of Truth）。

真正的模板文件在 framework/prompts/：
  core.md / planner.md / worker.md / verifier.md
本模块只负责读取、拼接、计算内容 hash，并可把同一份内容同步生成
agents/Planner.md / Worker.md / Verifier.md（python role_cards.py --sync-agents）。
roles_runtime._card_prompt() 只拼启动头（版本/target/TTL/agent），角色行为、
红线、常驻事件循环、任务书格式全部来自 prompts/。修改提示词只改 prompts/，
不要直接手改 agents/*.md。
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROMPTS_DIR = ROOT / "prompts"

CARD_REV = "r11-event-driven"


def _read(name):
    return (PROMPTS_DIR / name).read_text(encoding="utf-8").strip()


CORE_RULES = _read("core.md")
PLANNER_CARD = _read("planner.md")
WORKER_CARD = _read("worker.md")
VERIFIER_CARD = _read("verifier.md")


def card_body(base_role):
    role = str(base_role or "").strip()
    if role == "Planner":
        return PLANNER_CARD
    if role == "Worker":
        return WORKER_CARD
    if role == "Verifier":
        return VERIFIER_CARD
    return ""


def full_text(base_role):
    body = card_body(base_role)
    return (CORE_RULES + "\n\n" + body).strip() if body else ""


def content_hash():
    """全部模板内容 hash（前 8 位进入 PROMPT_REV，提示词一改就自动失效旧卡）。"""
    h = hashlib.sha256()
    for name in ("core.md", "planner.md", "worker.md", "verifier.md"):
        h.update((PROMPTS_DIR / name).read_bytes())
        h.update(b"\0")
    return h.hexdigest()[:8]


def prompt_rev():
    return "%s-%s" % (CARD_REV, content_hash())


_AGENT_DOCS = (
    ("Planner", "Planner.md", "规划者 Planner"),
    ("Worker", "Worker.md", "执行者 Worker"),
    ("Verifier", "Verifier.md", "验证官 Verifier"),
)


def render_agent_doc(base_role):
    title = dict((b, t) for b, _, t in _AGENT_DOCS).get(base_role, base_role)
    return (
        "# %s\n\n"
        "> 本文件由 `framework/role_cards.py --sync-agents` 从 "
        "`framework/prompts/%s.md` + `core.md` 自动生成；"
        "禁止直接手改，修改提示词请改 prompts/ 后重新生成。\n"
        "> prompt_rev: `%s`\n\n"
        "---\n\n%s\n"
    ) % (title, base_role.lower(), prompt_rev(), full_text(base_role))


def sync_agent_docs(write=True):
    agents = ROOT / "agents"
    out = {role: render_agent_doc(role) for role, _, _ in _AGENT_DOCS}
    if write:
        agents.mkdir(parents=True, exist_ok=True)
        for role, filename, _ in _AGENT_DOCS:
            (agents / filename).write_text(out[role], encoding="utf-8")
    return out


if __name__ == "__main__":
    if "--sync-agents" in sys.argv:
        docs = sync_agent_docs(write=True)
        print("synced agents: %s (prompt_rev=%s)" % (", ".join(docs.keys()), prompt_rev()))
    elif "--rev" in sys.argv:
        print(prompt_rev())
    else:
        print("usage: role_cards.py --sync-agents | --rev")