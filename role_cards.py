#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""role_cards.py —— 角色卡提示词拼接与 agents/*.md 渲染器（B3 与 build_prompts.py 同源）。

唯一真源在 prompts/source/：
  common_exec.md / worker_role.md / planner_role.md / verifier_role.md / errors_playbook.md
scripts/build_prompts.py 从真源渲染 prompts/{core,worker,planner,verifier}.md，并调用本模块
render_agent_doc() 生成 agents/{Planner,Worker,Verifier}.md（不重复拼 common，因为 full_text 已拼 core）。
`python role_cards.py --sync-agents` 复用同一 render_agent_doc 并保留已有 YAML frontmatter。
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROMPTS_DIR = ROOT / "prompts"

CARD_REV = "b3-single-source"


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


def _extract_frontmatter(existing_text):
    txt = str(existing_text or "").replace("\r\n", "\n")
    if not txt.startswith("---\n"):
        return ""
    end = txt.find("\n---\n", 4)
    if end >= 0:
        return txt[:end + 5]
    end = txt.rfind("\n---")
    if end >= 4 and txt[end + 4:].strip() == "":
        return txt[:end + 4] + "\n"
    return ""


def render_agent_doc(base_role, existing_text=""):
    title = dict((b, t) for b, _, t in _AGENT_DOCS).get(base_role, base_role)
    fm = _extract_frontmatter(existing_text)
    fm_hash = hashlib.sha256(fm.encode("utf-8")).hexdigest()[:16]
    body = (
        "# %s\n\n"
        "> 本文件由 `scripts/build_prompts.py` 从 `prompts/source/` 真源经 `role_cards.py` 生成；"
        "禁止直接手改，修改真源后运行 `python -B scripts/build_prompts.py` 重新生成。\n"
        "> prompt_rev: `%s`\n"
        "<!-- role-card-frontmatter-sha256: %s -->\n\n"
        "---\n\n%s\n"
    ) % (title, prompt_rev(), fm_hash, full_text(base_role))
    return fm + body


def sync_agent_docs(write=True):
    agents = ROOT / "agents"
    out = {}
    for role, filename, _ in _AGENT_DOCS:
        p = agents / filename
        existing = p.read_text(encoding="utf-8") if p.exists() else ""
        out[role] = render_agent_doc(role, existing_text=existing)
    if write:
        agents.mkdir(parents=True, exist_ok=True)
        for role, filename, _ in _AGENT_DOCS:
            (agents / filename).write_bytes(out[role].encode("utf-8"))
    return out


if __name__ == "__main__":
    if "--sync-agents" in sys.argv:
        docs = sync_agent_docs(write=True)
        print("synced agents: %s (prompt_rev=%s)" % (", ".join(docs.keys()), prompt_rev()))
    elif "--rev" in sys.argv:
        print(prompt_rev())
    else:
        print("usage: role_cards.py --sync-agents | --rev")