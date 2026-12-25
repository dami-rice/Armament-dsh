#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build_prompts.py —— B3 提示词与执行规则单一事实源生成器（纯标准库）。

唯一真源：prompts/source/{common_exec,worker_role,planner_role,verifier_role,errors_playbook}.md

生成物分两类：
1. 整文件生成物：prompts/{core,worker,planner,verifier}.md 与 agents/{Planner,Worker,Verifier}.md
   （agents/*.md 由 role_cards.render_agent_doc 渲染，保留已有 YAML frontmatter 并在正文内嵌
   frontmatter 摘要，任何对 frontmatter 或正文的未重建改动都会被 --check 检出）。
2. 受管标记块文件：worker_prompt.js、tools.js、cordis.patch.yml、references/01-quickstart.md、
   references/04-evidence.md。标记块内写本文件完整性 sha256（计算时把哈希值归一化为 64 个 0），
   --check 同时校验「整文件哈希」「标记区内部内容」与「标记行完整」，能检出标记内/非标记区/删标记/改 frontmatter。

用法：
  python -B scripts/build_prompts.py [--root DIR]          # 写入/更新生成物
  python -B scripts/build_prompts.py [--root DIR] --check  # 只读一致性校验，不一致 exit 1
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

SOURCE_NAMES = (
    "common_exec.md", "worker_role.md", "planner_role.md",
    "verifier_role.md", "errors_playbook.md",
)

HASH_LINE_RE = re.compile(
    r"^([ \t]*(?://|#|<!--)[ \t]*@generated-file-sha256:[ \t]*)([0-9a-f]{64})([ \t]*(?:-->)?[ \t]*)$"
)
HASH_ANY_RE = re.compile(
    r"(?m)^([ \t]*(?://|#|<!--)[ \t]*@generated-file-sha256:[ \t]*)([0-9a-f]{64}|0{64})([ \t]*(?:-->)?[ \t]*)$"
)


def _norm(s: str) -> str:
    return str(s or "").replace("\r\n", "\n")


def _read(path: Path) -> str:
    return _norm(path.read_bytes().decode("utf-8"))


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_norm(text).encode("utf-8"))


def _marker_specs(exec_rules_md: str) -> dict:
    rules_json = json.dumps(exec_rules_md, ensure_ascii=False)
    cordis_note = (
        f"# 本文件 Worker 出站执行规则唯一真源为 prompts/source/common_exec.md（正文摘要在 persona prefix 内同步）。\n"
        f"# 修改规则请改 prompts/source/ 后运行 `python -B scripts/build_prompts.py`；--check 校验整文件哈希。\n"
        f"# source-rules-sha256: {hashlib.sha256(exec_rules_md.encode('utf-8')).hexdigest()}"
    )
    return {
        "worker_prompt.js": (
            "// <AUTO-GEN:EXEC_RULES>", "// </AUTO-GEN:EXEC_RULES>",
            "// @generated-file-sha256: {h}", "",
            "export const MANAGED_EXEC_RULES_B3 = " + rules_json,
        ),
        "tools.js": (
            "// <AUTO-GEN:EXEC_RULES>", "// </AUTO-GEN:EXEC_RULES>",
            "// @generated-file-sha256: {h}", "",
            "const MANAGED_EXEC_RULES_B3 = " + rules_json,
        ),
        "cordis.patch.yml": (
            "# <AUTO-GEN:EXEC_RULES>", "# </AUTO-GEN:EXEC_RULES>",
            "# @generated-file-sha256: {h}", "",
            cordis_note,
        ),
        "references/01-quickstart.md": (
            "<!-- AUTO-GEN:EXEC_RULES -->", "<!-- /AUTO-GEN:EXEC_RULES -->",
            "<!-- @generated-file-sha256: {h} -->", "",
            exec_rules_md,
        ),
        "references/04-evidence.md": (
            "<!-- AUTO-GEN:EXEC_RULES -->", "<!-- /AUTO-GEN:EXEC_RULES -->",
            "<!-- @generated-file-sha256: {h} -->", "",
            exec_rules_md,
        ),
    }


def _canonical_hash(full_text: str) -> str:
    t = _norm(full_text)
    t2, n = HASH_ANY_RE.subn(lambda m: m.group(1) + ("0" * 64) + m.group(3), t)
    if n != 1:
        raise ValueError(f"@generated-file-sha256 哈希行数量不为 1（n={n}）")
    return hashlib.sha256(t2.encode("utf-8")).hexdigest()


def _replace_region(text: str, s_marker: str, e_marker: str, replacement_block: str) -> str:
    t = _norm(text)
    lines = t.splitlines(keepends=True)
    s_idxs = [i for i, l in enumerate(lines) if s_marker in l]
    e_idxs = [i for i, l in enumerate(lines) if e_marker in l]
    if len(s_idxs) != 1 or len(e_idxs) != 1 or e_idxs[0] <= s_idxs[0]:
        raise ValueError(f"标记配对异常：start={s_idxs}, end={e_idxs}（各须恰好 1 个且顺序正确）")
    si, ei = s_idxs[0], e_idxs[0]
    block = replacement_block if replacement_block.endswith("\n") else replacement_block + "\n"
    return "".join(lines[:si]) + block + "".join(lines[ei + 1:])


def _render_marker_file(disk_text: str, spec) -> str:
    s, e, h_fmt, _hs, inner = spec
    ph = h_fmt.format(h="0" * 64)
    block_ph = f"{s}\n{ph}\n{inner}\n{e}\n"
    tmp_text = _replace_region(disk_text, s, e, block_ph)
    digest = _canonical_hash(tmp_text)
    block_final = f"{s}\n{h_fmt.format(h=digest)}\n{inner}\n{e}\n"
    return _replace_region(disk_text, s, e, block_final)


def _check_marker_file(rel: str, disk_text: str, spec) -> list[str]:
    s, e, _h_fmt, _hs, inner = spec
    t = _norm(disk_text)
    lines = t.splitlines()
    s_idxs = [i for i, l in enumerate(lines) if s in l]
    e_idxs = [i for i, l in enumerate(lines) if e in l]
    errs = []
    if len(s_idxs) != 1 or len(e_idxs) != 1 or e_idxs[0] <= s_idxs[0]:
        return [f"{rel}: 开始/结束标记缺失或不唯一（start={len(s_idxs)}, end={len(e_idxs)}）"]
    si, ei = s_idxs[0], e_idxs[0]
    if lines[si].strip() != s:
        errs.append(f"{rel}: 开始标记行被篡改：{lines[si][:80]}")
    if lines[ei].strip() != e:
        errs.append(f"{rel}: 结束标记行被篡改：{lines[ei][:80]}")
    if ei - si < 2:
        return errs + [f"{rel}: 标记块内缺少完整性哈希行"]
    m = HASH_LINE_RE.match(lines[si + 1])
    if not m:
        errs.append(f"{rel}: 标记块首行不是合法 @generated-file-sha256 行")
    else:
        recorded = m.group(2)
        try:
            actual = _canonical_hash(t)
        except Exception as exc:
            actual = f"<error:{exc}>"
        if actual.lower() != recorded.lower():
            errs.append(f"{rel}: 整文件完整性哈希不一致（非标记区或标记区被改动）：expected={recorded} actual={actual}")
    inner_disk = "\n".join(l for l in lines[si + 2:ei])
    if inner_disk != _norm(inner):
        errs.append(f"{rel}: 标记区内部规则与 prompts/source 真源不一致")
    return errs


def _load_role_cards(root: Path, prompt_texts: dict):
    sys.path.insert(0, str(root))
    try:
        import role_cards  # noqa: PLC0415
    finally:
        if sys.path and sys.path[0] == str(root):
            sys.path.pop(0)
    role_cards.ROOT = root
    role_cards.PROMPTS_DIR = root / "prompts"
    role_cards.CORE_RULES = prompt_texts["prompts/core.md"].strip()
    role_cards.PLANNER_CARD = prompt_texts["prompts/planner.md"].strip()
    role_cards.WORKER_CARD = prompt_texts["prompts/worker.md"].strip()
    role_cards.VERIFIER_CARD = prompt_texts["prompts/verifier.md"].strip()
    return role_cards


def _build_plan(root: Path):
    src_dir = root / "prompts" / "source"
    for name in SOURCE_NAMES:
        if not (src_dir / name).is_file():
            raise FileNotFoundError(f"缺少真源文件：{src_dir / name}")
    sources = {name: _read(src_dir / name).strip() for name in SOURCE_NAMES}

    prompt_texts = {
        "prompts/core.md": sources["common_exec.md"] + "\n\n" + sources["errors_playbook.md"] + "\n",
        "prompts/worker.md": sources["worker_role.md"] + "\n",
        "prompts/planner.md": sources["planner_role.md"] + "\n",
        "prompts/verifier.md": sources["verifier_role.md"] + "\n",
    }
    exec_rules_md = sources["common_exec.md"] + "\n\n" + sources["errors_playbook.md"]
    specs = _marker_specs(exec_rules_md)
    role_cards = _load_role_cards(root, prompt_texts)

    return prompt_texts, specs, role_cards


def run(root: Path, check: bool) -> int:
    prompt_texts, specs, role_cards = _build_plan(root)
    errors: list[str] = []
    changed: list[str] = []

    if check:
        for rel, expected in prompt_texts.items():
            p = root / rel
            if not p.is_file():
                errors.append(f"{rel}: 文件不存在")
            elif _read(p) != _norm(expected):
                errors.append(f"{rel}: 整文件生成内容与 prompts/source 真源不一致（疑似手改）")
        for role, filename, _ in role_cards._AGENT_DOCS:
            rel = f"agents/{filename}"
            p = root / rel
            if not p.is_file():
                errors.append(f"{rel}: 文件不存在")
            else:
                disk = _read(p)
                expected = _norm(role_cards.render_agent_doc(role, existing_text=disk))
                if disk != expected:
                    errors.append(f"{rel}: 角色卡正文或 frontmatter 与真源渲染结果不一致（需重新生成）")
        for rel, spec in specs.items():
            p = root / rel
            if not p.is_file():
                errors.append(f"{rel}: 文件不存在")
            else:
                errors.extend(_check_marker_file(rel, _read(p), spec))
        if errors:
            for e in errors:
                print(f"[build_prompts --check] FAIL {e}", file=sys.stderr)
            return 1
        print("[build_prompts --check] OK：全部生成物与 prompts/source 单一真源一致")
        return 0

    # 写模式：先写 4 个 prompts 文件，再写 agents（render 使用内存中的 prompt 文本），最后写标记文件
    for rel, text in prompt_texts.items():
        p = root / rel
        if not p.is_file() or _read(p) != _norm(text):
            _write(p, text)
            changed.append(rel)
    for role, filename, _ in role_cards._AGENT_DOCS:
        rel = f"agents/{filename}"
        p = root / rel
        existing = _read(p) if p.is_file() else ""
        rendered = role_cards.render_agent_doc(role, existing_text=existing)
        if existing != rendered:
            _write(p, rendered)
            changed.append(rel)
    for rel, spec in specs.items():
        p = root / rel
        if not p.is_file():
            errors.append(f"{rel}: 缺少标记位宿主文件，请先放入标记对再运行生成")
            continue
        rendered = _render_marker_file(_read(p), spec)
        if _read(p) != rendered:
            _write(p, rendered)
            changed.append(rel)
    if errors:
        for e in errors:
            print(f"[build_prompts] ERROR {e}", file=sys.stderr)
        return 1
    print(f"[build_prompts] 已更新 {len(changed)} 个文件：{', '.join(changed) if changed else '（无变更，幂等）'}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="从 prompts/source 单一真源生成提示词、角色卡与受管规则块")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]), help="仓库根目录（默认脚本上一级）")
    parser.add_argument("--check", action="store_true", help="只读校验，不写入任何文件")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    return run(root, check=args.check)


if __name__ == "__main__":
    sys.exit(main())
