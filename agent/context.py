#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent.context —— 把外置状态压缩成宿主/模型可读的通用上下文。

边界：
- 只读 `state.db`、`scope.json`、`frontier` 候选和证据目录；
- 不读目标专有文件，不拼 payload，不发包；
- 上下文只包含通用字段：目标、授权、事实、候选、证据、约束。
"""
import json
import sys
from pathlib import Path

_ROOT_HINT = Path(__file__).resolve().parents[1]
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT  # noqa: E402

import frontier as frontier_mod  # noqa: E402
import state  # noqa: E402
import target_paths  # noqa: E402
from core.contracts import Target  # noqa: E402


def _read_json(path, default=None):
    p = Path(path)
    if not p.exists():
        return default
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return default


def _traffic_count(target):
    p = Path(target) / "traffic.jsonl"
    if not p.exists():
        return 0
    return sum(1 for line in p.read_text(encoding="utf-8", errors="ignore").splitlines()
               if line.strip())


def _evidence_index(target, limit=12):
    """只列证据文件的元信息，不读正文，避免把 PII/密钥塞进模型上下文。"""
    out = []
    base = Path(target) / "evidence"
    if not base.exists():
        return out
    files = [p for p in base.rglob("*") if p.is_file()]
    files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    for p in files[:limit]:
        out.append({
            "path": str(p.relative_to(target)),
            "kind": p.parent.name,
            "bytes": p.stat().st_size,
        })
    return out


def build(target, limit=5, pool=20):
    """构建上下文；候选只按 pool 截断，最终 limit 由调用方决定。

    limit 仅为兼容老调用保留，不再在 build 内部截断候选；旧 campaign 会先
    取全量（pool），过滤 tried、打分、再由 --limit 截断给 strategist。
    """
    target = Path(target)
    scope = Target.from_path(target).scope or {}
    try:
        _, candidates = frontier_mod.build(target)
    except Exception as e:
        candidates = [{
            "id": "stop:context-error", "type": "stop",
            "hypothesis": "frontier 读取失败: %s" % e,
            "action": None,
        }]

    nodes, findings, checkpoint = {}, [], {}
    db = target_paths.state_path(target)
    if db.exists():
        try:
            conn = state.connect(target)
            nodes = {r["node_id"]: dict(r) for r in
                     conn.execute("SELECT * FROM primitives").fetchall()}
            findings = [dict(r) for r in
                        conn.execute("SELECT * FROM findings ORDER BY id").fetchall()]
            row = conn.execute("SELECT * FROM checkpoints ORDER BY id DESC LIMIT 1").fetchone()
            checkpoint = dict(row) if row else {}
            conn.close()
        except Exception as e:
            nodes = {"context_error": {"node_id": "context_error", "status": "error",
                                       "note": str(e)}}

    traffic = _traffic_count(target)
    max_probes = int(scope.get("max_probes") or 0)
    remaining = max(0, max_probes - traffic) if max_probes else None
    deny = scope.get("deny") or []
    rate = scope.get("rate_limit") or {}
    if not rate:
        rate = {"min_interval_seconds": scope.get("min_gap"),
                "max_concurrency": 1}

    return {
        "schema": "agent-context/v1",
        "target": {
            "name": target.name,
            "root": str(target),
            "hosts": [str(h).lower() for h in (scope.get("hosts") or [])],
            "allowed_methods": scope.get("allowed_methods") or [],
        },
        "constraints": {
            "deny": deny,
            "rate_limit": rate,
            "max_probes": max_probes,
            "traffic": traffic,
            "remaining_budget": remaining,
            "default_read_only": False,
        },
        "state": {
            "nodes": list(nodes.values()),
            "findings": findings,
            "checkpoint": checkpoint,
        },
        "candidates": candidates[:max(0, int(pool))] if pool else candidates,
        "evidence": _evidence_index(target),
        "instructions": [
            "只从 candidates 里选下一步；没有合适候选就返回 null。",
            "source-review 可转成 local/source_grep，也可按 scope 生成读/写/PoC action；gate 默认留给宿主，不自动发包。",
            "scope/constraints 允许的读、写、上传、删除、状态变更与 PoC 均可提案；越界或未授权动作禁止。",
            "不要把命令字符串当作 Action；只输出结构化 action。",
            "不要新增 scope 之外的主机或端口。",
        ],
    }


def render(context):
    """文本视图，供模型 prompt 使用；保持短，不塞证据正文。"""
    lines = ["# agent context", "",
             "target: %s" % context.get("target", {}).get("name")]
    t = context.get("target", {})
    lines += ["hosts: %s" % ", ".join(t.get("hosts") or []),
              "remaining_budget: %s" % context.get("constraints", {}).get("remaining_budget")]
    lines += ["", "## candidates"]
    for c in context.get("candidates") or []:
        lines.append("- [%s] %s | %s | budget=%s | action=%s" % (
            c.get("type"), c.get("id"), c.get("hypothesis", ""),
            c.get("budget", 0), bool(c.get("action"))))
    lines += ["", "## constraints"]
    for d in context.get("constraints", {}).get("deny") or []:
        lines.append("- %s" % d)
    return "\n".join(lines).rstrip() + "\n"


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="构建 agent 上下文（只读）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--limit", type=int, default=5,
                    help="兼容旧调用；build 不再内部按 limit 截断")
    ap.add_argument("--pool", type=int, default=20)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    ctx = build(args.target, limit=args.limit, pool=args.pool)
    print(json.dumps(ctx, ensure_ascii=False, indent=2)
          if args.json else render(ctx), end="")
