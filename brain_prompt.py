#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""brain_prompt.py —— 固定输入块接口（v3.8 兼容层）。

v7.5.0 起，持续推进的决策由宿主 agent 完成；框架只提供 `agent/rotation` + `goals` + `frontier` 建议：
- 目标未达成时 gap 不得为空，静态面测完必须换攻击面；
- `brain_prompt` 仍只负责把状态渲染成固定输入块，给会话/外部模型读；
- `--brain llm` 只留接口；无 key 时输出 `no_key`，不生成假 decisions。

用法：
  python3 brain_prompt.py --target targets/<slug> --brain session
  python3 brain_prompt.py --target targets/<slug> --brain llm
  python3 brain_prompt.py --target targets/<slug> --print-input
"""
import argparse
import json
import sys
from pathlib import Path

_ROOT_HINT = Path(__file__).resolve().parent
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT, PYTHON  # noqa: E402

import gap_engine  # noqa: E402
from agent.decision_planner import (
    DECISION_SCHEMA, validate_decisions,
)

PROMPT_SCHEMA = "brain-prompt/v1"


def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _rows(path):
    data = _read_json(path, [])
    if isinstance(data, dict):
        return [data]
    return data if isinstance(data, list) else []


def _manual_files(target):
    root = Path(target) / "evidence" / "manual"
    return sorted(p.name for p in root.glob("*.json")) if root.exists() else []


def _observations(target):
    out = {"api_base": [], "login": [], "files": _manual_files(target)}
    root = Path(target) / "evidence" / "manual"
    for f in sorted(root.glob("api_base_verify*.json")):
        for r in _rows(f):
            if isinstance(r, dict):
                out["api_base"].append({
                    "file": f.name, "url": r.get("url"), "status": r.get("status"),
                    "content_type": r.get("content_type"),
                    "looks_json": bool(r.get("looks_json")),
                })
    for name in ("api_login_probe.json", "api_login_verify.json"):
        for r in _rows(root / name):
            if isinstance(r, dict):
                out["login"].append({
                    "file": name, "url": r.get("url"), "status": r.get("status"),
                    "content_type": r.get("content_type"),
                    "same_as_root": bool(r.get("same_as_root")),
                })
    return out


def _api_candidates(target):
    data = _read_json(Path(target) / "api-candidates.json", {}) or {}
    items = []
    for x in data.get("items") or []:
        if not isinstance(x, dict):
            continue
        items.append({
            "kind": x.get("kind"),
            "offset": x.get("offset"),
            "raw": x.get("raw"),
            "scope_status": x.get("scope_status") or "in_scope",
        })
    items.sort(key=lambda x: (x.get("offset") if isinstance(x.get("offset"), int) else 0,
                              str(x.get("kind") or ""), str(x.get("raw") or "")))
    return {"schema": data.get("schema") or "api-candidates/v1",
            "count": len(items), "items": items}


def build_input(target):
    """生成固定输入块；无时间戳/随机数，两次生成应逐字节一致。"""
    target = Path(target)
    ctx = gap_engine.infer_gaps(target)
    scope = _read_json(target / "scope.json", {}) or {}
    input_data = {
        "schema": PROMPT_SCHEMA,
        "target": str(target),
        "gap": {
            "primary": ctx.get("primary"),
            "gaps": [{"gap_type": g.get("gap_type"), "reason": g.get("reason")}
                     for g in (ctx.get("gaps") or [])],
            "api_prefix_verified": ctx.get("api_prefix_verified"),
            "endpoint_located": ctx.get("endpoint_located"),
        },
        "observation": _observations(target),
        "api_candidates": _api_candidates(target),
        "ledger": ctx.get("budget"),
        "scope": {
            "hosts": scope.get("hosts") or [],
            "allowed_methods": scope.get("allowed_methods") or [],
            "authorized": bool(scope.get("authorized")),
            "max_probes": scope.get("max_probes"),
            "budget_batches": scope.get("budget_batches") or 1,
            "out_of_scope_count": ctx.get("out_of_scope_count"),
        },
    }
    return input_data


def render_block(input_data):
    """稳定文本块；只放草稿所需事实，不放正文/凭据。"""
    lines = [
        "# brain 输入块（v3.8）",
        "target: %s" % input_data.get("target"),
        "gap.primary: %s" % (input_data.get("gap") or {}).get("primary"),
        "gap.api_prefix_verified: %s" % (input_data.get("gap") or {}).get("api_prefix_verified"),
        "gap.endpoint_located: %s" % (input_data.get("gap") or {}).get("endpoint_located"),
        "gap.out_of_scope_count: %s" % (
            (input_data.get("scope") or {}).get("out_of_scope_count")),
        "ledger.used: %s" % (input_data.get("ledger") or {}).get("used"),
        "ledger.max: %s" % (input_data.get("ledger") or {}).get("max"),
        "ledger.remaining: %s" % (input_data.get("ledger") or {}).get("remaining"),
        "scope.hosts: %s" % json.dumps(input_data.get("scope", {}).get("hosts") or [],
                                      ensure_ascii=False),
        "scope.allowed_methods: %s" % json.dumps(
            input_data.get("scope", {}).get("allowed_methods") or [], ensure_ascii=False),
        "observation.files: %s" % json.dumps(
            (input_data.get("observation") or {}).get("files") or [], ensure_ascii=False),
        "api_candidates.count: %s" % (input_data.get("api_candidates") or {}).get("count"),
        "api_candidates.first:",
    ]
    items = (input_data.get("api_candidates") or {}).get("items") or []
    for x in items[:5]:
        lines.append("- %s offset=%s raw=%s" % (
            x.get("kind"), x.get("offset"), x.get("raw")))
    lines += [
        "# 环境断言纪律（FI-C02）",
        "# - 只能写「本会话第 N 次请求未观测到 / 返回 X」，不得写「目标环境没有、不支持、未部署」。",
        "# - 要证明「没有」，必须同时给出检测方法、覆盖范围（路径/字典/请求数）；给不出就按未测处理。",
        "# - 503 + 98 字节且带 envoy 标记 = 本机出口故障（channel_error），不得记成目标不可达。",
        "gaps:",
    ]
    for g in (input_data.get("gap") or {}).get("gaps") or []:
        lines.append("- %s: %s" % (g.get("gap_type"), g.get("reason")))
    return "\n".join(lines)


def validate_decision(data):
    errors = []
    if not isinstance(data, dict):
        return ["decision 顶层必须是对象"]
    if data.get("schema") != DECISION_SCHEMA:
        errors.append("schema 必须是 %s" % DECISION_SCHEMA)
    decisions = data.get("decisions")
    if not isinstance(decisions, list) or not decisions:
        errors.append("decisions 必须是非空数组")
        return errors
    return validate_decisions(decisions)


# metrics 复用 agent.decision_planner.metrics（v4.0 唯一实现）


def session_decision(target):
    """历史入口：等价于 RuleDecisionPlanner；v4.0 起诚实标 planner=rule。

    不再标 agent-session —— 代码生产的确定性决策不是"会话判断"，
    继续标 agent-session 就是把规则冒充成 agent，正是 v4.0 要清掉的谎报。
    """
    from agent.decision_planner import RuleDecisionPlanner
    return RuleDecisionPlanner().propose(target)


def llm_decision(target):
    """历史入口：等价于 LLMDecisionPlanner（无 call 时 no_key / not_implemented）。"""
    from agent.decision_planner import LLMDecisionPlanner
    return LLMDecisionPlanner().propose(target)


def main():
    ap = argparse.ArgumentParser(description="v3.7 决策接口（session / llm 留位）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--brain", choices=("rule", "llm", "session"), default="rule")
    ap.add_argument("--out", help="输出 decision JSON")
    ap.add_argument("--print-input", action="store_true", help="只打印固定输入块")
    args = ap.parse_args()
    target = Path(args.target)
    if args.print_input:
        block = render_block(build_input(target))
        print(block)
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(block + "\n", encoding="utf-8")
        return 0
    data = llm_decision(target) if args.brain == "llm" else session_decision(target)
    errors = validate_decision(data) if data.get("decisions") else []
    if errors:
        data["errors"] = errors
        data["ok"] = False
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(data, ensure_ascii=False, indent=2),
                                  encoding="utf-8")
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
