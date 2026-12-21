#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent_plan.py —— 只读的 agent 规划入口。

它只打印 context 与 Proposal，不执行 Action；执行仍由 loop/core.Executor。
"""
import argparse
import json
import sys
from pathlib import Path

_ROOT_HINT = Path(__file__).resolve().parent
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT, PYTHON  # noqa: E402

from agent.context import build, render  # noqa: E402
from agent.planner import RulePlanner, LLMPlanner  # noqa: E402
from agent.host import OpenAICompatibleHost  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="构建上下文并给出 Action proposal（只读，不执行）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--limit", type=int, default=5)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--context", action="store_true", help="同时输出完整上下文")
    ap.add_argument("--planner", choices=["rule", "llm"], default="rule")
    ap.add_argument("--model", default=None)
    ap.add_argument("--source", choices=["profile", "recon"], default="profile",
                    help="recon：从侦察图+目录+覆盖生成假设候选（P3-2）")
    ap.add_argument("--out", default=None, help="recon 模式 plan.json 输出路径")
    args = ap.parse_args()

    if args.source == "recon":
        from agent import hypothesis
        plan = hypothesis.plan(args.target)
        out_path = Path(args.out) if args.out else Path(args.target) / "plan.json"
        out_path.write_text(json.dumps(plan, ensure_ascii=False, indent=2) + "\n",
                            encoding="utf-8")
        print(json.dumps({"source": "recon", "plan": str(out_path),
                          "candidates": len(plan["candidates"]),
                          "coverage": plan["coverage"]}, ensure_ascii=False, indent=2))
        return 0

    ctx = build(args.target, pool=args.limit)
    if args.planner == "llm":
        host = OpenAICompatibleHost(model=args.model)
        proposal = LLMPlanner(host.call).propose(ctx)
    else:
        proposal = RulePlanner().propose(ctx)
    out = {"target": args.target, "proposal": proposal.to_dict()}
    if args.context:
        out["context"] = ctx
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(render(ctx), end="")
        print("\n## proposal")
        print(json.dumps(proposal.to_dict(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
