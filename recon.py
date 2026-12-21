#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recon.py —— 侦察图入口（v5.2 / P1）。

  python3 recon.py ingest --target T            离线汇聚既有事实，0 请求
  python3 recon.py crawl --target T [--max-pages 20] [--max-depth 2]
  python3 recon.py show --target T              打印图摘要
  python3 recon.py coverage --target T [--write]

所有网络动作经 core.Executor → core.Policy → adapter；范围外零请求。
"""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from recon import coverage as cov_mod  # noqa: E402
from recon import crawl as crawl_mod  # noqa: E402
from recon import ingest as ingest_mod  # noqa: E402
import role_policy  # noqa: E402
import roles_runtime  # noqa: E402
from recon import to_frontier  # noqa: E402
from recon.model import ReconGraph  # noqa: E402


def cmd_ingest(args):
    res = ingest_mod.ingest(args.target)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def cmd_crawl(args):
    try:
        res = crawl_mod.crawl(args.target, max_pages=args.max_pages,
                              max_depth=args.max_depth,
                              max_endpoints=args.max_endpoints)
    except ValueError as e:
        print(json.dumps({"ok": False, "error": str(e), "code": "ENGAGEMENT"},
                         ensure_ascii=False))
        return 2
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def cmd_show(args):
    g = ReconGraph(args.target)
    # v8.4.2 R6 CL-9：与 body graph show 同一视图口径（两个来源互相带摘要）。
    graph_overview = {"total": 0, "counts": {}}
    try:
        import graph as graph_mod
        nodes = list(graph_mod.load(args.target).values())
        counts = {}
        for n in nodes:
            counts.setdefault(n.get("kind") or "", {}).setdefault(n.get("state") or "", 0)
            counts[n["kind"]][n["state"]] += 1
        graph_overview = {"total": len(nodes), "counts": counts}
    except Exception:
        pass
    print(json.dumps({
        "schema": "recon-show/v1", "unified": True,
        "assets": len(g.assets), "endpoints": len(g.endpoints),
        "params": len(g.params), "auth_surfaces": len(g.auth_surfaces),
        "out_of_scope_refs": g.out_of_scope_refs,
        "endpoint_items": sorted(g.endpoints.values(), key=lambda e: e["url"]),
        "exploration_graph": graph_overview,
        "source_of": {"recon": "recon/graph.json",
                      "exploration": "graph.jsonl"},
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_coverage(args):
    g = ReconGraph(args.target)
    cov = cov_mod.compute(args.target, g)
    if args.write:
        g.save_coverage(cov)
    print(json.dumps(cov, ensure_ascii=False, indent=2))
    return 0


def cmd_suggest(args):
    print(json.dumps(to_frontier.suggestions(args.target), ensure_ascii=False, indent=2))
    return 0


def main():
    ap = argparse.ArgumentParser(description="侦察图：ingest / crawl / show / coverage / suggest")
    ap.add_argument("--role", dest="body_role",
                    default=os.environ.get("BODY_ROLE", "Planner"),
                    choices=list(role_policy.ROLES))
    ap.add_argument("--role-token", dest="role_token",
                    default=os.environ.get("BODY_ROLE_TOKEN", ""))
    ap.add_argument("--agent", default=os.environ.get("BODY_AGENT", ""))
    sub = ap.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("ingest")
    pi.add_argument("--target", required=True)
    pc = sub.add_parser("crawl")
    pc.add_argument("--target", required=True)
    pc.add_argument("--max-pages", type=int, default=crawl_mod.DEFAULT_MAX_PAGES)
    pc.add_argument("--max-depth", type=int, default=crawl_mod.DEFAULT_MAX_DEPTH)
    pc.add_argument("--max-endpoints", type=int, default=crawl_mod.DEFAULT_MAX_ENDPOINTS)
    ps = sub.add_parser("show")
    ps.add_argument("--target", required=True)
    pv = sub.add_parser("coverage")
    pv.add_argument("--target", required=True)
    pv.add_argument("--write", action="store_true")
    pg = sub.add_parser("suggest")
    pg.add_argument("--target", required=True)
    args = ap.parse_args()
    if args.cmd == "ingest":
        return cmd_ingest(args)
    if args.cmd == "crawl":
        gate = roles_runtime.require(args.target, "recon crawl",
                                     role=args.body_role, token=args.role_token,
                                     agent=args.agent)
        if not gate.get("ok"):
            print(json.dumps(gate, ensure_ascii=False))
            return 3
        return cmd_crawl(args)
    if args.cmd == "show":
        return cmd_show(args)
    if args.cmd == "coverage":
        return cmd_coverage(args)
    return cmd_suggest(args)


if __name__ == "__main__":
    sys.exit(main())