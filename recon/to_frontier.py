# -*- coding: utf-8 -*-
"""recon.to_frontier —— 把侦察图转成候选建议；writes_frontier=false。

由 profile_suggest.py / agent_plan.py 读取；候选进入 frontier，可按授权主动验证；
不自动把未验证 endpoint 变成已确认；没有证据的 endpoint 不进候选。
"""
from pathlib import Path

import ledger

from . import coverage as cov_mod
from .model import ReconGraph, split_url


def suggestions(target):
    target = Path(target)
    graph = ReconGraph(target)
    coverage = cov_mod.compute(target, graph)
    tested = set(ledger.tested_urls(target))
    candidates = []
    for e in sorted(graph.endpoints.values(), key=lambda x: x["url"]):
        if not e["evidence"]:
            continue
        canonical = split_url(e["url"])[4] if split_url(e["url"]) else e["url"]
        if e["url"] in tested or canonical in tested:
            continue
        if e["method"] not in ("GET", "HEAD"):
            continue
        candidates.append({
            "id": "recon:%s" % e["id"], "endpoint_id": e["id"],
            "url": e["url"], "method": e["method"], "kind": "http",
            "source": e["source"], "evidence": e["evidence"],
            "tags": e["tags"],             "hypothesis": "侦察图候选：基线观察，可继续按授权扩方法/参数/凭证验证",
        })
    return {"schema": "recon-frontier-suggestions/v1",
            "writes_frontier": False,
            "candidates": candidates,
            "coverage": {"endpoints_total": coverage["endpoints_total"],
                         "endpoints_tested": coverage["endpoints_tested"],
                         "params_total": coverage["params_total"],
                         "params_tested": coverage["params_tested"]}}