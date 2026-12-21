#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""reporting/base.py —— 报告插件接口。

报告只从 state.db 的 canonical findings 生成：
- A 段只放 status=confirmed；
- B 段只放 ruled_out，且必须带 control；
- C 段放 open_proof_gap / observations，不写"漏洞/可利用"；
- 覆盖率从 traffic 与 primitives 推导，不凭感觉。
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def collect(target):
    """唯一取数入口；插件只能读这里返回的结构，不直接扫 evidence 正文。"""
    import state
    import target_paths

    target = Path(target)
    manifest = _read_json(target_paths.manifest_path(target), {}) or {}
    scope = _read_json(target_paths.scope_path(target), {}) or {}
    conn = state.connect(target)
    try:
        findings = [dict(r) for r in conn.execute("SELECT * FROM findings ORDER BY id").fetchall()]
        nodes = [dict(r) for r in conn.execute("SELECT * FROM primitives ORDER BY node_id").fetchall()]
        traffic_n = conn.execute("SELECT COUNT(*) AS n FROM traffic").fetchone()["n"]
    finally:
        conn.close()
    # v7.7.3：record --kind find 落的是 evidence/finds/*.json + 图节点，不进 findings 表。
    # 不并图的话，现场 5 条 confirmed find 在报告里就是 0 —— 与 findings.json 对不上。
    _seen = {str(f.get("id") or "") for f in findings}
    try:
        for row in state._graph_find_rows(target):
            if row["id"] and row["id"] not in _seen:
                _seen.add(row["id"])
                findings.append(row)
    except Exception:
        pass
    try:
        from reporting import standard as _standard
        findings = _standard.enrich_findings(target, findings)
    except Exception:
        pass
    traffic = []
    tp = target_paths.traffic_path(target)
    if tp.exists():
        for line in tp.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                traffic.append(json.loads(line))
            except Exception:
                continue
    baseline = []
    bp = target_paths.evidence_dir(target, "baseline") / "baseline.jsonl"
    if bp.exists():
        for line in bp.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                baseline.append(json.loads(line))
            except Exception:
                continue
    # v5.4：报告统计与 probe-ledger 同源，避免 traffic=0 却列 5 条请求
    try:
        import ledger
        traffic_n = max(int(traffic_n or 0), len(ledger.read(target)))
    except Exception:
        pass
    return {
        "target": str(target),
        "_target_path": str(target),
        "manifest": manifest,
        "scope": scope,
        "findings": findings,
        "nodes": nodes,
        "traffic": traffic,
        "traffic_rows": traffic_n,
        "baseline": baseline,
        "generated": __import__("datetime").datetime.now().isoformat(timespec="seconds"),
    }


def split(data):
    confirmed = [f for f in data["findings"] if f.get("status") == "confirmed"]
    ruled_out = [f for f in data["findings"] if f.get("status") == "ruled_out"]
    open_gaps = [f for f in data["findings"] if f.get("status") == "open_proof_gap"]
    return confirmed, ruled_out, open_gaps


def coverage(data):
    """按 path 去重计算"测过/没测"；只报事实，不推断结论。"""
    import urllib.parse
    from collections import Counter
    seen = Counter()
    for r in data["traffic"]:
        url = str(r.get("url") or "")
        if not url:
            continue
        path = urllib.parse.urlsplit(url).path or "/"
        seen["%s %s" % (str(r.get("method") or "GET").upper(), path)] += 1
    nodes = {n["node_id"]: n.get("status") for n in data["nodes"]}
    return {
        "tested_surfaces": [{"surface": k, "count": v} for k, v in sorted(seen.items())],
        "node_status": nodes,
        "traffic_rows": data["traffic_rows"],
        "open_nodes": [k for k, v in nodes.items()
                       if v not in ("confirmed", "ruled_out")],
    }


class Reporter:
    name = "base"
    extension = ".txt"

    def render(self, data, observations_only=False):
        raise NotImplementedError
