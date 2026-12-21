# -*- coding: utf-8 -*-
"""recon.coverage —— 覆盖账本：reached / tested 分开，不合并成一个数。

v8.3.1：旧版 `endpoints_tested` 实际是"账本里出现过 URL"，不是"测过"；
25/25 与 params 0/70 同时出现，收口却当全覆盖。现在拆成：
  - endpoints_reached：有过观察（ledger 里出现）
  - endpoints_tested：至少一个参数有 confirmed/ruled_out 判据
  - params_tested：参数级判据
每个 gap 有原因和下一步；不写"全部测完"这种绝对结论。
"""
import json
from pathlib import Path

import read_context
import ledger

from .model import make_id, split_url


def _tested_param_ids(target):
    p = Path(target) / "verdicts.jsonl"
    if not p.exists():
        return set()
    out = set()
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            rec = json.loads(line)
        except Exception:
            continue
        pid = rec.get("param_id")
        if pid and rec.get("verdict") in ("confirmed", "ruled_out"):
            out.add(pid)
    return out


def _external_expected(target):
    """外部期望面（人工/指纹/任务书给的关键测试类），不依赖 Planner 是否想到。"""
    target = Path(target)
    for rel in ("expected-surface.json", "recon/expected-surface.json"):
        p = target / rel
        if not p.exists():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        rows = data.get("expected_classes") if isinstance(data, dict) else data
        if isinstance(rows, str):
            rows = [rows]
        out = []
        for item in rows or []:
            cls = str(item or "").strip().lower()
            if cls and cls not in out:
                out.append(cls)
        return sorted(out), rel
    return [], ""


def _verified(target):
    """独立复核层：读 graph.jsonl 里 verification.result=confirm 的 finding。"""
    target = Path(target)
    findings = 0
    eids, pids = set(), set()
    gp = target / "graph.jsonl"
    if not gp.exists():
        return {"findings": 0, "endpoints": 0, "params": 0, "endpoint_ids": [], "param_ids": []}
    for line in gp.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if rec.get("kind") == "header" or rec.get("kind") not in ("finding", "find"):
            continue
        pl = rec.get("payload") or {}
        ver = pl.get("verification") or rec.get("verification") or {}
        result = str(ver.get("result") or "").lower()
        if result not in ("confirm", "confirmed"):
            continue
        findings += 1
        if pl.get("endpoint_id"):
            eids.add(str(pl.get("endpoint_id")))
        if pl.get("param_id"):
            pids.add(str(pl.get("param_id")))
        note = pl.get("note")
        if isinstance(note, str) and note.strip().startswith("{"):
            try:
                nobj = json.loads(note)
                if nobj.get("endpoint_id"):
                    eids.add(str(nobj.get("endpoint_id")))
                if nobj.get("param_id"):
                    pids.add(str(nobj.get("param_id")))
            except Exception:
                pass
    return {"findings": findings, "endpoints": len(eids), "params": len(pids),
            "endpoint_ids": sorted(eids), "param_ids": sorted(pids)}


def _class_rows(target):
    """按测试类统计覆盖位图：planned ∪ verdicts ∪ external expected。"""
    target = Path(target)
    verdict_rows = []
    verdict_classes = set()
    p = target / "verdicts.jsonl"
    if p.exists():
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                rec = json.loads(line)
            except Exception:
                continue
            cls = str(rec.get("test_class") or "").strip().lower()
            if not cls:
                tid = str(rec.get("test_id") or "")
                cls = tid.split(".")[0].strip().lower() if tid else ""
            if cls:
                verdict_rows.append((cls, str(rec.get("verdict") or "")))
                verdict_classes.add(cls)
    # 计划类与收口判据来自 graph.jsonl 的 intent 快照；只读解析，不依赖 graph 模块。
    # v8.4.0 P2：body.py intent finish 只把 verdict 写进 graph（不写 verdicts.jsonl），
    # 旧实现只统计 verdicts.jsonl 会让 classes_tested 恒为 0、class_gap 永不消。
    planned = set()
    intent_latest = {}
    gp = target / "graph.jsonl"
    if gp.exists():
        for line in gp.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if rec.get("kind") == "header":
                continue
            if rec.get("kind") != "intent":
                continue
            iid = str(rec.get("id") or "")
            if iid:
                intent_latest[iid] = rec
            else:
                pl = rec.get("payload") or {}
                cls = str(pl.get("test_class") or "").strip().lower()
                if cls:
                    planned.add(cls)
                    v = str(pl.get("verdict") or "").strip().lower()
                    if rec.get("state") == "done" and v in ("confirmed", "ruled_out"):
                        verdict_rows.append((cls, v))
                        verdict_classes.add(cls)
    intent_verdict_classes = set()
    for rec in intent_latest.values():
        pl = rec.get("payload") or {}
        cls = str(pl.get("test_class") or "").strip().lower()
        if cls:
            planned.add(cls)
        v = str(pl.get("verdict") or "").strip().lower()
        if cls and rec.get("state") == "done" and v in ("confirmed", "ruled_out"):
            verdict_rows.append((cls, v))
            verdict_classes.add(cls)
            intent_verdict_classes.add(cls)
    external, external_rel = _external_expected(target)
    expected = sorted(planned | verdict_classes | set(external))
    tested = set()
    rows = {}
    for cls in expected:
        rows[cls] = {"expected": 1, "tested": False, "confirmed": 0,
                     "ruled_out": 0, "open_proof_gap": 0, "not_applicable": 0,
                     "bit": 0}
    for cls, v in verdict_rows:
        if cls not in rows:
            continue
        row = rows[cls]
        if v in ("confirmed", "ruled_out"):
            tested.add(cls)
            row["tested"] = True
            row["bit"] = 1
        if v in row:
            row[v] += 1
    total = len(expected)
    tested_n = len(tested)
    gap = round(1.0 - (tested_n / total), 4) if total else 0.0
    return {
        "expected_classes": expected,
        "tested_classes": sorted(tested),
        "tested_classes_bitmap": {c: rows[c]["bit"] for c in expected},
        "class_rows": rows,
        "classes_total": total,
        "classes_tested": tested_n,
        "class_gap": gap,
        "expected_source": {
            "planned": sorted(planned),
            "verdicts": sorted(verdict_classes),
            "intent_verdicts": sorted(intent_verdict_classes),
            "external": external,
            "external_file": external_rel,
            "external_present": bool(external),
        },
    }


# ---- v8.4.0 P2：覆盖口径 profile（静态站/单表单登录页不按 REST 参数面硬卡收口） ----
PROFILE_SCHEMA = "coverage-profile/v1"
PROFILE_MODES = ("web", "static")


def _target_json_path(target):
    return Path(target) / "target.json"


def get_profile(target):
    """读取 target.json 的 coverage_profile；缺省 web。只有显式 static 才降级参数/类阻塞。"""
    p = _target_json_path(target)
    mode, reason, by, at = "web", "", "", ""
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            data = {}
        raw = data.get("coverage_profile") if isinstance(data, dict) else None
        if isinstance(raw, dict):
            cand = str(raw.get("mode") or "web").strip().lower()
            if cand in PROFILE_MODES:
                mode = cand
            reason = str(raw.get("reason") or "")
            by = str(raw.get("set_by") or "")
            at = str(raw.get("set_at") or "")
        elif isinstance(raw, str) and raw.strip().lower() in PROFILE_MODES:
            mode = raw.strip().lower()
    return {"schema": PROFILE_SCHEMA, "mode": mode, "reason": reason,
            "set_by": by, "set_at": at}


def set_profile(target, mode, reason="", by=""):
    """设置覆盖口径。static 需给非空 reason，便于审计；只影响 can-close 阻塞口径，不改原始统计。"""
    import time
    mode = str(mode or "").strip().lower()
    if mode not in PROFILE_MODES:
        return {"schema": PROFILE_SCHEMA, "ok": False,
                "error": "coverage_profile 只支持 %s，收到 %r" % ("/".join(PROFILE_MODES), mode),
                "code": "BAD_COVERAGE_PROFILE"}
    reason = str(reason or "").strip()
    if mode == "static" and len(reason) < 4:
        return {"schema": PROFILE_SCHEMA, "ok": False,
                "error": "static 口径必须带 --reason（说明为何静态站/单表单不适用 REST 参数面）",
                "code": "PROFILE_REASON_REQUIRED"}
    p = _target_json_path(target)
    data = {}
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            data = {}
    if not isinstance(data, dict):
        data = {}
    data["coverage_profile"] = {
        "mode": mode, "reason": reason, "set_by": str(by or "user"),
        "set_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    import os
    os.replace(str(tmp), str(p))
    return {"schema": PROFILE_SCHEMA, "ok": True,
            "profile": get_profile(target)}


def compute(target, graph=None):
    """覆盖度计算入口。

    graph 缺省时自行构建 ReconGraph，并在读上下文内按 target 复用结果，
    避免 can_close / hypothesis / snapshot 对同一 target 各算一遍。
    显式传入 graph 的调用（crawl/ingest/测试）保持原语义，不读写上下文缓存。
    """
    if graph is None:
        key = ("recon.coverage", read_context.target_key(target))
        hit = read_context.lookup(key)
        if hit is not read_context._MISSING:
            return hit
        from .model import ReconGraph
        graph = ReconGraph(Path(target))
        result = _compute_impl(target, graph)
        read_context.put(key, result)
        return result
    return _compute_impl(target, graph)


def _compute_impl(target, graph):
    target = Path(target)
    tested = set(ledger.tested_urls(target))
    eps = list(graph.endpoints.values())
    endpoint_ids = {e["id"] for e in eps}
    # 只统计仍挂在现存端点上的参数；旧图删除端点后可能留下孤儿参数，
    # 不能把孤儿算进 params_total/endpoints_with_params。
    params = [p for p in graph.params.values()
              if p.get("endpoint_id") in endpoint_ids]
    tested_pids = _tested_param_ids(target)

    reached_eids = set()
    for e in eps:
        parts = split_url(e["url"])
        canonical = parts[4] if parts else e["url"]
        if e["url"] in tested or canonical in tested:
            reached_eids.add(e["id"])

    params_by_eid = {}
    for p in params:
        params_by_eid.setdefault(p.get("endpoint_id"), []).append(p)
    tested_eids = {
        eid for eid, rows in params_by_eid.items()
        if any(p["id"] in tested_pids for p in rows)
    }

    gaps = list(graph.gaps)
    for e in eps:
        if e["id"] in reached_eids:
            continue
        gid = make_id({"reason": "untested_endpoint", "ref": e["url"]})
        if not any(g["id"] == gid for g in gaps):
            gaps.append({"id": gid, "reason": "untested_endpoint",
                         "next": "recon.py crawl 或 oracles.py run（需授权额度）",
                         "evidence": (e["evidence"] or [""])[0], "ref": e["url"]})
    # 端点碰过但一个参数都没测：单独记一条，避免"URL 200 = 测过"。
    untouched_param_eids = sorted(
        eid for eid in reached_eids
        if params_by_eid.get(eid) and eid not in tested_eids)
    if untouched_param_eids:
        gid = make_id({"reason": "params_untested",
                       "refs": untouched_param_eids[:30]})
        if not any(g["id"] == gid for g in gaps):
            gaps.append({
                "id": gid, "reason": "params_untested",
                "next": "对已到达端点的参数补 confirmed/ruled_out 判据，"
                        "不要用端点 200 代替参数覆盖",
                "evidence": "recon/graph.json",
                "ref": ",".join(untouched_param_eids[:10]),
                "endpoints": len(untouched_param_eids),
                "params": sum(len(params_by_eid.get(x) or []) for x in untouched_param_eids),
            })

    total_eps = len(eps)
    total_params = len(params)
    params_tested_n = sum(1 for p in params if p["id"] in tested_pids)
    class_cov = _class_rows(target)
    verified = _verified(target)
    ratio_reached = round(len(reached_eids) / total_eps, 4) if total_eps else 0.0
    ratio_eps = round(len(tested_eids) / total_eps, 4) if total_eps else 0.0
    ratio_params = round(
        params_tested_n / total_params, 4
    ) if total_params else 0.0
    blind_spots = []
    if not class_cov["expected_source"]["external_present"]:
        blind_spots.append(
            "expected_classes 仅来自 intent/verdict（Planner 没派过的类不会进分母）；"
            "建议提供 expected-surface.json 或人工给关键测试类")
    if total_params and params_tested_n == 0:
        blind_spots.append("已有参数但尚无 confirmed/ruled_out 判据；参数覆盖面为 0")
    profile = get_profile(target)
    waived = []
    if profile["mode"] == "static" and len(reached_eids) > 0:
        if total_params and params_tested_n == 0:
            waived.append({
                "kind": "coverage", "id": "params-tested-0",
                "reason": profile["reason"] or "static coverage profile",
            })
        if class_cov["expected_classes"] and class_cov["class_gap"] > 0:
            waived.append({
                "kind": "coverage", "id": "class-coverage",
                "reason": profile["reason"] or "static coverage profile",
            })
    return {
        "schema": "recon-coverage/v1", "target": target.name,
        "profile": profile,
        "waived_blockers": waived,
        "assets_total": len(graph.assets),
        "endpoints_total": total_eps,
        "endpoints_reached": len(reached_eids),
        "endpoints_tested": len(tested_eids),
        "endpoints_with_params": len(params_by_eid),
        "params_total": total_params,
        "params_tested": params_tested_n,
        "layers": {
            "observed": {
                "endpoints": total_eps, "endpoints_total": total_eps,
                "params": total_params, "params_total": total_params,
                "ledger_reached": len(reached_eids),
                "note": "侦察图已发现/入库的端点与参数（来自账本、采集、证据/HTML 解析）；不代表测过",
            },
            "tested": {
                "endpoints": len(tested_eids), "endpoints_total": total_eps,
                "params": params_tested_n, "params_total": total_params,
                "classes": class_cov["classes_tested"],
                "classes_total": class_cov["classes_total"],
                "note": "至少一个参数有 confirmed/ruled_out 判据",
            },
            "verified": {
                "findings": verified["findings"],
                "endpoints": verified["endpoints"],
                "params": verified["params"],
                "note": "graph 中 verification.result=confirm 的 finding 覆盖",
            },
        },
        "out_of_scope_refs": list(graph.out_of_scope_refs),
        "unknown": list(graph.unknown),
        "gaps": gaps,
        "coverage_ratio": {"endpoints": ratio_eps,
                           "endpoints_reached": ratio_reached,
                           "params": ratio_params},
        "expected_classes": class_cov["expected_classes"],
        "tested_classes": class_cov["tested_classes"],
        "tested_classes_bitmap": class_cov["tested_classes_bitmap"],
        "class_rows": class_cov["class_rows"],
        "classes_total": class_cov["classes_total"],
        "classes_tested": class_cov["classes_tested"],
        "class_gap": class_cov["class_gap"],
        "expected_source": class_cov["expected_source"],
        "blind_spots": blind_spots,
        "note": "endpoints_tested 只算至少一个参数有判据的端点；"
                "endpoints_reached 只表示账本/采集里碰过 URL，不等于测过；"
                "class_gap=1-tested/expected（按 test_class 的 ruled_out/confirmed 判据）；"
                "layers.observed → tested → verified 是三层不同强度，不可互相替代。",
    }