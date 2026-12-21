# -*- coding: utf-8 -*-
"""agent.hypothesis —— 从侦察图 + 测试目录 + 覆盖账本生成候选假设（P3-2）。

候选链：asset → endpoint → param → test_class。
按 风险 × 覆盖缺口 × 可达性 排序；同 endpoint 同类测试去重；
不生成范围外候选；不生成未在 catalog 的测试。只规划，不执行。
"""
import hashlib
import json
from pathlib import Path
from urllib.parse import parse_qs

import read_context
import target_paths
from oracles import registry
from recon import coverage as cov_mod
from recon.model import ReconGraph, split_url

RISK_WEIGHT = {"high": 3, "medium": 2, "low": 1}


def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _reachability(endpoint):
    if "unreachable" in (endpoint.get("tags") or []):
        return 0.2
    if endpoint.get("status") == 200:
        return 1.0
    if endpoint.get("status") is None:
        return 0.6  # planned，未观察
    if endpoint["status"] in (301, 302, 401, 403):
        return 0.5
    return 0.7


def _observed_query_params(target, graph, hosts):
    """从 traffic.jsonl 补回“图上没入库、但实际请求过”的 query 参数。

    F8：外部 agent 用 probe 发包后不一定回填 recon 图；只靠 graph.params
    会让 hypothesis 永远只看到一个带参端点。这里按 canonical URL 对齐
    已有 endpoint，只取参数名，不取历史 payload 值。
    """
    p = target_paths.traffic_path(target)
    if not p.exists():
        return {}
    by_canonical = {}
    for e in graph.endpoints.values():
        parts = split_url(e["url"])
        if parts:
            by_canonical[parts[4]] = e
    out = {}
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        url = str(row.get("url") or "")
        parts = split_url(url)
        if not parts or parts[1] not in hosts:
            continue
        e = by_canonical.get(parts[4])
        if e is None:
            continue
        for name in parse_qs(parts[3], keep_blank_values=True):
            if not str(name).strip():
                continue
            pid = "traffic-%s" % hashlib.sha1(
                ("%s|%s" % (e["id"], name)).encode("utf-8")).hexdigest()[:12]
            out.setdefault(e["id"], []).append({
                "id": pid, "endpoint_id": e["id"], "name": str(name),
                "location": "query", "type": "string", "required": False,
                "reflected": False, "source": "traffic", "evidence": [],
                "tags": [],
            })
    return out


_GATES = (
    "endpoints_total", "endpoints_out_of_scope", "endpoints_no_evidence",
    "endpoints_method_unsupported", "endpoints_no_params",
    "gate_endpoint_class_closed", "gate_param_class_closed",
    "gate_class_no_oracle", "gate_param_not_applicable",
    "gate_duplicate_candidate", "accepted",
)


def _new_funnel():
    return {"counts": {g: 0 for g in _GATES}, "samples": [], "_seen_gates": {}}


def _sample(funnel, gate, endpoint="", test_class="", param="", reason=""):
    """每个闸门最多留 3 条拒绝样本，防止 explain_plan 自身撑爆输出。"""
    seen = funnel["_seen_gates"]
    if seen.get(gate, 0) >= 3:
        return
    seen[gate] = seen.get(gate, 0) + 1
    funnel["samples"].append({"gate": gate, "endpoint": str(endpoint)[:160],
                              "test_class": str(test_class), "param": str(param)[:60],
                              "reason": str(reason)[:200]})


def explain_plan(target):
    """v8.3.2 R2-9（PL-1）：候选漏斗每一道闸门的计数 + 拒绝样本。

    “0 候选”过去不可诊断：到底图是空的、scope 没过、参数没抽到、还是被
    closed 集合抑制？explain_plan 把每一层砍掉多少、为什么砍，全部列出来。
    """
    res, funnel = _plan(target, with_funnel=True)
    return {"schema": "hypothesis-explain-plan/v1", "target": str(res.get("target") or ""),
            "candidates": len(res.get("candidates") or []),
            "not_applicable": res.get("not_applicable") or [],
            "gates": funnel["counts"], "samples": funnel["samples"]}


def plan(target):
    key = ("agent.hypothesis.plan", read_context.target_key(target), str(target))
    hit = read_context.lookup(key)
    if hit is not read_context._MISSING:
        return hit
    res, _funnel = _plan(target, with_funnel=False)
    read_context.put(key, res)
    return res


def _is_lab_target(target, scope):
    manifest = _read_json(Path(target) / "target.json", {}) or {}
    if not manifest.get("lab"):
        return False
    hosts = []
    for h in (scope.get("hosts") or []):
        if isinstance(h, dict):
            h = h.get("host") or h.get("hostname") or ""
        if str(h).strip():
            hosts.append(str(h))
    return bool(hosts) and all(
        h.split(":")[0].strip("[]") in ("127.0.0.1", "::1", "localhost")
        for h in hosts)


def _plan(target, with_funnel=False):
    target = Path(target)
    funnel = _new_funnel()
    graph = ReconGraph(target)
    # 读上下文内与其他模块共享覆盖度结果；scope 外也会自行构建 graph。
    coverage = cov_mod.compute(target)
    scope = _read_json(target_paths.scope_path(target), {}) or {}
    # idor-roles.json 与 target 无关，移出 endpoint×class×param 内层循环，
    # 否则大端点每个参数组合都重新读盘一次（审计实测 106 次 _read_json）。
    idor_roles = _read_json(target / "idor-roles.json", {}) or {}
    lab = _is_lab_target(target, scope)
    raw_hosts = {str(h).lower() for h in (scope.get("hosts") or [])}
    scheme = str(scope.get("scheme") or "http").lower()
    hosts = set(raw_hosts)
    # v8.3.1：split_url 会把默认端口补成 host:80/443；scope 只写主机名时
    # 必须补同型 host:port，否则候选层会把所有端点都跳过（图有、候选为 0）。
    for h in list(raw_hosts):
        if ":" not in h:
            hosts.add("%s:%d" % (h, 443 if scheme == "https" else 80))
    catalog = registry.load_catalog()
    import ledger
    tested_urls = set(ledger.tested_urls(target))
    closed = set()
    import state
    for it in state.intent_list(target):
        if it["status"] in ("done", "blocked", "exhausted"):
            # param_id 为空的是旧 intent/端点级结论：抑制整个 class；
            # 有 param_id 的只抑制该参数，不能一个 body 字段测完就封端点。
            closed.add((it["endpoint_id"], it["test_class"],
                        str(it.get("param_id") or "")))

    observed_params = _observed_query_params(target, graph, hosts)
    candidates = []
    not_applicable = []
    seen = set()
    oracle_objs = {}
    counts = funnel["counts"]
    for e in sorted(graph.endpoints.values(), key=lambda x: x["url"]):
        counts["endpoints_total"] += 1
        parts = split_url(e["url"])
        if not parts or parts[1] not in hosts:
            counts["endpoints_out_of_scope"] += 1
            _sample(funnel, "endpoints_out_of_scope", e["url"], reason="host 不在 scope")
            continue
        if not e["evidence"]:
            counts["endpoints_no_evidence"] += 1
            _sample(funnel, "endpoints_no_evidence", e["url"], reason="无证据来源")
            continue
        if e["method"] not in ("GET", "HEAD", "POST", "PUT", "PATCH"):
            counts["endpoints_method_unsupported"] += 1
            _sample(funnel, "endpoints_method_unsupported", e["url"],
                    reason="method=%s 不在可测集合" % e["method"])
            continue
        params = [p for p in graph.params.values() if p["endpoint_id"] == e["id"]
                  and p["location"] in ("query", "path", "body")]
        known = {(p.get("name"), p.get("location")) for p in params}
        for p in observed_params.get(e["id"], []):
            if (p.get("name"), p.get("location")) not in known:
                params.append(p)
                known.add((p.get("name"), p.get("location")))
        if not params:
            counts["endpoints_no_params"] += 1
            _sample(funnel, "endpoints_no_params", e["url"], reason="无 query/path/body 参数")
            continue
        gap = 0.0 if (e["url"] in tested_urls or parts[4] in tested_urls) else 1.0
        reach = _reachability(e)
        for entry in catalog["tests"]:
            cls = entry["test_class"]
            oracle_cls = registry.get_oracle(cls)
            if oracle_cls is None:
                # v8.3.1：catalog 有类但没有实现时，旧版直接 None() 让整个
                # plan 崩掉；这里跳过该测试类，保留其余候选。
                counts["gate_class_no_oracle"] += 1
                _sample(funnel, "gate_class_no_oracle", e["url"], cls,
                        reason="catalog 声明了该类但无 oracle 实现")
                continue
            oracle = oracle_objs.get(cls)
            if oracle is None:
                oracle = oracle_cls()
                oracle_objs[cls] = oracle
            risk_w = RISK_WEIGHT.get(entry.get("risk", "low"), 1)
            score = risk_w * (1.0 + gap) * reach
            # 命令注入面窄、命中价值高：对 cmd/exec 类参数优先测，避免被
            # 大量 sqli/xss 候选挤到预算末尾（D 系列跑测里曾整轮没轮到）。
            if cls == "cmdi":
                score += 1.5
            if (e["id"], cls, "") in closed:
                counts["gate_endpoint_class_closed"] += 1
                _sample(funnel, "gate_endpoint_class_closed", e["url"], cls,
                        reason="端点级 closed intent 抑制整个 class")
                continue
            # v8.3.1：候选粒度到参数。旧版 (endpoint,class) 只出一个参数，
            # 一个端点有 20 个 body 字段时也只测 1 个。
            for chosen in sorted(params, key=lambda x: (
                    0 if x["location"] == "query" else
                    1 if x["location"] == "path" else
                    2 if x["location"] == "body" else 3)):
                key = (e["id"], cls, chosen["id"])
                if key in closed:
                    counts["gate_param_class_closed"] += 1
                    _sample(funnel, "gate_param_class_closed", e["url"], cls,
                            chosen.get("name"), reason="该参数+class 已有终态 intent")
                    continue
                if key in seen:
                    counts["gate_duplicate_candidate"] += 1
                    _sample(funnel, "gate_duplicate_candidate", e["url"], cls,
                            chosen.get("name"), reason="同 (endpoint,class,param) 重复")
                    continue
                if not oracle.applicable(e, chosen, entry):
                    counts["gate_param_not_applicable"] += 1
                    _sample(funnel, "gate_param_not_applicable", e["url"], cls,
                            chosen.get("name"), reason="oracle.applicable=false")
                    continue
                # v8.4.1 R4（OR-1/PL-5）：缺前置不再生成假候选，显式 not_applicable
                req_ctx = {"target": target, "endpoint": e, "param": chosen,
                           "catalog_entry": entry, "test_class": cls, "lab": lab,
                           "extras": idor_roles,
                           "scope": scope}
                req = (oracle.requirements(req_ctx)
                       if hasattr(oracle, "requirements") else {"ok": True})
                if not req.get("ok"):
                    counts["gate_param_not_applicable"] += 1
                    reason = "not_applicable：缺 %s；%s" % (
                        "、".join(req.get("missing") or []),
                        req.get("fix") or "补齐前置配置")
                    _sample(funnel, "gate_param_not_applicable", e["url"], cls,
                            chosen.get("name"), reason=reason)
                    not_applicable.append({
                        "endpoint_id": e["id"], "param_id": chosen["id"],
                        "url": e["url"], "param": chosen["name"],
                        "test_class": cls, "status": "not_applicable",
                        "missing": req.get("missing") or [],
                        "config": req.get("config") or {},
                        "fix": req.get("fix") or "",
                    })
                    continue
                seen.add(key)
                counts["accepted"] += 1
                cand = {
                    "id": "I-%s-%s-%s" % (e["id"][:8], cls, chosen["id"][:6]),
                    "asset_id": e["asset_id"], "endpoint_id": e["id"],
                    "param_id": chosen["id"], "param_location": chosen.get("location") or "",
                    "param_source": chosen.get("source") or "",
                    "test_class": cls,
                    "test_id": entry["id"], "url": e["url"], "param": chosen["name"],
                    "expected_signal": entry["expected_signal"],
                    "stop_if": entry["ruled_out_signal"] + "；额度尽/GATE-2/异常即停",
                    "budget": entry["budget"], "risk": entry.get("risk", "low"),
                    "scope_check": "in_scope", "priority": round(score, 3),
                    "rationale": "风险=%s 覆盖缺口=%.1f 可达性=%.1f；%s"
                                 % (entry.get("risk"), gap, reach, entry["name"]),
                }
                if cls == "idor":
                    # 双角色双对象由用户提供（idor-roles.json），不猜
                    cand["extras"] = idor_roles
                candidates.append(cand)
    candidates.sort(key=lambda c: (-c["priority"], c["endpoint_id"], c["test_class"]))
    out = {"schema": "hypothesis-plan/v1", "target": target.name,
           "candidates": candidates,
           "not_applicable": not_applicable,
           "coverage": {"endpoints_total": coverage["endpoints_total"],
                        "endpoints_tested": coverage["endpoints_tested"],
                        "params_total": coverage["params_total"],
                        "params_tested": coverage["params_tested"],
                        "gaps": len(coverage["gaps"])}}
    if with_funnel:
        out["funnel"] = {"counts": dict(funnel["counts"]),
                         "samples": list(funnel["samples"])}
        return out, funnel
    return out, funnel