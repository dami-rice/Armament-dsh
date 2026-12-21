#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""brief.py —— v7.4.0 有界角色上下文（只读）。

给 Planner/Worker/Verifier 一个可直接放进 prompt 的上下文包：
- planner: scope/goals/next/recent_done/traces/skills
- worker: intent + parents + why/falsify + card + trace + stop
- verifier: finding + evidence + verification + counterevidence
不读目标专有文件、不发包、不改状态。
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import goals  # noqa: E402
import graph  # noqa: E402
import ledger  # noqa: E402
import mission  # noqa: E402
import roles_runtime  # noqa: E402
import skill_broker  # noqa: E402
import state  # noqa: E402
from core.contracts import Target  # noqa: E402

MAX_TEXT = 500
MAX_ITEMS = 8
# v8.3.3 R3（KB-1/KB-7）：角色 brief 的字符预算（按打印后的 JSON 计）。
BRIEF_BUDGET = {"planner": 5200, "worker": 2650, "leader": 5200, "verifier": 5200}
READ_ONLY_METHODS = ("GET", "HEAD", "OPTIONS", "TRACE")


def _short(value, n=MAX_TEXT):
    text = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    return text[:n] + ("…" if len(text) > n else "")


def _guardrails(target):
    """v8.3.3 R3（KB-1/KB-7）：把约束里真正影响动作的口径带进 brief。

    裁剪 brief 时可以砍 traces/goals，但 guardrails（allowed methods +
    deny 关键词/方法/路径）永远保留：否则角色看不到红线，误撞约束。
    """
    import json as _json
    import constraints as _constraints
    root = Path(target)
    scope = {}
    try:
        sp = root / "scope.json"
        if sp.exists():
            scope = _json.loads(sp.read_text(encoding="utf-8")) or {}
    except Exception:
        scope = {}
    scope_methods = [str(m).upper() for m in (scope.get("allowed_methods") or [])
                     if str(m).strip()]
    try:
        data = _constraints.load(target)
    except Exception:
        data = {"allow": [], "deny": []}
    derived = []
    deny_keywords, deny_methods, deny_paths = [], [], []
    for r in data.get("allow") or []:
        kind, val = r.get("kind"), r.get("value")
        if kind == "method":
            vals = [str(x).upper() for x in val] if isinstance(val, (list, tuple)) \
                else [str(val).upper()]
            if any(v in ("READ_ONLY", "READONLY", "SAFE") for v in vals):
                derived.extend(READ_ONLY_METHODS)
            else:
                derived.extend(v for v in vals if v != "READ_ONLY")
        elif kind == "http":
            parts = str(val or "").split(None, 1)
            if parts:
                derived.append(parts[0].upper())
    for r in data.get("deny") or []:
        kind, val = r.get("kind"), r.get("value")
        if kind == "keyword" and str(val or "").strip():
            deny_keywords.append(str(val))
        elif kind == "method":
            vals = [str(x).upper() for x in val] if isinstance(val, (list, tuple)) \
                else [str(val).upper()]
            if any(v in ("READ_ONLY", "READONLY", "SAFE") for v in vals):
                deny_methods.extend(["POST", "PUT", "PATCH", "DELETE"])
            else:
                deny_methods.extend(vals)
        elif kind == "path" and str(val or "").strip():
            deny_paths.append(str(val))
    allowed = sorted(set(derived)) if derived else scope_methods
    out = {
        "allowed_methods": allowed,
        "scope_allowed_methods": scope_methods,
        "constraint_derived": bool(derived),
        "deny_keywords": deny_keywords[:40],
        "deny_methods": sorted(set(deny_methods)),
        "deny_paths": deny_paths[:20],
    }
    # 反向：scope / host_policy 允许但 constraints 禁止的冲突方法（口径不一致时提前暴露）
    conflict = set(scope_methods) & set(deny_methods)
    host_conflicts = []
    try:
        import host_policy
        for host, pol in (host_policy.policies(scope) or {}).items():
            pm = {str(m).upper() for m in (pol.get("methods") or []) if str(m).strip()}
            hit = sorted(pm & set(deny_methods))
            if hit:
                host_conflicts.append({"host": host, "methods": hit,
                                       "include_paths": list(pol.get("include_paths") or [])})
    except Exception:
        pass
    if conflict:
        out["method_conflict"] = sorted(conflict)
    if host_conflicts:
        out["host_method_conflict"] = host_conflicts
    return out


def _strip_frontmatter(text):
    text = str(text or "")
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) >= 3:
            return parts[2].lstrip()
    return text


def _scope(target):
    """v8.3.3 R3（KB-1）：不再把 scope.json 原文整段塞进 brief。

    只留判定用得到的字段；详细 host 策略按需 body scope-policy-explain 查询。
    """
    try:
        t = Target.from_path(target)
        raw = t.scope or {}
        hosts = t.hosts
        policies = {}
        try:
            import host_policy
            pols = host_policy.policies(raw)
            for k in list(pols)[:6]:
                pol = pols[k]
                policies[k] = {kk: (vv[:6] if isinstance(vv, list) else vv)
                               for kk, vv in pol.items()}
        except Exception:
            policies = {}
        scope_view = {
            "scheme": raw.get("scheme") or "http",
            "allowed_methods": [str(m).upper() for m in (raw.get("allowed_methods") or [])],
            "max_probes": raw.get("max_probes"),
            "rate_limit": raw.get("rate_limit") or {},
        }
        if policies:
            scope_view["host_policies"] = policies
        return {"hosts": hosts[:12], "host_count": len(hosts),
                "scope": scope_view}
    except Exception:
        return {"hosts": [], "host_count": 0, "scope": {}}


def _recent_done(target, limit=8):
    rows = [n for n in graph.load(target).values()
            if n.get("kind") == "intent"
            and n.get("state") in ("done", "blocked", "exhausted", "stopped")]
    rows.sort(key=lambda n: (n.get("completed_at") or "", n.get("id") or ""), reverse=True)
    out = []
    for n in rows[:limit]:
        p = n.get("payload") or {}
        out.append({
            "id": n.get("id"), "state": n.get("state"),
            "summary": _short(p.get("summary")),
            "finish_reason": _short(p.get("finish_reason"), 300),
            "verdict": p.get("verdict") or "",
            "tried": p.get("tried") or [],
            "remaining": _short(p.get("remaining"), 200),
            "blocked_by": _short(p.get("blocked_by"), 200),
            "skill_refs": p.get("skill_refs") or [],
            "parent_ids": n.get("parent_ids") or [],
            "completed_at": n.get("completed_at") or "",
        })
    return out


def _traces(target, intent_id="", limit=10):
    conn = state.connect(target)
    try:
        if intent_id:
            rows = conn.execute(
                "SELECT * FROM traces WHERE intent_id=? ORDER BY id DESC LIMIT ?",
                (str(intent_id), int(limit))).fetchall()
        else:
            rows = conn.execute("SELECT * FROM traces ORDER BY id DESC LIMIT ?",
                                (int(limit),)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _planner_budget(b):
    """2026-12-16：不再下发"全渗透余额"，只给每个 intent 的配额视图。

    Planner 应按目标覆盖面和每个 intent 的进展/剩余配额决定继续、暂停或
    追加预算，而不是按全局余额收口（全局没有总预算）。
    """
    if not isinstance(b, dict):
        return {}
    rows = []
    for it in (b.get("intents") or []):
        rows.append({
            "intent_id": it.get("intent_id") or "",
            "state": it.get("state") or "",
            "quota": int(it.get("quota") or 0),
            "used": int(it.get("used_actual") or it.get("used") or 0),
            "used_actual": int(it.get("used_actual") or it.get("used") or 0),
            "used_reported": int(it.get("used_reported") or 0),
            "reserved": int(it.get("reserved") or 0),
            "remaining": it.get("remaining"),
            "reconcile_warning": str(it.get("reconcile_warning") or ""),
            "summary": _short(it.get("summary") or "", 120),
        })
    return {"mode": "per_intent",
            "used": int(b.get("used") or 0),
            "used_actual": int(b.get("used_actual") or 0),
            "used_reported": int(b.get("used_reported") or 0),
            "used_attack": int(b.get("used_attack") or 0),
            "used_evidence": int(b.get("used_evidence") or 0),
            "intent_allocated": int(b.get("intent_allocated") or 0),
            "intent_used": int(b.get("intent_used") or 0),
            "reconcile_warnings": [
                {"intent_id": it.get("intent_id") or "",
                 "warning": str(it.get("reconcile_warning") or "")}
                for it in rows if it.get("reconcile_warning")
            ][:10],
            "intents": rows[:40],
            "note": "配额只扣 mproxy 实际流量 used_actual；DSH 估算只记 used_reported 供对照、不扣配额；预算按 intent 分配，全渗透没有总请求数上限，只由用户停止或目标达成结束"}


def _planner(target, scenario="", top=3):
    try:
        g = goals.summary(target)
    except Exception:
        g = {"total": 0, "open": 0, "goals": []}
    try:
        b = ledger.budget(target)
    except Exception:
        b = {}
    try:
        import body_api
        nx = body_api.next_actions(target, limit=top)
    except Exception as exc:
        nx = {"items": [], "error": str(exc), "must_dispatch": False, "blockers": []}
    goal_text = " ".join(str(x.get("text") or "") for x in (g.get("goals") or [])
                         if x.get("status") == "open")
    if not scenario:
        scenario = goal_text
        if nx.get("items"):
            first = nx["items"][0]
            scenario += " " + str(first.get("why") or "") + " " + str(first.get("trigger") or "")
    skills = skill_broker.brief_skills(target, scenario, role="planner", top=max(3, top))
    return {
        "schema": "body-brief/v1", "role": "planner",
        "target": _scope(target),
        "goals": g, "budget": _planner_budget(b),
        "next": {"must_dispatch": nx.get("must_dispatch"),
                 "items": nx.get("items") or [],
                 "blockers": nx.get("blockers") or [],
                 "active_intents": nx.get("active_intents", 0),
                 "open_goals": nx.get("open_goals", 0),
                 "plan_candidates": nx.get("plan_candidates", 0)},
        "recent_done": _recent_done(target),
        "traces": _traces(target, limit=8),
        "skills": skills,
        "instructions": [
            "没有 active intent 且 must_dispatch=true → 至少派 1 条意图。",
            "一次最多 4 条；同 fact + test_class 不重复。",
            "summary=动作+目标；why=为什么现在；falsify=什么算证伪。",
            "skill 只挂 1–2 个；优先用候选 skills 的 digest/requires，"
            "未命中先看 body skill matrix 的能力矩阵，不凭记忆编 payload。",
            "派单默认带 --candidate-id（来自 next/body candidates）；不发包；不写 fact/finding。",
        ],
    }


def _leader(target):
    """Leader 视图：只给授权/目标/态势/待决项，不给发包动作。

    Leader 不派 intent、不发包；需要执行时把摘要交给 Planner/Worker。
    """
    import body_api
    try:
        st = body_api.state(target)
    except Exception as exc:
        st = {"schema": "body-state/v1", "error": str(exc)}
    nodes = graph.load(target)
    open_intents = []
    for n in nodes.values():
        if n.get("kind") != "intent" or n.get("state") not in ("open", "running"):
            continue
        p = n.get("payload") or {}
        open_intents.append({
            "id": n.get("id"), "state": n.get("state"), "owner": n.get("owner") or "",
            "summary": _short(p.get("summary")), "test_class": p.get("test_class") or "",
            "parent_ids": n.get("parent_ids") or [],
        })
    open_intents.sort(key=lambda x: (x.get("state") != "running", x.get("id") or ""))
    findings = []
    for n in nodes.values():
        if n.get("kind") != "finding":
            continue
        p = n.get("payload") or {}
        findings.append({
            "id": n.get("id"), "state": n.get("state"),
            "title": _short(p.get("title") or p.get("summary"), 240),
            "status": p.get("status") or p.get("verdict") or "",
            "severity": p.get("severity") or "",
            "evidence": list(n.get("evidence") or [])[:3],
        })
    findings.sort(key=lambda x: (x.get("state") != "confirmed", x.get("id") or ""))
    try:
        cc = body_api.can_close(target)
    except Exception as exc:
        cc = {"close": False, "error": str(exc)}
    state_view = {k: st.get(k) for k in (
        "recon", "goals", "routes", "must_dispatch",
        "open_leads", "traffic", "ledger", "session")}
    cc_view = {k: cc.get(k) for k in (
        "close", "open_goals", "open_routes", "blocking_gaps",
        "rotation_candidates", "reason", "residual_reasons")}
    return {
        "schema": "body-brief/v1", "role": "leader",
        "target": _scope(target),
        "state": state_view,
        "goals": st.get("goals") or {},
        "open_intents": open_intents[:12],
        "findings": findings[:12],
        "can_close": cc_view,
        "instructions": [
            "你只对话、立目标、看摘要；不 gate/record/verify，不直接发包。",
            "需要执行时，把目标/打法写成自然语言交给 Planner；由 Planner 派 intent。",
            "scope、预算、目标变更由你确认；发现越界/超预算先停。",
            "结论以证据为准；confirmed 不是‘打过’，是‘有可复算证据’。",
        ],
    }


def _intent_budget_view(target, intent_id):
    """2026-12-16：单个 intent 的预算状态（只用于本意图，不是全渗透余额）。"""
    try:
        import ledger as _ledger
        ib = _ledger.intent_budget(target, intent_id)
        return {"quota": int(ib.get("quota") or 0),
                "used": int(ib.get("used_actual") or 0),
                "used_actual": int(ib.get("used_actual") or 0),
                "used_reported": int(ib.get("used_reported") or 0),
                "reserved": int(ib.get("reserved") or 0),
                "remaining": ib.get("remaining"),
                "reconcile_warning": str(ib.get("reconcile_warning") or "")}
    except Exception:
        return {}


def _worker(target, intent_id):
    if not intent_id:
        raise ValueError("worker brief 需要 --intent")
    node = graph.get(target, str(intent_id))
    if node is None or node.get("kind") != "intent":
        raise ValueError("intent 不存在: %s" % intent_id)
    p = node.get("payload") or {}
    parents = []
    nodes = graph.load(target)
    for pid in node.get("parent_ids") or []:
        pn = nodes.get(pid)
        if pn:
            parents.append(graph.brief(pn))
    cards, errors = [], []
    for sid in p.get("skill_refs") or []:
        try:
            card = skill_broker.show(target, sid, level="card")
            card["content"] = _strip_frontmatter(card.get("content"))
            if len(card["content"]) > 1200:
                card["content"] = card["content"][:1200] + "…"
            cards.append(card)
        except Exception as exc:
            errors.append({"id": sid, "error": str(exc)})
    candidates = []
    if not cards:
        try:
            candidates = skill_broker.brief_skills(
                target, " ".join([str(p.get("summary") or ""),
                                  str(p.get("test_class") or "")]),
                role="worker", top=3).get("items") or []
        except Exception:
            candidates = []
    return {
        "schema": "body-brief/v1", "role": "worker",
        "target": _scope(target),
        "intent": {
            "id": node.get("id"), "state": node.get("state"), "owner": node.get("owner"),
            "summary": p.get("summary") or "", "test_class": p.get("test_class") or "",
            "why": p.get("why") or "", "falsify": p.get("falsify") or "",
            "details": p.get("details") or "",
            "directions": p.get("directions") or [],
            "acceptance": p.get("acceptance") or "",
            "quota_probes": int(p.get("quota_probes") or 0),
            "budget_state": _intent_budget_view(target, str(node.get("id") or "")),
            "candidate_id": p.get("candidate_id") or "",
            "skill_refs": p.get("skill_refs") or [], "parent_ids": node.get("parent_ids") or [],
        },
        "parents": parents,
        "skills": cards, "skill_errors": errors, "skill_candidates": candidates,
        "traces": _traces(target, intent_id=node.get("id"), limit=10),
        "commands": [
            "body.py --target <T> --role <Worker槽位> brief --role worker --intent %s" % node.get("id"),
            "body.py --target <T> --role <Worker槽位> intent show --id %s" % node.get("id"),
            "body.py --target <T> --role <Worker槽位> trace add --id %s --text \"观察/假设/依据\"" % node.get("id"),
            "body.py --target <T> --role <Worker槽位> record --id %s --text \"证据摘要\" --evidence-path <path>" % node.get("id"),
            "body.py --target <T> --role <Worker槽位> finding --id %s --title \"阳性结论标题\" --severity medium --evidence-path <path>" % node.get("id"),
            "body.py --target <T> --role <Worker槽位> intent finish --id %s --state done --verdict confirm|ruled_out|open_proof_gap" % node.get("id"),
            "body.py --target <T> --role <Worker槽位> msg send --to Planner --kind status --text \"结果+下一步\"",
        ],
        "instructions": [
            "只做这一条 intent；越界线索只写 trace，不自己追；先读 skills/候选的 digest 与 requires。",
            "先完整阅读 intent 的 summary/details/directions/why/falsify/acceptance：这是 Planner 给你的详细任务书；directions 是 1–3 个参考假设/起点（不是必做 3 条清单），一条 intent 允许多方向多次发包，可按证据自主扩展，不是一次请求。",
            "每个方向完成后立刻写回证据/观察，不要攒到最后；第一次 403/404/302/空响应不等于路线已死，directions 内变体走完再下结论；未覆盖完写进 --remaining，不能伪判 ruled_out。",
            "只按该 intent 的 quota_probes 配额发包（起步 100，配额是给你这个意图的预算，不是全渗透上限）；配额只扣 mproxy 实际流量 used_actual，DSH 估算 used_reported 仅作对照不扣配额；出现新接口、200 差异、报错泄露、部分回显且配额用≥70%时，立刻用 msg 向 Planner 申请追加（body intent budget --id <id> --extend 100），不要自己改预算；遥遥无期则汇报让 Planner pause。",
            "risk=red 只取判据；risk=mixed 只做 allowed_actions 内动作；requires(write_auth/verifier/two_accounts) 不满足写 open_proof_gap。",
            "证据不足写 open_proof_gap，不把失败写 ruled_out；finish 只能 done/exhausted/blocked/stopped；完成后 skill log 并给 Planner 发 status。每完成 2–3 条 intent 用 role checkpoint --kind worker-summary --count <N> --text \"摘要\" 写检查点。",
        ] + (["方向缺失（缺 %s）：先回消息给 Planner 要方向/判据，不要自己猜攻击面。"
              % "、".join(p.get("direction_gaps") or ["why", "falsify"])]
             if p.get("direction_missing")
             else (["方向不完整（缺 %s）：优先补 --why；不阻塞本条 intent。"
                   % "、".join(p.get("direction_gaps") or [])]
                   if p.get("direction_gaps") else [])),
    }


def _verifier(target, finding_id):
    if not finding_id:
        raise ValueError("verifier brief 需要 --finding")
    node = graph.get(target, str(finding_id))
    if node is None or node.get("kind") != "finding":
        # 允许传 finding payload 里的 finding_id
        for n in graph.load(target).values():
            if n.get("kind") == "finding" and str((n.get("payload") or {}).get("finding_id")) == str(finding_id):
                node = n
                break
    if node is None or node.get("kind") != "finding":
        raise ValueError("finding 不存在: %s" % finding_id)
    p = node.get("payload") or {}
    counter = ""
    cp = ROOT / "knowledge" / "cards" / "counterevidence.md"
    if cp.exists():
        counter = _strip_frontmatter(cp.read_text(encoding="utf-8", errors="ignore"))
    return {
        "schema": "body-brief/v1", "role": "verifier",
        "target": _scope(target),
        "finding": {
            "id": node.get("id"), "state": node.get("state"),
            "title": p.get("title") or p.get("summary") or "",
            "status": p.get("status") or p.get("verdict") or "",
            "severity": p.get("severity") or "",
            "confidence": p.get("confidence") or "",
            "evidence": node.get("evidence") or p.get("evidence") or [],
            "verification": p.get("verification") or {},
        },
        "counterevidence": counter,
        "instructions": [
            "用独立路径复现或证伪；不与 Worker 共用证据路径。",
            "只有本次真实触发、可复算证据才 confirm。",
            "证伪即 dismiss；不把‘复现不了’当‘没洞’。",
            "读/写/PoC/参数变体/影响面扩线都可独立复现，按 scope/constraints；写操作走 scope-check/gate（scope 内直接放行，不等人工审批）；WAF 换编码/方法/入口继续验证。",
        ],
    }


def _size(data):
    import json
    return len(json.dumps(data, ensure_ascii=False, indent=2))


def _trim_to_budget(role, data, budget):
    """v8.3.3 R3（KB-1/KB-7）：按优先级裁剪可变内容，永远不裁 guardrails。"""
    import json

    def over():
        return len(json.dumps(data, ensure_ascii=False, indent=2)) > int(budget)

    if not over():
        return data
    # 1) traces 最先裁，再 recent_done
    data["traces"] = (data.get("traces") or [])[:2]
    if over() and "recent_done" in data:
        data["recent_done"] = (data.get("recent_done") or [])[:2]
    if over():
        data["traces"] = []
    if over() and "recent_done" in data:
        data["recent_done"] = []
    # 2) skills：保留 id/title/risk/requires/why/关键判据，逐步缩短正文
    def _shrink_items(items, limit):
        out = []
        for it in items or []:
            row = dict(it)
            for k in ("digest", "content"):
                if k in row and isinstance(row[k], str) and len(row[k]) > limit:
                    row[k] = row[k][:limit] + "…"
            out.append(row)
        return out
    def _items_of(key):
        val = data.get(key)
        if isinstance(val, dict):
            return val.get("items")
        if isinstance(val, list):
            return val
        return None

    def _set_items(key, items):
        if isinstance(data.get(key), dict):
            data[key]["items"] = items
        else:
            data[key] = items

    if over() and _items_of("skills") is not None:
        _set_items("skills", _shrink_items(_items_of("skills"), 320))
        if _items_of("skill_candidates") is not None:
            _set_items("skill_candidates", _shrink_items(_items_of("skill_candidates"), 260))
    if over() and _items_of("skills") is not None:
        for it in _items_of("skills"):
            for k in ("digest", "content"):
                if k in it and it[k]:
                    it[k] = _short(it[k], 120)
        if _items_of("skill_candidates") is not None:
            _set_items("skill_candidates", (_items_of("skill_candidates") or [])[:1])
    # 3) next / goals / parents
    if over() and isinstance(data.get("next"), dict):
        nx = data["next"]
        nx["items"] = [
            {k: v for k, v in it.items()
             if k in ("source", "id", "candidate_id", "test_class", "why", "trigger",
                      "priority", "suggested_command")}
            for it in (nx.get("items") or [])[:2]]
        nx["blockers"] = [_short(x, 120) for x in (nx.get("blockers") or [])[:4]]
    if over() and isinstance(data.get("goals"), dict):
        g = data["goals"]
        g["goals"] = [
            {"id": x.get("id"), "status": x.get("status"),
             "text": _short(x.get("text"), 100)}
            for x in (g.get("goals") or [])[:4]]
    if over() and "parents" in data:
        compact_parents = []
        for p in (data.get("parents") or [])[:1]:
            row = {k: p.get(k) for k in ("id", "kind", "state", "summary")
                   if k in p}
            row["summary"] = _short(row.get("summary"), 100)
            compact_parents.append(row)
        data["parents"] = compact_parents
    if over() and isinstance(data.get("target"), dict):
        t = data["target"]
        t["hosts"] = (t.get("hosts") or [])[:4]
        if isinstance(t.get("scope"), dict):
            t["scope"].pop("host_policies", None)
            t["scope"].pop("rate_limit", None)
            t["scope"].pop("allowed_methods", None)   # guardrails 里有 allowed_methods
    # 4) mission：保留 present/confirmed/role_runtime，裁 objectives/describe
    if over() and isinstance(data.get("mission"), dict):
        m = data["mission"]
        for k in ("scope", "cautions", "budget", "forbidden"):
            if isinstance(m.get(k), list):
                m[k] = [_short(x, 80) for x in m[k][:2]]
        if isinstance(m.get("objectives"), list):
            m["objectives"] = m["objectives"][:2]
            for o in m["objectives"]:
                for kk in ("success", "evidence", "stop", "text"):
                    if kk in o:
                        o[kk] = _short(o.get(kk), 80)
    # 4) 结构压缩：skills 只留有判定价值的键，mission/role_runtime 只留关键字段
    if over() and _items_of("skills") is not None:
        keep = ("id", "title", "risk", "requires", "test_classes", "allowed_actions",
                "why", "score", "digest", "content")
        compact = []
        for it in _items_of("skills"):
            row = {k: it[k] for k in keep if k in it}
            for k in ("digest", "content"):
                if k in row and isinstance(row[k], str) and len(row[k]) > 160:
                    row[k] = _short(row[k], 160)
            compact.append(row)
        _set_items("skills", compact)
        if isinstance(data.get("skills"), dict):
            for k in ("scenario", "count", "fallback", "note"):
                data["skills"].pop(k, None)
        if isinstance(data.get("skill_candidates"), dict):
            for k in ("scenario", "count", "fallback", "note"):
                data["skill_candidates"].pop(k, None)
    if over() and _items_of("skill_candidates") is not None:
        rows = []
        for it in _items_of("skill_candidates")[:2]:
            row = {k: it[k] for k in ("id", "title", "risk", "requires",
                                      "test_classes", "why", "digest") if k in it}
            for k in ("digest", "content"):
                if k in row and isinstance(row[k], str):
                    row[k] = _short(row[k], 140)
            rows.append(row)
        _set_items("skill_candidates", rows)
    if over() and isinstance(data.get("skill_candidates"), dict):
        for k in ("scenario", "count", "fallback", "note"):
            data["skill_candidates"].pop(k, None)
    if over() and isinstance(data.get("skills"), dict) and not _items_of("skills"):
        data["skills"] = []
    if over() and isinstance(data.get("mission"), dict):
        m = data["mission"]
        keep_m = ("present", "confirmed", "stale", "phase", "enforcement",
                  "scope", "forbidden", "cautions", "roles", "objectives",
                  "role_runtime")
        for k in list(m):
            if k not in keep_m:
                m.pop(k, None)
        if isinstance(m.get("objectives"), list):
            m["objectives"] = [{"id": o.get("id"), "text": _short(o.get("text"), 60)}
                               for o in m["objectives"][:2]]
        if isinstance(m.get("roles"), dict):
            m["roles"] = {"leader": m["roles"].get("leader"),
                          "subagents": m["roles"].get("subagents")}
    if over() and isinstance(data.get("role_runtime"), dict):
        rr = data["role_runtime"]
        keep_rr = ("ok", "configured", "strict", "required", "ready",
                   "can_dispatch", "can_probe", "can_verify", "stage", "phase",
                   "missing", "solo_ready")
        data["role_runtime"] = {k: rr[k] for k in keep_rr if k in rr}
    if over() and isinstance(data.get("next"), dict):
        nx = data["next"]
        nx["items"] = nx.get("items", [])[:2]
        nx["blockers"] = [_short(x, 96) for x in nx.get("blockers", [])[:3]]
        nx.pop("pending_command", None)
    if over() and isinstance(data.get("goals"), dict):
        g = data["goals"]
        if isinstance(g.get("goals"), list):
            g["goals"] = g["goals"][:2]
    if over() and isinstance(data.get("target"), dict):
        t = data["target"]
        if isinstance(t.get("scope"), dict):
            t["scope"].pop("host_policies", None)
            t["scope"].pop("rate_limit", None)
    if over() and isinstance(data.get("role_runtime"), dict):
        rr = data["role_runtime"]
        data["role_runtime"] = {k: rr[k] for k in (
            "ready", "can_dispatch", "can_probe", "can_verify", "stage", "phase")
            if k in rr}
    if over() and isinstance(data.get("mission"), dict):
        m = data["mission"]
        m["forbidden"] = [_short(x, 60) for x in (m.get("forbidden") or [])[:2]]
        m.pop("objectives", None)
    if over() and isinstance(data.get("parents"), list):
        data["parents"] = [{k: p.get(k) for k in ("id", "kind", "state") if k in p}
                           for p in data["parents"][:1]]
    if over() and isinstance(data.get("instructions"), list):
        data["instructions"] = [_short(x, 100) for x in data["instructions"][:2]]
    if over() and isinstance(data.get("target"), dict):
        data["target"].pop("host_count", None)
        if isinstance(data["target"].get("scope"), dict):
            data["target"]["scope"].pop("max_probes", None)
            data["target"]["scope"].pop("scheme", None)
    # 5) 兜底：按长度反复截断最长的非 guardrails 字符串
    guard = data.get("guardrails")
    for _ in range(40):
        if not over():
            break
        longest = [None, None, 0]

        def walk(node, path):
            if isinstance(node, dict):
                for k, v in node.items():
                    if path == [] and k in ("guardrails", "role_runtime"):
                        continue
                    walk(v, path + [k])
            elif isinstance(node, list):
                for i, v in enumerate(node):
                    walk(v, path + [i])
            elif isinstance(node, str) and len(node) > longest[2] and len(node) > 60:
                longest[0], longest[1], longest[2] = path, node, len(node)
        walk(data, [])
        if longest[0] is None:
            break
        cur = data
        for step in longest[0][:-1]:
            cur = cur[step]
        cur[longest[0][-1]] = longest[1][:max(60, int(len(longest[1]) * 0.6))] + "…"
    data["guardrails"] = guard     # 保证裁剪不会误伤 guardrails
    return data


def build(target, role, intent="", finding="", scenario="", top=3):
    role = str(role or "").strip().lower()
    if role == "leader":
        data = _leader(target)
    elif role == "planner":
        data = _planner(target, scenario=scenario, top=top)
    elif role == "worker":
        data = _worker(target, intent)
    elif role == "verifier":
        data = _verifier(target, finding)
    else:
        raise ValueError("role 只能是 leader/planner/worker/verifier")
    data["guardrails"] = _guardrails(target)
    rr = roles_runtime.status(target)
    # 只留判定用得到的字段，避免 brief 被角色态/扫描队列撑爆
    data["role_runtime"] = {
        k: rr.get(k) for k in (
            "schema", "ok", "configured", "strict", "required", "workers",
            "worker_pool_size", "workers_active", "workers_missing", "ready",
            "self_ready", "fleet_ready", "can_dispatch", "can_probe", "can_verify",
            "stage", "phase", "missing", "missing_verify", "solo_ready",
            "verifier_hint") if k in rr}
    full_mission = mission.brief(target)
    m = {
        "present": full_mission.get("present"),
        "confirmed": full_mission.get("confirmed"),
        "stale": full_mission.get("stale"),
        "phase": full_mission.get("phase"),
        "forbidden": [_short(x, 100) for x in (full_mission.get("forbidden") or [])[:4]],
        "role_runtime": {"ready": (full_mission.get("role_runtime") or {}).get("ready")},
    }
    if role in ("planner", "leader", "verifier"):
        m["objectives"] = [
            {"id": o.get("id"), "text": _short(o.get("text"), 80),
             "success": _short(o.get("success"), 80)}
            for o in (full_mission.get("objectives") or [])[:3]]
    if not full_mission.get("present"):
        m = {"present": False, "confirmed": False, "stale": False,
             "role_runtime": {"ready": (full_mission.get("role_runtime") or {}).get("ready")}}
    data["mission"] = m
    data["brief_budget"] = BRIEF_BUDGET.get(role, 5200)
    data = _trim_to_budget(role, data, BRIEF_BUDGET.get(role, 5600))
    data["brief_chars"] = _size(data)
    return data
