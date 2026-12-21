#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""frontier.py —— 从 state.db 排出“下一跳”，但不执行.

它解决的问题不是“再多一个扫描器”，而是把宿主 agent 的判断力放在正确的位置：
  - 事实在 state.db；
  - 规则只负责把候选摆到桌面；
  - 候选必须说明假设、预期信号、预算、停止条件；
  - payload 与关键判断仍由人或宿主 agent 做。

用法:
  python3 frontier.py --target <dir>
  python3 frontier.py --target <dir> --limit 3 --json
  python3 frontier.py --target <dir> --write

安全边界:
  - 默认只读 state.db 和本地文件，不发包；
  - probe 类候选必须带 budget，且 budget 不得超过 scope 剩余；
  - 写操作候选默认 blocked；
  - do_not_retry 命中的候选不输出。
"""
import argparse
import json
import shlex
import sys
from pathlib import Path
from runtime_env import PYTHON, ROOT

sys.path.insert(0, str(ROOT))

import state  # noqa: E402
import ledger  # noqa: E402
import frontier_profile as profile  # noqa: E402
import target_paths  # noqa: E402


def _json_load(raw, default):
    try:
        return json.loads(raw or "")
    except Exception:
        return default


def load(target):
    target = Path(target)
    conn = state.connect(target)
    graph = state.graph_from_db(conn, target)
    methods = state.methods_from_db(conn)
    findings = [dict(r) for r in conn.execute("SELECT * FROM findings ORDER BY id").fetchall()]
    cp_row = conn.execute("SELECT * FROM checkpoints ORDER BY id DESC LIMIT 1").fetchone()
    cp = dict(cp_row) if cp_row else {}
    conn.close()

    sp = target_paths.scope_path(target)
    scope = _json_load(sp.read_text(encoding="utf-8") if sp.exists() else "", {})
    # P1-4：预算唯一口径是 probe-ledger.jsonl；traffic.jsonl 只展示。
    try:
        traffic = len(ledger.read(target))
    except Exception:
        traffic = 0
        tp = target / "traffic.jsonl"
        if tp.exists():
            traffic = sum(1 for line in tp.read_text(encoding="utf-8", errors="ignore").splitlines()
                          if line.strip())
    max_probes = int(scope.get("max_probes") or 0)
    remaining = max(0, max_probes - traffic) if max_probes else None
    dnr = _json_load(cp.get("do_not_retry_json"), [])
    return target, graph, methods, findings, cp, scope, traffic, max_probes, remaining, dnr


def _hit_dnr(text, dnr):
    t = (text or "").lower()
    for item in dnr:
        # do_not_retry 条目是长句；用“方法名/规则名”前缀做保守匹配
        token = str(item).split("（", 1)[0].split("(", 1)[0].strip()
        if token and token.lower() in t:
            return item
    return None


def _candidate(**kw):
    base = {
        "id": kw["id"], "type": kw["type"], "hypothesis": kw["hypothesis"],
        "preconditions": kw.get("preconditions", []),
        "expected_signal": kw.get("expected_signal", ""),
        "command": kw.get("command"),
        "local_action": kw.get("local_action"),
        "budget": int(kw.get("budget", 0)),
        "do_not_retry": [],
        "stop_if": kw.get("stop_if", ""),
        "owner": kw.get("owner", "host-agent"),
        "priority": int(kw.get("priority", 5)),
        "why_not_others": kw.get("why_not_others", ""),
        "evidence": kw.get("evidence", []),
        "action": kw.get("action"),
        "judge": kw.get("judge"),
    }
    return base


def _profile_candidates(target, nodes, scope, remaining, dnr):
    """把目标数据包里的 action 展开成候选；引擎不认具体节点名。"""
    try:
        prof = profile.load(target)
    except profile.ProfileError as e:
        return [], set(), [str(e)]
    cands, covered = [], set()
    for a in prof["actions"]:
        nid = a["node"]
        n = nodes.get(nid)
        if not n:
            continue
        statuses = a.get("when_status") or ["open_proof_gap"]
        if n.get("status") not in statuses:
            continue
        covered.add(nid)

        atype = a["type"]
        command, plan = a.get("command") or None, None
        action = None
        budget = int(a.get("budget", 0))
        # v4.1：通用 http/http_session 由 profile 直接展开成 Action；
        # 旧 probe-verify 才走 command/plan 渲染。
        if atype in ("http", "http_session"):
            try:
                action = profile.action_for(a, target, scope)
            except profile.ProfileError as e:
                cands.append(_candidate(
                    id="blocked:%s" % a["id"], type="blocked",
                    hypothesis=a.get("hypothesis", "") + "（http 动作非法）",
                    preconditions=["URL 必须在 scope 内"],
                    expected_signal="修正 frontier-profile.json",
                    command=None, budget=0, priority=int(a.get("priority", 6)),
                    stop_if=str(e),
                    why_not_others="profile 不能把请求打到 scope 外。"))
                continue
            if action:
                url = str((action.get("params") or {}).get("url") or "")
                if url in ledger.tested_urls(target):
                    # 已测 URL 不进 next（v3.7 去重口径）；不重复发包。
                    continue
            if not action:
                cands.append(_candidate(
                    id="blocked:%s" % a["id"], type="blocked",
                    hypothesis=a.get("hypothesis", "") + "（无法展开 action）",
                    expected_signal="检查 params",
                    command=None, budget=0, priority=int(a.get("priority", 6)),
                    stop_if="action 为空",
                    why_not_others="没有 Action 就不是候选。"))
                continue
        if atype == "probe-verify":
            if budget <= 0:
                cands.append(_candidate(
                    id=f"blocked:{a['id']}", type="blocked",
                    hypothesis=a.get("hypothesis", "") + "（profile 没有给正预算）",
                    preconditions=a.get("preconditions", []) + ["budget > 0"],
                    expected_signal="先补 action.budget，再谈发包",
                    command=None, budget=0, priority=int(a.get("priority", 6)),
                    stop_if="预算未定义",
                    why_not_others="没有预算的 probe 不是候选，是失控。",
                ))
                continue
            if remaining is not None:
                budget = min(budget, remaining) if budget else remaining
            action = None
            try:
                action = profile.action_for(a, target, scope)
            except profile.ProfileError as e:
                cands.append(_candidate(
                    id=f"blocked:{a['id']}", type="blocked",
                    hypothesis=a.get("hypothesis", "") + "（profile 命令非法）",
                    preconditions=["command 只走 probe.py"],
                    expected_signal="修正 frontier-profile.json",
                    command=None, budget=0, priority=int(a.get("priority", 6)),
                    stop_if=str(e),
                    why_not_others="profile 不能变成任意命令执行面。",
                ))
                continue
            # 通用 http/http_session Action 自带完整 URL，不需要 plan 文件；
            # 旧 probe 动作才要求 plan（它按落点清单批量 verify）。
            if not (isinstance(action, dict) and action.get("kind") in ("http", "http_session")):
                plan = profile.plan_for(a, target)
                if plan is None:
                    cands.append(_candidate(
                        id=f"blocked:{a['id']}", type="blocked",
                        hypothesis=a.get("hypothesis", "") + "（缺少 plan 文件）",
                        preconditions=a.get("preconditions", []) + ["plan 文件存在"],
                        expected_signal="先生成 plan，再验证落点",
                        command=None, budget=0, priority=int(a.get("priority", 6)),
                            stop_if="plan 不存在",
                        evidence=[n.get("evidence")] if n.get("evidence") else [],
                        why_not_others="没有 plan 就不发包。",
                    ))
                    continue
            command = profile.command_for(a, target, scope) if not action else None

        c = _candidate(
            id=a["id"], type=atype,
            hypothesis=a.get("hypothesis", ""),
            preconditions=a.get("preconditions", []),
            expected_signal=a.get("expected_signal", ""),
            command=command,
            local_action=a.get("local_action"),
            budget=budget,
            priority=int(a.get("priority", 5)),
            stop_if=a.get("stop_if", ""),
            owner=a.get("owner", "host-agent"),
            why_not_others=a.get("why_not_others", ""),
            evidence=a.get("evidence") or ([n.get("evidence")] if n.get("evidence") else []),
            action=action,
            judge=(action or {}).get("judge") if isinstance(action, dict) else None,
        )
        d = _hit_dnr(c["id"] + " " + c["hypothesis"], dnr)
        if d:
            c["do_not_retry"] = [d]
        else:
            cands.append(c)
    return cands, covered, prof.get("warnings", [])


def build(target):
    target = Path(target)
    if not target_paths.state_path(target).exists():
        return target, [_candidate(
            id="stop:no-state", type="stop",
            hypothesis="没有 state.db；先 state.py init/import，不要在没有事实的情况下发包。",
            preconditions=["state.db 存在"],
            expected_signal="state verify 通过后再重跑 frontier",
            command=None, budget=0, priority=9,
            stop_if="无状态即停",
            why_not_others="没有外置状态就不排下一跳。",
        )]
    target, graph, methods, findings, cp, scope, traffic, max_probes, remaining, dnr = load(target)
    nodes = graph.get("nodes", {})
    cands = []

    # 1) 已确认、但还没过正式闸门的 finding：这是通用收口规则，不认目标名
    for f in findings:
        if f.get("status") != "confirmed" or f.get("reportable"):
            continue
        cmd = "%s %s --target %s --finding-id %s" % (
            shlex.quote(PYTHON), shlex.quote(str(ROOT / "gate.py")),
            shlex.quote(str(target)), shlex.quote(str(f['id'])))
        c = _candidate(
            id=f"gate:{f['id']}", type="gate",
            hypothesis=f"{f['id']} 已确认，但还没有正式定级；先确认它是否可报，避免把“可达”写成“可利用”。",
            preconditions=["finding.status=confirmed", "gate_json 为空或 reportable=false"],
            expected_signal="gate 返回明确等级、证据缺口与 reportable",
            command=cmd, budget=0, priority=3,
            action={"kind": "gate", "params": {"finding_id": f["id"]},
                    "judge": "gate"},
            judge="gate",
            stop_if="gate 判定为水洞/需补证；补证后再重排",
            evidence=_json_load(f.get("evidence_json"), []),
            why_not_others="这是收口动作，不产生新请求；排在攻击候选之后。",
        )
        d = _hit_dnr(c["id"] + " " + c["hypothesis"], dnr)
        if d:
            c["do_not_retry"] = [d]
            continue
        cands.append(c)

    # 2) 目标数据包：只负责“节点 -> 下一跳”的映射；引擎不硬编码节点名
    pcands, covered, warnings = _profile_candidates(target, nodes, scope, remaining, dnr)
    cands.extend(pcands)

    # 3) 没有数据包覆盖的 open 节点：通用源码/证据复核；不猜具体利用
    for nid, n in nodes.items():
        if n.get("status") != "open_proof_gap" or nid in covered:
            continue
        c = _candidate(
            id=f"review-open:{nid}", type="source-review",
            hypothesis=f"{nid} 仍为 open_proof_gap，但 frontier-profile 没有给出下一跳；先复核它的证据、源码或响应语义。",
            preconditions=["只读本地证据/源码", "不新增目标请求"],
            expected_signal="确认它是 confirmed / ruled_out / open_source_gap；不要用猜测发包",
            local_action="读该节点的 evidence，检索源码/响应中的入口与前置；必要时补 frontier-profile action",
            command=None, budget=0, priority=6,
            stop_if="没有新事实就停；不要为了推进而随机发包",
            evidence=[n.get("evidence")] if n.get("evidence") else [],
            why_not_others="没有 profile 的情况下，先解释状态，不自动猜攻击面。",
        )
        d = _hit_dnr(c["id"] + " " + c["hypothesis"], dnr)
        if d:
            c["do_not_retry"] = [d]
            continue
        cands.append(c)

    # 4) 方法台账里“有 200 但无原语节点”的面，留给宿主看，不自动发包
    for svc, ms in methods.items():
        for m, r in ms.items():
            if not any(int(k, 0) == 200 for k in r.get("statuses", {}) if str(k).isdigit()):
                continue
            node_id = f"{svc}.{m}"
            if node_id in nodes:
                continue
            if not any(x in m.lower() for x in ("update", "save", "add", "upload", "delete", "reset")):
                continue
            c = _candidate(
                id=f"review-method:{node_id}", type="source-review",
                hypothesis=f"{node_id} 匿名返回过 200，但没有进入原语图；先确认它是否只是公开元数据，还是可写面。",
                preconditions=["只读源码/响应复核"],
                expected_signal="确认只读公开 / 可写但受约束 / 已有 finding",
                command=None, budget=0, priority=5,
                stop_if="确认只是公开元数据；不要因为 200 就当洞",
                why_not_others="已经有 200 的方法不需要再发包，先看语义。",
            )
            d = _hit_dnr(c["id"] + " " + c["hypothesis"], dnr)
            if d:
                c["do_not_retry"] = [d]
                continue
            cands.append(c)

    # 去重 + 排序；同一 id 只留优先级最高的一条
    seen, unique = set(), []
    for c in sorted(cands, key=lambda x: (x["priority"], x["id"])):
        if c["id"] in seen:
            continue
        seen.add(c["id"])
        unique.append(c)

    if not unique:
        unique = [_candidate(
            id="stop:no-candidate", type="stop",
            hypothesis="当前状态库没有可解释的下一跳；先补证据或更新 scope，不要随机发包。",
            preconditions=["state.db 已更新"],
            expected_signal="新增事实后重跑 frontier",
            command=None, budget=0, priority=9,
            stop_if="无候选即停",
            why_not_others="没有事实支撑的请求不算测试。",
        )]
    return target, unique


def render(target, cands):
    lines = [f"# frontier — {target}", ""]
    for c in cands:
        lines.append(f"## P{c['priority']} {c['id']} [{c['type']}]")
        lines.append(f"- 假设：{c['hypothesis']}")
        lines.append(f"- 前提：{'; '.join(c['preconditions']) or '无'}")
        lines.append(f"- 预期：{c['expected_signal']}")
        if c.get("command"):
            lines.append(f"- 命令：`{c['command']}`")
        if c.get("local_action"):
            lines.append(f"- 本地动作：{c['local_action']}")
        lines.append(f"- 预算：{c['budget']}")
        lines.append(f"- 停止：{c['stop_if']}")
        if c.get("why_not_others"):
            lines.append(f"- 为什么不是别的：{c['why_not_others']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main():
    ap = argparse.ArgumentParser(description="从 state.db 排下一跳（只读，不发包）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--limit", type=int, default=3)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--write", action="store_true", help="写 frontier.json")
    args = ap.parse_args()

    target, cands = build(args.target)
    out = cands[:max(1, args.limit)]
    if args.write:
        (Path(target) / "frontier.json").write_text(
            json.dumps({"target": str(target), "candidates": out}, ensure_ascii=False, indent=2),
            encoding="utf-8")
    if args.json:
        print(json.dumps({"target": str(target), "candidates": out}, ensure_ascii=False, indent=2))
    else:
        print(render(target, out), end="")
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 1:
        print(json.dumps({"selftest": "frontier.py: use --target <dir> --limit 3"}, ensure_ascii=False))
    else:
        sys.exit(main())
