# -*- coding: utf-8 -*-
"""intent_dag.py —— P1-17：intent 依赖 DAG。

依赖可以写 intent id，也可以写“产物键”。产物键由 intent/finding 的
payload.produces 声明；只有产出它的 intent 已 done（或 finding 已 confirmed）
才算满足。依赖未满足时不能 claim，已 claim 的下游在上游失败时会被置 blocked。
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import graph  # noqa: E402


def _deps(node):
    return [str(x) for x in ((node.get("payload") or {}).get("depends_on") or [])
            if str(x).strip()]


def _produces(node):
    return [str(x) for x in ((node.get("payload") or {}).get("produces") or [])
            if str(x).strip()]


def produced(target, nodes=None):
    nodes = nodes or graph.load(target)
    out = set()
    for n in nodes.values():
        if n.get("kind") == "intent" and n.get("state") == "done":
            out.update(_produces(n))
        if n.get("kind") in graph.FINDING_KINDS and n.get("state") == "confirmed":
            out.update(_produces(n))
    return out


def status(target, intent_id):
    nodes = graph.load(target)
    node = nodes.get(intent_id)
    if not node:
        return {"ok": False, "code": "INTENT_NOT_FOUND", "intent": intent_id}
    prod = produced(target, nodes)
    rows = []
    for dep in _deps(node):
        if dep in nodes and nodes[dep].get("kind") == "intent":
            state = str(nodes[dep].get("state") or "")
            ok = state == "done"
            rows.append({"dep": dep, "kind": "intent", "state": state,
                         "satisfied": ok})
        else:
            ok = dep in prod
            rows.append({"dep": dep, "kind": "produces", "satisfied": ok})
    return {"schema": "intent-dag/v1", "ok": True, "intent": intent_id,
            "depends_on": _deps(node), "produces": _produces(node),
            "dependencies": rows,
            "satisfied": all(r.get("satisfied") for r in rows),
            "missing": [r["dep"] for r in rows if not r.get("satisfied")]}


def block_downstream(target, failed_id):
    """上游失败：所有直接/间接依赖它的 intent 置 blocked，并写明依赖原因。"""
    nodes = graph.load(target)
    failed = nodes.get(failed_id)
    if not failed:
        return []
    keys = set(_produces(failed)) | {failed_id}
    changed = []
    queue = [failed_id]
    while queue:
        cur = queue.pop(0)
        cur_node = nodes.get(cur) or failed
        keys |= set(_produces(cur_node)) | {cur}
        for n in nodes.values():
            if n.get("kind") != "intent" or n.get("id") in changed:
                continue
            if n.get("state") not in ("open", "running", "blocked"):
                continue
            deps = set(_deps(n))
            if failed_id not in deps and not (deps & keys):
                continue
            try:
                graph.update_node(
                    target, n["id"], state="blocked",
                    payload_merge={"blocked_by_dependency": failed_id,
                                   "dependency_reason":
                                       "上游 %s 未产出依赖项" % failed_id})
                changed.append(n["id"])
                nodes = graph.load(target)
                queue.append(n["id"])
            except Exception:
                pass
    return changed


def unblock_downstream(target, parent_id, by="Planner"):
    """B5：父意图恢复后，级联解除因它而被自动 block 的下游意图（blocked_by_dependency=parent_id）。"""
    nodes = graph.load(target)
    changed = []
    now = __import__("time").strftime("%Y-%m-%dT%H:%M:%S")
    for n in nodes.values():
        if n.get("kind") != "intent" or n.get("state") != "blocked":
            continue
        pl = n.get("payload") or {}
        if str(pl.get("blocked_by_dependency") or "") != str(parent_id or ""):
            continue
        try:
            graph.update_node(
                target, n["id"], state="open", owner="",
                payload_merge={"blocked_by_dependency": "",
                               "dependency_reason": "",
                               "blocked_by": "",
                               "unblocked_at": now,
                               "unblocked_by": str(by or "Planner"),
                               "unblocked_from": str(parent_id or "")})
            changed.append(n["id"])
        except Exception:
            pass
    return changed


def validate_dependencies(target, depends_on):
    nodes = graph.load(target)
    missing = [d for d in depends_on
               if str(d).startswith(("intent-", "in-")) and d not in nodes]
    if missing:
        raise ValueError("依赖的 intent 不存在: %s" % ",".join(missing))
    return True