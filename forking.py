#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""forking.py —— v8.1.1 P2：预算总账与 fork 副本。

背景（v8.1.0 实测）：四个门是整目录拷贝，各自一份 probe-ledger，预算、
角色 token、审计归属全都各说各话：1259 + 173 = 1432 才是真实用量，但
没有任何一处能报出这个总数。

本模块只做两件事：
- ``budget_total()``：沿 parent_target 找到 root，再向下扫 fork，给出树形总账；
- ``fork()``：从 root 复制一份干净副本到 ``agent-targets/<vector>/``，
  写 parent_target/fork_id，配独立预算与独立角色计划。

只读为默认：budget_total 不修任何东西。
"""
import json
import os
import shutil
from pathlib import Path

import ledger
import target_paths

# fork 要复制的"配置/情报"，不复制"过程/证据"
COPY_FILES = ("target.json", "scope.json", "mission.json", "MISSION.md",
              "constraints.json", "frontier-profile.json")
COPY_DIRS = ("inventory", "recon")
FRESH_EMPTY = ("evidence", "reports")
FRESH_FILES = ("probe-ledger.jsonl", "graph.jsonl", "traffic.jsonl",
               "action-trace.jsonl", "messages.jsonl", "intent-queue.json",
               "tested-urls.json", "gates.json", "campaign.json")
MAX_DEPTH = 2


def _read(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _write(path, data):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name("%s.tmp.%d" % (p.name, os.getpid()))
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    os.replace(tmp, p)


def _tdir(target):
    return Path(target_paths.target_dir(target)).resolve()


def _manifest(tdir):
    return _read(Path(tdir) / "target.json", {}) or {}


def root_of(target):
    """沿 parent_target 向上找 root（最多 MAX_DEPTH 层，防环）。"""
    cur = _tdir(target)
    seen = set()
    for _ in range(MAX_DEPTH + 1):
        if str(cur) in seen:
            break
        seen.add(str(cur))
        m = _manifest(cur)
        parent = str(m.get("parent_target") or "").strip()
        if not parent:
            return cur
        cur = Path(parent).resolve()
    return cur


def _leaf_rows(tdir):
    used = 0
    for row in ledger.read(tdir):
        if ledger.is_reported_usage(row):
            continue
        if str(row.get("class") or "") == "evidence_fetch":
            continue
        used += 1
    contract = ledger.budget_contract(tdir)
    return used, contract


def budget_total(target):
    """树形预算总账：root + 所有 fork（agent-targets/*）。只读。"""
    root = root_of(target)
    tree = []
    used, contract = _leaf_rows(root)
    tree.append({"path": str(root), "used": used, "max": contract.get("max") or 0,
                 "role": "root", "diverged": bool(contract.get("diverged"))})
    forks_dir = root / "agent-targets"
    if forks_dir.is_dir():
        for d in sorted(forks_dir.iterdir()):
            if not d.is_dir():
                continue
            m = _manifest(d)
            if str(m.get("parent_target") or "").strip() and \
                    Path(str(m["parent_target"])).resolve() != root:
                continue
            f_used, f_contract = _leaf_rows(d)
            tree.append({"path": str(d), "used": f_used,
                         "max": f_contract.get("max") or 0,
                         "role": "fork", "fork_id": m.get("fork_id") or d.name,
                         "diverged": bool(f_contract.get("diverged"))})
    total_used = sum(x["used"] for x in tree)
    total_max = sum(x["max"] for x in tree)
    return {"schema": "budget-total/v1", "root": str(root),
            "used": used, "max": contract.get("max") or 0,
            "remaining": max(0, (contract.get("max") or 0) - used)
            if contract.get("max") else None,
            "tree": tree, "total_used": total_used, "total_max": total_max,
            "forks": max(0, len(tree) - 1)}


def _copy(src, dst):
    dst.mkdir(parents=True, exist_ok=True)
    for name in COPY_FILES:
        s = src / name
        if s.is_file():
            shutil.copy2(s, dst / name)
    for name in COPY_DIRS:
        s = src / name
        if s.is_dir():
            shutil.copytree(s, dst / name, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("*.tmp*", "*.bin"))
    for name in FRESH_EMPTY:
        (dst / name).mkdir(parents=True, exist_ok=True)
    for name in FRESH_FILES:
        p = dst / name
        if p.exists():
            p.unlink()


def fork(target, vector, budget=None, by="", source="", workers=1):
    """从 root 复制一份干净副本，配独立预算与独立角色计划。"""
    vector = str(vector or "").strip()
    if not vector or "/" in vector or "\\" in vector or vector in (".", ".."):
        raise ValueError("--vector 必须是单段目录名（字母/数字/-/_）")
    root = root_of(target)
    dst = root / "agent-targets" / vector
    if dst.exists():
        raise ValueError("fork 目录已存在: %s" % dst)
    _copy(root, dst)

    m = _manifest(dst)
    m["parent_target"] = str(root)
    m["fork_id"] = vector
    m["name"] = "%s-%s" % (m.get("name") or root.name, vector)
    m["forked_at"] = __import__("time").strftime("%Y-%m-%dT%H:%M:%S")
    _write(dst / "target.json", m)

    import mission
    out_budget = None
    if budget:
        out_budget = mission.set_budget(dst, int(budget), by=by or "fork",
                                        source=source or ("fork %s" % vector))
    # 独立角色计划：fork 有自己的 role_plan_id 与 receipt 文件，rotate 互不影响
    role_plan_id = ""
    try:
        import roles_runtime
        plan = roles_runtime.spawn_plan(dst, workers=int(workers or 1), force=True)
        role_plan_id = plan.get("role_plan_id") or ""
    except Exception as exc:
        role_plan_id = "ERROR:%s" % exc
    return {"schema": "fork/v1", "ok": True, "src": str(root), "fork": str(dst),
            "fork_id": vector, "parent_target": str(root),
            "budget": out_budget, "role_plan_id": role_plan_id,
            "hint": "fork 的账本/图/证据是空的；预算与角色 token 独立"}