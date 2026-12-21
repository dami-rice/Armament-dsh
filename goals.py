#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""goals.py —— 目标态（v7.3）。

没有目标时只做覆盖；有目标时，**目标未达成，gap 集合不得为空**：
宿主 agent 必须继续换攻击面，只有所有合理路线都封锁并写清理由，才允许
`routes_exhausted`（不是 `no_gap`）。

文件：target/goals.json
  {"schema":"goals/v2","goals":[{"id","text","status":"open|met|abandoned",
    "metric","created_at","closed_at","closed_by","closed_reason","evidence"}]}

v7.3：不再要求人类签认；目标可由 agent 关闭，但必须给 reason 或 evidence。
"""
import hashlib
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import ledger as ledger_mod
import target_paths  # noqa: E402

SCHEMA = "goals/v2"
LEGACY_SCHEMAS = ("goals/v1", SCHEMA)
DEFAULT_TEXT = "在 scope 内走透可发现入口，形成可复算的结论（不声称无洞）"


def _path(target):
    return Path(target_paths.target_dir(target)) / "goals.json"


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _read(target):
    p = _path(target)
    if not p.exists():
        return {"schema": SCHEMA, "goals": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {"schema": SCHEMA, "goals": []}
    data.setdefault("goals", [])
    # v7.3：旧 goals/v1 原样读入，下次写入时升到 v2（只加字段，不删）。
    if data.get("schema") in (None, "", "goals/v1"):
        data["schema"] = SCHEMA
    return data


def _write_atomic(target, data):
    """临时文件 + os.replace；并发读者永远看到完整 JSON。"""
    p = _path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name("%s.tmp.%d" % (p.name, os.getpid()))
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    os.replace(tmp, p)


def _write(target, data):
    with ledger_mod.exclusive(target, "goals"):
        _write_atomic(target, data)
    return data


def _mutate(target, fn):
    """锁内 read-modify-write；fn 返回 (data, result[, changed])。"""
    with ledger_mod.exclusive(target, "goals"):
        data = _read(target)
        out = fn(data)
        data, result = out[0], out[1]
        changed = out[2] if len(out) > 2 else True
        if changed:
            _write_atomic(target, data)
        return result


def _goal(text, metric="", goal_id="", vulnclass="", condition=""):
    return {"id": goal_id or ("G-%s" % hashlib.sha256(
                text.encode("utf-8")).hexdigest()[:8]),
            "text": text, "status": "open", "metric": metric or "",
            # v7.7.0 B2：目标 = 可核验的终态。vulnclass 是枚举，condition 是可判定条件。
            "vulnclass": str(vulnclass or ""), "condition": str(condition or ""),
            "created_at": _now(), "closed_at": "", "evidence": []}


def add(target, text, metric="", goal_id="", vulnclass="", condition=""):
    text = str(text or "").strip()
    if not text:
        raise ValueError("goal text 不能为空")

    def _apply(data):
        gid = goal_id or ("G-%s" % hashlib.sha256(text.encode("utf-8")).hexdigest()[:8])
        if any(g.get("id") == gid for g in data["goals"]):
            return data, data, False
        data["goals"].append(_goal(text, metric=metric, goal_id=gid,
                                   vulnclass=vulnclass, condition=condition))
        return data, data, True

    return _mutate(target, _apply)


def close(target, goal_id, status="met", evidence=None, by="", reason=""):
    if status not in ("met", "abandoned"):
        raise ValueError("status 只能是 met / abandoned（框架不宣布目标达成，除非你调用）")
    # 只要求 reason 或 evidence，防止空关；不再有授权人字段。
    evidence = list(evidence or [])
    if not str(reason or "").strip() and not evidence:
        raise ValueError("goal close 需要 --reason 或 --evidence（防止空关）")

    def _apply(data):
        for g in data["goals"]:
            if g.get("id") == goal_id:
                g["status"] = status
                g["closed_at"] = _now()
                g["closed_by"] = str(by or "")
                g["closed_reason"] = str(reason or "").strip()
                g["evidence"] = evidence
                return data, data, True
        raise ValueError("goal 不存在: %s" % goal_id)

    return _mutate(target, _apply)


def edit(target, goal_id, text=None, metric=None):
    """改目标文本/度量；不改状态。"""
    if text is None and metric is None:
        raise ValueError("goal edit 至少给 --text 或 --metric")

    def _apply(data):
        for g in data["goals"]:
            if g.get("id") == goal_id:
                if text is not None:
                    new_text = str(text).strip()
                    if not new_text:
                        raise ValueError("goal text 不能为空")
                    g["text"] = new_text
                if metric is not None:
                    g["metric"] = str(metric)
                g["updated_at"] = _now()
                return data, data, True
        raise ValueError("goal 不存在: %s" % goal_id)

    return _mutate(target, _apply)


def show(target, goal_id):
    for g in load(target).get("goals") or []:
        if g.get("id") == goal_id:
            return g
    raise ValueError("goal 不存在: %s" % goal_id)


def ensure_default(target):
    """没有任何目标时落一个覆盖目标；已有目标不覆盖。"""
    def _apply(data):
        if data["goals"]:
            return data, data, False
        data["goals"].append(_goal(DEFAULT_TEXT, metric="routes_exhausted_with_reasons"))
        return data, data, True

    return _mutate(target, _apply)


def load(target):
    data = ensure_default(target)
    return data


def unmet(target):
    return [g for g in load(target).get("goals") or [] if g.get("status") == "open"]


_VULN_ALIASES = {
    "sqli": "sql-injection", "sql_injection": "sql-injection",
    "weak-credentials": "weak-credential", "weak-password": "weak-credential",
    "default-credential": "weak-credential", "default-password": "weak-credential",
    "unauthorized-access": "unauth-access", "unauthorized_access": "unauth-access",
    "arbitrary-file-upload": "file-upload", "upload": "file-upload",
    "rce": "rce", "cmdi": "rce", "command-injection": "rce",
    "remote-code-execution": "rce",
    "lfi": "path-traversal", "directory-traversal": "path-traversal",
    "xss": "xss", "reflected-xss": "xss", "xss.reflected": "xss",
}
_NEGATIVE_TEXT_MARKERS = (
    "未发现", "未见", "无泄露", "未泄露", "不存在", "无漏洞", "无异常",
    "未越权", "无越权", "未发现越权", "无未授权", "无敏感", "无硬编码",
    "阴性", "基线核验", "401 基线", "401基线", "ruled_out", "排除漏洞",
)


def _norm_vulnclass(value):
    s = str(value or "").strip().lower().replace(" ", "-")
    return _VULN_ALIASES.get(s, s)


def finding_supports_goal(finding_node, goal):
    """判断一条 finding 是否能作为某个 goal 的达成依据。

    v8.4 修复：以前只要 finding.state=confirmed 且带 goal_id 就关目标，
    结果“匿名接口均 401”“静态 JS 未见泄露”“JSONP 水洞”这类阴性基线/
    观察事实把 vulnclass=sql-injection/file-upload 的目标全标成 met。
    这里要求：
      1) 目标声明的 vulnclass 必须与 finding.vulnclass 匹配（别名归一）；
      2) finding 不能显式标记为 observation/baseline/negative；
      3) 目标有 vulnclass 时，finding 标题/摘要不能是“未发现/无泄露/基线”
         这类阴性结论；纯观察只能满足没有 vulnclass 的通用目标。
    返回 (ok, reason)。
    """
    node = finding_node if isinstance(finding_node, dict) else {}
    if str(node.get("state") or "") != "confirmed":
        return False, "not_confirmed"
    payload = node.get("payload") or {}
    if payload.get("observation_only") is True \
            or str(payload.get("finding_nature") or "").lower() in (
                "observation", "baseline", "negative", "fact"):
        return False, "observation_only"
    g = goal if isinstance(goal, dict) else {}
    goal_cls = _norm_vulnclass(g.get("vulnclass"))
    finding_cls = _norm_vulnclass(payload.get("vulnclass"))
    if goal_cls:
        if not finding_cls:
            return False, "finding_without_vulnclass"
        if finding_cls != goal_cls:
            return False, "vulnclass_mismatch"
        text = " ".join(str(payload.get(k) or "") for k in (
            "title", "summary", "note", "conclusion")).lower()
        if any(mark.lower() in text for mark in _NEGATIVE_TEXT_MARKERS):
            return False, "negative_observation"
    return True, "ok"


def reopen_unproven(target):
    """把被“confirmed 阴性观察/错类 finding”误关成 met 的目标重新打开。

    只处理 closed_by=finding:<id> 的 met 目标；找不到 finding 或
    finding_supports_goal 判定不成立就恢复为 open，并把原闭合信息移到
    reopen_history 留痕。返回被重开的 goal 列表。
    """
    try:
        import graph
        nodes = graph.load(target) or {}
    except Exception:
        nodes = {}
    by_id = {}
    for nid, n in nodes.items():
        by_id[str(nid)] = n
        pl = n.get("payload") or {}
        for k in ("find_id", "finding_id"):
            if pl.get(k):
                by_id[str(pl.get(k))] = n

    reopened = []

    def _apply(data):
        for g in data.get("goals") or []:
            if g.get("status") != "met":
                continue
            closed_by = str(g.get("closed_by") or "")
            if not closed_by.startswith("finding:"):
                continue
            fid = closed_by.split(":", 1)[1].strip()
            node = by_id.get(fid)
            if node is None:
                ok, reason = False, "finding_not_found"
            else:
                ok, reason = finding_supports_goal(node, g)
            if ok:
                continue
            hist = list(g.get("reopen_history") or [])
            hist.append({
                "reopened_at": _now(),
                "previous_closed_at": g.get("closed_at") or "",
                "previous_closed_by": closed_by,
                "previous_closed_reason": g.get("closed_reason") or "",
                "previous_evidence": list(g.get("evidence") or []),
                "reason": "unproven_goal_closure:%s" % reason,
            })
            g["reopen_history"] = hist
            g["status"] = "open"
            g["closed_at"] = ""
            g["closed_by"] = ""
            g["closed_reason"] = "reopened_unproven:%s" % reason
            g["evidence"] = []
            reopened.append({"id": g.get("id"), "closed_by": closed_by,
                             "reason": reason})

        return data, data, bool(reopened)

    result = _mutate(target, _apply)
    return {"schema": "goals-reopen-unproven/v1", "reopened": list(reopened),
            "count": len(reopened), "changed": bool(reopened),
            "goals": list((result or {}).get("goals") or [])}


def try_close_by_finding(target, finding_node, require_verification=False):
    """v7.9.3：只有 finding 明确带 goal_id/goal_ids 时，才闭合对应目标。

    v7.7.2 曾按 vulnclass 全量闭合：一条 SQL 注入 finding 会把所有
    vulnclass=sqli 的 open goal 全部关掉，结论账本会被“同类目标”误伤。
    现在必须由写 finding 的人明确指向目标；没有 goal_id 只回候选，不改状态。
    """
    node = finding_node if isinstance(finding_node, dict) else {}
    if str(node.get("state") or "") != "confirmed":
        return {"closed": [], "reason": "not_confirmed"}
    if require_verification:
        ver = str((node.get("verification") or {}).get("result") or "")
        if ver != "confirm":
            return {"closed": [], "reason": "not_verified"}
    payload = node.get("payload") or {}
    raw = payload.get("goal_ids")
    if not raw:
        raw = payload.get("goal_id")
    if isinstance(raw, str):
        gids = [raw]
    elif isinstance(raw, (list, tuple, set)):
        gids = [str(x) for x in raw]
    else:
        gids = []
    gids = [x.strip() for x in gids if str(x).strip()]
    if not gids:
        candidates = [g.get("id") for g in load(target).get("goals") or []
                      if g.get("status") == "open"]
        return {"closed": [], "reason": "no_goal_id", "candidate_goals": candidates}
    fid = str(node.get("id") or "")
    closed, missing, rejected = [], [], []

    def _apply(data):
        for g in data.get("goals") or []:
            if g.get("status") != "open" or str(g.get("id") or "") not in gids:
                continue
            ok, why = finding_supports_goal(node, g)
            if not ok:
                rejected.append({"goal_id": g.get("id"), "reason": why})
                continue
            g["status"] = "met"
            g["closed_at"] = _now()
            g["closed_by"] = "finding:%s" % fid
            g["closed_reason"] = "confirmed finding %s（显式 goal_id，校验通过）" % fid
            ev = list(g.get("evidence") or [])
            if fid and fid not in ev:
                ev.append(fid)
            g["evidence"] = ev
            closed.append(g.get("id"))
        known = {str(g.get("id") or "") for g in data.get("goals") or []}
        missing.extend([x for x in gids if x not in known])
        return data, data, bool(closed) or bool(rejected)

    _mutate(target, _apply)
    out = {"closed": closed, "goal_ids": gids,
           "reason": "explicit_goal_id" if closed else (
               "goal_evidence_mismatch" if rejected else "explicit_goal_id")}
    if rejected:
        out["rejected"] = rejected
    if missing:
        out["missing_goal_ids"] = missing
    return out


def summary(target):
    goals = load(target).get("goals") or []
    return {"total": len(goals),
            "open": sum(1 for g in goals if g.get("status") == "open"),
            "met": sum(1 for g in goals if g.get("status") == "met"),
            "abandoned": sum(1 for g in goals if g.get("status") == "abandoned"),
            "goals": goals}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="目标态：list / add / edit / close / show")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    pa = sub.add_parser("add")
    pa.add_argument("--text", required=True)
    pa.add_argument("--metric", default="")
    pe = sub.add_parser("edit")
    pe.add_argument("--id", required=True)
    pe.add_argument("--text", default=None)
    pe.add_argument("--metric", default=None)
    pc = sub.add_parser("close")
    pc.add_argument("--id", required=True)
    pc.add_argument("--status", choices=["met", "abandoned"], default="met")
    pc.add_argument("--reason", default="")
    pc.add_argument("--evidence", action="append", default=[])
    pc.add_argument("--by", default="")
    ps = sub.add_parser("show")
    ps.add_argument("--id", required=True)
    sub.add_parser("ensure")
    sub.add_parser("reopen-unproven")
    args = ap.parse_args()
    if args.cmd == "reopen-unproven":
        print(json.dumps(reopen_unproven(args.target),
                         ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "list":
        print(json.dumps(summary(args.target), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "add":
        add(args.target, args.text, args.metric)
        print(json.dumps(summary(args.target), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "edit":
        print(json.dumps(edit(args.target, args.id, text=args.text,
                              metric=args.metric), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "close":
        close(args.target, args.id, args.status, evidence=args.evidence,
              by=args.by, reason=args.reason)
        print(json.dumps(summary(args.target), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "show":
        print(json.dumps(show(args.target, args.id), ensure_ascii=False, indent=2))
        return 0
    ensure_default(args.target)
    print(json.dumps(summary(args.target), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
