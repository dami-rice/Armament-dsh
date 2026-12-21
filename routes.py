#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""routes.py —— 路线账本（v5.4）。

把「候选」上升为「路线」：一条路线 = 一个入口 + 一类打法（如
`/login` + `auth-form`、`/api/x` + `param-encoding`）。

状态：
  open       还可继续（有候选/未试完）
  done       走透且已收口（有结论或确认无更多变体）
  exhausted  预算/变体用尽，附 `reason`
  blocked    被 WAF/认证/网络硬阻，附 `reason` 与证据

调用方只有在**所有路线都不是 open**、且目标未达成时，才返回
`routes_exhausted`，并把每条路线的封锁理由写进 `route-exhaustion.json`。
"""
import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import target_paths  # noqa: E402

SCHEMA = "routes/v1"
OPEN, DONE, EXHAUSTED, BLOCKED = "open", "done", "exhausted", "blocked"


def _path(target):
    return Path(target_paths.target_dir(target)) / "routes.json"


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _read(target):
    p = _path(target)
    if not p.exists():
        return {"schema": SCHEMA, "routes": {}}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {"schema": SCHEMA, "routes": {}}
    data.setdefault("routes", {})
    return data


def _write(target, data):
    p = _path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def route_id(entry, klass):
    raw = "%s|%s" % (str(entry or ""), str(klass or ""))
    return "R-%s" % hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]


def touch(target, entry, klass, status=OPEN, reason="", evidence=None, family=""):
    data = _read(target)
    rid = route_id(entry, klass)
    rec = data["routes"].get(rid) or {
        "id": rid, "entry": str(entry or ""), "class": str(klass or ""),
        "family": family, "status": OPEN, "attempts": 0, "reason": "",
        "evidence": [], "created_at": _now(), "updated_at": _now()}
    rec["status"] = status
    rec["reason"] = reason or rec.get("reason") or ""
    rec["updated_at"] = _now()
    if evidence:
        rec["evidence"] = list(dict.fromkeys((rec.get("evidence") or []) + list(evidence)))
    data["routes"][rid] = rec
    _write(target, data)
    return rec


def attempt(target, entry, klass, evidence=None, verdict=None, reason=None):
    """记一次尝试；P1-5：已有终态（exhausted/blocked/done）不得被复活。"""
    data = _read(target)
    rid = route_id(entry, klass)
    rec = data["routes"].get(rid)
    if rec is None:
        rec = {"id": rid, "entry": entry, "class": klass, "family": "",
               "status": OPEN, "attempts": 0, "reason": "", "evidence": [],
               "created_at": _now(), "updated_at": _now()}
    rec["attempts"] = int(rec.get("attempts") or 0) + 1
    rec["last_verdict"] = verdict or rec.get("last_verdict") or ""
    if reason:
        rec["reason"] = str(reason)
    if rec.get("status") not in (EXHAUSTED, BLOCKED, DONE):
        if verdict in ("confirmed", "ruled_out"):
            rec["status"] = DONE
            rec["concluded_at"] = _now()
        else:
            rec["status"] = OPEN
    rec["updated_at"] = _now()
    if evidence:
        rec["evidence"] = list(dict.fromkeys((rec.get("evidence") or []) + list(evidence)))
    data["routes"][rid] = rec
    _write(target, data)
    return rec


def reopen(target, entry, klass, reason="", evidence=None):
    """P1-5：显式重开终态路线；必须给人读理由和证据。"""
    if not str(reason or "").strip():
        raise ValueError("reopen 必须提供 reason")
    if not evidence:
        raise ValueError("reopen 必须提供 evidence")
    data = _read(target)
    rid = route_id(entry, klass)
    rec = data["routes"].get(rid)
    if rec is None:
        raise ValueError("路线不存在: %s" % rid)
    rec["status"] = OPEN
    rec["reason"] = str(reason).strip()
    rec["reopened_at"] = _now()
    rec["updated_at"] = _now()
    rec["evidence"] = list(dict.fromkeys((rec.get("evidence") or []) + list(evidence)))
    data["routes"][rid] = rec
    _write(target, data)
    return rec


def get(target, rid):
    return _read(target)["routes"].get(rid)


def list_routes(target, status=None):
    rows = list(_read(target)["routes"].values())
    if status:
        rows = [r for r in rows if r["status"] == status]
    return sorted(rows, key=lambda r: (r.get("updated_at") or "", r["id"]), reverse=True)


def open_routes(target):
    return list_routes(target, OPEN)


def exhaustion(target, reason="no more variants"):
    """把所有 open 路线标成 exhausted 并写清单；返回清单。"""
    data = _read(target)
    out = []
    for rid, rec in data["routes"].items():
        if rec["status"] != OPEN:
            continue
        rec["status"] = EXHAUSTED
        rec["reason"] = rec.get("reason") or reason
        rec["updated_at"] = _now()
        out.append({"id": rid, "entry": rec["entry"], "class": rec["class"],
                    "reason": rec["reason"], "attempts": rec.get("attempts", 0),
                    "evidence": rec.get("evidence") or []})
    _write(target, data)
    payload = {"schema": "route-exhaustion/v1", "ts": _now(),
               "goal_status": "unmet", "routes": out,
               "note": "所有路线已封锁/用尽；不是“目标无漏洞”，是“当前打法走完”"}
    p = Path(target_paths.target_dir(target)) / "route-exhaustion.json"
    p.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return payload


def summary(target):
    rows = list_routes(target)
    counts = {s: sum(1 for r in rows if r["status"] == s) for s in (OPEN, DONE, EXHAUSTED, BLOCKED)}
    return {"total": len(rows), "counts": counts,
            "open": [r for r in rows if r["status"] == OPEN]}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="路线账本：list / reopen")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    pr = sub.add_parser("reopen")
    pr.add_argument("--entry", required=True)
    pr.add_argument("--class", dest="klass", required=True)
    pr.add_argument("--reason", required=True)
    pr.add_argument("--evidence", action="append", required=True)
    args = ap.parse_args()
    if args.cmd == "list":
        print(json.dumps(summary(args.target), ensure_ascii=False, indent=2))
        return 0
    try:
        rec = reopen(args.target, args.entry, args.klass,
                     reason=args.reason, evidence=args.evidence)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 2
    print(json.dumps({"ok": True, "route": rec}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
