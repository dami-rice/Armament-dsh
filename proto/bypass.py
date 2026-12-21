# -*- coding: utf-8 -*-
"""M11：filtered 条目 → bypass-list.json，按漏洞类型分组、每批 ≤5 URL。"""
import json
import re
from collections import OrderedDict
from pathlib import Path

from . import inventory, paths

BYPASS = "bypass-list.json"
TECHNIQUES = "bypass-techniques.json"
BATCH_SIZE = 5


def _slug(text):
    s = re.sub(r"[^0-9A-Za-z]+", "-", str(text or "unknown")).strip("-").lower()
    return s or paths.safe_id(text, "", 8).lower()


def _rows(target):
    rows = []
    root = paths.target_dir(target)
    inv = {str(e.get("url_id")): e for e in inventory.entries(target)}
    for p in sorted((root / "vuln-matrix").glob("*.json")):
        data = paths.read_json(p, {}) or {}
        entries = data.get("entries") if isinstance(data, dict) else data
        if entries is None:
            entries = []
        for row in entries or []:
            if not isinstance(row, dict):
                continue
            if str(row.get("status") or "").lower() != "filtered":
                continue
            uid = str(row.get("url_id") or p.stem)
            entry = inv.get(uid) or {}
            rows.append({
                "url_id": uid,
                "url": row.get("url") or entry.get("url") or "",
                "param": str(row.get("param") or ""),
                "test_class": str(row.get("test_class") or row.get("vuln_type") or "unknown"),
                "note": row.get("note") or "",
            })
    return rows


def _techniques(target):
    return paths.read_json(paths.target_dir(target) / TECHNIQUES, {}) or {}


def build(target):
    rows = _rows(target)
    total = int((paths.read_json(paths.target_dir(target) / "mission.json", {}) or {}).get("budget_limit") or 0)
    budget_max = int(total * 0.20) if total else 0
    groups = OrderedDict()
    for row in rows:
        key = row["test_class"]
        groups.setdefault(key, [])
        if row not in groups[key]:
            groups[key].append(row)
    batches = []
    for cls, items in groups.items():
        # 同一 URL 多个参数合并到 URL 行，但本批 URL 数≤5。
        urls = OrderedDict()
        for item in items:
            urls.setdefault(item["url_id"], {"url_id": item["url_id"], "url": item["url"],
                                             "params": []})
            if item["param"] and item["param"] not in urls[item["url_id"]]["params"]:
                urls[item["url_id"]]["params"].append(item["param"])
        url_list = list(urls.values())
        for offset in range(0, len(url_list), BATCH_SIZE):
            chunk = url_list[offset:offset + BATCH_SIZE]
            if not chunk:
                continue
            n = len([b for b in batches if b["test_class"] == cls]) + 1
            batches.append({
                "schema": "bypass-batch/v1",
                "id": "BYP-%s-%03d" % (_slug(cls), n),
                "test_class": cls,
                "urls": chunk,
                "status": "pending",
                "attempts": 0,
                "breakthrough": 0,
                "success_techniques": [],
                "created_at": paths.now_iso(),
            })
    data = {"schema": "bypass-list/v1", "generated_at": paths.now_iso(),
            "budget": {"total": total, "max": budget_max, "used": len(paths.read_jsonl(
                paths.target_dir(target) / "bypass-records.jsonl"))},
            "count": len(batches), "batches": batches,
            "items": rows, "residual": []}
    paths.write_json(paths.target_dir(target) / BYPASS, data)
    return data


def load(target):
    data = paths.read_json(paths.target_dir(target) / BYPASS, {}) or {}
    if not data.get("batches"):
        data = build(target)
    return data


def next_batches(target, limit=1):
    data = load(target)
    tech = _techniques(target)
    rows = [b for b in data.get("batches") or [] if b.get("status") == "pending"]
    rows.sort(key=lambda b: b.get("id", ""))
    out = []
    for b in rows[:max(0, int(limit))]:
        b = dict(b)
        b["success_techniques"] = list(tech.get(b.get("test_class"), []))
        out.append(b)
    return out


def record(target, batch_id, url_id, param, result, technique="", evidence=""):
    """result=found|filtered；成功手法写进同一 test_class 的后续批次提示。"""
    root = paths.target_dir(target)
    data = load(target)
    batch = None
    for b in data.get("batches") or []:
        if b.get("id") == batch_id:
            batch = b
            break
    if batch is None:
        raise KeyError("bypass 批次不存在: %s" % batch_id)
    if batch.get("status") != "pending":
        raise RuntimeError("批次已收口: %s" % batch_id)
    budget = data.get("budget") or {}
    used = len(paths.read_jsonl(root / "bypass-records.jsonl"))
    if int(budget.get("max") or 0) and used >= int(budget["max"]):
        raise RuntimeError("bypass 独立预算已用尽: %s/%s" % (used, budget["max"]))
    if url_id not in [u.get("url_id") for u in batch.get("urls") or []]:
        raise RuntimeError("url_id 不属于该批次")
    batch["attempts"] = int(batch.get("attempts") or 0) + 1
    if str(result) == "filtered" and not evidence:
        raise RuntimeError("filtered 必须补 evidence（证明绕不过）")
    row = {"schema": "bypass-record/v1", "batch_id": batch_id, "url_id": url_id,
           "param": str(param or ""), "result": str(result), "technique": str(technique or ""),
           "evidence": str(evidence or ""), "created_at": paths.now_iso()}
    paths.append_jsonl(root / "bypass-records.jsonl", row)
    data.setdefault("budget", {})["used"] = used + 1
    if str(result) == "found" and technique:
        batch["breakthrough"] = int(batch.get("breakthrough") or 0) + 1
        tech = _techniques(target)
        tech.setdefault(batch["test_class"], [])
        if technique not in tech[batch["test_class"]]:
            tech[batch["test_class"]].append(technique)
        paths.write_json(root / TECHNIQUES, tech)
    # 该批所有 URL×param 都记录过，才算批次完成。
    attempted = set()
    for r in paths.read_jsonl(root / "bypass-records.jsonl"):
        if r.get("batch_id") == batch_id:
            attempted.add((str(r.get("url_id")), str(r.get("param") or "")))
    needed = set()
    for u in batch.get("urls") or []:
        for p in u.get("params") or [""]:
            needed.add((str(u.get("url_id")), str(p)))
    if needed and needed <= attempted:
        batch["status"] = "done"
        streaks = data.setdefault("streaks", {})
        cls = batch["test_class"]
        if int(batch.get("breakthrough") or 0) == 0:
            streak = int(streaks.get(cls) or 0) + 1
            streaks[cls] = streak
            batch["no_breakthrough_streak"] = 1
            if streak >= 2:
                for b in data["batches"]:
                    if b.get("test_class") == cls and b.get("status") == "pending":
                        b["status"] = "accepted_residual"
                        b["residual_note"] = "同类型连续 2 批无突破，转 accepted_residual"
                        data.setdefault("residual", []).append({
                            "batch_id": b["id"], "test_class": b["test_class"],
                            "reason_code": "accepted_residual",
                            "note": b["residual_note"]})
        else:
            streaks[cls] = 0
            batch["no_breakthrough_streak"] = 0
    paths.write_json(root / BYPASS, data)
    return {"record": row, "batch": batch, "residual": data.get("residual") or []}


def status(target):
    data = load(target)
    return {"count": len(data.get("batches") or []),
            "pending": len([b for b in data.get("batches") or [] if b.get("status") == "pending"]),
            "residual": data.get("residual") or [],
            "techniques": _techniques(target)}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="bypass list (proto)")
    ap.add_argument("--target", required=True)
    ap.add_argument("cmd", choices=["build", "show", "next", "status"])
    ap.add_argument("--limit", type=int, default=1)
    args = ap.parse_args()
    if args.cmd == "build":
        out = build(args.target)
    elif args.cmd == "next":
        out = next_batches(args.target, args.limit)
    elif args.cmd == "status":
        out = status(args.target)
    else:
        out = load(args.target)
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
