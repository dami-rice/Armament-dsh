# -*- coding: utf-8 -*-
"""M7/M10：URL×参数 intent 队列 + ≤3 worker 原子领取。

队列单位是「URL 批次」，批次内每条 URL 保留自己的参数列表；Record 仍按
(intent_id, url_id, param) 三元组单调追加，禁止把多个 URL 合并成一条记录。
"""
import json
from collections import OrderedDict, defaultdict
from pathlib import Path

from . import inventory, paths

QUEUE = "intent-queue.json"
RECORDS = "intent-records.jsonl"
TMP_DIR = "tmp"
THREAT_PRIORITY = 0
PARAM_PRIORITY = 1
PLAIN_PRIORITY = 2


def _batch_size(priority):
    return 15 if priority == PLAIN_PRIORITY else 5


def _batch_id(kind, index):
    return "INT-%s-%03d" % (kind, index)


def _url_row(entry):
    return {"url_id": entry.get("url_id"), "url": entry.get("url"),
            "param_names": list(entry.get("param_names") or []),
            "param_count": int(entry.get("param_count") or len(entry.get("param_names") or []))}


def _chain_hint(rows):
    return {
        "note": "只按 URL 和参数取证；不要读取 finding/threat 的结论，避免锚定偏置",
        "urls": [{"url_id": r["url_id"], "url": r["url"], "params": r["param_names"]}
                 for r in rows],
    }


def build(target):
    entries = [e for e in inventory.entries(target)
               if e.get("in_scope", True) and str(e.get("category")) in ("page", "api")]
    # 威胁关联 URL 不重复进入普通批；按威胁优先、有参、无参三档。
    threat = [e for e in entries if e.get("threat_linked")]
    params = [e for e in entries if not e.get("threat_linked") and int(e.get("param_count") or 0) > 0]
    plain = [e for e in entries if not e.get("threat_linked") and int(e.get("param_count") or 0) == 0]
    batches = []

    def add_group(kind, group, priority):
        for offset in range(0, len(group), _batch_size(priority)):
            rows = [_url_row(e) for e in group[offset:offset + _batch_size(priority)]]
            if not rows:
                continue
            batches.append({
                "schema": "intent-batch/v1",
                "id": _batch_id(kind, len([b for b in batches if b["kind"] == kind]) + 1),
                "kind": kind,
                "priority": priority,
                "url_ids": [r["url_id"] for r in rows],
                "urls": rows,
                "chain_hint": _chain_hint(rows),
                "status": "pending",
                "claims": [],
                "created_at": paths.now_iso(),
            })

    add_group("threat", threat, THREAT_PRIORITY)
    add_group("param", params, PARAM_PRIORITY)
    add_group("plain", plain, PLAIN_PRIORITY)
    batches.sort(key=lambda b: (b["priority"], b["id"]))
    data = {"schema": "intent-queue/v1", "generated_at": paths.now_iso(),
            "count": len(batches), "batches": batches}
    paths.write_json(paths.target_dir(target) / QUEUE, data)
    inventory.mining_scope(target)
    return data


def load(target):
    data = paths.read_json(paths.target_dir(target) / QUEUE, {}) or {}
    if not data.get("batches"):
        data = build(target)
    return data


def next_batches(target, limit=1, include_claimed=False):
    data = load(target)
    rows = [b for b in data.get("batches") or []
            if include_claimed or b.get("status") == "pending"]
    rows.sort(key=lambda b: (b.get("priority", 99), b.get("id", "")))
    return rows[:max(0, int(limit))]


def _claim_count(data):
    return sum(len(b.get("claims") or []) for b in data.get("batches") or [])


def claim(target, intent_id, url_id, worker, session_slot):
    """原子领取一个 URL。worker 池 ≤3，同一 worker 同时只能持有一个 URL。"""
    root = paths.target_dir(target)
    lock = root / "queue.lock"
    with paths.file_lock(lock):
        data = load(target)
        if worker not in ("worker-1", "worker-2", "worker-3"):
            raise ValueError("worker 必须是 worker-1..worker-3")
        if _claim_count(data) >= 3 and not any(
                c.get("worker") == worker for b in data["batches"] for c in b.get("claims") or []):
            raise RuntimeError("worker 池已满（≤3）")
        for batch in data.get("batches") or []:
            if batch.get("id") != intent_id:
                continue
            if batch.get("status") == "done":
                raise RuntimeError("intent 已完成")
            if url_id not in (batch.get("url_ids") or []):
                raise RuntimeError("url_id 不属于该 intent")
            for c in batch.get("claims") or []:
                if c.get("url_id") == url_id:
                    raise RuntimeError("url 已被领取")
                if c.get("worker") == worker:
                    raise RuntimeError("worker 已持有其它 URL")
            claim_row = {"intent_id": intent_id, "url_id": url_id, "worker": worker,
                         "session_slot": session_slot, "claimed_at": paths.now_iso()}
            batch.setdefault("claims", []).append(claim_row)
            if all(u in [c.get("url_id") for c in batch["claims"]] for u in batch["url_ids"]):
                batch["status"] = "claimed"
            batch["updated_at"] = paths.now_iso()
            paths.write_json(root / QUEUE, data)
            return claim_row
    raise KeyError("intent 不存在: %s" % intent_id)


def release(target, intent_id, url_id):
    root = paths.target_dir(target)
    with paths.file_lock(root / "queue.lock"):
        data = load(target)
        for batch in data.get("batches") or []:
            if batch.get("id") == intent_id:
                batch["claims"] = [c for c in batch.get("claims") or [] if c.get("url_id") != url_id]
                if batch["claims"]:
                    batch["status"] = "claimed"
                else:
                    batch["status"] = "pending"
                paths.write_json(root / QUEUE, data)
                return True
    return False


def finish(target, intent_id):
    root = paths.target_dir(target)
    with paths.file_lock(root / "queue.lock"):
        data = load(target)
        for batch in data.get("batches") or []:
            if batch.get("id") == intent_id:
                batch["status"] = "done"
                batch["finished_at"] = paths.now_iso()
                paths.write_json(root / QUEUE, data)
                return True
    return False


def tmp_path(target, url_id, intent_id):
    p = paths.target_dir(target) / TMP_DIR / ("%s-%s" % (url_id, intent_id))
    paths.ensure_dir(p.parent)
    return p


def record_result(target, intent_id, url_id, param, result, evidence="", note=""):
    """按三元组单调追加；重复三元组直接拒绝，防止把多个 URL 合并。"""
    root = paths.target_dir(target)
    key = (str(intent_id), str(url_id), str(param or ""))
    data = load(target)
    batch = None
    for b in data.get("batches") or []:
        if b.get("id") == key[0]:
            batch = b
            break
    if batch is None:
        raise RuntimeError("intent 不存在: %s" % key[0])
    if key[1] not in (batch.get("url_ids") or []):
        raise RuntimeError("url_id 不属于该 intent: %s" % key[1])
    url_row = next((u for u in batch.get("urls") or [] if u.get("url_id") == key[1]), {})
    allowed = [str(p) for p in (url_row.get("param_names") or [])]
    if key[2] and key[2] not in allowed:
        raise RuntimeError("param 不属于该 URL: %s" % key[2])
    if not key[2] and allowed:
        raise RuntimeError("该 URL 有参数，必须指定 param")
    path = root / RECORDS
    for row in paths.read_jsonl(path):
        if (str(row.get("intent_id")), str(row.get("url_id")), str(row.get("param") or "")) == key:
            raise RuntimeError("重复的 (intent_id,url_id,param) 记录: %s" % (key,))
    row = {"schema": "intent-record/v1", "intent_id": key[0], "url_id": key[1],
           "param": key[2], "result": str(result), "evidence": str(evidence),
           "note": str(note), "created_at": paths.now_iso()}
    paths.append_jsonl(path, row)
    return row


def records(target):
    return paths.read_jsonl(paths.target_dir(target) / RECORDS)


def pending_count(target):
    return len([b for b in load(target).get("batches") or [] if b.get("status") == "pending"])


def unfinished_count(target):
    return len([b for b in load(target).get("batches") or [] if b.get("status") != "done"])


def summary(target):
    data = load(target)
    return {"count": len(data.get("batches") or []),
            "pending": len([b for b in data.get("batches") or [] if b.get("status") == "pending"]),
            "claimed": len([b for b in data.get("batches") or [] if b.get("status") == "claimed"]),
            "done": len([b for b in data.get("batches") or [] if b.get("status") == "done"]),
            "claims": _claim_count(data), "records": len(records(target))}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="intent queue (proto)")
    ap.add_argument("--target", required=True)
    ap.add_argument("cmd", choices=["build", "show", "next", "summary"])
    ap.add_argument("--limit", type=int, default=1)
    args = ap.parse_args()
    if args.cmd == "build":
        out = build(args.target)
    elif args.cmd == "next":
        out = next_batches(args.target, args.limit)
    elif args.cmd == "summary":
        out = summary(args.target)
    else:
        out = load(args.target)
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
