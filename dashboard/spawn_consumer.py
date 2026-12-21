#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dashboard.spawn_consumer —— Leader 自动拉起 Worker 的 pending 卡消费器。

Dashboard 点击「拉起 Worker」/「重签角色」后，只负责生成一次性启动卡并写入
`state/dashboard-spawn-pending.json`。本模块给常驻 Leader 消费守护使用：

  --wait  : 阻塞等待新的 pending 卡；发现后把完整卡（含 must_run/nonce）写入
            `roles/<agent_slot>.json`，只向调用方返回不含 nonce 的摘要；
            期间持续刷新 `state/leader-spawn-consumer.json` 心跳。
  --ack   : 子代理创建成功或已启动后，从 pending 中移除该角色卡并写入
            `state/dashboard-spawn-consumed.json` 收据。
  --status: 查看 pending / consumed / 心跳（所有输出均不包含 nonce）。

Dashboard 的 actions.py 会读取同一份心跳文件来判断自动拉起守护是否在线。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from contextlib import contextmanager
from pathlib import Path

FRAMEWORK = Path(__file__).resolve().parents[1]
if str(FRAMEWORK) not in sys.path:
    sys.path.insert(0, str(FRAMEWORK))

SCHEMA_PENDING = "dashboard-spawn-pending/v1"
SCHEMA_CONSUMED = "dashboard-spawn-consumed/v1"
SCHEMA_HEARTBEAT = "leader-spawn-consumer/v1"


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _read_json(path: Path, default=None):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else default
    except Exception:
        return default


def _atomic_json(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp.%d" % os.getpid())
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _paths(target):
    tdir = Path(target).expanduser().resolve()
    state = tdir / "state"
    return {
        "target_dir": tdir,
        "pending": state / "dashboard-spawn-pending.json",
        "consumed": state / "dashboard-spawn-consumed.json",
        "heartbeat": state / "leader-spawn-consumer.json",
        "roles": tdir / "roles",
        "lock": tdir / ".dashboard-spawn.lock",
    }


@contextmanager
def _spawn_lock(target):
    import ledger
    p = _paths(target)
    p["lock"].parent.mkdir(parents=True, exist_ok=True)
    with open(str(p["lock"]), "a+", encoding="utf-8") as fh:
        with ledger._FileLock(fh):
            yield


def _write_heartbeat(target, consumer="leader-watch", state="waiting", **extra):
    p = _paths(target)["heartbeat"]
    old = _read_json(p, {}) or {}
    now = time.time()
    data = {
        "schema": SCHEMA_HEARTBEAT,
        "consumer": str(consumer or "leader-watch"),
        "state": str(state or "waiting"),
        "pid": os.getpid(),
        "started_at": old.get("started_at") or _now(),
        "last_seen": _now(),
        "last_seen_epoch": now,
    }
    for k in ("last_role", "last_agent_id", "last_ack_at", "waiting_for"):
        if k in extra:
            data[k] = extra[k]
        elif k in old:
            data[k] = old[k]
    _atomic_json(p, data)
    return data


def _public_card_target(target, role, card):
    slot = str(card.get("agent_slot") or role or "").strip()
    role_dir = _paths(target)["roles"]
    role_file = role_dir / (slot.replace("/", "_").replace("\\", "_") + ".json")
    saved = dict(card)
    saved["role"] = role
    saved["card_path"] = str(role_file)
    saved["delivered_at"] = _now()
    _atomic_json(role_file, saved)
    return {
        "role": str(role),
        "agent_slot": slot,
        "role_plan_id": card.get("role_plan_id") or "",
        "prompt_rev": card.get("prompt_rev") or "",
        "request_id": card.get("request_id") or "",
        "requested_at": card.get("requested_at") or "",
        "schema": card.get("schema") or "",
        "card_path": str(role_file),
    }


def _card_already_helloed(target, role, card):
    """旧卡在 pending 队列里残留时，用 roles.json 的 nonce_sha256 判定已消费。"""
    nonce = str(card.get("nonce") or "")
    if not nonce:
        return False
    data = _read_json(_paths(target)["target_dir"] / "roles.json", {}) or {}
    rec = (data.get("receipts") or {}).get(role)
    if not isinstance(rec, dict):
        return False
    digest = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
    return str(rec.get("nonce_sha256") or "") == digest


def pick_pending(target):
    """返回当前最老的一张 pending 卡摘要并写入 roles/<agent_slot>.json。"""
    p = _paths(target)
    with _spawn_lock(target):
        doc = _read_json(p["pending"], {}) or {}
        cards = doc.get("cards") if isinstance(doc.get("cards"), dict) else {}
        items = []
        stale_roles = []
        for role, card in cards.items():
            if not (isinstance(card, dict) and card.get("nonce")):
                continue
            if _card_already_helloed(target, str(role), card):
                stale_roles.append(str(role))
                continue
            items.append((str(card.get("requested_at") or ""), str(role), card))
        if stale_roles:
            for role in stale_roles:
                cards.pop(role, None)
            doc["cards"] = cards
            doc["updated_at"] = _now()
            _atomic_json(p["pending"], doc)
        if not items:
            return None
        items.sort(key=lambda x: (x[0], x[1]))
        _ts, role, card = items[0]
        return _public_card_target(target, role, card)


def wait_for_card(target, timeout=600, poll=1.0, consumer="leader-watch", once=False):
    p = _paths(target)
    timeout = max(0.1, float(timeout or 600))
    deadline = time.time() + timeout
    while True:
        _write_heartbeat(target, consumer=consumer, state="waiting")
        card = pick_pending(target)
        if card:
            hb = _write_heartbeat(target, consumer=consumer, state="card_ready",
                                  last_role=card["role"])
            card["has_card"] = True
            card["consumer"] = hb.get("consumer")
            card["heartbeat_at"] = hb.get("last_seen")
            card["pending_remaining"] = max(0, _pending_count(target) - 1)
            return card
        if once:
            return {"has_card": False, "timeout": False, "pending_remaining": 0,
                    "consumer": consumer, "checked_at": _now()}
        if time.time() >= deadline:
            return {"has_card": False, "timeout": True, "pending_remaining": 0,
                    "consumer": consumer, "checked_at": _now()}
        time.sleep(min(max(0.1, poll), max(0.05, deadline - time.time())))


def _pending_count(target):
    doc = _read_json(_paths(target)["pending"], {}) or {}
    cards = doc.get("cards") if isinstance(doc.get("cards"), dict) else {}
    return sum(1 for c in cards.values() if isinstance(c, dict) and c.get("nonce"))


def ack_card(target, role, agent_id="", consumer="leader-watch", card_path=""):
    role = str(role or "").strip()
    if not role:
        raise ValueError("--role 不能为空")
    p = _paths(target)
    with _spawn_lock(target):
        doc = _read_json(p["pending"], {}) or {}
        cards = doc.get("cards") if isinstance(doc.get("cards"), dict) else {}
        card = cards.pop(role, None)
        if isinstance(card, dict):
            doc["cards"] = cards
            doc["updated_at"] = _now()
            _atomic_json(p["pending"], doc)
        else:
            card = {}
        consumed = _read_json(p["consumed"], {}) or {}
        cc = consumed.get("cards") if isinstance(consumed.get("cards"), dict) else {}
        slot = str(card.get("agent_slot") or role or "")
        digest = ""
        if card.get("nonce"):
            digest = hashlib.sha256(str(card["nonce"]).encode("utf-8")).hexdigest()
        cc[role] = {
            "role": role,
            "agent_slot": slot,
            "role_plan_id": card.get("role_plan_id") or "",
            "request_id": card.get("request_id") or "",
            "card_path": str(card_path or (p["roles"] / (slot + ".json"))),
            "agent_id": str(agent_id or ""),
            "consumer": str(consumer or "leader-watch"),
            "consumed_at": _now(),
            "nonce_sha256": digest,
        }
        consumed = {"schema": SCHEMA_CONSUMED, "cards": cc,
                    "updated_at": _now()}
        _atomic_json(p["consumed"], consumed)
    hb = _write_heartbeat(target, consumer=consumer, state="acked",
                          last_role=role, last_agent_id=str(agent_id or ""),
                          last_ack_at=_now())
    return {
        "ok": True,
        "action": "ack",
        "role": role,
        "agent_slot": slot,
        "agent_id": str(agent_id or ""),
        "already_acked": not bool(card),
        "consumed_at": cc[role]["consumed_at"],
        "heartbeat": {"consumer": hb.get("consumer"), "last_seen": hb.get("last_seen")},
    }


def status(target, consumer="leader-watch", alive_seconds=90):
    p = _paths(target)
    pending = _read_json(p["pending"], {}) or {}
    cards = pending.get("cards") if isinstance(pending.get("cards"), dict) else {}
    pending_roles = [r for r, c in cards.items()
                     if isinstance(c, dict) and c.get("nonce")
                     and not _card_already_helloed(target, str(r), c)]
    consumed = _read_json(p["consumed"], {}) or {}
    cc = consumed.get("cards") if isinstance(consumed.get("cards"), dict) else {}
    hb = _read_json(p["heartbeat"], {}) or {}
    try:
        age = max(0.0, time.time() - float(hb.get("last_seen_epoch") or 0))
    except Exception:
        age = 1e12
    return {
        "ok": True,
        "target": str(p["target_dir"]),
        "pending_roles": pending_roles,
        "pending_count": len(pending_roles),
        "pending_updated_at": pending.get("updated_at") or "",
        "consumed_roles": sorted(cc.keys()),
        "consumed_count": len(cc),
        "consumer": hb.get("consumer") or "",
        "heartbeat": {
            "alive": bool(hb) and age <= float(alive_seconds),
            "age_seconds": None if age > 1e11 else round(age, 1),
            "state": hb.get("state") or "",
            "last_seen": hb.get("last_seen") or "",
            "last_role": hb.get("last_role") or "",
            "last_agent_id": hb.get("last_agent_id") or "",
        },
        "desired_consumer": str(consumer or "leader-watch"),
    }


def build_parser():
    ap = argparse.ArgumentParser(description="Armament Dashboard Leader spawn consumer")
    ap.add_argument("--target", required=True)
    ap.add_argument("--consumer", default="leader-watch")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--wait", action="store_true", help="阻塞等待新 pending 卡")
    g.add_argument("--once", action="store_true", help="只检查一次 pending 卡")
    g.add_argument("--ack", action="store_true", help="确认某角色启动卡已消费")
    g.add_argument("--status", action="store_true", help="查看 pending/心跳状态")
    ap.add_argument("--timeout", type=float, default=600)
    ap.add_argument("--poll", type=float, default=1.0)
    ap.add_argument("--role", default="")
    ap.add_argument("--agent-id", default="")
    ap.add_argument("--card-path", default="")
    ap.add_argument("--alive-seconds", type=float, default=90)
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    target = str(Path(args.target).expanduser().resolve())
    if args.ack:
        out = ack_card(target, args.role, agent_id=args.agent_id,
                       consumer=args.consumer, card_path=args.card_path)
    elif args.status:
        out = status(target, consumer=args.consumer, alive_seconds=args.alive_seconds)
    elif args.once:
        out = wait_for_card(target, timeout=0.1, poll=0.1,
                            consumer=args.consumer, once=True)
    else:
        out = wait_for_card(target, timeout=args.timeout, poll=args.poll,
                            consumer=args.consumer, once=False)
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())