# -*- coding: utf-8 -*-
"""M8：角色定义落盘 + lease/TTL 续租 + 不依赖实体 id 的 respawn。"""
import json
import secrets
import hashlib
import time
from pathlib import Path

import role_policy

from . import paths

ROLE_DIR = "roles"
ROLE_NAMES = ("Leader", "Planner", "Worker", "Verifier")
REQUIRED_SLOTS = ("Leader", "Planner", "worker-1", "worker-2", "worker-3", "Verifier")


def _hash(token):
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def _read_role_md(root, base):
    p = root / "agents" / (base + ".md")
    if p.exists():
        return p.read_text(encoding="utf-8", errors="replace")
    return ""


def _slot_base(slot):
    return role_policy.base_role(slot)


def _definition(root, slot):
    base = _slot_base(slot)
    prompt = _read_role_md(root, base)
    return {
        "schema": "role-def/v1",
        "slot": slot,
        "base_role": base,
        "prompt": prompt,
        "prompt_source": "agents/%s.md" % base,
        "allowed_actions": list(role_policy.WHITELIST.get(base, [])),
        "prohibited_actions": list(role_policy.PROHIBITED.get(base, [])),
        "created_at": paths.now_iso(),
    }


def ensure(target, workers=3):
    root = paths.target_dir(target)
    paths.ensure_dir(root / ROLE_DIR)
    slots = ["Leader", "Planner"] + ["worker-%d" % i for i in range(1, max(1, int(workers)) + 1)] + ["Verifier"]
    written = []
    for slot in slots:
        p = root / ROLE_DIR / (slot + ".json")
        data = _definition(root, slot)
        if p.exists():
            old = paths.read_json(p, {}) or {}
            # 保留已有实例绑定，但 prompt/policy 每次从文件重建，避免实体 id 漂移。
            data["bound_agent"] = old.get("bound_agent", "")
        paths.write_json(p, data)
        written.append(str(p))
    return {"slots": slots, "written": written}


def definitions(target):
    root = paths.target_dir(target)
    out = []
    for p in sorted((root / ROLE_DIR).glob("*.json")):
        if p.name == "leases.json":
            continue
        data = paths.read_json(p, {}) or {}
        if data.get("schema") == "role-def/v1":
            out.append(data)
    return out


def _leases_path(target, create=True):
    p = paths.target_dir(target) / ROLE_DIR / "leases.json"
    if create and not p.exists():
        paths.write_json(p, {"schema": "role-leases/v1", "entries": {}})
    return p


def issue(target, slot, agent="", ttl=1800):
    root = paths.target_dir(target)
    ensure(target)
    base = _slot_base(slot)
    if base not in ROLE_NAMES:
        raise ValueError("未知角色: %s" % slot)
    token = secrets.token_urlsafe(24)
    now = time.time()
    p = _leases_path(target)
    data = paths.read_json(p, {"schema": "role-leases/v1", "entries": {}}) or {}
    data.setdefault("entries", {})
    data["entries"][_hash(token)] = {
        "role": base, "slot": slot, "agent": str(agent or ""),
        "issued_at": now, "expires_at": now + float(ttl), "ttl": float(ttl),
        "refresh_count": 0,
    }
    paths.write_json(p, data)
    # 定义文件记录当前绑定，但 respawn 不依赖它。
    defp = root / ROLE_DIR / (slot + ".json")
    if defp.exists():
        d = paths.read_json(defp, {}) or {}
        d["bound_agent"] = str(agent or "")
        d["token_hash"] = _hash(token)
        paths.write_json(defp, d)
    return {"slot": slot, "role": base, "token": token,
            "expires_at": now + float(ttl), "ttl": float(ttl)}


def _find_lease(data, token):
    h = _hash(token)
    return h, (data.get("entries") or {}).get(h)


def maybe_refresh(target, token, ttl=1800):
    """剩余 TTL ≤20% 时自动换新租约；否则原样返回。"""
    p = _leases_path(target)
    data = paths.read_json(p, {"schema": "role-leases/v1", "entries": {}}) or {}
    h, rec = _find_lease(data, token)
    if not rec:
        raise ValueError("租约无效或已过期")
    now = time.time()
    left = float(rec.get("expires_at", 0)) - now
    ttl = float(rec.get("ttl") or ttl)
    if left > ttl * 0.20:
        return {"token": token, "refreshed": False, "expires_at": rec.get("expires_at"),
                "remaining": left}
    role, slot, agent = rec.get("role"), rec.get("slot"), rec.get("agent", "")
    data["entries"].pop(h, None)
    paths.write_json(p, data)
    fresh = issue(target, slot, agent=agent, ttl=ttl)
    fresh["refreshed"] = True
    return fresh


def heartbeat(target, token, ttl=1800):
    """角色每次心跳调用；剩余 TTL≤20% 自动换 lease，不靠人工 rotate。"""
    return maybe_refresh(target, token, ttl=ttl)


def respawn(target, slot, agent=""):
    """从 roles/{slot}.json 的 prompt/policy 重建，不依赖旧实体 id。"""
    root = paths.target_dir(target)
    defp = root / ROLE_DIR / (slot + ".json")
    if not defp.exists():
        ensure(target)
    if not defp.exists():
        raise ValueError("角色定义不存在: %s" % slot)
    d = paths.read_json(defp, {}) or {}
    if d.get("base_role") not in ROLE_NAMES:
        raise ValueError("角色定义非法: %s" % slot)
    out = issue(target, slot, agent=agent)
    out["prompt_source"] = d.get("prompt_source")
    out["respawned_from"] = str(defp)
    return out


def token_valid(target, token):
    data = paths.read_json(_leases_path(target), {"entries": {}}) or {}
    rec = (data.get("entries") or {}).get(_hash(token))
    return bool(rec and float(rec.get("expires_at", 0)) > time.time())


def health(target):
    root = paths.target_dir(target)
    missing = [s for s in REQUIRED_SLOTS if not (root / ROLE_DIR / (s + ".json")).exists()]
    bad = []
    p = root / ROLE_DIR / "leases.json"
    data = paths.read_json(p, {"entries": {}}) or {}
    now = time.time()
    valid = 0
    for h, rec in (data.get("entries") or {}).items():
        if float(rec.get("expires_at", 0)) > now:
            valid += 1
        else:
            bad.append(h)
    return {"schema": "role-health/v1", "ok": not missing and not bad,
            "missing_definitions": missing, "invalid_leases": bad,
            "valid_leases": valid, "checked_at": paths.now_iso()}


def status(target):
    defs = definitions(target)
    p = _leases_path(target)
    data = paths.read_json(p, {"entries": {}}) or {}
    now = time.time()
    leases = []
    for rec in (data.get("entries") or {}).values():
        leases.append({"slot": rec.get("slot"), "role": rec.get("role"),
                       "agent": rec.get("agent"),
                       "remaining": max(0, float(rec.get("expires_at", 0)) - now),
                       "valid": float(rec.get("expires_at", 0)) > now})
    return {"definitions": [{"slot": d.get("slot"), "base_role": d.get("base_role")} for d in defs],
            "leases": leases, "health": health(target)}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="role definitions / lease (proto)")
    ap.add_argument("--target", required=True)
    ap.add_argument("cmd", choices=["ensure", "status", "health", "issue", "respawn", "heartbeat"])
    ap.add_argument("--slot", default="Worker")
    ap.add_argument("--agent", default="")
    ap.add_argument("--token", default="")
    args = ap.parse_args()
    if args.cmd == "ensure":
        out = ensure(args.target)
    elif args.cmd == "status":
        out = status(args.target)
    elif args.cmd == "health":
        out = health(args.target)
    elif args.cmd == "issue":
        out = issue(args.target, args.slot, agent=args.agent)
    elif args.cmd == "heartbeat":
        out = heartbeat(args.target, args.token)
    else:
        out = respawn(args.target, args.slot, agent=args.agent)
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
