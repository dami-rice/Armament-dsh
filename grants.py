# -*- coding: utf-8 -*-
"""grants.py —— 并发授权的人工审批流（v8.1.3 P1-8 补）。

边界：AI 不得自批并发。AI 只能"发起申请"；批准动作必须由人给出，
并且留下批准人、原话、路数、有效期。两条合法路径：

1) AI 申请 → 人批准
   body.py grant request --lanes 3 --ttl 600 --purpose "退款并发验证"
   （人看到申请后）
   body.py grant approve --id G-... --by 王工 --quote "批 3 路，10 分钟"

2) 人直接说"新增 3 路，10 分钟" → AI 代录人的原话
   body.py grant add --lanes 3 --ttl 600 --by 王工 \
       --quote "新增 3 路，10 分钟，只打退款接口"

批准后写两处：
  - grants/<id>.json        审批档案（who/what/when/quote/status）
  - scope.concurrency_grant  probe.burst 读的运行时授权（与旧格式兼容）

审计：grants/audit.jsonl 追加不可变记录；revoke 也走同一本账。
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

SCHEMA = "concurrency-grant/v1"
# 这些名字出现即视为"非人类批准人"，直接拒绝。
_AI_NAME_RE = re.compile(
    r"(^|[\s_\-])(ai|agent|assistant|bot|doubao|gpt|claude|llm|model|system|"
    r"body|leader|planner|worker|verifier)([\s_\-]|$)", re.I)
MAX_LANES = 16


def _root(target):
    """target 可以是 Target 对象，也可以是目录路径。

    注意：Path 在 Windows 上也有 .root 属性（值为 "\\"），不能直接
    getattr(target, "root", target)，否则传 Path 会被解析到盘符根目录。
    """
    if isinstance(target, (str, Path)):
        return Path(target)
    return Path(getattr(target, "root", target))


def _dir(target):
    p = _root(target) / "grants"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _now():
    return time.time()


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts))


def _write_json(path, data):
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    os.replace(str(tmp), str(path))


def _load(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


def _audit(target, rec):
    rec = dict(rec, ts=_iso(_now()))
    with (_root(target) / "grants" / "audit.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _check_human(by):
    name = str(by or "").strip()
    if len(name) < 2:
        raise ValueError("必须写批准人 --by（真实人名，至少 2 字）")
    if _AI_NAME_RE.search(name):
        raise ValueError("批准人不能是 AI/角色名：%r；并发授权必须由人批准" % name)
    return name


def _check_quote(quote):
    text = str(quote or "").strip()
    if len(text) < 4:
        raise ValueError("必须给 --quote（批准人的原话，至少 4 字），"
                         "例如：\"批 3 路，10 分钟\"")
    return text


def _check_nums(lanes, ttl):
    try:
        lanes = int(lanes)
    except Exception:
        raise ValueError("--lanes 必须是整数")
    try:
        ttl = int(ttl)
    except Exception:
        raise ValueError("--ttl 必须是秒数")
    if not 1 <= lanes <= MAX_LANES:
        raise ValueError("--lanes 必须在 1..%d" % MAX_LANES)
    if not 30 <= ttl <= 7200:
        raise ValueError("--ttl 必须在 30..7200 秒（并发是瞬时能力，不是常开）")
    return lanes, ttl


def _sync_scope(target, grant):
    """把批准结果写进 scope.json（probe.burst 的运行时判据）。"""
    sp = _root(target) / "scope.json"
    try:
        scope = json.loads(sp.read_text(encoding="utf-8"))
    except Exception:
        raise ValueError("scope.json 不存在或无法解析；先 target.py init")
    scope["concurrency_grant"] = {
        "id": grant["id"],
        "approver": grant["approved_by"],
        "lanes": int(grant["lanes"]),
        "expires_at": grant["expires_at"],
        "purpose": grant.get("purpose") or "",
        "quote": grant.get("quote") or "",
        "approved_at": grant.get("approved_at") or "",
    }
    _write_json(sp, scope)


def request(target, lanes, ttl, purpose, requested_by="AI", note=""):
    lanes, ttl = _check_nums(lanes, ttl)
    purpose = str(purpose or "").strip()
    if len(purpose) < 4:
        raise ValueError("--purpose 要写清打什么（至少 4 字），否则人无法判断该不该批")
    gid = "G-%d" % int(_now() * 1000)
    rec = {
        "schema": SCHEMA, "id": gid, "status": "pending",
        "lanes": lanes, "ttl": ttl, "purpose": purpose,
        "requested_by": str(requested_by or "AI"),
        "requested_at": _iso(_now()),
        "note": str(note or ""),
        "approved_by": "", "approved_at": "", "expires_at": 0, "quote": "",
    }
    _write_json(_dir(target) / ("%s.json" % gid), rec)
    _audit(target, {"event": "request", "id": gid, "lanes": lanes,
                    "ttl": ttl, "purpose": purpose,
                    "requested_by": rec["requested_by"]})
    return {
        "schema": "grant-request/v1", "ok": True, "id": gid, "status": "pending",
        "lanes": lanes, "ttl": ttl, "purpose": purpose,
        "ask_human": ("请把这条申请原样给用户确认；用户同意后由人执行："
                      "body.py grant approve --id %s --by <人名> --quote \"<用户原话>\"" % gid),
        "rule": "AI 不得自己执行 approve；没有人的原话就不要继续 burst",
    }


def add(target, lanes, ttl, by, quote, purpose="", note=""):
    """人已经明确说"新增 N 路"时，代录人的原话（不是 AI 自批）。"""
    lanes, ttl = _check_nums(lanes, ttl)
    approver = _check_human(by)
    quote = _check_quote(quote)
    purpose = str(purpose or "").strip() or "人工口头批准"
    now = _now()
    gid = "G-%d" % int(now * 1000)
    rec = {
        "schema": SCHEMA, "id": gid, "status": "approved",
        "lanes": lanes, "ttl": ttl, "purpose": purpose,
        "requested_by": "human", "requested_at": _iso(now),
        "approved_by": approver, "approved_at": _iso(now),
        "expires_at": now + ttl, "quote": quote, "note": str(note or ""),
        "mode": "human_direct",
    }
    _write_json(_dir(target) / ("%s.json" % gid), rec)
    _sync_scope(target, rec)
    _audit(target, {"event": "approve", "id": gid, "lanes": lanes,
                    "expires_at": rec["expires_at"], "approved_by": approver,
                    "quote": quote, "mode": "human_direct"})
    return {"schema": "grant-add/v1", "ok": True, "grant": rec,
            "expires_in": ttl}


def approve(target, gid, by, quote):
    approver = _check_human(by)
    quote = _check_quote(quote)
    path = _dir(target) / ("%s.json" % str(gid or "").strip())
    rec = _load(path)
    if not rec:
        raise ValueError("找不到申请：%s；先 grant request 或 grant status" % gid)
    if rec.get("status") != "pending":
        raise ValueError("申请 %s 当前状态是 %s，不是 pending" % (gid, rec.get("status")))
    now = _now()
    rec.update({"status": "approved", "approved_by": approver,
                "approved_at": _iso(now), "quote": quote,
                "expires_at": now + int(rec.get("ttl") or 0),
                "mode": "request_then_approve"})
    _write_json(path, rec)
    _sync_scope(target, rec)
    _audit(target, {"event": "approve", "id": rec["id"],
                    "lanes": rec["lanes"], "expires_at": rec["expires_at"],
                    "approved_by": approver, "quote": quote,
                    "mode": "request_then_approve"})
    return {"schema": "grant-approve/v1", "ok": True, "grant": rec,
            "expires_in": int(rec.get("ttl") or 0)}


def revoke(target, gid="", by="", quote=""):
    approver = _check_human(by)
    quote = _check_quote(quote)
    path = _dir(target) / ("%s.json" % str(gid or "").strip())
    rec = _load(path)
    if not rec:
        raise ValueError("找不到授权：%s" % gid)
    rec.update({"status": "revoked", "revoked_by": approver,
                "revoked_at": _iso(_now()), "revoke_quote": quote})
    _write_json(path, rec)
    sp = _root(target) / "scope.json"
    try:
        scope = json.loads(sp.read_text(encoding="utf-8"))
    except Exception:
        scope = {}
    scope.pop("concurrency_grant", None)
    _write_json(sp, scope)
    _audit(target, {"event": "revoke", "id": rec["id"], "revoked_by": approver,
                    "quote": quote})
    return {"schema": "grant-revoke/v1", "ok": True, "grant": rec}


def status(target):
    rows = []
    for p in sorted(_dir(target).glob("G-*.json")):
        rec = _load(p)
        if not rec:
            continue
        exp = float(rec.get("expires_at") or 0)
        state = rec.get("status")
        if state == "approved" and exp and exp < _now():
            state = "expired"
        rows.append({"id": rec.get("id"), "status": state,
                     "lanes": rec.get("lanes"),
                     "approved_by": rec.get("approved_by") or "",
                     "expires_at": rec.get("expires_at") or 0,
                     "purpose": rec.get("purpose") or ""})
    active = [r for r in rows if r["status"] == "approved"]
    pending = [r for r in rows if r["status"] == "pending"]
    return {"schema": "grant-status/v1", "ok": True,
            "active": active, "pending": pending,
            "grants": rows,
            "note": "pending 需要人批准；AI 只能 request，不能 approve"}