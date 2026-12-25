# -*- coding: utf-8 -*-
"""grants.py —— Scope Grant 授权账本与一次性 actionRef 消费（任务卡 2-4）。

唯一持久存储：`<target>/inventory/scope-grants.json`（schema: `scope-grants/v1`）。
授权有效性来源（二选一，互不信任字符串自证）：
  1) 桥接侧携带一次性 `actionRef`（仅存于 dashboard 进程内存 `_ACTION_REFS`，绑定 payload_hash，
     TTL 封顶 300 秒，消费一次即失效）；
  2) 人工面板同源 `ui_token` + `confirm: true`（由 dashboard/server.py 完成鉴权、Origin/JSON 检查后
     内部签发并立即消费一次性 actionRef）。

明确废除：按人名正则黑名单 / quote 长度来判定“人是否批准”；旧 `grants/*.json` 等历史文件一律不读不消费；
Grant 账本绝不直接改写 scope.json。
"""
from __future__ import annotations

from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import threading
import time
import uuid

SCHEMA = "scope-grant/v1"
STORE_SCHEMA = "scope-grants/v1"
MAX_ACTION_REF_TTL = 300.0
DEFAULT_GRANT_TTL = 900.0

_ACTION_REFS = {}
_ACTION_LOCK = threading.RLock()


class GrantError(ValueError):
    """带 HTTP 状态码与业务 code 的 Grant/审批错误（继承 ValueError 便于统一异常分支捕获）。"""

    def __init__(self, code, message, status=403):
        super().__init__(str(message))
        self.code = str(code or "GRANT_ERROR")
        self.status = int(status or 403)


def _root(target):
    if isinstance(target, (str, Path)):
        return Path(target)
    return Path(getattr(target, "root", target))


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(float(ts)))


def _store_path(target):
    return _root(target) / "inventory" / "scope-grants.json"


def _audit_path(target):
    return _root(target) / "inventory" / "scope-grants-audit.jsonl"


def _payload_hash(payload):
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _write_json_atomic(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp.%d.%d" % (os.getpid(), time.time_ns() % 1000000000))
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(str(tmp), str(path))


def _append_audit(target, event, rec):
    p = _audit_path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    row = {"ts": _iso(time.time()), "event": event,
           "id": rec.get("id"), "kind": rec.get("kind"), "status": rec.get("status")}
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def _load_store_unlocked(target):
    p = _store_path(target)
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        d = None
    if isinstance(d, dict) and isinstance(d.get("grants"), list):
        return d
    return {"schema": STORE_SCHEMA, "grants": []}


def _save_store_unlocked(target, doc):
    _write_json_atomic(_store_path(target), doc)


@contextmanager
def lock_grant_store(target):
    """跨进程文件锁串行化 Grant 读写（budget 校验+扣减事务也复用同一把锁）。"""
    import ledger as _ledger
    with _ledger.exclusive(str(_root(target)), "scope-grants"):
        yield


# ------------------------------------------------------------------ actionRef

def create_action_ref(payload, role="bridge", ttl=300, target=""):
    if not isinstance(payload, dict):
        raise GrantError("ACTION_REF_PAYLOAD_INVALID", "actionRef 绑定的 payload 必须是 JSON 对象", 400)
    try:
        ttl_f = float(ttl)
    except Exception:
        ttl_f = MAX_ACTION_REF_TTL
    ttl_eff = min(MAX_ACTION_REF_TTL, max(0.0, ttl_f))
    ref = uuid.uuid4().hex
    now = time.time()
    with _ACTION_LOCK:
        if len(_ACTION_REFS) > 4096:
            for k in [k for k, v in _ACTION_REFS.items()
                      if v.get("used") or float(v.get("exp") or 0) < now]:
                _ACTION_REFS.pop(k, None)
        _ACTION_REFS[ref] = {
            "ref": ref,
            "payload": copy.deepcopy(payload),
            "payload_hash": _payload_hash(payload),
            "exp": now + ttl_eff,
            "created_at": now,
            "used": False,
            "role": str(role or "bridge"),
            "target": str(target or ""),
        }
    return ref


def consume_action_ref(ref, payload, target="", now=None):
    """原子校验并消费 actionRef。返回 {ok, code, message, ...}，绝不抛异常。"""
    r = str(ref or "").strip()
    if not r:
        return {"ok": False, "code": "ACTION_REF_REQUIRED", "message": "缺少 actionRef"}
    now_t = float(time.time() if now is None else now)
    with _ACTION_LOCK:
        rec = _ACTION_REFS.get(r)
        if rec is None:
            return {"ok": False, "code": "ACTION_REF_INVALID", "message": "actionRef 不存在或从未签发"}
        if rec.get("used"):
            return {"ok": False, "code": "ACTION_REF_USED", "message": "actionRef 已被使用，不可重放"}
        if now_t > float(rec.get("exp") or 0):
            return {"ok": False, "code": "ACTION_REF_EXPIRED", "message": "actionRef 已过期（TTL<=300s）"}
        rec_target = str(rec.get("target") or "").strip()
        if rec_target and target:
            if os.path.realpath(rec_target) != os.path.realpath(str(target)):
                return {"ok": False, "code": "ACTION_REF_TARGET_MISMATCH", "message": "actionRef 绑定目标与当前 target 不一致"}
        if not isinstance(payload, dict) or _payload_hash(payload) != rec.get("payload_hash"):
            return {"ok": False, "code": "ACTION_REF_HASH_MISMATCH", "message": "actionRef 与当前请求 payload 不匹配（payload_hash 不符）"}
        rec["used"] = True
        rec["used_at"] = now_t
        return {"ok": True, "code": "OK", "message": "", "payload": copy.deepcopy(rec.get("payload") or {})}


# ------------------------------------------------------------------ Grant 签发与账本

def issue_grant(target, payload, source="human_confirm", via_action_ref="", ttl=DEFAULT_GRANT_TTL):
    """在调用方已完成认证/审批校验后签发 active Grant 到唯一账本。"""
    if not isinstance(payload, dict):
        raise GrantError("GRANT_PAYLOAD_INVALID", "Grant payload 必须是对象", 400)
    kind = str(payload.get("kind") or "").strip()
    if not kind:
        raise GrantError("GRANT_KIND_REQUIRED", "Grant payload.kind 不能为空", 400)
    try:
        ttl_f = float(ttl)
    except Exception:
        ttl_f = DEFAULT_GRANT_TTL
    exp_delta = min(86400.0, max(30.0, ttl_f))
    raw_amount = payload.get("amount") if payload.get("amount") is not None else payload.get("extend")
    try:
        amount = max(0, int(raw_amount)) if raw_amount is not None else 0
    except Exception:
        amount = 0
    now = time.time()
    gid = "G-" + uuid.uuid4().hex
    rec = {
        "schema": SCHEMA,
        "id": gid,
        "kind": kind,
        "payload": copy.deepcopy(payload),
        "status": "active",
        "used": False,
        "revoked": False,
        "amount": amount,
        "used_amount": 0,
        "created_at": _iso(now),
        "exp": now + exp_delta,
        "expires_at": _iso(now + exp_delta),
        "source": str(source or "human_confirm")[:80],
        "via_action_ref_sha256": hashlib.sha256(str(via_action_ref or "").encode("utf-8")).hexdigest()
        if via_action_ref else "",
    }
    with lock_grant_store(target):
        doc = _load_store_unlocked(target)
        doc["grants"].append(rec)
        _save_store_unlocked(target, doc)
    _append_audit(target, "issue", rec)
    return rec


def revoke(target, gid="", *_ignored, **_kw):
    """按精确 grant_id 撤销；不修改 scope.json，不影响其它 Grant，不触碰任何历史文件。"""
    gid_s = str(gid or "").strip()
    if not gid_s:
        raise GrantError("GRANT_ID_REQUIRED", "撤销 Grant 必须指定精确 grant_id", 400)
    with lock_grant_store(target):
        doc = _load_store_unlocked(target)
        found = None
        for g in doc["grants"]:
            if str(g.get("id") or "") == gid_s:
                found = g
                break
        if found is None:
            raise GrantError("GRANT_NOT_FOUND", "未找到 Grant：%s" % gid_s, 404)
        found["status"] = "revoked"
        found["revoked"] = True
        found["revoked_at"] = _iso(time.time())
        _save_store_unlocked(target, doc)
    _append_audit(target, "revoke", found)
    return {"schema": "grant-revoke/v1", "ok": True, "grant": copy.deepcopy(found)}


def get_grant_unlocked(target, grant_id):
    doc = _load_store_unlocked(target)
    gid = str(grant_id or "").strip()
    for g in doc["grants"]:
        if str(g.get("id") or "") == gid:
            return g
    return None


def _check_budget_grant_record(g, intent_id, amount):
    if g is None:
        raise GrantError("GRANT_NOT_FOUND", "Grant 不存在")
    if str(g.get("kind") or "") != "budget_extend":
        raise GrantError("GRANT_KIND_MISMATCH", "该 Grant 不是 budget_extend 类型")
    if g.get("revoked") or str(g.get("status") or "") == "revoked":
        raise GrantError("GRANT_REVOKED", "Grant 已被撤销")
    if g.get("used") or str(g.get("status") or "") == "used":
        raise GrantError("GRANT_ALREADY_USED", "Grant 额度已全部使用")
    if str(g.get("status") or "active") != "active":
        raise GrantError("GRANT_NOT_ACTIVE", "Grant 当前状态不可用：%s" % g.get("status"))
    if time.time() > float(g.get("exp") or 0):
        raise GrantError("GRANT_EXPIRED", "Grant 已过期")
    pl = g.get("payload") if isinstance(g.get("payload"), dict) else {}
    if str(pl.get("intent_id") or "") != str(intent_id or ""):
        raise GrantError("GRANT_INTENT_MISMATCH", "Grant 绑定的 intent_id 与当前追加目标不一致")
    amt = int(amount)
    remaining = int(g.get("amount") or 0) - int(g.get("used_amount") or 0)
    if amt <= 0:
        raise GrantError("GRANT_AMOUNT_INVALID", "消费额度必须 > 0", 400)
    if amt > remaining:
        raise GrantError("GRANT_EXHAUSTED", "Grant 剩余额度不足（剩余 %d，申请 %d）" % (remaining, amt))
    return amt


def commit_budget_grant_unlocked(target, grant_id, amount):
    doc = _load_store_unlocked(target)
    gid = str(grant_id or "").strip()
    for g in doc["grants"]:
        if str(g.get("id") or "") == gid:
            amt = int(amount)
            g["used_amount"] = int(g.get("used_amount") or 0) + amt
            if g["used_amount"] >= int(g.get("amount") or 0):
                g["status"] = "used"
                g["used"] = True
            break
    _save_store_unlocked(target, doc)


def run_budget_grant_transaction(target, grant_id, intent_id, extend, adjust_fn):
    """事务式消费 budget_extend Grant：仅当 adjust_fn 成功返回后才持久化扣减。"""
    gid = str(grant_id or "").strip()
    with lock_grant_store(target):
        if not gid:
            raise GrantError("GRANT_REQUIRED", "追加 intent 预算必须携带有效的 budget_extend Grant（grant_id）")
        g = get_grant_unlocked(target, gid)
        amt = _check_budget_grant_record(g, intent_id, extend)
        result = adjust_fn()  # 若抛异常，不执行扣减，原样向上传播
        commit_budget_grant_unlocked(target, gid, amt)
        return result


# ------------------------------------------------------------------ 兼容 CLI 表面（拒绝字符串代批）

def add(*_args, **_kwargs):
    raise GrantError("GRANT_APPROVAL_CHANNEL_REQUIRED",
                     "已废除按 by/quote 字符串直接发放 Grant；请通过仪表盘 /api/grant/approve（用户确认）或携带一次性 actionRef 的 /api/grant/issue 签发")


def approve(*_args, **_kwargs):
    raise GrantError("GRANT_APPROVAL_CHANNEL_REQUIRED",
                     "已废除按 by/quote 字符串批准 Grant；请在仪表盘由用户确认（confirm:true）或使用一次性 actionRef")


def request(target, lanes, ttl, purpose, requested_by="AI", note=""):
    """AI 只能登记 pending 申请（绝不激活）；批准仍须走 /api/grant/approve 或 actionRef 通道。"""
    now = time.time()
    gid = "G-" + uuid.uuid4().hex
    payload = {"kind": "concurrency", "limit": int(lanes or 1), "purpose": str(purpose or ""),
               "requested_by": str(requested_by or "AI"), "note": str(note or "")}
    rec = {
        "schema": SCHEMA, "id": gid, "kind": "concurrency",
        "payload": payload, "status": "pending", "used": False, "revoked": False,
        "amount": 0, "used_amount": 0, "created_at": _iso(now),
        "exp": now + max(60.0, float(ttl or 600)), "expires_at": _iso(now + max(60.0, float(ttl or 600))),
        "source": "request_only",
    }
    with lock_grant_store(target):
        doc = _load_store_unlocked(target)
        doc["grants"].append(rec)
        _save_store_unlocked(target, doc)
    return {"schema": "grant-request/v1", "ok": True, "id": gid, "grant_id": gid, "status": "pending",
            "ask_human": "请用户在仪表盘确认（/api/grant/approve）后生效；字符串 by/quote 不再构成审批"}


def status(target):
    with lock_grant_store(target):
        rows = copy.deepcopy(_load_store_unlocked(target)["grants"])
    now = time.time()
    for r in rows:
        if r.get("status") == "active" and float(r.get("exp") or 0) < now:
            r["status"] = "expired"
    active = [r for r in rows if r.get("status") == "active"]
    pending = [r for r in rows if r.get("status") == "pending"]
    return {"schema": "grant-status/v1", "ok": True, "active": active, "pending": pending, "grants": rows}


def list_grants(target):
    return list(status(target).get("grants") or [])
