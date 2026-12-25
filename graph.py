#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""graph.py —— v7.0 统一探索图（append-only JSONL + 派生视图）。

设计目标（任务书第二部分）：
- `target/graph.jsonl` 是唯一事件日志；每次创建/更新都 append 一条完整快照，
  读取时按 id 取最后一条，天然保留变更历史。
- 7 种节点、严格状态机；goal 的 met/abandoned 只允许人通过 close-goal 改。
- 血缘：intent.parent_ids 指向上游 fact/intent；fact/finding.from_intent 指向
  产出它的 intent；Verifier 的 verification{} 独立记录，不改原始 evidence。

本模块只做图操作，不发包、不做决策。body.py / body_api.py 是唯一入口。
"""
import hashlib
import json
import fastjson
import secrets
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import goals  # noqa: E402
import lease_auth  # noqa: E402
import ledger as ledger_mod  # noqa: E402
import read_context  # noqa: E402
import target_paths  # noqa: E402

GRAPH_FILE = "graph.jsonl"

# v7.7.0：术语统一，fact → find。`fact` 保留为 deprecated 别名，
# 只为读旧 graph.jsonl；新写入一律用 find。
KIND_ALIAS = {"fact": "find"}
# v7.7.1 P1-1：verify 的 --finding 要同时认 finding 和 find。
# B1 把 fact 改名 find 后，resolve_finding 只匹配 finding，导致 verify 找不到
# 明明存在于图里的 find 节点（报"finding 节点不存在"）。
FINDING_KINDS = ("finding", "find")

STATES = {
    "begin": {"open"},
    "goal": {"open", "met", "abandoned"},
    "intent": {"open", "running", "paused", "done", "blocked", "exhausted", "stopped", "deleted", "quarantined"},
    # v7.7.3 FI-W03：允许 pending —— 覆盖"有证据但未证实"的侦察观察，
    # 不再被迫在 confirmed/dismissed 之间二选一。
    "find": {"pending", "confirmed", "dismissed"},
    "fact": {"confirmed", "dismissed"},   # deprecated：读旧数据用
    "finding": {"pending", "confirmed", "dismissed"},
    "finding_dowgrade": {"confirmed"},
    "hint": {"active", "consumed"},
    "digest": {"active", "superseded"},
    "lead": {"open", "consumed", "dropped"},
    "chain": {"open", "active", "done", "abandoned"},
    "expand": {"pending", "dispatched", "done", "dropped"},
}

TERMINAL = {
    "goal": {"met", "abandoned"},
    "intent": {"done", "blocked", "exhausted", "stopped", "deleted"},
    "find": {"dismissed"},
    "fact": {"dismissed"},   # deprecated
    "finding": {"dismissed"},
    "hint": {"consumed"},
    "digest": {"superseded"},
    "lead": {"consumed", "dropped"},
    "chain": {"done", "abandoned"},
    "expand": {"done", "dropped"},
}

INTENT_FLOW = {
    "open": {"running", "paused", "blocked", "exhausted", "stopped", "deleted"},
    "running": {"open", "paused", "done", "blocked", "exhausted", "stopped", "deleted", "quarantined"},
    "paused": {"open", "stopped"},
    "quarantined": {"open", "stopped", "deleted"},
    "done": set(),
    "blocked": {"open"},
    "exhausted": set(),
    "stopped": set(),
    "deleted": set(),
}

PREFIX = {"begin": "begin", "goal": "goal", "intent": "intent", "find": "find",
          "fact": "fact",
          "finding": "finding", "hint": "hint", "digest": "digest",
          "lead": "lead", "chain": "chain", "expand": "expand"}


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def path(target):
    return Path(target_paths.target_dir(target)) / GRAPH_FILE


def _new_id(kind, payload, business_key=None):
    """v8.3.2 R2-2：确定性 ID（幂等）。

    旧实现把 time.time_ns()/strftime 掺进 blob：同 payload 重试一定得到新 id，
    网络重试或 agent 重放就会在图上堆重复节点。现在 id 只由
    (kind, business_key) 决定；未显式给 business_key 时用 payload 的规范化 JSON。
    """
    if business_key is None:
        business_key = fastjson.dumps(payload or {}, ensure_ascii=False,
                                      sort_keys=True, separators=(",", ":"))
    blob = "%s|%s" % (kind, business_key)
    return "%s-%s" % (PREFIX.get(kind, kind), hashlib.sha256(
        blob.encode("utf-8")).hexdigest()[:10])


GRAPH_SCHEMA = "graph/v1"


class GraphIntegrityError(ValueError):
    """graph.jsonl 完整性异常：非空坏 JSON 行、非对象行或 _seq 单调回退。"""


def _invalidate_load_cache(target):
    try:
        target_real = str(path(target).resolve())
    except Exception:
        return
    for k in list(_LOAD_CACHE.keys()):
        if isinstance(k, tuple) and k and k[0] == target_real:
            _LOAD_CACHE.pop(k, None)
    try:
        pstr = str(path(target))
        for k in list(_EVENTS_CACHE.keys()):
            if isinstance(k, tuple) and k and k[0] == pstr:
                _EVENTS_CACHE.pop(k, None)
    except Exception:
        pass


_SEQ_LOCK = threading.Lock()
_SEQ_CACHE = {}


def _scan_last_seq(p):
    """首次或外部改动文件后扫描现有 _seq 最大值（无 _seq 的旧行按数据行计数兜底）。调用前不得持有 _FileLock。"""
    try:
        raw = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0
    last_s = 0
    has_seq = False
    data_n = 0
    for ln in raw:
        s = ln.strip()
        if not s:
            continue
        try:
            r = fastjson.loads(s)
        except Exception:
            continue
        if not isinstance(r, dict) or (r.get("kind") == "header" and not r.get("id")):
            continue
        data_n += 1
        if r.get("_seq") is not None:
            try:
                last_s = max(last_s, int(r["_seq"]))
                has_seq = True
            except Exception:
                pass
    return last_s if has_seq else data_n


def _append_raw(target, row):
    p = path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    # 单调行序号 _seq：所有业务写调用均持有 graph 排他锁，此处再叠进程内锁防同进程线程竞态
    with _SEQ_LOCK:
        pkey = str(p.resolve())
        try:
            st0 = p.stat()
            sig0 = (st0.st_mtime_ns, st0.st_size)
        except OSError:
            sig0 = (0, 0)
        ent = _SEQ_CACHE.get(pkey)
        if ent is not None and ent.get("sig") == sig0:
            seq = int(ent["seq"]) + 1
        else:
            seq = _scan_last_seq(p) + 1
        row["_seq"] = seq
        data = fastjson.dumps(row, ensure_ascii=False) + "\n"
        with p.open("a", encoding="utf-8") as f:
            with ledger_mod._FileLock(f):
                # v8.3.3 R5 SO-4：新文件首行写 schema 头；旧读端无 id 行自动忽略。
                try:
                    need_header = f.tell() == 0
                except Exception:
                    need_header = p.stat().st_size == 0
                if need_header:
                    header = {"schema": GRAPH_SCHEMA, "kind": "header", "ts": _now()}
                    f.write(fastjson.dumps(header, ensure_ascii=False) + "\n")
                f.write(data)
                f.flush()
                try:
                    import os as _os
                    _os.fsync(f.fileno())
                except OSError:
                    pass
        try:
            st1 = p.stat()
            _SEQ_CACHE[pkey] = {"sig": (st1.st_mtime_ns, st1.st_size), "seq": seq}
        except OSError:
            _SEQ_CACHE.pop(pkey, None)
    _invalidate_load_cache(target)


def _validate(kind, state):
    if kind not in STATES:
        raise ValueError("非法节点类型: %s（允许 %s）" % (kind, ",".join(STATES)))
    if state not in STATES[kind]:
        raise ValueError("%s 节点非法状态: %s（允许 %s）" % (
            kind, state, ",".join(sorted(STATES[kind]))))


def append_node(target, kind, payload=None, state=None, priority=0, origin="",
                owner="", parent_ids=None, from_intent="", evidence=None,
                confidence="observed", node_id=None, verification=None,
                business_key=None, locked=False):
    """创建一个节点；返回完整节点。

    v8.3.2 R2-2：同 business_key（或同 payload）→ 同一个 id。id 已存在时
    不再无限追加重复快照，而是走 update_node 的合并语义（状态不回退），
    节点数不增长；重复调用返回同一节点。
    """
    kind = str(kind or "").strip().lower()
    kind = KIND_ALIAS.get(kind, kind)   # v7.7.0：fact → find，新写入不再产生 fact
    state = state or ("open" if kind in ("begin", "goal", "intent", "lead", "chain") else
                      "pending" if kind == "expand" else
                      "active" if kind in ("hint", "digest") else "confirmed")
    _validate(kind, state)
    payload = dict(payload or {})
    evidence = list(evidence or [])
    nid = node_id or _new_id(kind, payload, business_key=business_key)
    if locked:
        return _append_node_locked(
            target, kind, payload, state, priority, origin, owner, parent_ids,
            from_intent, evidence, confidence, nid, verification)
    with ledger_mod.exclusive(target, "graph"):
        return _append_node_locked(
            target, kind, payload, state, priority, origin, owner, parent_ids,
            from_intent, evidence, confidence, nid, verification)


def _append_node_locked(target, kind, payload, state, priority, origin, owner,
                        parent_ids, from_intent, evidence, confidence, nid,
                        verification):
    existing = load(target).get(str(nid))
    if existing is not None:
        # 幂等写：同 id 已存在 → 合并（payload 新键/新证据/更高优先级），状态绝不回退。
        cur_payload = dict(existing.get("payload") or {})
        delta = {k: v for k, v in payload.items() if cur_payload.get(k) != v}
        cur_evidence = list(existing.get("evidence") or [])
        ev_add = [e for e in evidence if e and e not in cur_evidence]
        same = (existing.get("kind") == kind and delta == {} and not ev_add
                and int(existing.get("priority") or 0) >= int(priority or 0)
                and (not owner or str(existing.get("owner") or "") == str(owner))
                and list(existing.get("parent_ids") or []) ==
                    [str(x) for x in (parent_ids or []) if str(x).strip()])
        if same:
            return existing
        new_priority = max(int(existing.get("priority") or 0), int(priority or 0))
        updated = _update_node_locked(
            target, str(nid), state=None,
            owner=(str(owner) if owner else None),
            payload_merge=(delta or None), evidence_add=(ev_add or None),
            origin=(str(origin) if origin else None),
            completed=False, expect_owner=None,
            priority=(new_priority if new_priority != int(existing.get("priority") or 0)
                      else None))
        return updated
    now = _now()
    node = {
        "id": str(nid),
        "kind": kind,
        "state": state,
        "payload": payload,
        "priority": int(priority or 0),
        "origin": str(origin or ""),
        "owner": str(owner or ""),
        "parent_ids": [str(x) for x in (parent_ids or []) if str(x).strip()],
        "from_intent": str(from_intent or ""),
        "created_at": now,
        "updated_at": now,
        "completed_at": now if state in TERMINAL.get(kind, set()) else "",
        "evidence": evidence,
        "confidence": str(confidence or "observed"),
        "verification": dict(verification or {}),
        "event": "create",
    }
    if kind == "intent" and lease_auth.has_lease_key():
        pl_init = dict(payload or {})
        try:
            pl_init["lease_epoch"] = max(1, int(pl_init.get("lease_epoch") or 1))
        except Exception:
            pl_init["lease_epoch"] = 1
        node["payload"] = pl_init
        lease_auth.sign_node_inplace(node)
    _append_raw(target, node)
    return node


_EVENTS_CACHE = {}
_LOAD_CACHE = {}


def read_events(target):
    p = path(target)
    if not p.exists():
        return []
    try:
        st = p.stat()
        key = (str(p), st.st_mtime_ns, st.st_size)
        cached = _EVENTS_CACHE.get(key)
        if cached is not None:
            return list(cached)
    except OSError:
        key = None
    raw_bytes = p.read_bytes()
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GraphIntegrityError("graph.jsonl 含非法 UTF-8 字节（疑似损坏）: %s" % exc) from exc
    rows = []
    last_seq = None
    for lineno, line in enumerate(text.splitlines(), start=1):
        s = line.strip()
        if not s:
            continue
        try:
            row = fastjson.loads(s)
        except Exception as exc:
            raise GraphIntegrityError(
                "graph.jsonl 第 %d 行 JSON 损坏（非空坏行拒绝静默跳过）" % lineno) from exc
        if not isinstance(row, dict):
            raise GraphIntegrityError("graph.jsonl 第 %d 行不是 JSON 对象" % lineno)
        if row.get("id"):
            # _seq 单调序号：早期无 _seq 的旧行前缀允许；一旦启用 _seq，后续数据行必须严格递增且不得缺失
            if row.get("_seq") is not None:
                if isinstance(row["_seq"], bool):
                    raise GraphIntegrityError("graph.jsonl 第 %d 行 _seq 不能为布尔值" % lineno)
                try:
                    seq_v = int(row["_seq"])
                except Exception as exc:
                    raise GraphIntegrityError(
                        "graph.jsonl 第 %d 行 _seq 非整数: %r" % (lineno, row.get("_seq"))) from exc
                if last_seq is not None and seq_v <= last_seq:
                    raise GraphIntegrityError(
                        "graph.jsonl _seq 非严格递增（%s → %s，第 %d 行，疑似截断/重放）" % (last_seq, seq_v, lineno))
                last_seq = seq_v
            elif last_seq is not None:
                raise GraphIntegrityError(
                    "graph.jsonl 第 %d 行缺失 _seq（文件已启用单调序号，疑似伪造注入行）" % lineno)
            # v7.7.0：历史 graph.jsonl 里的 kind=fact 在读取时统一映射为 find，
            # 下游只认 find；文件本身不改写，保证老目标目录可回滚。
            if row.get("kind") == "fact":
                row = dict(row, kind="find")
            rows.append(row)
    if key is not None:
        if len(_EVENTS_CACHE) >= 16:
            _EVENTS_CACHE.clear()
        _EVENTS_CACHE[key] = list(rows)
    return rows


def load(target, downgrade_unproven=True):
    """按 id 取最后一条快照；返回 {id: node} 的浅拷贝（修改返回顶层 key 不污染缓存）。

    P7：confirmed find/finding 若既没有 evidence，也没有 verification_report_id，
    这个 confirmed 是记录态而不是结论态。读时降级为 pending，避免下游把“只写了
    一条标题”的空壳当已确认漏洞；不修改磁盘事件，保留原始写入可审计。
    """
    p = path(target)
    try:
        st = p.stat() if p.exists() else None
        fsig = (st.st_mtime_ns, st.st_size) if st is not None else None
    except OSError:
        fsig = None
    lkey = (str(p.resolve()), bool(downgrade_unproven))
    lhit = _LOAD_CACHE.get(lkey)
    if lhit is not None and lhit.get("sig") == fsig:
        return dict(lhit["nodes"])

    key = ("graph.load", read_context.target_key(target), bool(downgrade_unproven))
    hit = read_context.lookup(key)
    if hit is not read_context._MISSING:
        out_cached = dict(hit)
        _LOAD_CACHE[lkey] = {"sig": fsig, "nodes": out_cached}
        if len(_LOAD_CACHE) > 64:
            _LOAD_CACHE.clear()
        return dict(out_cached)
    out = {}
    downgrades = {}
    events = read_events(target)
    for row in events:
        if row.get("kind") == "finding_dowgrade":
            payload = row.get("payload") or {}
            fid = str(payload.get("finding_id") or "")
            if fid:
                downgrades[fid] = payload
    for row in events:
        if downgrade_unproven and row.get("kind") in ("find", "finding", "fact") \
                and row.get("state") == "confirmed":
            payload = row.get("payload") or {}
            fid = str(payload.get("find_id") or payload.get("finding_id") or row.get("id") or "")
            if fid in downgrades:
                row = dict(row)
                row["state"] = ("pending" if str(downgrades[fid].get("to") or "") ==
                                "open_proof_gap" else "dismissed")
                p = dict(payload)
                p["audit_dowgraded"] = downgrades[fid].get("reason") or "finding_dowgrade"
                row["payload"] = p
            elif not (row.get("evidence") or payload.get("verification_report_id")):
                row = dict(row)
                row["state"] = "pending"
                p = dict(payload)
                p["audit_downgraded"] = "confirmed_without_evidence"
                row["payload"] = p
            else:
                verification = payload.get("verification") or {}
                reason = ""
                if isinstance(verification, dict) and verification:
                    result = str(verification.get("result") or "").strip().lower()
                    if result and result not in ("confirm", "confirmed", "pass", "true"):
                        reason = "verification_not_confirmed"
                    elif verification.get("independent") is not True:
                        reason = "verification_not_independent"
                    elif verification.get("self_review") is True:
                        reason = "verification_self_review"
                if reason:
                    row = dict(row)
                    row["state"] = "pending"
                    p = dict(payload)
                    p["audit_downgraded"] = reason
                    row["payload"] = p
        out[str(row["id"])] = row
    read_context.put(key, out)
    _LOAD_CACHE[lkey] = {"sig": fsig, "nodes": dict(out)}
    if len(_LOAD_CACHE) > 64:
        _LOAD_CACHE.clear()
    return dict(out)


def get(target, node_id):
    return load(target).get(str(node_id or ""))


def update_node(target, node_id, state=None, owner=None, payload_merge=None,
                evidence_add=None, verification=None, origin=None,
                completed=False, expect_owner=None):
    """追加一条更新快照；intent 状态只允许单向推进。

    v7.3 B0：读-改-写全程持 graph 锁，避免两个子代理同时 claim 同一 intent。
    """
    with ledger_mod.exclusive(target, "graph"):
        return _update_node_locked(
            target, node_id, state=state, owner=owner,
            payload_merge=payload_merge, evidence_add=evidence_add,
            verification=verification, origin=origin, completed=completed,
            expect_owner=expect_owner)


def _update_node_locked(target, node_id, state=None, owner=None, payload_merge=None,
                        evidence_add=None, verification=None, origin=None,
                        completed=False, expect_owner=None, priority=None):
    nodes = load(target)
    node = nodes.get(str(node_id or ""))
    if node is None:
        raise ValueError("节点不存在: %s" % node_id)
    if expect_owner is not None:
        actual = str(node.get("owner") or "")
        if actual != str(expect_owner):
            raise ValueError("intent owner 不匹配：owner=%s expect=%s" % (
                actual or "-", expect_owner))
    kind = node.get("kind")
    old_state = node.get("state")
    old_node = node
    new_state = state or old_state
    _validate(kind, new_state)
    if kind == "intent" and new_state != old_state:
        if new_state not in INTENT_FLOW.get(old_state, set()):
            raise ValueError("intent 状态不可逆推进：%s → %s 禁止" % (old_state, new_state))
    now = _now()
    node = dict(node)
    node["state"] = new_state
    if owner is not None:
        node["owner"] = str(owner or "")
    if payload_merge:
        payload = dict(node.get("payload") or {})
        payload.update(payload_merge)
        node["payload"] = payload
    if evidence_add:
        ev = list(node.get("evidence") or [])
        for item in evidence_add:
            if item and item not in ev:
                ev.append(item)
        node["evidence"] = ev
    if verification is not None:
        node["verification"] = dict(verification or {})
    if origin is not None:
        node["origin"] = str(origin or "")
    if priority is not None:
        node["priority"] = int(priority or 0)
    node["updated_at"] = now
    # B5 小修：blocked 等终态重新打开（open/running/paused）时清掉旧 completed_at，
    # 避免 avg_intent_sec/时间展示把重开的意图算成“曾完成”。
    if kind == "intent" and new_state != old_state and new_state not in TERMINAL.get(kind, set()):
        node["completed_at"] = ""
    if completed or new_state in TERMINAL.get(kind, set()):
        node["completed_at"] = node.get("completed_at") or now
    node["event"] = "update"
    if kind == "intent":
        old_pl = old_node.get("payload") or {}
        new_pl = node.get("payload") or {}
        has_old_sig = bool(old_pl.get("lease_sig"))
        try:
            old_epoch = int(old_pl.get("lease_epoch") or 0)
        except Exception:
            old_epoch = 0
        crit_changed = lease_auth.critical_fields_changed(old_node, node)
        sig_fields_changed = (lease_auth.canonical_lease_fields(old_node) !=
                              lease_auth.canonical_lease_fields(node))
        if has_old_sig and not lease_auth.has_lease_key():
            if sig_fields_changed or crit_changed:
                raise lease_auth.LeaseKeyError(
                    "租约受 lease_key 完整性保护，未持有 lease_key 的进程禁止修改 state/owner/"
                    "fencing/quota/attempt/lease_ts 等关键字段（intent=%s）" % node_id)
        elif lease_auth.has_lease_key():
            if has_old_sig:
                ok_old, why_old = lease_auth.verify_lease(old_node)
                if not ok_old:
                    raise lease_auth.LeaseKeyError(
                        "intent %s 原租约 lease_sig 校验失败（%s），拒绝在损坏快照上继续重签" % (
                            node_id, why_old))
            pl2 = dict(new_pl)
            try:
                cand_epoch = int(new_pl.get("lease_epoch") or old_epoch)
            except Exception:
                cand_epoch = old_epoch
            pl2["lease_epoch"] = (old_epoch + 1) if crit_changed else max(old_epoch, cand_epoch)
            node["payload"] = pl2
            lease_auth.sign_node_inplace(node)
    _append_raw(target, node)
    return node


DEFAULT_CLAIM_TTL = 900
DSH_HEARTBEAT_STALE_SECONDS = 300


def dsh_owner_live(payload, now=None):
    """DSH Worker 存活判定：有效租约或最近心跳。

    当前 DSH 默认正 TTL 租约并由插件周期 heartbeat 续租；旧数据可能仍是
    ttl=0（lease_ts=0），则退回最近心跳判定。插件重启/崩溃后心跳会陈旧，
    此时允许 reclaim/repair 回收，避免 dsh: owner 永久卡在 running。
    """
    p = payload or {}
    now = time.time() if now is None else float(now)
    try:
        lease_ts = float(p.get("lease_ts") or 0)
    except Exception:
        lease_ts = 0.0
    if lease_ts and lease_ts > now:
        return True
    raw = str(p.get("heartbeat_at") or "").strip()
    if not raw:
        return False
    try:
        ts = time.mktime(time.strptime(raw[:19], "%Y-%m-%dT%H:%M:%S"))
    except Exception:
        return False
    return (now - ts) <= DSH_HEARTBEAT_STALE_SECONDS


def claim_intent(target, node_id, owner, ttl=None):
    """原子 claim：同一把 graph 锁内检查 open/租约，再写 running。

    B2：带 TTL。running 且租约过期的 intent 可被其他 owner 重新认领
    （attempts+1）；租约未过期则明确失败，不会重复执行。
    """
    owner = str(owner or "").strip()
    if not owner:
        raise ValueError("intent claim 需要 owner")
    # v7.9.6：默认 300s 租约；ttl=0 仍表示显式不设租约（旧脚本兼容）。
    if ttl is None:
        ttl = DEFAULT_CLAIM_TTL
    try:
        ttl = int(ttl)
    except Exception:
        ttl = DEFAULT_CLAIM_TTL
    with ledger_mod.exclusive(target, "graph"):
        nodes = load(target)
        node = nodes.get(str(node_id or ""))
        if node is None or node.get("kind") != "intent":
            raise ValueError("intent 不存在: %s" % node_id)
        payload = dict(node.get("payload") or {})
        st = node.get("state")
        # v8.4.2 P1-02：持守/范围裁决未出前的结构化硬闸——claim 直接拒绝。
        hold = payload.get("hold") or {}
        if isinstance(hold, dict) and hold.get("active"):
            raise ValueError("INTENT_ON_HOLD: intent 处于持守状态（by=%s, reason=%s）；"
                             "等待 Planner release-hold 后再领"
                             % (hold.get("by") or "-", str(hold.get("reason") or "")[:120]))
        if payload.get("blocked_by_scope"):
            raise ValueError("INTENT_ON_HOLD: intent 被范围裁决阻塞（%s）"
                             % str(payload.get("blocked_by_scope"))[:160])
        # Planner 单写者派单：一旦由 Planner 指派过（含隔离后 requeue 回 open），
        # 永久保留 planner_assignment 标记，禁止任何 Worker 用 legacy claim/claim-next 抢走。
        if payload.get("planner_assignment"):
            raise ValueError("intent 属于 Planner 单写者派单（assignment_mode=%s，state=%s）："
                             "Worker 禁止自行 claim/抢单；隔离后必须由 Planner 显式 requeue 并重新派发"
                             % (payload.get("assignment_mode") or "-", st or "unknown"))
        if st == "running":
            if payload.get("assignment_mode") == "planner":
                raise ValueError("intent 已由 Planner 指派（assignment_id=%s，状态=%s），"
                                 "Worker 不可自行 claim；请等待 Planner 派单并 attach"
                                 % (payload.get("assignment_id") or "-",
                                    payload.get("assignment_state") or "dispatching"))
            now = time.time()
            lease_ts = float(payload.get("lease_ts") or 0)
            owner_raw = str(node.get("owner") or "")
            if lease_ts and lease_ts > now:
                active = True
            elif lease_ts and lease_ts <= now:
                # 正 TTL 租约已过期：允许接管，attempts 继续累加
                active = False
            elif owner_raw.startswith("dsh:"):
                # 兼容旧 DSH ttl=0 数据：lease_ts=0 时按心跳新鲜度判定，
                # 避免旧意图永久锁死，也不误杀仍有心跳的 Worker。
                active = dsh_owner_live(payload, now)
            else:
                # 非 DSH 旧脚本的 ttl=0 仍表示显式不设租约。
                active = True
            if active:
                raise ValueError("intent 已被 %s 领取（租约至 %s）" % (
                    node.get("owner") or "-", payload.get("lease_until") or "-"))
        elif st == "paused":
            raise ValueError("intent 状态 paused 不可 claim（先 intent resume 恢复）")
        elif st == "quarantined":
            raise ValueError("intent 状态 quarantined 不可 claim（需 Planner/用户显式 requeue 回 open）")
        elif st != "open":
            raise ValueError("intent 状态 %s 不可 claim（需 open）" % st)
        attempts = int(payload.get("attempts") or 0) + 1
        until = ""
        lease_ts = 0
        if ttl > 0:
            lease_ts = time.time() + ttl
            until = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(lease_ts))
        # WP-1：每一次 claim 生成新的 attempt 与 fencing token；旧租约/旧 attempt 的请求
        # 到达 mproxy 时会被 guard 以 409 STALE_LEASE 拒绝，避免“租约丢失重领后旧脚本还在发包”。
        attempt_id = "att-%s-%d-%s" % (str(node_id)[-8:], attempts, secrets.token_hex(4))
        fencing_token = "fence-" + secrets.token_hex(12)
        issued_at = _now()
        return _update_node_locked(
            target, node_id, state="running", owner=owner, origin=owner,
            payload_merge={"attempts": attempts, "lease_until": until,
                           "lease_ts": lease_ts, "heartbeat_at": issued_at,
                           "attempt_id": attempt_id, "fencing_token": fencing_token,
                           "fencing_epoch": attempts, "fencing_issued_at": issued_at})


def assign_intent(target, node_id, planner, request_id="", worker_hint="", intent_scope=None):
    """Planner 单写者派单：open → running(dispatching)，原子占用并生成派单凭证；intent_scope 强制子集校验。"""
    planner = str(planner or "").strip()
    if not planner:
        raise ValueError("intent assign 需要 planner")
    req = str(request_id or "").strip()[:160]
    hint = str(worker_hint or "").strip()[:120]
    with ledger_mod.exclusive(target, "graph"):
        nodes = load(target)
        node = nodes.get(str(node_id or ""))
        if node is None or node.get("kind") != "intent":
            raise ValueError("intent 不存在: %s" % node_id)
        payload = dict(node.get("payload") or {})
        st = node.get("state")
        hold = payload.get("hold") or {}
        if isinstance(hold, dict) and hold.get("active"):
            raise ValueError("INTENT_ON_HOLD: intent 处于持守状态（by=%s, reason=%s）；"
                             "等待 Planner release-hold 后再派"
                             % (hold.get("by") or "-", str(hold.get("reason") or "")[:120]))
        if payload.get("blocked_by_scope"):
            raise ValueError("INTENT_ON_HOLD: intent 被范围裁决阻塞（%s）"
                             % str(payload.get("blocked_by_scope"))[:160])
        # 幂等：同一 request_id 重放返回原指派，不重复占用或叠加 attempts。
        if (st == "running" and payload.get("assignment_mode") == "planner"
                and req and str(payload.get("request_id") or "") == req):
            return node
        if st == "running":
            raise ValueError("intent 已被派发（owner=%s，assignment_id=%s，assignment_state=%s），"
                             "同一意图不可重复派发"
                             % (node.get("owner") or "-",
                                payload.get("assignment_id") or "-",
                                payload.get("assignment_state") or "-"))
        if st != "open":
            raise ValueError("intent 状态 %s 不可派发（需 open）" % (st or "unknown"))

        norm_intent_scope = None
        eff_is = intent_scope if intent_scope is not None else payload.get("intent_scope")
        if eff_is is not None and eff_is != "" and eff_is != {}:
            import scope_schema as _scope_schema
            from pathlib import Path as _Path
            try:
                _proj_scope = json.loads((_Path(target) / "scope.json").read_text(encoding="utf-8"))
            except Exception as exc:
                raise ValueError("SCOPE_UNAVAILABLE: 无法读取项目 scope.json 以校验 intent_scope 子集：%s" % exc)
            norm_intent_scope = _scope_schema.normalize_intent_scope_spec(eff_is, _proj_scope)
            _viol = _scope_schema.subset_violations(norm_intent_scope, _proj_scope)
            if _viol:
                raise _scope_schema.ScopeSubsetError(
                    "INTENT_SCOPE_NOT_SUBSET: intent_scope 超出项目授权 scope（越界 %d 处）" % len(_viol),
                    offending=_viol)

        attempts = int(payload.get("attempts") or 0) + 1
        issued_at = _now()
        assignment_id = "asg-%s-%d-%s" % (str(node_id)[-8:], attempts, secrets.token_hex(4))
        attempt_id = "att-%s-%d-%s" % (str(node_id)[-8:], attempts, secrets.token_hex(4))
        fencing_token = "fence-" + secrets.token_hex(12)
        placeholder_owner = "dsh:assigned-%s" % assignment_id[-12:]
        pm = {
            "attempts": attempts,
            "planner_assignment": True,
            "assignment_mode": "planner",
            "assignment_state": "dispatching",
            "assignment_id": assignment_id,
            "assigned_by": planner[:130],
            "assigned_at": issued_at,
            "request_id": req,
            "worker_hint": hint,
            "worker_owner": "",
            "attached_at": "",
            "lease_ts": 0,
            "lease_until": "",
            "heartbeat_at": issued_at,
            "attempt_id": attempt_id,
            "fencing_token": fencing_token,
            "fencing_epoch": attempts,
            "fencing_issued_at": issued_at,
        }
        if norm_intent_scope is not None:
            pm["intent_scope"] = norm_intent_scope
        return _update_node_locked(
            target, node_id, state="running", owner=placeholder_owner,
            origin="planner:%s" % planner[:80], payload_merge=pm)


_LEASE_KEY = None


def set_lease_key(key):
    """设置本进程租约派生密钥（bytes 或 hex 字符串）；None/空串清空。同步写入 lease_auth。"""
    global _LEASE_KEY
    lease_auth.set_lease_key(key)
    _LEASE_KEY = lease_auth.get_lease_key()
    return True


def has_lease_key():
    return lease_auth.has_lease_key()


def attach_intent(target, node_id, assignment_id, worker):
    """Worker 启动后绑定 Planner 的派单：dispatching → attached，owner 换成真实 Worker。"""
    aid = str(assignment_id or "").strip()
    worker = str(worker or "").strip()
    if not aid:
        raise ValueError("intent attach 需要 assignment_id")
    if not worker:
        raise ValueError("intent attach 需要 worker")
    with ledger_mod.exclusive(target, "graph"):
        node = load(target).get(str(node_id or ""))
        if node is None or node.get("kind") != "intent":
            raise ValueError("intent 不存在: %s" % node_id)
        payload = dict(node.get("payload") or {})
        if payload.get("assignment_mode") != "planner" or not payload.get("assignment_id"):
            raise ValueError("intent 不是 Planner 派单模式：请使用旧 claim 流程或重新由 Planner 派发")
        if node.get("state") != "running":
            raise ValueError("ASSIGNMENT_STALE: intent 当前状态为 %s，派单已失效"
                             % (node.get("state") or "unknown"))
        if str(payload.get("assignment_id") or "") != aid:
            aid_fp = hashlib.sha256(aid.encode("utf-8")).hexdigest()[:8]
            raise ValueError("ASSIGNMENT_MISMATCH: assignment_id 不匹配（aid_sha256=%s）" % aid_fp)
        # worker_hint 一般只是展示标签（真实 DSH Worker 身份 dsh:<UUID> 在 spawn 后才产生），
        # 但如果调用方显式写成了 dsh:<身份>，就把它当作预期 Worker 身份强校验，不允许其他人冒绑。
        hint = str(payload.get("worker_hint") or "").strip()
        if hint.startswith("dsh:") and hint != worker:
            raise ValueError("ASSIGNMENT_WORKER_MISMATCH: worker_hint 指定预期 Worker %s，拒绝 %s 绑定"
                             % (hint, worker))
        astate = str(payload.get("assignment_state") or "dispatching")
        current_owner = str(node.get("owner") or "")
        if astate == "attached":
            if current_owner == worker:
                return node
            raise ValueError("ASSIGNMENT_ALREADY_ATTACHED: 该派单已绑定到 %s，拒绝 %s"
                             % (current_owner or "-", worker))
        if astate != "dispatching":
            raise ValueError("ASSIGNMENT_STALE: 派单状态为 %s，不可 attach" % astate)
        # dispatching 期间若 owner 已被改为非占位真实 Worker（非 dsh:assigned-* 占位），禁止改绑他人。
        if (current_owner and not current_owner.startswith("dsh:assigned-")
                and current_owner != worker):
            aid_fp = hashlib.sha256(aid.encode("utf-8")).hexdigest()[:8]
            raise ValueError("ASSIGNMENT_ALREADY_BOUND: 派单已绑定其它真实 Worker，拒绝改绑（aid_sha256=%s）" % aid_fp)
        return _update_node_locked(
            target, node_id, state="running", owner=worker, origin=worker,
            payload_merge={
                "assignment_state": "attached",
                "worker_owner": worker,
                "attached_at": _now(),
                "heartbeat_at": _now(),
            })


_ASSIGNMENT_CLEAR_FIELDS = {
    "assignment_mode": "",
    "assignment_state": "",
    "assignment_id": "",
    "assigned_by": "",
    "assigned_at": "",
    "request_id": "",
    "worker_hint": "",
    "worker_owner": "",
    "attached_at": "",
    "lease_ts": 0,
    "lease_until": "",
    "heartbeat_at": "",
    "attempt_id": "",
    "fencing_token": "",
    "fencing_epoch": 0,
}


def finish_assignment_cleanup(node):
    """正常收口（done/blocked/exhausted/stopped）时清理旧派单凭据与占用字段。

    保留 planner_assignment 永久标记与 last_assignment_id 追溯字段；
    非 Planner 派单的旧意图不做改动。
    """
    payload = (node or {}).get("payload") or {}
    if not (payload.get("planner_assignment") or payload.get("assignment_mode") == "planner"):
        return {}
    merge = dict(_ASSIGNMENT_CLEAR_FIELDS)
    merge["fencing_issued_at"] = ""
    merge["assignment_mode"] = ""
    aid = str(payload.get("assignment_id") or "").strip()
    if aid:
        merge["last_assignment_id"] = aid
    return merge


def close_assignment(target, node_id, mode="quarantined", assignment_id="", reason="", actor=""):
    """显式关闭 Planner 派单，不自动回到可领取池。

    mode=open         : running → open（仅用于明确未启动/已确认取消的派单）
    mode=quarantined  : running → quarantined（失联/超时/异常，等待人工或 Planner 显式 requeue）
    mode=requeue      : quarantined → open（显式重派前的解锁，保留 attempts 历史）
    """
    mode = str(mode or "quarantined").strip().lower()
    if mode not in ("open", "quarantined", "requeue"):
        raise ValueError("mode 只允许 open/quarantined/requeue")
    aid = str(assignment_id or "").strip()
    if mode in ("open", "quarantined") and not aid:
        # 审计加固：关闭 running 派单必须带 assignment_id，防止空 id 误关刚被其他
        # Planner/Worker 接手的活跃派单（requeue 仍可省略，按 last_assignment_id 校验）。
        raise ValueError(
            "关闭派单失败：mode=%s 必须提供 assignment_id；"
            "若意图已隔离要重新派发，请改用 mode=requeue（显式重派，可省略 assignment_id）" % mode)
    why = str(reason or "").strip()[:500]
    by = str(actor or "").strip()[:130] or "dsh-armament"
    with ledger_mod.exclusive(target, "graph"):
        node = load(target).get(str(node_id or ""))
        if node is None or node.get("kind") != "intent":
            raise ValueError("intent 不存在: %s" % node_id)
        payload = dict(node.get("payload") or {})
        st = str(node.get("state") or "")
        # P0-4：关闭接口需可重放（网络抖动/重试队列可能重复投递同一 assignment 的关闭请求）。
        if mode == "quarantined" and st == "quarantined":
            qaid = str(payload.get("quarantined_assignment_id") or "")
            if qaid and qaid == aid:
                return node
            raise ValueError("关闭派单失败：intent 已隔离，但 quarantined_assignment_id 不匹配（当前 %s，请求 %s）"
                             % (qaid or "?", aid))
        if mode == "open" and st == "open" and payload.get("planner_assignment"):
            laid = str(payload.get("last_assignment_id") or "")
            if laid and laid == aid:
                return node
            raise ValueError("关闭派单失败：intent 已是 open，但 last_assignment_id 不匹配（当前 %s，请求 %s）"
                             % (laid or "?", aid))
        if mode == "requeue" and st == "open":
            laid = str(payload.get("last_assignment_id") or "")
            if (aid and laid == aid) or (not aid and payload.get("requeued_at")):
                return node
        if mode == "requeue":
            # quarantined（派单失败/失联隔离）与 blocked（Worker 执行受阻收口，如
            # PAUSED_CHANNEL 恢复后重跑）都允许经显式确认后重新回到待领取池。
            if st not in ("quarantined", "blocked"):
                raise ValueError("requeue 失败：intent 状态不是 quarantined/blocked（当前 %s）" % st)
            old_aid = str(payload.get("last_assignment_id") or payload.get("quarantined_assignment_id") or "")
            if aid and old_aid and aid != old_aid:
                raise ValueError("requeue 失败：assignment_id 不匹配（当前 %s，请求 %s）"
                                 % (old_aid, aid))
            merge = dict(_ASSIGNMENT_CLEAR_FIELDS)
            merge.update({
                "requeued_at": _now(),
                "requeued_by": by,
                "requeue_reason": why,
                "last_assignment_id": old_aid,
                "blocked_by": "",
                "finish_reason": "",
                "verdict": "",
                "remaining": "",
                # P1-3：清掉上一次隔离的投影字段，避免仪表盘在 open 状态仍显示旧隔离信息。
                "quarantined_assignment_id": "",
                "quarantine_reason": "",
                "quarantined_at": "",
                "quarantined_by": "",
            })
            return _update_node_locked(
                target, node_id, state="open", owner="", origin=by, payload_merge=merge)
        if st != "running":
            raise ValueError("关闭派单失败：intent 状态不是 running（当前 %s）" % st)
        if payload.get("assignment_mode") != "planner":
            raise ValueError("关闭派单失败：intent 不是 Planner 派单模式，请走 release/reclaim")
        current_aid = str(payload.get("assignment_id") or "")
        if not current_aid or aid != current_aid:
            raise ValueError("关闭派单失败：assignment_id 不匹配（当前 %s，请求 %s）"
                             % (current_aid or "?", aid))
        astate = str(payload.get("assignment_state") or "")
        old_owner = str(node.get("owner") or "")
        merge = dict(_ASSIGNMENT_CLEAR_FIELDS)
        merge.update({"last_owner": old_owner, "last_assignment_id": current_aid})
        if mode == "open":
            # 仅未 attach 的派单允许退回 open；已 attach 持有凭据的派单只能
            # quarantine（再显式 requeue），避免绕过隔离语义直接重派。
            if astate != "dispatching":
                raise ValueError("关闭派单失败：仅未 attach 的派单可退回 open"
                                 "（当前 assignment_state=%s），已 attach 请使用 quarantined"
                                 % (astate or "?"))
            merge.update({"released_at": _now(), "released_by": by, "release_reason": why})
            return _update_node_locked(
                target, node_id, state="open", owner="", origin=by, payload_merge=merge)
        # quarantined：清空 token，状态不再是 running，旧 Worker 任何迟到请求都会被 409 STALE_LEASE 拒绝。
        merge.update({
            "assignment_mode": "planner",
            "assignment_state": "quarantined",
            "quarantined_assignment_id": current_aid,
            "quarantine_reason": why,
            "quarantined_at": _now(),
            "quarantined_by": by,
        })
        return _update_node_locked(
            target, node_id, state="quarantined", owner="", origin=by, payload_merge=merge)


def heartbeat_intent(target, node_id, owner, ttl=None):
    """续租；只有当前 owner 能续。"""
    owner = str(owner or "").strip()
    if ttl is None:
        ttl = DEFAULT_CLAIM_TTL
    try:
        ttl = int(ttl)
    except Exception:
        ttl = DEFAULT_CLAIM_TTL
    with ledger_mod.exclusive(target, "graph"):
        node = load(target).get(str(node_id or ""))
        if node is None or node.get("kind") != "intent":
            raise ValueError("intent 不存在: %s" % node_id)
        if node.get("state") != "running" or str(node.get("owner") or "") != owner:
            raise ValueError("heartbeat 失败：intent 不是 running 或 owner 不匹配")
        payload = node.get("payload") or {}
        # Planner 指派模式不使用 TTL 租约：心跳只更新存活时间，不设置 lease_ts/lease_until，
        # 也不允许过期后被其他 Worker 自动接管。
        if payload.get("assignment_mode") == "planner":
            return _update_node_locked(target, node_id, payload_merge={
                "heartbeat_at": _now(), "lease_until": "", "lease_ts": 0})
        lease_ts, until = 0, ""
        if ttl > 0:
            lease_ts = time.time() + ttl
            until = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(lease_ts))
        return _update_node_locked(target, node_id, payload_merge={
            "heartbeat_at": _now(), "lease_until": until, "lease_ts": lease_ts})


def release_intent(target, node_id, owner, force=False):
    """主动放回：running → open，清 owner/租约。

    v7.9.6：force=True 供 Leader 修僵尸（owner 已死无法自己 release）。
    只放状态，不改 attempts；审计由调用方写消息留痕。
    """
    owner = str(owner or "").strip()
    with ledger_mod.exclusive(target, "graph"):
        node = load(target).get(str(node_id or ""))
        if node is None or node.get("kind") != "intent":
            raise ValueError("intent 不存在: %s" % node_id)
        if node.get("state") not in ("running", "blocked", "quarantined"):
            raise ValueError("release 失败：intent 不是 running/blocked/quarantined")
        if not force and str(node.get("owner") or "") != owner:
            raise ValueError("release 失败：owner 不匹配（修僵尸请用 force）")
        payload = node.get("payload") or {}
        if payload.get("planner_assignment") or payload.get("assignment_mode") == "planner":
            # P2-2：Planner 单写者派单必须走 close/requeue 显式流程；旧 release/force release
            # 不得把 running/quarantined 的 Planner 派单直接放回 open 绕过确认与审计。
            raise ValueError(
                "PLANNER_ASSIGNMENT_RELEASE_FORBIDDEN: intent 由 Planner 单写者派单管理"
                "（state=%s，assignment_id=%s），禁止使用 release/force release；"
                "请使用 assignment close（quarantined/open）或显式 requeue 处理"
                % (node.get("state") or "-",
                   payload.get("assignment_id") or payload.get("last_assignment_id") or "-"))
        merge = {"lease_until": "", "lease_ts": 0, "heartbeat_at": "",
                 "attempt_id": "", "fencing_token": "", "fencing_epoch": 0}
        if node.get("state") == "quarantined":
            merge.update(_ASSIGNMENT_CLEAR_FIELDS)
            merge["last_assignment_id"] = str(
                payload.get("assignment_id") or payload.get("last_assignment_id") or "")
        return _update_node_locked(
            target, node_id, state="open", owner="", payload_merge=merge)


def reclaim_intent(target, node_id, max_attempts=3, force=False):
    """v8.4.1 P0-4：回收单条僵尸 running intent。

    默认只回收租约已过期（或旧数据无 lease_ts）的 running intent；force=True
    由 Leader 显式使用（必须配 reason），用于回收租约仍挂着但 worker 已卡死的 intent。
    返回：{"id","owner","attempts","state","exhausted","forced"}。
    """
    nid = str(node_id or "").strip()
    now = time.time()
    with ledger_mod.exclusive(target, "graph"):
        nodes = load(target)
        node = nodes.get(nid)
        if node is None or node.get("kind") != "intent":
            raise ValueError("intent 不存在: %s" % nid)
        if node.get("state") != "running":
            raise ValueError("reap 失败：intent 状态不是 running（当前 %s）" % node.get("state"))
        payload = node.get("payload") or {}
        if payload.get("assignment_mode") == "planner":
            raise ValueError("intent 由 Planner 单写者派单管理（assignment_id=%s），"
                             "不能按租约回收；请用 assignment close requeue 显式处理"
                             % (payload.get("assignment_id") or "-"))
        lease_ts = float(payload.get("lease_ts") or 0)
        if lease_ts and lease_ts > now and not force:
            raise ValueError("租约未过期（租约至 %s），拒绝回收活任务；"
                             "确需回收由 Leader 用 --force --reason"
                             % (payload.get("lease_until") or "-"))
        attempts = int(payload.get("attempts") or 0)
        old_owner = str(node.get("owner") or "")
        if attempts >= int(max_attempts or 3):
            _update_node_locked(
                target, nid, state="exhausted", owner="",
                payload_merge={"lease_until": "", "lease_ts": 0,
                               "attempt_id": "", "fencing_token": "", "fencing_epoch": 0,
                               "last_owner": old_owner,
                               "exhausted_reason": "lease_attempts" if not force else "leader_force_reap",
                               "reclaimed_at": _now()})
            return {"id": nid, "owner": old_owner, "attempts": attempts,
                    "state": "exhausted", "exhausted": True, "forced": bool(force)}
        _update_node_locked(
            target, nid, state="open", owner="",
            payload_merge={"lease_until": "", "lease_ts": 0,
                           "heartbeat_at": "", "attempt_id": "", "fencing_token": "",
                           "fencing_epoch": 0, "last_owner": old_owner,
                           "reclaimed_at": _now()})
        return {"id": nid, "owner": old_owner, "attempts": attempts,
                "state": "open", "exhausted": False, "forced": bool(force)}


def reclaim_orphans(target, max_attempts=3, skip_owners=None):
    """v7.9.6：回收租约过期的 running intent。

    - 没有 lease_ts（v7.9.5 及更早的僵尸）也算孤儿；
    - v8.4.6：skip_owners 中的在线 Worker agent 即使租约刚过期也不回收（长本地脚本误杀）；
    - attempts < max_attempts → 放回 open，可被重新领取；
    - attempts >= max_attempts → state=exhausted，payload 记原因，不再无限重试。
    返回 {"reclaimed": [...], "exhausted": [...], "skipped_live": [...]}。
    """
    out = {"reclaimed": [], "exhausted": [], "skipped_live": [], "skipped_assignment": []}
    skip_lower = {str(x).strip().lower() for x in (skip_owners or []) if str(x).strip()}
    now = time.time()
    with ledger_mod.exclusive(target, "graph"):
        nodes = load(target)
        for n in list(nodes.values()):
            if n.get("kind") != "intent" or n.get("state") != "running":
                continue
            payload = n.get("payload") or {}
            if payload.get("assignment_mode") == "planner":
                out["skipped_assignment"].append({
                    "id": str(n.get("id") or ""),
                    "owner": str(n.get("owner") or ""),
                    "assignment_id": str(payload.get("assignment_id") or ""),
                    "assignment_state": str(payload.get("assignment_state") or ""),
                })
                continue
            lease_ts = float(payload.get("lease_ts") or 0)
            if lease_ts and lease_ts > now:
                continue
            nid = str(n.get("id") or "")
            attempts = int(payload.get("attempts") or 0)
            old_owner = str(n.get("owner") or "")
            # DSH Worker（dsh:...）默认 ttl=0，由 dsh-armament 插件周期心跳维持存活；
# 只有心跳也过期（插件重启/崩溃）时才允许 repair --orphans 回收。
            if (old_owner.strip().lower().startswith("dsh:")
                    and dsh_owner_live(payload, now)):
                out["skipped_live"].append({"id": nid, "owner": old_owner,
                                            "attempts": attempts})
                continue
            if old_owner.strip().lower() in skip_lower:
                out["skipped_live"].append({"id": nid, "owner": old_owner,
                                            "attempts": attempts})
                continue
            if attempts >= int(max_attempts or 3):
                _update_node_locked(
                    target, nid, state="exhausted", owner="",
                    payload_merge={"lease_until": "", "lease_ts": 0,
                                   "attempt_id": "", "fencing_token": "", "fencing_epoch": 0,
                                   "last_owner": old_owner,
                                   "exhausted_reason": "lease_attempts",
                                   "reclaimed_at": _now()})
                out["exhausted"].append({"id": nid, "owner": old_owner,
                                         "attempts": attempts})
            else:
                _update_node_locked(
                    target, nid, state="open", owner="",
                    payload_merge={"lease_until": "", "lease_ts": 0,
                                   "heartbeat_at": "", "attempt_id": "", "fencing_token": "",
                                   "fencing_epoch": 0, "last_owner": old_owner,
                                   "reclaimed_at": _now()})
                out["reclaimed"].append({"id": nid, "owner": old_owner,
                                         "attempts": attempts})
    # v8.3.2 R2-1：state.db 里的 DB-only 活跃 intent（旧 state.intent_add 遗留）
    # 以前只扫 graph 节点，这些孤儿永远看不见、也回收不了。
    try:
        import state as state_mod
        state_mod.sync_intents(target)
        out["db_only"] = state_mod.reclaim_db_only_intents(target)
        for item in out["db_only"]:
            out.setdefault("exhausted", []).append(
                {"id": item.get("id"), "owner": item.get("owner") or "",
                 "attempts": item.get("attempts") or 0,
                 "source": "state.db", "reason": "db_only_orphan"})
    except Exception as exc:                       # noqa: BLE001
        out["db_only_error"] = str(exc)
    return out


def children(target, node_id):
    nid = str(node_id or "")
    return [n for n in load(target).values() if nid in (n.get("parent_ids") or [])]


def neighbors(target, node_id):
    """返回节点 + 直接上下游 + 全链路（祖先/后代），用于查血缘。"""
    nodes = load(target)
    nid = str(node_id or "")
    node = nodes.get(nid)
    if node is None:
        raise ValueError("节点不存在: %s" % node_id)
    parents = [nodes[p] for p in (node.get("parent_ids") or []) if p in nodes]
    kids = children(target, nid)

    def walk(start, key):
        seen, stack, out = set(), list(start), []
        while stack:
            cur = stack.pop()
            cid = cur.get("id")
            if cid in seen:
                continue
            seen.add(cid)
            out.append(cur)
            if key == "up":
                stack.extend(nodes[p] for p in (cur.get("parent_ids") or []) if p in nodes)
            else:
                stack.extend(children(target, cid))
        return out

    upstream = walk(parents, "up")
    downstream = walk(kids, "down")
    return {
        "schema": "graph-neighbors/v1",
        "node": node,
        "parents": [brief(n) for n in parents],
        "children": [brief(n) for n in kids],
        "upstream": [brief(n) for n in upstream],
        "downstream": [brief(n) for n in downstream],
        "lineage": [brief(n) for n in list(reversed(upstream)) + [node] + downstream],
    }


def public_node(node):
    """返回对外快照，并给 finding 标注是否需要 Verifier 独立验证。"""
    out = dict(node)
    if out.get("kind") == "finding":
        out["needs_verification"] = out.get("state") == "pending"
    return out


def brief(node):
    out = {"id": node.get("id"), "kind": node.get("kind"), "state": node.get("state"),
           "priority": node.get("priority"), "origin": node.get("origin"),
           "owner": node.get("owner"), "from_intent": node.get("from_intent"),
           "parent_ids": node.get("parent_ids") or [],
           "summary": (node.get("payload") or {}).get("summary")
                      or (node.get("payload") or {}).get("title")
                      or (node.get("payload") or {}).get("text") or "",
           "updated_at": node.get("updated_at")}
    if out.get("kind") == "finding":
        out["needs_verification"] = out.get("state") == "pending"
    return out


def sync_goals(target):
    """把 goals.json 的目标态镜像成 goal 节点；只镜像，不改变目标。"""
    data = goals.load(target)
    nodes = load(target)
    out = []
    for g in data.get("goals") or []:
        gid = "goal-%s" % (g.get("id") or _new_id("goal", g))
        state = g.get("status") or "open"
        if state not in STATES["goal"]:
            state = "open"
        payload = {"goal_id": g.get("id"), "text": g.get("text") or "",
                   "metric": g.get("metric") or "", "closed_by": g.get("closed_by") or "",
                   "closed_at": g.get("closed_at") or ""}
        cur = nodes.get(gid)
        if cur is None:
            cur = append_node(target, "goal", payload=payload, state=state,
                              origin="human", evidence=g.get("evidence") or [],
                              node_id=gid)
        elif cur.get("state") != state or (cur.get("payload") or {}).get("closed_by") != payload["closed_by"]:
            cur = update_node(target, gid, state=state, payload_merge=payload,
                              evidence_add=g.get("evidence") or [], origin="human",
                              completed=state in ("met", "abandoned"))
        out.append(cur)
    return out


def ensure_begin(target):
    nodes = load(target)
    begins = [n for n in nodes.values() if n.get("kind") == "begin"]
    if begins:
        return begins[0]
    return append_node(target, "begin", payload={"summary": "target initialized"},
                       state="open", origin="body")


def summary(target):
    ensure_begin(target)
    sync_goals(target)
    nodes = list(load(target).values())
    counts = {}
    for n in nodes:
        counts.setdefault(n.get("kind"), {}).setdefault(n.get("state"), 0)
        counts[n["kind"]][n["state"]] += 1
    open_intents = [brief(n) for n in nodes
                    if n.get("kind") == "intent" and n.get("state") in ("open", "running")]
    hints = [brief(n) for n in nodes if n.get("kind") == "hint" and n.get("state") == "active"]
    return {
        "schema": "graph-summary/v1",
        "target": str(Path(target_paths.target_dir(target))),
        "counts": counts,
        "total": len(nodes),
        "open_intents": open_intents,
        "active_hints": hints,
        "open_goals": [brief(n) for n in nodes
                       if n.get("kind") == "goal" and n.get("state") == "open"],
    }


def assert_owner(target, intent_id, agent):
    """Worker 只能写自己 claim 的 intent。"""
    node = get(target, intent_id)
    if node is None or node.get("kind") != "intent":
        raise ValueError("intent 不存在: %s" % intent_id)
    if not str(agent or "").strip():
        raise ValueError("写回必须带 --agent（intent 归属人）")
    owner = str(node.get("owner") or "")
    if not owner:
        raise ValueError("intent 尚未被 claim，先 body intent claim")
    if owner != str(agent).strip():
        raise ValueError("禁止写别人的意图：owner=%s, agent=%s" % (owner, agent))
    if node.get("state") not in ("running", "done"):
        raise ValueError("intent 状态 %s 不可写回（需 running/done）" % node.get("state"))
    return node


def resolve_finding(target, ref):
    """--finding 既接受图节点 id，也接受 body.record 返回的 finding id。

    v7.7.1 P1-1：同时认 kind=finding 和 kind=find（B1 改名后 find 才是主流）。
    """
    nodes = load(target)
    if str(ref) in nodes and nodes[str(ref)].get("kind") in FINDING_KINDS:
        return nodes[str(ref)]
    for n in nodes.values():
        if n.get("kind") not in FINDING_KINDS:
            continue
        pl = n.get("payload") or {}
        # v7.7.3 FI-V01：find 节点写的是 find_id，旧代码只比 finding_id，
        # 于是 record 返回的 BR-id 在 verify 时永远"节点不存在"。
        if str(ref) in (str(pl.get("finding_id") or ""), str(pl.get("find_id") or "")):
            return n
    raise ValueError("finding 节点不存在: %s" % ref)


def main():
    import argparse
    ap = argparse.ArgumentParser(description="统一探索图：show / neighbors / sync")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    ps = sub.add_parser("show")
    ps.add_argument("--kind", default="")
    ps.add_argument("--limit", type=int, default=200)
    pn = sub.add_parser("neighbors")
    pn.add_argument("--node", required=True)
    sub.add_parser("sync")
    args = ap.parse_args()
    if args.cmd == "show":
        data = summary(args.target)
        nodes = sorted(load(args.target).values(),
                       key=lambda n: (n.get("created_at") or "", n.get("id") or ""))
        if args.kind:
            nodes = [n for n in nodes if n.get("kind") == args.kind]
        data["nodes"] = [public_node(n) for n in nodes[-args.limit:]]
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "neighbors":
        print(json.dumps(neighbors(args.target, args.node), ensure_ascii=False, indent=2))
        return 0
    sync_goals(args.target)
    print(json.dumps(summary(args.target), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())


# --------------------------------------------------------------------------
# v7.7.0 B4：增量读取 + 上下文压缩
# --------------------------------------------------------------------------
DIGEST_FILE = "graph-digest.json"
COMPRESS_LIGHT = 12      # 关闭意图 ≥12 条 → 轻度压缩（只压最老 6 个）
COMPRESS_HEAVY = 30      # 关闭意图 ≥30 条 → 重度压缩（全量压，只留最近 5 个）
ACTIVE_NODE_LIMIT = 120  # 活跃节点 ≥120 个 → 强制压缩
KEEP_LAST = 5


def delta(target, since_line=0):
    """只返回第 since_line 行之后的新节点，避免每轮重读整份 graph.jsonl。

    行号用 1 起算的文件行号；调用方把返回的 total_lines 存下来当下一轮的
    since_line，就是一次 O(新增) 的增量读。
    """
    p = path(target)
    if not p.exists():
        return {"schema": "graph-delta/v1", "total_lines": 0, "from": int(since_line or 0),
                "count": 0, "events": []}
    lines = [ln for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines()
             if ln.strip()]
    start = max(0, int(since_line or 0))
    events = []
    for line in lines[start:]:
        try:
            row = fastjson.loads(line)
        except Exception:
            continue
        if isinstance(row, dict) and row.get("id"):
            if row.get("kind") == "fact":
                row = dict(row, kind="find")
            events.append(public_node(row))
    return {"schema": "graph-delta/v1", "total_lines": len(lines),
            "from": start, "count": len(events), "events": events}


def is_terminal(node):
    """TERMINAL 是按 kind 分组的 dict，不能直接拿 state 去 in。"""
    states = TERMINAL.get(str((node or {}).get("kind") or ""))
    return bool(states) and (node or {}).get("state") in states


def _closed_intent_ids(target):
    return [n["id"] for n in load(target).values()
            if n.get("kind") == "intent" and is_terminal(n)]


def _active_nodes(target):
    return [n for n in load(target).values() if not is_terminal(n)]


def needs_compress(target):
    """返回 (是否需要压缩, 级别, 原因)。级别：light / heavy。"""
    closed = len(_closed_intent_ids(target))
    active = len(_active_nodes(target))
    if closed >= COMPRESS_HEAVY:
        return True, "heavy", "已关闭意图 %d ≥ %d" % (closed, COMPRESS_HEAVY)
    if active >= ACTIVE_NODE_LIMIT:
        return True, "heavy", "活跃节点 %d ≥ %d" % (active, ACTIVE_NODE_LIMIT)
    if closed >= COMPRESS_LIGHT:
        return True, "light", "已关闭意图 %d ≥ %d" % (closed, COMPRESS_LIGHT)
    return False, "", "关闭意图 %d / 活跃节点 %d，未达阈值" % (closed, active)


def compress(target, level="", keep_last=KEEP_LAST, force=False):
    """把最老的终态节点压成一行摘要，原节点不删、只标 compressed。

    目的不是省磁盘，是让 Planner 每轮拿到的上下文里不再堆着几十条已关闭意图。
    被压节点仍可通过 graph show / 原 jsonl 查回，证据链不丢。
    """
    ok, auto_level, why = needs_compress(target)
    level = (level or auto_level or "light").lower()
    if not force and not ok:
        return {"schema": "graph-compress/v1", "compressed": 0, "skipped": True,
                "reason": why, "level": level}
    # 按 append 顺序排，不按 created_at：同秒批量创建时时间戳没有区分度，
    # 退化成 id 字典序会把「最老 6 个」压成随机 6 个。
    order = {}
    for i, row in enumerate(read_events(target)):
        order.setdefault(str(row.get("id")), i)
    nodes = [n for n in load(target).values() if is_terminal(n)]
    nodes.sort(key=lambda n: order.get(str(n.get("id")), 0))
    digest_path = Path(target) / DIGEST_FILE
    old = {}
    if digest_path.exists():
        try:
            old = fastjson.loads(digest_path.read_text(encoding="utf-8"))
        except Exception:
            old = {}
    done = set(old.get("compressed_ids") or [])
    # 一次压到只剩最近 keep_last 个：分批压会让同一轮里连调两次 compress
    # 压两批，既不幂等，也没真正把上下文收下来。light/heavy 只影响摘要详细度。
    keep_ids = {n["id"] for n in nodes[-keep_last:]} if len(nodes) > keep_last else set()
    todo = [n for n in nodes if n["id"] not in done and n["id"] not in keep_ids]
    entries = list(old.get("entries") or [])
    for n in todo:
        item = {"id": n["id"], "kind": n.get("kind"),
                "title": str((n.get("payload") or {}).get("title") or
                             (n.get("payload") or {}).get("name") or "")[:80]}
        if level == "heavy":
            item["state"] = n.get("state")
            item["at"] = str(n.get("created_at") or "")
        entries.append(item)
        done.add(n["id"])
    data = {"schema": "graph-digest/v1", "level": level, "reason": why,
            "compressed_ids": sorted(done), "entries": entries[-400:],
            "updated_at": _now()}
    digest_path.write_text(fastjson.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    return {"schema": "graph-compress/v1", "level": level, "reason": why,
            "compressed": len(todo), "total_compressed": len(done),
            "digest": str(digest_path),
            "sample": entries[-min(5, len(entries)):] if entries else []}


def digest(target, limit=30):
    p = Path(target) / DIGEST_FILE
    if not p.exists():
        return {"schema": "graph-digest/v1", "entries": [], "compressed_ids": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {"schema": "graph-digest/v1", "entries": [], "compressed_ids": []}
    entries = data.get("entries") or []
    return {"schema": "graph-digest/v1", "level": data.get("level"),
            "total_compressed": len(data.get("compressed_ids") or []),
            "entries": entries[-limit:]}
