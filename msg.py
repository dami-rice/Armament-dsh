# -*- coding: utf-8 -*-
"""msg.py —— v7.8.0 多 agent 消息总线。

为什么不用 state.db：消息是纯追加事件，target 目录可移植；读游标独立存，
Leader/Planner/Worker 各自消费，不会互相顶掉未读。

  body.py --target T --role Worker-1 --agent worker-1 msg send \
      --to Planner --kind note --text "claim intent-x"
  body.py --target T --role Planner --agent planner-1 msg inbox

消息只放摘要和引用 id，不放证据全文——Leader 的上下文不能被证据淹掉。
"""
import fastjson as json
import time
from pathlib import Path

import role_policy
import target_paths

SCHEMA = "body-msg/v1"
# stop = 全局停机（只允许 Leader/user）；Worker 的“本单受阻”用 status。
KINDS = ("note", "intent", "find", "status", "goal", "constraint", "verify",
         "directive", "ack", "stop")


def _path(target):
    return Path(target_paths.target_dir(target)) / "messages.jsonl"


def _cursor_path(target):
    return Path(target_paths.target_dir(target)) / "state" / "inbox-cursors.json"


def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _rows(target):
    p = _path(target)
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        if isinstance(row, dict) and row.get("seq"):
            out.append(row)
    return out


def append(target, kind, sender, to, text, ref="", data=None):
    """追加一条消息；seq 在锁内取，保证并发 Worker 不重复。"""
    import ledger
    kind = str(kind or "note").strip().lower()
    if kind not in KINDS:
        raise ValueError("未知消息类型: %s（允许 %s）" % (kind, ",".join(KINDS)))
    sender = str(sender or "unknown").strip()
    # P0-20261207：stop 是全局停机信号，不是“本 intent 受阻”的告警。
    # Worker/Planner 的预算耗尽、WATCHDOG_STOP、WAF 拦截只能用 status/note；
    # 只有 Leader 或用户能发全局 stop。此前任意 Worker 的 status 文字被写成
    # kind=stop，campaign.tick 会在几十秒后把整轮 campaign 置 STOPPED。
    if kind == "stop" and sender not in ("Leader", "leader", "user", "human"):
        raise ValueError(
            "STOP_SCOPE_VIOLATION: 只有 Leader/user 能发全局 stop；"
            "Worker/Planner 请用 kind=status 或 note，并在 text 里写 blocked_by"
        )
    to = str(to or "").strip()
    if not to:
        raise ValueError("msg send 需要 --to（Planner/Worker/Leader/Verifier/all）")
    text = str(text or "").strip()
    if not text:
        raise ValueError("msg send 需要 --text")
    try:
        import secret_guard
        text = secret_guard.redact_tokens(text)
        data = secret_guard.redact_obj(dict(data or {}))
    except Exception:
        pass
    with ledger.exclusive(target, "messages"):
        rows = _rows(target)
        # P2-11：同一发件人 60 秒内重复发同一条消息，只保留第一条；
        # 避免重试/重试风暴把收件箱刷满（seq 不跳号）。
        now = time.time()
        for old in reversed(rows[-50:]):
            try:
                same = (str(old.get("kind") or "") == kind
                        and str(old.get("from") or "") == sender
                        and str(old.get("to") or "") == to
                        and str(old.get("text") or "") == text[:2000]
                        and now - float(old.get("ts") or 0) <= 60)
            except Exception:
                same = False
            if same:
                return dict(old, deduped=True)
        seq = int(rows[-1].get("seq") or len(rows)) + 1 if rows else 1
        ref = str(ref or "").strip()
        # v7.8.1：directive 没有外部 ref 时自动生成，Planner 才能 ack。
        if kind == "directive" and not ref:
            ref = "D-%06d" % seq
        rec = {
            "schema": SCHEMA,
            "seq": seq,
            "ts": round(time.time(), 3),
            "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "kind": kind,
            "from": str(sender or "unknown"),
            "to": to,
            "text": text[:2000],
            "ref": ref,
            "data": dict(data or {}),
        }
        # v8.4.2 P0-02：blocked_request 是阻塞升级信号（缺授权/账号/范围裁决）。
        # 结构化落 data + state/blocked-requests.json，host next/Dashboard 才能硬提示。
        if kind != "ack" and "[blocked_request]" in text:
            rec["data"].setdefault("blocked_request", True)
            rec["data"].setdefault("needs_user", "Leader" not in str(sender or ""))
            rec["data"].setdefault("escalate_to", "Leader")
        p = _path(target)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    if rec.get("data", {}).get("blocked_request"):
        _register_blocked(target, rec)
    return rec


def _blocked_path(target):
    return Path(target_paths.target_dir(target)) / "state" / "blocked-requests.json"


def _register_blocked(target, rec):
    """把 blocked_request 记为未解决阻塞，并发高优先级事件唤醒 Leader/Planner。"""
    try:
        import ledger
        p = _blocked_path(target)
        p.parent.mkdir(parents=True, exist_ok=True)
        with ledger.exclusive(target, "blocked"):
            data = _read_json(p, {}) or {}
            items = list(data.get("items") or [])
            if not any(int(x.get("seq") or 0) == int(rec.get("seq") or 0) for x in items):
                items.append({
                    "seq": int(rec.get("seq") or 0), "ts": rec.get("ts_iso") or "",
                    "from": rec.get("from") or "", "to": rec.get("to") or "",
                    "ref": rec.get("ref") or "", "text": str(rec.get("text") or "")[:800],
                    "needs_user": bool(rec.get("data", {}).get("needs_user", True)),
                    "resolved": False,
                })
            data = {"schema": "blocked-requests/v1", "items": items[-200:]}
            tmp = p.with_name(p.name + ".tmp.%d" % __import__("os").getpid())
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(p)
    except Exception:
        pass
    try:
        import events
        events.append(target, "blocked_request",
                      {"seq": rec.get("seq"), "from": rec.get("from"), "to": rec.get("to"),
                       "ref": rec.get("ref") or "", "text": str(rec.get("text") or "")[:300],
                       "needs_user": bool(rec.get("data", {}).get("needs_user", True))},
                      actor=str(rec.get("from") or ""), ref=str(rec.get("ref") or rec.get("seq") or ""))
    except Exception:
        pass


def blocked_requests(target, open_only=True):
    """未解决的 blocked_request 列表（只读，失败返回 []）。"""
    try:
        data = _read_json(_blocked_path(target), {}) or {}
        items = list(data.get("items") or [])
        if open_only:
            items = [x for x in items if not x.get("resolved")]
        return items
    except Exception:
        return []


def resolve_blocked(target, ident, by="Leader", note=""):
    """按 seq 或 ref 把阻塞标记为已解决；返回被解决的条目。"""
    ident = str(ident or "").strip()
    if not ident:
        return []
    try:
        import ledger
        p = _blocked_path(target)
        if not p.exists():
            return []
        solved = []
        with ledger.exclusive(target, "blocked"):
            data = _read_json(p, {}) or {}
            items = list(data.get("items") or [])
            for it in items:
                if it.get("resolved"):
                    continue
                if str(it.get("seq")) == ident or str(it.get("ref") or "") == ident:
                    it["resolved"] = True
                    it["resolved_by"] = str(by or "Leader")
                    it["resolved_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
                    it["resolve_note"] = str(note or "")[:300]
                    solved.append(it)
            if solved:
                data = {"schema": "blocked-requests/v1", "items": items[-200:]}
                tmp = p.with_name(p.name + ".tmp.%d" % __import__("os").getpid())
                tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
                tmp.replace(p)
        return solved
    except Exception:
        return []


def _write_cursor(target, consumer, value):
    import ledger
    consumer = str(consumer or "").strip()
    if not consumer:
        raise ValueError("msg cursor 需要 consumer")
    try:
        value = int(value or 0)
    except Exception:
        value = 0
    with ledger.exclusive(target, "messages"):
        cur = _read_json(_cursor_path(target), {}) or {}
        cur[consumer] = max(int(cur.get(consumer) or 0), value)
        p = _cursor_path(target)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text(json.dumps(cur, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(p)
        return int(cur[consumer])


def _unread_matched(target, consumer, since=None):
    consumer = str(consumer or "").strip()
    if not consumer:
        raise ValueError("msg inbox 需要 --agent")
    base = role_policy.base_role(consumer)
    rows = _rows(target)
    cursor = _read_json(_cursor_path(target), {}) or {}
    start = int(since) if since is not None else int(cursor.get(consumer) or 0)
    matched = []
    for row in rows:
        to = str(row.get("to") or "")
        if to not in (consumer, base, "all"):
            continue
        if int(row.get("seq") or 0) <= start:
            continue
        matched.append(row)
    return consumer, base, rows, start, matched


def deliver(target, consumer, limit=30):
    """把 consumer 的未读消息投递进上下文并推进游标（投递即已读）。

    与 msg.read 的区别：
      - 超过 limit 时保留最新 limit 条（而不是永远卡在最老的 limit 条）；
      - 游标推进到所有投递时已看到的未读最大 seq（包含被截断的更旧消息）；
      - 返回 total_unread / truncated / skipped，便于调用方感知积压规模。
    旧消息仍保留在 messages.jsonl，可用 `msg inbox --since <旧游标>` 重新查。
    """
    consumer, base, rows, start, matched = _unread_matched(target, consumer)
    lim = max(1, int(limit or 30))
    total = len(matched)
    shown = matched[-lim:] if total > lim else matched
    new_cursor = int(matched[-1]["seq"]) if matched else start
    if matched:
        new_cursor = _write_cursor(target, consumer, new_cursor)
    return {
        "schema": "body-inbox/v1",
        "consumer": consumer,
        "base_role": base,
        "since": start,
        "next_since": new_cursor,
        "count": len(shown),
        "total_unread": total,
        "truncated": bool(total > len(shown)),
        "skipped": max(0, total - len(shown)),
        "messages": shown,
    }


def mark_read(target, consumer, seq=None, ref="", note=""):
    """显式确认已读：推进 consumer 游标到指定 seq（或指定 ref 的最大 seq）。

    用于 Dashboard 提醒等需要“已读/已确认”回执的场景；也是 watch-event
    自动投递之外的显式确认入口。只前进不后退，幂等。
    """
    consumer = str(consumer or "").strip()
    if not consumer:
        raise ValueError("msg mark-read 需要 --agent")
    base = role_policy.base_role(consumer)
    rows = _rows(target)
    cursor = _read_json(_cursor_path(target), {}) or {}
    start = int(cursor.get(consumer) or 0)
    target_seq = 0
    if seq is not None:
        try:
            target_seq = int(seq or 0)
        except Exception:
            target_seq = 0
    if target_seq <= 0 and str(ref or "").strip():
        want = str(ref).strip()
        hits = [int(r.get("seq") or 0) for r in rows
                if str(r.get("ref") or "") == want
                and str(r.get("to") or "") in (consumer, base, "all")
                and int(r.get("seq") or 0) > start]
        if hits:
            target_seq = max(hits)
    if target_seq <= 0:
        raise ValueError("msg mark-read 需要有效的 --seq 或 --ref（当前无未读匹配）")
    new_cursor = _write_cursor(target, consumer, target_seq)
    return {
        "schema": "body-msg-read/v1",
        "ok": True,
        "consumer": consumer,
        "base_role": base,
        "acked_seq": min(target_seq, new_cursor),
        "cursor": new_cursor,
        "note": str(note or "")[:200],
    }


def read(target, consumer, since=None, limit=50, peek=False):
    """读某个消费者的收件箱。

    consumer 可以是 agent id（worker-1）或基础角色（Worker）。匹配规则：
    收件人等于 consumer、等于基础角色、或 all。
    """
    consumer = str(consumer or "").strip()
    if not consumer:
        raise ValueError("msg inbox 需要 --agent")
    base = role_policy.base_role(consumer)
    rows = _rows(target)
    cursor = _read_json(_cursor_path(target), {}) or {}
    start = int(since) if since is not None else int(cursor.get(consumer) or 0)
    matched = []
    for row in rows:
        to = str(row.get("to") or "")
        if to not in (consumer, base, "all"):
            continue
        if int(row.get("seq") or 0) <= start:
            continue
        matched.append(row)
        if len(matched) >= max(1, int(limit or 50)):
            break
    new_cursor = int(matched[-1]["seq"]) if matched else start
    if not peek and matched:
        import ledger
        with ledger.exclusive(target, "messages"):
            cur = _read_json(_cursor_path(target), {}) or {}
            cur[consumer] = max(int(cur.get(consumer) or 0), new_cursor)
            p = _cursor_path(target)
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_name(p.name + ".tmp")
            tmp.write_text(json.dumps(cur, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(p)
    return {
        "schema": "body-inbox/v1",
        "consumer": consumer,
        "base_role": base,
        "since": start,
        "next_since": new_cursor,
        "count": len(matched),
        "messages": matched,
    }


def rows(target):
    """公开只读消息行；campaign 等无状态组件用它，不碰私有实现。"""
    return _rows(target)


def unread(target, consumer, limit=50):
    """只读返回 consumer 未读消息（不推进游标），供 host_watch 等去重判断。"""
    consumer = str(consumer or "").strip()
    if not consumer:
        raise ValueError("msg unread 需要 consumer")
    base = role_policy.base_role(consumer)
    rows = _rows(target)
    cursor = _read_json(_cursor_path(target), {}) or {}
    start = int(cursor.get(consumer) or 0)
    matched = []
    for row in rows:
        to = str(row.get("to") or "")
        if to not in (consumer, base, "all"):
            continue
        if int(row.get("seq") or 0) <= start:
            continue
        matched.append(row)
        if len(matched) >= max(1, int(limit or 50)):
            break
    new_cursor = int(matched[-1]["seq"]) if matched else start
    return {
        "schema": "body-inbox/v1",
        "consumer": consumer,
        "base_role": base,
        "since": start,
        "next_since": new_cursor,
        "count": len(matched),
        "total_unread": len(matched),
        "truncated": False,
        "messages": matched,
    }


def ack_owner(directive):
    """v7.9.6：directive 该由谁 ack —— 只看收件人，不猜。

    - 具体收件人（Worker-2 / planner-795 / Planner / Verifier）→ 收件人自己；
    - 广播（all / *）或空 → Leader（广播由编排方负责确认）。
    这里只回答"该谁 ack"，是否阻塞流水线由 campaign 决定。
    """
    row = directive if isinstance(directive, dict) else {}
    to = str(row.get("to") or "").strip()
    if not to or to in ("all", "*"):
        return "Leader"
    return to


def ack(target, sender, directive_id, intent_ids=None, text=""):
    """Planner 对 Leader directive 的回执；同一 directive 重复 ack 幂等。

    v7.8.1：Leader 的想法不能静默丢；ack 的 ref 必须指向一条 directive。
    """
    directive_id = str(directive_id or "").strip()
    if not directive_id:
        raise ValueError("msg ack 需要 --id（directive id）")
    rows = _rows(target)
    found = [r for r in rows
             if r.get("kind") == "directive" and str(r.get("ref") or "") == directive_id]
    if not found:
        # v8.4.2 P0-02：也允许 Leader 用 msg ack --id <blocked seq/ref> 确认已上报/已裁决。
        solved = resolve_blocked(target, directive_id, by=sender, note=text)
        if not solved:
            raise ValueError("directive 不存在: %s" % directive_id)
        return {"schema": "body-msg-ack/v1", "ok": True, "blocked_resolved": solved,
                "message": append(target, "ack", sender, "Leader",
                                  text or ("blocked resolved %s" % directive_id),
                                  ref=directive_id,
                                  data={"blocked_resolved": [x.get("seq") for x in solved]}),
                "idempotent": False}
    for r in rows:
        if (r.get("kind") == "ack" and str(r.get("ref") or "") == directive_id
                and str(r.get("from") or "") == str(sender or "")):
            return {"schema": "body-msg-ack/v1", "ok": True, "message": r,
                    "idempotent": True}
    ids = [str(x) for x in (intent_ids or []) if str(x).strip()]
    return {"schema": "body-msg-ack/v1", "ok": True,
            "message": append(target, "ack", sender, "Leader",
                              text or ("ack %s" % directive_id),
                              ref=directive_id, data={"intent_ids": ids}),
            "idempotent": False}


def send(target, kind, sender, to, text, ref="", data=None):
    rec = append(target, kind, sender, to, text, ref=ref, data=data)
    return {"schema": "body-msg-send/v1", "ok": True, "message": rec,
            "next_since": rec["seq"]}
