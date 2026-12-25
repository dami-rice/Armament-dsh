#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dashboard.v2 —— 把 apf-dashboard/v1 快照适配为控制台 v2 数据契约。

只读：不写 target、不输出 token/nonce/hash/cookie/TTL 技术字段。
前端只消费本模块输出的 `apf-dashboard/v2`。
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

try:
    from dashboard import dal
except Exception:  # pragma: no cover
    import dal  # type: ignore

SCHEMA = "apf-dashboard/v2"

CAMPAIGN_CN = {
    "RUNNING": "运行中", "WAITING_PLANNER": "等待规划器",
    "WAITING_WORKER": "等待执行器", "WAITING_VERIFIER": "等待验证官",
    "WAITING_HUMAN": "等待人工处理", "PAUSED_BUDGET": "预算暂停",
    "PAUSED_TIME": "时间盒暂停", "PAUSED_CHANNEL": "通道暂停",
    "DONE": "已完成", "STOPPED": "已停止", "BLOCKED": "已阻塞", "STALE": "已停滞",
}
ROLE_STATE_CN = {"active": "在线", "expired": "会话已过期", "spawning": "等待拉起",
                 "missing": "未就位", "idle": "空闲"}
TEST_CLASS_CN = {
    "sqli": "SQL 注入排查", "xss": "跨站脚本排查", "ssrf": "服务端请求伪造排查",
    "idor": "越权访问排查", "traversal": "路径穿越排查",
    "auth_bypass": "认证绕过", "auth-bypass": "认证绕过",
    "info_leak": "信息泄露排查", "access_control": "访问控制排查",
}
SEVERITY_CN = {"critical": "严重", "high": "高危", "medium": "中危",
               "low": "低危", "info": "提示", "unknown": "未知"}


def _read_json(p: Path, default=None):
    try:
        v = json.loads(Path(p).read_text(encoding="utf-8"))
        return v
    except Exception:
        return default


# ---------------------------------------------------------------------------
# LLM 运行时（.llm-runtime）角色状态桥接：Dashbaord 只读，不依赖 llm_runtime 包
# ---------------------------------------------------------------------------
def _safe_int(value, default=0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def _pid_alive(pid) -> bool:
    pid = _safe_int(pid, 0)
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            # PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = k32.OpenProcess(0x1000, False, pid)
            if not handle:
                # 5 = ACCESS_DENIED：进程存在但无权查询
                return _safe_int(k32.GetLastError(), 0) == 5
            try:
                code = ctypes.c_ulong(0)
                if k32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return _safe_int(code.value, 0) == 259  # STILL_ACTIVE
                return True
            finally:
                k32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def _runtime_role_order(slot: str):
    slot = str(slot or "")
    if slot == "Planner":
        return (0, 0, slot)
    m = re.match(r"Worker-(\d+)$", slot)
    if m:
        return (1, int(m.group(1)), slot)
    if slot == "Verifier":
        return (2, 0, slot)
    return (3, 0, slot)


def _llm_runtime_view(tpath) -> dict:
    """读取 `<target>/.llm-runtime/status.json` 与 roles/*.json，输出脱敏只读视图。"""
    tpath = Path(tpath)
    rt_dir = tpath / ".llm-runtime"
    status = _read_json(rt_dir / "status.json", {}) or {}
    if not isinstance(status, dict):
        status = {}
    cfg_exists = (tpath / "llm-runtime.json").is_file()
    if not status and not rt_dir.is_dir() and not cfg_exists:
        return {
            "schema": "apf-llm-runtime-view/v1", "supported": False,
            "running": False, "state": "stopped", "state_cn": "未启动",
            "roles": [],
        }

    raw_roles = status.get("roles") if isinstance(status.get("roles"), dict) else {}
    merged = {}
    for slot, row in raw_roles.items():
        if isinstance(row, dict):
            merged[str(slot)] = dict(row)
    rdir = rt_dir / "roles"
    if rdir.is_dir():
        for fp in sorted(rdir.glob("*.json")):
            row = _read_json(fp, {})
            if not isinstance(row, dict):
                continue
            slot = str(row.get("slot") or row.get("role") or fp.stem)
            if not slot:
                continue
            prev = merged.get(slot)
            if prev is None or dal._parse_ts(row.get("updated_at")) >= dal._parse_ts(prev.get("updated_at")):
                merged[slot] = dict(row)

    stored_state = str(status.get("state") or "")
    pid = _safe_int(status.get("supervisor_pid"), 0)
    alive = _pid_alive(pid) if pid else False
    running = bool(pid and alive and stored_state in ("starting", "running", "stopping"))
    if running:
        state_name = stored_state or "running"
        state_cn = {"starting": "启动中", "running": "运行中", "stopping": "停止中"}.get(
            state_name, "运行中")
    elif stored_state == "error":
        state_name, state_cn = "error", "异常停止"
    elif pid and not alive and stored_state in ("starting", "running", "stopping"):
        state_name, state_cn = "crashed", "进程已退出"
    else:
        state_name = "stopped"
        state_cn = "未启动" if not status else "已停止"

    roles = []
    safe_keys = ("slot", "role", "base_role", "agent", "backend", "model", "llm_id",
                 "llm_name", "state", "state_cn", "current_intent", "last_action",
                 "last_error", "last_trigger_reason", "turns", "calls",
                 "updated_at", "started_at")
    for slot in sorted(merged.keys(), key=_runtime_role_order):
        raw = merged.get(slot) or {}
        if not isinstance(raw, dict):
            continue
        row = {k: raw.get(k) for k in safe_keys if k in raw}
        row["slot"] = slot
        row["role"] = str(raw.get("role") or slot)
        row["base_role"] = str(raw.get("base_role") or (
            "Planner" if slot == "Planner" else (
                "Verifier" if slot == "Verifier" else (
                    "Worker" if slot.startswith("Worker") else ""))))
        row["agent"] = str(raw.get("agent") or slot.lower())
        role_pid = _safe_int(raw.get("pid"), 0)
        if isinstance(raw.get("process_alive"), bool):
            proc_alive = bool(raw.get("process_alive")) and running
        else:
            proc_alive = bool(running and role_pid and _pid_alive(role_pid))
        row["process_alive"] = proc_alive
        roles.append(row)

    return {
        "schema": "apf-llm-runtime-view/v1",
        "supported": True,
        "running": bool(running),
        "state": state_name,
        "state_cn": state_cn,
        "run_id": str(status.get("run_id") or ""),
        "supervisor_pid": pid if alive else 0,
        "started_at": str(status.get("started_at") or ""),
        "updated_at": str(status.get("updated_at") or ""),
        "roles": roles,
    }


def _runtime_action_text(row: dict) -> str:
    la = row.get("last_action") if isinstance(row.get("last_action"), dict) else None
    text = ""
    if la:
        tool = str(la.get("tool") or "")
        reason = str(la.get("reason") or "")
        if tool or reason:
            head = tool + ("（失败）" if la.get("ok") is False else "")
            text = (head + " · " + reason) if (head and reason) else (head or reason)
        if la.get("ok") is False:
            summary = la.get("summary") if isinstance(la.get("summary"), dict) else {}
            err = str(summary.get("error") or "")
            if err and err not in text:
                text = (text + " · " + err) if text else err
    if not text and row.get("last_error"):
        text = str(row.get("last_error") or "")
    return text[:260]


def _apply_runtime_roles(role_by_slot: dict, rt: dict) -> None:
    """把 .llm-runtime 的角色状态覆盖到 Dashboard 角色卡数据源（无 llm-runtime 时不动）。"""
    if not isinstance(rt, dict) or not rt.get("supported"):
        return
    roles = [r for r in (rt.get("roles") or []) if isinstance(r, dict)]
    if not roles:
        return
    rt_slots = {str(r.get("slot") or r.get("role") or "") for r in roles}
    for slot in list(role_by_slot.keys()):
        _low = str(slot or "").lower()
        if (_low in ("planner", "verifier") or _low.startswith("worker")) \
                and slot not in rt_slots:
            role_by_slot.pop(slot, None)
    running = bool(rt.get("running"))
    for row in roles:
        slot = str(row.get("slot") or row.get("role") or "").strip()
        if not slot:
            continue
        base = role_by_slot.get(slot) or {}
        alive = bool(running and row.get("process_alive"))
        state_cn = str(row.get("state_cn") or row.get("state") or "")
        action_text = _runtime_action_text(row)
        recent = base.get("recent_action")
        if action_text:
            recent = {"ts": _hhmm(row.get("updated_at") or ""), "kind": "runtime",
                      "text": action_text[:240]}
        if alive:
            hint = ("在线 · " + state_cn) if state_cn else "在线"
        elif running:
            hint = ("进程未在线 · " + state_cn) if state_cn else "进程未在线"
        else:
            hint = "离线 · 运行时未启动"
        merged = dict(base)
        merged.update({
            "role": slot,
            "base_role": str(row.get("base_role") or (
                "Planner" if slot == "Planner" else (
                    "Verifier" if slot == "Verifier" else (
                        "Worker" if slot.startswith("Worker") else "")))),
            "agent": str(row.get("agent") or base.get("agent") or slot.lower()),
            "state": "active" if alive else "offline",
            "last_seen": str(row.get("updated_at") or base.get("last_seen") or ""),
            "recent_action": recent,
            "status_hint": hint,
            "runtime_managed": True,
            "runtime_state": str(row.get("state") or ""),
            "runtime_state_cn": state_cn,
            "runtime_last_error": str(row.get("last_error") or ""),
            "runtime_model": str(row.get("llm_name") or row.get("model") or ""),
            "runtime_turns": _safe_int(row.get("turns"), 0),
            "runtime_calls": _safe_int(row.get("calls"), 0),
        })
        role_by_slot[slot] = merged


def _leader_consumer(tpath) -> dict:
    """Leader 自动拉起守护心跳（只读，无敏感字段）。"""
    hb = _read_json(Path(tpath) / "state" / "leader-spawn-consumer.json", {}) or {}
    try:
        age = max(0.0, time.time() - float(hb.get("last_seen_epoch") or 0))
    except Exception:
        age = 1e12
    alive = bool(hb) and age <= 90.0
    return {
        "alive": alive,
        "consumer": str(hb.get("consumer") or ""),
        "state": str(hb.get("state") or ""),
        "last_seen": str(hb.get("last_seen") or ""),
        "age_seconds": None if age > 1e11 else round(age, 1),
    }


def _watchdog_info(tpath) -> dict:
    """host_watch 机械看门狗是否在跑（只读锁文件 + PID 存活探测）。"""
    try:
        import host_watch
        st = host_watch.status(str(tpath)) or {}
        lock = st.get("lock") or {}
        return {"running": bool(st.get("running")), "pid": int(lock.get("pid") or 0),
                "started_at": str(lock.get("started_at") or "")}
    except Exception:
        return {"running": False, "pid": 0, "started_at": ""}


def _last_planner_reminder(tpath):
    """最近一次控制台提醒的送达/已读/已响应状态，避免按钮点完毫无反馈。"""
    try:
        acts = dal._tail_jsonl(Path(tpath) / "state" / "dashboard-actions.jsonl", 200)
        msgs = dal._tail_jsonl(Path(tpath) / "messages.jsonl", 400)
    except Exception:
        return None
    remind_acts = [a for a in acts if isinstance(a, dict)
                   and str(a.get("action") or "") == "remind_planner"]
    if not remind_acts:
        return None
    last = remind_acts[-1]
    ts = dal._parse_ts(last.get("ts") or "")
    if not ts:
        return None
    detail = last.get("detail") if isinstance(last.get("detail"), dict) else {}
    text = str(detail.get("text") or "")
    seq = int(detail.get("message_seq") or 0)
    if seq <= 0:
        # 旧审计没记 message_seq；msg.append 有 60 秒去重窗口，按文本/时间找对应消息。
        matched = None
        best_delta = 1e12
        for m in msgs:
            if not isinstance(m, dict):
                continue
            if str(m.get("from") or "") != "dashboard-user" or str(m.get("to") or "") != "Planner":
                continue
            if str(m.get("ref") or "") != "dashboard-remind" and str(m.get("text") or "") != text:
                continue
            mts = dal._parse_ts(m.get("ts_iso") or m.get("ts") or "")
            if not mts:
                continue
            delta = abs(mts - ts)
            if delta <= 90 and delta < best_delta:
                best_delta = delta
                matched = m
        seq = int((matched or {}).get("seq") or 0)
    cursor = 0
    try:
        cursors = _read_json(Path(tpath) / "state" / "inbox-cursors.json", {}) or {}
        # msg.py 以 --agent 作为游标键：新角色代理通常写 planner-840，
        # 旧调用/测试可能只写基角色 Planner；两者都要算 Planner 已读。
        for key, value in cursors.items():
            k = str(key or "").strip().lower()
            if k == "planner" or k.startswith("planner-"):
                try:
                    cursor = max(cursor, int(value or 0))
                except Exception:
                    continue
    except Exception:
        cursor = 0
    reply = None
    for m in msgs:
        if not isinstance(m, dict):
            continue
        frm = str(m.get("from") or "")
        if frm != "Planner" and not frm.lower().startswith("planner-"):
            continue
        if str(m.get("kind") or "") not in ("intent", "status", "note", "ack"):
            continue
        mts = dal._parse_ts(m.get("ts_iso") or m.get("ts") or "")
        if mts and mts >= ts - 1:
            reply = m
    if reply is not None:
        status, status_cn = "replied", "Planner 已响应"
        rts = dal._parse_ts(reply.get("ts_iso") or reply.get("ts") or "")
        reply_time = _hhmm(rts) if rts else ""
        reply_text = str(reply.get("text") or "")[:100]
    elif seq and cursor >= seq:
        status, status_cn = "read", "Planner 已读"
        reply_time, reply_text = "", ""
    else:
        status, status_cn = "sent", "已送达，等待 Planner 读取"
        reply_time, reply_text = "", ""
    return {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts)),
            "time": _hhmm(ts), "text": text[:200], "message_seq": seq,
            "status": status, "status_cn": status_cn,
            "reply_time": reply_time, "reply_text": reply_text}


def _cn_test(v):
    raw = str(v or "").strip()
    if not raw:
        return "常规安全排查"
    low = raw.lower()
    return TEST_CLASS_CN.get(low, raw)


def _rel_time(value) -> str:
    ts = dal._parse_ts(value)
    if not ts:
        return "从未"
    delta = max(0, int(time.time() - ts))
    if delta < 60:
        return "%d 秒前" % delta
    if delta < 3600:
        return "%d 分钟前" % (delta // 60)
    if delta < 86400:
        return "%d 小时前" % (delta // 3600)
    return "%d 天前" % (delta // 86400)


def _hhmm(value) -> str:
    ts = dal._parse_ts(value)
    if not ts:
        return str(value or "")[:16]
    return time.strftime("%H:%M", time.localtime(ts))


def _last_event(snap):
    timeline = snap.get("timeline") or []
    return timeline[0] if timeline else None


def _build_taskbook(intent, payload):
    pl = payload or {}
    directions = pl.get("directions") or []
    if not isinstance(directions, list):
        directions = [str(directions)]
    details = str(pl.get("details") or intent.get("details") or
                  intent.get("why") or "按任务书与当前覆盖缺口执行只读验证。")
    why = str(pl.get("why") or intent.get("why") or "")
    falsify = str(pl.get("falsify") or intent.get("falsify") or "")
    acceptance = str(pl.get("acceptance") or intent.get("acceptance") or "")
    return {
        "details": details,
        "directions": [str(x) for x in directions if str(x).strip()],
        "why": why,
        "falsify": falsify,
        "acceptance": acceptance,
    }


def _render_worker_prompt(slot, agent, intent, taskbook):
    """展示给用户的“Planner 下发提示词”只读视图；不包含任何 token/nonce。"""
    try:
        import role_cards
        base = role_cards.CORE_RULES + "\n\n" + role_cards.WORKER_CARD
    except Exception:
        base = "你是 Armament Worker，按当前 intent 任务书执行并写回证据。"
    lines = ["【当前任务书】", "意图：%s（%s）" % (
        intent.get("summary") or intent.get("id") or "未命名意图",
        intent.get("id") or "")]
    for label, key in (("目标", "goal_text"), ("为什么派这条", "why"),
                       ("详情", "details"), ("本轮要拿到", "acceptance"),
                       ("证伪标准", "falsify")):
        val = (intent.get(key) if key in intent else taskbook.get(key)) or ""
        if val:
            lines.append("%s：%s" % (label, val))
    if taskbook.get("directions"):
        lines.append("参考方向：")
        for d in taskbook["directions"]:
            lines.append("- %s" % d)
    lines.append("")
    lines.append("（只读展示；提示词由角色模板和当前任务书实时渲染，不含任何凭据。）")
    return base + "\n\n" + "\n".join(lines)


def build_v2(target, snap=None):
    tpath = Path(target).resolve()
    snap = snap or dal.build_snapshot(str(tpath))
    tpath = Path(snap.get("target", {}).get("root") or tpath)
    now = time.time()

    graph_nodes = dal._load_graph_nodes(tpath)
    node_by_id = {}
    for nid, n in (graph_nodes or {}).items():
        if isinstance(n, dict) and n.get("kind") == "intent":
            node_by_id[str(nid)] = n

    roles_raw = snap.get("roles") or []
    role_by_slot = {str(r.get("role") or ""): r for r in roles_raw
                    if isinstance(r, dict)}
    runtime_view = _llm_runtime_view(tpath)
    _apply_runtime_roles(role_by_slot, runtime_view)
    role_summary = snap.get("role_summary") or {}
    intents = snap.get("intents") or []
    counts = snap.get("intent_counts") or {}
    goal_docs = dal._read_json(tpath / "goals.json", {}) or {}
    mission_raw = dal._read_json(tpath / "mission.json", {}) or {}
    scope_raw = dal._read_json(tpath / "scope.json", {}) or {}
    cons_raw = dal._read_json(tpath / "constraints.json", {}) or {}
    camp = (snap.get("target") or {}).get("campaign") or {}
    manifest = dal._read_json(tpath / "target.json", {}) or {}

    # 最近真实探针活动：events.jsonl 不记录代理请求动作，但 probe-ledger.jsonl 每发一次请求都会追加。
    try:
        probe_rows = dal._tail_jsonl(tpath / "probe-ledger.jsonl", 400)
    except Exception:
        probe_rows = []
    last_probe_by_intent = {}
    last_probe_by_role = {}
    last_probe_at = 0.0
    last_verifier_probe_at = 0.0
    last_verifier_action = ""
    for rec in probe_rows:
        raw_ts = rec.get("ts")
        if raw_ts in (None, ""):
            raw_ts = rec.get("ts_iso")
        ts_val = dal._parse_ts(raw_ts)
        if not ts_val:
            continue
        iid = str(rec.get("intent_id") or "")
        if iid and ts_val > last_probe_by_intent.get(iid, 0.0):
            last_probe_by_intent[iid] = ts_val
        role_name = str(rec.get("role") or "")
        if role_name and ts_val > last_probe_by_role.get(role_name, 0.0):
            last_probe_by_role[role_name] = ts_val
        if role_name.lower().startswith("verifier") and ts_val >= last_verifier_probe_at:
            last_verifier_probe_at = ts_val
            method = str(rec.get("method") or "GET").upper()
            url = str(rec.get("url") or "")[:160]
            status = rec.get("status")
            last_verifier_action = "%s %s → %s" % (
                method, url, status if status is not None else "?")
        if ts_val > last_probe_at:
            last_probe_at = ts_val

    # ---- 当前意图台账 ----
    intent_rows = []
    for it in intents:
        iid = str(it.get("id") or "")
        node = node_by_id.get(iid) or {}
        pl = node.get("payload") or {}
        st = str(it.get("status") or "").lower()
        status_cn = {"running": "执行中", "claimed": "执行中", "in_progress": "执行中",
                     "open": "待领取", "proposed": "待领取", "approved": "待领取",
                     "paused": "已暂停", "blocked": "已阻塞", "exhausted": "已耗尽",
                     "done": "已完成", "stopped": "已停止",
                     "quarantined": "已隔离 · 待确认"}.get(st, st or "未知")
        row = dict(it)
        row.update({
            "id": iid,
            "summary": str(it.get("summary") or pl.get("summary") or "未命名意图"),
            "status_cn": status_cn,
            "goal_id": str(pl.get("goal_id") or it.get("goal_id") or ""),
            "why": str(pl.get("why") or ""),
            "falsify": str(pl.get("falsify") or ""),
            "acceptance": str(pl.get("acceptance") or ""),
            "details": str(pl.get("details") or ""),
            "directions": [str(x) for x in (pl.get("directions") or [])],
            "test_class": str(pl.get("test_class") or it.get("test_class") or ""),
            "test_class_cn": _cn_test(pl.get("test_class") or it.get("test_class")),
            "quota": dal._as_int(it.get("quota") if it.get("quota") is not None
                                 else pl.get("quota_probes")),
            "used": dal._as_int(it.get("used_actual") if it.get("used_actual") is not None
                                 else it.get("used")),
            "used_actual": dal._as_int(it.get("used_actual") if it.get("used_actual") is not None
                                        else it.get("used")),
            "used_reported": dal._as_int(it.get("used_reported")),
            "used_evidence": dal._as_int(it.get("used_evidence")),
            "reconcile_warning": str(it.get("reconcile_warning") or ""),
            "assignment_id": str(it.get("assignment_id") or pl.get("assignment_id") or ""),
            "assignment_state": str(it.get("assignment_state") or pl.get("assignment_state") or ""),
            "assignment_request_id": str(it.get("assignment_request_id") or pl.get("request_id") or ""),
            "quarantine_reason": str(it.get("quarantine_reason") or pl.get("quarantine_reason") or ""),
        })
        intent_rows.append(row)

    # ---- 目标 ----
    goals_out = []
    goal_text_by_id = {}
    for g in (goal_docs.get("goals") or []):
        if not isinstance(g, dict):
            continue
        gid = str(g.get("id") or "")
        gtext = str(g.get("text") or "未命名目标")
        goal_text_by_id[gid] = gtext
        gst = str(g.get("status") or "open")
        linked = 0
        for f in (snap.get("findings") or []):
            if str(f.get("status") or "") == "confirmed":
                linked += 1
        running_n = sum(1 for it in intent_rows
                        if it["goal_id"] == gid and it["status"].lower() in ("running", "claimed", "in_progress"))
        goals_out.append({
            "id": gid, "text": gtext, "metric": str(g.get("metric") or ""),
            "vulnclass": str(g.get("vulnclass") or ""),
            "state": gst,
            "state_cn": {"open": "进行中", "met": "已达成", "abandoned": "已放弃"}.get(gst, gst),
            "linked_findings": linked if gid else 0,
            "running_intents": running_n,
        })

    # ---- 角色 ----
    workers_out = []
    worker_slots = [s for s in role_by_slot if s.startswith("Worker")]
    planner_raw = role_by_slot.get("Planner") or {}
    online_workers = []
    running_workers = []
    idle_workers = []
    try:
        all_traces = dal._collect_traces(tpath, [])
    except Exception:
        all_traces = []
    for slot in worker_slots:
        r = role_by_slot.get(slot) or {}
        state = str(r.get("state") or "missing")  # active/expired/spawning/missing
        current = None
        owner_matches = (slot, str(r.get("agent") or ""))
        row_intent = None
        for it in intent_rows:
            if it["status"].lower() in ("running", "claimed", "in_progress") \
                    and str(it.get("owner") or "") in owner_matches:
                row_intent = it
                break
        state_str = "idle"
        runtime_busy = bool(r.get("runtime_managed")
                            and str(r.get("runtime_state") or "") in ("thinking", "acting"))
        if state == "active" and (row_intent is not None or runtime_busy):
            state_str = "running"
            online_workers.append(slot)
            running_workers.append(slot)
            if row_intent is None:
                state_cn = "执行中 · " + (str(r.get("runtime_state_cn") or "思考中"))
                probe_ts = 0.0
                workers_out.append({
                    "slot": slot,
                    "online": True,
                    "state": state_str,
                    "state_cn": state_cn,
                    "current_intent": None,
                    "last_seen": _rel_time(r.get("last_seen")),
                    "last_seen_iso": str(r.get("last_seen") or ""),
                    "last_activity_rel": _rel_time(r.get("last_seen")),
                    "agent": str(r.get("agent") or ""),
                    "recent_traces": [],
                    "runtime_managed": True,
                    "runtime_state": str(r.get("runtime_state") or ""),
                    "runtime_state_cn": str(r.get("runtime_state_cn") or ""),
                    "runtime_model": str(r.get("runtime_model") or ""),
                    "runtime_calls": _safe_int(r.get("runtime_calls"), 0),
                    "runtime_last_error": str(r.get("runtime_last_error") or ""),
                })
                continue
            tb = _build_taskbook(row_intent, (node_by_id.get(row_intent["id"]) or {}).get("payload") or {})
            quota = dal._as_int(row_intent.get("quota"))
            used = dal._as_int(row_intent.get("used_actual") if row_intent.get("used_actual") is not None
                               else row_intent.get("used"))
            used_reported = dal._as_int(row_intent.get("used_reported"))
            used_evidence = dal._as_int(row_intent.get("used_evidence"))
            reconcile_warning = str(row_intent.get("reconcile_warning") or "")
            if quota <= 0:
                quota = 200
            probe_ts = last_probe_by_intent.get(str(row_intent.get("id") or ""), 0.0)
            current = {
                "id": row_intent["id"],
                "summary": row_intent["summary"],
                "goal_id": row_intent.get("goal_id") or "",
                "goal_text": goal_text_by_id.get(str(row_intent.get("goal_id") or ""), "未绑定目标"),
                "priority": dal._as_int(row_intent.get("priority")),
                "test_class": row_intent.get("test_class") or "",
                "test_class_cn": row_intent.get("test_class_cn") or _cn_test(row_intent.get("test_class")),
                "why": tb["why"], "acceptance": tb["acceptance"],
                "falsify": tb["falsify"],
                "directions": tb["directions"],
                "taskbook": tb,
                "budget": {"used": used, "used_actual": used, "used_reported": used_reported,
                           "quota": quota, "used_evidence": used_evidence,
                           "reconcile_warning": reconcile_warning},
                "last_activity_rel": _rel_time(probe_ts) if probe_ts else "",
                "rendered_prompt": _render_worker_prompt(
                    slot, str(r.get("agent") or slot), dict(row_intent, **tb), tb),
            }
        elif state == "active":
            state_str = "idle"
            idle_workers.append(slot)
            online_workers.append(slot)
        elif state == "expired":
            state_str = "expired"
        elif state == "spawning":
            state_str = "spawning"
        else:
            state_str = "offline"
        # 该 Worker 最近 traces
        recent_traces = []
        agent = str(r.get("agent") or "")
        traces = all_traces
        for tr in reversed(traces):
            if agent and str(tr.get("agent") or "") == agent:
                recent_traces.append({
                    "ts": _hhmm(tr.get("ts") or ""),
                    "text": str(tr.get("text") or "")[:300],
                })
            if len(recent_traces) >= 8:
                break
        probe_ts = 0.0
        if row_intent is not None:
            probe_ts = last_probe_by_intent.get(str(row_intent.get("id") or ""), 0.0)
        state_cn = {"running": "执行中", "idle": "空闲 · 待派单",
                    "expired": "会话已过期", "spawning": "等待 Leader 拉起",
                    "offline": "离线"}.get(state_str, state_str)
        if r.get("runtime_managed"):
            rt_cn = str(r.get("runtime_state_cn") or "")
            if state_str == "running":
                state_cn = "执行中" + (" · " + rt_cn if rt_cn else "")
            elif state_str == "idle":
                state_cn = "空闲 · " + (rt_cn or "等待事件")
            elif state_str == "offline":
                state_cn = "离线 · 运行时未启动"
        workers_out.append({
            "slot": slot,
            "online": state == "active",
            "state": state_str,
            "state_cn": state_cn,
            "current_intent": current,
            "last_seen": _rel_time(r.get("last_seen")),
            "last_seen_iso": str(r.get("last_seen") or ""),
            "last_activity_rel": _rel_time(probe_ts) if probe_ts else _rel_time(r.get("last_seen")),
            "agent": agent,
            "recent_traces": recent_traces,
            "runtime_managed": bool(r.get("runtime_managed")),
            "runtime_state": str(r.get("runtime_state") or ""),
            "runtime_state_cn": str(r.get("runtime_state_cn") or ""),
            "runtime_model": str(r.get("runtime_model") or ""),
            "runtime_calls": _safe_int(r.get("runtime_calls"), 0),
            "runtime_last_error": str(r.get("runtime_last_error") or ""),
        })

    # 如果槽位在 role_plan 里还存在但 dal 没有返回，补出 spawning/missing 行
    plan_raw = dal._read_json(tpath / "role-plan.json", {}) or {}
    for slot in (plan_raw.get("workers") or []):
        if slot not in [w["slot"] for w in workers_out]:
            workers_out.append({
                "slot": slot, "online": False, "state": "spawning",
                "state_cn": "等待 Leader 拉起", "current_intent": None,
                "last_seen": "已下发启动卡", "last_seen_iso": "",
                "agent": "", "recent_traces": [],
            })

    planner_state = str(planner_raw.get("state") or "missing")
    planner_online = planner_state == "active"
    planner_state_cn = {
        "active": "在线 · 正在调度", "expired": "会话已过期",
        "spawning": "等待 Leader 拉起", "missing": "未就位",
        "offline": "离线 · 运行时未启动",
    }.get(planner_state, planner_state)
    if planner_online and planner_raw.get("runtime_managed"):
        _rt_planner_cn = str(planner_raw.get("runtime_state_cn") or "")
        if _rt_planner_cn:
            planner_state_cn = "在线 · " + _rt_planner_cn
    if not planner_online and planner_state == "expired":
        planner_state_cn = "会话已过期"
    last_action_event = _last_event(snap)
    planner_last_action = (planner_raw.get("recent_action") or {}).get("text") \
        if isinstance(planner_raw.get("recent_action"), dict) else ""
    if not planner_last_action:
        planner_last_action = planner_raw.get("status_hint") or "等待首次派单"
    if planner_raw.get("last_seen"):
        planner_last_action = "%s · %s" % (_rel_time(planner_raw.get("last_seen")), planner_last_action)

    # Verifier 不在 Worker 网格里，此前完全没有卡片；独立复核是真实执行动作，必须可见。
    verifier_raw = role_by_slot.get("Verifier") or {}
    verifier_state = str(verifier_raw.get("state") or "missing")
    verifier_online = verifier_state == "active"
    verifier_hint = str(verifier_raw.get("status_hint") or "")
    if verifier_online and not verifier_hint:
        verifier_hint = "在线 · 等待复核任务"
    verifier_last_seen_ts = dal._parse_ts(verifier_raw.get("last_seen") or "")
    verifier_activity_ts = max(verifier_last_seen_ts or 0.0, last_verifier_probe_at)
    verifier_activity_age = int(max(0.0, now - verifier_activity_ts)) if verifier_activity_ts else None
    verifier_probe_age = int(max(0.0, now - last_verifier_probe_at)) if last_verifier_probe_at else None
    verifier_recent_active = bool(verifier_online and verifier_activity_age is not None
                                  and verifier_activity_age <= 300)
    verifier_live_probing = bool(verifier_online and verifier_probe_age is not None
                                 and verifier_probe_age <= 120)
    verifier_state_cn = {"active": "在线 · 正在复核" if verifier_recent_active else "在线 · 待命",
                         "expired": "会话已过期", "spawning": "等待 Leader 拉起",
                         "missing": "未就位", "offline": "离线 · 运行时未启动"}.get(
                             verifier_state, verifier_state)
    if verifier_online and verifier_raw.get("runtime_managed"):
        _rt_verifier_cn = str(verifier_raw.get("runtime_state_cn") or "")
        verifier_state_cn = ("在线 · " + _rt_verifier_cn) if _rt_verifier_cn else "在线 · 待命"
    if verifier_raw.get("runtime_managed"):
        _verifier_recent = verifier_raw.get("recent_action") or None
    else:
        _verifier_recent = ({"ts": _hhmm(last_verifier_probe_at), "text": last_verifier_action[:200]}
                            if last_verifier_action else (verifier_raw.get("recent_action") or None))
    verifier_out = {
        "role": "Verifier",
        "online": verifier_online,
        "state": verifier_state,
        "state_cn": verifier_state_cn,
        "agent": str(verifier_raw.get("agent") or ""),
        "last_seen": _rel_time(verifier_raw.get("last_seen")),
        "last_activity_rel": _rel_time(verifier_activity_ts) if verifier_activity_ts else "",
        "status_hint": verifier_hint,
        "recent_action": _verifier_recent,
        "runtime_managed": bool(verifier_raw.get("runtime_managed")),
        "runtime_state_cn": str(verifier_raw.get("runtime_state_cn") or ""),
    }

    queue = {
        "open": dal._as_int(counts.get("open")),
        "running": dal._as_int(counts.get("running")),
        "paused": dal._as_int(counts.get("paused")),
        "blocked": dal._as_int(counts.get("blocked")),
        "quarantined": dal._as_int(counts.get("quarantined")),
        "claimable": dal._as_int(counts.get("open")),
    }

    # ---- 最近发现 ----
    findings_out = []
    for f in (snap.get("findings") or [])[:30]:
        st = str(f.get("status") or "")
        sev = str(f.get("severity_final") or f.get("severity_legacy") or "unknown").lower()
        findings_out.append({
            "id": str(f.get("id") or ""),
            "title": str(f.get("title") or "未命名发现"),
            "summary": str(f.get("summary") or ""),
            "severity": sev if sev in SEVERITY_CN else "unknown",
            "severity_cn": SEVERITY_CN.get(sev, sev or "未知"),
            "state": st,
            "state_cn": {"confirmed": "已确认", "pending": "待复核",
                         "ruled_out": "已排除", "open_proof_gap": "待补证"}.get(st, st or "未知"),
            "reportable": bool(f.get("reportable")),
            "endpoint": str(f.get("endpoint") or ""),
            "param": str(f.get("param") or ""),
            "category": str(f.get("category") or ""),
            "test_class_cn": _cn_test(f.get("test_class") or f.get("category")),
            "cwe": str(f.get("cwe") or ""),
            "conclusion": str(f.get("conclusion") or ""),
            "grade": str(f.get("grade") or ""),
            "missing_segments": list(f.get("missing_segments") or []),
            "missing_fix": str(f.get("missing_fix") or ""),
            "reportable_reasons": list(f.get("reportable_reasons") or []),
            "evidence_count": dal._as_int(f.get("evidence_count")),
            "evidence_paths": list(f.get("evidence_paths") or [])[:8],
            "time": _hhmm(f.get("updated_at")),
            "updated_at": str(f.get("updated_at") or ""),
        })

    # ---- 覆盖度 ----
    cov = snap.get("coverage") or {}
    layers = cov.get("layers") or {}
    endpoints = cov.get("endpoints") or {}
    gaps = cov.get("gaps") or []
    top_hosts = []
    for g in gaps:
        if isinstance(g, dict) and g.get("group") and str(g.get("reason") or "").startswith("未测端点"):
            host = str(g.get("reason") or "").replace("未测端点 · ", "").split("（")[0]
            top_hosts.append({"host": host, "untested": dal._as_int(g.get("count")),
                              "samples": [str(g.get("ref") or "")]})
    blind_count = sum(dal._as_int(h.get("untested")) for h in top_hosts)
    if not blind_count:
        blind_count = max(0, dal._as_int(endpoints.get("total")) - dal._as_int(endpoints.get("tested")))
    act = cov.get("activity") if isinstance(cov.get("activity"), dict) else {}
    finding_states = [str(f.get("state") or "") for f in findings_out]
    coverage = {
        "observed": dal._as_int(layers.get("observed")),
        "tested": dal._as_int(layers.get("tested")),
        "verified": dal._as_int(layers.get("verified")),
        "blind_spot_count": blind_count,
        "top_hosts": top_hosts[:20],
        "gaps": gaps[:80],
        "blind_spots": list(cov.get("blind_spots") or [])[:12],
        "class": cov.get("class") or {},
        "endpoints": endpoints,
        "activity": {
            "probe_requests": dal._as_int(act.get("probe_requests")),
            "findings_total": len(findings_out),
            "confirmed": finding_states.count("confirmed"),
            "ruled_out": finding_states.count("ruled_out"),
            "open_proof_gap": finding_states.count("open_proof_gap") + finding_states.count("pending"),
            "verifier_reviews": act.get("verifier_reviews") or {},
        },
    }

    # ---- 事件时间线（优先 events.jsonl，无则退回 v1 timeline）----
    timeline = []
    try:
        import events as events_mod
        ev_rows = events_mod.tail(str(tpath), 80)
    except Exception:
        ev_rows = []
    if ev_rows:
        for ev in reversed(ev_rows):
            data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
            etype = str(ev.get("type") or "")
            text = data.get("text") or data.get("summary") or ""
            if etype == "intent_finished":
                text = "%s 完成意图「%s」：%s%s" % (
                    ev.get("actor") or "Worker", data.get("summary") or data.get("id") or "",
                    data.get("state") or "", (" / %s" % data.get("verdict")) if data.get("verdict") else "")
            elif etype == "intent_claimed":
                text = "%s 领取意图「%s」" % (ev.get("actor") or "Worker", data.get("summary") or data.get("id") or "")
            elif etype == "intent_dispatched":
                text = "Planner 派发意图「%s」" % (data.get("summary") or data.get("id") or "")
            elif etype in ("finding_created", "finding_recorded"):
                text = "%s 记录发现「%s」（%s）" % (ev.get("actor") or "Worker", data.get("title") or data.get("id") or "", data.get("status") or "")
            elif etype in ("lead_created", "lead_added"):
                text = "%s 新增线索「%s」" % (ev.get("actor") or "Worker", str(data.get("text") or data.get("id") or "")[:80])
            elif etype == "fact_recorded":
                text = "%s 记录事实「%s」" % (ev.get("actor") or "Worker", str(data.get("title") or data.get("id") or "")[:80])
            elif etype == "budget_threshold":
                text = "预算提醒 %s：已用 %s%%（%s/%s）" % (
                    data.get("intent_id") or "", int(float(data.get("ratio") or 0) * 100),
                    data.get("used") or 0, data.get("quota") or 0)
            elif etype == "queue_low":
                text = "队列低于水位：可领取 %s / 运行 %s（水位 %s）" % (
                    data.get("claimable") or 0, data.get("running") or 0, data.get("watermark") or 0)
            elif etype == "idle_worker":
                text = "%s 暂无任务可领，正在等待" % (ev.get("actor") or data.get("agent") or "Worker")
            elif etype == "role_expired":
                text = "角色 %s 已过期（%s）" % (data.get("role") or "", data.get("reason") or "")
            elif etype == "role_rotated":
                text = "角色 %s 已重签，等待重新上线" % (data.get("role") or "")
            elif etype == "directive":
                text = "%s 下发指令：%s" % (ev.get("actor") or "Leader", str(data.get("text") or "")[:120])
            elif etype == "budget_adjusted":
                text = "预算调整 %s：%s → %s" % (data.get("id") or "", data.get("old") or "", data.get("new") or "")
            if not text:
                text = etype
            timeline.append({
                "ts": _hhmm(ev.get("ts") or ""),
                "ts_iso": str(ev.get("ts") or ""),
                "text": str(text)[:300],
                "kind": etype,
                "actor": str(ev.get("actor") or ""),
            })
    else:
        for ev in (snap.get("timeline") or [])[:80]:
            timeline.append({
                "ts": _hhmm(ev.get("ts") or ""),
                "ts_iso": str(ev.get("ts") or ""),
                "text": str(ev.get("summary") or "")[:300],
                "kind": str(ev.get("kind") or "info"),
                "actor": str(ev.get("actor") or ""),
            })

    # events.jsonl 只有角色生命周期事件；Worker 经 mproxy 发包/取证不会写 events，
    # 这里把最近真实探针流水合并进时间线，避免界面停留在旧的 idle/remind 记录。
    if ev_rows:
        probe_events = []
        for ev in (snap.get("timeline") or []):
            src = str(ev.get("source") or "")
            kind = str(ev.get("kind") or "")
            if src not in ("action-trace.jsonl", "traffic.jsonl") and not kind.startswith(("action:", "probe")):
                continue
            ts_val = dal._parse_ts(ev.get("ts") or "")
            summary = str(ev.get("summary") or "").strip()
            if not ts_val or not summary:
                continue
            try:
                iso_norm = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts_val))
            except Exception:
                iso_norm = str(ev.get("ts") or "")
            probe_events.append({
                "ts": _hhmm(ts_val),
                "ts_iso": iso_norm,
                "text": summary if summary.startswith("探测：") else "探测：" + summary,
                "kind": "probe",
                "actor": str(ev.get("actor") or "probe"),
            })
        probe_events.sort(key=lambda e: dal._parse_ts(e.get("ts_iso")), reverse=True)
        # action-trace 与 traffic 对同一次请求各有一行且时间差 1–2 秒；按“同文案且 5 秒内”去重。
        existing_probes = []
        for e in timeline:
            if e.get("kind") == "probe" or "探测：" in str(e.get("text") or ""):
                existing_probes.append((dal._parse_ts(e.get("ts_iso")), str(e.get("text") or "")))
        for item in probe_events[:30]:
            its = dal._parse_ts(item.get("ts_iso"))
            item_text = str(item.get("text") or "")
            dup = any(t == item_text and abs((ets or 0.0) - (its or 0.0)) <= 5
                      for ets, t in existing_probes)
            if dup:
                continue
            existing_probes.append((its, item_text))
            timeline.append(item)
        timeline.sort(key=lambda e: dal._parse_ts(e.get("ts_iso")), reverse=True)
        timeline = timeline[:80]

    # ---- 旧 blockers + 新的控制台待处理事项 ----
    camp_status_now = str(camp.get("effective_status") or camp.get("status") or "")
    tb = camp.get("timebox") if isinstance(camp.get("timebox"), dict) else {}
    blockers = []
    for b in (snap.get("blockers") or [])[:8]:
        blockers.append({
            "id": "v1-%s-%s" % (b.get("kind") or "", b.get("id") or ""),
            "kind": str(b.get("kind") or "blocker"),
            "severity": "danger" if b.get("level") == "hard" else "warning",
            "title": str(b.get("reason") or "收口阻塞")[:120],
            "detail": str(b.get("fix_hint") or "")[:240],
            "actions": [],
        })
    if camp_status_now == "PAUSED_TIME":
        blockers.insert(0, {
            "id": "campaign-paused-time", "kind": "campaign_paused_time",
            "severity": "danger",
            "title": "时间盒已到期：全部目标请求被拦截",
            "detail": str(camp.get("guard_reason") or camp.get("paused_reason") or
                          "campaign 处于 PAUSED_TIME；续期后可恢复发包")[:300],
            "actions": [{"id": "campaign_resume", "label": "续期 60 分钟并恢复",
                         "kind": "primary", "extend_minutes": 60}],
        })
    elif camp_status_now == "PAUSED_CHANNEL":
        blockers.insert(0, {
            "id": "campaign-paused-channel", "kind": "campaign_paused_channel",
            "severity": "danger",
            "title": "通道暂停：campaign 处于 PAUSED_CHANNEL",
            "detail": str(camp.get("guard_reason") or camp.get("paused_reason") or
                          "确认目标/代理恢复后执行恢复")[:300],
            "actions": [{"id": "campaign_resume", "label": "恢复 campaign", "kind": "primary"}],
        })
    elif tb.get("warning") and camp_status_now not in ("STOPPED", "DONE"):
        blockers.insert(0, {
            "id": "campaign-timebox-warning", "kind": "campaign_timebox_warning",
            "severity": "warning",
            "title": "时间盒即将到期：剩余约 %.1f 分钟" % float(tb.get("remaining_minutes") or 0),
            "detail": str(tb.get("warning_message") or
                          "到期后全部目标请求会被 CAMPAIGN_PAUSED_TIME 拦截，可提前续期")[:300],
            "actions": [{"id": "campaign_extend", "label": "续期 60 分钟",
                         "kind": "primary", "minutes": 60, "extend_minutes": 60}],
        })
    if planner_state in ("expired", "missing", "spawning"):
        need_rotate = planner_state in ("expired", "missing")
        blockers.insert(0, {
            "id": "planner-role", "kind": "role_expired" if planner_state == "expired" else "role_missing",
            "severity": "danger" if need_rotate else "warning",
            "title": {"expired": "Planner 会话已过期", "missing": "Planner 未就位",
                      "spawning": "Planner 待 Leader 拉起"}.get(planner_state, "Planner 异常"),
            "detail": "角色收据已失效，任务无法继续派单；点击重签生成启动卡并通知 Leader 拉起"
                      if need_rotate else "启动卡已生成，等待 Leader hello；hello 后自动变在线",
            "actions": ([{"id": "rotate", "label": "重签并通知 Leader", "kind": "primary",
                          "role": "Planner"}] if need_rotate else []),
        })
    for w in workers_out:
        if w["state"] == "expired":
            blockers.append({
                "id": "worker-expired-%s" % w["slot"], "kind": "role_expired", "severity": "danger",
                "title": "%s 会话已过期" % w["slot"], "detail": "请重签生成启动卡，由 Leader 重新拉起",
                "actions": [{"id": "rotate", "label": "重签 %s" % w["slot"], "kind": "primary",
                             "role": w["slot"]}],
            })
        elif w["state"] == "idle" and w["online"]:
            detail = "队列仍有可领取意图" if queue["claimable"] > 0 else "队列为空，等待 Planner 规划新任务"
            blockers.append({
                "id": "worker-idle-%s" % w["slot"], "kind": "idle_worker", "severity": "warning",
                "title": "%s 空闲待派单" % w["slot"], "detail": detail,
                "actions": [{"id": "remind", "label": "提醒 Planner 补单", "kind": "primary"}],
            })
    for w in workers_out:
        ci = w.get("current_intent")
        if not ci:
            continue
        b = ci.get("budget") or {}
        quota = dal._as_int(b.get("quota"))
        used = dal._as_int(b.get("used_actual") if b.get("used_actual") is not None
                           else b.get("used"))
        if quota > 0 and used >= quota * 0.9:
            blockers.append({
                "id": "budget-%s" % ci["id"], "kind": "budget_threshold", "severity": "warning",
                "title": "%s 预算已用 %d%%" % (w["slot"], int(used * 100 / quota)),
                "detail": "actual 已用 %d / %d 次，接近配额" % (used, quota),
                "actions": [{"id": "extend", "label": "追加 100", "kind": "primary",
                             "intent_id": ci["id"], "worker": w["slot"]}],
            })
        reconcile_warning = str(b.get("reconcile_warning") or "")
        if reconcile_warning:
            blockers.append({
                "id": "budget-reconcile-%s" % ci["id"], "kind": "budget_reconcile",
                "severity": "warning",
                "title": "%s 预算对账异常" % w["slot"],
                "detail": reconcile_warning,
                "actions": [],
            })
    try:
        budget_info = snap.get("budget") or {}
        gcap = budget_info.get("global_soft_cap") or {}
        if gcap.get("exceeded"):
            blockers.append({
                "id": "budget-global-cap", "kind": "budget_global_cap", "severity": "danger",
                "title": "全局预算软顶已超限（实际 %s / 软顶 %s）" % (
                    gcap.get("used_actual", 0), gcap.get("soft_cap", 0)),
                "detail": str(gcap.get("hint") or "自动派单与新派发已暂停，需用户确认追加预算或显式 override")[:300],
                "actions": [],
            })
        elif gcap.get("warn"):
            blockers.append({
                "id": "budget-global-warn", "kind": "budget_global_warn", "severity": "warning",
                "title": "全局预算接近软顶（实际 %s / 软顶 %s）" % (
                    gcap.get("used_actual", 0), gcap.get("soft_cap", 0)),
                "detail": str(gcap.get("hint") or "检查是否有失控重试或未归因流量")[:300],
                "actions": [],
            })
        capture = snap.get("capture") or {}
        if capture and capture.get("budget_source") != "mproxy_actual":
            blockers.append({
                "id": "capture-reported-only", "kind": "capture_reported_only",
                "severity": "warning",
                "title": "仅 DSH 估算，不构成实测闭环",
                "detail": str(capture.get("detail") or "未检测到匹配当前目标的 mproxy；估算不扣配额")[:300],
                "actions": [],
            })
    except Exception:
        pass
    try:
        qn = dal._as_int(counts.get("quarantined"))
        if qn > 0:
            blockers.append({
                "id": "intent-quarantined", "kind": "intent_quarantined", "severity": "warning",
                "title": "%d 个意图已隔离待确认" % qn,
                "detail": "Planner 派单失联/异常后不会自动回到待领取池；确认旧 Worker 已停止后显式 requeue 再重派",
                "actions": [],
            })
    except Exception:
        pass
    try:
        eff = snap.get("efficiency") or {}
        if eff.get("low_yield") or eff.get("low_yield_streak", 0) >= 4:
            blockers.append({
                "id": "low-yield", "kind": "low_yield", "severity": "warning",
                "title": "连续 %s 条无新发现" % (eff.get("low_yield_streak") or "多"),
                "detail": "当前测试类收益下降，建议提醒 Planner 换攻击面或漏洞假设",
                "actions": [{"id": "remind", "label": "提醒 Planner 换方向", "kind": "primary"}],
            })
    except Exception:
        pass

    # ---- 状态横幅 ----
    last_ev = timeline[0] if timeline else None
    detail = ("最近动作：%s %s" % (last_ev.get("ts") or "", last_ev.get("text") or "")) if last_ev else "尚无动作记录"
    latest_probe_age = int(max(0.0, now - last_probe_at)) if last_probe_at else None
    worker_intent_ids = {str((w.get("current_intent") or {}).get("id") or "")
                         for w in workers_out if w.get("current_intent")}
    worker_probe_at = 0.0
    for iid in worker_intent_ids:
        worker_probe_at = max(worker_probe_at, last_probe_by_intent.get(iid, 0.0))
    for role_name, ts_val in last_probe_by_role.items():
        if role_name.lower().startswith("worker"):
            worker_probe_at = max(worker_probe_at, ts_val)
    latest_worker_probe_age = int(max(0.0, now - worker_probe_at)) if worker_probe_at else None
    workers_live_probing = bool(
        online_workers and latest_worker_probe_age is not None and latest_worker_probe_age <= 120)
    live_probing = workers_live_probing or verifier_live_probing
    # campaign tick 只是机械心跳；角色收据 last_seen（Planner 派单、Verifier 复核消息、
    # Worker 心跳）在 180 秒内更新，说明 agent 仍在真实干活，不能误报“任务已停滞”。
    role_activity_ts = []
    for _slot, _raw_role in role_by_slot.items():
        _ts = dal._parse_ts((_raw_role or {}).get("last_seen") or "")
        if _ts:
            role_activity_ts.append((_ts, _slot))
    latest_role_act_ts, latest_role_actor = (max(role_activity_ts, key=lambda x: x[0])
                                             if role_activity_ts else (0.0, ""))
    latest_role_act_age = int(max(0.0, now - latest_role_act_ts)) if latest_role_act_ts else None
    role_recent_active = bool(latest_role_act_age is not None and latest_role_act_age <= 180)
    live_activity = live_probing or role_recent_active
    running_n = len(running_workers)
    idle_n = len(idle_workers)
    workers_probing_slots = []
    for w in workers_out:
        iid = str((w.get("current_intent") or {}).get("id") or "")
        candidates = [last_probe_by_role.get(str(w.get("slot") or ""), 0.0)]
        if iid:
            candidates.append(last_probe_by_intent.get(iid, 0.0))
        latest = max(candidates or [0.0])
        if latest and (now - latest) <= 120:
            workers_probing_slots.append(str(w.get("slot") or ""))

    if planner_state == "expired":
        banner = {"kind": "danger", "title": "需要处理：Planner 会话已过期",
                  "detail": "角色收据已失效，任务无法继续派单",
                  "primary": "重签并通知 Leader", "primary_action": {"id": "rotate", "role": "Planner"}}
    elif planner_state in ("missing",):
        banner = {"kind": "danger", "title": "需要处理：Planner 未就位",
                  "detail": "尚无有效 Planner 收据；请生成并拉起派单角色",
                  "primary": "重签并通知 Leader", "primary_action": {"id": "rotate", "role": "Planner"}}
    elif camp_status_now == "PAUSED_TIME":
        banner = {"kind": "danger", "title": "时间盒已到期：全部目标请求被拦截",
                  "detail": str(camp.get("guard_reason") or camp.get("paused_reason") or
                                "campaign 处于 PAUSED_TIME，续期后可恢复发包"),
                  "primary": "续期 60 分钟并恢复",
                  "primary_action": {"id": "campaign_resume", "extend_minutes": 60}}
    elif camp_status_now == "PAUSED_CHANNEL":
        banner = {"kind": "danger", "title": "通道已暂停：campaign 处于 PAUSED_CHANNEL",
                  "detail": str(camp.get("guard_reason") or camp.get("paused_reason") or
                                "确认目标/代理恢复后执行恢复"),
                  "primary": "恢复 campaign",
                  "primary_action": {"id": "campaign_resume"}}
    elif tb.get("warning") and camp_status_now not in ("STOPPED", "DONE"):
        banner = {"kind": "warning",
                  "title": "时间盒即将到期：剩余约 %.1f 分钟" % float(tb.get("remaining_minutes") or 0),
                  "detail": str(tb.get("warning_message") or
                                "到期后 campaign 将进入 PAUSED_TIME，全部目标请求被拦截"),
                  "primary": "续期 60 分钟",
                  "primary_action": {"id": "campaign_extend", "minutes": 60}}
    elif camp.get("stale") and not live_activity:
        banner = {"kind": "warning", "title": "任务已停滞：campaign 超过阈值未更新",
                  "detail": detail, "primary": "提醒 Planner 继续", "primary_action": {"id": "remind"}}
    elif any(b.get("kind") == "low_yield" for b in blockers):
        banner = {"kind": "warning", "title": "正在换方向：连续多条意图无新发现",
                  "detail": detail, "primary": "提醒 Planner 换方向", "primary_action": {"id": "remind"}}
    elif camp.get("status") in ("STOPPED", "DONE"):
        banner = {"kind": "info", "title": "任务%s" % CAMPAIGN_CN.get(camp.get("status"), camp.get("status")),
                  "detail": detail, "primary": None, "primary_action": None}
    else:
        planner_txt = "在线" if planner_online else "离线"
        if running_n > 0:
            banner_title = "运行中：Planner %s，%d 个 Worker 执行中，%d 个空闲，队列 %d 条" % (
                planner_txt, running_n, idle_n, queue["claimable"])
        elif verifier_recent_active:
            banner_title = "验证中：Planner %s，Verifier 正在复核（%s），%d 个 Worker 空闲，队列 %d 条" % (
                planner_txt, _rel_time(verifier_activity_ts), idle_n, queue["claimable"])
        else:
            banner_title = "待派单：Planner %s，0 个 Worker 执行中，%d 个 Worker 空闲，队列 %d 条" % (
                planner_txt, idle_n, queue["claimable"])
        banner = {"kind": "info", "title": banner_title, "detail": detail,
                  "primary": "提醒 Planner 补单" if planner_online else None,
                  "primary_action": {"id": "remind"} if planner_online else None}
    if banner.get("kind") == "info" and camp.get("stale") and live_activity:
        if workers_live_probing:
            stale_note = "Worker %d 秒前仍在发包" % (latest_worker_probe_age or 0)
        elif verifier_live_probing:
            stale_note = "Verifier %d 秒前仍在复核发包" % (verifier_probe_age or 0)
        else:
            stale_note = "%s %d 秒前仍有活动" % (latest_role_actor or "角色", latest_role_act_age or 0)
        banner["detail"] = (banner.get("detail") or "") + "（campaign tick 未刷新，但 %s）" % stale_note

    # ---- 任务合同 ----
    goals_contract = []
    for g in goals_out:
        goals_contract.append({"id": g["id"], "text": g["text"], "metric": g["metric"],
                               "enabled": g["state"] != "abandoned"})
    if not goals_contract:
        for g in (mission_raw.get("goals") or []):
            if isinstance(g, dict):
                goals_contract.append({"id": str(g.get("id") or ""), "text": str(g.get("text") or ""),
                                       "metric": str(g.get("metric") or ""), "enabled": True})
    methods = list(scope_raw.get("allowed_methods") or
                   manifest.get("allowed_methods") or ["GET", "HEAD"])
    hosts = list(scope_raw.get("hosts") or manifest.get("hosts") or [])
    forbidden = []
    for rule in (cons_raw.get("deny") or []):
        if isinstance(rule, dict) and str(rule.get("kind") or "") == "keyword":
            val = str(rule.get("value") or "").strip()
            if val and val not in forbidden:
                forbidden.append(val)
    # mission.json 可能是 MISSION.md 解析结构（description.forbidden），也可能是控制台 contract.forbidden。
    desc_raw = mission_raw.get("description") if isinstance(mission_raw.get("description"), dict) else {}
    contract_raw = mission_raw.get("contract") if isinstance(mission_raw.get("contract"), dict) else {}
    for _src in (contract_raw.get("forbidden"), mission_raw.get("forbidden"),
                 desc_raw.get("forbidden")):
        for x in (_src or []):
            if isinstance(x, str) and x and x not in forbidden:
                forbidden.append(x)
    # 旧 mission.json 里的 notes 字段
    _mc_notes = mission_raw.get("notes") if isinstance(mission_raw.get("notes"), dict) else {}
    for x in (_mc_notes.get("forbidden") or []):
        if isinstance(x, str) and x and x not in forbidden:
            forbidden.append(x)
    notes = str(contract_raw.get("notes") or mission_raw.get("notes") or mission_raw.get("summary") or "")
    if isinstance(mission_raw.get("notes"), dict):
        notes = str(mission_raw["notes"].get("text") or notes)
    if not notes.strip():
        parts = []
        for key in ("cautions", "budget", "other"):
            val = desc_raw.get(key)
            if isinstance(val, list):
                parts.extend(str(x) for x in val if str(x or "").strip())
            elif isinstance(val, str) and val.strip():
                parts.append(val.strip())
        notes = "\n".join(parts)
    mission = {
        "version": dal._as_int(mission_raw.get("version")) or 1,
        "updated_at": str(mission_raw.get("updated_at") or ""),
        "updated_by": str(mission_raw.get("updated_by") or "system"),
        "goals": goals_contract,
        "scope": {
            "hosts": [str(h) for h in hosts],
            "allow_methods": [str(m).upper() for m in methods],
            "paths": list(scope_raw.get("include_paths") or scope_raw.get("paths") or []),
        },
        "forbidden": forbidden,
        "notes": notes,
    }

    project_name = str((snap.get("target") or {}).get("name") or tpath.name)
    campaign_status = str(camp.get("effective_status") or camp.get("status") or "")
    campaign_present = bool(camp.get("present"))
    status_valid = bool(camp.get("status_valid", True))
    if not campaign_present and not campaign_status:
        campaign_status_cn = "未启用时间盒"
    elif campaign_status == "INVALID_STATE" or not status_valid:
        campaign_status_cn = "非法状态（需 campaign resume --by user 修复）"
    elif campaign_status in ("PAUSED_TIME", "PAUSED_CHANNEL", "PAUSED_BUDGET"):
        campaign_status_cn = CAMPAIGN_CN.get(campaign_status, campaign_status)
    elif camp.get("stale") and not live_activity:
        campaign_status_cn = "已停滞"
    else:
        campaign_status_cn = CAMPAIGN_CN.get(campaign_status, campaign_status or "未知")
    if campaign_status not in ("STOPPED", "DONE", "PAUSED_TIME", "PAUSED_CHANNEL"):
        if running_n:
            campaign_status_cn = "运行中 · %d 个 Worker 执行" % running_n
        elif verifier_recent_active:
            campaign_status_cn = "验证中 · Verifier 复核"
        elif online_workers and campaign_status in (
                "RUNNING", "WAITING_PLANNER", "WAITING_WORKER", "WAITING_VERIFIER"):
            campaign_status_cn = "空闲 · %d 个 Worker 待派单" % idle_n

    return {
        "schema": SCHEMA,
        "generated_at": snap.get("generated_at") or time.strftime("%Y-%m-%dT%H:%M:%S"),
        "project": {
            "name": project_name,
            "target": str(tpath),
            "campaign_present": campaign_present,
            "campaign_status": campaign_status,
            "campaign_status_cn": campaign_status_cn,
            "status_valid": status_valid,
            "status_error": str(camp.get("status_error") or ""),
            "guard_ok": bool(camp.get("guard_ok", True)),
            "guard_code": str(camp.get("guard_code") or ""),
            "guard_reason": str(camp.get("guard_reason") or ""),
            "paused_reason": str(camp.get("paused_reason") or ""),
            "timebox": {
                "enabled": bool(tb.get("enabled")),
                "max_minutes": dal._as_int(tb.get("max_minutes")),
                "elapsed_minutes": float(tb.get("elapsed_minutes") or 0),
                "remaining_minutes": tb.get("remaining_minutes"),
                "remaining_seconds": tb.get("remaining_seconds"),
                "expired": bool(tb.get("expired")),
                "warning": bool(tb.get("warning")),
                "warning_code": str(tb.get("warning_code") or ""),
                "warning_message": str(tb.get("warning_message") or ""),
                "warning_threshold_seconds": dal._as_int(tb.get("warning_threshold_seconds")),
            },
            "updated_at": time.strftime("%H:%M:%S", time.localtime(now)),
            "is_stale": bool(camp.get("stale") and not live_activity),
        },
        "banner": banner,
        "blockers": blockers,
        "roles": {
            "planner": {
                "role": "Planner",
                "online": planner_online,
                "state": planner_state,
                "state_cn": planner_state_cn,
                "queue": queue,
                "idle_workers": idle_workers,
                "online_workers": online_workers,
                "running_workers": running_workers,
                "last_action": planner_last_action,
                "last_reminder": _last_planner_reminder(tpath),
                "needs_rotate": planner_state in ("expired", "missing"),
                "status_hint": str(planner_raw.get("status_hint") or ""),
                "runtime_managed": bool(planner_raw.get("runtime_managed")),
                "runtime_state_cn": str(planner_raw.get("runtime_state_cn") or ""),
            },
            "workers": workers_out,
            "verifier": verifier_out,
            "leader_consumer": _leader_consumer(tpath),
            "watchdog": _watchdog_info(tpath),
        },
        "goals": goals_out,
        "findings": findings_out,
        "vuln_standard": snap.get("vuln_standard") or {},
        "coverage": coverage,
        "timeline": timeline,
        "mission": mission,
        "intents": intent_rows,
        "budget": snap.get("budget") or {},
        "capture": snap.get("capture") or {},
        "debug": {
            "v1_schema": snap.get("schema") or "",
            "campaign": camp,
            "intent_counts": counts,
            "role_summary": role_summary,
            "next_action": snap.get("next_action") or {},
            "verdict": snap.get("verdict") or {},
            "degraded": snap.get("degraded") or {},
            "llm_runtime": {
                "supported": bool(runtime_view.get("supported")),
                "running": bool(runtime_view.get("running")),
                "state": str(runtime_view.get("state") or ""),
                "state_cn": str(runtime_view.get("state_cn") or ""),
                "run_id": str(runtime_view.get("run_id") or ""),
                "updated_at": str(runtime_view.get("updated_at") or ""),
                "role_slots": [str(x.get("slot") or "") for x in (runtime_view.get("roles") or [])
                               if isinstance(x, dict)],
            },
            "generated_at": snap.get("generated_at") or "",
            "live_activity": {
                "latest_probe_age": latest_probe_age,
                "latest_worker_probe_age": latest_worker_probe_age,
                "latest_verifier_probe_age": verifier_probe_age,
                "workers_live_probing": workers_live_probing,
                "verifier_live_probing": verifier_live_probing,
                "role_recent_active": role_recent_active,
                "latest_role_activity_age": latest_role_act_age,
                "latest_role_activity_actor": latest_role_actor,
                "workers_probing": workers_probing_slots,
            },
        },
    }