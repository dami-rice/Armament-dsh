#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""host_mode.py —— v7.9.5 宿主驱动（host-first）下一步裁决。

这个模块不调用模型、不发包、不写 evidence。它只做一件事：
把 campaign.tick + roles_runtime.status + can-close 合成一条宿主能直接执行的
`next_action`，并给每条 action 附 `post_check` 与 `.host-actions.jsonl` 收据；
连续同态未变会标记 `ACTION_NOT_TAKEN`，避免“唤醒了却没执行”被静默 WAIT 掩盖。

用法：
  python3 body.py --target T --role Leader host next --json
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from runtime_env import PYTHON, ROOT
from typing import Any, Dict, List

sys.path.insert(0, str(ROOT))

import body_api  # noqa: E402
import campaign  # noqa: E402
import mission  # noqa: E402
import read_context  # noqa: E402
import roles_runtime  # noqa: E402


def _host_adapter_summary():
    """v8.4.x：给 host next 附带当前宿主平台的创建/续跑/唤醒配方（失败不影响调度）。"""
    try:
        import host_adapters
        return host_adapters.compact_adapter(host_adapters.active_adapter())
    except Exception:
        return {}


def _body_argv(target: str, role: str = "Leader"):
    return [PYTHON, str(ROOT / "body.py"),
            "--target", str(target), "--role", str(role)]


def _body_cmd(target: str, role: str = "Leader") -> str:
    return " ".join(_body_argv(target, role))


def _recon_argv(target: str):
    return [PYTHON, str(ROOT / "recon.py"), "ingest", "--target", str(target)]


def _recon_cmd(target: str) -> str:
    return " ".join(_recon_argv(target))


def _graph_counts(target: str):
    """返回 (endpoints, params)；没有 scope 的 target 不参与图健康判断。"""
    if not (Path(target) / "scope.json").exists():
        return None
    try:
        from recon.model import ReconGraph
        g = ReconGraph(target)
        return len(g.endpoints), len(g.params)
    except Exception:
        return None


def _msg_argv(target: str, to: str, text: str = "wake"):
    return _body_argv(target) + ["msg", "send", "--to", str(to),
                                 "--kind", "note", "--text", str(text)]


def _msg_cmd(target: str, to: str, text: str = "wake") -> str:
    return " ".join(_msg_argv(target, to, text)[:-1] + [
        json.dumps(text, ensure_ascii=False)])


def _rotate_verifier_cmd(target: str) -> str:
    return ("%s role rotate --role Verifier" % _body_cmd(target))


def _action(code: str, role: str = "", note: str = "", **extra: Any) -> Dict[str, Any]:
    out = {"code": code, "role": role, "note": note}
    out.update(extra)
    return out


def _top_blockers(g: Dict[str, Any]) -> list:
    """前 5 条硬阻塞（交给宿主直接读，不要求它再解析 can_close）。"""
    out = []
    for b in (g.get("blockers") or [])[:5]:
        out.append({"kind": b.get("kind"), "id": b.get("id"),
                    "reason": (b.get("reason") or "")[:300],
                    "next_command": b.get("next_command") or ""})
    return out


def _campaign_cmd(target: str) -> str:
    return " ".join([PYTHON, str(ROOT / "campaign.py"), "--target", str(target)])


def _campaign_argv(target: str) -> list:
    return [PYTHON, str(ROOT / "campaign.py"), "--target", str(target)]


def _campaign_stale(target: str, tick_result: Dict[str, Any] = None) -> Dict[str, Any]:
    """v8.1.1 P5.2：RUNNING 但 tick 停摆 → 状态不可信。

    只报，不自动 wake（自动唤醒会把"进程死了"掩盖成"还在跑"）。
    阈值 3×tick_seconds；数据不足（没有 last_tick_at / tick）时返回 None。
    """
    data = campaign.load(target) or {}
    status = str(data.get("status") or "")
    if status not in campaign.STALE_WATCH:
        return None
    try:
        tick_s = int(data.get("tick_seconds") or data.get("tick") or 30)
    except Exception:
        tick_s = 30
    stale = campaign.stale_seconds(data)
    if stale <= 3 * max(1, tick_s):
        return None
    return {"stale_seconds": stale, "threshold": 3 * max(1, tick_s),
            "last_tick_at": data.get("last_tick_at") or "",
            "status": status}


def _trim_role_status(st: Dict[str, Any]) -> Dict[str, Any]:
    receipts = st.get("receipts") or {}
    workers_info = []
    for slot in (st.get("workers_active") or []):
        rec = receipts.get(slot) or {}
        workers_info.append({
            "role": slot,
            "agent": rec.get("agent") or "",
            "agent_id": rec.get("agent") or slot,
            "last_seen": rec.get("last_seen") or "",
            "expires_at_iso": rec.get("expires_at_iso") or "",
        })
    planner_rec = receipts.get("Planner") or {}
    verifier_rec = {}
    for k, rec in receipts.items():
        if str(k).lower().startswith("verifier") and isinstance(rec, dict):
            verifier_rec = rec
            break
    return {
        "role_plan_id": st.get("role_plan_id") or "",
        "phase": st.get("phase") or "",
        "ready": bool(st.get("ready")),
        "self_ready": st.get("self_ready") or {},
        "missing": st.get("missing") or [],
        "expired": st.get("expired") or [],
        "workers": st.get("workers") or [],
        "workers_active": st.get("workers_active") or [],
        "workers_active_info": workers_info,
        "workers_missing": st.get("workers_missing") or [],
        "planner_agent": planner_rec.get("agent") or "",
        "verifier_agent": verifier_rec.get("agent") or "",
        "prompt_rev": st.get("prompt_rev") or "",
        "prompt_stale": st.get("prompt_stale") or [],
        "can_dispatch": bool(st.get("can_dispatch")),
        "can_probe": bool(st.get("can_probe")),
        "can_verify": bool(st.get("can_verify")),
        "spawning": st.get("spawning") or [],
        "verifier_hint": st.get("verifier_hint") or "",
    }


def _role_agent_id(role_status: Dict[str, Any], slot: str) -> str:
    """v8.4.6：槽位名 → 平台 agent_id（优先 receipt.agent，缺省回落槽位名）。"""
    slot_s = str(slot or "").strip()
    low = slot_s.lower()
    if low == "planner":
        return str(role_status.get("planner_agent") or slot_s)
    if low.startswith("verifier"):
        return str(role_status.get("verifier_agent") or slot_s)
    for w in (role_status.get("workers_active_info") or []):
        if str(w.get("role") or "").strip().lower() == low:
            return str(w.get("agent") or w.get("agent_id") or slot_s)
    return slot_s


def _wake_action(target: str, code: str, role: str, note: str,
                 slots: List[str], text: str, role_status: Dict[str, Any],
                 **extra: Any) -> Dict[str, Any]:
    """v8.4.6：所有 WAKE_* 统一唤醒字段，宿主一次即可平台 send_message。

    兼容旧字段：WAKE_PLANNER/VERIFIER 的 msg_argv 仍是单条 argv；WAKE_WORKER
    的 msg_argv 仍是 argv 列表。新宿主统一读 msg_targets / agent_id / message。
    """
    slots = [str(s) for s in (slots or []) if str(s).strip()] or [role]
    targets = []
    for s in slots:
        argv = _msg_argv(target, s, text)
        targets.append({"role": s, "slot": s,
                        "agent_id": _role_agent_id(role_status, s),
                        # task_id 由平台持有；框架收据不落平台任务 ID，宿主可自行回填
                        "task_id": "",
                        "message": text,
                        "msg_command": _msg_cmd(target, s, text),
                        "msg_argv": argv})
    cmds = [t["msg_command"] for t in targets]
    argvs = [t["msg_argv"] for t in targets]
    out = dict(extra)
    out.update(
        agent_id=targets[0]["agent_id"],
        agent_ids=[t["agent_id"] for t in targets],
        task_id="",
        task_ids=["" for _ in targets],
        message=text,
        msg_targets=targets,
        msg_commands=cmds,
        msg_command=cmds[0],
        # 兼容字段：单角色保持 argv；WAKE_WORKER 保持 argv 列表
        msg_argv=(argvs if code == "WAKE_WORKER" else argvs[0]),
        msg_argv_list=argvs,
        wake_via="platform_send_message",
        wake_hint=("首次/每次唤醒请用宿主平台 send_message(agent_id, message) 直接发给子代理；"
                   "msg_command 只写框架收件箱，不会单独触发平台唤醒。"),
    )
    return _action(code, role, note, **out)


def _pending_spawn_cards(target: str, role_status: Dict[str, Any]):
    """v8.4.2 P0-03：Dashboard 写入的未消费启动卡（已就位的旧卡忽略）。"""
    p = Path(target) / "state" / "dashboard-spawn-pending.json"
    if not p.exists():
        return []
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return []
    cards = doc.get("cards") if isinstance(doc, dict) and isinstance(doc.get("cards"), dict) else {}
    ready = role_status.get("self_ready") or {}
    active = set(role_status.get("workers_active") or [])
    out = []
    for role, card in cards.items():
        if not (isinstance(card, dict) and card.get("nonce")):
            continue
        role_s = str(role)
        if ready.get(role_s) or role_s in active:
            continue
        slot = str(card.get("agent_slot") or role_s)
        out.append({
            "role": role_s,
            "agent_slot": slot,
            "request_id": card.get("request_id") or "",
            "requested_at": card.get("requested_at") or "",
            "requested_action": card.get("requested_action") or "add_worker",
            "card_path": str((Path(target) / "roles" / (slot.replace("/", "_").replace("\\", "_") + ".json"))),
        })
    return out


def _idle_workers(role_status: Dict[str, Any], facts: Dict[str, Any]):
    """按 running intent 的 owner 从在线 Worker 里剔除忙碌者，返回空闲槽位列表。"""
    workers = role_status.get("workers_active_info") or []
    if not workers:
        workers = [{"role": w, "agent": ""} for w in (role_status.get("workers_active") or [])]
    owners = set()
    for entry in ((facts.get("intents") or {}).get("running") or []):
        owner = str(entry.get("owner") or "").strip().lower()
        if owner:
            owners.add(owner)
    idle = []
    for w in workers:
        keys = {str(w.get("role") or "").lower(),
                str(w.get("agent") or "").lower()}
        keys.discard("")
        if not (keys & owners):
            idle.append(w.get("role") or "")
    return [x for x in idle if x]


_POST_CHECK = {
    "BLOCKED_REQUEST": "Leader 已上报用户/完成裁决并 msg ack --id <seq>；blocked-requests 清零",
    "CAMPAIGN_RESUME_TIMEBOX": "Leader 执行 campaign resume 后 campaign.status=RUNNING，tick 恢复",
    "GRAPH_EMPTY": "graph endpoints > 0（capture/curl/browser 导入后再 recon ingest）",
    "NO_CANDIDATES": "graph params > 0 或候选可用",
    "CREATE_PLANNER": "Planner 角色 ready",
    "ROTATE_PLANNER": "Planner 用 role rotate 重签并新代理 hello 后 ready",
    "CREATE_WORKERS": "Worker 池就位",
    "ROTATE_WORKER": "过期 Worker 槽位用 role rotate 重签并新代理 hello 后 ready",
    "CREATE_VERIFIER": "Verifier 角色 ready",
    "WAKE_PLANNER": "队列水位不足或低收益止损时唤醒 Planner：正常补高价值方向；low_yield=true 时只允许换假设或发阻塞清单，禁止同类 401 基线凑数",
    "WAKE_WORKER": "Worker 领取 open intent（running intent 出现）",
    "WAKE_VERIFIER": "confirmed finding 被独立复核",
    "REPAIR_ORPHAN": "过期 running intent 被回收为 open",
    "CAMPAIGN_STALE": "campaign tick 刷新，状态不再 STALE",
    "CLOSE_GOAL": "目标状态更新为 met/ruled_out",
    "DEFAULT": "target 状态发生变化后再进入下一轮",
}
_STALL_TRACK = {
    "GRAPH_EMPTY": 2, "NO_CANDIDATES": 2,
    "WAKE_PLANNER": 4, "WAKE_WORKER": 4, "WAKE_VERIFIER": 4,
    "DEFAULT": 3,
}
_NO_STALL = {"WAIT", "REPORT_TO_USER", "DONE", "STOPPED", "PAUSED_BUDGET",
             "PAUSED_CHANNEL", "PAUSED_TIME", "CAMPAIGN_RESUME_TIMEBOX",
             "BLOCKED_REQUEST", "START_CAMPAIGN"}


def _action_snapshot(target: str, data: Dict[str, Any],
                     role_status: Dict[str, Any], close_res: Dict[str, Any]) -> Dict[str, Any]:
    counts = _graph_counts(target)
    eps, params = (counts if counts is not None else (None, None))
    ready = role_status.get("self_ready") or {}
    return {
        "endpoints": eps, "params": params,
        "planner_ready": bool(ready.get("Planner")),
        "workers_active": len(role_status.get("workers_active") or []),
        "verifier_ready": bool(ready.get("Verifier")),
        "campaign_status": str(data.get("status") or ""),
        "campaign_tick": int(data.get("tick") or 0),
        "close": bool((close_res or {}).get("close")),
    }


def _post_check_and_receipt(target: str, action: Dict[str, Any], snapshot: Dict[str, Any],
                            tick: bool) -> Dict[str, Any]:
    """给 next_action 附 post_check，并记录 action 收据；连续同态未变标记 ACTION_NOT_TAKEN。"""
    code = str(action.get("code") or "")
    action["post_check"] = {
        "expect": _POST_CHECK.get(code, _POST_CHECK["DEFAULT"]),
        "snapshot_before": snapshot,
        "verify": "执行 command_argv/msg_argv 后重新 host next，状态签名应变化；未变会累计 stalled",
    }
    if not tick:
        return action
    root = Path(target)
    state_path = root / ".host-action-state.json"
    log_path = root / ".host-actions.jsonl"
    prev = {}
    try:
        prev = json.loads(state_path.read_text(encoding="utf-8"))
    except Exception:
        prev = {}
    same = (prev.get("code") == code and prev.get("snapshot") == snapshot)
    streak = int(prev.get("same_state_streak") or 0) + 1 if same else 1
    seq = int(prev.get("seq") or 0) + 1
    threshold = _STALL_TRACK.get(code, _STALL_TRACK["DEFAULT"])
    try:
        env_n = int(os.environ.get("APF_HOST_STALL_N") or 0)
        if env_n > 0:
            threshold = env_n
    except Exception:
        pass
    stalled = bool(code not in _NO_STALL and streak >= threshold)
    if code not in _NO_STALL:
        action["action_receipt"] = {
            "seq": seq, "same_state_streak": streak,
            "stalled": stalled, "stall_threshold": threshold,
        }
        if stalled:
            action["stalled"] = True
            action["stalled_reason"] = "ACTION_NOT_TAKEN"
            action["stall_note"] = (
                "同一动作连续 %d 轮状态未变（code=%s）；不要继续空等：检查 last action 是否真的执行，"
                "或按 note/command_argv 处理阻塞" % (streak, code))
    try:
        tmp = state_path.with_name(state_path.name + ".tmp")
        tmp.write_text(json.dumps({
            "seq": seq, "code": code, "snapshot": snapshot,
            "same_state_streak": streak, "stalled": stalled,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }, ensure_ascii=False), encoding="utf-8")
        os.replace(str(tmp), str(state_path))
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "seq": seq,
                "code": code, "role": action.get("role") or "",
                "same_state_streak": streak, "stalled": stalled,
                "snapshot": snapshot,
            }, ensure_ascii=False) + "\n")
    except Exception:
        pass
    return action


def _pick_action(target: str, tick_result: Dict[str, Any],
                 role_status: Dict[str, Any], persist: bool = True,
                 include_candidates: bool = True) -> Dict[str, Any]:
    """v7.9.6：唯一决策表。顺序即优先级，只在这里改。

    tick 只产 facts/actions；这里按固定顺序翻译成宿主可执行动作。
    机械自愈（孤儿/自动关目标/空 gap）必须排在"叫人"之前。
    """
    facts = tick_result.get("facts") or {}
    actions = tick_result.get("actions") or []
    ready = role_status.get("self_ready") or {}
    status = str(tick_result.get("status") or facts.get("terminal") or "")

    # 1) 终态（2026-12-16：全局预算暂停已废除，不再因 max_probes 停）
    if status in ("DONE", "STOPPED"):
        return _action(status, "Leader", "campaign 已是终态")
    if status == "PAUSED_BUDGET":
        # 旧 campaign 文件可能残留 PAUSED_BUDGET；提示恢复而不是停止。
        return _action("CAMPAIGN_STALE", "Leader",
                       "旧状态 PAUSED_BUDGET 已废弃：全渗透无总预算，请 campaign resume 继续")
    # 1.1) v8.4.2 P1-01：时间盒到点只有 Leader/user 能恢复；给出合法硬动作与命令，
    #      不再只回一句 REPORT_TO_USER 让 Worker/Planner 干等。
    if status == "PAUSED_TIME":
        _ext = int(os.environ.get("APF_TIMEBOX_EXTEND_MINUTES") or 30)
        return _action(
            "CAMPAIGN_RESUME_TIMEBOX", "Leader",
            "时间盒已到期（PAUSED_TIME，与预算无关）；Worker/Planner/Verifier 无权恢复。"
            "由 Leader 向用户确认后续窗并执行 campaign resume --extend-minutes %d；"
            "恢复后 Planner 才能继续派单、Verifier 才能复核" % _ext,
            code_detail="PAUSED_TIME",
            reason=str(tick_result.get("paused_reason") or "时间盒到期"),
            extend_minutes=_ext,
            command="%s campaign resume --by Leader --extend-minutes %d" % (_body_cmd(target, "Leader"), _ext),
            command_argv=_body_argv(target, "Leader") + [
                "campaign", "resume", "--by", "Leader", "--extend-minutes", str(_ext)],
            alt_command="%s resume --by Leader --extend-minutes %d" % (
                _campaign_cmd(target), _ext))
    # 1.2) v8.1.2：通道挂掉优先于一切业务动作——目标不可达时继续派单纯属烧钱。
    if status == "PAUSED_CHANNEL":
        return _action(
            "REPORT_TO_USER", "Leader",
            tick_result.get("facts", {}).get("channel_reason")
            or "通道不可达（gateway/连接失败占比过高）；确认目标/代理恢复后由 Leader/user 显式 resume",
            code_detail="CHANNEL_UNHEALTHY",
            command="%s campaign resume --by Leader" % _body_cmd(target, "Leader"),
            command_argv=_body_argv(target, "Leader") + ["campaign", "resume", "--by", "Leader"],
            resume_requires="Leader/user 显式 resume；恢复后以 mproxy 真实流量重新校验通道")

    # 1.5) 2026-12-16：全局预算口径分歧闸已退场（budget_guard 恒放行）。
    try:
        import ledger
        dg = ledger.budget_guard(target)
    except Exception:
        dg = None
    if dg:
        return _action(
            "BUDGET_DIVERGED", "Leader", dg.get("error") or "预算口径分歧",
            max=dg.get("max"), mission_max=dg.get("mission_max"),
            scope_max=dg.get("scope_max"),
            command="不再需要：预算是 per-intent 配额，不使用全局 max_probes")

    # 1.8) v8.4.2 P0-02：阻塞升级优先于一切业务动作。blocked_request 不能被
    #      当成普通 Planner 收件箱消息吞掉：必须由 Leader 上报用户/裁决并显式 ack。
    try:
        import msg as _msg_mod
        _blocked = _msg_mod.blocked_requests(target, open_only=True)
    except Exception:
        _blocked = []
    if _blocked:
        rows = []
        for it in _blocked[:10]:
            rows.append({
                "seq": it.get("seq"), "from": it.get("from"), "to": it.get("to"),
                "ref": it.get("ref") or "", "text": str(it.get("text") or "")[:300],
                "needs_user": bool(it.get("needs_user", True)),
            })
        first = rows[0]
        return _action(
            "BLOCKED_REQUEST", "Leader",
            "有 %d 条未处理的 [blocked_request]（缺授权/账号/验证码/范围裁决）；"
            "Leader 必须把阻塞清单上报用户并等待明确裁决；裁决/答复后执行 "
            "msg ack --id <seq> --text \"已上报并裁决: ...\" 关闭该阻塞，"
            "未解决前不得靠自动派单绕过" % len(_blocked),
            blocked=rows, blocked_count=len(_blocked),
            command="%s msg ack --id %s --text %s" % (
                _body_cmd(target, "Leader"), first.get("seq"),
                json.dumps("已上报用户并裁决（请填写结论）", ensure_ascii=False)),
            command_argv=_body_argv(target, "Leader") + [
                "msg", "ack", "--id", str(first.get("seq")),
                "--text", "已上报用户并裁决（请填写结论）"],
            msg_command=_msg_cmd(target, "Leader", "请处理 blocked_request 阻塞清单"))

    # 2) 机械自愈永远先于“等角色卡/等 Planner hello”。
    #    过期 Planner 或 spawn-pending 绝不能遮住 REPAIR_ORPHAN / CLOSE_GOAL / ACK_DIRECTIVE。
    for item in actions:
        typ = str(item.get("type") or "")
        if typ == "REPAIR_ORPHAN":
            intents = item.get("intents") or []
            return _action(
                "REPAIR_ORPHAN", "Leader",
                "回收租约过期的 running intent，放回 open 后重派",
                intents=intents,
                command="%s repair --orphans" % _body_cmd(target),
                command_argv=_body_argv(target) + ["repair", "--orphans"])
        if typ == "CLOSE_GOAL":
            goals_ = item.get("goals") or []
            return _action(
                "CLOSE_GOAL", "Leader",
                "已有 verified finding 且明确绑定目标；按目标判定后自动闭合",
                goals=goals_,
                commands=[
                    "%s close-goal --id %s --status met --by user --reason %s"
                    % (_body_cmd(target), g.get("id"),
                       json.dumps("verified finding: %s" % ",".join(g.get("findings") or []),
                                  ensure_ascii=False))
                    for g in goals_],
                command_argv=[
                    _body_argv(target) + ["close-goal", "--id", str(g.get("id")),
                                          "--status", "met", "--by", "user",
                                          "--reason", "verified finding: %s"
                                          % ",".join(g.get("findings") or [])]
                    for g in goals_])
        if typ == "ACK_DIRECTIVE":
            rows = item.get("directives") or []
            cmds = []
            for d in rows:
                cmds.append(
                    "%s msg ack --id %s" % (_body_cmd(target, "Leader"),
                                            d.get("ref")))
            return _action(
                "ACK_DIRECTIVE", "Leader",
                "directive 回执由 Leader 代收；收件人字段只用于判断是否阻塞规划",
                directives=rows, commands=cmds,
                command_argv=[_body_argv(target, "Leader")
                              + ["msg", "ack", "--id", str(d.get("ref"))]
                              for d in rows])

    # 2.5) 已下卡未 hello：先等，不重复 CREATE（一次性 nonce 很贵）
    #    v8.1.1 P5.2：campaign 自称 RUNNING 但 tick 早已停摆时，先叫人，不装还在跑。
    stale = _campaign_stale(target, tick_result)
    if stale:
        return _action(
            "CAMPAIGN_STALE", "Leader",
            "campaign 说 %s 但已 %d 秒没有 tick（阈值 %d 秒），状态不可信；"
            "人工确认后 campaign wake，不自动唤醒" % (stale.get("status") or "-",
                                                     stale["stale_seconds"],
                                                     stale["threshold"]),
            stale_seconds=stale["stale_seconds"], threshold=stale["threshold"],
            last_tick_at=stale["last_tick_at"],
            command="%s wake" % _campaign_cmd(target),
            command_argv=_campaign_argv(target) + ["wake"])
    spawning = role_status.get("spawning") or []
    expired = role_status.get("expired") or []

    # 2.6) v8.4.2 P0-03：Dashboard「+ Worker / 重签」写下的 pending 卡不能只等
    #      leader-watch 守护；host next 直接给出 CREATE_* + 卡路径 + 消费命令。
    pending_cards = _pending_spawn_cards(target, role_status)
    if pending_cards:
        roles_p = [c["role"] for c in pending_cards]
        consume_cmd = "%s %s --target %s --once" % (
            PYTHON, str(ROOT / "dashboard" / "spawn_consumer.py"), target)
        if any(str(r).lower().startswith("worker") for r in roles_p):
            code, role_name = "CREATE_WORKERS", "Worker"
        elif any(str(r).lower().startswith("planner") for r in roles_p):
            code, role_name = "CREATE_PLANNER", "Planner"
        else:
            code, role_name = "CREATE_VERIFIER", "Verifier"
        return _action(
            code, role_name,
            "Dashboard 已生成未消费启动卡：%s；先执行 consume_command 把完整卡物化到 "
            "card_path（roles/<slot>.json），再用卡里的 neutral_prompt/prompt_file 创建独立子代理"
            "并发送 must_run hello；hello 成功后 pending 自动清理" % ",".join(roles_p),
            pending=True, pending_roles=roles_p, cards=pending_cards,
            consume_command=consume_cmd,
            consume_argv=[PYTHON, str(ROOT / "dashboard" / "spawn_consumer.py"),
                          "--target", target, "--once"],
            spawn_ttl=300)

    # 3) 角色就位先于业务动作（否则 intent dispatch 会 ROLE_NOT_READY）
    #    关键：已签过卡但收据过期的角色必须走 role rotate（旧 bootstrap 卡 nonce 已烧），
    #    且 expired 判断要优先于 spawn-pending 的 WAIT。
    if not ready.get("Planner"):
        if "Planner" in expired:
            return _action(
                "ROTATE_PLANNER", "Planner",
                "Planner 角色收据已过期；用 role rotate 拿新卡并重启/重建 Planner，"
                "不要复用旧 bootstrap 卡（旧 nonce 已消费）",
                expired=True, reason="Planner receipt expired",
                rotate_command="%s role rotate --role Planner" % _body_cmd(target),
                command="%s role rotate --role Planner" % _body_cmd(target),
                command_argv=_body_argv(target) + ["role", "rotate", "--role", "Planner"])
        if "Planner" in spawning:
            return _action(
                "WAIT", "Leader",
                "Planner 角色卡已下发、尚未 hello；等它上岗，不要重复创建（避免烧 nonce）",
                spawning=["Planner"], wait_seconds=10)
        if persist:
            roles_runtime.mark_spawn(target, ["Planner"], ttl=300)
        return _action(
            "CREATE_PLANNER", "Planner",
            "Planner 未就位；用 mission.bootstrap 返回的 planner_card 创建；"
            "若旧卡已消费或丢失，改用 role rotate --role Planner",
            cards_from="bootstrap", spawn_ttl=300,
            prompt_handoff="若平台 create_agent 因角色卡长文本报 403：改用卡片 neutral_prompt，"
                           "让子代理读取 prompt_file（state/spawn-prompts/...），再单独发送 must_run hello",
            rotate_command="%s role rotate --role Planner" % _body_cmd(target))
    missing_workers = role_status.get("workers_missing") or []
    if missing_workers:
        expired_missing = [w for w in missing_workers if w in expired]
        if expired_missing:
            slot = expired_missing[0]
            return _action(
                "ROTATE_WORKER", slot,
                "%s 角色收据已过期；用 role rotate 单独重签该槽位并重建代理，"
                "不要用 bootstrap 旧卡" % slot,
                expired=True, expired_slots=expired_missing,
                rotate_command="%s role rotate --role %s" % (_body_cmd(target), slot),
                command="%s role rotate --role %s" % (_body_cmd(target), slot),
                command_argv=_body_argv(target) + ["role", "rotate", "--role", slot])
        worker_spawn = [w for w in spawning
                        if w in missing_workers or w == "Worker"]
        if worker_spawn:
            return _action(
                "WAIT", "Leader",
                "Worker 角色卡已下发、尚未 hello；等它上岗，不要重复创建（避免烧 nonce）",
                spawning=worker_spawn, wait_seconds=10)
        if persist:
            roles_runtime.mark_spawn(target, missing_workers, ttl=300)
        return _action(
            "CREATE_WORKERS", "Worker",
            "Worker 池未齐；先补齐再让 Planner 派单",
            missing=missing_workers, cards_from="bootstrap", spawn_ttl=300,
            prompt_handoff="若平台 create_agent 因角色卡长文本报 403：改用卡片 neutral_prompt，"
                           "让子代理读取 prompt_file（state/spawn-prompts/...），再单独发送 must_run hello",
            rotate_commands=["%s role rotate --role %s" % (_body_cmd(target), w)
                             for w in missing_workers])
    if spawning:
        return _action(
            "WAIT", "Leader",
            "角色卡已下发、尚未 hello；等它上岗，不要重复创建（避免烧 nonce）",
            spawning=spawning, wait_seconds=10)

    # 3.5) v8.3.1 入口图健康：空图时 Planner 只能空转/编候选，先离线 converge。
    counts = _graph_counts(target)
    if counts is not None and counts[0] == 0:
        return _action(
            "GRAPH_EMPTY", "Leader",
            "侦察图为空（endpoints=0）；先跑离线 ingest，把 traffic/action/evidence "
            "收敛成端点与参数，再让 Planner 派单",
            command=_recon_cmd(target),
            command_argv=_recon_argv(target),
            hint="ingest 0 请求；跑完重读 host next。若仍为 0，检查 scope 与 evidence 路径。")

    # 3) tick 给出的动作，按 tick 内部已排好的顺序翻译
    for item in actions:
        typ = str(item.get("type") or "")
        if typ == "REPAIR_ORPHAN":
            intents = item.get("intents") or []
            return _action(
                "REPAIR_ORPHAN", "Leader",
                "回收租约过期的 running intent，放回 open 后重派",
                intents=intents,
                command="%s repair --orphans" % _body_cmd(target),
                command_argv=_body_argv(target) + ["repair", "--orphans"])
        if typ == "CLOSE_GOAL":
            goals_ = item.get("goals") or []
            return _action(
                "CLOSE_GOAL", "Leader",
                "已有 verified finding 且明确绑定目标；按目标判定后自动闭合",
                goals=goals_,
                commands=[
                    "%s close-goal --id %s --status met --by user --reason %s"
                    % (_body_cmd(target), g.get("id"),
                       json.dumps("verified finding: %s" % ",".join(g.get("findings") or []),
                                  ensure_ascii=False))
                    for g in goals_],
                command_argv=[
                    _body_argv(target) + ["close-goal", "--id", str(g.get("id")),
                                          "--status", "met", "--by", "user",
                                          "--reason", "verified finding: %s"
                                          % ",".join(g.get("findings") or [])]
                    for g in goals_])
        if typ == "ROTATE_VERIFIER":
            if not ready.get("Verifier"):
                if persist:
                    roles_runtime.mark_spawn(target, ["Verifier"], ttl=300)
                return _action(
                    "CREATE_VERIFIER", "Verifier",
                    "有未复核 find；先拿 Verifier 卡，再创建独立 Verifier",
                    rotate_command=_rotate_verifier_cmd(target),
                    finding_count=item.get("reason") or "")
            return _wake_action(
                target, "WAKE_VERIFIER", "Verifier",
                "Verifier 已就位；通知它复核未验证 find",
                ["Verifier"], "请复核未验证 find", role_status,
                finding_count=item.get("reason") or "")
        if typ == "ACK_DIRECTIVE":
            rows = item.get("directives") or []
            cmds = []
            for d in rows:
                cmds.append(
                    "%s msg ack --id %s" % (_body_cmd(target, "Leader"),
                                            d.get("ref")))
            return _action(
                "ACK_DIRECTIVE", "Leader",
                "directive 回执由 Leader 代收；收件人字段只用于判断是否阻塞规划",
                directives=rows, commands=cmds,
                command_argv=[_body_argv(target, "Leader")
                              + ["msg", "ack", "--id", str(d.get("ref"))]
                              for d in rows])
        if typ == "WAKE_WORKER":
            workers = _idle_workers(role_status, facts)
            if not workers:
                workers = role_status.get("workers_active") or []
            if not workers:
                workers = ["Worker-1"]
            ids = item.get("intent_ids") or []
            return _wake_action(
                target, "WAKE_WORKER", "Worker",
                "有可领取的 open intent；唤醒空闲 Worker 立即认领",
                workers,
                "请立即领取 open intent %s（claim-next）" % ",".join(ids),
                role_status,
                intent_ids=ids,
                idle_workers=workers)
        if typ == "WAIT_WORKER":
            return _action(
                "WAIT", "Leader",
                "有 intent 正在执行且租约有效；等它完成或租约过期，不要重复派单",
                running=item.get("intents") or [], wait_seconds=15)
        if typ == "WAKE_PLANNER":
            goals_ = item.get("goals") or []
            bits = []
            for g in goals_[:5]:
                bits.append("%s：%s" % (str(g.get("id") or "-"),
                                       str(g.get("text") or "").strip()[:60]))
            wk = item.get("workers") or facts.get("workers") or {}
            idle_list = wk.get("idle_workers") or []
            low_yield = bool(item.get("low_yield") or wk.get("low_yield"))
            idle_txt = ""
            if wk:
                idle_txt = ("；当前在线Worker=%s running+claimable=%s 水位要求>=在线Worker+2=%s 空闲Worker=%s(%s)"
                            % (wk.get("active", "?"), wk.get("queue_depth", "?"),
                               wk.get("watermark", "?"), wk.get("idle", "?"),
                               ",".join(idle_list) or "无"))
            if low_yield:
                streak = int(item.get("low_yield_streak")
                             or wk.get("low_yield_streak") or 0)
                wake_text = ("低收益止损：最近连续 %d 条 intent 均无新增 confirmed"
                             "（ruled_out/blocked/exhausted），禁止再派同类匿名 401/基线凑数单；"
                             "先读 graph/goals/recent_done，若有全新高价值假设才派单；若无方向，"
                             "向 Leader 发 [blocked_request] 阻塞清单（缺账号/验证码/授权/范围）"
                             "并允许本轮 0 新 intent。严禁回复空泛“等待 Worker”"
                             % streak)
                reason_txt = "Planner 已就位；低收益止损中，禁止凑数补单，换假设或输出阻塞清单"
            else:
                wake_text = ("立即规划并派单（本轮必须至少派出一条可执行 intent；0 意图=停摆，"
                             "禁止只回复等待；预算不得低于 100；details/directions>=3/acceptance 齐全"
                             + idle_txt + "）")
                reason_txt = "Planner 已就位；队列水位不足/空闲 Worker 存在，唤醒它立即补单"
            if bits:
                wake_text += "；open goals：" + " | ".join(bits)
            cand_preview = []
            suggested = ""
            if include_candidates:
                try:
                    cand_preview = body_api.public_candidates(target, limit=5, rotate=False)
                    if cand_preview:
                        c0 = cand_preview[0]
                        wake_text += "；优先候选：" + str(c0.get("id") or "")
                        suggested = str((c0.get("suggested_intent") or {}).get("command") or "")
                except Exception:
                    pass
            return _wake_action(
                target, "WAKE_PLANNER", "Planner", reason_txt,
                ["Planner"], wake_text, role_status,
                low_yield=low_yield,
                workers=wk,
                idle_workers=idle_list,
                goals=goals_, directives=item.get("directives") or [],
                candidates_preview=cand_preview,
                suggested_dispatch=suggested)
        if typ == "REPORT_TO_USER":
            return _action("REPORT_TO_USER", "Leader",
                           item.get("reason") or "campaign 要求回报用户")

    # 4) 兜底：没有动作就等下一轮，不自己找活干
    counts = _graph_counts(target)
    if counts is not None and counts[0] > 0 and counts[1] == 0:
        return _action(
            "NO_CANDIDATES", "Leader",
            "侦察图有 %d 个端点但 params=0：没有参数面就没有候选，"
            "先补 query/form/JSON body 参数或换入口" % counts[0],
            command=_recon_cmd(target),
            command_argv=_recon_argv(target),
            hint="若是 POST 端点，确认 evidence/action 的 request.body 已落盘；"
                 "旧证据 body 为空时需重放一次带 --body-file 的只读请求。")
    return _action("WAIT", "Leader", "暂无必须动作；下一轮再 host next")


def _brief_next_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """v8.4.5：--brief 裁剪 host next 的展示字段，保留 next_action 与状态核心。"""
    if not isinstance(result, dict):
        return result
    if not result.get("ok") and result.get("schema") != "host-next/v1":
        return result
    if result.get("code") == "CAMPAIGN_MISSING":
        out = dict(result)
        out["brief"] = True
        return out
    cc = result.get("can_close") if isinstance(result.get("can_close"), dict) else {}
    out = {
        "schema": result.get("schema"),
        "ok": result.get("ok"),
        "brief": True,
        "target": result.get("target"),
        "mode": result.get("mode"),
        "campaign": result.get("campaign"),
        "next_action": result.get("next_action"),
        "role_status": result.get("role_status"),
    }
    if cc:
        out["can_close_summary"] = {
            "close": cc.get("close"),
            "signed_off": cc.get("signed_off"),
            "hard_total": cc.get("hard_total", len(cc.get("hard_reasons") or [])),
            "top_hard_reasons": list(cc.get("hard_reasons") or [])[:3],
            "next_command": cc.get("next_command") or "",
        }
    out["brief_note"] = ("已裁剪 env/tick_result/host_adapter 与 can_close 长列表；"
                         "需要完整判定时去掉 --brief。")
    return out


def next_action(target: str, tick: bool = True,
                include_candidates: bool = True,
                brief: bool = False) -> Dict[str, Any]:
    """返回一条宿主可执行的 next_action。

    tick=True 时会推进 campaign.tick（写 campaign.json）；这是宿主主循环的一部分。
    tick=False 只读，方便调试；只读路径使用一次性 ReadContext 复用 graph/gap 读取。
    include_candidates=False 时跳过候选池构造（Dashboard 快照用）。
    brief=True 时裁剪展示字段，不改变 tick 推进与 next_action 决策。
    """
    if tick:
        res = _next_action_impl(target, tick=True,
                                include_candidates=include_candidates)
    else:
        with read_context.scope():
            res = _next_action_impl(target, tick=False,
                                    include_candidates=include_candidates)
    return _brief_next_result(res) if brief else res


def _next_action_impl(target: str, tick: bool = True,
                      include_candidates: bool = True) -> Dict[str, Any]:
    target = str(Path(target).resolve())
    data = campaign.load(target)
    if not data:
        return {
            "schema": "host-next/v1", "ok": False, "code": "CAMPAIGN_MISSING",
            "target": target,
            "next_action": _action(
                "START_CAMPAIGN", "Leader",
                "campaign 未启动；先 `campaign.py --target T start --workers N`",
                command=("%s %s --target %s start --workers 3"
                         % (PYTHON, str(ROOT / "campaign.py"), target))),
            "role_status": _trim_role_status(roles_runtime.status(target)),
            "host_adapter": _host_adapter_summary(),
        }
    tick_result: Dict[str, Any] = {}
    if tick:
        tick_result = campaign.tick(target, respect_next=True)
        data = campaign.load(target) or data
    st = roles_runtime.status(target)
    status = str((tick_result or {}).get("status") or data.get("status") or "")
    next_act = _pick_action(target, tick_result, _trim_role_status(st),
                            persist=bool(tick),
                            include_candidates=include_candidates)
    stale_prompts = list(st.get("prompt_stale") or [])
    if stale_prompts:
        next_act["prompt_warning"] = {
            "prompt_rev": st.get("prompt_rev") or "",
            "stale_roles": stale_prompts,
            "hint": ("角色启动卡落后于当前代码（%s）：旧 Planner/Worker 仍拿着旧提示词。"
                     "对 stale 角色依次 `role rotate` 并重启/重建对应角色代理，"
                     "不能继续用旧提示跑。" % ",".join(stale_prompts)),
            "rotate_commands": [
                "%s role rotate --role %s" % (_body_cmd(target), r)
                for r in stale_prompts],
        }
    # v8.1.1 P6：DONE 只能在 can_close.close==true 时给出。campaign 说终态但
    # 硬残项还在 → 转成 REPORT_TO_USER + RESIDUAL，绝不静默收尾。
    if str(next_act.get("code") or "") == "DONE":
        try:
            import delivery
            g = delivery.gate(target)
        except Exception:
            g = {"deliverable": False, "blocker_count": 0,
                 "residual": ["delivery gate 不可用"]}
        if not g.get("deliverable"):
            next_act = _action(
                "REPORT_TO_USER", "Leader",
                "campaign 已到终态，但 can_close 未通过（%d 个硬阻塞）；"
                "不得作为完成交付" % int(g.get("blocker_count") or 0),
                code_detail="DELIVERY_BLOCKED",
                blockers=_top_blockers(g),
                command="%s can-close --require-clean" % _body_cmd(target),
                command_argv=_body_argv(target) + ["can-close", "--require-clean"])
    # 等待宿主创建角色不是"无进展"；否则 host next 连续几次就会误判 WAITING_HUMAN。
    # v8.1.2 P0-3：边际收益只作建议，不做停止理由——连续 N 条零新增 confirmed 时提示切面。
    try:
        import ledger
        ys = ledger.yield_stats(target)
        if ys.get("low_yield"):
            next_act["yield_warning"] = {
                "since_last_confirmed": ys.get("since_last_confirmed"),
                "threshold": ys.get("threshold"),
                "hint": "连续 %s 条探针没有新增 confirmed：先换面（或证明这条线为什么还值得打），"
                        "不要靠加预算硬顶" % ys.get("since_last_confirmed"),
            }
    except Exception:
        pass
    if tick and str(next_act.get("code") or "").startswith(
            ("CREATE_", "REPAIR_", "CLOSE_", "ACK_")):
        try:
            campaign.clear_no_progress(target)
        except Exception:
            pass
    elif (tick and (str(next_act.get("code") or "").startswith("WAKE_")
                    or (str(next_act.get("code") or "") == "WAIT"
                        and (next_act.get("running") or next_act.get("spawning"))))):
        # v7.9.6：刚唤醒/正在执行时给宽限；宽限到期仍无账本变化才恢复累计。
        try:
            campaign.set_wake_grace(target, 120)
        except Exception:
            pass
    mode = str((mission.load(target) or {}).get("orchestration_mode") or "")
    status_trim = _trim_role_status(st)
    close_res = body_api.can_close(target, include_candidates=include_candidates)
    snapshot = _action_snapshot(target, data, status_trim, close_res)
    next_act = _post_check_and_receipt(target, next_act, snapshot, tick)
    return {
        "schema": "host-next/v1",
        "ok": True,
        "target": target,
        "mode": mode,
        "campaign": {
            "run_id": data.get("run_id") or "",
            "status": status,
            "tick": int(data.get("tick") or 0),
            "next_tick_at": data.get("next_tick_at") or "",
        },
        "next_action": next_act,
        "env": {
            "python": PYTHON,
            "root": str(ROOT),
            "target": target,
            "platform": sys.platform,
            "shell": "powershell" if sys.platform == "win32" else "posix",
            "body_argv": _body_argv(target),
            "target_argv": ["--target", target],
        },
        "role_status": status_trim,
        "can_close": close_res,
        "tick_result": tick_result,
        "host_adapter": _host_adapter_summary(),
    }
