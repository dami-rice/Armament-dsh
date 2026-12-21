#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""host_watch.py —— R10.4 机械宿主看门狗（不是 LLM，不决策新方向）。

用途：持续每 --interval 秒推进一次 `host next`（campaign.tick），并自动执行
纯机械动作，解决“Planner 不会随时盯 Worker 空闲”的宿主停顿问题：

  · campaign tick 保活，避免 WAITING_* 被 host next 判成 CAMPAIGN_STALE；
  · REPAIR_ORPHAN：owner 角色收据仍有效则自动续 intent lease（防止长任务
    被误回收/重复领取）；owner 已死才真正 reclaim 回收为 open；
  · WAKE_PLANNER / WAKE_WORKER / WAKE_VERIFIER：有节流地替 Leader 写入消息
    总线（真正拉起子代理仍由宿主平台完成；本脚本至少保证 inbox 和状态是热的）；
  · ROTATE_PLANNER / ROTATE_WORKER / CREATE_* 等需要 Leader 决策/建代理的动作
    不擅自执行，写入 state/host-watch-pending.json，待宿主执行。

用法：
  python host_watch.py --target <T> [--interval 30] [--once] [--loop]
  python host_watch.py --status --target <T>
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import body_api  # noqa: E402
import campaign  # noqa: E402
import host_mode  # noqa: E402
import msg  # noqa: E402
import roles_runtime  # noqa: E402

LOCK_NAME = "host-watch.lock"
PENDING_NAME = "host-watch-pending.json"
LOG_NAME = "ops/host-watch.log"


def _state_dir(target: str) -> Path:
    p = Path(target) / "state"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        # Windows 上 os.kill(pid, 0) 会调用 TerminateProcess 把进程杀掉，
        # 必须走 OpenProcess/GetExitCodeProcess 只读探测。
        try:
            import ctypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            k32 = ctypes.windll.kernel32
            handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return False
            code = ctypes.c_ulong()
            ok = k32.GetExitCodeProcess(handle, ctypes.byref(code))
            k32.CloseHandle(handle)
            return bool(ok) and int(code.value) == 259  # STILL_ACTIVE
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def acquire_lock(target: str, force: bool = False):
    lock = _state_dir(target) / LOCK_NAME
    old = {}
    try:
        old = json.loads(lock.read_text(encoding="utf-8"))
    except Exception:
        old = {}
    pid = int(old.get("pid") or 0)
    if pid and pid != os.getpid() and _pid_alive(pid) and not force:
        raise RuntimeError("host_watch already running pid=%s" % pid)
    lock.write_text(json.dumps({"pid": os.getpid(), "started_at": time.strftime("%Y-%m-%dT%H:%M:%S")},
                               ensure_ascii=False) + "\n", encoding="utf-8")
    return lock


def release_lock(lock: Path):
    try:
        lock.unlink()
    except Exception:
        pass


def log_event(target: str, event: dict):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), **event}
    try:
        p = Path(target) / LOG_NAME
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass
    return rec


def _write_pending(target: str, action: dict):
    p = _state_dir(target) / PENDING_NAME
    row = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "code": action.get("code"),
        "role": action.get("role") or "",
        "note": action.get("note") or "",
        "command": action.get("command") or "",
        "command_argv": action.get("command_argv") or [],
        "rotate_command": action.get("rotate_command") or "",
        "spawning": action.get("spawning") or [],
        "missing": action.get("missing") or [],
    }
    try:
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text(json.dumps(row, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, p)
    except Exception:
        pass


def _live_receipts(target: str) -> dict:
    try:
        st = roles_runtime.status(target)
        return st.get("receipts") or {}
    except Exception:
        return {}


def _owner_live(owner: str, receipts: dict) -> bool:
    owner = str(owner or "").strip().lower()
    if not owner:
        return False
    for rec in receipts.values():
        if not isinstance(rec, dict):
            continue
        if str(rec.get("agent") or "").strip().lower() == owner:
            return True
    return False


def handle_orphans(target: str, action: dict):
    """Owner 还活着就续租；确认 owner 死了才回收成 open。"""
    receipts = _live_receipts(target)
    renewed, dead = [], []
    for it in action.get("intents") or []:
        iid = str(it.get("id") or "")
        owner = str(it.get("owner") or "")
        if not iid:
            continue
        if owner and _owner_live(owner, receipts):
            try:
                body_api.intent_heartbeat(target, iid, owner)
                renewed.append({"id": iid, "owner": owner})
            except Exception as exc:
                dead.append({"id": iid, "owner": owner, "error": str(exc)[:120]})
        else:
            dead.append({"id": iid, "owner": owner})
    if dead:
        try:
            repair = body_api.repair(target, orphans=True)
            event = {"event": "repair_orphans", "renewed": renewed, "dead": dead,
                     "repair_ok": bool(repair.get("ok")), "actions": repair.get("actions")}
            log_event(target, event)
            return event
        except Exception as exc:
            event = {"event": "repair_orphans_error", "error": str(exc)[:200],
                     "renewed": renewed, "dead": dead}
            log_event(target, event)
            return event
    event = {"event": "renew_live_orphans", "renewed": renewed, "dead": []}
    log_event(target, event)
    return event


def _action_sig(action: dict) -> str:
    keys = ("code", "reason", "low_yield", "idle_workers", "intent_ids",
            "intents", "findings", "goals", "spawning", "missing")
    return json.dumps({k: action.get(k) for k in keys if action.get(k) not in (None, [], "")},
                      ensure_ascii=False, sort_keys=True, default=str)


def _wake_messages(action: dict):
    """返回要写入消息总线的 (to, text) 列表（v8.4.6 优先统一 msg_targets）。"""
    targets = action.get("msg_targets") or []
    if targets:
        return [(str(t.get("slot") or t.get("role") or ""), str(t.get("message") or ""))
                for t in targets if isinstance(t, dict) and str(t.get("message") or "")]
    code = str(action.get("code") or "")
    out = []
    if code == "WAKE_PLANNER":
        text = _text_from_argv(action.get("msg_argv")) or (
            "请立即检查 Worker 空闲与队列水位，按 host 提示补单；"
            "低收益时换假设或发 [blocked_request]")
        out.append(("Planner", text))
    elif code == "WAKE_WORKER":
        tos = action.get("idle_workers") or []
        texts = []
        # msg_argv 是每条消息一个 argv；提取每条 argv 最后一项
        for argv in (action.get("msg_argv") or []):
            t = _text_from_argv(argv)
            if t:
                texts.append(t)
        for i, w in enumerate(tos):
            text = texts[i] if i < len(texts) else (
                "请立即领取 open intent %s（claim-next）"
                % ",".join(action.get("intent_ids") or []))
            out.append((str(w), text))
    elif code == "WAKE_VERIFIER":
        text = _text_from_argv(action.get("msg_argv")) or "请复核未验证 find"
        out.append(("Verifier", text))
    return out


def _text_from_argv(argv):
    argv = argv or []
    if isinstance(argv, str):
        return argv
    if len(argv) >= 2 and "--text" in argv:
        i = argv.index("--text")
        if i + 1 < len(argv):
            return str(argv[i + 1])
    return ""


def _unread_wake_seq(target: str, to: str):
    """目标角色是否已有未读的 host_watch 提醒；有则返回 seq，避免重复发送。"""
    try:
        inbox = msg.unread(target, to, limit=50) or {}
        for row in (inbox.get("messages") or []):
            data = row.get("data") or {}
            if (str(row.get("kind") or "") == "note"
                    and str(row.get("from") or "") == "Leader"
                    and str(data.get("source") or "") == "host_watch"):
                return int(row.get("seq") or 0)
    except Exception:
        return 0
    return 0


def send_wake_messages(target: str, action: dict, last_sent: dict,
                       repeat_seconds: float = 120.0):
    code = str(action.get("code") or "")
    sig = _action_sig(action)
    key = (code, sig)
    now = time.time()
    prev = last_sent.get(key)
    if prev and now - float(prev) < repeat_seconds:
        return []
    sent = []
    suppressed = []
    for to, text in _wake_messages(action):
        try:
            pending_seq = _unread_wake_seq(target, to)
        except Exception:
            pending_seq = 0
        if pending_seq:
            suppressed.append({"to": to, "seq": pending_seq,
                               "reason": "unread_pending"})
            continue
        try:
            rec = msg.send(target, "note", "Leader", to, text,
                           data={"source": "host_watch", "action": code})
            message = (rec or {}).get("message") or {}
            sent.append({"to": to, "seq": message.get("seq"),
                         "deduped": bool(message.get("deduped"))})
        except Exception as exc:
            sent.append({"to": to, "error": str(exc)[:120]})
    if suppressed:
        log_event(target, {"event": "wake_suppressed", "action": code,
                           "messages": suppressed})
    if sent:
        last_sent[key] = now
        log_event(target, {"event": "wake_sent", "action": code,
                           "messages": sent})
    elif suppressed:
        # 仅记录一次抑制日志的节流窗口，避免每轮重复写日志
        last_sent[key] = now
    return sent


def run_once(target: str, last_sent: dict, repeat_seconds: float = 120.0):
    ha = host_mode.next_action(target, tick=True) or {}
    action = ha.get("next_action") or {}
    code = str(action.get("code") or "")
    out = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "code": code,
           "role": action.get("role") or "", "note": action.get("note") or "",
           "campaign_status": (ha.get("campaign") or {}).get("status"),
           "campaign_tick": (ha.get("campaign") or {}).get("tick")}
    if code in ("DONE", "STOPPED"):
        log_event(target, {"event": "terminal", "code": code})
        out["terminal"] = True
        return out
    if code == "REPAIR_ORPHAN":
        out["repair"] = handle_orphans(target, action)
        return out
    if code in ("WAKE_PLANNER", "WAKE_WORKER", "WAKE_VERIFIER"):
        out["wake"] = send_wake_messages(target, action, last_sent,
                                         repeat_seconds=repeat_seconds)
        return out
    if code in ("ROTATE_PLANNER", "ROTATE_WORKER", "CREATE_PLANNER",
                "CREATE_WORKERS", "CREATE_VERIFIER", "GRAPH_EMPTY",
                "NO_CANDIDATES", "CLOSE_GOAL", "ACK_DIRECTIVE",
                "REPORT_TO_USER"):
        # 需要 Leader/平台创建代理或用户拍板的动作不擅自执行，只落 pending。
        _write_pending(target, action)
        log_event(target, {"event": "pending_action", "code": code,
                           "role": action.get("role") or "",
                           "rotate_command": action.get("rotate_command") or ""})
        out["pending"] = True
        out["rotate_command"] = action.get("rotate_command") or ""
        return out
    # WAIT / CAMPAIGN_STALE / 其他：仅记 tick 结果，不写墓碑
    return out


def status(target: str):
    p = _state_dir(target) / LOCK_NAME
    lock = {}
    try:
        lock = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        pass
    pend = {}
    try:
        pend = json.loads((_state_dir(target) / PENDING_NAME).read_text(encoding="utf-8"))
    except Exception:
        pass
    logtail = []
    try:
        rows = (Path(target) / LOG_NAME).read_text(encoding="utf-8").splitlines()
        for line in rows[-10:]:
            try:
                logtail.append(json.loads(line))
            except Exception:
                pass
    except Exception:
        pass
    return {"schema": "host-watch-status/v1", "ok": True,
            "lock": lock, "running": bool(lock.get("pid") and _pid_alive(int(lock.get("pid") or 0))),
            "pending": pend, "recent_log": logtail}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Armament mechanical host watcher")
    ap.add_argument("--target", required=True)
    ap.add_argument("--interval", type=float, default=30.0)
    ap.add_argument("--once", action="store_true", help="只跑一轮后退出")
    ap.add_argument("--max-iterations", type=int, default=0)
    ap.add_argument("--repeat-seconds", type=float, default=120.0)
    ap.add_argument("--force", action="store_true", help="清掉陈旧/冲突的锁")
    ap.add_argument("--status", action="store_true")
    args = ap.parse_args(argv)
    target = str(Path(args.target).resolve())
    if args.status:
        print(json.dumps(status(target), ensure_ascii=False, indent=2))
        return 0
    lock = None
    try:
        lock = acquire_lock(target, force=bool(args.force))
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 2
    last_sent = {}
    iterations = 0
    rc = 0
    try:
        while True:
            try:
                out = run_once(target, last_sent, repeat_seconds=args.repeat_seconds)
            except Exception as exc:
                out = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "error": str(exc)[:300]}
                log_event(target, {"event": "watch_error", "error": str(exc)[:300]})
            iterations += 1
            if args.once:
                print(json.dumps(out, ensure_ascii=False, indent=2))
                break
            if out.get("terminal"):
                log_event(target, {"event": "watch_stop_terminal", "code": out.get("code")})
                break
            if args.max_iterations and iterations >= args.max_iterations:
                break
            time.sleep(max(0.1, float(args.interval)))
    except KeyboardInterrupt:
        rc = 0
    finally:
        if lock is not None:
            release_lock(lock)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())