# -*- coding: utf-8 -*-
"""campaign.py —— v7.8.1 持续编排状态机。

它不是 loop.py，不直接发包：只维护 run 状态、判断终态、给出 next_actions。
真正的 HTTP 统一经 mproxy 旁路（或 runtime_http 经同一代理）执行。

  python3 campaign.py --target T start --workers 3 --tick 30
  python3 campaign.py --target T tick
  python3 campaign.py --target T status
  python3 campaign.py --target T stop --by user
  python3 campaign.py --target T resume
  python3 campaign.py --target T close-negative --goal G-x \
      --evidence "..." --by user
"""
import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import body_api  # noqa: E402
import goals  # noqa: E402
import graph  # noqa: E402
import ledger  # noqa: E402
import target_paths  # noqa: E402

SCHEMA = "campaign/v1"
ACTIVE = {"RUNNING", "WAITING_WORKER", "WAITING_PLANNER",
          "WAITING_VERIFIER", "WAITING_HUMAN", "PAUSED_BUDGET", "PAUSED_TIME",
          "PAUSED_CHANNEL", "BLOCKED"}
TERMINAL = {"DONE", "STOPPED"}
WAITING = {"WAITING_WORKER", "WAITING_PLANNER", "WAITING_VERIFIER",
           "WAITING_HUMAN", "PAUSED_BUDGET", "PAUSED_TIME", "PAUSED_CHANNEL",
           "BLOCKED"}
# v8.3.0：这些状态需要 ticker 驱动；停摆超过 3×tick 就显示 STALE。
STALE_WATCH = {"RUNNING", "WAITING_WORKER", "WAITING_PLANNER",
               "WAITING_VERIFIER", "WAITING_HUMAN", "BLOCKED"}


def _path(target):
    return Path(target_paths.target_dir(target)) / "campaign.json"


def _log_path(target):
    return Path(target_paths.target_dir(target)) / "campaign-log.jsonl"


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _epoch():
    return time.time()


def _read(target):
    p = _path(target)
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _replace_with_retry(tmp, p, attempts=5, base_delay=0.05):
    """P1-6：Windows 上杀毒/索引/并发读可能短暂锁住目标文件，os.replace 偶发
    PermissionError/WinError 5。短暂退避重试，避免 campaign.json 更新直接崩掉。"""
    last = None
    for i in range(max(1, int(attempts or 1))):
        try:
            os.replace(tmp, p)
            return
        except OSError as exc:
            last = exc
            if i + 1 < int(attempts or 1):
                time.sleep(base_delay * (i + 1))
    try:
        tmp.unlink()
    except Exception:
        pass
    raise last


def _write(target, data):
    p = _path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name("%s.tmp.%d" % (p.name, os.getpid()))
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    _replace_with_retry(tmp, p)


def _append_log(target, row):
    p = _log_path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def _guarded(target, fn):
    with ledger.exclusive(target, "campaign"):
        return fn()


def _last_stop_seq(target):
    import msg
    rows = [r for r in msg.rows(target) if r.get("kind") == "stop"]
    return int(rows[-1].get("seq") or 0) if rows else 0


def load(target):
    """读 campaign.json，并把自相矛盾的状态规范化掉（v8.1.1 P5.1）。

    实测故障：resume() 清了 status/stop_requested/stop_by 却没清 stop_at，
    于是出现 status=RUNNING + stop_at=15:27，事后无法判断"到底停没过"。
    这里在 ACTIVE 且 stop_at 非空时清空 stop_at 并记一条 state_fix 事件。
    """
    data = _read(target)
    if not data:
        return data
    if str(data.get("status") or "") in ACTIVE and str(data.get("stop_at") or "").strip():
        old = data.get("stop_at")
        data["stop_at"] = ""
        try:
            _write(target, data)
            _append_log(target, {"ts": _now(), "event": "state_fix",
                                 "field": "stop_at", "old": old,
                                 "status": data.get("status") or ""})
        except Exception:
            pass
    return data


def start(target, workers=3, tick=30, max_minutes=120, max_no_progress=6,
          force=False):
    def _do():
        old = _read(target)
        if old and old.get("status") in ACTIVE and not force:
            raise ValueError("campaign 已在运行：%s（用 resume/stop，或 --force 重开）"
                             % old.get("status"))
        if old and old.get("status") == "DONE" and not force:
            raise ValueError("campaign 已 DONE；重开请 campaign start --force")
        now = _now()
        data = {
            "schema": SCHEMA,
            "run_id": "R-%s" % time.strftime("%Y%m%d-%H%M%S"),
            "target": str(Path(target_paths.target_dir(target)).resolve()),
            "status": "RUNNING",
            "created_at": now,
            "started_ts": _epoch(),
            "updated_at": now,
            "tick": 0,
            "next_tick_at": now,
            "workers": max(1, int(workers or 3)),
            "tick_seconds": max(1, int(tick or 30)),
            "max_minutes": max(0, int(max_minutes or 0)),
            "max_no_progress": max(1, int(max_no_progress or 6)),
            "no_progress_rounds": 0,
            "stop_requested": False,
            "last_stop_seq": _last_stop_seq(target),
            "stop_by": "",
            "stop_at": "",
            "paused_reason": "",
            "paused_at": 0,
            "paused_seconds": 0,
            "channel_paused_hosts": [],
            "last_finding_at": "",
            "last_planner_plan_at": "",
            "last_tick_at": "",
            "last_tick_actions": [],
        }
        _write(target, data)
        _append_log(target, {"ts": now, "event": "start", "run_id": data["run_id"]})
        return data
    return _guarded(target, _do)


def _norm_host(value):
    h = str(value or "").strip().lower()
    if not h:
        return ""
    try:
        from urllib.parse import urlparse
        if "://" in h:
            h = urlparse(h).hostname or h
    except Exception:
        pass
    if h.count(":") == 1:
        h = h.split(":", 1)[0]
    return h.strip(".")


def _scope_hosts(target):
    """目标声明的 host 集合（去端口、小写）；scope.json 优先，其次 target.json。

    用于判断全局/单 host 通道状态：只有 scope 内全部已观察 host 都被判坏
    才全局 PAUSED_CHANNEL，否则只暂停坏 host。
    """
    fallback = set()
    for name in ("scope.json", "target.json"):
        try:
            p = Path(target_paths.target_dir(target)) / name
            if not p.exists():
                continue
            data = json.loads(p.read_text(encoding="utf-8"))
            cur = set()
            for h in (data.get("hosts") or []):
                nh = _norm_host(h)
                if nh:
                    cur.add(nh)
            if cur:
                if name == "scope.json":
                    return cur
                fallback |= cur
        except Exception:
            pass
    return fallback


def guard(target, allow_missing=True, host=""):
    """v7.9.2 WP2：所有发包/补账的统一 STOP 闸门。

    没有 campaign 的旧 target 默认放行（兼容）；只要存在 campaign.json，
    STOPPED/DONE 一律拒绝，只有 resume 把状态改回 RUNNING 才恢复。
    文件存在但读不出时 fail-closed，不能把损坏状态当成“没有 campaign”。

    host 传入时还会检查按 host 的通道暂停列表 channel_paused_hosts：
    单个坏 host 只拦它自己，不影响其它 host 继续发包。
    """
    p = _path(target)
    data = _read(target)
    if not data:
        if p.exists():
            return {"ok": False, "schema": "campaign-guard/v1",
                    "state": "UNREADABLE", "code": "CAMPAIGN_UNREADABLE",
                    "reason": "campaign.json 存在但无法解析；修好或重新 start"}
        return {"ok": bool(allow_missing), "schema": "campaign-guard/v1",
                "state": "NO_CAMPAIGN", "code": "" if allow_missing else "CAMPAIGN_MISSING"}
    status = str(data.get("status") or "")
    if status in ("STOPPED", "DONE"):
        return {
            "ok": False, "schema": "campaign-guard/v1", "state": status,
            "code": "CAMPAIGN_STOPPED" if status == "STOPPED" else "CAMPAIGN_DONE",
            "run_id": data.get("run_id") or "",
            "stop_by": data.get("stop_by") or "",
            "stop_at": data.get("stop_at") or "",
            "reason": "campaign 已 %s；先 campaign resume（DONE 需 start --force）" % status,
        }
    if status not in ACTIVE:
        return {"ok": False, "schema": "campaign-guard/v1", "state": status,
                "code": "CAMPAIGN_NOT_RUNNING",
                "reason": "campaign 状态 %s 不允许发包" % (status or "UNKNOWN")}
    # v8.1.2 P0-5：通道挂掉或时间盒到点，都不该继续烧探针。
    # 通道恢复改为显式 resume：不再使用直连健康探针；
    # 恢复后由 mproxy 记录的真实流量重新计算通道健康度。
    if status == "PAUSED_CHANNEL":
        tdir = str(Path(target_paths.target_dir(target)).resolve())
        return {"ok": False, "schema": "campaign-guard/v1", "state": status,
                "code": "CAMPAIGN_PAUSED_CHANNEL",
                "reason": "通道不可达，campaign 已 PAUSED_CHANNEL：确认目标/代理恢复后由 "
                          "Leader/user 执行 `body.py --target \"%s\" campaign resume --by Leader`，"
                          "恢复后以 mproxy 真实流量重新校验" % tdir,
                "resume_requires_ok_streak": 0}
    if status == "PAUSED_TIME":
        return {"ok": False, "schema": "campaign-guard/v1", "state": status,
                "code": "CAMPAIGN_PAUSED_TIME",
                "reason": "时间盒已到（PAUSED_TIME，与预算无关）；续跑用 campaign resume",
                "resume_requires_ok_streak": 0}
    # v0.8.8：DSH 宿主没有常驻 ticker，时间盒到期必须由 guard 现场按
    # started_ts + 活跃耗时实时判定，不能等 tick 把 PAUSED_TIME 写回磁盘。
    if status in ACTIVE:
        try:
            _max_min = int(data.get("max_minutes") or 0)
        except Exception:
            _max_min = 0
        if _max_min > 0:
            _elapsed = _active_elapsed_seconds(data)
            if _elapsed > _max_min * 60:
                _remaining = 0.0
                return {"ok": False, "schema": "campaign-guard/v1", "state": "PAUSED_TIME",
                        "code": "CAMPAIGN_PAUSED_TIME",
                        "reason": ("时间盒已到（上限 %d 分钟，已用 %.1f 分钟，剩余 %.1f 分钟；"
                                   "按 started_ts 实时计算）；续跑用 campaign resume --by user "
                                   "--extend-minutes N 或 campaign extend"
                                   % (_max_min, _elapsed / 60.0, _remaining)),
                        "max_minutes": _max_min,
                        "elapsed_minutes": round(_elapsed / 60.0, 2),
                        "remaining_minutes": 0.0,
                        "resume_requires_ok_streak": 0}
    host_q = _norm_host(host)
    if host_q:
        paused_hosts = {_norm_host(x) for x in (data.get("channel_paused_hosts") or [])}
        if host_q in paused_hosts:
            tdir = str(Path(target_paths.target_dir(target)).resolve())
            return {"ok": False, "schema": "campaign-guard/v1", "state": "HOST_CHANNEL_PAUSED",
                    "code": "HOST_CHANNEL_PAUSED", "host": host_q,
                    "reason": "host %s 通道不可达，仅暂停该 host：确认恢复后由 Leader/user 执行 "
                              "`body.py --target \"%s\" campaign resume --by Leader` 重新放行"
                              % (host_q, tdir),
                    "resume_requires_ok_streak": 0}
    return {"ok": True, "schema": "campaign-guard/v1", "state": status,
            "run_id": data.get("run_id") or "", "tick": data.get("tick") or 0}


def stop(target, by="user"):
    # P0-20261207：Worker/Planner 没有全局停机权；它们只能报 blocked/status。
    # 这里挡住显式 `campaign.py stop --by worker-3`，消息通道由 msg.append 挡。
    _by = str(by or "user").strip().lower()
    if _by.startswith(("worker", "planner", "verifier")):
        raise ValueError("STOP_SCOPE_VIOLATION: 只有 Leader/user 能停 campaign；"
                         "Worker/Planner 用 intent finish blocked + msg status")
    def _do():
        data = _read(target)
        if not data:
            raise ValueError("campaign 未启动，先 campaign start")
        now = _now()
        data["status"] = "STOPPED"
        data["stop_requested"] = True
        data["stop_by"] = str(by or "user")
        data["stop_at"] = now
        data["updated_at"] = now
        data["next_tick_at"] = ""
        _write(target, data)
        _append_log(target, {"ts": now, "event": "stop", "by": data["stop_by"]})
        return data
    return _guarded(target, _do)


def resume(target, by="user", extend_minutes=0):
    _by = str(by or "user").strip().lower()
    if _by.startswith(("worker", "planner", "verifier")):
        raise ValueError("RESUME_SCOPE_VIOLATION: 只有 Leader/user 能 resume campaign")
    def _do():
        data = _read(target)
        if not data:
            raise ValueError("campaign 未启动")
        prev_status = str(data.get("status") or "")
        if prev_status == "DONE":
            raise ValueError("campaign 已 DONE；重开请 campaign start --force")
        # 时间盒是否已到期：除存储的 PAUSED_TIME 外，DSH 无 ticker 时
        # 仍为 RUNNING 但 started_ts + 活跃耗时已超限，同样按时间盒到期处理。
        stored_time_paused = prev_status == "PAUSED_TIME"
        time_paused = stored_time_paused or (
            (prev_status in ACTIVE or prev_status == "STOPPED") and _timebox_exceeded(data))
        # 通道恢复改为显式 resume；不再依赖直连 probe 探针。
        # resume 同时清理陈旧 channel_paused_hosts / channel_health 快照，
        # 并给一段短宽限，让真实 mproxy 流量重新建立通道健康窗口。
        now = _now()
        now_epoch = _epoch()
        data["channel_paused_hosts"] = []
        data["channel_paused_reason"] = ""
        data["channel_health"] = {}
        data["channel_resumed_at"] = now
        data["channel_grace_until"] = now_epoch + max(
            120.0, 4.0 * float(data.get("tick_seconds") or data.get("tick") or 30))
        # 暂停期间不计入时间盒；resume 把这段暂停时长结算进 paused_seconds。
        paused_at = float(data.get("paused_at") or 0)
        paused_seconds = float(data.get("paused_seconds") or 0)
        if paused_at > 0:
            paused_seconds += max(0.0, float(now_epoch) - paused_at)
        data["paused_seconds"] = round(paused_seconds, 3)
        data["paused_at"] = 0
        try:
            ext = max(0, int(extend_minutes or 0))
        except Exception:
            ext = 0
        if ext > 0:
            old_max = int(data.get("max_minutes") or 0)
            data["max_minutes"] = (old_max + ext) if old_max > 0 else ext
            data["timebox_extended_minutes"] = int(data.get("timebox_extended_minutes") or 0) + ext
            # v0.8.8：带 --extend-minutes N 时保留 started_ts 与已用耗时，
            # 只把上限 +N，使“续期 60 分钟”的语义是剩余 ≈ 60-超时分钟 而非重开一整轮。
        # 只有不带续期分钟数时，才把已到期的时间盒重开为一轮完整时间盒。
        if time_paused and ext <= 0:
            data["started_ts"] = now_epoch
            data["paused_seconds"] = 0
            data["timebox_resets"] = int(data.get("timebox_resets") or 0) + 1
        data["status"] = "RUNNING"
        data["stop_requested"] = False
        data["last_stop_seq"] = _last_stop_seq(target)
        data["stop_by"] = ""
        data["stop_at"] = ""          # v8.1.1 P5.1：resume 必须把停机时间一起清掉
        data["paused_reason"] = ""
        data["timebox_warning_sent"] = False
        data["timebox_warning"] = ""
        data["updated_at"] = now
        data["next_tick_at"] = now
        data["no_progress_rounds"] = 0
        data["last_progress_sig"] = ""
        _write(target, data)
        _append_log(target, {"ts": now, "event": "resume",
                             "prev_status": prev_status,
                             "timebox_reset": bool(time_paused and ext <= 0),
                             "extend_minutes": ext,
                             "paused_seconds": data["paused_seconds"]})
        return data
    return _guarded(target, _do)


def extend(target, minutes=60, by="user"):
    """为运行中的 campaign 追加时间盒分钟数（保持 started_ts 不变）。

    - RUNNING / WAITING_* / PAUSED_CHANNEL：上限 += minutes；max_minutes 为 0 时直接启用为 minutes。
    - PAUSED_TIME：必须先 resume --extend-minutes（走 resume 的恢复与暂停费结算）。
    - STOPPED / DONE：不允许 extend，需 resume / start --force。
    """
    _by = str(by or "user").strip().lower()
    if _by.startswith(("worker", "planner", "verifier")):
        raise ValueError("EXTEND_SCOPE_VIOLATION: 只有 Leader/user 能延长 campaign 时间盒")
    try:
        ext = int(minutes or 0)
    except Exception:
        ext = 0
    if ext <= 0 or ext > 10080:
        raise ValueError("EXTEND_INVALID: minutes 必须在 1..10080 之间")

    def _do():
        data = _read(target)
        if not data:
            raise ValueError("campaign 未启动；先 campaign start 启用时间盒")
        st = str(data.get("status") or "")
        if st == "PAUSED_TIME" or (st in ACTIVE and _timebox_exceeded(data)):
            raise ValueError("campaign 已 PAUSED_TIME（或时间盒实时到期），请用 campaign resume --by user --extend-minutes %d" % ext)
        if st in TERMINAL:
            raise ValueError("campaign 已 %s，不能 extend；请用 resume/start" % st)
        if st not in ACTIVE:
            raise ValueError("campaign 状态 %s 不允许 extend" % (st or "UNKNOWN"))
        now = _now()
        now_epoch = _epoch()
        old_max = int(data.get("max_minutes") or 0)
        data["max_minutes"] = (old_max + ext) if old_max > 0 else ext
        data["timebox_extended_minutes"] = int(data.get("timebox_extended_minutes") or 0) + ext
        if not data.get("started_ts"):
            data["started_ts"] = now_epoch
        data["updated_at"] = now
        _write(target, data)
        _append_log(target, {"ts": now, "event": "extend",
                             "minutes": ext, "max_minutes": data["max_minutes"],
                             "prev_status": st, "by": str(by or "user")})
        return data
    return _guarded(target, _do)


def wake(target):
    def _do():
        data = _read(target)
        if not data:
            raise ValueError("campaign 未启动")
        now = _now()
        data["updated_at"] = now
        data["next_tick_at"] = now
        data["wake"] = True
        data["no_progress_rounds"] = 0
        data["last_progress_sig"] = ""
        _write(target, data)
        _append_log(target, {"ts": now, "event": "wake"})
        return data
    return _guarded(target, _do)


def clear_no_progress(target):
    """v7.9.5：host 正在创建/唤醒角色时，不把“等待角色就位”算成无进展。

    只清计数器，不改 campaign 状态；真正反复 WAKE_* 且账本不变时，
    tick 仍会再次累计到 max_no_progress 并转 WAITING_HUMAN。
    """
    def _do():
        data = _read(target)
        if not data:
            return {}
        data["no_progress_rounds"] = 0
        data["last_progress_sig"] = ""
        data["updated_at"] = _now()
        _write(target, data)
        return data
    return _guarded(target, _do)


def set_wake_grace(target, seconds=120):
    """v7.9.6：角色被唤醒/正在执行时给一段宽限，避免"模型在读文档"被判死。

    只影响 no_progress 计数；宽限到期后仍无账本变化就恢复累计，
    不会把真正的死循环永久豁免。
    """
    def _do():
        data = _read(target)
        if not data:
            return {}
        data["wake_grace_until"] = _epoch() + max(30, int(seconds or 120))
        data["updated_at"] = _now()
        _write(target, data)
        return data
    return _guarded(target, _do)


def _open_intents(target):
    """兼容旧调用：open + running 全算"未收口"。

    注意：调度必须用 `_intent_facts()` 的三态，不能拿这个函数判断"可领取"，
    否则孤儿 running 会被反复唤醒（v7.9.5 实跑故障）。
    """
    facts = _intent_facts(target)
    return facts["claimable"] + facts["running"]


DEFAULT_CLAIM_TTL = 900


def _intent_facts(target):
    """v7.9.6：intent 三态事实，全框架唯一口径。

    claimable：open 且无有效租约，可被任何 Worker 领；
    running  ：running 且租约未过期，正在被人干，别再催；
    orphan   ：running 但租约已过期/从未有租约，机械可回收。
    租约字段来自 graph.claim_intent：payload.lease_ts（epoch）。
    """
    now = _epoch()
    claimable, running, orphan, exhausted, held = [], [], [], [], []
    for n in graph.load(target).values():
        if n.get("kind") != "intent":
            continue
        payload = n.get("payload") or {}
        st = str(n.get("state") or "")
        entry = {
            "id": n.get("id"),
            "state": st,
            "owner": str(n.get("owner") or ""),
            "attempts": int(payload.get("attempts") or 0),
        }
        if st == "open":
            hold = payload.get("hold") or {}
            if (isinstance(hold, dict) and hold.get("active")) or payload.get("blocked_by_scope"):
                entry["hold_reason"] = str((hold or {}).get("reason") or payload.get("blocked_by_scope") or "")
                held.append(entry)
            else:
                claimable.append(entry)
        elif st == "running":
            lease_ts = float(payload.get("lease_ts") or 0)
            owner = str(entry.get("owner") or "")
            dsh_owned = owner.lower().startswith("dsh:")
            entry["lease_until"] = str(payload.get("lease_until") or "")
            entry["lease_left"] = int(lease_ts - now) if lease_ts else None
            if payload.get("assignment_mode") == "planner":
                # Planner 单写者派单：不按租约过期判孤儿，也不自动回收；
                # 由插件 attach 超时/Worker 结束路径写入 quarantined 后显式处理。
                entry["lease_managed_by"] = "planner-assignment"
                entry["assignment_id"] = str(payload.get("assignment_id") or "")
                entry["assignment_state"] = str(payload.get("assignment_state") or "")
                running.append(entry)
            elif dsh_owned:
                # DSH Worker 默认 ttl=0，由 dsh-armament 插件生命周期管理（finish 或
                # Worker 结束自动 release）。历史数据可能残留旧版 lease_until，
                # 但绝不能把 dsh: owner 当孤儿反复 REPAIR_ORPHAN——graph.reclaim_orphans
                # 本身也会跳过 dsh:，否则 tick 会卡在无意义的回收动作上。
                entry["lease_managed_by"] = "dsh-plugin"
                live = graph.dsh_owner_live(payload, now)
                entry["lease_expired"] = not live
                if live:
                    running.append(entry)
                else:
                    orphan.append(entry)
            elif lease_ts and lease_ts > now:
                running.append(entry)
            else:
                entry["lease_expired"] = True
                orphan.append(entry)
        elif st in ("failed", "exhausted", "stopped"):
            exhausted.append(entry)
    return {"claimable": claimable, "running": running,
            "orphan": orphan, "exhausted": exhausted, "held": held}


def _claimable_intents(target):
    return _intent_facts(target)["claimable"]


def _low_yield_facts(target, threshold=4):
    """最近连续结束的 intent 都没有产出 confirmed 正结论时返回低收益信号。

    这是给 Planner 的止损闸：不能因为队列水位低于 online+2 就把 Worker
    一直灌进同质匿名 401/静态无泄露任务。只看终态 intent，running/open
    不打断连续计数；遇到 done+verdict=confirmed 就清零。
    """
    rows = []
    for n in graph.load(target).values():
        if n.get("kind") != "intent":
            continue
        st = str(n.get("state") or "")
        if st not in ("done", "blocked", "exhausted", "stopped"):
            continue
        pl = n.get("payload") or {}
        ts = str(n.get("completed_at") or n.get("updated_at") or "")
        verdict = str(pl.get("verdict") or "").lower()
        low = not (st == "done" and verdict == "confirmed")
        rows.append({"id": n.get("id"), "state": st, "verdict": verdict,
                     "ts": ts, "low": low})
    rows.sort(key=lambda r: (r.get("ts") or "", r.get("id") or ""), reverse=True)
    streak = 0
    recent = []
    for r in rows[:12]:
        if not r.get("low"):
            break
        if len(recent) < 6:
            recent.append({"id": r["id"], "state": r["state"],
                           "verdict": r["verdict"]})
        streak += 1
    return {"streak": streak, "threshold": int(threshold),
            "low_yield": streak >= int(threshold),
            "recent": recent}


def _worker_load_facts(target, ifacts):
    """R9：在线 Worker 负载水位事实（只读）。

    running + claimable 是队列深度；目标水位 = 在线 Worker 数 + 2。
    只有存在有效 role receipt 的 Worker 才计入在线；running intent 的 owner
    与 Worker 槽位名（Worker-1）或 agent 名（worker-1-830）任一匹配即视为忙。
    R10：附带 low_yield 低收益止损事实；连续 4 个终态 intent 均无 confirmed
    产出时，调度不再机械按水位催 Planner 补单。
    """
    active = []
    try:
        import roles_runtime
        plan = roles_runtime.load_plan(target) or {}
        recs = roles_runtime.load_receipts(target).get("receipts") or {}
        now = _epoch()
        for slot in roles_runtime.worker_slots(plan):
            rec = recs.get(slot)
            if isinstance(rec, dict) and int(rec.get("expires_at") or 0) > now:
                active.append({"role": slot, "agent": str(rec.get("agent") or "")})
    except Exception:
        active = []
    owners = set()
    for entry in (ifacts.get("running") or []):
        owner = str(entry.get("owner") or "").strip().lower()
        if owner:
            owners.add(owner)
    idle = []
    for w in active:
        keys = {str(w.get("role") or "").lower(),
                str(w.get("agent") or "").lower()}
        keys.discard("")
        if not (keys & owners):
            idle.append(w["role"])
    claimable_n = len(ifacts.get("claimable") or [])
    running_n = len(ifacts.get("running") or [])
    active_n = len(active)
    idle_n = len(idle)
    queue_n = claimable_n + running_n
    all_busy = bool(active_n and idle_n == 0)
    # 只有存在空闲 Worker，或队列深度连在线 Worker 都覆盖不了（有人马上会饿死）时，
    # 才需要催 Planner 补单；全部 Worker 忙且队列有>=在线数的缓冲时不要空转打扰 Planner。
    needs_refill = bool(active_n and queue_n < active_n + 2
                        and (idle_n > 0 or queue_n < active_n))
    low = _low_yield_facts(target)
    return {
        "active": active_n,
        "busy": active_n - idle_n,
        "idle": idle_n,
        "idle_workers": idle,
        "running": running_n,
        "claimable": claimable_n,
        "queue_depth": queue_n,
        "watermark": active_n + 2 if active_n else 0,
        "below_watermark": bool(active_n and queue_n < active_n + 2),
        "all_busy": all_busy,
        "needs_refill": needs_refill,
        "low_yield": bool(low.get("low_yield")),
        "low_yield_streak": int(low.get("streak") or 0),
        "low_yield_threshold": int(low.get("threshold") or 4),
        "low_yield_recent": low.get("recent") or [],
    }


def _unverified(target):
    """待 Verifier 独立复核的 finding。

    v8.4.2 P0-07：不只盯 confirmed；Worker 记的 open_proof_gap 落图是
    state=pending，且从未被复核（无 verification.result）同样需要按需拉起
    Verifier 复核/补证；已复核过（inconclusive）的不再重复催。
    """
    out = []
    for n in graph.load(target).values():
        if n.get("kind") != "find":
            continue
        st = str(n.get("state") or "")
        vres = str(((n.get("verification") or {}).get("result")) or "")
        if st == "confirmed" and vres != "confirm":
            out.append(n.get("id"))
        elif st == "pending" and not vres:
            out.append(n.get("id"))
    return out


def _open_proof_gaps(target):
    """仍然证据不足/open_proof_gap 的 finding 数量（供 Dashboard/报告口径）。"""
    cnt = 0
    for n in graph.load(target).values():
        if n.get("kind") != "find":
            continue
        pl = n.get("payload") or {}
        st = str(n.get("state") or "")
        vres = str(((n.get("verification") or {}).get("result")) or "")
        if (st == "pending" or str(pl.get("status") or "") == "open_proof_gap"
                or vres == "inconclusive"):
            cnt += 1
    return cnt


def _progress_sig(target, can, pending, open_intents, unverified):
    """只看账本是否真的变了：intent/find/goal/directive/收口裁决。

    这是“连续无进展”的唯一依据，不靠 LLM 自述。
    """
    nodes = []
    for n in graph.load(target).values():
        if n.get("kind") not in ("intent", "find"):
            continue
        nodes.append([n.get("id"), n.get("kind"), n.get("state"),
                      str((n.get("payload") or {}).get("dedupe_key") or "")])
    gs = [[g.get("id"), g.get("status")]
          for g in (goals.load(target).get("goals") or [])]
    raw = json.dumps({
        "nodes": sorted(nodes, key=lambda x: str(x[0])),
        "goals": sorted(gs, key=lambda x: str(x[0])),
        "pending": sorted(str(d.get("ref") or "") for d in pending),
        "open_intents": len(open_intents),
        "unverified": sorted(str(x) for x in unverified),
        "can_close": bool(can.get("close")),
        "hard": int(can.get("hard_total") or 0),
    }, ensure_ascii=False, sort_keys=True)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def _goals_terminal(target):
    gs = goals.load(target).get("goals") or []
    if not gs:
        return False, ["no goals"]
    bad = []
    for g in gs:
        st = g.get("status")
        if st == "met":
            continue
        if st == "abandoned":
            continue
        bad.append("%s=%s" % (g.get("id"), st or "?"))
    return (not bad), bad


def _pending_directives(target, only_role=None):
    """未 ack 的 directive，带收件人与年龄。

    v7.9.6：不再把所有 directive 都算成"等 Planner"。ack 归属由
    msg.ack_owner() 唯一决定；只有发给 Planner 的才允许阻塞规划流水线。
    """
    import msg
    rows = msg.rows(target)
    directives = {}
    acks = set()
    for row in rows:
        if row.get("kind") == "directive" and row.get("ref"):
            directives[str(row["ref"])] = row
        if row.get("kind") == "ack" and row.get("ref"):
            acks.add(str(row["ref"]))
    out = []
    now = _epoch()
    for k, d in directives.items():
        if k in acks:
            continue
        owner = msg.ack_owner(d)
        age = 0
        try:
            age = int(now - float(d.get("ts") or now))
        except Exception:
            age = 0
        out.append({
            "ref": k,
            "to": str(d.get("to") or ""),
            "ack_owner": owner,
            "kind": str(d.get("kind") or "directive"),
            "age": max(0, age),
            "text": str(d.get("text") or "")[:200],
            "from": str(d.get("from") or ""),
        })
    if only_role:
        out = [x for x in out if x["ack_owner"] == only_role]
    return out


def _budget_paused(target):
    """DEPRECATED（2026-12-16）：整个渗透测试没有总请求预算，不再因预算暂停。

    预算是每个 intent 的配额，由 Planner 动态追加/暂停单个意图；campaign 层
    只受用户停止、时间窗、目标达成或通道健康影响。
    """
    return False, ""


def _active_elapsed_seconds(data, now=None):
    """时间盒已消耗秒数：active 时间，不含历史暂停与当前暂停期。"""
    now_e = float(now if now is not None else _epoch())
    try:
        started = float((data or {}).get("started_ts") or 0)
    except Exception:
        started = 0.0
    if started <= 0:
        return 0.0
    try:
        paused = float((data or {}).get("paused_seconds") or 0)
    except Exception:
        paused = 0.0
    try:
        paused_at = float((data or {}).get("paused_at") or 0)
    except Exception:
        paused_at = 0.0
    status = str((data or {}).get("status") or "")
    current_pause = max(0.0, now_e - paused_at) if (paused_at > 0 and status.startswith("PAUSED")) else 0.0
    return max(0.0, now_e - started - paused - current_pause)


def _timebox_warning_threshold(max_minutes):
    try:
        max_min = int(max_minutes or 0)
    except Exception:
        max_min = 0
    if max_min <= 0:
        return 0
    try:
        env_sec = int(os.environ.get("APF_CAMPAIGN_TIMEBOX_WARN_SEC") or 0)
    except Exception:
        env_sec = 0
    if env_sec > 0:
        return env_sec
    # 默认提前量：时间盒的 15%，限制在 60s ~ 600s 之间（120 分钟盒 → 提前 10 分钟）。
    return min(600, max(60, int(max_min * 60 * 0.15)))


def _timebox_warning(data, now=None):
    """时间盒临近到期时给 Planner/User 的提前告警；到期拦截仍由 _time_paused 硬闸负责。"""
    if not isinstance(data, dict):
        return None
    try:
        max_min = int(data.get("max_minutes") or 0)
    except Exception:
        max_min = 0
    if max_min <= 0:
        return None
    elapsed = _active_elapsed_seconds(data, now=now)
    remaining = int(max_min * 60 - elapsed)
    if remaining <= 0:
        return None
    threshold = _timebox_warning_threshold(max_min)
    if threshold <= 0 or remaining > threshold:
        return None
    return {
        "code": "CAMPAIGN_TIMEBOX_SOON",
        "remaining_seconds": remaining,
        "remaining_minutes": round(remaining / 60.0, 2),
        "threshold_seconds": threshold,
        "max_minutes": max_min,
        "reason": ("时间盒剩余约 %.1f 分钟（%d 秒）即将到期；到期后 campaign 将进入 PAUSED_TIME "
                   "并阻断全部目标请求，请提前收尾或由 Leader/user 执行 campaign resume 重开/延长时间盒"
                   % (remaining / 60.0, remaining)),
    }


def _timebox_exceeded(data):
    """时间盒是否已到期（按 started_ts + 活跃耗时实时计算，不依赖 tick 写状态）。"""
    if not isinstance(data, dict):
        return False
    try:
        max_minutes = int(data.get("max_minutes") or 0)
    except Exception:
        max_minutes = 0
    if max_minutes <= 0:
        return False
    return _active_elapsed_seconds(data) > max_minutes * 60


def _time_paused(data):
    if not data.get("max_minutes"):
        return False, ""
    if _timebox_exceeded(data):
        elapsed = _active_elapsed_seconds(data)
        return True, ("超过时间窗：%s 分钟（已用 %.1f 分钟，暂停不计时）"
                      % (data["max_minutes"], elapsed / 60.0))
    return False, ""


def _can_summary(can):
    can = can or {}
    return {
        "close": bool(can.get("close")),
        "verdict": can.get("verdict") or ("CAN_CLOSE" if can.get("close") else "KEEP_GOING"),
        "hard_total": int(can.get("hard_total") or 0),
        "soft_total": int(can.get("soft_total") or 0),
        "hard_reasons": list(can.get("hard_reasons") or []),
    }


def _result(data, actions, extra=None):
    out = {
        "schema": "campaign-tick/v1",
        "ok": True,
        "run_id": data.get("run_id", ""),
        "status": data.get("status", ""),
        "tick": data.get("tick", 0),
        "actions": actions,
        "next_tick_at": data.get("next_tick_at", ""),
        "open_intents": extra.get("open_intents", 0) if extra else 0,
        "pending_directives": extra.get("pending_directives", 0) if extra else 0,
        "unverified": extra.get("unverified", 0) if extra else 0,
        "no_progress_rounds": data.get("no_progress_rounds", 0),
        "can_close": _can_summary(extra.get("can_close")) if extra and extra.get("can_close") else None,
    }
    if extra:
        for k, v in extra.items():
            if k not in out:
                out[k] = v
    if isinstance(out.get("facts"), dict):
        out["facts"]["terminal"] = str(data.get("status") or "RUNNING")
    return out


def _build_facts(target, data, can, pending, ifacts, unverified, bad_goals):
    """v7.9.6：tick 只产事实，不做决定。

    host_mode 是唯一决策器；其它角色和文档只读这些事实。
    字段只增不改，旧字段继续保留一版兼容。
    """
    planner_blocking = [d for d in pending if d.get("ack_owner") == "Planner"]
    others = [d for d in pending if d.get("ack_owner") != "Planner"]
    try:
        auto_goals = body_api.auto_closable_goals(target)
    except Exception:
        auto_goals = []
    hard_gaps = []
    for b in can.get("hard_blockers") or []:
        if b.get("kind") == "gap":
            hard_gaps.append({"id": b.get("id"), "reason": b.get("reason") or "",
                              "scope": "global"})
    return {
        "terminal": data.get("status") if data.get("status") in TERMINAL else "RUNNING",
        "intents": {
            "claimable": ifacts["claimable"],
            "running": ifacts["running"],
            "orphan": ifacts["orphan"],
            "exhausted": ifacts["exhausted"],
            "held": ifacts.get("held") or [],
        },
        "directives": {
            "unacked": pending,
            "planner_blocking": planner_blocking,
            "others": others,
        },
        "findings": {"unverified": unverified,
                      "open_proof_gap": _open_proof_gaps(target)},
        "goals": {
            "open": [g.get("id") for g in (goals.load(target).get("goals") or [])
                     if g.get("status") == "open"],
            "auto_closable": auto_goals,
            "terminal_missing": bad_goals,
        },
        "gaps": {"hard": hard_gaps},
        "progress": {
            "rounds": int(data.get("no_progress_rounds") or 0),
            "max": int(data.get("max_no_progress") or 6),
            "next_tick_at": data.get("next_tick_at") or "",
        },
        "can_close": _can_summary(can),
    }


def tick(target, respect_next=False):
    def _do():
        data = _read(target)
        if not data:
            raise ValueError("campaign 未启动，先 campaign start")
        if data.get("status") in TERMINAL:
            return _result(data, [], {"status": data.get("status")})

        now = _now()
        data["tick"] = int(data.get("tick") or 0) + 1
        data["last_tick_at"] = now
        data["updated_at"] = now
        data["wake"] = False

        # 1) stop 最高优先：用户消息或 stop flag
        import msg
        rows = msg.rows(target)
        last_stop = int(data.get("last_stop_seq") or 0)
        # P0-20261207：只有 Leader/user 的 stop 才是全局停机。
        # Worker 的 BUDGET/WATCHDOG 告警曾经被写成 kind=stop，导致干活的人
        # 一报“本单受阻”，整轮 campaign 在下一个 tick 被掐断。
        stop_rows = [r for r in rows
                     if r.get("kind") == "stop"
                     and str(r.get("from") or "") in ("Leader", "leader", "user", "human")
                     and int(r.get("seq") or 0) > last_stop]
        if data.get("stop_requested") or stop_rows:
            data["status"] = "STOPPED"
            if stop_rows:
                data["last_stop_seq"] = int(stop_rows[-1].get("seq") or last_stop)
            data["stop_by"] = data.get("stop_by") or (stop_rows[-1].get("from") if stop_rows else "user")
            data["stop_at"] = now
            data["next_tick_at"] = ""
            _write(target, data)
            _append_log(target, {"ts": now, "event": "tick", "status": "STOPPED",
                                 "actions": []})
            return _result(data, [], {"status": "STOPPED"})

        # 2) 只读状态（事实采集，不做决定）
        can = body_api.can_close(target)
        terminal, bad_goals = _goals_terminal(target)
        pending = _pending_directives(target)
        ifacts = _intent_facts(target)
        open_intents = ifacts["claimable"] + ifacts["running"] + ifacts["orphan"]
        unverified = _unverified(target)
        budget_stop, budget_reason = _budget_paused(target)
        time_stop, time_reason = _time_paused(data)
        time_warn = _timebox_warning(data, now=time.time())
        time_warn_action = None
        if time_warn and not data.get("timebox_warning_sent"):
            data["timebox_warning_sent"] = True
            data["timebox_warning"] = time_warn
            time_warn_action = {"type": "TIMEBOX_WARNING", "reason": time_warn["reason"],
                                "remaining_seconds": time_warn["remaining_seconds"],
                                "code": time_warn["code"]}
        # v8.1.2 P0-5：通道质量是独立停止条件——目标全挂时继续烧预算毫无意义。
        channel_stop, channel_reason = False, ""
        try:
            bh = ledger.channel_health_by_host(target)
            by_host = bh.get("hosts") or {}
            grace_until = float(data.get("channel_grace_until") or 0)
            in_channel_grace = grace_until > time.time()
            paused = set() if in_channel_grace else set(
                _norm_host(x) for x in (data.get("channel_paused_hosts") or []) if _norm_host(x))
            for h, hs in by_host.items():
                ok_streak = int(hs.get("ok_streak") or 0)
                if in_channel_grace:
                    hs = dict(hs)
                    hs["paused"] = False
                    by_host[h] = hs
                    paused.discard(h)
                elif hs.get("paused") and ok_streak < 2:
                    paused.add(h)
                elif not hs.get("paused") or ok_streak >= 2:
                    paused.discard(h)
            # 同步只保留仍在健康统计里出现过的 host（避免历史遗留脏 host 永久暂停）
            paused &= set(by_host.keys()) if by_host else paused
            data["channel_paused_hosts"] = sorted(paused)
            data["channel_health"] = {
                h: {k: hs.get(k) for k in ("n", "unreachable", "ratio", "ok_streak", "paused")}
                for h, hs in by_host.items()}
            scope_hosts = _scope_hosts(target)
            candidates = scope_hosts or set(by_host.keys())
            all_paused = bool(paused and candidates and all(h in paused for h in candidates))
            if all_paused:
                channel_stop = True
                bad_parts = []
                for h in sorted(paused):
                    hs = by_host.get(h) or {}
                    bad_parts.append("%s %d/%d" % (h, hs.get("unreachable", 0), hs.get("n", 0)))
                tdir = str(Path(target_paths.target_dir(target)).resolve())
                channel_reason = ("通道不可达：全部目标 host 均被暂停（%s）。确认目标/代理恢复后，"
                                  "由 Leader/user 执行 `body.py --target \"%s\" campaign resume --by Leader` "
                                  "重新放行，再由 mproxy 真实流量校验" % ("，".join(bad_parts), tdir))
            elif paused:
                data["channel_paused_reason"] = (
                    "部分 host 通道异常，仅暂停：%s；其余 host 可继续" % ", ".join(sorted(paused)))
            else:
                data["channel_paused_reason"] = ""
        except Exception:
            data["channel_paused_hosts"] = list(data.get("channel_paused_hosts") or [])
        prev_next = str(data.get("next_tick_at") or "")
        due = True if not respect_next else ((not prev_next) or (now >= prev_next))

        data["last_can_close"] = {
            "close": bool(can.get("close")),
            "verdict": "CAN_CLOSE" if can.get("close") else "KEEP_GOING",
            "hard_blockers": len(can.get("hard_blockers") or []),
            "soft_hints": len(can.get("soft_hints") or []),
        }
        # v7.9.6：只有到 next_tick_at 才算一轮；子代理在思考不算“无进展”。
        # 正在跑的 intent、刚被唤醒的角色，都给宽限；宽限到期仍无变化才累计。
        sig = _progress_sig(target, can, pending, open_intents, unverified)
        grace_until = float(data.get("wake_grace_until") or 0)
        if data.get("last_progress_sig") == sig:
            if due and not ifacts["running"] and _epoch() >= grace_until:
                data["no_progress_rounds"] = int(data.get("no_progress_rounds") or 0) + 1
        else:
            data["no_progress_rounds"] = 0
            data["last_progress_sig"] = sig
            data["wake_grace_until"] = 0
        facts = _build_facts(target, data, can, pending, ifacts,
                             unverified, bad_goals)
        worker_facts = _worker_load_facts(target, ifacts)
        facts["workers"] = worker_facts
        facts["channel_paused_hosts"] = list(data.get("channel_paused_hosts") or [])
        facts["channel_paused_reason"] = str(data.get("channel_paused_reason") or "")

        def _emit(status, actions, extra=None):
            prev_st = str(data.get("status") or "")
            if time_warn_action:
                actions = list(actions or []) + [time_warn_action]
            if prev_st.startswith("PAUSED") and float(data.get("paused_at") or 0) > 0:
                # 自动从暂停态恢复时，结算暂停时长并清 paused_at，避免时间盒被暂停时间吃掉。
                data["paused_seconds"] = round(
                    float(data.get("paused_seconds") or 0)
                    + max(0.0, float(_epoch()) - float(data.get("paused_at") or 0)), 3)
                data["paused_at"] = 0
            data["status"] = status
            data["last_tick_actions"] = actions
            data["next_tick_at"] = _next_at(data)
            _write(target, data)
            _append_log(target, {"ts": now, "event": "tick",
                                 "status": status, "actions": actions})
            payload = {"open_intents": len(open_intents),
                       "claimable": len(ifacts["claimable"]),
                       "running": len(ifacts["running"]),
                       "orphan": len(ifacts["orphan"]),
                       "pending_directives": len(pending),
                       "unverified": len(unverified),
                       "can_close": can, "facts": facts}
            if time_warn:
                payload["timebox_warning"] = time_warn
            payload.update(extra or {})
            return _result(data, actions, payload)

        # 3) 终态：目标达成 + can-close，且没有仍在跑/待领取的 intent。
        # 否则会出现"账本说 DONE、Worker 还在发包"的假收口。
        in_flight = (ifacts["claimable"] + ifacts["running"] + ifacts["orphan"])
        if terminal and can.get("close") and not in_flight and not ifacts.get("held"):
            data["status"] = "DONE"
            data["next_tick_at"] = ""
            _write(target, data)
            _append_log(target, {"ts": now, "event": "tick", "status": "DONE"})
            return _result(data, [{"type": "REPORT_TO_USER",
                                    "reason": "目标达成 + can-close=true"}],
                           {"open_intents": len(open_intents),
                            "pending_directives": len(pending),
                            "unverified": len(unverified), "can_close": can,
                            "facts": facts})
        if budget_stop or time_stop or channel_stop:
            if channel_stop:
                data["status"] = "PAUSED_CHANNEL"
                data["paused_reason"] = channel_reason
            elif time_stop:
                data["status"] = "PAUSED_TIME"
                data["paused_reason"] = time_reason
            else:
                data["status"] = "PAUSED_BUDGET"
                data["paused_reason"] = budget_reason
            if not float(data.get("paused_at") or 0):
                data["paused_at"] = _epoch()
            data["next_tick_at"] = ""
            _write(target, data)
            _append_log(target, {"ts": now, "event": "tick",
                                 "status": data["status"],
                                 "reason": data["paused_reason"]})
            return _result(data, [{"type": "REPORT_TO_USER",
                                    "reason": data["paused_reason"]}],
                           {"open_intents": len(open_intents),
                            "pending_directives": len(pending),
                            "unverified": len(unverified), "can_close": can,
                            "facts": facts})

        # 3.5) 机械自愈优先于业务推进：孤儿租约先回收，再谈别的。
        if ifacts["orphan"]:
            return _emit("WAITING_WORKER", [{
                "type": "REPAIR_ORPHAN",
                "reason": "%d 条 running intent 租约过期，需回收后重派"
                          % len(ifacts["orphan"]),
                "intents": ifacts["orphan"],
            }])

        # 3.6) 有 verified 证据且明确绑定 goal -> 自动关目标，不等人拍板。
        auto_goals = (facts.get("goals") or {}).get("auto_closable") or []
        if auto_goals:
            return _emit("WAITING_PLANNER", [{
                "type": "CLOSE_GOAL",
                "reason": "%d 个目标已有 verified finding，可自动闭合"
                          % len(auto_goals),
                "goals": auto_goals,
            }])

        # 4) 未复核 find 优先
        if unverified:
            return _emit("WAITING_VERIFIER", [{
                "type": "ROTATE_VERIFIER",
                "reason": "%d 条 confirmed find 未复核" % len(unverified)}])

        # 5) 只有发给 Planner 的 directive 才阻塞规划；发给 Worker 的不许卡流水线。
        planner_blocking = [d for d in pending if d.get("ack_owner") == "Planner"]
        if planner_blocking:
            return _emit("WAITING_PLANNER", [{
                "type": "ACK_DIRECTIVE",
                "reason": "%d 条 directive 等 Planner ack" % len(planner_blocking),
                "directives": planner_blocking[:10],
            }])

        # 5.5) 发给 Worker/Verifier 的 directive 不阻塞规划，但也不能永远不 ack。
        # 由 Leader 代收（msg ack 只记 ref，不要求本人），避免为了回执再唤醒 Worker。
        if pending:
            return _emit("WAITING_WORKER", [{
                "type": "ACK_DIRECTIVE",
                "reason": "%d 条 directive 待回执（不阻塞流水线）" % len(pending),
                "directives": pending[:10],
            }])

        # 5.6) 所有 in-flight 都清空但仍有 held（持守/范围裁决阻塞）→ 不再空派单，
#      明确报用户/Leader 等裁决；恢复用 `intent hold --id <id> --release`。
        if not in_flight and ifacts.get("held"):
            return _emit("WAITING_PLANNER", [{
                "type": "REPORT_TO_USER",
                "reason": "%d 条 intent 处于持守/范围阻塞，等待用户/Leader 裁决；"
                          "解除后 `intent hold --id <id> --release`"
                          % len(ifacts.get("held") or []),
                "held": ifacts.get("held") or []}])

        # 6) 连续无进展 -> 叫人；不静默结束，也不继续烧预算
        if int(data.get("no_progress_rounds") or 0) >= int(data.get("max_no_progress") or 6):
            return _emit("WAITING_HUMAN", [{
                "type": "REPORT_TO_USER",
                "reason": "连续 %d 轮账本无变化；任务未结束，等待用户/Leader 下新 directive"
                          % data["no_progress_rounds"]}])

        # 7) R9 调度水位：
        #    - 有 open intent 且有闲置 Worker -> 立刻唤醒 Worker 认领；
        #    - running + claimable 低于 在线Worker+2 -> 即使已有 intent 在跑也唤醒 Planner 补单；
        #    - 队列水位足够且只有 running -> 等 Worker；
        #    - 最后兜底唤醒 Planner。
        open_goal_rows = [
            {"id": g.get("id"), "text": g.get("text") or "",
             "metric": g.get("metric") or g.get("condition") or ""}
            for g in (goals.load(target).get("goals") or [])
            if g.get("status") == "open"
        ]
        # v8.3.3 R3（PL-6）：strategist 的 campaign-proposals.jsonl 不再只落盘。
        proposals = []
        try:
            import body_api as _body_api
            proposals = [p for p in _body_api.load_proposals(target, limit=5)
                         if p.get("kind") == "http"]
        except Exception:
            proposals = []
        claimable_n = len(ifacts["claimable"])
        running_n = len(ifacts["running"])
        idle_n = int(worker_facts.get("idle") or 0)
        active_n = int(worker_facts.get("active") or 0)
        queue_n = claimable_n + running_n
        if claimable_n and idle_n:
            return _emit("WAITING_WORKER", [{
                "type": "WAKE_WORKER",
                "reason": "%d 条 intent 待领取，%d 个空闲 Worker 可认领"
                          % (claimable_n, idle_n),
                "intent_ids": [n.get("id") for n in ifacts["claimable"]][:20],
                "idle_workers": worker_facts.get("idle_workers") or []}])
        if claimable_n and not active_n:
            return _emit("WAITING_WORKER", [{
                "type": "WAKE_WORKER",
                "reason": "%d 条 intent 待领取（暂无在线 Worker 可认领）" % claimable_n,
                "intent_ids": [n.get("id") for n in ifacts["claimable"]][:20]}])
        if claimable_n:
            # 全部在线 Worker 都在忙，队列里还有缓冲；不要 Wake Worker 打扰忙碌者，
            # 也不要为“水位未满”空转催 Planner。
            return _emit("WAITING_WORKER", [{
                "type": "WAIT_WORKER",
                "reason": ("%d 条 intent 正在执行，另有 %d 条已排入队列；在线 Worker 全部在忙，等待完成"
                           % (running_n, claimable_n)),
                "intents": ifacts["running"][:20]}])
        if active_n and queue_n < active_n + 2 and worker_facts.get("needs_refill"):
            if worker_facts.get("low_yield"):
                streak = int(worker_facts.get("low_yield_streak") or 0)
                return _emit("WAITING_PLANNER", [{
                    "type": "WAKE_PLANNER",
                    "low_yield": True,
                    "reason": ("低收益止损：最近连续 %d 条 intent 均无新增 confirmed"
                               "（ruled_out/blocked/exhausted）；禁止再派同类匿名 401/基线"
                               " 凑数单。请换全新高价值假设；若无方向，向 Leader/用户发 "
                               "[blocked_request] 阻塞清单（缺账号/验证码/授权/范围），"
                               "本轮允许不派新 intent" % streak),
                    "goals": open_goal_rows[:10],
                    "proposals": proposals[:5],
                    "proposal_count": len(proposals),
                    "workers": worker_facts}],
                    {"terminal_goals_missing": bad_goals,
                     "proposal_count": len(proposals),
                     "low_yield": True,
                     "low_yield_streak": streak})
            return _emit("WAITING_PLANNER", [{
                "type": "WAKE_PLANNER",
                "reason": ("队列水位不足且需要补位：running+claimable=%d < 在线 Worker %d + 2 = %d；"
                           "空闲 Worker %d 个（%s），必须立即补单"
                           % (queue_n, active_n, active_n + 2, idle_n,
                              ",".join(worker_facts.get("idle_workers") or []) or "无")),
                "goals": open_goal_rows[:10],
                "proposals": proposals[:5],
                "proposal_count": len(proposals),
                "workers": worker_facts}],
                {"terminal_goals_missing": bad_goals,
                 "proposal_count": len(proposals)})
        if running_n:
            reason = "%d 条 intent 正在执行" % running_n
            if active_n and queue_n < active_n + 2:
                reason += "（在线 Worker 全部在忙，队列缓冲 %d 条；不空转催 Planner）" % queue_n
            return _emit("WAITING_WORKER", [{
                "type": "WAIT_WORKER",
                "reason": reason,
                "intents": ifacts["running"][:20]}])
        return _emit("WAITING_PLANNER", [{
            "type": "WAKE_PLANNER",
            "reason": "没有可领取 intent，需要 Planner 基于 frontier/gap/lead 产下一批",
            "goals": open_goal_rows[:10],
            "proposals": proposals[:5],
            "proposal_count": len(proposals)}],
            {"terminal_goals_missing": bad_goals,
             "proposal_count": len(proposals)})
    return _guarded(target, _do)


def derive_status(target, data=None):
    """v8.3.3 R3（ST-10）：从执行事实派生应有的 campaign 状态（只读）。

    只覆盖活跃态（WAITING_*）；TERMINAL / PAUSED_* 以已落盘的状态为准。
    """
    data = data if data is not None else _read(target)
    cur = str((data or {}).get("status") or "")
    if cur in TERMINAL or cur.startswith("PAUSED"):
        return cur
    try:
        facts = _intent_facts(target)
        unverified = _unverified(target)
        pending = _pending_directives(target)
    except Exception:
        return cur
    planner_blocking = [d for d in pending if d.get("ack_owner") == "Planner"]
    if unverified:
        return "WAITING_VERIFIER"
    if planner_blocking:
        return "WAITING_PLANNER"
    if pending:
        return "WAITING_WORKER"
    if facts["claimable"] or facts["running"] or facts["orphan"]:
        return "WAITING_WORKER"
    return "WAITING_PLANNER"


def reconcile(target, write=True):
    """v8.3.3 R3（ST-10）：campaign 状态与执行事实脱钩后的重算/写入契约。

    - 只读推导 derived_status（与 tick 同口径）；
    - write=True 时把 status 落盘并记录 status_before / reconciled_at /
      execution_snapshot，且追加 reconcile 日志；
    - terminal/paused 态不被改写（尊重人工 STOP / 真实收口）。
    """
    data = _read(target)
    if not data:
        return {"schema": "campaign-reconcile/v1", "ok": False,
                "error": "campaign 未启动"}
    before = str(data.get("status") or "")
    derived = derive_status(target, data)
    facts = _intent_facts(target)
    snapshot = {
        "claimable": len(facts["claimable"]),
        "running": len(facts["running"]),
        "orphan": len(facts["orphan"]),
        "unverified": len(_unverified(target)),
        "pending_directives": len(_pending_directives(target)),
    }
    changed = derived != before
    if write:
        data["status_before"] = before
        data["status"] = derived
        data["reconciled_at"] = _now()
        data["reconcile_version"] = 1
        data["execution_snapshot"] = snapshot
        data["updated_at"] = _now()
        _write(target, data)
        if changed:
            _append_log(target, {"ts": data["reconciled_at"], "event": "reconcile",
                                 "status_before": before, "status": derived,
                                 "snapshot": snapshot})
    return {"schema": "campaign-reconcile/v1", "ok": True,
            "status_before": before, "status": derived, "changed": changed,
            "derived_status": derived, "snapshot": snapshot,
            "written": bool(write)}


def _next_at(data):
    try:
        sec = int(data.get("tick_seconds") or 30)
    except Exception:
        sec = 30
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(_epoch() + sec))


def goal_close_guard(target, status="met", goal_id=""):
    """body close-goal 的硬闸门；没有 campaign 的旧 target 直接放行。

    v7.9.6：按目标判定。关一个目标只检查它自己的残项，不再要求
    "所有 open 目标都已关"（那会让关目标与 can-close 互锁）。
    """
    data = _read(target)
    if not data:
        return {"allowed": True, "code": "NO_CAMPAIGN"}
    if data.get("status") in ACTIVE and status != "abandoned":
        gid = str(goal_id or "").strip()
        gtext = ""
        if gid:
            for g in goals.load(target).get("goals") or []:
                if str(g.get("id") or "") == gid:
                    gtext = str(g.get("text") or "")
                    break
        can = body_api.can_close(target, goal_text=gtext, goal_id=gid)
        if not can.get("close"):
            return {"allowed": False, "code": "GOAL_LOCKED",
                    "reason": "该目标仍有硬残项；先消掉或走负面结论授权",
                    "goal_id": gid, "can_close": can}
    return {"allowed": True, "code": "OK"}


def close_negative(target, goal_id, evidence, by="", reason=""):
    by = str(by or "")
    if not evidence:
        raise ValueError("close-negative 必须给 --evidence")
    goals.close(target, goal_id, status="abandoned", evidence=evidence,
                by=str(by or ""), reason=reason)
    data = _read(target)
    can = body_api.can_close(target)
    terminal, bad = _goals_terminal(target)
    if data:
        data["updated_at"] = _now()
        if terminal and can.get("close"):
            data["status"] = "DONE"
            data["next_tick_at"] = ""
        elif data.get("status") in TERMINAL:
            pass
        else:
            data["status"] = "WAITING_PLANNER"
        _write(target, data)
    return {"schema": "campaign-close-negative/v1", "ok": True,
            "goal_id": goal_id, "by": by,
            "can_close": can, "terminal": terminal,
            "missing_goals": bad}


def status(target):
    data = _read(target)
    if not data:
        return {"schema": "campaign-status/v1", "ok": False,
                "error": "campaign 未启动"}
    data = dict(data)
    raw_status = str(data.get("status") or "")
    status_valid = bool(raw_status in ACTIVE or raw_status in TERMINAL)
    data["status_valid"] = status_valid
    data["status_error"] = "" if status_valid else (
        "campaign.json 的 status=%r 不是合法状态（只允许 %s）；禁止手改状态，"
        "请用 body.py campaign resume --by user 修复为 RUNNING"
        % (raw_status or "UNKNOWN", "/".join(sorted(ACTIVE | TERMINAL))))
    try:
        g = guard(target)
        data["guard_ok"] = bool(g.get("ok"))
        data["guard_code"] = str(g.get("code") or "")
        data["guard_reason"] = str(g.get("reason") or "")
    except Exception:
        pass
    data["open_intents"] = len(_open_intents(target))
    data["unverified"] = len(_unverified(target))
    data["pending_directives"] = len(_pending_directives(target))
    data["terminal_goals_missing"] = _goals_terminal(target)[1]
    # v8.1.1 P5.2：tick/last_tick_at 与 updated_at 脱节时，host next 要能看出来。
    data["stale_seconds"] = stale_seconds(data)
    # v8.3.0：不改存储状态，只给派生状态；停摆必须一眼可见。
    try:
        tick_s = max(1, int(data.get("tick_seconds") or 30))
    except Exception:
        tick_s = 30
    data["stale"] = bool(status_valid and raw_status in STALE_WATCH
                         and data["stale_seconds"] > 3 * tick_s)
    if not status_valid:
        data["effective_status"] = "INVALID_STATE"
    elif raw_status == "PAUSED_TIME" or str(data.get("guard_code") or "") == "CAMPAIGN_PAUSED_TIME":
        # 时间盒到期优先于 STALE 展示：DSH 没有常驻 ticker，live 到期也须显示 PAUSED_TIME。
        data["effective_status"] = "PAUSED_TIME"
    else:
        data["effective_status"] = "STALE" if data["stale"] else raw_status
    data["overdue_seconds"] = _overdue_seconds(data)
    try:
        _elapsed = _active_elapsed_seconds(data)
        _max_min = int(data.get("max_minutes") or 0)
        _warn_threshold = _timebox_warning_threshold(_max_min)
        _remaining = max(0, int(_max_min * 60 - _elapsed)) if _max_min > 0 else None
        _warn = _timebox_warning(data)
        data["timebox"] = {
            "enabled": bool(_max_min > 0),
            "max_minutes": _max_min,
            "elapsed_seconds": round(_elapsed, 1),
            "elapsed_minutes": round(_elapsed / 60.0, 2),
            "paused_seconds": round(float(data.get("paused_seconds") or 0), 1),
            "paused_at": data.get("paused_at") or 0,
            "remaining_seconds": _remaining,
            "remaining_minutes": (round(_remaining / 60.0, 2) if _remaining is not None else None),
            "expired": bool(_max_min > 0 and _remaining == 0),
            "warning_threshold_seconds": _warn_threshold,
            "warning": bool(_warn),
            "warning_code": str((_warn or {}).get("code") or ""),
            "warning_message": str((_warn or {}).get("reason") or ""),
        }
    except Exception:
        pass
    # v8.3.3 R3（ST-10）：存储状态 vs 执行事实派生状态的漂移可见 + 可重算
    try:
        derived = derive_status(target, data)
        data["derived_status"] = derived
        stored = str(data.get("status") or "")
        data["status_matches"] = bool(derived == stored)
        data["execution_drift"] = bool(
            stored not in TERMINAL and not stored.startswith("PAUSED")
            and derived != stored)
        data["needs_reconcile"] = data["execution_drift"]
        data["reconciled_at"] = data.get("reconciled_at") or ""
    except Exception:
        data["derived_status"] = data.get("status") or ""
        data["status_matches"] = True
        data["execution_drift"] = False
        data["needs_reconcile"] = False
    return data


def _epoch_from_text(value):
    from datetime import datetime
    text = str(value or "").strip()
    if not text:
        return 0
    try:
        return int(datetime.fromisoformat(text).timestamp())
    except Exception:
        return 0


def _overdue_seconds(data):
    if str((data or {}).get("status") or "") in TERMINAL:
        return 0
    try:
        max_minutes = int((data or {}).get("max_minutes") or 0)
    except Exception:
        max_minutes = 0
    if max_minutes <= 0:
        return 0
    if not (data or {}).get("started_ts"):
        started = _epoch_from_text((data or {}).get("created_at"))
        if started > 0:
            # 兼容没有 started_ts 的旧 campaign，不把 created_at 暂停扣除算错。
            return max(0, int(time.time() - started - max_minutes * 60))
    elapsed = _active_elapsed_seconds(data)
    if elapsed <= 0:
        return 0
    return max(0, int(elapsed - max_minutes * 60))


def stale_seconds(data):
    """距上次 tick 的秒数；未知时返回 0（不制造假报警）。"""
    from datetime import datetime
    last = str((data or {}).get("last_tick_at") or "").strip()
    if not last:
        last = str((data or {}).get("updated_at") or "").strip()
    if not last:
        last = str((data or {}).get("created_at") or "").strip()
    if not last:
        return 0
    try:
        dt = datetime.fromisoformat(last)
    except Exception:
        return 0
    return max(0, int((datetime.now() - dt).total_seconds()))


def main(argv=None):
    ap = argparse.ArgumentParser(description="campaign 持续编排状态机")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("start")
    ps.add_argument("--workers", type=int, default=3)
    ps.add_argument("--tick", type=int, default=30)
    ps.add_argument("--max-minutes", type=int, default=120)
    ps.add_argument("--max-no-progress", type=int, default=6)
    ps.add_argument("--force", action="store_true")

    sub.add_parser("tick")
    sub.add_parser("status")
    sub.add_parser("reconcile", help="v8.3.3 R3：按执行事实重算并写回 campaign 状态")
    pres = sub.add_parser("resume")
    pres.add_argument("--by", default="user")
    pres.add_argument("--extend-minutes", type=int, default=0,
                      help="续跑时追加时间盒分钟数（指定 N 时保留已用耗时、上限只加 N；"
                           "不指定则 PAUSED_TIME 重开一轮完整时间盒）")
    pext = sub.add_parser("extend")
    pext.add_argument("--minutes", type=int, default=60)
    pext.add_argument("--by", default="user")
    sub.add_parser("wake")

    pt = sub.add_parser("stop")
    pt.add_argument("--by", default="user")

    pn = sub.add_parser("close-negative")
    pn.add_argument("--goal", required=True)
    pn.add_argument("--evidence", action="append", required=True)
    pn.add_argument("--by", default="")
    pn.add_argument("--reason", default="")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "start":
            out = start(args.target, workers=args.workers, tick=args.tick,
                        max_minutes=args.max_minutes,
                        max_no_progress=args.max_no_progress, force=args.force)
        elif args.cmd == "tick":
            out = tick(args.target)
        elif args.cmd == "status":
            out = status(args.target)
        elif args.cmd == "reconcile":
            out = reconcile(args.target)
        elif args.cmd == "stop":
            out = stop(args.target, by=args.by)
        elif args.cmd == "resume":
            out = resume(args.target, by=args.by, extend_minutes=args.extend_minutes)
        elif args.cmd == "extend":
            out = extend(args.target, minutes=args.minutes, by=args.by)
        elif args.cmd == "wake":
            out = wake(args.target)
        elif args.cmd == "close-negative":
            out = close_negative(args.target, args.goal, args.evidence,
                                 args.by, reason=args.reason)
        else:
            return 2
    except ValueError as exc:
        print(json.dumps({"schema": "campaign-error/v1", "ok": False,
                          "error": str(exc)}, ensure_ascii=False, indent=2))
        return 2
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out.get("ok", True) else 2


if __name__ == "__main__":
    sys.exit(main())
