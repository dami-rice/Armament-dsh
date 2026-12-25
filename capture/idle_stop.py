# -*- coding: utf-8 -*-
"""capture.idle_stop —— mproxy 空闲自动停止（看门狗）。

背景：mproxy（mitmdump + mitm_addon）按目标项目独立拉起，进程独立于 DSH/仪表盘存活。
为避免 armament 不再使用时 mproxy 长期残留（占端口/内存、锁住 mitm.log），
仪表盘后台线程周期调用 sweep_targets()：当某目标 mproxy 连续 idle_timeout_sec 秒
（默认 600s）没有任何活动时，调用 recorder.stop() 正常收尾；下次 armament_exec
或 capture.py ensure 会自动重新拉起（service.js / body.py 已有逻辑）。

活动信号（任一视为活跃并重置计时）：
  - armament_exec 在途（activity.json: exec_inflight > 0 且未过期）
  - 受管浏览器会话活跃（activity.json: browser_sessions > 0 且未过期）
  - inventory/proxy-logs/activity.json 的 exec_last_at / updated_at
  - flows.jsonl / url_index.jsonl / failed_index.jsonl 的 mtime
  - recorder.json 的 started_at（或文件 mtime）

环境变量：
  APF_MPROXY_IDLE_STOP_SEC   空闲超时秒数，默认 600；0/off/false/no 关闭
  APF_MPROXY_IDLE_CHECK_SEC  仪表盘看门狗检查周期秒数，默认 60（仅 server 用）
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime
from pathlib import Path

ENV_IDLE = "APF_MPROXY_IDLE_STOP_SEC"
ENV_CHECK = "APF_MPROXY_IDLE_CHECK_SEC"
DEFAULT_IDLE_SEC = 600.0
DEFAULT_CHECK_SEC = 60.0
# activity.json 里“在途 exec / 浏览器会话”计数若长时间未更新视为陈旧（进程崩溃残留），不再阻塞自动停。
INFLIGHT_STALE_SEC = 3600.0
BROWSER_STALE_SEC = 7200.0

ACTIVITY_REL = "inventory/proxy-logs/activity.json"
RECORDER_REL = "inventory/proxy-logs/recorder.json"
IDLE_LOG_REL = "inventory/proxy-logs/idle-stop.jsonl"
SIGNAL_FILES = (
    "inventory/proxy-logs/flows.jsonl",
    "inventory/proxy-logs/url_index.jsonl",
    "inventory/proxy-logs/failed_index.jsonl",
)
_OFF_WORDS = ("0", "off", "false", "no", "disabled", "none")


def _parse_sec(raw, default):
    if raw is None or str(raw).strip() == "":
        return float(default)
    s = str(raw).strip().lower()
    if s in _OFF_WORDS:
        return 0.0
    try:
        v = float(s)
    except (TypeError, ValueError):
        return float(default)
    return v if v > 0 else 0.0


def timeout_sec(raw=None):
    """空闲超时秒数；0 表示关闭空闲自动停。"""
    if raw is None:
        raw = os.environ.get(ENV_IDLE)
    return _parse_sec(raw, DEFAULT_IDLE_SEC)


def check_interval_sec(raw=None):
    """看门狗检查周期秒数（最小 1 秒）。"""
    if raw is None:
        raw = os.environ.get(ENV_CHECK)
    v = _parse_sec(raw, DEFAULT_CHECK_SEC)
    if v <= 0:
        v = DEFAULT_CHECK_SEC
    return max(1.0, v)


def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


def _mtime(path):
    try:
        return float(os.path.getmtime(path))
    except OSError:
        return 0.0


def _parse_iso(value):
    s = str(value or "").strip()
    if not s:
        return 0.0
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.strptime(s, fmt)
            if dt.tzinfo is None:
                return dt.timestamp()
            return dt.astimezone().timestamp()
        except Exception:
            continue
    return 0.0


def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def read_activity(root):
    """读取 service.js 写入的 activity.json（缺省/损坏时返回全零结构）。"""
    raw = _read_json(Path(root) / ACTIVITY_REL)
    out = {"exec_last_at": 0.0, "exec_inflight": 0, "browser_sessions": 0, "updated_at": 0.0}
    if isinstance(raw, dict):
        for key in ("exec_last_at", "updated_at"):
            try:
                v = float(raw.get(key) or 0)
                out[key] = v if v > 0 else 0.0
            except (TypeError, ValueError):
                pass
        for key in ("exec_inflight", "browser_sessions"):
            try:
                out[key] = max(0, int(raw.get(key) or 0))
            except (TypeError, ValueError):
                pass
    return out


def evaluate(root, timeout_sec=None, now=None):
    """评估单目标 mproxy 的空闲状态。

    返回 dict：running / port / timeout_sec / last_activity_at(epoch) /
    last_activity_iso / idle_sec / busy / busy_reason / due。
    due=True 表示满足空闲自动停条件（调用方执行 recorder.stop）。
    """
    root = Path(root).resolve()
    now = time.time() if now is None else float(now)
    tsec = timeout_sec if timeout_sec is not None else _parse_sec(os.environ.get(ENV_IDLE), DEFAULT_IDLE_SEC)
    try:
        rec = _read_json(root / RECORDER_REL)
    except Exception:
        rec = None
    out = {
        "target": str(root), "running": False, "port": 0, "timeout_sec": tsec,
        "last_activity_at": 0.0, "last_activity_iso": "", "idle_sec": 0.0,
        "busy": False, "busy_reason": "", "due": False,
    }
    if not isinstance(rec, dict) or str(rec.get("status") or "") != "running":
        return out
    out["running"] = True
    try:
        out["port"] = int(rec.get("port") or 0)
    except (TypeError, ValueError):
        out["port"] = 0

    activity = read_activity(root)
    updated = float(activity.get("updated_at") or 0)
    busy_reason = ""
    if int(activity.get("exec_inflight") or 0) > 0 and (updated <= 0 or now - updated <= INFLIGHT_STALE_SEC):
        busy_reason = "exec_inflight"
    elif int(activity.get("browser_sessions") or 0) > 0 and (updated <= 0 or now - updated <= BROWSER_STALE_SEC):
        busy_reason = "browser_sessions"

    candidates = [
        float(activity.get("exec_last_at") or 0),
        updated,
        _parse_iso(rec.get("started_at")),
        _mtime(root / RECORDER_REL),
    ]
    for rel in SIGNAL_FILES:
        candidates.append(_mtime(root / rel))
    last = max([c for c in candidates if c and c > 0] or [0.0])

    out["last_activity_at"] = last
    if last > 0:
        out["last_activity_iso"] = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(last))
        out["idle_sec"] = max(0.0, now - last)
    out["busy"] = bool(busy_reason)
    out["busy_reason"] = busy_reason
    out["due"] = bool((not busy_reason) and tsec > 0 and last > 0 and (now - last) >= tsec)
    return out


def _append_idle_log(root, record):
    try:
        p = Path(root) / IDLE_LOG_REL
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _default_stop(root):
    from . import recorder
    return recorder.stop(root)


def sweep_targets(paths, timeout_sec=None, now=None, stop_fn=None):
    """检查一批目标目录，对空闲超时的 mproxy 执行停止。

    stop_fn 仅用于测试注入；默认调用 capture.recorder.stop（含钩子清理）。
    """
    tsec = timeout_sec if timeout_sec is not None else _parse_sec(os.environ.get(ENV_IDLE), DEFAULT_IDLE_SEC)
    summary = {
        "ok": True, "timeout_sec": tsec, "checked": 0, "running": 0,
        "stopped": [], "busy": [], "errors": [],
    }
    if tsec <= 0:
        summary["skipped"] = "disabled"
        return summary
    seen = set()
    for raw in paths or []:
        try:
            root = Path(str(raw)).expanduser().resolve()
        except Exception:
            continue
        key = str(root).lower()
        if key in seen:
            continue
        seen.add(key)
        summary["checked"] += 1
        try:
            ev = evaluate(root, timeout_sec=tsec, now=now)
        except Exception as exc:  # noqa: BLE001
            summary["errors"].append({"target": str(root), "error": str(exc)})
            continue
        if not ev.get("running"):
            continue
        summary["running"] += 1
        if ev.get("busy"):
            summary["busy"].append({"target": str(root), "reason": ev.get("busy_reason")})
            continue
        if not ev.get("due"):
            continue
        stopper = stop_fn or _default_stop
        try:
            stopper(str(root))
            rec = {
                "stopped_at": _now_iso(),
                "target": str(root),
                "port": ev.get("port") or 0,
                "idle_sec": int(ev.get("idle_sec") or 0),
                "timeout_sec": int(tsec),
                "last_activity_at": ev.get("last_activity_iso") or "",
                "reason": "idle_timeout",
            }
            _append_idle_log(root, rec)
            summary["stopped"].append(rec)
        except Exception as exc:  # noqa: BLE001
            summary["errors"].append({"target": str(root), "error": str(exc)})
    return summary