#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ratelimit.py —— v8.1.1 P1：host 级限速状态（跨 target 共享）。

问题（v8.1.0）：速率状态按 target 目录存，四个副本各看各的 trace，
每个都以为"上一次请求在 gap 之前"，实际 N 个进程并行 → 对同一 host 的
聚合速率 = N × 1/gap。且 Policy.check 通过到真正发包之间没有占位，两个
进程可以同时通过检查再同时发包（TOCTOU）。

本模块：
- 状态以 scheme://host:port 为键，落在 <state_home>/hosts/<sha1[:16]>.json；
- acquire() 在同一把文件锁内完成 检查 + 占坑 + 写时间戳，消除 TOCTOU；
- 只存时间戳，不存 URL/响应，无隐私内容；文件权限 0600。

state_home 解析顺序：scope.state_home > 环境变量 APF_STATE_HOME >
Windows %USERPROFILE%\\.apf / POSIX ~/.apf。

注意：限速是**单机 host 级**，不承诺跨机共享（见 docs/SCOPE_MODEL.md）。
"""
import hashlib
import json
import os
import time
from pathlib import Path
from urllib.parse import urlsplit

try:
    import ledger
    _FileLock = ledger._FileLock
except Exception:                                    # pragma: no cover
    _FileLock = None

DEFAULT_PORTS = {"http": 80, "https": 443}
STATE_SCHEMA = "ratelimit-state/v1"
WINDOW_KEEP = 300.0          # 只保留最近 5 分钟的 events，避免文件无限增长


def state_home(scope=None):
    """限速状态根目录。scope.state_home 优先，其次 APF_STATE_HOME，再次 ~/.apf。"""
    scope = scope or {}
    explicit = str(scope.get("state_home") or "").strip()
    if explicit:
        p = Path(explicit).expanduser()
        return p if p.is_absolute() else (Path.cwd() / p)
    env = str(os.environ.get("APF_STATE_HOME") or "").strip()
    if env:
        return Path(env).expanduser()
    if os.name == "nt":
        base = os.environ.get("USERPROFILE") or str(Path.home())
        return Path(base) / ".apf"
    return Path.home() / ".apf"


def host_key(url):
    """把 URL 归一成 scheme://host:port（默认端口显式化）。非法 URL 返回 ""。"""
    try:
        p = urlsplit(str(url or ""))
        scheme = (p.scheme or "").lower()
        if not scheme or not p.netloc:
            return ""
        host = (p.hostname or "").lower()
        if not host:
            return ""
        port = p.port or DEFAULT_PORTS.get(scheme) or 0
        if ":" in host:                              # IPv6 字面量
            host = "[%s]" % host
        return "%s://%s:%d" % (scheme, host, port)
    except Exception:
        return ""


def _scope_of(target, scope=None):
    """取 scope：显式入参 > target.scope > <target>/scope.json。"""
    if scope is not None:
        return scope
    s = getattr(target, "scope", None)
    if isinstance(s, dict):
        return s
    try:
        p = Path(target) / "scope.json"
        if p.exists():
            return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}


def _state_dir(target, scope=None):
    return state_home(_scope_of(target, scope)) / "hosts"


def _state_path(target, url, scope=None):
    key = host_key(url)
    if not key:
        return None, ""
    h = hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]
    return _state_dir(target, scope) / ("%s.json" % h), key


def _read_state(path, key):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return {"schema": STATE_SCHEMA, "host": key, "last_ts": 0.0, "events": []}
    if not isinstance(data, dict):
        return {"schema": STATE_SCHEMA, "host": key, "last_ts": 0.0, "events": []}
    try:
        last = float(data.get("last_ts") or 0.0)
    except Exception:
        last = 0.0
    events = []
    for e in data.get("events") or []:
        try:
            events.append(float(e))
        except Exception:
            continue
    return {"schema": STATE_SCHEMA, "host": key, "last_ts": last, "events": events}


def _write_state(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name("%s.tmp.%d" % (path.name, os.getpid()))
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def _lock_path(path):
    path = Path(path)
    return path.with_name(path.name + ".lock")


def _open_lock(path):
    lp = _lock_path(path)
    lp.parent.mkdir(parents=True, exist_ok=True)
    f = lp.open("a+b")
    try:
        f.seek(0)
    except Exception:
        pass
    return f


def _need_gap(gap, last, now):
    if not last or gap <= 0:
        return 0.0
    return max(0.0, gap - (now - last))


def _need_window(window, limit, events, now, extra=1):
    if window <= 0 or limit <= 0:
        return 0.0
    if len(events) + extra <= limit:
        return 0.0
    # 需要等最早的那批事件滑出窗口
    drop = len(events) + extra - limit
    if drop <= 0:
        return 0.0
    pivot = sorted(events)[drop - 1]
    return max(0.0, (pivot + window) - now)


def _holder(key, lane, now, reason=""):
    return {"host": key, "pid": os.getpid(), "lane": str(lane or ""),
            "ts": round(now, 3), "reason": reason[:160]}


def acquire(target, url, gap=0.0, window=0.0, limit=0, scope=None,
            wait=0.0, lane=""):
    """原子 acquire：检查 gap / 窗口后占坑。

    v8.1.2 P0-1：wait>0 时改为**排队**——gap 未满足就在锁外 sleep 到可发，
    最多等 wait 秒，而不是立刻返回 RATE。排队只在显式开启时生效
    （scope.rate_limit.queue_wait_seconds / probe send --queue / burst），
    默认仍是快速失败，避免旧调用方被无谓阻塞。

    返回 {"ok": True, "host": key, "waited": 0.0}
    或   {"ok": False, "code": "RATE", "reason": ..., "retry_after": 3.2, "host": key,
          "holder": {"pid":..., "lane":..., "ts":...}}
    """
    path, key = _state_path(target, url, scope)
    if path is None:                                 # 非 HTTP URL 不做 host 限速
        return {"ok": True, "host": "", "waited": 0.0, "skipped": True}
    gap = float(gap or 0)
    window = float(window or 0)
    limit = int(limit or 0)
    wait = max(0.0, float(wait or 0))
    t_start = time.time()
    deadline = t_start + wait
    waited = 0.0
    while True:
        now = time.time()
        f = _open_lock(path)
        lock = _FileLock(f) if _FileLock else _NullLock()
        try:
            with lock:
                data = _read_state(path, key)
                events = [e for e in data["events"] if now - e <= max(window, WINDOW_KEEP)]
                last = float(data.get("last_ts") or 0.0)
                need = max(_need_gap(gap, last, now),
                           _need_window(window, limit, events, now, 1))
                if need <= 0:
                    events.append(now)
                    holder = _holder(key, lane, now)
                    _write_state(path, {"schema": STATE_SCHEMA, "host": key,
                                        "last_ts": now, "events": events,
                                        "holder": holder,
                                        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S")})
                    return {"ok": True, "host": key, "waited": round(waited, 3),
                            "holder": holder}
                prev = data.get("holder") or {}
                if wait <= 0 or (now + need) > deadline:
                    return {"ok": False, "code": "RATE", "host": key,
                            "reason": ("host 级速率限制：距上次请求 %.2fs，要求 >= %.2fs"
                                       % (now - last, gap)) if last else
                                      ("host 级时间窗限制：%.0fs 内已达到 %d 次"
                                       % (window, limit)),
                            "retry_after": round(max(0.0, need), 3),
                            "holder": prev or _holder(key, lane, now, "unknown"),
                            "queued": round(waited, 3)}
        finally:
            f.close()
        # 锁外等待，让别人有机会占坑；醒来后重新判断。
        sleep_for = min(need, max(0.0, deadline - time.time()))
        if sleep_for <= 0:
            continue
        time.sleep(min(sleep_for, 0.25))
        waited = time.time() - t_start


def reserve_burst(target, url, n=5, window=0.0, limit=0, scope=None, lane="",
                  grant_id=""):
    """一次占 n 个坑（burst 专用）：同一锁内写入 n 条同一时刻的事件。

    只对时间窗上限做校验，**不套 min_gap**——burst 的语义就是"同一瞬间 N 发"，
    必须显式带 concurrency_grant（由 probe 侧校验），否则不许走这条路。
    """
    path, key = _state_path(target, url, scope)
    if path is None:
        return {"ok": True, "host": "", "slots": int(n), "skipped": True}
    n = max(1, int(n or 1))
    window = float(window or 0)
    limit = int(limit or 0)
    now = time.time()
    f = _open_lock(path)
    lock = _FileLock(f) if _FileLock else _NullLock()
    try:
        with lock:
            data = _read_state(path, key)
            events = [e for e in data["events"] if now - e <= max(window, WINDOW_KEEP)]
            if window > 0 and limit > 0 and len(events) + n > limit:
                need = _need_window(window, limit, events, now, n)
                return {"ok": False, "code": "RATE", "host": key,
                        "reason": "burst 超出 host 时间窗：%.0fs 内 %d 次上限，已有 %d"
                                  % (window, limit, len(events)),
                        "retry_after": round(need, 3), "slots": 0}
            events.extend([now] * n)
            holder = _holder(key, lane, now, "burst n=%d grant=%s" % (n, grant_id))
            _write_state(path, {"schema": STATE_SCHEMA, "host": key,
                                "last_ts": now, "events": events, "holder": holder,
                                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S")})
            return {"ok": True, "host": key, "slots": n, "at": now, "holder": holder}
    finally:
        f.close()


def peek(target, url, window=0.0, scope=None):
    """只读查看当前 host 状态；不写文件、不加锁。供 Policy 预检与状态展示。"""
    path, key = _state_path(target, url, scope)
    if path is None or not Path(path).exists():
        return {"host": key, "last_ts": 0.0, "events": 0, "exists": False,
                "path": str(path or "")}
    data = _read_state(path, key)
    now = time.time()
    win = float(window or 0) or WINDOW_KEEP
    events = [e for e in data["events"] if now - e <= win]
    return {"host": key, "last_ts": data["last_ts"], "events": len(events),
            "exists": True,
            "last_age": (round(now - data["last_ts"], 3) if data["last_ts"] else None),
            "holder": (data.get("holder") or {}) if isinstance(data, dict) else {},
            "path": str(path)}


class _NullLock:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def main():
    import argparse
    ap = argparse.ArgumentParser(description="host 级限速状态查看")
    ap.add_argument("--url", required=True)
    ap.add_argument("--scope", default="", help="scope.json 路径（可选，决定 state_home）")
    args = ap.parse_args()
    scope = {}
    if args.scope:
        try:
            scope = json.loads(Path(args.scope).read_text(encoding="utf-8"))
        except Exception:
            scope = {}
    print(json.dumps(peek(None, args.url, scope=scope), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())