#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dashboard.server —— APF Dashboard V3 本地 HTTP 服务（打开即全权限 + 回收站/彻底删除/改名）。

用法：
    python -m dashboard.server --target <TARGET_DIR> [--workspace <DIR>]
                               [--trash-dir <DIR>] [--port 8799] [--open]

接口：
    GET  /                           静态页面
    GET  /api/targets                可用 target 列表（项目区：状态/大小/最近活跃）
    GET  /api/snapshot?t=<path>      apf-dashboard/v1 快照
    GET  /api/stream?t=<path>        SSE 实时快照流（仅数据变化时推全量 data）
    GET  /api/storage?t=<path>       磁盘占用只读统计
    GET  /api/trash                  回收站项目列表（in_trash=true，带 origin/trashed_at）
    POST /api/project/trash          {"path": "..."} 软删除：移动项目到回收站
    POST /api/project/restore        {"path": "回收站项目路径"} 恢复到原路径
    POST /api/project/purge          {"path": "回收站项目路径"} 彻底删除单个回收站项目
    POST /api/trash/empty            清空回收站（保留 audit.jsonl）
    POST /api/project/rename         {"path": "...", "name": "..."} 修改项目显示名称
    GET  /api/health                 健康检查

安全边界：仅监听 127.0.0.1；管理接口打开即全权限（无 --allow-manage 开关）。
先软删除到回收站（shutil.move，默认 <workspace>/_trash/），恢复冲突 409 不覆盖；
彻底删除/清空仅允许回收站目录内的一层项目目录，路径白名单与越界校验始终生效；
项目改名只写 target.json 的 display_name 显示别名，不改目录名、不改逻辑 slug。
POST 请求体 ≤ 8KB；审计追加到 <trash>/audit.jsonl。
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import fastjson
import mimetypes
import os
import queue
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

_FRAMEWORK_ROOT = Path(__file__).resolve().parents[1]
if str(_FRAMEWORK_ROOT) not in sys.path:
    sys.path.insert(0, str(_FRAMEWORK_ROOT))
try:
    import runtime_env
except Exception:  # pragma: no cover - 极端裁剪环境
    runtime_env = None

try:
    from dashboard import dal
except Exception:  # 允许直接 `python dashboard/server.py` 运行
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from dashboard import dal

STATIC_DIR = Path(__file__).resolve().parent / "static"
_BUILD_LOCK = threading.Lock()  # 仅序列化项目目录级管理动作；绝不覆盖只读快照构建 / 目标列表扫描
_CACHE_LOCK = threading.Lock()  # 只保护内存缓存与代数计数，持锁时间为微秒级
_SNAP_GEN = 0
_TARGETS_GEN = 0
_CONFIG = {"target": "", "workspace": "", "trash_dir": "", "extra_roots": []}
_SHUTDOWN = threading.Event()
_SNAP_CACHE = {}
_SNAP_BUILD_LOCKS = {}
_TARGETS_BUILD_LOCK = threading.Lock()
_TARGETS_CACHE = {"at": 0.0, "items": None, "gen": -1}
_TARGETS_CACHE_TTL = 5.0


def _invalidate_caches(include_targets: bool = False):
    """写操作完成后递增快照代数并清缓存；不等待任何正在进行的快照构建。"""
    global _SNAP_GEN, _TARGETS_GEN
    with _CACHE_LOCK:
        _SNAP_GEN += 1
        _SNAP_CACHE.clear()
        if include_targets:
            _TARGETS_GEN += 1
            _TARGETS_CACHE.update({"at": 0.0, "items": None, "gen": -1})

AUTH_PROTOCOL = 1
_AUTH = {"ui_token": None, "bridge_key": None, "lease_key": None, "managed": False}
_SESSIONS = {}
_SESSIONS_LOCK = threading.Lock()
_TOKEN_FILE_PATH = ""


def _package_version():
    try:
        vf = _FRAMEWORK_ROOT / "VERSION"
        if vf.is_file():
            val = vf.read_text(encoding="utf-8").strip()
            if val:
                return val
    except Exception:
        pass
    try:
        pkg = json.loads((_FRAMEWORK_ROOT / "package.json").read_text(encoding="utf-8"))
        return str(pkg.get("version") or "0.0.0")
    except Exception:
        return "0.0.0"


def _token_file_target():
    if runtime_env is not None:
        try:
            return (Path(runtime_env.config_dir()) / "control" / "ui-token").resolve()
        except Exception:
            pass
    base = Path(os.environ.get("APF_CONFIG_DIR") or (Path.home() / ".apf"))
    return (base / "control" / "ui-token").resolve()


def _write_ui_token_file(path, token):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(str(token) + "\n", encoding="utf-8")
    try:
        if os.name != "nt":
            os.chmod(str(p), 0o600)
        else:
            import getpass
            import subprocess
            user = getpass.getuser()
            subprocess.run(
                ["icacls", str(p), "/inheritance:r", "/grant:r", "%s:F" % user],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    except Exception:
        pass


def configure_auth(bundle=None):
    """配置双层控制面密钥：有握手 bundle → managed=True；无握手 → 独立模式 managed=False。"""
    global _TOKEN_FILE_PATH
    with _SESSIONS_LOCK:
        _SESSIONS.clear()
    if isinstance(bundle, dict) and bundle.get("ui_token") and bundle.get("bridge_key"):
        lease_key = str(bundle.get("lease_key") or "")
        _AUTH.update({
            "ui_token": str(bundle["ui_token"]),
            "bridge_key": str(bundle["bridge_key"]),
            "lease_key": lease_key,
            "managed": True,
        })
        _TOKEN_FILE_PATH = str(_token_file_target())
    else:
        ui_token = secrets.token_urlsafe(32)
        _AUTH.update({
            "ui_token": ui_token,
            "bridge_key": secrets.token_urlsafe(32),
            "lease_key": secrets.token_hex(32),
            "managed": False,
        })
        tf = _token_file_target()
        _TOKEN_FILE_PATH = str(tf)
        try:
            _write_ui_token_file(tf, ui_token)
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write("[apf-dashboard] ui-token 文件写入失败：%s\n" % exc)
    lease_key = _AUTH.get("lease_key") or ""
    if lease_key:
        try:
            import graph as _graph_mod
            if callable(getattr(_graph_mod, "set_lease_key", None)):
                _graph_mod.set_lease_key(lease_key)
        except Exception:
            pass
    return dict(_AUTH)


def _read_stdin_handshake(timeout=5.0):
    q = queue.Queue(maxsize=1)

    def _reader():
        try:
            line = sys.stdin.readline() if sys.stdin is not None else ""
            q.put(line or None)
        except Exception:
            try:
                q.put(None)
            except Exception:
                pass

    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    try:
        line = q.get(timeout=timeout)
    except Exception:
        return None
    if not line:
        return None
    try:
        obj = json.loads(str(line).strip())
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _safe_eq(a, b):
    sa = str(a or "")
    sb = str(b or "")
    if not sa or not sb:
        return False
    return hmac.compare_digest(sa.encode("utf-8"), sb.encode("utf-8"))

_TRASH_META_NAME = ".trash-meta.json"
_TRASH_AUDIT_NAME = "audit.jsonl"
_MANAGE_BY = "dashboard-user"
_BODY_LIMIT = 8192
_PROJECT_NAME_MAX = 80


def _is_within_path(child, parent) -> bool:
    try:
        c = Path(child).resolve()
        p = Path(parent).resolve()
        return c == p or p in c.parents
    except Exception:
        return False


def _effective_workspace():
    """管理/回收站使用的 workspace：显式 --workspace；未传时退回 target 父目录。"""
    raw = str(_CONFIG.get("workspace") or "").strip()
    if raw:
        try:
            return Path(raw).resolve()
        except Exception:
            return Path(raw)
    raw_target = str(_CONFIG.get("target") or "").strip()
    if raw_target:
        try:
            return Path(raw_target).resolve().parent
        except Exception:
            return Path(raw_target).parent
    return None


def _get_trash_dir():
    raw = str(_CONFIG.get("trash_dir") or "").strip()
    if raw:
        try:
            return Path(raw).resolve()
        except Exception:
            return Path(raw)
    ws = _effective_workspace()
    if ws is None:
        return None
    return (ws / "_trash").resolve()


def _stop_project_capture(src: Path):
    """软删除项目前，先停止该项目仍在运行的 mproxy 录制器以释放文件锁。"""
    rec = src / "inventory" / "proxy-logs" / "recorder.json"
    if not rec.is_file():
        return {"ok": True, "skipped": "no_recorder"}
    try:
        from capture import autostart as _capture_autostart
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": "capture_unavailable: %s" % exc}
    try:
        result = _capture_autostart.stop(str(src))
        return result if isinstance(result, dict) else {"ok": True}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}


def _idle_capture_candidate_paths():
    """收集可能仍有 mproxy 在跑的目标目录：当前 target + 目标清单。"""
    paths = []
    seen = set()

    def _add(raw):
        try:
            s = str(raw or "").strip()
            if not s:
                return
            rp = Path(s).expanduser().resolve()
            key = str(rp).lower() if os.name == "nt" else str(rp)
            if key in seen:
                return
            seen.add(key)
            paths.append(rp)
        except Exception:
            return

    if _CONFIG.get("target"):
        _add(_CONFIG.get("target"))
    try:
        for item in (_list_targets(include_stats=False) or []):
            _add(item.get("path") if isinstance(item, dict) else item)
    except Exception:
        pass
    return paths


def _mproxy_idle_sweep_once(now=None, stop_fn=None):
    """执行一次 mproxy 空闲自动停扫描（供看门狗线程与单测调用）。"""
    try:
        from capture import idle_stop as _idle_stop
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": "idle_stop_unavailable: %s" % exc}
    if _idle_stop.timeout_sec() <= 0:
        return {"ok": True, "skipped": "disabled", "timeout_sec": 0}
    return _idle_stop.sweep_targets(_idle_capture_candidate_paths(), now=now, stop_fn=stop_fn)


def _mproxy_idle_watchdog_loop():
    """后台看门狗：周期性把空闲超时的 mproxy 停掉，避免 armament 不用时进程长期残留。"""
    try:
        from capture import idle_stop as _idle_stop
    except Exception:
        return
    interval = _idle_stop.check_interval_sec()
    while not _SHUTDOWN.is_set():
        if _SHUTDOWN.wait(interval):
            break
        try:
            res = _mproxy_idle_sweep_once()
            if res.get("stopped"):
                for item in res["stopped"]:
                    try:
                        sys.stderr.write("[apf-dashboard] mproxy 空闲自动停止：%s (port=%s, idle=%ss)\n" % (
                            item.get("target"), item.get("port"), item.get("idle_sec")))
                    except Exception:
                        pass
        except Exception as exc:  # noqa: BLE001
            try:
                sys.stderr.write("[apf-dashboard] mproxy 空闲看门狗异常：%s\n" % exc)
            except Exception:
                pass


def _stop_all_project_captures():
    """仪表盘退出时尽力停掉仍运行的 mproxy（正常关闭路径；Windows 强杀路径由插件 dispose 兜底）。"""
    results = []
    for p in _idle_capture_candidate_paths():
        try:
            rec = p / "inventory" / "proxy-logs" / "recorder.json"
            if rec.is_file():
                results.append({"target": str(p), "result": _stop_project_capture(p)})
        except Exception as exc:  # noqa: BLE001
            results.append({"target": str(p), "error": str(exc)})
    return results


def _project_roots():
    """允许的项目根目录：workspace + projects.json roots (+ 内存 extra_roots)。"""
    roots = []
    seen = set()

    def add(p):
        try:
            rp = Path(p).expanduser().resolve()
        except Exception:
            return
        key = str(rp).lower()
        if key in seen:
            return
        seen.add(key)
        roots.append(rp)

    ws = _effective_workspace()
    if ws is not None:
        add(ws)
        for r in dal.load_projects_manifest(ws):
            add(r)
    raw_extra = _CONFIG.get("extra_roots") or []
    if isinstance(raw_extra, str):
        raw_extra = [raw_extra]
    for r in raw_extra:
        if str(r or "").strip():
            add(r)
    return roots


def _list_targets(include_stats: bool = True):
    td = _get_trash_dir()
    return dal.list_targets(
        _CONFIG.get("workspace") or None,
        current=_CONFIG.get("target") or None,
        extra_roots=_CONFIG.get("extra_roots") or None,
        include_stats=include_stats,
        trash_dir=str(td) if td else None,
    )


def _safe_trash_name(name: str) -> str:
    text = str(name or "").strip()
    for ch in '<>:"/\\|?*':
        text = text.replace(ch, "_")
    text = "".join(ch for ch in text if ord(ch) >= 32 and ch not in "\r\n\t")
    text = text.strip(" .")
    if not text:
        text = "project"
    return text[:60]


def _unique_path(base: Path) -> Path:
    cand = base
    idx = 2
    while cand.exists():
        cand = base.parent / ("%s_%d" % (base.name, idx))
        idx += 1
    return cand


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _append_audit(trash_dir: Path, record: dict):
    trash_dir.mkdir(parents=True, exist_ok=True)
    audit_path = trash_dir / _TRASH_AUDIT_NAME
    with open(audit_path, "a", encoding="utf-8") as fh:
        fh.write(fastjson.dumps(record, ensure_ascii=False) + "\n")


def _remove_tree_force(path: Path):
    """删除回收站内目录；Windows 去只读属性后重试。"""
    def _onexc(func, target, exc):
        try:
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            func(target)
        except Exception:
            raise exc

    def _onerror(func, target, exc_info):
        try:
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            func(target)
        except Exception:
            raise exc_info[1]

    if sys.version_info >= (3, 12):
        shutil.rmtree(str(path), onexc=_onexc)
    else:
        shutil.rmtree(str(path), onerror=_onerror)


def _read_target_manifest(project_dir: Path) -> dict:
    try:
        data = json.loads((project_dir / "target.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _project_display_name(project_dir: Path, manifest: dict | None = None) -> str:
    man = manifest if isinstance(manifest, dict) else _read_target_manifest(project_dir)
    return str(man.get("display_name") or man.get("name") or project_dir.name).strip() or project_dir.name


def _get_snapshot(target: str, max_age: float = 2.0) -> dict:
    """同一 target 的 SSE/轮询共享短时缓存；只按 target 串行构建，不占用全局 _BUILD_LOCK。

    /api/targets 慢扫描或项目移动期间，读快照与 /api/dsh/* 写回不再互相阻塞。
    写操作通过 _invalidate_caches() 递增代数；构建期间发生过写入的结果不写回缓存。
    """
    now = time.monotonic()
    with _CACHE_LOCK:
        gen = _SNAP_GEN
        entry = _SNAP_CACHE.get(target)
        if entry and entry.get("gen") == gen and (now - entry["ts"]) < max_age:
            return entry["snap"]
        build_lock = _SNAP_BUILD_LOCKS.get(target)
        if build_lock is None:
            build_lock = threading.Lock()
            _SNAP_BUILD_LOCKS[target] = build_lock
    with build_lock:
        now = time.monotonic()
        with _CACHE_LOCK:
            gen = _SNAP_GEN
            entry = _SNAP_CACHE.get(target)
            if entry and entry.get("gen") == gen and (now - entry["ts"]) < max_age:
                return entry["snap"]
        snap = dal.build_snapshot(target)
        try:
            from dashboard import v2 as dal_v2
            snap = dal_v2.build_v2(target, snap)
        except Exception:
            # 适配层失败时退回 v1，保证快照接口可用
            pass
        with _CACHE_LOCK:
            if _SNAP_GEN == gen:
                _SNAP_CACHE[target] = {"ts": time.monotonic(), "gen": gen, "snap": snap}
        return snap


def _get_targets_cached(max_age: float = _TARGETS_CACHE_TTL):
    """项目卡片列表短时缓存：避免前端轮询/工具调用每次都全量扫目录大小与账本。"""
    now = time.monotonic()
    with _CACHE_LOCK:
        gen = _TARGETS_GEN
        entry = _TARGETS_CACHE
        if entry.get("items") is not None and entry.get("gen") == gen and (now - float(entry.get("at") or 0.0)) < max_age:
            return entry["items"]
    with _TARGETS_BUILD_LOCK:
        now = time.monotonic()
        with _CACHE_LOCK:
            gen = _TARGETS_GEN
            entry = _TARGETS_CACHE
            if entry.get("items") is not None and entry.get("gen") == gen and (now - float(entry.get("at") or 0.0)) < max_age:
                return entry["items"]
        items = _list_targets(include_stats=True)
        with _CACHE_LOCK:
            if _TARGETS_GEN == gen:
                _TARGETS_CACHE.update({"at": time.monotonic(), "items": items, "gen": gen})
        return items


_FP_DROP_KEYS = {
    "generated_at",
    "heartbeat_age_sec",
    "stale_seconds",
    "wait_seconds",
    "expires_in_sec",
    "lease_remaining_sec",
    "budget_burn_per_hour",
    "avg_intent_sec",
}
_FP_TIME_TEXT_KEYS = {"why", "reason", "stall_note"}


def _fp_normalize(obj):
    """去掉随当前时间变化的展示字段，避免仅秒数走动就反复推全量快照。"""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in _FP_DROP_KEYS:
                continue
            if k in _FP_TIME_TEXT_KEYS and isinstance(v, str):
                out[k] = re.sub(r"\d+(?:\.\d+)?", "#", v)
            else:
                out[k] = _fp_normalize(v)
        return out
    if isinstance(obj, list):
        return [_fp_normalize(x) for x in obj]
    return obj


def _snapshot_fingerprint(snap: dict) -> str:
    """业务数据指纹：忽略时间型展示字段，仅业务变化时推送全量 SSE data。"""
    raw = json.dumps(_fp_normalize(snap or {}), sort_keys=True,
                     ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


POST_ROUTES = ("/api/internal/actionref", "/api/grant/issue", "/api/grant/approve", "/api/grant/revoke",
               "/api/project/trash", "/api/project/restore",
               "/api/project/purge", "/api/trash/empty", "/api/project/rename",
               "/api/intent/budget", "/api/intent/pause", "/api/worker/add",
               "/api/role/rotate", "/api/planner/remind", "/api/mission/update",
               "/api/campaign/start", "/api/campaign/resume", "/api/campaign/stop", "/api/campaign/extend",
               "/api/auth/session",
               "/api/dsh/claim", "/api/dsh/assign", "/api/dsh/attach", "/api/dsh/assignment",
               "/api/dsh/heartbeat", "/api/dsh/usage",
               "/api/dsh/record", "/api/dsh/finish", "/api/dsh/release",
               "/api/dsh/standard")


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "APFDashboard/" + _package_version()
    protocol_version = "HTTP/1.1"

    # ------------------------------------------------------------------ 输出
    def _drain_unread_body_before_reply(self, status: int):
        """早拒（401/403/404/415 等在 _read_json_body 之前返回）先读尽 Content-Length 请求体再回包。

        不读请求体就关连接触发 Windows TCP RST，覆盖已发出的 403（客户端收到 st=0 传输错误）；
        keep-alive 下未读字节还会被当成下一条请求行解析导致连接挂死。仅在排干失败/超限时关连接。
        """
        try:
            if getattr(self, "_apf_body_read", False):
                return
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                if (self.headers.get("Transfer-Encoding") or "").strip():
                    self.close_connection = True
                return
            try:
                length = int(raw_len)
            except Exception:
                self.close_connection = True
                return
            if length <= 0:
                self._apf_body_read = True
                return
            if length > _BODY_LIMIT:
                self.close_connection = True
                return
            old_timeout = None
            try:
                old_timeout = self.connection.gettimeout()
                self.connection.settimeout(0.25)
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(remaining)
                    if not chunk:
                        break
                    remaining -= len(chunk)
                if remaining == 0:
                    self._apf_body_read = True
                else:
                    self.close_connection = True
            except Exception:
                self.close_connection = True
            finally:
                try:
                    self.connection.settimeout(old_timeout)
                except Exception:
                    pass
        except Exception:
            self.close_connection = True

    def _send_bytes(self, body: bytes, status: int, content_type: str,
                    extra_headers: dict | None = None):
        self._drain_unread_body_before_reply(status)
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            has_conn_hdr = any(str(k).lower() == "connection" for k in (extra_headers or {}))
            if self.close_connection and not has_conn_hdr:
                self.send_header("Connection", "close")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
                "frame-ancestors 'none'")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True
            return
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True

    def _json(self, obj, status: int = 200):
        body = fastjson.dumps_bytes(obj, ensure_ascii=False)
        self._send_bytes(body, status, "application/json; charset=utf-8")

    def _error_json(self, status: int, code: str, message: str):
        self._json({"ok": False, "code": code, "error": message}, status=status)

    # ------------------------------------------------------------------ 准入中间层
    def _guard_request(self, method, path):
        """Host / Origin / Sec-Fetch-Site → 桥接托管模式 → 凭证与权限矩阵。返回角色或 None。"""
        host_hdr = str(self.headers.get("Host") or "").strip()
        hlow = host_hdr.lower()
        if hlow.startswith("["):
            hname = hlow[1:].split("]", 1)[0]
        else:
            hname = hlow.split(":", 1)[0].strip()
        if hname not in ("127.0.0.1", "localhost"):
            self._error_json(403, "HOST_FORBIDDEN", "Host 不在回环白名单内（防 DNS Rebinding）")
            return None

        origin = str(self.headers.get("Origin") or "").strip()
        if origin:
            try:
                ou = urlsplit(origin)
                ok_origin = ou.scheme.lower() == "http" and ou.netloc.lower() == hlow
            except Exception:
                ok_origin = False
            if not ok_origin:
                self._error_json(403, "ORIGIN_FORBIDDEN", "Origin 必须与当前回环 Host 同源")
                return None
        sfs = str(self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs == "cross-site":
            self._error_json(403, "CROSS_SITE_FORBIDDEN", "拒绝跨站请求")
            return None

        # 静态壳公开可读（文件本身不含任何 token/敏感数据）
        if method == "GET" and (path in ("/", "/index.html") or path.startswith("/static/")):
            return "public"

        # 独立 CLI 模式下桥接接口一律 409（即便伪造头也不触碰图状态）
        if path.startswith("/api/dsh/") and not _AUTH.get("managed"):
            self._error_json(409, "BRIDGE_MANAGED_ONLY", "独立模式仪表盘不开放 DSH 桥接接口（BRIDGE_MANAGED_ONLY）")
            return None

        ui_conf = _AUTH.get("ui_token") or ""
        br_conf = _AUTH.get("bridge_key") or ""
        dash_tok = self.headers.get("X-APF-Dashboard-Token") or ""
        br_tok = self.headers.get("X-APF-Bridge-Key") or ""
        role = ""
        if _safe_eq(br_tok, br_conf) or _safe_eq(dash_tok, br_conf):
            role = "bridge"
        elif _safe_eq(dash_tok, ui_conf):
            role = "ui"

        # SSE EventSource 无法自定义请求头：仅 /api/stream 允许 HttpOnly SameSite=Strict Cookie
        if not role and method == "GET" and path == "/api/stream":
            cookie = str(self.headers.get("Cookie") or "")
            for part in cookie.split(";"):
                part = part.strip()
                if part.startswith("apf_sess="):
                    sid = part[len("apf_sess="):].strip()
                    with _SESSIONS_LOCK:
                        srole = _SESSIONS.get(sid)
                    if srole in ("ui", "bridge"):
                        role = srole
                    break

        if method == "GET" and path == "/api/health":
            return role or "public"

        if not role:
            self._error_json(401, "AUTH_REQUIRED", "需要有效的 X-APF-Dashboard-Token 访问令牌")
            return None

        if path.startswith("/api/dsh/") and role != "bridge":
            self._error_json(403, "BRIDGE_KEY_REQUIRED", "内部桥接接口仅允许受管 DSH 桥接密钥调用")
            return None
        return role

    def do_OPTIONS(self):  # noqa: N802
        # 一律拒绝跨域预检，绝不返回 Access-Control-Allow-* 头
        return self._error_json(403, "OPTIONS_FORBIDDEN", "cross-origin preflight disabled")

    # ------------------------------------------------------------------ 路由
    def do_GET(self):  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query or "")

        role = self._guard_request("GET", path)
        if role is None:
            return

        if path in ("/", "/index.html"):
            return self._serve_static("index.html")
        if path.startswith("/static/"):
            return self._serve_static(path[len("/static/"):])
        if path == "/api/health":
            if role == "public":
                return self._json({"ok": True, "service": "apf-dashboard",
                                   "auth_protocol": AUTH_PROTOCOL,
                                   "auth_required": True})
            return self._json({"ok": True, "service": "apf-dashboard",
                               "auth_protocol": AUTH_PROTOCOL, "auth_required": True,
                               "version": _package_version(), "readonly": False,
                               "managed": bool(_AUTH.get("managed")),
                               "manage": True,
                               "workspace": str(_CONFIG.get("workspace") or ""),
                               "target": str(_CONFIG.get("target") or ""),
                               "pid": os.getpid()})
        if path == "/api/auth/check":
            return self._json({"ok": True, "auth_protocol": AUTH_PROTOCOL, "role": role})
        if path == "/api/targets":
            return self._api_targets()
        if path == "/api/snapshot":
            return self._api_snapshot(qs)
        if path == "/api/stream":
            return self._api_stream(qs)
        if path == "/api/storage":
            return self._api_storage(qs)
        if path == "/api/trash":
            return self._api_trash()
        if path == "/api/grants":
            t_g, err_g = self._resolve_target(qs)
            if err_g:
                return self._error_json(403, "TARGET_NOT_ALLOWED", err_g)
            import grants as _grants
            return self._json(_grants.status(t_g))
        return self._error_json(404, "NOT_FOUND", "unknown path: %s" % path)

    def do_POST(self):  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        role = self._guard_request("POST", path)
        if role is None:
            return
        if path not in POST_ROUTES:
            return self._error_json(404, "NOT_FOUND", "unknown path: %s" % path)
        # 先鉴权后 Content-Type：外部无 token 探测统一 401/403，合法 token 非 JSON 才 415
        ctype = str(self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            return self._error_json(415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type 必须为 application/json")
        body, err = self._read_json_body()
        if err:
            status, code, message = err
            return self._error_json(status, code, message)
        if path == "/api/auth/session":
            sid = secrets.token_urlsafe(32)
            with _SESSIONS_LOCK:
                if len(_SESSIONS) >= 4096:
                    for old_k in list(_SESSIONS.keys())[:1024]:
                        _SESSIONS.pop(old_k, None)
                _SESSIONS[sid] = role
            return self._send_bytes(
                fastjson.dumps_bytes({"ok": True}, ensure_ascii=False), 200,
                "application/json; charset=utf-8",
                extra_headers={"Set-Cookie": "apf_sess=%s; HttpOnly; SameSite=Strict; Path=/" % sid})
        if path == "/api/project/trash":
            return self._api_project_trash(body)
        if path == "/api/project/restore":
            return self._api_project_restore(body)
        if path == "/api/project/purge":
            return self._api_project_purge(body)
        if path == "/api/trash/empty":
            return self._api_trash_empty(body)
        if path == "/api/project/rename":
            return self._api_project_rename(body)
        return self._api_control_action(path, body, role=role)

    def _read_json_body(self):
        """读取限制在 8KB 内的 JSON 对象请求体；返回 (obj, error_tuple)。"""
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return None, (411, "LENGTH_REQUIRED", "缺少 Content-Length")
        try:
            length = int(raw_len)
        except Exception:
            return None, (400, "BAD_REQUEST", "Content-Length 非法")
        if length <= 0:
            self._apf_body_read = True
            return None, (400, "BAD_REQUEST", "请求体为空")
        if length > _BODY_LIMIT:
            self.close_connection = True
            return None, (413, "PAYLOAD_TOO_LARGE", "请求体超过 8KB 限制")
        try:
            raw = self.rfile.read(length)
            self._apf_body_read = True
        except Exception:
            return None, (400, "BAD_REQUEST", "读取请求体失败")
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            return None, (400, "BAD_JSON", "请求体不是合法 JSON")
        if not isinstance(obj, dict):
            return None, (400, "BAD_REQUEST", "请求体必须是 JSON 对象")
        return obj, None

    def _serve_static(self, rel: str):
        rel = (rel or "index.html").lstrip("/")
        try:
            base = STATIC_DIR.resolve()
            target = (base / rel).resolve()
            if target != base and base not in target.parents:
                return self._error_json(403, "FORBIDDEN", "bad static path")
            if not target.is_file():
                return self._error_json(404, "NOT_FOUND", "static file not found")
            ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
            if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
                ctype += "; charset=utf-8"
            return self._send_bytes(target.read_bytes(), 200, ctype)
        except Exception as exc:  # noqa: BLE001
            return self._error_json(500, "STATIC_ERROR", str(exc))

    # ------------------------------------------------------------------ 控制台写接口 (v8.4)
    def _resolve_target_body(self, body) -> tuple[str, str | None]:
        raw = body.get("target") or body.get("t")
        if raw:
            return self._resolve_target_path(str(raw))
        return self._resolve_target({})

    def _api_control_action(self, path, body, role="ui"):
        target, err = self._resolve_target_body(body)
        if err:
            return self._error_json(403, "TARGET_NOT_ALLOWED", err)
        try:
            from dashboard import actions
        except Exception as exc:  # noqa: BLE001
            return self._error_json(500, "ACTION_MODULE_ERROR", str(exc))
        try:
            if path == "/api/internal/actionref":
                import grants as _grants
                if role != "bridge":
                    return self._error_json(403, "BRIDGE_KEY_REQUIRED", "内部 actionRef 签发仅允许 bridge_key 调用")
                client_ip = str((self.client_address or ("",))[0] or "")
                if client_ip not in ("127.0.0.1", "::1", "localhost"):
                    return self._error_json(403, "LOOPBACK_ONLY", "actionRef 签发仅允许本机回环调用")
                pl = body.get("payload") if isinstance(body.get("payload"), dict) else {
                    k: v for k, v in body.items() if k not in ("target", "t", "role")}
                try:
                    ttl_in = min(300.0, max(0.0, float(body.get("ttl", 300))))
                except Exception:
                    ttl_in = 300.0
                ref = _grants.create_action_ref(pl, role="bridge", ttl=ttl_in, target=target)
                return self._json({"ok": True, "actionRef": ref, "action_ref": ref, "exp_in": ttl_in})
            elif path == "/api/grant/issue":
                import grants as _grants
                if role != "bridge":
                    return self._error_json(403, "BRIDGE_KEY_REQUIRED", "actionRef 换领 Grant 仅允许 bridge_key 调用")
                ref = str(body.get("actionRef") or body.get("action_ref") or "")
                pl = body.get("payload") if isinstance(body.get("payload"), dict) else {}
                cr = _grants.consume_action_ref(ref, pl, target=target)
                if not cr.get("ok"):
                    return self._json({"ok": False, "code": cr.get("code") or "ACTION_REF_INVALID",
                                       "error": cr.get("message") or ""}, 403)
                g = _grants.issue_grant(target, pl, source="action_ref", via_action_ref=ref,
                                        ttl=body.get("ttl", 900))
                return self._json({"ok": True, "grant_id": g["id"], "grant": g})
            elif path == "/api/grant/approve":
                import grants as _grants
                if role != "ui":
                    return self._error_json(403, "UI_TOKEN_REQUIRED", "人工审批仅允许 ui_token 同源会话调用")
                if body.get("confirm") is not True:
                    return self._error_json(400, "GRANT_CONFIRM_REQUIRED", "人工审批 Grant 必须显式 confirm:true")
                pl = body.get("payload") if isinstance(body.get("payload"), dict) else {}
                ref = _grants.create_action_ref(pl, role="ui", ttl=60, target=target)
                cr = _grants.consume_action_ref(ref, pl, target=target)
                if not cr.get("ok"):
                    return self._json({"ok": False, "code": cr.get("code") or "ACTION_REF_INVALID",
                                       "error": cr.get("message") or ""}, 403)
                g = _grants.issue_grant(target, pl, source="ui_confirm", via_action_ref=ref,
                                        ttl=body.get("ttl", 900))
                out = {"ok": True, "grant_id": g["id"], "grant": g}
                # 人工确认放宽 scope 时，返回一张与该 payload 绑定的一次性 actionRef，
                # 供前端紧接着调用 /api/mission/update（放宽必须携带 actionRef）。
                # 注意：仅 scope_relax 类型返还，避免把仅批准预算的 Grant 变成任意范围放宽凭据。
                if str(pl.get("kind") or "").strip() == "scope_relax":
                    next_ref = _grants.create_action_ref(pl, role="ui", ttl=60, target=target)
                    out.update({"actionRef": next_ref, "action_ref": next_ref, "exp_in": 60})
                return self._json(out)
            elif path == "/api/grant/revoke":
                import grants as _grants
                gid_rev = body.get("grant_id") or body.get("id") or ""
                out = _grants.revoke(target, gid_rev)
                return self._json(out)
            elif path == "/api/intent/budget":
                reason_in = str(body.get("reason") or "").strip()
                if len(reason_in) < 4:
                    return self._error_json(400, "BUDGET_REASON_REQUIRED", "追加预算必须填写不少于 4 个字符的理由")
                if role == "ui" and body.get("confirm") is not True:
                    return self._error_json(400, "BUDGET_CONFIRM_REQUIRED", "人工面板追加预算必须显式 confirm:true 确认")
                out = actions.adjust_budget(
                    target, body.get("intent_id"),
                    extend=body.get("extend", 100),
                    reason=body.get("reason") or "用户从控制台追加",
                    resume=bool(body.get("resume")),
                    grant_id=body.get("grant_id") or body.get("grantId") or "")
            elif path == "/api/intent/pause":
                out = actions.pause_intent(
                    target, body.get("intent_id"),
                    reason=body.get("reason") or "用户从控制台暂停")
            elif path == "/api/worker/add":
                out = actions.add_worker(target, n=body.get("n", 1),
                                         session=body.get("session") or "")
            elif path == "/api/role/rotate":
                out = actions.rotate_role(target, body.get("role"),
                                          agent=body.get("agent") or "",
                                          ttl=body.get("ttl") or 0)
            elif path == "/api/planner/remind":
                out = actions.remind_planner(
                    target, message=body.get("message") or "",
                    kind=body.get("kind") or "remind")
            elif path == "/api/mission/update":
                import copy as _copy
                import scope_schema as _ss
                import grants as _grants
                m_in = dict(body.get("mission")) if isinstance(body.get("mission"), dict) else dict(body)
                scope_cur = {}
                try:
                    scope_cur = json.loads((Path(target) / "scope.json").read_text(encoding="utf-8")) or {}
                except Exception:
                    scope_cur = {}
                if not isinstance(scope_cur, dict):
                    return self._error_json(403, "SCOPE_INVALID", "scope.json 非对象")
                cur_c = _ss.as_canonical_scope(scope_cur)

                s_req = {}
                if isinstance(body.get("scope"), dict):
                    s_req.update(body["scope"])
                for _sk in ("hosts", "endpoints", "allowed_methods", "allow_methods",
                            "host_policies", "exclude_paths", "include_paths", "subdomains"):
                    if _sk in m_in:
                        s_req[_sk] = m_in.get(_sk)

                cand_c = cur_c
                if s_req:
                    gm_new = cur_c["allowed_methods"]
                    if "allowed_methods" in s_req or "allow_methods" in s_req:
                        raw_gm = s_req.get("allowed_methods", s_req.get("allow_methods"))
                        if isinstance(raw_gm, str):
                            raw_gm = [raw_gm]
                        gm_new = [str(x).strip().upper() for x in (raw_gm or []) if str(x).strip()]

                    if isinstance(s_req.get("endpoints"), list) and s_req["endpoints"]:
                        spec_in = {"endpoints": s_req["endpoints"], "allowed_methods": gm_new}
                        spec_norm = _ss.normalize_intent_scope_spec(spec_in, cur_c)
                        cand_eps = spec_norm["endpoints"]
                    else:
                        # 以当前规范 endpoints 为基线做增量更新，保留未被改动端点的 scheme/路径/方法；
                        # 旧实现把 hosts 交给 legacy 迁移，而 v4 scope 没有顶层 scheme 字段，导致
                        # 只改方法或只改 hosts 时 https 被静默降级成 http（SCHEME 误杀）。
                        cand_eps = _copy.deepcopy(cur_c["endpoints"])
                        if "hosts" in s_req:
                            raw_hosts = s_req.get("hosts")
                            if isinstance(raw_hosts, str):
                                raw_hosts = [raw_hosts]
                            if not isinstance(raw_hosts, list) or not raw_hosts:
                                return self._error_json(400, "SCOPE_INVALID", "hosts 必须是非空数组")
                            default_scheme = str(
                                cur_c["endpoints"][0]["scheme"] if cur_c["endpoints"] else "http")
                            existing_by_hp = {}
                            for _ep in cur_c["endpoints"]:
                                _hp = (str(_ep.get("host") or "").lower(), int(_ep.get("port") or 0))
                                existing_by_hp.setdefault(_hp, []).append(_ep)
                            new_eps = []
                            seen_ep = set()

                            def _push_ep(_e):
                                _key = (
                                    str(_e.get("scheme") or ""), str(_e.get("host") or ""),
                                    int(_e.get("port") or 0),
                                    tuple(_e.get("include_paths") or []),
                                    tuple(_e.get("exclude_paths") or []),
                                )
                                if _key not in seen_ep:
                                    seen_ep.add(_key)
                                    new_eps.append(_e)

                            for _raw_h in raw_hosts:
                                _hs = str(_raw_h or "").strip()
                                if not _hs:
                                    continue
                                _explicit_scheme = "://" in _hs
                                try:
                                    _parsed = _ss._endpoint_from_string(_hs, default_scheme)
                                except Exception as _exc:
                                    return self._error_json(400, "SCOPE_INVALID",
                                                            "hosts 条目无法解析：%s（%s）" % (_hs, _exc))
                                _host = str(_parsed.get("host") or "").strip("[]").lower()
                                _scheme = str(_parsed.get("scheme") or "").strip().lower()
                                _port = _parsed.get("port")
                                if _port is None:
                                    if _scheme == "https":
                                        _port = 443
                                    elif _scheme == "http":
                                        _port = 80
                                    elif not _explicit_scheme:
                                        _matches = [_ep for (_h, _p), _eps in existing_by_hp.items()
                                                    if _h == _host for _ep in _eps]
                                        if len({int(_ep.get("port") or 0) for _ep in _matches}) == 1:
                                            _port = int(_matches[0].get("port"))
                                        else:
                                            _port = 443 if default_scheme == "https" else 80
                                    else:
                                        _port = 443 if default_scheme == "https" else 80
                                _port = int(_port)
                                if not _explicit_scheme:
                                    # 未显式写 scheme：沿用既有同 host:port 端点（兼容同端口 http/https 双协议）；
                                    # 新端点按端口约定/既有默认协议推断，避免把 :443 误写成 http。
                                    _matches = existing_by_hp.get((_host, _port)) or []
                                    if _matches:
                                        for _ep in _matches:
                                            _push_ep(_copy.deepcopy(_ep))
                                        continue
                                    if not _scheme or _scheme not in ("http", "https"):
                                        if _port == 443:
                                            _scheme = "https"
                                        elif _port == 80:
                                            _scheme = "http"
                                        else:
                                            _scheme = default_scheme if default_scheme in ("http", "https") else "http"
                                _same_scheme = [_ep for _ep in (existing_by_hp.get((_host, _port)) or [])
                                                if str(_ep.get("scheme") or "") == _scheme]
                                if _same_scheme:
                                    for _ep in _same_scheme:
                                        _push_ep(_copy.deepcopy(_ep))
                                else:
                                    _ep_new = _copy.deepcopy(_parsed)
                                    _ep_new["scheme"] = _scheme
                                    _ep_new["host"] = _host
                                    _ep_new["port"] = _port
                                    _ep_new.setdefault("include_paths", ["/"])
                                    _ep_new.setdefault("exclude_paths", [])
                                    _push_ep(_ep_new)
                            if not new_eps:
                                return self._error_json(400, "SCOPE_INVALID", "范围至少保留 1 个 host:port")
                            cand_eps = new_eps
                        _hp_in = s_req.get("host_policies")
                        if isinstance(_hp_in, dict) and _hp_in:
                            for _ep in cand_eps:
                                _ep_key = ("[%s]:%d" % (_ep["host"], int(_ep["port"]))) if ":" in _ep["host"] else ("%s:%d" % (_ep["host"], int(_ep["port"])))
                                _pol = _hp_in.get(_ep_key)
                                if not isinstance(_pol, dict):
                                    _pol = _hp_in.get(_ep["host"])
                                if not isinstance(_pol, dict):
                                    continue
                                if isinstance(_pol.get("include_paths"), list) and _pol["include_paths"]:
                                    _ep["include_paths"] = list(_pol["include_paths"])
                                if isinstance(_pol.get("exclude_paths"), list):
                                    _ep["exclude_paths"] = list(_pol["exclude_paths"])
                                _pm = _pol.get("methods") or _pol.get("allowed_methods")
                                if isinstance(_pm, list) and _pm:
                                    _ep["allowed_methods"] = [str(x).strip().upper() for x in _pm if str(x).strip()]
                        if "allowed_methods" in s_req or "allow_methods" in s_req:
                            # 端点未显式指定 allowed_methods 时随全局 allowed_methods 继承调整
                            for _e in cand_eps:
                                _e.pop("allowed_methods", None)
                    if "include_paths" in s_req or "exclude_paths" in s_req:
                        for _e in cand_eps:
                            if "include_paths" in s_req and s_req["include_paths"]:
                                _e["include_paths"] = s_req["include_paths"]
                            if "exclude_paths" in s_req:
                                _e["exclude_paths"] = s_req["exclude_paths"]
                    if "subdomains" in s_req:
                        for _e in cand_eps:
                            _e["subdomains"] = bool(s_req["subdomains"])
                    cand_doc = {
                        "schema_version": "scope/v4",
                        "version": int(cur_c.get("version", 1)),
                        "allowed_methods": gm_new,
                        "endpoints": cand_eps,
                        "kill_switch": bool(cur_c.get("kill_switch", False)),
                    }
                    cand_c = _ss.normalize_scope(cand_doc)

                # 从交给 actions.update_mission 的字典中剥离所有 scope/审批字段，防止二次覆盖
                for _pk in ("hosts", "endpoints", "allowed_methods", "allow_methods", "host_policies",
                            "exclude_paths", "include_paths", "subdomains", "scope", "target", "t",
                            "actionRef", "action_ref", "payload", "confirm", "reason"):
                    m_in.pop(_pk, None)

                if cand_c != cur_c:
                    # 收紧（cand ⊆ cur）直接放行；放宽必须消费一次性 actionRef
                    is_tighten = _ss.is_subset(cand_c, cur_c)
                    if not is_tighten:
                        ref_sc = str(body.get("actionRef") or body.get("action_ref") or "")
                        if not ref_sc:
                            return self._json({"ok": False, "code": "SCOPE_CHANGE_NEEDS_GRANT",
                                               "error": "放宽授权范围必须携带一次性 actionRef 或经人工确认签发 Scope Grant"}, 403)
                        pl_check = body.get("payload") if isinstance(body.get("payload"), dict) else {
                            "kind": "scope_relax", "allowed_methods": cand_c["allowed_methods"],
                            "endpoints": cand_c["endpoints"]}
                        cr_sc = _grants.consume_action_ref(ref_sc, pl_check, target=target)
                        if not cr_sc.get("ok"):
                            return self._json({"ok": False, "code": cr_sc.get("code") or "ACTION_REF_INVALID",
                                               "error": cr_sc.get("message") or ""}, 403)
                    to_write = dict(cand_c, version=int(cur_c.get("version", 1)) + 1)
                    written = _ss.sign_and_write_scope(target, to_write)
                    out_scope = {"schema": "dashboard-mission-scope/v1", "ok": True,
                                 "action": "mission_update", "scope_updated": True,
                                 "version": written.get("version"), "scope": written,
                                 "tightened": bool(is_tighten)}
                    if any(k in m_in for k in ("goals", "forbidden", "notes")):
                        m_out = actions.update_mission(target, m_in)
                        if isinstance(m_out, dict):
                            out_scope["mission"] = m_out
                    out = out_scope
                elif any(k in m_in for k in ("goals", "forbidden", "notes")):
                    out = actions.update_mission(target, m_in)
                else:
                    return self._json({"ok": True, "action": "mission_update", "unchanged": True,
                                       "message": "范围字段未变更，无其它可更新字段"})
            elif path == "/api/campaign/start":
                import campaign as _camp
                try:
                    mm = int(body.get("max_minutes") if body.get("max_minutes") is not None else 120)
                except Exception:
                    return self._error_json(400, "ACTION_REJECTED", "max_minutes 必须为整数分钟")
                if mm < 1 or mm > 10080:
                    return self._error_json(400, "ACTION_REJECTED", "max_minutes 必须在 1..10080 之间")
                out = _camp.start(target, max_minutes=mm, force=bool(body.get("force")))
            elif path == "/api/campaign/resume":
                import campaign as _camp
                by_in = "user" if role == "ui" else str(body.get("by") or "user")
                try:
                    ext = int(body.get("extend_minutes") if body.get("extend_minutes") is not None else 0)
                except Exception:
                    return self._error_json(400, "ACTION_REJECTED", "extend_minutes 必须为整数分钟")
                if ext < 0 or ext > 10080:
                    return self._error_json(400, "ACTION_REJECTED", "extend_minutes 必须在 0..10080 之间")
                out = _camp.resume(target, by=by_in, extend_minutes=ext)
            elif path == "/api/campaign/stop":
                import campaign as _camp
                by_in = "user" if role == "ui" else str(body.get("by") or "user")
                out = _camp.stop(target, by=by_in)
            elif path == "/api/campaign/extend":
                import campaign as _camp
                by_in = "user" if role == "ui" else str(body.get("by") or "user")
                try:
                    mins = int(body.get("minutes") if body.get("minutes") is not None else 60)
                except Exception:
                    return self._error_json(400, "ACTION_REJECTED", "minutes 必须为整数分钟")
                if mins < 1 or mins > 10080:
                    return self._error_json(400, "ACTION_REJECTED", "minutes 必须在 1..10080 之间")
                out = _camp.extend(target, minutes=mins, by=by_in)
            elif path == "/api/dsh/claim":
                out = actions.dsh_claim(
                    target, body.get("intent_id"), body.get("agent"),
                    ttl=body.get("ttl"))
            elif path == "/api/dsh/assign":
                out = actions.dsh_assign(
                    target, body.get("intent_id"), planner=body.get("planner") or "",
                    request_id=body.get("request_id") or "",
                    worker_hint=body.get("worker_hint") or "",
                    intent_scope=body.get("intent_scope"))
            elif path == "/api/dsh/attach":
                out = actions.dsh_attach(
                    target, body.get("intent_id"), body.get("assignment_id"),
                    body.get("agent"))
            elif path == "/api/dsh/assignment":
                out = actions.dsh_assignment_close(
                    target, body.get("intent_id"),
                    assignment_id=body.get("assignment_id") or "",
                    mode=body.get("mode") or "quarantined",
                    reason=body.get("reason") or "",
                    actor=body.get("actor") or "")
            elif path == "/api/dsh/heartbeat":
                out = actions.dsh_heartbeat(
                    target, body.get("intent_id"), body.get("agent"),
                    ttl=body.get("ttl"))
            elif path == "/api/dsh/usage":
                out = actions.dsh_usage(
                    target, body.get("intent_id"), body.get("agent"),
                    count=body.get("count", 1),
                    method=body.get("method") or "GET",
                    url=body.get("url") or "",
                    status=body.get("status"),
                    via=body.get("via") or "dsh",
                    note=body.get("note") or "",
                    attempt_id=body.get("attempt_id") or "")
            elif path == "/api/dsh/record":
                iid_rec = str(body.get("intent_id") or "").strip()
                router_write = body.get("router_write") is True
                if not iid_rec and not router_write:
                    return self._error_json(400, "INTENT_REQUIRED", "桥接回写 record 必须携带非空 intent_id")
                if iid_rec:
                    try:
                        import graph as _graph_mod
                        _nodes = _graph_mod.load(target)
                        if not isinstance(_nodes, dict) or iid_rec not in _nodes or (_nodes[iid_rec] or {}).get("kind") != "intent":
                            return self._error_json(400, "INTENT_NOT_FOUND", "record 的 intent_id 不存在或不是 intent 节点")
                    except Exception as exc:  # noqa: BLE001
                        return self._error_json(400, "INTENT_VALIDATE_FAILED", "校验 intent_id 失败：%s" % exc)
                else:
                    kind_rec = str(body.get("kind") or "evidence").strip().lower()
                    payload_rec = body.get("payload") if isinstance(body.get("payload"), dict) else {}
                    verifier_repro = (
                        kind_rec == "evidence"
                        and str(payload_rec.get("role") or "").strip().lower() == "verifier"
                        and bool(str(payload_rec.get("evidence_for") or "").strip())
                    )
                    if not (kind_rec == "finding" or verifier_repro
                            or str(body.get("related_intent_id") or "").strip()):
                        # Router 无 intent 写通道只接受 finding 候选或 Verifier 独立复核证据；
                        # 显式拒绝裸写 evidence/fact，避免把显式开关误用成匿名写入口。
                        return self._error_json(400, "INTENT_REQUIRED",
                                                "Router 无 intent 回写仅允许 kind=finding 或 Verifier 复核证据（evidence_for）")
                out = actions.dsh_record(
                    target, iid_rec, body.get("agent"),
                    kind=body.get("kind") or "evidence",
                    payload=body.get("payload") or {},
                    related_intent_id=body.get("related_intent_id") or "",
                    force_new_finding=bool(body.get("force_new_finding")),
                    agent_pid=body.get("agent_pid"))
                if isinstance(out, dict):
                    out["origin"] = "dsh-bridge"
            elif path == "/api/dsh/standard":
                out = actions.dsh_standard(
                    target, action=body.get("action") or "show",
                    standard=body.get("standard"),
                    by=body.get("by") or "user")
            elif path == "/api/dsh/finish":
                out = actions.dsh_finish(
                    target, body.get("intent_id"), body.get("agent"),
                    state=body.get("state") or "done",
                    verdict=body.get("verdict") or "",
                    reason=body.get("reason") or "",
                    evidence=body.get("evidence") or [],
                    tried=body.get("tried") or [],
                    remaining=body.get("remaining") or "",
                    blocked_by=body.get("blocked_by") or "",
                    summary=body.get("summary") or "",
                    coverage_refs=body.get("coverage_refs") or [])
            elif path == "/api/dsh/release":
                out = actions.dsh_release(
                    target, body.get("intent_id"), body.get("agent") or "",
                    reason=body.get("reason") or "")
            else:
                return self._error_json(404, "NOT_FOUND", "unknown action path")
            _invalidate_caches()
            return self._json(out)
        except ValueError as exc:
            exc_code = str(getattr(exc, "code", "") or "")
            if exc_code == "INTENT_SCOPE_NOT_SUBSET":
                return self._json({"ok": False, "code": "INTENT_SCOPE_NOT_SUBSET",
                                   "error": str(exc),
                                   "offending": getattr(exc, "offending", [])}, 400)
            if exc_code.startswith("GRANT_") or exc_code.startswith("ACTION_REF_"):
                return self._json({"ok": False, "code": exc_code, "error": str(exc)},
                                  int(getattr(exc, "status", 403) or 403))
            return self._error_json(400, "ACTION_REJECTED", str(exc))
        except Exception as exc:  # noqa: BLE001
            return self._error_json(500, "ACTION_ERROR", str(exc))

    # ------------------------------------------------------------------ API
    def _resolve_target_path(self, raw) -> tuple[str, str | None]:
        """统一路径白名单：只允许默认 target 或 list_targets 扫描出的项目目录。"""
        text = "" if raw is None else str(raw).strip()
        if not text:
            return "", "target 路径为空"
        try:
            rp = Path(text).expanduser().resolve()
        except Exception:
            return "", "target 路径非法"
        if not rp.is_dir():
            return "", "target 目录不存在或已被移动：%s" % text
        default_raw = str(_CONFIG.get("target") or "").strip()
        if default_raw:
            try:
                if rp == Path(default_raw).expanduser().resolve():
                    return str(rp), None
            except Exception:
                pass
        try:
            allowed = _list_targets(include_stats=False)
        except Exception:
            allowed = []
        for item in allowed:
            try:
                if Path(item["path"]).expanduser().resolve() == rp:
                    return str(rp), None
            except Exception:
                continue
        return "", "target 不在允许列表中：%s" % text

    def _resolve_target(self, qs) -> tuple[str, str | None]:
        """返回 (target_path, error_message)。"""
        requested = (qs.get("t") or [""])[0].strip()
        if not requested:
            default_raw = str(_CONFIG.get("target") or "").strip()
            if default_raw:
                try:
                    dp = Path(default_raw).expanduser().resolve()
                    if dp.is_dir():
                        return str(dp), None
                except Exception:
                    pass
            try:
                items = _list_targets(include_stats=False)
            except Exception:
                items = []
            if items:
                return str(Path(items[0]["path"]).resolve()), None
            return "", "没有可用的 target"
        return self._resolve_target_path(requested)

    def _api_targets(self):
        try:
            items = _get_targets_cached()
            workspace = str(_CONFIG.get("workspace") or "")
            td = _get_trash_dir()
            return self._json({
                "ok": True,
                "targets": items,
                "workspace": workspace,
                "has_workspace": bool(workspace),
                "trash_dir": str(td) if td else "",
                "project_roots": [str(p) for p in _project_roots()],
            })
        except Exception as exc:  # noqa: BLE001
            return self._error_json(500, "TARGETS_ERROR", str(exc))

    def _api_trash(self):
        try:
            td = _get_trash_dir()
            if td is None:
                items = []
            else:
                with _BUILD_LOCK:
                    items = dal.list_trash(str(td), current=_CONFIG.get("target") or None)
            workspace = str(_CONFIG.get("workspace") or "")
            return self._json({
                "ok": True,
                "trash_dir": str(td) if td else "",
                "workspace": workspace,
                "has_workspace": bool(workspace),
                "items": items,
                "targets": items,
                "count": len(items),
            })
        except Exception as exc:  # noqa: BLE001
            return self._error_json(500, "TRASH_ERROR", str(exc))

    def _api_snapshot(self, qs):
        target, err = self._resolve_target(qs)
        if err:
            return self._error_json(403, "TARGET_NOT_ALLOWED", err)
        try:
            snap = _get_snapshot(target, 2.0)
            return self._json(snap)
        except ValueError as exc:
            return self._error_json(404, "TARGET_NOT_FOUND", str(exc))
        except Exception as exc:  # noqa: BLE001
            return self._error_json(500, "SNAPSHOT_ERROR", str(exc))

    def _api_stream(self, qs):
        """SSE 实时快照流：仅 127.0.0.1；2s 计算一次，仅在数据变化时推全量 data。"""
        target, err = self._resolve_target(qs)
        if err:
            return self._error_json(403, "TARGET_NOT_ALLOWED", err)
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
                "frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(b"retry: 1500\n\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            self.close_connection = True
            return

        last_fp = None
        last_snap = None
        last_sent = time.monotonic()
        try:
            while not _SHUTDOWN.is_set():
                if self._sse_client_gone():
                    break
                try:
                    snap = _get_snapshot(target, 2.0)
                    now = time.monotonic()
                    changed = snap is not last_snap
                    if changed:
                        fp = _snapshot_fingerprint(snap)
                        last_snap = snap
                        if fp != last_fp:
                            payload = fastjson.dumps(snap, ensure_ascii=False, separators=(",", ":"))
                            self.wfile.write(("data: " + payload + "\n\n").encode("utf-8"))
                            self.wfile.flush()
                            last_fp = fp
                            last_sent = now
                    if now - last_sent >= 15.0:
                        self.wfile.write(b": heartbeat\n\n")
                        self.wfile.flush()
                        last_sent = now
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                    break
                except Exception as exc:  # noqa: BLE001
                    try:
                        msg = str(exc).replace("\n", " ").replace("\r", " ")[:300]
                        self.wfile.write((": stream-error %s\n\n" % msg).encode("utf-8"))
                        self.wfile.flush()
                    except OSError:
                        pass
                    break
                if _SHUTDOWN.wait(2.5):
                    break
        finally:
            self.close_connection = True

    def _sse_client_gone(self) -> bool:
        """SSE 客户端切走项目/关闭页面后尽快停止轮询，避免旧 target 继续占构建锁。"""
        try:
            r, _, _ = select.select([self.connection], [], [], 0)
            if not r:
                return False
            data = self.connection.recv(1, socket.MSG_PEEK)
            return data == b""
        except (OSError, ValueError):
            return True

    def _api_storage(self, qs):
        target, err = self._resolve_target(qs)
        if err:
            return self._error_json(403, "TARGET_NOT_ALLOWED", err)
        try:
            with _BUILD_LOCK:
                st = dal.collect_storage(target)
            return self._json(st)
        except ValueError as exc:
            return self._error_json(404, "TARGET_NOT_FOUND", str(exc))
        except Exception as exc:  # noqa: BLE001
            return self._error_json(500, "STORAGE_ERROR", str(exc))

    # ------------------------------------------------------------------ 项目管理（软删除回收站）
    def _api_project_trash(self, body):
        raw_path = body.get("path") if isinstance(body, dict) else None
        if not isinstance(raw_path, str) or not raw_path.strip():
            return self._error_json(400, "BAD_REQUEST", "缺少 path")
        target, err = self._resolve_target_path(raw_path)
        if err:
            return self._error_json(403, "TARGET_NOT_ALLOWED", err)
        src = Path(target).resolve()
        ws = _effective_workspace()
        td = _get_trash_dir()
        if ws is None or td is None or td == ws or not _is_within_path(td, ws):
            return self._error_json(403, "TRASH_DIR_FORBIDDEN", "回收站目录必须在 workspace 下")
        if not src.is_dir() or not (src / "target.json").is_file():
            return self._error_json(403, "NOT_A_PROJECT", "目标不是项目目录（缺少 target.json）")
        if src == ws or _is_within_path(src, td) or _is_within_path(td, src):
            return self._error_json(403, "CANNOT_DELETE_WORKSPACE", "不能移动 workspace 或回收站所在目录")

        try:
            manifest = json.loads((src / "target.json").read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                manifest = {}
        except Exception:
            manifest = {}
        name = _project_display_name(src, manifest)
        now = _now_iso()
        nbytes = dal.dir_size_bytes(src)
        _stop_project_capture(src)
        time.sleep(0.15)

        with _BUILD_LOCK:
            if not src.is_dir() or not (src / "target.json").is_file():
                return self._error_json(403, "NOT_A_PROJECT", "目标不是项目目录（缺少 target.json）")
            try:
                td.mkdir(parents=True, exist_ok=True)
            except Exception as exc:  # noqa: BLE001
                return self._error_json(500, "TRASH_DIR_ERROR", str(exc))
            if not td.is_dir() or not _is_within_path(td, ws) or td == ws:
                return self._error_json(403, "TRASH_DIR_FORBIDDEN", "回收站目录必须在 workspace 下")
            dest = _unique_path(td / ("%s_%s" % (
                _safe_trash_name(name), time.strftime("%Y%m%d-%H%M%S"))))
            move_error = None
            for attempt in range(4):
                try:
                    shutil.move(str(src), str(dest))
                    move_error = None
                    break
                except PermissionError as exc:
                    move_error = exc
                    if attempt < 3:
                        time.sleep(0.2 * (attempt + 1))
                        continue
                    return self._error_json(
                        409, "PROJECT_IN_USE",
                        "项目文件仍被其他进程占用，无法移入回收站：%s。已尝试停止 mproxy；"
                        "请关闭正在使用该项目的进程后重试。" % exc)
                except Exception as exc:  # noqa: BLE001
                    return self._error_json(500, "TRASH_MOVE_ERROR", str(exc))
            if move_error is not None:
                return self._error_json(409, "PROJECT_IN_USE", str(move_error))
            meta = {"origin": str(src), "trashed_at": now, "name": name, "bytes": nbytes}
            try:
                (dest / _TRASH_META_NAME).write_text(
                    json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception as exc:  # noqa: BLE001
                return self._error_json(500, "TRASH_META_ERROR", str(exc))
            record = {"ts": now, "op": "delete", "name": name,
                      "from": str(src), "to": str(dest), "bytes": nbytes,
                      "by": _MANAGE_BY}
            try:
                _append_audit(td, record)
            except Exception as exc:  # noqa: BLE001
                return self._error_json(500, "AUDIT_ERROR", str(exc))
            _invalidate_caches(include_targets=True)

        return self._json({"ok": True, "from": str(src), "to": str(dest),
                           "name": name, "bytes": nbytes, "trashed_at": now})

    def _api_project_restore(self, body):
        raw_path = body.get("path") if isinstance(body, dict) else None
        if not isinstance(raw_path, str) or not raw_path.strip():
            return self._error_json(400, "BAD_REQUEST", "缺少 path")
        ws = _effective_workspace()
        td = _get_trash_dir()
        if ws is None or td is None or td == ws or not _is_within_path(td, ws):
            return self._error_json(403, "TRASH_DIR_FORBIDDEN", "回收站目录必须在 workspace 下")
        try:
            p = Path(raw_path).expanduser().resolve()
        except Exception:
            return self._error_json(403, "NOT_IN_TRASH", "回收站路径非法")
        if p == td or not _is_within_path(p, td) or p.parent != td:
            return self._error_json(403, "NOT_IN_TRASH", "路径不在回收站内：%s" % raw_path)
        if not p.is_dir() or not (p / "target.json").is_file():
            return self._error_json(403, "NOT_A_PROJECT", "回收站内目标不是项目目录")
        meta_path = p / _TRASH_META_NAME
        if not meta_path.is_file():
            return self._error_json(400, "TRASH_META_MISSING", "回收站项目缺少删除元数据")
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            return self._error_json(400, "BAD_TRASH_META", "回收站元数据无法解析")
        if not isinstance(meta, dict):
            return self._error_json(400, "BAD_TRASH_META", "回收站元数据格式错误")
        origin_raw = meta.get("origin")
        if not isinstance(origin_raw, str) or not origin_raw.strip():
            return self._error_json(400, "BAD_TRASH_META", "回收站元数据缺少 origin")
        raw_origin = Path(origin_raw)
        if not raw_origin.is_absolute():
            return self._error_json(403, "ORIGIN_NOT_ALLOWED", "原路径必须是绝对路径")
        try:
            origin = raw_origin.resolve()
        except Exception:
            return self._error_json(403, "ORIGIN_NOT_ALLOWED", "原路径非法")
        if origin == ws or _is_within_path(origin, td) or _is_within_path(td, origin):
            return self._error_json(403, "ORIGIN_NOT_ALLOWED", "原路径不在允许的项目目录内")
        roots = _project_roots()
        if not any(_is_within_path(origin, r) for r in roots):
            return self._error_json(403, "ORIGIN_NOT_ALLOWED", "原路径不在允许的项目根目录内")

        try:
            manifest = json.loads((p / "target.json").read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                manifest = {}
        except Exception:
            manifest = {}
        name = str(meta.get("name") or manifest.get("name") or origin.name)
        try:
            nbytes = int(meta.get("bytes") or 0)
        except Exception:
            nbytes = 0
        if nbytes <= 0:
            nbytes = dal.dir_size_bytes(p)

        with _BUILD_LOCK:
            if not p.is_dir() or not (p / "target.json").is_file():
                return self._error_json(403, "NOT_A_PROJECT", "回收站内目标不是项目目录")
            if origin.exists():
                return self._error_json(409, "TARGET_EXISTS", "原位置已存在同名项目")
            try:
                origin.parent.mkdir(parents=True, exist_ok=True)
            except Exception as exc:  # noqa: BLE001
                return self._error_json(500, "RESTORE_DIR_ERROR", str(exc))
            meta_dest = _unique_path(td / (p.name + ".trash-meta.json"))
            try:
                shutil.move(str(meta_path), str(meta_dest))
            except Exception as exc:  # noqa: BLE001
                return self._error_json(500, "RESTORE_META_ERROR", str(exc))
            try:
                shutil.move(str(p), str(origin))
            except Exception as exc:  # noqa: BLE001
                try:
                    shutil.move(str(meta_dest), str(meta_path))
                except Exception:
                    pass
                if origin.exists():
                    return self._error_json(409, "TARGET_EXISTS", "原位置已存在同名项目")
                return self._error_json(500, "RESTORE_MOVE_ERROR", str(exc))
            now = _now_iso()
            record = {"ts": now, "op": "restore", "name": name,
                      "from": str(p), "to": str(origin), "bytes": nbytes,
                      "by": _MANAGE_BY}
            try:
                _append_audit(td, record)
            except Exception as exc:  # noqa: BLE001
                return self._error_json(500, "AUDIT_ERROR", str(exc))
            _invalidate_caches(include_targets=True)

        return self._json({"ok": True, "from": str(p), "to": str(origin),
                           "name": name, "bytes": nbytes})

    def _api_project_purge(self, body):
        """彻底删除回收站里的单个项目目录（不可恢复；只允许回收站一层项目）。"""
        raw_path = body.get("path") if isinstance(body, dict) else None
        if not isinstance(raw_path, str) or not raw_path.strip():
            return self._error_json(400, "BAD_REQUEST", "缺少 path")
        ws = _effective_workspace()
        td = _get_trash_dir()
        if ws is None or td is None or td == ws or not _is_within_path(td, ws):
            return self._error_json(403, "TRASH_DIR_FORBIDDEN", "回收站目录必须在 workspace 下")
        raw_p = Path(raw_path).expanduser()
        if raw_p.is_symlink():
            return self._error_json(403, "NOT_IN_TRASH", "不允许删除符号链接")
        try:
            p = raw_p.resolve()
        except Exception:
            return self._error_json(403, "NOT_IN_TRASH", "回收站路径非法")
        if p == td or not _is_within_path(p, td) or p.parent != td:
            return self._error_json(403, "NOT_IN_TRASH", "路径不在回收站内：%s" % raw_path)
        if not p.is_dir() or not (p / "target.json").is_file():
            return self._error_json(403, "NOT_A_PROJECT", "回收站内目标不是项目目录")

        with _BUILD_LOCK:
            if p.is_symlink() or not p.is_dir() or not (p / "target.json").is_file():
                return self._error_json(403, "NOT_A_PROJECT", "回收站内目标不是项目目录")
            meta = {}
            try:
                raw_meta = json.loads((p / _TRASH_META_NAME).read_text(encoding="utf-8"))
                if isinstance(raw_meta, dict):
                    meta = raw_meta
            except Exception:
                meta = {}
            name = str(meta.get("name") or _project_display_name(p))
            try:
                nbytes = int(meta.get("bytes") or 0)
            except Exception:
                nbytes = 0
            if nbytes <= 0:
                nbytes = dal.dir_size_bytes(p)
            try:
                _remove_tree_force(p)
            except Exception as exc:  # noqa: BLE001
                return self._error_json(500, "PURGE_ERROR", str(exc))
            now = _now_iso()
            audit_error = ""
            try:
                _append_audit(td, {"ts": now, "op": "purge", "name": name,
                                   "path": str(p), "bytes": nbytes, "by": _MANAGE_BY})
            except Exception as exc:  # noqa: BLE001
                audit_error = str(exc)
            _invalidate_caches(include_targets=True)

        out = {"ok": True, "path": str(p), "name": name, "bytes": nbytes,
               "purged_at": now}
        if audit_error:
            out["audit_error"] = audit_error
        return self._json(out)

    def _api_trash_empty(self, body):
        """清空回收站内全部项目目录与旁路元数据，保留 audit.jsonl。"""
        if not isinstance(body, dict) or body.get("confirm") != "EMPTY_TRASH":
            return self._error_json(400, "TRASH_EMPTY_CONFIRM_REQUIRED", "清空回收站必须显式传 confirm='EMPTY_TRASH'")
        ws = _effective_workspace()
        td = _get_trash_dir()
        if ws is None or td is None or td == ws or not _is_within_path(td, ws):
            return self._error_json(403, "TRASH_DIR_FORBIDDEN", "回收站目录必须在 workspace 下")
        removed = []
        failed = []
        total_bytes = 0
        with _BUILD_LOCK:
            if td.is_dir():
                try:
                    children = sorted(td.iterdir())
                except Exception as exc:  # noqa: BLE001
                    return self._error_json(500, "TRASH_LIST_ERROR", str(exc))
                for child in children:
                    if child.name == _TRASH_AUDIT_NAME:
                        continue
                    try:
                        if child.is_symlink():
                            continue
                        if child.is_file() and child.name.endswith(".trash-meta.json"):
                            child.unlink()
                            continue
                        if not child.is_dir() or not (child / "target.json").is_file():
                            continue
                        rp = child.resolve()
                        if rp.parent != td or not _is_within_path(rp, td):
                            failed.append({"path": str(child), "error": "路径越界"})
                            continue
                        meta = _read_target_manifest(rp)
                        name = _project_display_name(rp, meta)
                        try:
                            try:
                                raw_meta = json.loads((rp / _TRASH_META_NAME).read_text(encoding="utf-8"))
                                if isinstance(raw_meta, dict) and raw_meta.get("name"):
                                    name = str(raw_meta.get("name"))
                            except Exception:
                                pass
                            nbytes = dal.dir_size_bytes(rp)
                            _remove_tree_force(rp)
                            removed.append({"name": name, "path": str(rp), "bytes": nbytes})
                            total_bytes += nbytes
                        except Exception as exc:  # noqa: BLE001
                            failed.append({"path": str(rp), "error": str(exc)})
                    except Exception as exc:  # noqa: BLE001
                        failed.append({"path": str(child), "error": str(exc)})
            now = _now_iso()
            if removed or failed:
                try:
                    _append_audit(td, {"ts": now, "op": "empty_trash",
                                       "removed": len(removed), "failed": len(failed),
                                       "bytes": total_bytes, "by": _MANAGE_BY})
                except Exception:
                    pass
            _invalidate_caches(include_targets=True)
        return self._json({"ok": True, "removed": len(removed), "bytes": total_bytes,
                           "failed": failed, "items": removed, "emptied_at": now})

    def _api_project_rename(self, body):
        """修改项目显示名称：写入 target.json 的 display_name，不改目录名与逻辑 name。"""
        raw_path = body.get("path") if isinstance(body, dict) else None
        raw_name = body.get("name") if isinstance(body, dict) else None
        if not isinstance(raw_path, str) or not raw_path.strip():
            return self._error_json(400, "BAD_REQUEST", "缺少 path")
        if not isinstance(raw_name, str):
            return self._error_json(400, "BAD_REQUEST", "缺少 name")
        target, err = self._resolve_target_path(raw_path)
        if err:
            return self._error_json(403, "TARGET_NOT_ALLOWED", err)
        src = Path(target).resolve()
        name = re.sub(r"\s+", " ", raw_name).strip()
        if not name:
            return self._error_json(400, "BAD_NAME", "项目名称不能为空")
        if len(name) > _PROJECT_NAME_MAX:
            return self._error_json(400, "BAD_NAME", "项目名称不能超过 %d 个字符" % _PROJECT_NAME_MAX)
        if any(ord(ch) < 32 for ch in name):
            return self._error_json(400, "BAD_NAME", "项目名称不能包含控制字符")
        if not src.is_dir() or not (src / "target.json").is_file():
            return self._error_json(403, "NOT_A_PROJECT", "目标不是项目目录（缺少 target.json）")

        with _BUILD_LOCK:
            manifest = _read_target_manifest(src)
            if not (src / "target.json").is_file():
                return self._error_json(403, "NOT_A_PROJECT", "目标不是项目目录（缺少 target.json）")
            base_name = str(manifest.get("name") or src.name)
            old_name = str(manifest.get("display_name") or base_name)
            if name == base_name:
                manifest.pop("display_name", None)
            else:
                manifest["display_name"] = name
            tmp = src / ("target.json.tmp-%d-%d" % (os.getpid(), threading.get_ident()))
            try:
                tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                               encoding="utf-8")
                os.replace(str(tmp), str(src / "target.json"))
            except Exception as exc:  # noqa: BLE001
                try:
                    if tmp.exists():
                        tmp.unlink()
                except Exception:
                    pass
                return self._error_json(500, "RENAME_ERROR", str(exc))
            now = _now_iso()
            td = _get_trash_dir()
            if td is not None and old_name != name:
                try:
                    _append_audit(td, {"ts": now, "op": "rename", "name": name,
                                       "old_name": old_name, "path": str(src),
                                       "by": _MANAGE_BY})
                except Exception:
                    pass
            _invalidate_caches(include_targets=True)

        return self._json({"ok": True, "path": str(src), "name": name,
                           "base_name": base_name,
                           "display_name": str(manifest.get("display_name") or ""),
                           "renamed_at": now})

    def log_message(self, fmt, *args):  # noqa: A003
        try:
            msg = fmt % args
        except Exception:
            msg = fmt
        if " 500 " in msg or " 403 " in msg:
            import sys
            sys.stderr.write("[apf-dashboard] %s\n" % msg)


def main(argv=None):
    ap = argparse.ArgumentParser(description="APF Dashboard V3（打开即全权限 · 回收站/彻底删除/项目改名）")
    ap.add_argument("--target", default="",
                    help="target 目录或共享库项目 slug（缺省取配置 default_project / 最近项目）")
    ap.add_argument("--project", default="",
                    help="共享项目库项目 slug")
    ap.add_argument("--workspace", default="",
                    help="可选：扫描项目库（缺省取统一共享库根 ~/.apf/config.json）")
    ap.add_argument("--trash-dir", default="",
                    help="可选：回收站目录（必须在 workspace 内；默认 <workspace>/_trash）")
    ap.add_argument("--port", type=int, default=(
        runtime_env.dashboard_port() if runtime_env else 8799), help="本地端口（默认 8799）")
    ap.add_argument("--instance-tag", default="",
                    help="受管实例标识（仅用于父进程安全识别/回收遗留实例，不参与鉴权）")
    ap.add_argument("--open", action="store_true", help="启动后自动打开默认浏览器")
    ap.add_argument("--stdio-keys", action="store_true",
                    help="从 stdin 首行读取 {bridge_key, ui_token, lease_key} 握手 JSON（兼容显式开关）")
    args = ap.parse_args(argv)

    raw_target = str(args.target or os.environ.get("APF_TARGET") or "").strip()
    raw_project = str(args.project or os.environ.get("APF_PROJECT") or "").strip()
    explicit_workspace = str(args.workspace or "").strip()
    # 显式 --workspace 时只按该工作区工作：允许空工作区启动，且不落到共享库默认项目。
    if not raw_target and not raw_project and not explicit_workspace and runtime_env is not None:
        dp = runtime_env.default_project()
        if dp:
            raw_project = dp
        else:
            projects = runtime_env.list_projects()
            if projects:
                raw_target = str(projects[0].get("path") or "")
    resolved = None
    if raw_target or raw_project:
        if runtime_env is not None:
            resolved = runtime_env.resolve_target_arg(target=raw_target or None,
                                                      project=raw_project or None)
        elif raw_target:
            resolved = Path(raw_target).expanduser().resolve()
    if resolved is None and not explicit_workspace:
        raise SystemExit("缺少 --target / --project，且共享库中没有可用项目")
    target = str(resolved) if resolved is not None else ""
    if target and not Path(target).is_dir():
        raise SystemExit("target 目录不存在：%s" % target)
    workspace = str(Path(explicit_workspace).expanduser().resolve()) if explicit_workspace else ""
    if not workspace and target and runtime_env is not None:
        lib = runtime_env.library_root()
        if runtime_env.is_within(target, lib) and lib.is_dir():
            workspace = str(lib)
    if workspace and not Path(workspace).is_dir():
        raise SystemExit("workspace 目录不存在：%s" % workspace)
    effective_ws = Path(workspace).resolve() if workspace else Path(target).parent.resolve()
    if args.trash_dir:
        trash_dir = Path(args.trash_dir).expanduser().resolve()
    else:
        trash_dir = (effective_ws / "_trash").resolve()
    if trash_dir == effective_ws or not _is_within_path(trash_dir, effective_ws):
        raise SystemExit("trash 目录必须在 workspace 内：%s" % trash_dir)

    _CONFIG["target"] = target
    _CONFIG["workspace"] = workspace
    _CONFIG["trash_dir"] = str(trash_dir)
    _CONFIG["extra_roots"] = []
    _SHUTDOWN.clear()
    _invalidate_caches(include_targets=True)

    # 先完成 stdin 钥匙握手（5s 超时保护，超时/EOF 降级独立模式），再开始监听端口
    _handshake = _read_stdin_handshake(timeout=5.0)
    configure_auth(_handshake)
    _AUTH["instance_tag"] = str(getattr(args, "instance_tag", "") or "")

    httpd = ThreadingHTTPServer(("127.0.0.1", int(args.port)), DashboardHandler)
    httpd.daemon_threads = True
    url = "http://127.0.0.1:%d/" % int(args.port)
    print("APF Dashboard V3 (auth-protocol=1; trash + purge + rename) -> %s" % url, flush=True)
    print("managed=%s" % _AUTH.get("managed"), flush=True)
    print("target: %s" % (target or "(none)"), flush=True)
    print("workspace: %s" % (workspace or "(none)"), flush=True)
    print("trash: %s" % trash_dir, flush=True)
    print("令牌文件位置：%s" % (_TOKEN_FILE_PATH or str(_token_file_target())), flush=True)
    if args.open:
        _open_url = url + "#token=" + str(_AUTH.get("ui_token") or "")
        try:
            threading.Timer(0.4, lambda: webbrowser.open(_open_url)).start()
        except Exception:
            pass

    def _request_stop(signum, frame):  # noqa: ARG001
        _SHUTDOWN.set()
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    try:
        signal.signal(signal.SIGINT, _request_stop)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _request_stop)
        if hasattr(signal, "SIGBREAK"):
            signal.signal(signal.SIGBREAK, _request_stop)
    except Exception:
        pass
    try:
        threading.Thread(target=_mproxy_idle_watchdog_loop, name="mproxy-idle-watchdog",
                         daemon=True).start()
    except Exception:
        pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止 APF Dashboard...")
    finally:
        _SHUTDOWN.set()
        httpd.server_close()
        try:
            _stop_all_project_captures()
        except Exception:
            pass


if __name__ == "__main__":
    main()