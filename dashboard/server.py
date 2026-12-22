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
import json
import fastjson
import mimetypes
import os
import re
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
_BUILD_LOCK = threading.Lock()
_CONFIG = {"target": "", "workspace": "", "trash_dir": "", "extra_roots": []}
_SHUTDOWN = threading.Event()
_SNAP_CACHE = {}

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
    """同一 target 的 SSE/轮询共享短时缓存，避免多个连接重复构建快照造成锁竞争。"""
    with _BUILD_LOCK:
        now = time.monotonic()
        entry = _SNAP_CACHE.get(target)
        if entry and (now - entry["ts"]) < max_age:
            return entry["snap"]
        snap = dal.build_snapshot(target)
        try:
            from dashboard import v2 as dal_v2
            snap = dal_v2.build_v2(target, snap)
        except Exception:
            # 适配层失败时退回 v1，保证快照接口可用
            pass
        _SNAP_CACHE[target] = {"ts": time.monotonic(), "snap": snap}
        return snap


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


POST_ROUTES = ("/api/project/trash", "/api/project/restore",
               "/api/project/purge", "/api/trash/empty", "/api/project/rename",
               "/api/intent/budget", "/api/intent/pause", "/api/worker/add",
               "/api/role/rotate", "/api/planner/remind", "/api/mission/update",
               "/api/dsh/claim", "/api/dsh/assign", "/api/dsh/attach", "/api/dsh/assignment",
               "/api/dsh/heartbeat", "/api/dsh/usage",
               "/api/dsh/record", "/api/dsh/finish", "/api/dsh/release",
               "/api/dsh/standard")


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "APFDashboard/0.3"
    protocol_version = "HTTP/1.1"

    # ------------------------------------------------------------------ 输出
    def _send_bytes(self, body: bytes, status: int, content_type: str,
                    extra_headers: dict | None = None):
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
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

    # ------------------------------------------------------------------ 路由
    def do_GET(self):  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query or "")

        if path in ("/", "/index.html"):
            return self._serve_static("index.html")
        if path.startswith("/static/"):
            return self._serve_static(path[len("/static/"):])
        if path == "/api/health":
            return self._json({"ok": True, "service": "apf-dashboard",
                               "version": "0.3.0", "readonly": False,
                               "manage": True,
                               "workspace": str(_CONFIG.get("workspace") or ""),
                               "target": str(_CONFIG.get("target") or ""),
                               "pid": os.getpid()})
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
        return self._error_json(404, "NOT_FOUND", "unknown path: %s" % path)

    def do_POST(self):  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        if path not in POST_ROUTES:
            return self._error_json(404, "NOT_FOUND", "unknown path: %s" % path)
        body, err = self._read_json_body()
        if err:
            status, code, message = err
            return self._error_json(status, code, message)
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
        return self._api_control_action(path, body)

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
            return None, (400, "BAD_REQUEST", "请求体为空")
        if length > _BODY_LIMIT:
            self.close_connection = True
            return None, (413, "PAYLOAD_TOO_LARGE", "请求体超过 8KB 限制")
        try:
            raw = self.rfile.read(length)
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

    def _api_control_action(self, path, body):
        target, err = self._resolve_target_body(body)
        if err:
            return self._error_json(403, "TARGET_NOT_ALLOWED", err)
        try:
            from dashboard import actions
        except Exception as exc:  # noqa: BLE001
            return self._error_json(500, "ACTION_MODULE_ERROR", str(exc))
        try:
            if path == "/api/intent/budget":
                out = actions.adjust_budget(
                    target, body.get("intent_id"),
                    extend=body.get("extend", 100),
                    reason=body.get("reason") or "用户从控制台追加",
                    resume=bool(body.get("resume")))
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
                out = actions.update_mission(target, body.get("mission") or body)
            elif path == "/api/dsh/claim":
                out = actions.dsh_claim(
                    target, body.get("intent_id"), body.get("agent"),
                    ttl=body.get("ttl"))
            elif path == "/api/dsh/assign":
                out = actions.dsh_assign(
                    target, body.get("intent_id"), planner=body.get("planner") or "",
                    request_id=body.get("request_id") or "",
                    worker_hint=body.get("worker_hint") or "")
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
                out = actions.dsh_record(
                    target, body.get("intent_id"), body.get("agent"),
                    kind=body.get("kind") or "evidence",
                    payload=body.get("payload") or {},
                    related_intent_id=body.get("related_intent_id") or "",
                    force_new_finding=bool(body.get("force_new_finding")),
                    agent_pid=body.get("agent_pid"))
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
            with _BUILD_LOCK:
                _SNAP_CACHE.clear()
            return self._json(out)
        except ValueError as exc:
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
            with _BUILD_LOCK:
                items = _list_targets(include_stats=True)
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
            _SNAP_CACHE.clear()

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
            _SNAP_CACHE.clear()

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
            _SNAP_CACHE.clear()

        out = {"ok": True, "path": str(p), "name": name, "bytes": nbytes,
               "purged_at": now}
        if audit_error:
            out["audit_error"] = audit_error
        return self._json(out)

    def _api_trash_empty(self, body):
        """清空回收站内全部项目目录与旁路元数据，保留 audit.jsonl。"""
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
            _SNAP_CACHE.clear()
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
            _SNAP_CACHE.clear()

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
    ap.add_argument("--open", action="store_true", help="启动后自动打开默认浏览器")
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
    _SNAP_CACHE.clear()

    httpd = ThreadingHTTPServer(("127.0.0.1", int(args.port)), DashboardHandler)
    httpd.daemon_threads = True
    url = "http://127.0.0.1:%d/" % int(args.port)
    print("APF Dashboard V3 (full access; trash + purge + rename) -> %s" % url)
    print("target: %s" % (target or "(none)"))
    print("workspace: %s" % (workspace or "(none)"))
    print("trash: %s" % trash_dir)
    if args.open:
        try:
            threading.Timer(0.4, lambda: webbrowser.open(url)).start()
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
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止 APF Dashboard...")
    finally:
        _SHUTDOWN.set()
        httpd.server_close()


if __name__ == "__main__":
    main()