#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dashboard.dal —— APF Dashboard 的只读数据访问层（DAL）。

设计铁律（见 dashboard-design/DESIGN.md）：
  * 不在 target 目录写任何东西：SQLite 使用 mode=ro + query_only；
    不调用 state.export_views / state.connect / roles_runtime.reap_orphan_intents；
  * 业务结论（reportable / severity / conclusion / can_close / coverage）只复用
    框架现有函数（reporting.edusrc.enrich_findings、body_api.can_close、
    host_mode.next_action(tick=False)、recon.coverage.compute），DAL 只做聚合；
  * 对外字段白名单：不输出 token_hash / token 明文 / auth/session.json /
    evidence/raw / 原始 cookie。

`build_snapshot(target)` 返回稳定 schema `apf-dashboard/v1`，前端只消费这一个对象。
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import time
from collections import deque
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import read_context  # noqa: E402

SCHEMA = "apf-dashboard/v1"
_UNKNOWN_TS = 0.0


def _row_is_reported(row):
    """估算行（used_reported）：不扣配额，也不计入效率/探测次数。"""
    try:
        import ledger as _ledger
        return bool(_ledger.is_reported_usage(row))
    except Exception:
        return (str(row.get("usage_kind") or "").strip().lower() == "reported"
                or (str(row.get("source") or "").lower() == "dsh"
                    and not str(row.get("usage_kind") or "").strip()))


def _collect_capture_status(tpath: Path, active_path: Path | None = None) -> dict:
    """判定当前预算来源是否为 mproxy 实际流量（WP-1 出站计量闭环）。

    多项目并行：优先按目标自己的代理注册/recorder.json 识别，不能只看全局
    active-proxy.json 单槽，否则后启动的项目会被误报“未检测到 mproxy”。
    """
    tpath = Path(tpath).resolve()
    out = {
        "active": False, "proxy_port": 0, "listen": "", "target": "",
        "budget_source": "reported_only",
        "budget_source_cn": "仅 DSH 估算（used_reported，不扣配额）",
        "detail": "未检测到匹配当前目标的 mproxy 捕获代理；当前只有 DSH 估算，不构成实测闭环",
        "recorder_status": "",
        "idle_timeout_sec": 0,
        "last_activity_at": "",
        "busy": False,
        "busy_reason": "",
    }
    rec = _read_json(tpath / "inventory" / "proxy-logs" / "recorder.json", {}) or {}
    rec_running = False
    if isinstance(rec, dict) and rec:
        out["recorder_status"] = str(rec.get("status") or "")
        rec_running = out["recorder_status"] == "running"
        try:
            out["proxy_port"] = _as_int(rec.get("port"))
        except Exception:
            out["proxy_port"] = 0
        out["listen"] = str(rec.get("listen") or "")
        out["target"] = str(rec.get("target") or "")
    active = {}
    try:
        from capture import proxy_hooks as _proxy_hooks
        active = _proxy_hooks.active_state_for(tpath) or {}
    except Exception:
        active = {}
    if not active and active_path:
        # 兼容旧调用方显式传入的 active-proxy 路径
        candidate = _read_json(Path(active_path), {}) or {}
        if isinstance(candidate, dict) and candidate.get("target"):
            try:
                if str(Path(str(candidate.get("target"))).resolve()).lower() == str(tpath).lower():
                    active = candidate
            except Exception:
                pass
    host = str(active.get("host") or rec.get("host") or "127.0.0.1")
    port = _as_int(active.get("port")) or _as_int(rec.get("port"))
    if active or rec_running:
        out["proxy_port"] = port
        out["listen"] = "%s:%s" % (host, port) if port else out["listen"]
        out["target"] = str(active.get("target") or rec.get("target") or tpath)
    port_open = False
    if port > 0:
        import socket
        try:
            with socket.create_connection((host, port), timeout=0.05):
                port_open = True
        except Exception:
            port_open = False
    if port > 0 and port_open and (rec_running or active):
        out["active"] = True
        out["budget_source"] = "mproxy_actual"
        out["budget_source_cn"] = "mproxy 实际流量（used_actual 唯一扣配额来源）"
        out["detail"] = "mproxy %s 正在监听，预算按旁路实际流量扣减" % out["listen"]
    elif port > 0:
        out["detail"] = "本目标 mproxy 端口 %s 未监听（mproxy 可能已崩溃）；当前预算退化为仅估算" % out["listen"]
    # mproxy 空闲自动停信息（看门狗状态展示用；失败不影响快照主流程）。
    try:
        from capture import idle_stop as _idle_stop
        ev = _idle_stop.evaluate(tpath)
        out["idle_timeout_sec"] = int(ev.get("timeout_sec") or 0)
        out["busy"] = bool(ev.get("busy"))
        out["busy_reason"] = str(ev.get("busy_reason") or "")
        last_ts = float(ev.get("last_activity_at") or 0)
        if last_ts > 0:
            out["last_activity_at"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(last_ts))
    except Exception:
        pass
    return out


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------
def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _read_json(path: Path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _read_jsonl(path: Path, limit: int | None = None):
    p = Path(path)
    if not p.exists():
        return []
    rows = []
    try:
        with p.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if isinstance(obj, dict):
                    rows.append(obj)
    except Exception:
        return rows
    if limit is not None and len(rows) > limit:
        return rows[-limit:]
    return rows


def _tail_jsonl(path: Path, limit: int = 250):
    p = Path(path)
    if not p.exists():
        return []
    buf = deque(maxlen=limit)
    try:
        with p.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if isinstance(obj, dict):
                    buf.append(obj)
    except Exception:
        return list(buf)
    return list(buf)


def _parse_list(value):
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        try:
            out = json.loads(text)
            return out if isinstance(out, list) else []
        except Exception:
            return [x.strip() for x in text.split(",") if x.strip()]
    return []


def _parse_ts(value) -> float:
    if value is None or value == "":
        return _UNKNOWN_TS
    if isinstance(value, (int, float)):
        try:
            return float(value)
        except Exception:
            return _UNKNOWN_TS
    text = str(value).strip()
    try:
        return float(text)
    except Exception:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt).timestamp()
        except Exception:
            continue
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except Exception:
        return _UNKNOWN_TS


def _short(value, limit: int = 240) -> str:
    text = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)] + "…"


def _as_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def _as_float(value, default: float = 0.0) -> float:
    try:
        return float(value)
    except Exception:
        return default


def _ensure_target_allowed(tpath: Path):
    """用户显式指定的 target 应可被只读打开；若不在默认 workspace 根下，补进 APF_WORKSPACE。"""
    try:
        import runtime_env
        roots = runtime_env.workspace_roots()
        rp = tpath.resolve()
        if any(rp == r or r in rp.parents for r in roots):
            return
    except Exception:
        pass
    existing = str(os.environ.get("APF_WORKSPACE") or "").strip()
    if existing:
        parts = [p for p in existing.split(os.pathsep) if p.strip()]
    else:
        parts = []
        try:
            import runtime_env
            parts = [str(r) for r in runtime_env.workspace_roots()]
        except Exception:
            pass
    parent = str(tpath.resolve().parent)
    if parent not in parts:
        parts.append(parent)
    os.environ["APF_WORKSPACE"] = os.pathsep.join(parts)


def _open_ro(target) -> sqlite3.Connection:
    """只读 SQLite 连接；库不存在时抛异常，绝不创建新库。

    WAL 不存在时追加 immutable=1，避免 SQLite 读连接去创建/改动 -shm 索引；
    存在非空 -wal 时保留普通 mode=ro，确保能读到尚未 checkpoint 的实时数据。
    """
    db = Path(target) / "state.db"
    if not db.exists():
        raise FileNotFoundError("state.db 不存在: %s" % db)
    wal = db.with_name(db.name + "-wal")
    immutable = not (wal.exists() and wal.stat().st_size > 0)
    uri = db.resolve().as_uri() + ("?mode=ro&immutable=1" if immutable else "?mode=ro")
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA busy_timeout=5000")
    except sqlite3.DatabaseError:
        pass
    return conn


# ---------------------------------------------------------------------------
# 只读调用框架函数：替换会落盘的钩子
# ---------------------------------------------------------------------------
@contextmanager
def _readonly_framework():
    """在调用框架只读函数期间，临时屏蔽已知会写盘的内部钩子。

    只修改当前进程内的函数引用，不修改任何框架源码与 target 文件。
    """
    import state
    import goals
    import campaign
    import roles_runtime

    saved = []

    def patch(mod, name, value):
        saved.append((mod, name, getattr(mod, name)))
        setattr(mod, name, value)

    def goals_read(target):
        data = goals._read(target)
        if not (data.get("goals") or []):
            data = dict(data or {})
            data["schema"] = data.get("schema") or goals.SCHEMA
            data["goals"] = [goals._goal(
                goals.DEFAULT_TEXT, metric="routes_exhausted_with_reasons")]
        return data

    def reconcile_ro(target):
        """state.reconcile 的只读等价物：算差异但不 sync/不写 JSON。"""
        try:
            import state as state_mod
            return state_mod.reconcile_readonly(target)
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc), "ok": False, "diffs": 0}

    # v8.4.3：不再 patch state.connect。所有只读链路已改用显式 connect_readonly /
    # intent_list(sync=False) / yield_stats；全局 monkeypatch 在多线程服务器里会
    # 把其他请求的写连接也劫持成只读。
    patch(state, "reconcile", reconcile_ro)
    patch(goals, "ensure_default", goals_read)
    patch(goals, "load", goals_read)
    patch(campaign, "load", lambda target: campaign._read(target))
    patch(roles_runtime, "reap_orphan_intents", lambda target: None)
    try:
        yield
    finally:
        for mod, name, old in reversed(saved):
            try:
                setattr(mod, name, old)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# 各面板数据
# ---------------------------------------------------------------------------
def _load_graph_nodes(target: Path):
    try:
        import graph as graph_mod
        nodes = graph_mod.load(str(target))
        return nodes if isinstance(nodes, dict) else {}
    except Exception:
        return {}


def _collect_intents(target: Path, graph_nodes, warnings):
    """state.db.intents 与 graph intent 节点合并。graph 是 intent 唯一写源。"""
    import state

    rows = {}
    db_rows = {}
    try:
        conn = _open_ro(target)
        try:
            tables = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "intents" in tables:
                for r in conn.execute("SELECT * FROM intents").fetchall():
                    d = dict(r)
                    iid = str(d.get("id") or "")
                    if iid:
                        db_rows[iid] = d
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        warnings.append("intents 读取 state.db 失败，降级 graph：%s" % _short(exc, 160))

    rows.update(db_rows)
    for nid, node in (graph_nodes or {}).items():
        if node.get("kind") != "intent":
            continue
        try:
            proj = state._project_intent_row(node)
        except Exception:
            continue
        iid = str(proj.get("id") or nid)
        pl = node.get("payload") or {}
        proj["summary"] = _short(pl.get("summary") or pl.get("why") or "", 240)
        proj["why"] = _short(pl.get("why") or "", 200)
        proj["goal_id"] = str(pl.get("goal_id") or "")
        proj["created_at"] = str(node.get("created_at") or "")
        proj["completed_at"] = str(node.get("completed_at") or "")
        node_state = str(node.get("state") or "")
        proj["node_state"] = node_state
        if node_state == "quarantined":
            proj["status"] = "quarantined"
        proj["assignment_id"] = str(pl.get("assignment_id") or pl.get("quarantined_assignment_id") or "")
        proj["assignment_state"] = str(pl.get("assignment_state") or "")
        proj["assignment_request_id"] = str(pl.get("request_id") or "")
        proj["planner_assignment"] = bool(pl.get("planner_assignment"))
        proj["quarantine_reason"] = str(pl.get("quarantine_reason") or "")
        rows[iid] = proj

    out = []
    for iid, d in rows.items():
        status = str(d.get("status") or "proposed")
        lease_raw = str(d.get("lease_until") or "")
        lease_ts = _parse_ts(lease_raw)
        now = time.time()
        hb_ts = _parse_ts(str(d.get("heartbeat_at") or ""))
        out.append({
            "id": iid,
            "status": status,
            "test_class": str(d.get("test_class") or ""),
            "priority": _as_int(d.get("priority")),
            "owner": str(d.get("owner") or ""),
            "budget": _as_int(d.get("budget")),
            "attempts": _as_int(d.get("attempts")),
            "verdict": str(d.get("verdict") or ""),
            "lease_remaining_sec": (max(0, int(lease_ts - now)) if lease_ts else 0),
            "heartbeat_age_sec": (max(0, int(now - hb_ts)) if hb_ts else None),
            "parent_ids": _parse_list(d.get("parent_ids_json") or d.get("parent_ids")),
            "summary": _short(d.get("summary") or d.get("why") or "", 240),
            "goal_id": str(d.get("goal_id") or ""),
            "created_at": str(d.get("created_at") or d.get("updated_at") or ""),
            "completed_at": str(d.get("completed_at") or ""),
            "updated_at": str(d.get("updated_at") or ""),
            "evidence": _parse_list(d.get("evidence_json") or d.get("evidence")),
            "trace": _parse_list(d.get("trace_json") or d.get("trace")),
            "assignment_id": str(d.get("assignment_id") or ""),
            "assignment_state": str(d.get("assignment_state") or ""),
            "assignment_request_id": str(d.get("assignment_request_id") or ""),
            "planner_assignment": bool(d.get("planner_assignment")),
            "quarantine_reason": str(d.get("quarantine_reason") or ""),
        })

    def _sort_key(it):
        st = it["status"].lower()
        rank = 0 if st in ("running", "claimed", "in_progress") else (
            1 if st in ("open", "proposed", "approved") else 2)
        return (rank, -it["priority"], it["updated_at"] or "", it["id"])

    out.sort(key=_sort_key)
    counts = {"open": 0, "running": 0, "done": 0, "blocked": 0,
              "exhausted": 0, "paused": 0, "stopped": 0, "quarantined": 0}
    for it in out:
        st = it["status"].lower()
        if st in ("open", "proposed", "approved"):
            counts["open"] += 1
        elif st in ("running", "claimed", "in_progress"):
            counts["running"] += 1
        elif st in ("done", "completed", "confirmed", "ruled_out"):
            counts["done"] += 1
        elif st == "blocked":
            counts["blocked"] += 1
        elif st == "exhausted":
            counts["exhausted"] += 1
        elif st == "paused":
            counts["paused"] += 1
        elif st in ("stopped", "abandoned", "cancelled", "canceled"):
            counts["stopped"] += 1
        elif st == "quarantined":
            counts["quarantined"] += 1
        else:
            counts["open"] += 1
    return out, counts


def _collect_traces(target: Path, warnings):
    rows = []
    try:
        conn = _open_ro(target)
        try:
            tables = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "traces" in tables:
                for r in conn.execute(
                        "SELECT ts,intent_id,agent,kind,text,evidence "
                        "FROM traces ORDER BY id DESC LIMIT 200").fetchall():
                    rows.append(dict(r))
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        warnings.append("traces 读取失败：%s" % _short(exc, 160))
    rows.reverse()
    return rows


def _finding_evidence_count(f):
    ev = _parse_list(f.get("evidence_json"))
    if not ev:
        ev = _parse_list(f.get("evidence"))
    gate = f.get("gate") if isinstance(f.get("gate"), dict) else {}
    seg = gate.get("segments") if isinstance(gate.get("segments"), dict) else {}
    return max(len(ev), sum(1 for v in seg.values() if v))


_EVIDENCE_PREFIXES = ("evidence/", "recon/", "inventory/")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(token|password|passwd|pwd|secret|cookie|authorization|session|api[_-]?key)"
    r"(\s*[:=]\s*)([^\s,;，；]+)")
_AUTH_COOKIE_RE = re.compile(r"(?i)\b(authorization|cookie)\s*[:=]\s*[^\n]+")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]+")


def _redact_segment_text(text) -> str:
    s = str(text or "")
    s = _AUTH_COOKIE_RE.sub(r"\1: [redacted]", s)
    s = _BEARER_RE.sub("Bearer [redacted]", s)
    s = _SECRET_ASSIGN_RE.sub(lambda m: "%s%s[redacted]" % (m.group(1), m.group(2)), s)
    return _short(s, 180)


def _redact_evidence_text(text, limit=1200) -> str:
    """较长摘要脱敏：凭据赋值/Authorization/Cookie/Bearer 一律抹掉。"""
    s = str(text or "")
    s = _AUTH_COOKIE_RE.sub(r"\1: [redacted]", s)
    s = _BEARER_RE.sub("Bearer [redacted]", s)
    s = _SECRET_ASSIGN_RE.sub(lambda m: "%s%s[redacted]" % (m.group(1), m.group(2)), s)
    return _short(s, limit)


def _iter_evidence_refs(f):
    """从 finding 的 evidence_json / evidence 中提取候选路径。

    只处理字符串或带 path/file/... 的对象；不读取文件内容。
    """
    for key in ("evidence_json", "evidence"):
        if key not in f:
            continue
        val = f.get(key)
        if isinstance(val, str):
            text = val.strip()
            if not text:
                continue
            try:
                parsed = json.loads(text)
            except Exception:
                parsed = [text]
        elif isinstance(val, list):
            parsed = val
        else:
            continue
        if isinstance(parsed, str):
            parsed = [parsed]
        if not isinstance(parsed, list):
            continue
        for item in parsed:
            if isinstance(item, str):
                yield item
            elif isinstance(item, dict):
                for k in ("path", "file", "rel", "evidence", "ref", "artifact"):
                    v = item.get(k)
                    if isinstance(v, str) and v.strip():
                        yield v
                        break


def _collect_evidence_paths(target: Path, f) -> list[str]:
    """白名单内的 target 相对证据路径；排除 evidence/raw 与任何越界/非法项。"""
    try:
        import target_paths
    except Exception:
        return []
    out = []
    seen = set()
    for raw in _iter_evidence_refs(f):
        s = str(raw or "").strip()
        if not s or "\n" in s or "\r" in s or "://" in s:
            continue
        # 只接受相对路径：绝对路径（POSIX / Windows / UNC）一律忽略
        if s.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:[\\/]", s):
            continue
        try:
            rel = target_paths.safe_rel(str(target), s)
        except Exception:
            continue
        rel = str(rel or "").replace("\\", "/").strip()
        while rel.startswith("./"):
            rel = rel[2:]
        if not rel:
            continue
        low = rel.lower()
        if low == "evidence/raw" or low.startswith("evidence/raw/"):
            continue
        if not any(low.startswith(prefix) for prefix in _EVIDENCE_PREFIXES):
            continue
        if rel in seen:
            continue
        seen.add(rel)
        out.append(rel)
        if len(out) >= 40:
            break
    return out


def _collect_segments(f) -> dict:
    """三段证据的布尔/脱敏摘要（不回显原文凭据）。"""
    gate = f.get("gate") if isinstance(f.get("gate"), dict) else {}
    seg = gate.get("segments") if isinstance(gate.get("segments"), dict) else {}
    if not seg:
        raw = f.get("gate_json")
        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and isinstance(parsed.get("segments"), dict):
                    seg = parsed["segments"]
            except Exception:
                seg = {}
    out = {}
    for key in ("sink", "entry", "controllability"):
        val = seg.get(key)
        if isinstance(val, dict):
            summary = val.get("summary") or val.get("value") or ""
            present = bool(val.get("present", val.get("ok", bool(str(summary).strip()))))
            summary_text = _redact_segment_text(summary) if present else ""
        elif isinstance(val, bool):
            present = val
            summary_text = ""
        else:
            text = str(val or "").strip()
            present = bool(text)
            summary_text = _redact_segment_text(text) if present else ""
        out[key] = {"present": present, "summary": summary_text}
    return out


def _collect_findings(target: Path, warnings, degraded):
    """只读合并 findings：state.db + graph find/finding，再走 DSH 漏洞标准 enrich。"""
    from reporting import standard as std_mod

    rows = []
    db_ok = False
    try:
        conn = _open_ro(target)
        try:
            tables = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "findings" in tables:
                rows = [dict(r) for r in conn.execute(
                    "SELECT * FROM findings ORDER BY id").fetchall()]
                db_ok = True
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        warnings.append("findings 读取 state.db 失败，尝试 findings.json/graph：%s"
                        % _short(exc, 160))

    try:
        import state
        graph_rows = state._graph_find_rows(str(target))
    except Exception as exc:  # noqa: BLE001
        graph_rows = []
        warnings.append("graph findings 合并失败：%s" % _short(exc, 160))

    seen = {str(r.get("id") or "") for r in rows if r.get("id")}
    graph_by_id = {}
    for row in graph_rows:
        fid = str(row.get("id") or "")
        if not fid:
            continue
        graph_by_id[fid] = row
        if fid not in seen:
            seen.add(fid)
            rows.append(row)
        else:
            # DB 行与 graph 行同 id 时补全 DB 缺失的摘要/分类等只读字段
            for db_row in rows:
                if str(db_row.get("id") or "") != fid:
                    continue
                for k in ("summary", "endpoint", "param", "category",
                          "severity", "title", "evidence", "gate_json", "note"):
                    if not db_row.get(k) and row.get(k):
                        db_row[k] = row[k]
                break

    # evidence/finds/<id>.json 里保存了完整 note/url/verdict；graph 节点可能只有摘要索引
    find_details = {}
    for fid in list(seen):
        if not fid or "/" in fid or "\\" in fid or ".." in fid:
            continue
        p = target / "evidence" / "finds" / (fid + ".json")
        try:
            if not p.is_file():
                continue
            raw = _read_json(p, {}) or {}
            dat = raw.get("data") if isinstance(raw.get("data"), dict) else raw
            if isinstance(dat, dict):
                find_details[fid] = dat
        except Exception:
            continue
    for row in rows:
        fid = str(row.get("id") or "")
        dat = find_details.get(fid) or {}
        if not dat:
            continue
        if not row.get("endpoint"):
            row["endpoint"] = str(dat.get("endpoint") or dat.get("url") or "")
        if not row.get("category"):
            row["category"] = str(dat.get("category") or "")
        if not row.get("title"):
            row["title"] = str(dat.get("title") or "")
        verdict = str(dat.get("verdict") or "").strip()
        if verdict in ("confirmed", "ruled_out", "open_proof_gap", "pending"):
            row["status"] = verdict

    if not db_ok and not rows:
        snap = _read_json(target / "findings.json", {}) or {}
        fallback = snap.get("findings") if isinstance(snap, dict) else None
        if isinstance(fallback, list) and fallback:
            rows = [dict(r) for r in fallback if isinstance(r, dict)]
            degraded["fallback"] = "findings.json"
            warnings.append("state.db 不可用，findings 已降级读 findings.json")

    # 统一 enrich：与 state.export / reporting.collect 同一套 DSH 漏洞标准，纯函数不写盘
    try:
        rows = std_mod.enrich_findings(str(target), rows)
    except Exception as exc:  # noqa: BLE001
        warnings.append("findings enrich 失败，仅展示原始字段：%s" % _short(exc, 160))
        degraded["enriched"] = False

    try:
        import findings as findings_mod
        cwe_map = getattr(findings_mod, "CWE_MAP", {}) or {}
    except Exception:
        cwe_map = {}

    out = []
    for f in rows:
        fid = str(f.get("id") or "")
        if not fid:
            continue
        gate = f.get("gate") if isinstance(f.get("gate"), dict) else {}
        category = str(f.get("category") or f.get("vulnclass") or "")
        base_cat = category.split(".")[0].lower()
        cwe = str(f.get("cwe") or cwe_map.get(category.lower())
                  or cwe_map.get(base_cat) or "")
        missing = f.get("missing_segments")
        if missing is None:
            missing = gate.get("missing_segments") or []
        reasons = f.get("reportable_reasons")
        if reasons is None:
            reasons = gate.get("reasons") or []
        reportable = f.get("reportable")
        if isinstance(reportable, str):
            reportable = reportable.lower() in ("1", "true", "yes")
        else:
            reportable = bool(reportable)
        g = graph_by_id.get(fid) or {}
        detail = find_details.get(fid) or {}
        summary_raw = (g.get("summary") or f.get("summary")
                       or detail.get("note") or detail.get("summary") or "")
        if not summary_raw:
            note = str(f.get("note") or "")
            if note and not note.startswith("graph:") and not note.startswith("recorded via"):
                summary_raw = note
        summary = _redact_evidence_text(summary_raw, 1600)
        endpoint = str(f.get("endpoint") or g.get("endpoint")
                       or detail.get("endpoint") or detail.get("url") or "")
        out.append({
            "id": fid,
            "title": _short(f.get("title") or "finding", 400),
            "summary": summary,
            "status": str(f.get("status") or ""),
            "conclusion": str(f.get("conclusion") or gate.get("conclusion") or ""),
            "severity_final": str(f.get("severity_final") or f.get("severity") or ""),
            "severity_auto": str(f.get("severity_auto") or f.get("severity") or ""),
            "severity_legacy": str(f.get("severity") or ""),
            "reportable": reportable,
            "grade": str(f.get("grade") or gate.get("grade") or ""),
            "category": category,
            "test_class": str(f.get("test_class") or category),
            "cwe": cwe,
            "endpoint": _short(endpoint, 400),
            "param": str(f.get("param") or ""),
            "evidence_count": _finding_evidence_count(f),
            "evidence_paths": _collect_evidence_paths(target, f),
            "segments": _collect_segments(f),
            "missing_segments": [str(x) for x in _parse_list(missing)],
            "reportable_reasons": [_short(x, 220) for x in _parse_list(reasons)[:8]],
            "missing_fix": _short(f.get("missing_fix") or gate.get("missing_fix") or "", 300),
            "source": str(f.get("_source") or ("state.db" if db_ok else "findings.json")),
            "updated_at": str(f.get("updated_at") or ""),
        })

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out.sort(key=lambda x: (
        0 if x["reportable"] else 1,
        0 if x["status"] == "confirmed" else 1,
        sev_order.get(x["severity_final"].lower(), 9),
        x["id"],
    ))

    counts = {"confirmed": 0, "ruled_out": 0, "open_proof_gap": 0,
              "reportable": 0,
              "by_severity": {"critical": 0, "high": 0, "medium": 0,
                              "low": 0, "info": 0, "unknown": 0}}
    for f in out:
        st = f["status"]
        if st in counts:
            counts[st] += 1
        if f["reportable"]:
            counts["reportable"] += 1
        if st == "confirmed":
            sev = f["severity_final"].lower()
            if sev not in counts["by_severity"]:
                sev = "unknown"
            counts["by_severity"][sev] += 1
    return out, counts


def _collect_coverage(target: Path, graph_nodes, warnings, cov_raw=None):
    cov = cov_raw if isinstance(cov_raw, dict) and cov_raw else {}
    if not cov:
        try:
            from recon import coverage as cov_mod
            cov = cov_mod.compute(str(target)) or {}
        except Exception as exc:  # noqa: BLE001
            warnings.append("coverage 计算失败：%s" % _short(exc, 160))
            cov = {}

    verified_ids = set()
    verification_stats = {"total": 0, "confirm": 0, "dismiss": 0, "inconclusive": 0}
    for nid, n in (graph_nodes or {}).items():
        if n.get("kind") not in ("find", "finding"):
            continue
        pl = n.get("payload") or {}
        ver = n.get("verification") or pl.get("verification") or {}
        vres = str(ver.get("result") or "").lower()
        if vres:
            verification_stats["total"] += 1
            if vres in ("confirm", "confirmed"):
                verification_stats["confirm"] += 1
            elif vres in ("dismiss", "dismissed"):
                verification_stats["dismiss"] += 1
            else:
                verification_stats["inconclusive"] += 1
        if n.get("state") != "confirmed" or vres not in ("confirm", "confirmed"):
            continue
        verified_ids.add(str(pl.get("find_id") or pl.get("finding_id") or nid))
    probe_requests = 0
    try:
        pp = target / "probe-ledger.jsonl"
        if pp.exists():
            with pp.open("r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    if line.strip():
                        probe_requests += 1
    except Exception:
        pass

    expected = cov.get("expected_classes") or []
    tested = cov.get("tested_classes") or []
    untested = [c for c in expected if c not in set(tested)]
    blind = []
    if not expected:
        blind.append("尚无按类覆盖数据：还没有 intent.test_class 或 verdict 判据")
    else:
        blind.append("测试类分母来自已派 intent / 已落 verdict，非外部期望面；Planner 未想到的类不会出现")
    if cov.get("params_total", 0) > 0 and cov.get("params_tested", 0) == 0:
        blind.append("侦察图有参数但参数级判据为 0：端点 200 不等于参数覆盖")
    if cov.get("out_of_scope_refs"):
        blind.append("存在 %d 条范围外引用，未纳入测试" % len(cov.get("out_of_scope_refs") or []))
    try:
        proxy_flows = _read_jsonl(target / "inventory" / "proxy-logs" / "flows.jsonl")
        if proxy_flows:
            blind.append("检测到 %d 条 proxy 采集流量；V1 不计入 coverage，确认是否已导入 recon" % len(proxy_flows))
    except Exception:
        pass

    return {
        "endpoints": {
            "total": _as_int(cov.get("endpoints_total")),
            "reached": _as_int(cov.get("endpoints_reached")),
            "tested": _as_int(cov.get("endpoints_tested")),
            "with_params": _as_int(cov.get("endpoints_with_params")),
            "params_total": _as_int(cov.get("params_total")),
            "params_tested": _as_int(cov.get("params_tested")),
            "ratio": cov.get("coverage_ratio") or {},
        },
        "layers": {
            "observed": _as_int(cov.get("endpoints_reached")),
            "tested": _as_int(cov.get("endpoints_tested")),
            "verified": len(verified_ids),
        },
        "class": {
            "total": _as_int(cov.get("classes_total")),
            "tested": _as_int(cov.get("classes_tested")),
            "gap": _as_float(cov.get("class_gap")),
            "expected": expected,
            "tested_classes": tested,
            "untested": untested,
        },
        "gaps": _group_coverage_gaps(cov.get("gaps") or []),
        "blind_spots": blind,
        "out_of_scope_refs": len(cov.get("out_of_scope_refs") or []),
        "unknown": len(cov.get("unknown") or []),
        "activity": {
            "probe_requests": probe_requests,
            "verifier_reviews": verification_stats,
        },
    }


def _coverage_host(ref: str) -> str:
    try:
        from urllib.parse import urlsplit
        u = urlsplit(str(ref or ""))
        return (u.netloc or u.path or "未知目标").lower()
    except Exception:
        return "未知目标"


def _group_coverage_gaps(raw_gaps, limit=30):
    """把逐端点的 untested_endpoint 聚合成按主机的可读缺口。

    旧版把每个未测端点都摊成一条同样的 reason/next，前端只看前 30 条，
    看起来像一屏复制粘贴且看不到具体 URL。现在 untested_endpoint 按 host
    聚合（保留样例 URL + 总数），其它缺口保留原始 ref 并补中文说明。
    """
    grouped = {}
    others = []
    for g in raw_gaps or []:
        if not isinstance(g, dict):
            continue
        reason = str(g.get("reason") or "")
        ref = str(g.get("ref") or "")
        if reason == "untested_endpoint":
            host = _coverage_host(ref)
            row = grouped.setdefault(host, {"count": 0, "samples": []})
            row["count"] += 1
            if ref and ref not in row["samples"] and len(row["samples"]) < 3:
                row["samples"].append(ref)
            continue
        others.append({
            "reason": _short(reason, 160),
            "next": _short(g.get("next") or "", 180),
            "ref": _short(ref, 220),
            "group": False,
            "count": 1,
        })
    out = []
    for host, row in sorted(grouped.items(), key=lambda kv: (-kv[1]["count"], kv[0])):
        sample = "、".join(row["samples"][:3])
        more = row["count"] - len(row["samples"][:3])
        ref = sample + ("（另 %d 条）" % more if more > 0 else "")
        out.append({
            "reason": "未测端点 · %s（%d 条）" % (host, row["count"]),
            "next": "按主机分批补测；优先入口页/JS 引用的高价值端点并补参数级判据，已证实为统一鉴权墙的同类端点不要重复派单",
            "ref": _short(ref, 240),
            "group": True,
            "count": row["count"],
        })
    out.extend(others)
    out.sort(key=lambda x: (-int(x.get("count") or 0), str(x.get("reason") or "")))
    if len(out) > limit:
        extra = len(out) - limit
        out = out[:limit]
        out.append({
            "reason": "另有 %d 组覆盖缺口未展开" % extra,
            "next": "用 coverage.py gaps 查看完整列表",
            "ref": "",
            "group": True,
            "count": extra,
        })
    return out


def _collect_timeline(target: Path, traces, warnings):
    events = []

    for rec in _tail_jsonl(target / "graph.jsonl", 180):
        if rec.get("kind") == "header":
            continue
        pl = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
        actor = str(rec.get("owner") or pl.get("finder_agent") or
                    pl.get("owner") or rec.get("origin") or "")
        summary = (pl.get("summary") or pl.get("title") or pl.get("text")
                   or pl.get("why") or rec.get("state") or "")
        events.append({
            "ts": str(rec.get("updated_at") or rec.get("created_at") or ""),
            "actor": _short(actor or "graph", 48),
            "kind": "graph:%s" % _short(rec.get("kind") or "event", 30),
            "summary": _short(summary, 220),
            "ref_id": _short(rec.get("id") or "", 80),
            "source": "graph.jsonl",
        })

    for tr in traces:
        events.append({
            "ts": str(tr.get("ts") or ""),
            "actor": _short(tr.get("agent") or "trace", 48),
            "kind": "trace:%s" % _short(tr.get("kind") or "action", 30),
            "summary": _short(tr.get("text") or "", 220),
            "ref_id": _short(tr.get("intent_id") or "", 80),
            "source": "state.db.traces",
        })

    for tr in _tail_jsonl(target / "action-trace.jsonl", 120):
        action = tr.get("action") if isinstance(tr.get("action"), dict) else {}
        params = action.get("params") if isinstance(action.get("params"), dict) else {}
        obs = tr.get("observation") if isinstance(tr.get("observation"), dict) else {}
        # 时间线必须优先显示“方法 + URL”，不能只显示 note（例如
        # “range:0-262143” / “jjy unauth baseline...”），否则页面上看不出在打哪里。
        method = str(params.get("method") or action.get("method") or "GET").upper()
        url = str(params.get("url") or action.get("url") or "")
        desc = ("%s %s" % (method, url)) if url else (
            action.get("description") or
            "%s %s" % (params.get("method") or "", params.get("url") or ""))
        events.append({
            "ts": str(tr.get("ts") or ""),
            "actor": _short(action.get("agent") or tr.get("agent") or "action", 48),
            "kind": "action:%s" % _short(action.get("kind") or "http", 30),
            "summary": _short("%s → %s" % (desc, obs.get("status", "?")), 220),
            "ref_id": _short(params.get("intent_id") or obs.get("evidence") or "", 80),
            "source": "action-trace.jsonl",
        })

    for tr in _tail_jsonl(target / "traffic.jsonl", 120):
        url = _short(tr.get("url") or "", 140)
        events.append({
            "ts": str(tr.get("ts_iso") or ""),
            "actor": "probe",
            "kind": "probe",
            "summary": _short("%s %s → %s" % (
                str(tr.get("method") or "GET").upper(), url, tr.get("status", "?")), 220),
            "ref_id": _short(tr.get("intent_id") or tr.get("evidence") or "", 80),
            "source": "traffic.jsonl",
        })

    for rec in _tail_jsonl(target / ".host-actions.jsonl", 60):
        events.append({
            "ts": str(rec.get("ts") or ""),
            "actor": _short(rec.get("role") or "Leader", 48),
            "kind": "host-next",
            "summary": _short("%s (seq %s)%s" % (
                rec.get("code") or "", rec.get("seq") or "?",
                " · STALLED" if rec.get("stalled") else ""), 180),
            "ref_id": "",
            "source": ".host-actions.jsonl",
        })

    events.sort(key=lambda e: _parse_ts(e.get("ts")), reverse=True)
    # 去掉完全重复的摘要事件（同一状态多行快照）
    out = []
    seen = set()
    for e in events:
        key = (e.get("ts"), e.get("actor"), e.get("kind"), e.get("summary"))
        if key in seen:
            continue
        seen.add(key)
        out.append(e)
        if len(out) >= 200:
            break
    return out


def _collect_roles(target: Path, role_status, intents, traces, timeline, warnings,
                   graph_nodes=None):
    raw_roles = _read_json(target / "roles.json", {}) or {}
    raw_receipts = raw_roles.get("receipts") if isinstance(raw_roles, dict) else {}
    if not isinstance(raw_receipts, dict):
        raw_receipts = {}

    workers = list(role_status.get("workers") or [])
    required = list(role_status.get("required") or ["Planner", "Worker", "Verifier"])
    slots = ["Planner"] + workers + ["Verifier"]
    for key in raw_receipts:
        if key not in slots and key not in ("Body", "Leader"):
            slots.append(key)
    # 去重保序
    seen = set()
    ordered = []
    for s in slots:
        if s not in seen:
            seen.add(s)
            ordered.append(s)

    active = role_status.get("receipts") or {}
    expired = set(role_status.get("expired") or [])
    spawning = set(role_status.get("spawning") or [])
    now = time.time()
    out = []

    def base_role(slot):
        if slot == "Planner":
            return "Planner"
        if slot == "Verifier":
            return "Verifier"
        if slot.startswith("Worker"):
            return "Worker"
        return str((raw_receipts.get(slot) or {}).get("base_role") or "Role")

    for slot in ordered:
        rec = active.get(slot) if isinstance(active.get(slot), dict) else None
        raw = raw_receipts.get(slot) if isinstance(raw_receipts.get(slot), dict) else {}
        if rec:
            state = "active"
        elif slot in expired or (raw and _as_int(raw.get("expires_at")) <= now):
            state = "expired"
        elif slot in spawning:
            state = "spawning"
        else:
            state = "missing"

        merged = {**raw, **(rec or {})}
        agent = str(merged.get("agent") or "")
        token_hash = str(merged.get("token_hash") or "")
        fingerprint = str(merged.get("token_fingerprint") or token_hash[:12] or "")
        expires_at = _as_int(merged.get("expires_at"))
        current_intent = None
        for it in intents:
            owner = str(it.get("owner") or "")
            st = it["status"].lower()
            if owner and owner in (slot, agent) and st in (
                    "running", "claimed", "in_progress"):
                current_intent = {
                    "id": it["id"], "test_class": it["test_class"],
                    "status": it["status"],
                    "summary": _short(it.get("summary") or it.get("why") or "", 180),
                }
                break
        recent = None
        for tr in reversed(traces):
            if agent and str(tr.get("agent") or "") == agent:
                recent = {"ts": tr.get("ts") or "", "kind": tr.get("kind") or "",
                          "text": _short(tr.get("text") or "", 180)}
                break
        if not recent:
            for ev in timeline:
                if agent and ev.get("actor") == agent:
                    recent = {"ts": ev.get("ts") or "", "kind": ev.get("kind") or "",
                              "text": ev.get("summary") or ""}
                    break
        done_count = 0
        for it in intents:
            owner = str(it.get("owner") or "")
            if owner and owner in (slot, agent) and it["status"].lower() in (
                    "done", "completed", "confirmed", "ruled_out"):
                done_count += 1

        base_role_name = base_role(slot)
        status_hint = ""
        blocked = ""
        if state == "missing":
            blocked = "角色未就位"
        elif state == "expired":
            blocked = "角色收据已过期"
        elif state == "spawning":
            blocked = "角色卡已下发，等待 hello"
        elif state == "active" and base_role_name == "Planner":
            # Planner 不持有 running intent；按队列水位与可派单状态描述，
            # 不能沿用 Worker 的“无 running intent”判定，否则永远显示空闲。
            running_n = sum(1 for it in intents
                            if str(it.get("status") or "").lower() == "running")
            open_n = sum(1 for it in intents
                         if str(it.get("status") or "").lower() == "open")
            if running_n or open_n:
                status_hint = "在线 · 队列 %d 条（执行中 %d / 待领取 %d）" % (
                    running_n + open_n, running_n, open_n)
            else:
                status_hint = "在线 · 可派单（当前队列为空，等待规划新任务）"
        elif state == "active" and base_role_name == "Verifier":
            pending_v = 0
            for n in (graph_nodes or {}).values():
                if n.get("kind") not in ("find", "finding"):
                    continue
                ver = n.get("verification") or {}
                if str(ver.get("result") or "") not in ("confirm", "confirmed") \
                        and str(n.get("state") or "") in ("pending", "confirmed"):
                    pending_v += 1
            status_hint = ("在线 · 待验证 %d 条" % pending_v if pending_v
                           else "在线 · 待验证队列为空")
        elif state == "active" and not current_intent:
            blocked = "待领取新任务" if base_role_name == "Worker" else "在线待命"

        out.append({
            "role": slot,
            "base_role": base_role_name,
            "state": state,
            "agent": agent,
            "session": str(merged.get("session") or ""),
            "token_fingerprint": fingerprint,
            "created_at": str(merged.get("created_at") or ""),
            "last_seen": str(merged.get("last_seen") or ""),
            "expires_at": expires_at,
            "expires_at_iso": str(merged.get("expires_at_iso") or ""),
            "expires_in_sec": (max(0, int(expires_at - now)) if expires_at else 0),
            "bound_pid": _as_int(merged.get("bound_pid")),
            "current_intent": current_intent,
            "recent_action": recent,
            "done_count": done_count,
            "blocked_reason": blocked,
            "status_hint": status_hint,
        })

    role_summary = {
        "ready": bool(role_status.get("ready")),
        "can_probe": bool(role_status.get("can_probe")),
        "can_dispatch": bool(role_status.get("can_dispatch")),
        "can_verify": bool(role_status.get("can_verify")),
        "stage": str(role_status.get("stage") or ""),
        "missing": list(role_status.get("missing") or []),
        "expired": list(role_status.get("expired") or []),
        "spawning": list(role_status.get("spawning") or []),
    }
    return out, role_summary


def _collect_blockers(can_close, warnings):
    if not isinstance(can_close, dict):
        return [], {"close": False, "verdict": "UNKNOWN", "hard_total": 0,
                    "soft_total": 0, "reason": "can_close 不可用"}
    blockers = []
    for b in (can_close.get("hard_blockers") or [])[:80]:
        if not isinstance(b, dict):
            continue
        blockers.append({
            "level": "hard",
            "kind": str(b.get("kind") or ""),
            "id": str(b.get("id") or ""),
            "reason": _short(b.get("reason") or "", 300),
            "fix_hint": _short(b.get("next_command") or "", 300),
        })
    for b in (can_close.get("soft_hints") or [])[:40]:
        if not isinstance(b, dict):
            continue
        blockers.append({
            "level": "soft",
            "kind": str(b.get("kind") or ""),
            "id": str(b.get("id") or ""),
            "reason": _short(b.get("reason") or "", 280),
            "fix_hint": _short(b.get("next_command") or "", 280),
        })
    cc = can_close.get("class_coverage") or {}
    state_diff = can_close.get("state_diff") or {}
    if isinstance(state_diff, dict):
        diff_summary = {
            "ok": bool(state_diff.get("ok")),
            "diffs": _as_int(state_diff.get("diffs")),
            "db_only": len(state_diff.get("db_only") or []),
            "graph_only": len(state_diff.get("graph_only") or []),
            "intents_status_mismatch": len(state_diff.get("intents_status_mismatch") or []),
            "findings_db_only": len(state_diff.get("findings_db_only") or []),
            "error": _short(state_diff.get("error") or "", 200),
        }
    else:
        diff_summary = {"ok": True, "diffs": 0}
    verdict = {
        "close": bool(can_close.get("close")),
        "verdict": str(can_close.get("verdict") or ""),
        "hard_total": _as_int(can_close.get("hard_total"), len(blockers)),
        "soft_total": _as_int(can_close.get("soft_total")),
        "reason": _short(can_close.get("reason") or "", 500),
        "hard_reasons": [_short(x, 300) for x in (can_close.get("hard_reasons") or [])[:12]],
        "soft_reasons": [_short(x, 260) for x in (can_close.get("soft_reasons") or [])[:12]],
        "open_goals": _as_int(can_close.get("open_goals")),
        "open_routes": _as_int(can_close.get("open_routes")),
        "blocking_gaps": _as_int(can_close.get("blocking_gaps")),
        "unverified_count": len(can_close.get("unverified_findings") or []),
        "reconcile_blocked": bool(can_close.get("reconcile_blocked")),
        "gates_never_run": bool(can_close.get("gates_never_run")),
        "class_coverage": {
            "classes_total": _as_int(cc.get("classes_total")),
            "classes_tested": _as_int(cc.get("classes_tested")),
            "class_gap": _as_float(cc.get("class_gap")),
            "untested_classes": list(cc.get("untested_classes") or []),
            "blocked": bool(cc.get("blocked")),
        },
        "campaign_blocked": bool(can_close.get("campaign_blocked")),
        "campaign_state": can_close.get("campaign_state") or {},
        "attribution_blocked": bool(can_close.get("attribution_blocked")),
        "severity_blocked": bool(can_close.get("severity_blocked")),
        "state_diff": diff_summary,
    }
    return blockers, verdict


def _collect_next(host_res, warnings):
    if not isinstance(host_res, dict):
        return {"code": "UNAVAILABLE", "actor": "", "why": "host next 不可用",
                "command": "", "stalled": False, "stalled_reason": ""}
    act = host_res.get("next_action") if isinstance(host_res.get("next_action"), dict) else {}
    post = act.get("post_check") if isinstance(act.get("post_check"), dict) else {}
    out = {
        "code": str(act.get("code") or host_res.get("code") or ""),
        "actor": str(act.get("actor") or act.get("role") or ""),
        "why": _short(act.get("note") or act.get("why") or "", 360),
        "command": _short(act.get("command") or "", 500),
        "command_argv": act.get("command_argv") or [],
        "stalled": bool(act.get("stalled")),
        "stalled_reason": str(act.get("stalled_reason") or ""),
        "wait_seconds": act.get("wait_seconds"),
    }
    if post:
        out["post_check"] = {
            "expect": _short(post.get("expect") or "", 160),
            "verify": _short(post.get("verify") or "", 220),
        }
    if act.get("stall_note"):
        out["stall_note"] = _short(act.get("stall_note"), 240)
    return out


def _collect_alerts(tpath, findings, finding_counts, roles_status, warnings):
    """v8.4.2 P0-02/P0-07：Dashboard 必须显式标红的硬告警。

    - blocked_request 未解决（缺授权/账号/验证码/范围裁决）→ 需要用户处理；
    - 有 open_proof_gap / confirmed 待复核但 Verifier 未就位 → 需要创建 Verifier。
    """
    alerts = []
    try:
        import msg as _msg
        for it in _msg.blocked_requests(str(tpath), open_only=True)[:20]:
            alerts.append({
                "id": "blocked-%s" % (it.get("seq") or it.get("ref") or ""),
                "code": "BLOCKED_REQUEST", "level": "critical", "severity": "danger",
                "title": "阻塞请示待用户裁决（seq=%s）" % (it.get("seq") or "-"),
                "detail": ("%s → %s：%s（用 msg ack --id %s --text <裁决> 解除）"
                           % (it.get("from") or "-", it.get("to") or "-",
                              _short(it.get("text") or "", 220), it.get("seq") or "")),
                "ref": str(it.get("ref") or ""), "seq": it.get("seq"),
            })
    except Exception as exc:  # noqa: BLE001
        warnings.append("alerts.blocked_request 失败：%s" % _short(exc, 120))
    try:
        open_gap = _as_int(finding_counts.get("open_proof_gap"))
        pending_n = 0
        for f in findings or []:
            if str(f.get("status") or "") in ("open_proof_gap", "pending") and \
                    str((f.get("verification") or {}).get("result") or "") != "confirm":
                pending_n += 1
        need_n = max(open_gap, pending_n)
        verifier_ready = bool(((roles_status or {}).get("self_ready") or {}).get("Verifier"))
        if need_n > 0 and not verifier_ready:
            alerts.append({
                "id": "verifier-needed",
                "code": "VERIFIER_NEEDED", "level": "critical", "severity": "danger",
                "title": "有 %d 条待复核/未收口发现，但 Verifier 未就位" % need_n,
                "detail": ("open_proof_gap/pending 长期堆积无法转 confirmed；"
                           "运行 host next（会返回 CREATE_VERIFIER）或 Dashboard 轮换 Verifier"),
                "count": need_n,
            })
    except Exception as exc:  # noqa: BLE001
        warnings.append("alerts.verifier 失败：%s" % _short(exc, 120))
    try:
        held = []
        for n in (_load_graph_nodes(tpath) or {}).values():
            if n and n.get("kind") == "intent" and n.get("state") == "open":
                h = (n.get("payload") or {}).get("hold")
                if isinstance(h, dict) and h.get("active"):
                    held.append({"id": n.get("id"), "reason": h.get("reason") or ""})
        if held:
            alerts.append({
                "id": "intents-held", "code": "INTENTS_HELD", "level": "warning",
                "severity": "danger",
                "title": "%d 条 intent 处于持守/范围阻塞" % len(held),
                "detail": "；".join("%s：%s" % (h["id"], _short(h["reason"], 80)) for h in held[:5]),
                "held": held,
            })
    except Exception:
        pass
    return alerts


def _collect_efficiency(target: Path, findings, finding_counts, campaign_raw, intents, graph_nodes, warnings):
    ledger_rows = _read_jsonl(target / "probe-ledger.jsonl")
    traffic_rows = _read_jsonl(target / "traffic.jsonl")
    actual_ledger_rows = [r for r in ledger_rows if not _row_is_reported(r)]
    traffic_actual_rows = [r for r in traffic_rows if not _row_is_reported(r)]
    reported_estimates = (sum(1 for r in ledger_rows if _row_is_reported(r))
                          or sum(1 for r in traffic_rows if _row_is_reported(r)))
    # 效率口径只算实际发包：reported 估算行不扣配额，也不冒充探针数。
    probes = max(len(actual_ledger_rows), len(traffic_actual_rows))
    if not probes:
        try:
            conn = _open_ro(target)
            try:
                probes = _as_int(conn.execute("SELECT COUNT(*) FROM traffic").fetchone()[0])
            finally:
                conn.close()
        except Exception:
            probes = 0
    confirmed = _as_int(finding_counts.get("confirmed"))
    ruled_out = _as_int(finding_counts.get("ruled_out"))
    open_gap = _as_int(finding_counts.get("open_proof_gap"))
    verdict_total = confirmed + ruled_out + open_gap
    started = _as_float(campaign_raw.get("started_ts")) or _parse_ts(
        campaign_raw.get("created_at") or campaign_raw.get("started_at"))
    # v8.4.1 P0-1：效率口径按有效运行时间（扣除已结算暂停与当前暂停期）。
    elapsed_s = 0.0
    if started:
        _now_t = time.time()
        _paused_s = _as_float(campaign_raw.get("paused_seconds"))
        _paused_at = _as_float(campaign_raw.get("paused_at"))
        if _paused_at > 0 and str(campaign_raw.get("status") or "").startswith("PAUSED"):
            _paused_s += max(0.0, _now_t - _paused_at)
        elapsed_s = max(0.0, _now_t - started - _paused_s)
    elapsed_h = elapsed_s / 3600.0
    burn = (probes / elapsed_h) if elapsed_h > 0.0005 else 0.0
    durations = []
    for n in (graph_nodes or {}).values():
        if n.get("kind") != "intent":
            continue
        if not n.get("completed_at"):
            continue
        a, b = _parse_ts(n.get("created_at")), _parse_ts(n.get("completed_at"))
        if a and b and b >= a:
            durations.append(b - a)
    avg_intent = (sum(durations) / len(durations)) if durations else 0.0
    return {
        "probes": probes,
        "actual_ledger_rows": len(actual_ledger_rows),
        "reported_estimates": reported_estimates,
        "probes_per_confirmed": round(probes / confirmed, 2) if confirmed else 0.0,
        "ruleout_ratio": round(ruled_out / verdict_total, 3) if verdict_total else 0.0,
        "budget_burn_per_hour": round(burn, 2),
        "avg_intent_sec": round(avg_intent, 1),
    }


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------
def build_snapshot(target) -> dict:
    """构建 `apf-dashboard/v1` 快照；只读，不写 target。"""
    with read_context.scope():
        return _build_snapshot_impl(target)


def _build_snapshot_impl(target) -> dict:
    tpath = Path(target).resolve()
    if not tpath.exists() or not tpath.is_dir():
        raise ValueError("target 目录不存在：%s" % tpath)
    _ensure_target_allowed(tpath)

    warnings = []
    degraded = {"db_read": True, "fallback": "", "warnings": warnings, "enriched": True}

    manifest = _read_json(tpath / "target.json", {}) or {}
    scope = _read_json(tpath / "scope.json", {}) or {}
    mission = _read_json(tpath / "mission.json", {}) or {}
    campaign_raw = _read_json(tpath / "campaign.json", {}) or {}

    if not (tpath / "state.db").exists():
        degraded["db_read"] = False

    import roles_runtime
    import host_mode
    import body_api
    import campaign as campaign_mod
    from recon import coverage as cov_mod

    roles_status = {}
    host_res = {}
    can_close_res = {}
    campaign_status = {}
    budget_total_res = {}
    budget_limit_res = {}
    with _readonly_framework():
        try:
            roles_status = roles_runtime.status(str(tpath)) or {}
        except Exception as exc:  # noqa: BLE001
            warnings.append("roles_runtime.status 失败：%s" % _short(exc, 160))
            roles_status = {}
        try:
            campaign_status = campaign_mod.status(str(tpath)) or {}
        except Exception as exc:  # noqa: BLE001
            warnings.append("campaign.status 失败：%s" % _short(exc, 160))
            campaign_status = {}
        try:
            host_res = host_mode.next_action(str(tpath), tick=False,
                                             include_candidates=False) or {}
            can_close_res = host_res.get("can_close") or {}
        except Exception as exc:  # noqa: BLE001
            warnings.append("host_mode.next_action(tick=False) 失败：%s" % _short(exc, 160))
            host_res = {}
        if not can_close_res:
            try:
                can_close_res = body_api.can_close(str(tpath),
                                                   include_candidates=False) or {}
            except Exception as exc:  # noqa: BLE001
                warnings.append("body_api.can_close 失败：%s" % _short(exc, 160))
                can_close_res = {}
        try:
            cov_raw = cov_mod.compute(str(tpath)) or {}
        except Exception as exc:  # noqa: BLE001
            warnings.append("recon.coverage 失败：%s" % _short(exc, 160))
            cov_raw = {}
        try:
            import forking
            budget_total_res = forking.budget_total(str(tpath)) or {}
        except Exception as exc:  # noqa: BLE001
            warnings.append("forking.budget_total 失败：%s" % _short(exc, 160))
            budget_total_res = {}
        try:
            import mission as mission_mod
            budget_limit_res = mission_mod.budget_limit(str(tpath)) or {}
        except Exception as exc:  # noqa: BLE001
            warnings.append("mission.budget_limit 失败：%s" % _short(exc, 160))
            budget_limit_res = {}

    graph_nodes = _load_graph_nodes(tpath)
    intents, intent_counts = _collect_intents(tpath, graph_nodes, warnings)
    traces = _collect_traces(tpath, warnings)
    timeline = _collect_timeline(tpath, traces, warnings)
    roles, role_summary = _collect_roles(
        tpath, roles_status, intents, traces, timeline, warnings, graph_nodes)
    findings, finding_counts = _collect_findings(tpath, warnings, degraded)
    coverage = _collect_coverage(tpath, graph_nodes, warnings, cov_raw=cov_raw)
    # 用已算出的 cov_raw 覆盖一次，避免重复计算（compute 本身是纯只读）
    if cov_raw:
        expected = cov_raw.get("expected_classes") or []
        tested = cov_raw.get("tested_classes") or []
        coverage["endpoints"].update({
            "total": _as_int(cov_raw.get("endpoints_total")),
            "reached": _as_int(cov_raw.get("endpoints_reached")),
            "tested": _as_int(cov_raw.get("endpoints_tested")),
            "with_params": _as_int(cov_raw.get("endpoints_with_params")),
            "params_total": _as_int(cov_raw.get("params_total")),
            "params_tested": _as_int(cov_raw.get("params_tested")),
            "ratio": cov_raw.get("coverage_ratio") or {},
        })
        coverage["class"].update({
            "total": _as_int(cov_raw.get("classes_total")),
            "tested": _as_int(cov_raw.get("classes_tested")),
            "gap": _as_float(cov_raw.get("class_gap")),
            "expected": expected,
            "tested_classes": tested,
            "untested": [c for c in expected if c not in set(tested)],
        })
        coverage["out_of_scope_refs"] = len(cov_raw.get("out_of_scope_refs") or [])
        coverage["unknown"] = len(cov_raw.get("unknown") or [])
    blockers, verdict = _collect_blockers(can_close_res, warnings)
    next_action = _collect_next(host_res, warnings)

    # 预算展示：按 intent 配额模型（无全渗透总预算硬顶）。
    # 兼容旧字段但仍返回 total=0 / remaining=None，避免前端把旧 max_probes 当全局上限。
    budget_intents = []
    used_budget = 0
    used_attack_total = 0
    used_reported_total = 0
    used_evidence = 0
    used_source = "probe-ledger.jsonl"
    ledger_mod = None
    try:
        import ledger as ledger_mod
    except Exception as exc:  # noqa: BLE001
        warnings.append("ledger 模块加载失败：%s" % _short(exc, 160))
    try:
        ledger_rows = _read_jsonl(tpath / "probe-ledger.jsonl")
    except Exception:
        ledger_rows = []
    if ledger_mod is not None:
        try:
            budget_intents = ledger_mod.intent_budgets(str(tpath)) or []
        except Exception as exc:  # noqa: BLE001
            warnings.append("ledger.intent_budgets 失败：%s" % _short(exc, 160))
            budget_intents = []
    if ledger_rows:
        for r in ledger_rows:
            if ledger_mod is not None:
                kind = ledger_mod.usage_kind(r)
            else:
                kind = ("reported" if str(r.get("source") or "").lower() == "dsh"
                        else "actual")
            if str(r.get("class") or "") == "evidence_fetch":
                if kind != "reported":
                    used_evidence += 1
                continue
            if kind == "reported":
                used_reported_total += 1
            else:
                used_attack_total += 1
        used_budget = used_attack_total + used_evidence
    elif budget_intents:
        used_attack_total = sum(_as_int(x.get("used_actual") or x.get("used"))
                                for x in budget_intents)
        used_reported_total = sum(_as_int(x.get("used_reported"))
                                  for x in budget_intents)
        used_evidence = sum(_as_int(x.get("used_evidence")) for x in budget_intents)
        used_budget = used_attack_total + used_evidence
        used_source = "ledger.intent_budgets"
    allocated = sum(_as_int(x.get("quota")) for x in budget_intents)
    active_used = sum(_as_int(x.get("used_actual") or x.get("used"))
                      for x in budget_intents)
    active_reported = sum(_as_int(x.get("used_reported")) for x in budget_intents)
    reconcile_warnings = [
        {"intent_id": str(x.get("intent_id") or ""),
         "warning": str(x.get("reconcile_warning") or "")}
        for x in budget_intents if str(x.get("reconcile_warning") or "")
    ]
    if reconcile_warnings:
        warnings.append("预算对账异常：%s" % "；".join(
            "%s %s" % (w["intent_id"], w["warning"])
            for w in reconcile_warnings[:3]))
    legacy_max = _as_int((budget_total_res or {}).get("total_max")) or _as_int(
        (budget_limit_res or {}).get("max"))
    global_soft_cap = {}
    if ledger_mod is not None:
        try:
            global_soft_cap = ledger_mod.global_budget(str(tpath)) or {}
        except Exception as exc:  # noqa: BLE001
            warnings.append("ledger.global_budget 失败：%s" % _short(exc, 160))
    capture_status = _collect_capture_status(tpath)
    budget = {
        "mode": "per_intent",
        "used": _as_int(used_budget),
        "used_actual": _as_int(used_attack_total),
        "used_attack": _as_int(used_attack_total),
        "used_reported": _as_int(used_reported_total),
        "used_evidence": _as_int(used_evidence),
        "total": 0,
        "max": 0,
        "remaining": None,
        "pct": (round(min(1.0, float(active_used) / allocated), 4)
                if allocated else 0.0),
        "allocated": allocated,
        "intent_used": active_used,
        "intent_reported": active_reported,
        "intent_count": len(budget_intents),
        "intents": budget_intents,
        "reconcile_warnings": reconcile_warnings,
        "global_soft_cap": global_soft_cap,
        "capture": capture_status,
        "source": used_source,
        "legacy_max": legacy_max,
        "legacy_total_max": _as_int((budget_total_res or {}).get("total_max")),
        "legacy_forks": max(0, _as_int((budget_total_res or {}).get("forks"))),
        "legacy_diverged": any(bool(x.get("diverged")) for x in
                               ((budget_total_res or {}).get("tree") or [])
                               if isinstance(x, dict)),
    }

    # 把按意图配额汇总回 intents，供前端意图卡片展示预算进度。
    b_by_id = {str(x.get("intent_id") or x.get("id") or ""): x for x in budget_intents}
    for it in intents:
        b = b_by_id.get(str(it.get("id") or ""))
        if b:
            it["quota"] = _as_int(b.get("quota"))
            it["used"] = _as_int(b.get("used_actual") or b.get("used"))
            it["used_actual"] = _as_int(b.get("used_actual") or b.get("used"))
            it["used_reported"] = _as_int(b.get("used_reported"))
            it["used_evidence"] = _as_int(b.get("used_evidence"))
            it["reserved"] = _as_int(b.get("reserved"))
            it["remaining"] = b.get("remaining")
            it["reconcile_warning"] = str(b.get("reconcile_warning") or "")
            it["paused_reason"] = str(b.get("paused_reason") or "")
        else:
            it["quota"] = _as_int(it.get("budget"))
            it["used"] = 0
            it["used_actual"] = 0
            it["used_reported"] = 0
            it["used_evidence"] = 0
            it["reserved"] = 0
            it["remaining"] = it["quota"] if it["quota"] > 0 else None
            it["reconcile_warning"] = ""
            it["paused_reason"] = ""

    _tb_raw = campaign_status.get("timebox") if isinstance(campaign_status.get("timebox"), dict) else {}
    _tb_max = _as_int(_tb_raw.get("max_minutes") if _tb_raw.get("max_minutes") is not None
                      else campaign_raw.get("max_minutes"))
    _tb_enabled = bool(_tb_raw.get("enabled")) if "enabled" in _tb_raw else bool(_tb_max > 0)
    _tb_remaining_raw = _tb_raw.get("remaining_minutes")
    try:
        _tb_remaining = None if _tb_remaining_raw is None else float(_tb_remaining_raw)
    except Exception:
        _tb_remaining = None
    camp_view = {
        "present": bool(campaign_raw),
        "run_id": str(campaign_raw.get("run_id") or campaign_status.get("run_id") or ""),
        "status": str(campaign_raw.get("status") or campaign_status.get("status") or ""),
        "effective_status": str(campaign_status.get("effective_status") or
                                campaign_raw.get("effective_status") or ""),
        "status_valid": bool(campaign_status.get("status_valid", True)),
        "status_error": str(campaign_status.get("status_error") or ""),
        "guard_ok": bool(campaign_status.get("guard_ok", True)),
        "guard_code": str(campaign_status.get("guard_code") or ""),
        "guard_reason": str(campaign_status.get("guard_reason") or ""),
        "paused_reason": str(campaign_raw.get("paused_reason") or
                             campaign_status.get("paused_reason") or ""),
        "timebox": {
            "enabled": _tb_enabled,
            "max_minutes": _tb_max,
            "elapsed_minutes": float(_tb_raw.get("elapsed_minutes") or 0),
            "remaining_minutes": _tb_remaining,
            "remaining_seconds": _tb_raw.get("remaining_seconds"),
            "expired": bool(_tb_raw.get("expired")),
            "warning": bool(_tb_raw.get("warning")),
            "warning_code": str(_tb_raw.get("warning_code") or ""),
            "warning_message": str(_tb_raw.get("warning_message") or ""),
            "warning_threshold_seconds": _as_int(_tb_raw.get("warning_threshold_seconds")),
        },
        "stale": bool(campaign_status.get("stale")),
        "stale_seconds": _as_int(campaign_status.get("stale_seconds")),
        "tick": _as_int(campaign_raw.get("tick") if campaign_raw.get("tick") is not None
                        else campaign_status.get("tick")),
        "next_tick_at": str(campaign_raw.get("next_tick_at") or ""),
        "last_tick_at": str(campaign_raw.get("last_tick_at") or ""),
        "needs_reconcile": bool(campaign_status.get("needs_reconcile")),
        "workers": _as_int(campaign_raw.get("workers")),
    }

    target_info = {
        "name": str(manifest.get("display_name") or manifest.get("name") or tpath.name),
        "root": str(tpath),
        "hosts": list(manifest.get("hosts") or scope.get("hosts") or []),
        "lab": bool(manifest.get("lab")),
        "created_at": str(manifest.get("created_at") or manifest.get("created") or ""),
        "campaign": camp_view,
        "budget": budget,
        "mission_phase": str(mission.get("phase") or ""),
    }

    efficiency = _collect_efficiency(
        tpath, findings, finding_counts, campaign_raw, intents, graph_nodes, warnings)
    alerts = _collect_alerts(tpath, findings, finding_counts, roles_status, warnings)
    try:
        from reporting import standard as std_mod
        vuln_standard = std_mod.summary(str(tpath))
    except Exception as exc:  # noqa: BLE001
        warnings.append("vuln_standard 读取失败：%s" % _short(exc, 160))
        vuln_standard = {}

    return {
        "schema": SCHEMA,
        "generated_at": _now_iso(),
        "target": target_info,
        "verdict": verdict,
        "roles": roles,
        "role_summary": role_summary,
        "intents": intents,
        "intent_counts": intent_counts,
        "findings": findings,
        "finding_counts": finding_counts,
        "vuln_standard": vuln_standard,
        "coverage": coverage,
        "blockers": blockers,
        "alerts": alerts,
        "next_action": next_action,
        "timeline": timeline,
        "efficiency": efficiency,
        "budget": budget,
        "capture": capture_status,
        "degraded": degraded,
    }


def _is_within_path(child: Path, parent: Path) -> bool:
    """判断 child 是否位于 parent 内（含 parent 本身）。"""
    try:
        c = Path(child).resolve()
        p = Path(parent).resolve()
        return c == p or p in c.parents
    except Exception:
        return False


def dir_size_bytes(target) -> int:
    """轻量统计目录字节数（用于项目列表/审计，不构建快照、不写盘）。"""
    try:
        p = Path(target).resolve()
    except Exception:
        return 0
    if not p.exists():
        return 0
    if p.is_file():
        try:
            return int(p.stat().st_size)
        except Exception:
            return 0
    total = 0
    try:
        for root, dirs, names in os.walk(p):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
            for name in names:
                fp = Path(root) / name
                try:
                    total += int(fp.stat().st_size)
                except Exception:
                    continue
    except Exception:
        pass
    return total


def load_projects_manifest(workspace):
    """读取 <workspace>/projects.json 中登记的额外项目根目录（可选，容错忽略）。"""
    if not workspace:
        return []
    try:
        ws = Path(workspace).resolve()
    except Exception:
        return []
    manifest_path = ws / "projects.json"
    if not manifest_path.is_file():
        return []
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception:
        return []
    if not isinstance(raw, dict):
        return []
    roots = raw.get("roots")
    if not isinstance(roots, list):
        return []
    out = []
    for item in roots:
        if not isinstance(item, str) or not item.strip():
            continue
        try:
            p = Path(item.strip()).expanduser()
            if not p.is_absolute():
                p = ws / p
            rp = p.resolve()
            if rp.is_dir():
                out.append(str(rp))
        except Exception:
            continue
    return out


def _target_last_active(rp: Path, manifest: dict, campaign: dict) -> str:
    """最近活跃时间：campaign.last_tick_at / target.created_at / 目录 mtime 取最大。"""
    values = []
    for raw in (campaign.get("last_tick_at"), manifest.get("created_at"),
                manifest.get("created")):
        if raw is None:
            continue
        text = str(raw).strip()
        if text:
            text = text.replace(" ", "T")
            values.append(text[:19] if len(text) > 19 and "T" in text[:19] else text)
    try:
        values.append(time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(rp.stat().st_mtime)))
    except Exception:
        pass
    values = [v for v in values if v]
    return max(values) if values else ""


def _project_card_stats(rp: Path) -> dict:
    """项目卡片轻量统计：目标主机、漏洞摘要、意图预算合计。

    只做文件扫描/只读查询，不构建完整快照；用于 /api/targets 卡片展示。
    """
    man = _read_json(rp / "target.json", {}) or {}
    scope = _read_json(rp / "scope.json", {}) or {}
    hosts = []
    for h in (man.get("hosts") or scope.get("hosts") or []):
        text = str(h or "").strip()
        if text and text not in hosts:
            hosts.append(text)

    confirmed = 0
    reportable = 0
    try:
        db = rp / "state.db"
        if db.is_file():
            conn = sqlite3.connect("file:%s?mode=ro" % db.as_posix(), uri=True)
            try:
                tables = {r[0] for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "findings" in tables:
                    row = conn.execute(
                        "SELECT "
                        "SUM(CASE WHEN status='confirmed' THEN 1 ELSE 0 END), "
                        "SUM(CASE WHEN reportable IN (1,'1','true','True') THEN 1 ELSE 0 END) "
                        "FROM findings").fetchone()
                    confirmed = _as_int(row[0] if row else 0)
                    reportable = _as_int(row[1] if row else 0)
            finally:
                conn.close()
    except Exception:
        pass
    if not confirmed and not reportable:
        try:
            data = _read_json(rp / "findings.json", {}) or {}
            rows = data.get("findings") if isinstance(data, dict) else None
            if isinstance(rows, list):
                confirmed = sum(1 for x in rows if isinstance(x, dict)
                                and str(x.get("status") or "") == "confirmed")
                reportable = sum(1 for x in rows if isinstance(x, dict)
                                 and bool(x.get("reportable")))
        except Exception:
            pass

    # 意图预算：每个 intent 配额之和作为卡片"已分配额度"，按账本 count 非取证行。
    quota_by_id = {}
    try:
        for rec in _read_jsonl(rp / "graph.jsonl"):
            if rec.get("kind") != "intent" or rec.get("state") == "deleted":
                continue
            pl = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
            iid = str(rec.get("id") or "")
            if not iid:
                continue
            quota_by_id[iid] = max(0, _as_int(pl.get("quota_probes") or pl.get("budget")))
    except Exception:
        quota_by_id = {}
    used = 0
    used_reported = 0
    try:
        import ledger as ledger_mod
        def _reported(rec):
            return ledger_mod.is_reported_usage(rec)
    except Exception:
        def _reported(rec):
            return str(rec.get("usage_kind") or "").lower() == "reported" or (
                not rec.get("usage_kind") and str(rec.get("source") or "").lower() == "dsh")
    try:
        for rec in _read_jsonl(rp / "probe-ledger.jsonl"):
            iid = str(rec.get("intent_id") or "")
            if iid in quota_by_id and str(rec.get("class") or "") != "evidence_fetch":
                if _reported(rec):
                    used_reported += 1
                else:
                    used += 1
    except Exception:
        pass
    allocated = sum(quota_by_id.values())
    return {
        "hosts": hosts,
        "finding_counts": {"confirmed": confirmed, "reportable": reportable},
        "intent_budget": {
            "used": used,
            "used_actual": used,
            "used_reported": used_reported,
            "allocated": allocated,
            "pct": (round(min(1.0, float(used) / allocated), 4) if allocated else 0.0),
            "intent_count": len(quota_by_id),
        },
    }


def _project_display_name(manifest: dict, fallback: str) -> str:
    if isinstance(manifest, dict):
        for key in ("display_name", "name"):
            value = str(manifest.get(key) or "").strip()
            if value:
                return value
    return fallback


def _project_entry(rp: Path, current=None, include_stats: bool = True,
                   in_trash: bool = False, origin: str = "",
                   trashed_at: str = "") -> dict:
    man = _read_json(rp / "target.json", {}) or {}
    camp = _read_json(rp / "campaign.json", {}) or {}
    status = str(camp.get("effective_status") or camp.get("status") or "")
    try:
        cur = bool(current and Path(current).resolve() == rp)
    except Exception:
        cur = False
    entry = {
        "name": _project_display_name(man, rp.name),
        "base_name": str(man.get("name") or rp.name),
        "path": str(rp),
        "lab": bool(man.get("lab")),
        "status": status,
        "current": cur,
        "size_bytes": dir_size_bytes(rp) if include_stats else 0,
        "last_active": _target_last_active(rp, man, camp),
        "in_trash": bool(in_trash),
    }
    if include_stats:
        try:
            entry.update(_project_card_stats(rp))
        except Exception:
            entry.setdefault("hosts", list(man.get("hosts") or []))
            entry.setdefault("finding_counts", {"confirmed": 0, "reportable": 0})
            entry.setdefault("intent_budget", {"used": 0, "used_actual": 0, "used_reported": 0,
                                               "allocated": 0, "pct": 0.0,
                                               "intent_count": 0})
    if in_trash:
        entry["origin"] = origin
        entry["trashed_at"] = trashed_at
    return entry


def list_targets(search_root=None, current=None, extra_roots=None,
                 include_stats: bool = True, trash_dir=None):
    """返回可用 target 列表（只扫每个 root 自身及直接子目录，不递归、不含回收站）。

    支持额外 root（extra_roots）与 <workspace>/projects.json 的 roots；
    每项含 name/path/lab/status/current/size_bytes/last_active/in_trash。
    排序：current 优先，其余按 last_active 降序。
    """
    out = []
    seen = set()
    skip_trash = None
    if trash_dir:
        try:
            skip_trash = Path(trash_dir).resolve()
        except Exception:
            skip_trash = None

    def add(p: Path):
        try:
            rp = p.resolve()
        except Exception:
            return
        if str(rp) in seen:
            return
        if not rp.is_dir() or not (rp / "target.json").is_file():
            return
        if skip_trash is not None and _is_within_path(rp, skip_trash):
            return
        seen.add(str(rp))
        out.append(_project_entry(rp, current=current, include_stats=include_stats,
                                  in_trash=False))

    if current:
        add(Path(current))

    roots = []
    if search_root:
        try:
            roots.append(Path(search_root).expanduser().resolve())
        except Exception:
            pass
    if isinstance(extra_roots, str):
        extra_list = [extra_roots]
    elif isinstance(extra_roots, (list, tuple)):
        extra_list = list(extra_roots)
    else:
        extra_list = []
    for raw_root in extra_list:
        try:
            if str(raw_root).strip():
                roots.append(Path(str(raw_root)).expanduser().resolve())
        except Exception:
            continue
    # projects.json 登记在 workspace（search_root）下，读写容错；没有该文件直接忽略
    if search_root:
        try:
            ws = Path(search_root).expanduser().resolve()
            roots.extend(Path(p).resolve() for p in load_projects_manifest(ws))
        except Exception:
            pass

    seen_roots = set()
    for root in roots:
        key = str(root)
        if key in seen_roots:
            continue
        seen_roots.add(key)
        try:
            if not root.is_dir():
                continue
            # 只检查 root 自身与其直接子目录（深度限制 1 层）
            add(root)
            for p in sorted(root.iterdir()):
                try:
                    if p.is_dir() and p.name not in (".git", "__pycache__", "node_modules"):
                        add(p)
                except OSError:
                    continue
        except Exception:
            continue

    out.sort(key=lambda x: str(x.get("path") or "").lower())
    out.sort(key=lambda x: x.get("last_active") or "", reverse=True)
    out.sort(key=lambda x: 0 if x.get("current") else 1)
    return out


def list_trash(trash_dir, current=None, include_stats: bool = True):
    """列出回收站一层内的项目（in_trash=true，带 origin/trashed_at）。"""
    if not trash_dir:
        return []
    try:
        td = Path(trash_dir).resolve()
    except Exception:
        return []
    if not td.is_dir():
        return []
    items = []
    try:
        children = sorted(td.iterdir())
    except Exception:
        return []
    for p in children:
        try:
            if not p.is_dir():
                continue
            rp = p.resolve()
            if not (rp / "target.json").is_file():
                continue
            meta = _read_json(rp / ".trash-meta.json", {}) or {}
            entry = _project_entry(
                rp, current=current, include_stats=include_stats, in_trash=True,
                origin=str(meta.get("origin") or ""),
                trashed_at=str(meta.get("trashed_at") or ""))
            entry["bytes"] = entry.get("size_bytes", 0)
            items.append(entry)
        except Exception:
            continue
    items.sort(key=lambda x: (x.get("trashed_at") or "", x.get("name") or ""), reverse=True)
    return items


def collect_storage(target) -> dict:
    """只读统计磁盘占用；不删除、不修改任何文件。"""
    tpath = Path(target).resolve()
    if not tpath.exists():
        raise ValueError("target 目录不存在：%s" % tpath)
    _ensure_target_allowed(tpath)

    def size_of(p: Path):
        if not p.exists():
            return 0, 0, ""
        if p.is_file():
            try:
                st = p.stat()
                return st.st_size, 1, time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(st.st_mtime))
            except Exception:
                return 0, 0, ""
        total, files, latest = 0, 0, 0.0
        for root, dirs, names in os.walk(p):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
            for name in names:
                fp = Path(root) / name
                try:
                    st = fp.stat()
                except Exception:
                    continue
                total += st.st_size
                files += 1
                latest = max(latest, st.st_mtime)
        return total, files, (time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(latest)) if latest else "")

    specs = [
        ("evidence", "evidence/"),
        ("state.db", ["state.db", "state.db-wal", "state.db-shm"]),
        ("traffic.jsonl", "traffic.jsonl"),
        ("graph.jsonl", "graph.jsonl"),
        ("probe-ledger.jsonl", "probe-ledger.jsonl"),
        ("action-trace.jsonl", "action-trace.jsonl"),
        ("recon", "recon/"),
        ("inventory/proxy-logs", "inventory/proxy-logs/"),
        ("ops/plans/payloads", ["ops/", "plans/", "payloads/", "source-review/", "reviewer/"]),
    ]
    categories = []
    counted = 0
    for label, rels in specs:
        entries = rels if isinstance(rels, list) else [rels]
        size, files, mtime = 0, 0, ""
        for rel in entries:
            p = tpath / rel.rstrip("/")
            s, n, m = size_of(p)
            size += s
            files += n
            if m > mtime:
                mtime = m
        counted += size
        categories.append({
            "name": label,
            "size_bytes": size,
            "file_count": files,
            "mtime": mtime,
        })

    total_size, total_files, total_mtime = size_of(tpath)
    other = max(0, total_size - counted)
    categories.append({
        "name": "其他（含认证/日志/元数据）",
        "size_bytes": other,
        "file_count": max(0, total_files - sum(c["file_count"] for c in categories)),
        "mtime": total_mtime,
    })
    categories.sort(key=lambda c: -c["size_bytes"])
    return {
        "schema": "apf-dashboard-storage/v1",
        "target": str(tpath),
        "generated_at": _now_iso(),
        "total_bytes": total_size,
        "total_files": total_files,
        "categories": categories,
        "note": "V3 只读统计磁盘；项目软删除/恢复/彻底删除/清空在项目区回收站操作（彻底删除仅限回收站内项目，写审计），proxy-logs 仍仅标注可清理项，正式证据链优先于磁盘空间。",
    }


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="APF Dashboard DAL 只读快照")
    ap.add_argument("--target", required=True)
    ap.add_argument("--storage", action="store_true")
    args = ap.parse_args()
    if args.storage:
        print(json.dumps(collect_storage(args.target), ensure_ascii=False, indent=2))
    else:
        print(json.dumps(build_snapshot(args.target), ensure_ascii=False, indent=2))