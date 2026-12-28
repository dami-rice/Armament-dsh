#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""state.py —— state.db 是唯一真相源。

表：
  meta        键值（schema/version/target）
  traffic     全量请求账（mproxy 旁路与通用 adapter 都写；import 幂等）
  primitives  原语图节点（url path / service.method）；只由出口写
  findings    结论；status ∈ confirmed / ruled_out / open_proof_gap
  checkpoints 断点与 do_not_retry
  methods     方法台账（service.method → status 分布）

导出物 ``primitives.json`` / ``methods.json`` / ``state.md`` 只是视图，
不允许手改导出物来"修状态"。
"""
import argparse
import hashlib
import json
import re
import sqlite3
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import target_paths  # noqa: E402

SCHEMA = "state/v4"
SCHEMA_VERSION = 6
STATUSES = ("confirmed", "ruled_out", "open_proof_gap")


class SchemaVersionError(ValueError):
    """state.db schema 版本高于当前框架支持版本（SO-4）。"""

    code = "SCHEMA_VERSION_TOO_HIGH"

DDL = """
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT
);
CREATE TABLE IF NOT EXISTS traffic (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  digest TEXT UNIQUE,
  ts TEXT,
  method TEXT,
  url TEXT,
  status INTEGER,
  bytes INTEGER,
  evidence TEXT,
  via TEXT,
  location TEXT,
  fingerprint TEXT,
  wall TEXT,
  note TEXT,
  es_method TEXT,
  ts_unix REAL
);
CREATE TABLE IF NOT EXISTS primitives (
  node_id TEXT PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'open_proof_gap',
  kind TEXT DEFAULT '',
  evidence TEXT DEFAULT '',
  note TEXT DEFAULT '',
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  title TEXT,
  status TEXT NOT NULL DEFAULT 'open_proof_gap',
  category TEXT DEFAULT '',
  severity TEXT DEFAULT '',
  severity_auto TEXT DEFAULT '',
  severity_final TEXT DEFAULT '',
  severity_declared TEXT DEFAULT '',
  severity_reviewed TEXT DEFAULT '',
  severity_locked INTEGER DEFAULT 0,
  severity_audit_json TEXT DEFAULT '',
  boundary_json TEXT DEFAULT '{}',
  conclusion TEXT DEFAULT '',
  evidence_json TEXT DEFAULT '[]',
  gate_json TEXT DEFAULT '',
  missing_segments_json TEXT DEFAULT '[]',
  method TEXT DEFAULT '',
  endpoint TEXT DEFAULT '',
  param TEXT DEFAULT '',
  affected_points_json TEXT DEFAULT '[]',
  reportable INTEGER DEFAULT 0,
  note TEXT DEFAULT '',
  rubric_grade_json TEXT DEFAULT '',
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS checkpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT,
  note TEXT,
  hypothesis TEXT,
  next TEXT,
  do_not_retry_json TEXT DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS methods (
  service TEXT NOT NULL,
  method TEXT NOT NULL,
  status INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  last_ts TEXT,
  PRIMARY KEY (service, method, status)
);
CREATE TABLE IF NOT EXISTS intents (
  id TEXT PRIMARY KEY,
  asset_id TEXT DEFAULT '',
  endpoint_id TEXT DEFAULT '',
  param_id TEXT DEFAULT '',
  test_class TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'proposed',
  priority INTEGER DEFAULT 0,
  budget INTEGER DEFAULT 0,
  owner TEXT DEFAULT '',
  verdict TEXT DEFAULT '',
  evidence_json TEXT DEFAULT '[]',
  lease_until TEXT DEFAULT '',
  heartbeat_at TEXT DEFAULT '',
  attempts INTEGER DEFAULT 0,
  parent_ids_json TEXT DEFAULT '[]',
  trace_json TEXT DEFAULT '[]',
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS traces (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT,
  intent_id TEXT DEFAULT '',
  agent TEXT DEFAULT '',
  kind TEXT DEFAULT '',
  text TEXT DEFAULT '',
  evidence TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_traces_text ON traces(text);
CREATE INDEX IF NOT EXISTS idx_traffic_url ON traffic(url);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_intents_status ON intents(status);
"""


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _tune(conn):
    """并发基线：WAL + 忙等 + NORMAL 同步；多子代理同时写不互相锁死。"""
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.DatabaseError:
        # 只读库/网络盘不支持 WAL 时退回默认，不能因此让 state 打不开。
        pass


def _schema_version(conn):
    """读已有库版本：max(PRAGMA user_version, meta.schema_version, meta.schema/state/vN)。"""
    ver = 0
    try:
        ver = int(conn.execute("PRAGMA user_version").fetchone()[0] or 0)
    except Exception:
        ver = 0

    def _meta(key):
        try:
            row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
            return str(row[0]) if row and row[0] is not None else ""
        except Exception:
            return ""

    sv = _meta("schema_version")
    if sv.isdigit():
        ver = max(ver, int(sv))
    schema_s = _meta("schema")
    if schema_s.startswith("state/v"):
        tail = schema_s[len("state/v"):]
        if tail.isdigit():
            ver = max(ver, int(tail))
    return ver


def _reject_too_new(version, db):
    if version > SCHEMA_VERSION:
        raise SchemaVersionError(
            "SCHEMA_VERSION_TOO_HIGH: %s 的 schema v%d 高于当前框架支持的 v%d，"
            "拒绝打开；请升级框架，或用迁移前备份 state.db.bak-<version> 回退"
            % (db, version, SCHEMA_VERSION))


def _backup_before_migrate(conn, db, old_version):
    """迁移前 VACUUM INTO state.db.bak-<old_version>（已存在则加序号，不覆盖）。"""
    base = db.with_name("%s.bak-%d" % (db.name, int(old_version)))
    target = base
    n = 2
    while target.exists():
        target = db.with_name("%s.bak-%d.%d" % (db.name, int(old_version), n))
        n += 1
    try:
        conn.commit()
    except Exception:
        pass
    try:
        conn.execute("VACUUM INTO ?", (str(target),))
    except Exception:
        lit = str(target).replace("'", "''")
        conn.execute("VACUUM INTO '%s'" % lit)
    return target


def _stamp_version(conn):
    conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('schema',?)", (SCHEMA,))
    conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('schema_version',?)",
                 (str(SCHEMA_VERSION),))
    conn.execute("PRAGMA user_version=%d" % int(SCHEMA_VERSION))


def connect(target):
    db = target_paths.state_path(target)
    if not db.exists():
        init(target)
    conn = sqlite3.connect(str(db), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        old_ver = _schema_version(conn)
        _reject_too_new(old_ver, db)
        _tune(conn)
        if old_ver < SCHEMA_VERSION:
            # 旧库（v0/v1）进入迁移前先整库备份，迁移失败可回滚。
            _backup_before_migrate(conn, db, old_ver)
        conn.executescript(DDL)
        _migrate(conn)
        _stamp_version(conn)
        conn.commit()
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
        raise
    return conn


def connect_readonly(target):
    """只读连接 state.db；不建库、不迁移、不写 WAL/版本戳。

    库不存在抛 FileNotFoundError；WAL 不存在时用 immutable=1，避免 SQLite
    读连接去创建 -shm 文件。调用方负责关闭连接。
    """
    db = target_paths.state_path(target)
    if not db.exists():
        raise FileNotFoundError("state.db 不存在: %s" % db)
    wal = db.with_name(db.name + "-wal")
    immutable = not (wal.exists() and wal.stat().st_size > 0)
    uri = db.resolve().as_uri() + ("?mode=ro&immutable=1" if immutable else "?mode=ro")
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA busy_timeout=5000")
    except sqlite3.DatabaseError:
        pass
    return conn


def init(target):
    db = target_paths.state_path(target)
    db.parent.mkdir(parents=True, exist_ok=True)
    if db.exists() and db.stat().st_size > 0:
        # 已有库：走 connect 做版本拒绝/备份迁移，避免绕过保护。
        conn = connect(target)
        conn.close()
        try:
            target_paths.ensure_owner(target)
        except Exception:
            pass
        return db
    conn = sqlite3.connect(str(db), timeout=10.0)
    try:
        _tune(conn)
        conn.executescript(DDL)
        _migrate(conn)
        _stamp_version(conn)
        conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('created',?)", (now(),))
        conn.commit()
    finally:
        conn.close()
    try:
        target_paths.ensure_owner(target)
    except Exception:
        pass
    return db


def _migrate(conn):
    """已有库补列；不改历史行，只加 schema 演进需要的空列。"""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
    for col, ddl in (("reportable", "INTEGER DEFAULT 0"),
                     ("severity_auto", "TEXT DEFAULT ''"),
                     ("severity_final", "TEXT DEFAULT ''"),
                     ("severity_declared", "TEXT DEFAULT ''"),
                     ("severity_reviewed", "TEXT DEFAULT ''"),
                     ("severity_locked", "INTEGER DEFAULT 0"),
                     ("severity_audit_json", "TEXT DEFAULT ''"),
                     ("boundary_json", "TEXT DEFAULT '{}'"),
                     ("conclusion", "TEXT DEFAULT ''"),
                     ("missing_segments_json", "TEXT DEFAULT '[]'"),
                     ("method", "TEXT DEFAULT ''"),
                     ("endpoint", "TEXT DEFAULT ''"),
                     ("param", "TEXT DEFAULT ''"),
                     ("affected_points_json", "TEXT DEFAULT '[]'"),
                     ("rubric_grade_json", "TEXT DEFAULT ''")):
        if col not in cols:
            conn.execute("ALTER TABLE findings ADD COLUMN %s %s" % (col, ddl))
    icols = {r[1] for r in conn.execute("PRAGMA table_info(intents)").fetchall()}
    for col, ddl in (("lease_until", "TEXT DEFAULT ''"),
                     ("heartbeat_at", "TEXT DEFAULT ''"),
                     ("attempts", "INTEGER DEFAULT 0"),
                     ("parent_ids_json", "TEXT DEFAULT '[]'"),
                     ("trace_json", "TEXT DEFAULT '[]'")):
        if col not in icols:
            conn.execute("ALTER TABLE intents ADD COLUMN %s %s" % (col, ddl))


def _digest(rec):
    key = json.dumps([rec.get("ts"), rec.get("method"), rec.get("url"),
                      rec.get("status"), rec.get("evidence")],
                     ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:20]


def import_traffic(target):
    """traffic.jsonl -> state.traffic；按 digest 幂等，重复 import 不涨行。"""
    target = Path(target)
    init(target)
    path = target_paths.traffic_path(target)
    conn = connect(target)
    inserted = skipped = broken = 0
    lines = 0
    try:
        if path.exists():
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.strip():
                    continue
                lines += 1
                try:
                    rec = json.loads(line)
                except Exception:
                    broken += 1
                    continue
                d = _digest(rec)
                inserted_now = False
                try:
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO traffic"
                        "(digest,ts,method,url,status,bytes,evidence,via,location,"
                        "fingerprint,wall,note,es_method,ts_unix) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (d, rec.get("ts_iso") or str(rec.get("ts") or ""),
                         rec.get("method"), rec.get("url"), rec.get("status"),
                         rec.get("bytes"), rec.get("evidence"), rec.get("via"),
                         rec.get("location"), rec.get("fingerprint"), rec.get("wall"),
                         rec.get("note"), rec.get("es_method"),
                         float(rec.get("ts") or 0) or None))
                    if cur.rowcount:
                        inserted += 1
                        inserted_now = True
                    else:
                        skipped += 1
                except sqlite3.IntegrityError:
                    skipped += 1
                # P2-3：重复行 skip 时不能再 bump methods，否则幂等 import 会膨胀。
                if inserted_now:
                    es = rec.get("es_method")
                    if es and "." in str(es):
                        svc, meth = str(es).split(".", 1)
                        _bump_method(conn, svc, meth, rec.get("status"))
        conn.commit()
    finally:
        conn.close()
    return {"lines": lines, "inserted": inserted, "skipped": skipped, "broken": broken}


def _bump_method(conn, service, method, status):
    try:
        st = int(status)
    except Exception:
        return
    row = conn.execute("SELECT count FROM methods WHERE service=? AND method=? AND status=?",
                       (service, method, st)).fetchone()
    if row:
        conn.execute("UPDATE methods SET count=count+1,last_ts=? WHERE service=? AND method=? AND status=?",
                     (now(), service, method, st))
    else:
        conn.execute("INSERT INTO methods(service,method,status,count,last_ts) VALUES(?,?,?,?,?)",
                     (service, method, st, 1, now()))


def graph_from_db(conn, target):
    nodes = {}
    for r in conn.execute("SELECT * FROM primitives").fetchall():
        nodes[str(r["node_id"])] = dict(r)
    return {"schema": "graph/v1", "target": str(target), "nodes": nodes, "edges": []}


def methods_from_db(conn):
    out = {}
    for r in conn.execute("SELECT * FROM methods").fetchall():
        svc = str(r["service"])
        out.setdefault(svc, {}).setdefault(str(r["method"]), {"statuses": {}})
        out[svc][str(r["method"])]["statuses"][str(r["status"])] = int(r["count"])
    return out


def upsert_primitive(target, node_id, status=None, kind=None, evidence=None, note=None):
    if status is not None and status not in STATUSES:
        raise ValueError("非法 status: %s（允许 %s）" % (status, STATUSES))
    conn = connect(target)
    try:
        row = conn.execute("SELECT * FROM primitives WHERE node_id=?", (node_id,)).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO primitives(node_id,status,kind,evidence,note,updated_at) "
                "VALUES(?,?,?,?,?,?)",
                (node_id, status or "open_proof_gap", kind or "", evidence or "", note or "", now()))
        else:
            conn.execute(
                "UPDATE primitives SET status=?,kind=?,evidence=?,note=?,updated_at=? WHERE node_id=?",
                (status if status is not None else row["status"],
                 kind if kind is not None else row["kind"],
                 evidence if evidence is not None else row["evidence"],
                 note if note is not None else row["note"],
                 now(), node_id))
        conn.commit()
    finally:
        conn.close()


def _affected_points_list(value):
    """把 affected_points 统一成去重后的字符串列表（兼容 JSON 字符串/换行列表）。"""
    if value in (None, ""):
        return []
    items = value
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return []
        if s[:1] in "[{\"":
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    items = parsed
                elif isinstance(parsed, dict):
                    items = [parsed]
                else:
                    items = [str(parsed)]
            except Exception:
                items = re.split(r"[\n,，]+", s)
        else:
            items = re.split(r"[\n,，]+", s)
    elif not isinstance(value, (list, tuple, set)):
        items = [value]
    out = []
    for item in items:
        if isinstance(item, dict):
            text = " ".join(str(item.get(k) or "").strip() for k in ("method", "endpoint", "url", "path", "param") if item.get(k))
            text = text or json.dumps(item, ensure_ascii=False, sort_keys=True)
        else:
            text = str(item or "").strip()
        if text and text not in out:
            out.append(text)
    return out


def add_finding(target, finding_id, title, status="open_proof_gap",
                category="", severity="", evidence=None, note="", boundary=None,
                method="", endpoint="", param="", affected_points=None):
    if status not in STATUSES:
        raise ValueError("非法 status: %s" % status)
    conn = connect(target)
    try:
        exists = conn.execute("SELECT id FROM findings WHERE id=?", (finding_id,)).fetchone()
        if exists is not None:
            # P2-4：同 ID 重复写入必须拒绝，不能静默覆盖原结论/证据。
            raise ValueError("finding 已存在，拒绝覆盖: %s" % finding_id)
        conn.execute(
            "INSERT INTO findings"
            "(id,title,status,category,severity,evidence_json,gate_json,note,boundary_json,"
            "method,endpoint,param,affected_points_json,updated_at) "
            "VALUES(?,?,?,?,?,?,'',?,?,?,?,?,?,?)",
            (finding_id, title, status, category, severity,
             json.dumps(evidence or [], ensure_ascii=False), note,
             json.dumps(boundary or {}, ensure_ascii=False),
             str(method or ""), str(endpoint or ""), str(param or ""),
             json.dumps(_affected_points_list(affected_points), ensure_ascii=False),
             now()))
        conn.commit()
    finally:
        conn.close()


def finding_exists(target, finding_id):
    conn = connect(target)
    try:
        return conn.execute("SELECT 1 FROM findings WHERE id=?", (finding_id,)).fetchone() is not None
    finally:
        conn.close()


def delete_finding(target, finding_id):
    """P2-1 回滚用：只删除本次新建的 finding。"""
    conn = connect(target)
    try:
        conn.execute("DELETE FROM findings WHERE id=?", (finding_id,))
        conn.commit()
    finally:
        conn.close()


def set_finding_gate(target, finding_id, gate_json):
    """写入 finding 的三段式证据（sink/entry/controllability）；state.db 为真。"""
    conn = connect(target)
    try:
        conn.execute("UPDATE findings SET gate_json=?, updated_at=? WHERE id=?",
                     (json.dumps(gate_json or {}, ensure_ascii=False), now(), finding_id))
        conn.commit()
    finally:
        conn.close()


def set_finding_rubric_grade(target, finding_id, grade):
    """写入 AI 评分手册评级结果，并用 AI 定级覆盖 finding 的正式定级。

    AI 评级结果作为新的正式 severity/severity_final，同时置 severity_locked=1，
    防止下次快照 enrich 时被标准自动规则回写；原始审计信息保留在
    severity_audit_json 的 lock_history 中。
    """
    if not isinstance(grade, dict):
        raise ValueError("评级结果必须是 JSON 对象")
    payload = json.dumps(grade, ensure_ascii=False, separators=(",", ":"))
    if len(payload.encode("utf-8")) > 20000:
        raise ValueError("评级结果超过 20KB 限制")
    raw_sev = str(grade.get("severity") or "").strip().lower()
    applied_sev = "info" if raw_sev == "none" else raw_sev
    if applied_sev not in ("critical", "high", "medium", "low", "info"):
        raise ValueError("评级结果 severity 非法: %r" % raw_sev)
    conn = connect(target)
    try:
        row = conn.execute(
            "SELECT severity, severity_final, severity_audit_json FROM findings WHERE id=?",
            (finding_id,)).fetchone()
        if row is None:
            raise ValueError("finding 不存在: %s" % finding_id)
        old_sev = str(row["severity_final"] or row["severity"] or "")
        try:
            audit = json.loads(row["severity_audit_json"] or "{}")
        except Exception:
            audit = {}
        if not isinstance(audit, dict):
            audit = {}
        hist = list(audit.get("lock_history") or [])
        ts = now()
        hist.append({
            "at": ts,
            "by": "AI评级",
            "locked": True,
            "severity": applied_sev,
            "rubric_id": str(grade.get("rubric_id") or ""),
            "previous_severity": old_sev,
        })
        audit["lock_history"] = hist[-20:]
        audit["locked"] = True
        audit["locked_by"] = "AI评级"
        audit["ai_grade_applied_at"] = ts
        audit["ai_grade_previous_severity"] = old_sev
        conn.execute(
            "UPDATE findings SET rubric_grade_json=?, severity=?, severity_final=?, "
            "severity_locked=1, severity_audit_json=?, updated_at=? WHERE id=?",
            (payload, applied_sev, applied_sev,
             json.dumps(audit, ensure_ascii=False), ts, finding_id))
        conn.commit()
    finally:
        conn.close()
    return {
        "ok": True,
        "id": finding_id,
        "rubric_grade": grade,
        "severity_applied": applied_sev,
        "severity_locked": True,
    }


def set_finding_status(target, finding_id, status, note=None):
    """v7.0：Verifier 复核后落库；status ∈ confirmed/ruled_out/open_proof_gap。"""
    if status not in STATUSES:
        raise ValueError("非法 finding status: %s" % status)
    conn = connect(target)
    try:
        row = conn.execute("SELECT id FROM findings WHERE id=?", (finding_id,)).fetchone()
        if row is None:
            raise ValueError("finding 不存在: %s" % finding_id)
        if note is not None:
            conn.execute("UPDATE findings SET status=?, note=?, updated_at=? WHERE id=?",
                         (status, note, now(), finding_id))
        else:
            conn.execute("UPDATE findings SET status=?, updated_at=? WHERE id=?",
                         (status, now(), finding_id))
        conn.commit()
    finally:
        conn.close()
    return {"id": finding_id, "status": status}


_ENDPOINT_METHOD_RE = re.compile(
    r"^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\s+(.+?)\s*$", re.I)


def _norm_endpoint_path(endpoint):
    """从 endpoint/url/path 中取规范化 path；与覆盖账共用 coverage.norm_path。

    DSH 的 endpoint 常写成 "POST /api/pay/payments"，这里由 _dedupe_key 先拆 method。
    """
    ep = str(endpoint or "").strip()
    if not ep:
        return ""
    try:
        import coverage as _coverage
        return str(_coverage.norm_path(ep) or "")
    except Exception:
        return ep.split("?", 1)[0].rstrip("/") or "/"


def _dedupe_key(category, note="", method="", endpoint="", param="",
                affected_points=None):
    """统一 finding 指纹：METHOD + path + category/root_cause。

    - endpoint/url 若为 "POST /api/x" 形式，先拆出 method；
    - path 用 coverage.norm_path 归一（数字/UUID/HEX 段折叠）；
    - DSH 的 category/test_class 可能不在 CWE_MAP，取不到 CWE 时原样作为 root_cause；
    - note 兼容旧 JSON 字符串（endpoint_id/param_id/cwe/test_class）。
    """
    meta = {}
    if isinstance(note, dict):
        meta = note
    else:
        try:
            meta = json.loads(str(note or "") or "{}")
        except Exception:
            meta = {}
    if not isinstance(meta, dict):
        meta = {}
    else:
        meta = dict(meta)
        # 兼容旧调用：payload.note 是含 endpoint_id/param_id/cwe/test_class 的 JSON 字符串。
        nested = meta.get("note")
        if isinstance(nested, str) and nested.strip().startswith("{"):
            try:
                nmeta = json.loads(nested)
                if isinstance(nmeta, dict):
                    for k in ("endpoint", "url", "path", "endpoint_id", "method",
                              "http_method", "param", "param_id", "cwe",
                              "test_class", "category", "vulnclass"):
                        if not meta.get(k) and nmeta.get(k):
                            meta[k] = nmeta[k]
            except Exception:
                pass
    cat = str(category or meta.get("test_class") or meta.get("category")
              or meta.get("vulnclass") or "").strip().lower()
    meth = str(method or meta.get("method") or meta.get("http_method") or "").strip().upper()
    ep = str(endpoint or meta.get("endpoint") or meta.get("url")
             or meta.get("path") or meta.get("endpoint_id") or "").strip()
    m = _ENDPOINT_METHOD_RE.match(ep)
    if m:
        if not meth:
            meth = m.group(1).upper()
        ep = m.group(2).strip()
    try:
        import findings
        cwe = str(meta.get("cwe") or findings.CWE_MAP.get(cat, "") or cat)
    except Exception:
        cwe = str(meta.get("cwe") or cat)
    par = str(param or meta.get("param_id") or meta.get("param") or "").strip()
    path = _norm_endpoint_path(ep)
    return {"category": cat, "method": meth, "path": path, "endpoint": path,
            "param": par, "cwe": cwe, "root_cause": cwe,
            "affected_points": _affected_points_list(affected_points)}


def _dedupe_tuple(key):
    return (key.get("method") or "", key.get("path") or "",
            key.get("category") or "", key.get("root_cause") or "")


def find_duplicate(target, category, note="", method="", endpoint="", param="",
                   affected_points=None):
    """按统一指纹查找已有 finding（候选/确认/ruled_out 均可命中）。"""
    key = _dedupe_key(category, note, method=method, endpoint=endpoint,
                      param=param, affected_points=affected_points)
    if not key["category"]:
        return None
    # 没有可定位端点时宁可不合并：只凭 category 合并会把同类的不同漏洞混成一条。
    if not (key["path"] or key["param"]):
        return None
    conn = connect(target)
    try:
        rows = [dict(r) for r in conn.execute(
            "SELECT id,title,status,category,severity,evidence_json,note,"
            "method,endpoint,param,affected_points_json FROM findings "
            "WHERE lower(category)=?", (key["category"],)).fetchall()]
    finally:
        conn.close()
    prio = {"confirmed": 0, "open_proof_gap": 1, "ruled_out": 2}
    rows.sort(key=lambda r: (prio.get(str(r.get("status") or ""), 9),
                             str(r.get("id") or "")), reverse=False)
    for row in rows:
        try:
            k2 = _dedupe_key(row.get("category"), note=row.get("note"),
                             method=row.get("method") or "",
                             endpoint=row.get("endpoint") or "",
                             param=row.get("param") or "")
        except Exception:
            continue
        if _dedupe_tuple(k2) == _dedupe_tuple(key):
            row["dedupe_key"] = key
            return row
    return None


def merge_evidence(target, finding_id, evidence, severity="", status="",
                   method="", endpoint="", param="", affected_points=None,
                   note="", title=""):
    """把新证据并进已有 finding，并按等级取高、合并参数/受影响点（不新增行）。"""
    conn = connect(target)
    try:
        row = conn.execute(
            "SELECT evidence_json,severity,status,method,endpoint,param,"
            "affected_points_json,title,note FROM findings WHERE id=?",
            (finding_id,)).fetchone()
        if row is None:
            raise ValueError("finding 不存在: %s" % finding_id)
        try:
            old = json.loads(row["evidence_json"] or "[]")
        except Exception:
            old = []
        if not isinstance(old, list):
            old = [old] if old else []
        merged = sorted({str(x) for x in (old or [])} | {str(x) for x in (evidence or [])})
        order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        sev = row["severity"] or ""
        if order.get(str(severity or ""), 0) > order.get(str(sev or ""), 0):
            sev = severity
        old_status = str(row["status"] or "")
        new_status = str(status or "").strip()
        final_status = old_status
        if old_status == "confirmed" or new_status == "confirmed":
            final_status = "confirmed" if (old_status == "confirmed" or new_status == "confirmed") else old_status
        elif new_status and old_status != "confirmed":
            # 新候选可以重新打开曾 ruled_out 的同指纹项；其余保持原状态。
            if old_status == "ruled_out" and new_status == "open_proof_gap":
                final_status = "open_proof_gap"
            elif not old_status:
                final_status = new_status
        def _pick(col, val):
            cur = str(row[col] or "").strip()
            nv = str(val or "").strip()
            return nv if nv and not cur else cur
        new_method = _pick("method", method)
        new_endpoint = _pick("endpoint", endpoint)
        new_param = _pick("param", param)
        try:
            old_points = json.loads(row["affected_points_json"] or "[]")
        except Exception:
            old_points = []
        points = _affected_points_list(old_points)
        for p in _affected_points_list(affected_points):
            if p not in points:
                points.append(p)
        new_title = str(row["title"] or "") or str(title or "")
        new_note = str(row["note"] or "") or str(note or "")
        conn.execute(
            "UPDATE findings SET evidence_json=?,severity=?,status=?,method=?,"
            "endpoint=?,param=?,affected_points_json=?,title=?,note=?,updated_at=? "
            "WHERE id=?",
            (json.dumps(merged, ensure_ascii=False), sev, final_status,
             new_method, new_endpoint, new_param,
             json.dumps(points, ensure_ascii=False), new_title, new_note,
             now(), finding_id))
        conn.commit()
        return {"id": finding_id, "evidence": len(merged), "severity": sev,
                "status": final_status, "method": new_method,
                "endpoint": new_endpoint, "param": new_param,
                "affected_points": points, "updated": True}
    finally:
        conn.close()


# ---- P3 intent 状态机：单向推进，done/blocked/exhausted 为终态 ----
# 与 graph.INTENT_FLOW 对齐（仅为状态枚举/派生投影；生产迁移仍走 graph.update_node）
INTENT_FLOW = {
    "proposed": {"approved", "running", "paused", "blocked", "exhausted"},
    "approved": {"running", "paused", "blocked", "exhausted"},
    "running": {"approved", "open", "paused", "done", "blocked", "exhausted"},
    "paused": {"approved", "running", "open", "blocked", "exhausted"},
    "done": set(),
    "blocked": {"open"},
    "exhausted": set(),
}
INTENT_STATUSES = tuple(INTENT_FLOW)


_GRAPH_INTENT_STATUS_TO_DB = {
    "open": "proposed", "running": "running", "paused": "paused",
    "done": "done", "blocked": "blocked", "exhausted": "exhausted",
    "stopped": "blocked", "deleted": "exhausted", "quarantined": "blocked",
}
_DB_INTENT_STATUS_TO_GRAPH = {
    "proposed": "open", "approved": "open", "running": "running",
    "paused": "paused", "done": "done", "blocked": "blocked",
    "exhausted": "exhausted",
}
_INTENT_PROJECTION_FIELDS = (
    "asset_id", "endpoint_id", "param_id", "test_class", "status", "priority",
    "budget", "owner", "verdict", "evidence_json", "lease_until",
    "heartbeat_at", "attempts", "parent_ids_json", "updated_at",
)


def _project_intent_row(node):
    """graph intent 节点 -> state.db.intents 行（纯函数，供投影与对账共用）。"""
    payload = node.get("payload") or {}
    asset_ids = payload.get("asset_ids") or []
    first_asset = asset_ids[0] if isinstance(asset_ids, list) and asset_ids else ""
    return {
        "id": str(node.get("id") or ""),
        "asset_id": str(payload.get("asset_id") or first_asset or ""),
        "endpoint_id": str(payload.get("endpoint_id") or ""),
        "param_id": str(payload.get("param_id") or ""),
        "test_class": str(payload.get("test_class") or ""),
        "status": _GRAPH_INTENT_STATUS_TO_DB.get(str(node.get("state") or ""), "proposed"),
        "priority": int(node.get("priority") or 0),
        "budget": int(payload.get("quota_probes") or payload.get("budget") or 0),
        "owner": str(node.get("owner") or ""),
        "verdict": str(payload.get("verdict") or ""),
        "evidence_json": json.dumps(node.get("evidence") or [], ensure_ascii=False),
        "lease_until": str(payload.get("lease_until") or ""),
        "heartbeat_at": str(payload.get("heartbeat_at") or ""),
        "attempts": int(payload.get("attempts") or 0),
        "parent_ids_json": json.dumps(node.get("parent_ids") or [], ensure_ascii=False),
        "updated_at": str(node.get("updated_at") or now()),
    }


def sync_intents(target):
    """v8.3.2 R2-1：把 graph 的 intent 事件投影到 state.db.intents（单向）。

    graph.jsonl 是 intent 的唯一写源；state.db.intents 只是读模型/历史兼容。
    只 upsert graph 里存在的 intent，不删除 DB-only 行——那些孤儿由
    reconcile 报告、由 graph.reclaim_orphans 回收，不能静默抹掉。
    """
    import graph as graph_mod
    nodes = graph_mod.load(target)
    rows = [_project_intent_row(n) for n in nodes.values()
            if n.get("kind") == "intent" and str(n.get("id") or "")]
    conn = connect(target)
    written = unchanged = 0
    try:
        for r in rows:
            cur = conn.execute("SELECT %s FROM intents WHERE id=?" %
                               ",".join(_INTENT_PROJECTION_FIELDS),
                               (r["id"],)).fetchone()
            if cur is not None:
                cur_d = dict(cur)
                if all(str(cur_d.get(k) if cur_d.get(k) is not None else "") ==
                       str(r.get(k) if r.get(k) is not None else "")
                       for k in _INTENT_PROJECTION_FIELDS):
                    unchanged += 1
                    continue
                conn.execute(
                    "UPDATE intents SET %s WHERE id=?" %
                    ",".join("%s=?" % k for k in _INTENT_PROJECTION_FIELDS),
                    [r[k] for k in _INTENT_PROJECTION_FIELDS] + [r["id"]])
            else:
                cols = ["id"] + list(_INTENT_PROJECTION_FIELDS) + ["trace_json"]
                conn.execute(
                    "INSERT INTO intents(%s) VALUES(%s)" %
                    (",".join(cols), ",".join("?" for _ in cols)),
                    [r["id"]] + [r[k] for k in _INTENT_PROJECTION_FIELDS] + ["[]"])
            written += 1
        conn.commit()
    finally:
        conn.close()
    return {"schema": "intent-projection/v1", "projected": len(rows),
            "written": written, "unchanged": unchanged}


def reclaim_db_only_intents(target):
    """v8.3.2 R2-1：回收 state.db 里不在 graph 的活跃 intent（DB-only 孤儿）。"""
    import graph as graph_mod
    nodes = graph_mod.load(target)
    graph_ids = {str(k) for k, n in nodes.items() if n.get("kind") == "intent"}
    conn = connect(target)
    out = []
    try:
        rows = conn.execute(
            "SELECT id,status,owner,attempts FROM intents "
            "WHERE status IN ('proposed','approved','running')").fetchall()
        for r in rows:
            iid = str(r["id"])
            if iid in graph_ids:
                continue
            cur = conn.execute(
                "UPDATE intents SET status='exhausted', verdict=?, owner='', "
                "lease_until='', heartbeat_at='', updated_at=? "
                "WHERE id=? AND status IN ('proposed','approved','running')",
                ("orphan_db_only: 不在 graph 中", now(), iid))
            if cur.rowcount:
                out.append({"id": iid, "owner": str(r["owner"] or ""),
                            "attempts": int(r["attempts"] or 0),
                            "source": "state.db", "reason": "db_only_orphan"})
        conn.commit()
    finally:
        conn.close()
    return out


def intent_add(target, intent_id, asset_id="", endpoint_id="", param_id="",
               test_class="", priority=0, budget=0, owner="", parent_ids=None):
    """v8.3.2 R2-4：intent 单写（graph 事件为权威），重复添加不再静默。

    返回 {"id", "duplicate": bool, "node": ...}；重复时 duplicate=True 并给出
    既有节点，调用方必须自己决定是否复用/改派，不再被 INSERT OR IGNORE 吞掉。
    """
    import graph as graph_mod
    iid = str(intent_id or "").strip()
    if not iid:
        raise ValueError("intent_add 需要 intent_id")
    existing = graph_mod.get(target, iid)
    if existing is not None:
        return {"schema": "state-intent-add/v1", "id": iid, "duplicate": True,
                "status": "duplicate", "node": existing}
    node = graph_mod.append_node(
        target, "intent", state="open", priority=priority,
        owner=str(owner or ""), parent_ids=parent_ids, node_id=iid,
        payload={"intent_id": iid, "asset_id": str(asset_id or ""),
                 "endpoint_id": str(endpoint_id or ""),
                 "param_id": str(param_id or ""),
                 "test_class": str(test_class or ""),
                 "quota_probes": int(budget or 0),
                 "db_legacy_entry": True})
    sync_intents(target)
    return {"schema": "state-intent-add/v1", "id": iid, "duplicate": False,
            "status": "created", "node": node}


def _intent_transition(target, intent_id, new_status, owner=None, verdict=None,
                       evidence=None):
    """v8.3.2 R2-1：状态迁移写 graph 事件，再投影；不再直接 UPDATE state.db。

    失败抛 ValueError（与 graph.update_node 的不可逆/不存在错误同口径）。
    """
    if new_status not in INTENT_STATUSES:
        raise ValueError("非法 intent status: %s" % new_status)
    import graph as graph_mod
    gstate = _DB_INTENT_STATUS_TO_GRAPH.get(new_status)
    node = graph_mod.get(target, intent_id)
    if node is None:
        raise ValueError("intent 不存在于 graph: %s（state.db.intents 只是投影）"
                         % intent_id)
    payload_merge = {}
    if verdict is not None:
        payload_merge["verdict"] = verdict
    updated = graph_mod.update_node(
        target, intent_id, state=gstate,
        owner=(owner if owner is not None else None),
        payload_merge=(payload_merge or None),
        evidence_add=(evidence or None),
        completed=gstate in ("done", "blocked", "exhausted"))
    sync_intents(target)
    return updated


def _lease_until(ttl=0):
    try:
        ttl = int(ttl or 0)
    except Exception:
        ttl = 0
    if ttl <= 0:
        return ""
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() + ttl))


def intent_claim(target, intent_id, owner="agent", ttl=0):
    """v8.3.2 R2-4：intent claim 统一返回 dict；失败抛 ValueError。

    真正认领走 graph.claim_intent（同一把图锁 + 租约），成功后再投影到
    state.db.intents。返回值：{"schema","ok","id","owner","status","node","row"}。
    """
    import graph as graph_mod
    node = graph_mod.get(target, intent_id)
    if node is None or node.get("kind") != "intent":
        raise ValueError("intent 不存在于 graph: %s（state.db.intents 只是投影；"
                         "DB-only 孤儿请先 graph.reclaim_orphans/repair）" % intent_id)
    claimed = graph_mod.claim_intent(target, intent_id, owner, ttl=ttl)
    sync_intents(target)
    row = None
    conn = connect(target)
    try:
        r = conn.execute("SELECT * FROM intents WHERE id=?", (intent_id,)).fetchone()
        row = dict(r) if r is not None else None
    finally:
        conn.close()
    return {"schema": "state-intent-claim/v1", "ok": True, "id": str(intent_id),
            "owner": str(owner or ""), "status": "running", "node": claimed,
            "row": row}


def intent_heartbeat(target, intent_id, owner="", ttl=0):
    """续租：只有当前 owner 能心跳；写 graph 后投影，返回 dict。"""
    import graph as graph_mod
    node = graph_mod.heartbeat_intent(target, intent_id, owner, ttl=ttl)
    sync_intents(target)
    return {"schema": "state-intent-heartbeat/v1", "ok": True, "id": str(intent_id),
            "owner": str(owner or ""), "node": node}


def intent_release(target, intent_id, owner=""):
    """主动放回：running/blocked → open，清 owner/租约；返回 dict。"""
    import graph as graph_mod
    node = graph_mod.release_intent(target, intent_id, owner)
    sync_intents(target)
    return {"schema": "state-intent-release/v1", "ok": True, "id": str(intent_id),
            "owner": str(owner or ""), "node": node}


def intent_close(target, intent_id, status, verdict="", evidence=None):
    if status not in ("done", "blocked", "exhausted"):
        raise ValueError("close 只能到 done/blocked/exhausted")
    node = _intent_transition(target, intent_id, status, verdict=verdict,
                              evidence=evidence or [])
    return {"schema": "state-intent-close/v1", "ok": True, "id": str(intent_id),
            "status": status, "verdict": str(verdict or ""), "node": node}


def intent_list(target, status=None, sync=False):
    """列出 intent 投影行；默认纯只读（不 sync、不建库、不写版本戳）。

    读之前若需要把 graph 的新事件投影到 state.db，由写路径显式调用
    sync_intents(target)，或调用方传 sync=True；避免每次 Dashboard 快照
    或 hypothesis.plan 都触发 SQLite 写事务。
    """
    if sync:
        try:
            sync_intents(target)
        except Exception:
            pass
    try:
        conn = connect_readonly(target)
    except FileNotFoundError:
        return []
    try:
        if status:
            rows = conn.execute("SELECT * FROM intents WHERE status=? ORDER BY priority DESC, id",
                                (status,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM intents ORDER BY priority DESC, id").fetchall()
        out = [dict(r) for r in rows]
    except sqlite3.OperationalError:
        out = []
    finally:
        conn.close()
    for r in out:
        try:
            r["evidence"] = json.loads(r.get("evidence_json") or "[]")
        except Exception:
            r["evidence"] = []
    return out


def add_checkpoint(target, note="", hypothesis="", next_="", do_not_retry=None):
    conn = connect(target)
    try:
        conn.execute(
            "INSERT INTO checkpoints(ts,note,hypothesis,next,do_not_retry_json) VALUES(?,?,?,?,?)",
            (now(), note, hypothesis, next_,
             json.dumps(do_not_retry or [], ensure_ascii=False)))
        conn.commit()
    finally:
        conn.close()


def _rel_target(target):
    """导出物里的 target 必须是相对路径；不写构建机绝对路径。"""
    import os
    try:
        return Path(os.path.relpath(Path(target).resolve(), Path.cwd().resolve())).as_posix()
    except Exception:
        return Path(target).as_posix()


_FIND_STATE_TO_STATUS = {"confirmed": "confirmed", "dismissed": "ruled_out",
                         "pending": "open_proof_gap"}


def _graph_find_rows(target):
    """v7.7.2 P0-3：把探索图里的 find/finding 节点读成对外视图的行。

    背景：record --kind find 是**文件存储**（evidence/finds/*.json）+ 图节点，
    从来不进 state.db 的 findings 表；而 findings.json 只导那张表。结果是
    图里 7 条 find（5 条 confirmed）、对外视图 0 条 —— 现场就是这么踩的。

    这里用读时并集修，不写库：单一事实源仍是 graph，历史目标不用重跑
    record 就能把已确认的 find 补回视图。
    """
    try:
        import graph
        nodes = graph.load(target)
    except Exception:
        return []
    rows = []
    for n in nodes.values():
        if n.get("kind") not in ("find", "finding"):
            continue
        payload = n.get("payload") or {}
        _segs = payload.get("segments")
        if not isinstance(_segs, dict):
            _gate = payload.get("gate") if isinstance(payload.get("gate"), dict) else {}
            _segs = _gate.get("segments") if isinstance(_gate.get("segments"), dict) else {}
        rows.append({
            "id": str(payload.get("find_id") or payload.get("finding_id")
                      or n.get("id") or ""),
            "title": str(payload.get("title") or payload.get("summary") or "find"),
            "status": _FIND_STATE_TO_STATUS.get(str(n.get("state") or ""),
                                               "open_proof_gap"),
            "category": str(payload.get("vulnclass") or payload.get("category") or ""),
            "severity": str(payload.get("severity") or ""),
            "endpoint": str(payload.get("endpoint") or payload.get("url") or ""),
            "param": str(payload.get("param") or ""),
            "summary": str(payload.get("summary") or payload.get("note") or ""),
            "evidence": json.dumps(n.get("evidence") or [], ensure_ascii=False),
            "gate_json": json.dumps({"segments": _segs}, ensure_ascii=False) if _segs else "",
            "note": str(payload.get("summary") or payload.get("note")
                        or ("graph:%s" % (n.get("id") or ""))),
            "_source": "graph",
        })
    return rows


def _atomic_write(path, text):
    """v7.7.3 FI-C04 / v8.3.2 R2-5：并发导出原子替换。

    旧实现只 import fcntl，在 Windows 上 ImportError 被 except: pass 吞掉
    = 完全没有锁。现在统一用 ledger._FileLock（POSIX flock / Windows msvcrt
    非阻塞自旋），临时文件带 pid 后缀，避免两个进程写同一个 .tmp。
    """
    import os
    import ledger as _ledger
    path = Path(path)
    lock_path = path.with_suffix(path.suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+b") as fh:
        with _ledger._FileLock(fh):
            tmp = path.with_suffix(path.suffix + ".tmp.%d" % os.getpid())
            tmp.write_text(text, encoding="utf-8")
            os.replace(tmp, path)


def export_views(target):
    """P6：唯一导出入口；state.md/json 只允许由这里生成，禁止手改。"""
    target = Path(target)
    rel = _rel_target(target)
    conn = connect(target)
    try:
        # v8.3.2 R2-5：先拿写锁再读快照，finds/methods/checkpoints/traffic
        # 必须来自同一事务视图，不能边读边被别的子代理插入。
        conn.execute("BEGIN IMMEDIATE")
        prim = [dict(r) for r in conn.execute("SELECT * FROM primitives ORDER BY node_id").fetchall()]
        finds = [dict(r) for r in conn.execute("SELECT * FROM findings ORDER BY id").fetchall()]
        for f in finds:
            f["_source"] = "state.db"
        # v7.7.2 P0-3：并上图里的 find/finding（state.db 优先，同 id 不重复）
        seen = {str(f.get("id") or "") for f in finds}
        graph_rows = _graph_find_rows(target)
        for row in graph_rows:
            if row["id"] and row["id"] not in seen:
                seen.add(row["id"])
                finds.append(row)
        # v8.3.3 R6 CL-1/2/3：reportable / severity_auto / severity_final / conclusion
        # 统一实时重算；state.db 的存储与 findings.json 的导出必须同源同值。
        # 默认使用目标当前生效的 DSH 漏洞标准（内置 dsh 或目标级 vuln-standard.json）。
        try:
            import reporting.standard as _standard
            finds = _standard.enrich_findings(target, finds)
            for f in finds:
                if f.get("_source") != "state.db":
                    continue
                conn.execute(
                    "UPDATE findings SET severity=?, severity_auto=?, severity_final=?, "
                    "severity_declared=?, severity_reviewed=?, severity_locked=?, "
                    "severity_audit_json=?, conclusion=?, reportable=?, gate_json=?, "
                    "missing_segments_json=?, updated_at=? WHERE id=?",
                    (str(f.get("severity") or ""),
                     str(f.get("severity_auto") or ""),
                     str(f.get("severity_final") or ""),
                     str(f.get("severity_declared") or ""),
                     str(f.get("severity_reviewed") or ""),
                     1 if f.get("severity_locked") else 0,
                     json.dumps(f.get("severity_audit") or {}, ensure_ascii=False),
                     str(f.get("conclusion") or ""),
                     1 if f.get("reportable") else 0,
                     str(f.get("gate_json") or ""),
                     json.dumps(f.get("missing_segments") or [], ensure_ascii=False),
                     now(), str(f.get("id") or "")))
        except Exception:
            # 实时判定失败不伪装成“不可报”；保留已有列，但确保不空串。
            for f in finds:
                if not f.get("severity_final"):
                    f["severity_final"] = f.get("severity") or "low"
                if not f.get("severity_auto"):
                    f["severity_auto"] = f.get("severity_final")
                if not f.get("severity"):
                    f["severity"] = f["severity_final"]
                if not f.get("conclusion"):
                    f["conclusion"] = (
                        "ruled_out" if f.get("status") == "ruled_out"
                        else "inconclusive" if f.get("status") != "confirmed"
                        else "vuln")
        methods = methods_from_db(conn)
        cps = [dict(r) for r in conn.execute("SELECT * FROM checkpoints ORDER BY id").fetchall()]
        traffic_n = conn.execute("SELECT COUNT(*) AS n FROM traffic").fetchone()["n"]
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        conn.close()
    _atomic_write(target / "primitives.json",
                  json.dumps({"schema": "primitives/v1", "target": rel, "nodes": prim},
                             ensure_ascii=False, indent=2))
    _atomic_write(target / "methods.json",
                  json.dumps({"schema": "methods/v1", "target": rel, "methods": methods},
                             ensure_ascii=False, indent=2))
    _atomic_write(target / "findings.json",
                  json.dumps({"schema": "findings/v1", "target": rel,
                              "findings": finds,
                              "source_of": {
                                  "findings": {str(f.get("id")): f.get("_source", "state.db")
                                               for f in finds},
                                  "primitives": "state.db", "methods": "state.db",
                                  "traffic": "state.db"}},
                             ensure_ascii=False, indent=2))
    lines = ["# state — %s" % rel, "", "| node | status | evidence | note |", "|---|---|---|---|"]
    for p in prim:
        lines.append("| %s | %s | %s | %s |" % (
            p["node_id"], p["status"], p.get("evidence") or "", (p.get("note") or "")[:60]))
    lines += ["", "## findings", ""]
    for f in finds:
        lines.append("- %s [%s] %s %s" % (f["id"], f["status"], f.get("severity") or "",
                                            f.get("title") or ""))
    lines += ["", "## traffic", "", "rows: %d" % traffic_n, "",
              "## checkpoints", ""]
    for c in cps[-3:]:
        lines.append("- %s %s -> %s" % (c.get("ts"), c.get("note"), c.get("next")))
    _atomic_write(target / "state.md", "\n".join(lines) + "\n")
    try:
        import hashlib as _hashlib
        md_sha = _hashlib.sha256((target / "state.md").read_bytes()).hexdigest()
        _atomic_write(target / "views-meta.json",
                      json.dumps({"schema": "views-meta/v1", "state_md_sha": md_sha,
                                  "generated_at": now(),
                                  "source": "state.db"}, ensure_ascii=False, indent=2))
    except Exception:
        pass
    return {"primitives": len(prim), "findings": len(finds), "traffic": traffic_n}


def export(target):
    """兼容旧调用；语义等同于 export_views。"""
    return export_views(target)


def reconcile(target):
    """v8.3.2 R2-3：graph 是 intent 唯一写源，state.db 是投影；只报告需动作的差异。

    旧实现拿 primitives 表去比 graph 全部节点 id，find/intent/lead/goal 全成了
    graph_only（真实副本 66 条），既不可修复也不能当收口闸门。新口径：
      - db_only：state.db 里有、graph 没有的**活跃** intent（DB-only 孤儿）
      - graph_only：graph 有、投影缺的 intent（同步后应为空）
      - intents_status_mismatch：同一 intent 状态不一致
      - findings_db_only：DB findings 按 find_id 业务键在图里找不到对应 find/finding
    并对账前先做一次 intent 投影同步（幂等），不让“没跑过投影”被误报成差异。
    """
    import graph as graph_mod
    root = Path(target)
    try:
        sync_intents(root)
    except Exception:
        pass
    conn = connect(root)
    try:
        db_intents = {str(r["id"]): str(r["status"] or "")
                      for r in conn.execute("SELECT id,status FROM intents").fetchall()}
        find_ids = {str(r["id"]) for r in conn.execute("SELECT id FROM findings").fetchall()}
    finally:
        conn.close()
    nodes = {}
    try:
        nodes = graph_mod.load(root)
    except Exception:
        nodes = {}
    graph_intents = {str(nid): n for nid, n in nodes.items()
                     if n.get("kind") == "intent"}
    graph_find_ids = set()
    for nid, n in nodes.items():
        if n.get("kind") in ("find", "finding"):
            pl = n.get("payload") or {}
            graph_find_ids.add(str(pl.get("find_id") or pl.get("finding_id") or nid))
    active_db_ids = {i for i, st in db_intents.items()
                     if st in ("proposed", "approved", "running")}
    db_only = sorted(active_db_ids - set(graph_intents))
    graph_only = sorted(set(graph_intents) - set(db_intents))
    mismatch = []
    for iid in sorted(set(graph_intents) & set(db_intents)):
        want = _project_intent_row(graph_intents[iid])["status"]
        if db_intents[iid] != want:
            mismatch.append({"id": iid, "db": db_intents[iid], "graph": want})
    findings_db_only = sorted(find_ids - graph_find_ids)
    diffs = len(db_only) + len(graph_only) + len(mismatch) + len(findings_db_only)
    diff = {
        "schema": "state-reconcile/v1", "generated_at": now(),
        "ok": diffs == 0, "diffs": diffs,
        "db_only": db_only, "graph_only": graph_only,
        "intents_status_mismatch": mismatch,
        "findings_db_only": findings_db_only,
        "note": ("graph.jsonl 是 intent 唯一写源；state.db.intents 为投影。"
                 "db_only 只列活跃孤儿（端子项不计）；findings 按 find_id 业务键对账；"
                 "primitives 是旧派生表，不参与对账。"),
    }
    _atomic_write(root / "state-reconcile.json",
                  json.dumps(diff, ensure_ascii=False, indent=2))
    return diff


def reconcile_readonly(target):
    """只读对账：与 reconcile 同口径，但不 sync_intents、不写 state-reconcile.json。"""
    import graph as graph_mod
    root = Path(target)
    db_intents = {}
    find_ids = set()
    try:
        conn = connect_readonly(root)
    except FileNotFoundError:
        conn = None
    if conn is not None:
        try:
            tables = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "intents" in tables:
                db_intents = {str(r["id"]): str(r["status"] or "")
                              for r in conn.execute("SELECT id,status FROM intents").fetchall()}
            if "findings" in tables:
                find_ids = {str(r["id"]) for r in conn.execute(
                    "SELECT id FROM findings").fetchall()}
        finally:
            conn.close()
    nodes = {}
    try:
        nodes = graph_mod.load(root)
    except Exception:
        nodes = {}
    graph_intents = {str(nid): n for nid, n in nodes.items()
                     if n.get("kind") == "intent"}
    graph_find_ids = set()
    for nid, n in nodes.items():
        if n.get("kind") in ("find", "finding"):
            pl = n.get("payload") or {}
            graph_find_ids.add(str(pl.get("find_id") or pl.get("finding_id") or nid))
    active_db_ids = {i for i, st in db_intents.items()
                     if st in ("proposed", "approved", "running")}
    db_only = sorted(active_db_ids - set(graph_intents))
    graph_only = sorted(set(graph_intents) - set(db_intents))
    mismatch = []
    for iid in sorted(set(graph_intents) & set(db_intents)):
        try:
            want = _project_intent_row(graph_intents[iid])["status"]
        except Exception:
            continue
        if db_intents[iid] != want:
            mismatch.append({"id": iid, "db": db_intents[iid], "graph": want})
    findings_db_only = sorted(find_ids - graph_find_ids)
    diffs = len(db_only) + len(graph_only) + len(mismatch) + len(findings_db_only)
    return {
        "schema": "state-reconcile/v1", "generated_at": now(),
        "ok": diffs == 0, "diffs": diffs,
        "db_only": db_only, "graph_only": graph_only,
        "intents_status_mismatch": mismatch,
        "findings_db_only": findings_db_only,
        "note": ("readonly 视图：未 sync_intents、未写 state-reconcile.json；"
                 "口径与 state.reconcile 一致。"),
    }


def _exists(target, rel):
    if not rel:
        return False
    try:
        norm = target_paths.safe_rel(target, rel)
    except ValueError:
        return False
    if not norm:
        return False
    return (Path(target) / norm).exists()


def verify(target):
    """抓真矛盾：报告 confirmed 但证据不存在、reportable 但没有 gate、traffic 漂移。"""
    target = Path(target)
    problems = []
    db = target_paths.state_path(target)
    if not db.exists():
        return [{"code": "NO_STATE", "severity": "FAIL", "message": "state.db 不存在"}]
    conn = connect(target)
    try:
        tables = {r["name"] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        for t in ("traffic", "primitives", "findings", "checkpoints"):
            if t not in tables:
                problems.append({"code": "SCHEMA_MISSING", "severity": "FAIL",
                                 "message": "缺表 %s" % t})
        finds = [dict(r) for r in conn.execute("SELECT * FROM findings").fetchall()]
        prim = [dict(r) for r in conn.execute("SELECT * FROM primitives").fetchall()]
        db_traffic = conn.execute("SELECT COUNT(*) AS n FROM traffic").fetchone()["n"]
    finally:
        conn.close()

    fp = target_paths.traffic_path(target)
    file_lines = 0
    if fp.exists():
        file_lines = sum(1 for ln in fp.read_text(encoding="utf-8", errors="ignore").splitlines()
                         if ln.strip())
    if file_lines and db_traffic != file_lines:
        problems.append({"code": "TRAFFIC_DRIFT", "severity": "WARN",
                         "message": "state.traffic=%d, traffic.jsonl=%d；跑 state.py import"
                                    % (db_traffic, file_lines)})

    for f in finds:
        if f["status"] not in STATUSES:
            problems.append({"code": "BAD_STATUS", "severity": "FAIL",
                             "message": "%s status=%r" % (f["id"], f["status"])})
        try:
            ev = json.loads(f.get("evidence_json") or "[]")
        except Exception:
            ev = []
        if f["status"] == "confirmed":
            if not ev:
                problems.append({"code": "CONFIRMED_NO_EVIDENCE", "severity": "FAIL",
                                 "message": "%s confirmed 但 evidence_json 为空" % f["id"]})
            for rel in ev:
                if not _exists(target, rel):
                    problems.append({"code": "EVIDENCE_MISSING", "severity": "FAIL",
                                     "message": "%s 引用的证据不存在: %s" % (f["id"], rel)})
            if not (f.get("gate_json") or "").strip():
                problems.append({"code": "CONFIRMED_NO_GATE", "severity": "WARN",
                                 "message": "%s confirmed 但没有 gate_json" % f["id"]})
        if f["status"] == "ruled_out" and not (f.get("note") or "").strip():
            problems.append({"code": "RULED_OUT_NO_CONTROL", "severity": "WARN",
                             "message": "%s ruled_out 但 note 没有 control/covers_all_paths" % f["id"]})

    for p in prim:
        if p["status"] in ("confirmed", "ruled_out") and not _exists(target, p.get("evidence")):
            problems.append({"code": "NODE_EVIDENCE_MISSING", "severity": "FAIL",
                             "message": "%s status=%s 但 evidence 不存在: %s"
                                        % (p["node_id"], p["status"], p.get("evidence") or "")})
    if not problems:
        problems.append({"code": "OK", "severity": "INFO", "message": "state verify: ok, drift []"})
    return problems


def show(target):
    conn = connect(target)
    try:
        rows = [dict(r) for r in conn.execute("SELECT * FROM primitives ORDER BY node_id").fetchall()]
    finally:
        conn.close()
    return {"target": str(target), "nodes": rows}


def main():
    ap = argparse.ArgumentParser(description="state.db 唯一真相源")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sub.add_parser("import")
    sub.add_parser("export")
    sub.add_parser("verify")
    sub.add_parser("show")
    pn = sub.add_parser("node-set")
    pn.add_argument("--node", required=True)
    pn.add_argument("--status", required=True, choices=list(STATUSES))
    pn.add_argument("--evidence", default="")
    pn.add_argument("--note", default="")
    pf = sub.add_parser("finding-add")
    pf.add_argument("--id", required=True)
    pf.add_argument("--title", required=True)
    pf.add_argument("--status", default="open_proof_gap", choices=list(STATUSES))
    pf.add_argument("--category", default="")
    pf.add_argument("--severity", default="")
    pf.add_argument("--note", default="")
    pf.add_argument("--evidence", action="append", default=[])
    args = ap.parse_args()
    if args.cmd == "init":
        print(init(args.target))
        return 0
    if args.cmd == "import":
        print(json.dumps(import_traffic(args.target), ensure_ascii=False))
        return 0
    if args.cmd == "export":
        print(json.dumps(export(args.target), ensure_ascii=False))
        return 0
    if args.cmd == "verify":
        problems = verify(args.target)
        print(json.dumps({"target": args.target, "problems": problems}, ensure_ascii=False, indent=2))
        return 0 if all(p["severity"] != "FAIL" for p in problems) else 1
    if args.cmd == "show":
        print(json.dumps(show(args.target), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "node-set":
        upsert_primitive(args.target, args.node, status=args.status,
                         evidence=args.evidence, note=args.note)
        export(args.target)
        print("node %s -> %s" % (args.node, args.status))
        return 0
    if args.cmd == "finding-add":
        add_finding(args.target, args.id, args.title, status=args.status,
                    category=args.category, severity=args.severity,
                    evidence=args.evidence, note=args.note)
        export(args.target)
        print("finding %s added" % args.id)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())


# ---- v7.3 B5：worker trace ----
def trace_add(target, intent_id="", agent="", kind="observation", text="", evidence=""):
    conn = connect(target)
    try:
        cur = conn.execute(
            "INSERT INTO traces(ts,intent_id,agent,kind,text,evidence) "
            "VALUES(?,?,?,?,?,?)",
            (now(), str(intent_id or ""), str(agent or ""), str(kind or ""),
             str(text or ""), str(evidence or "")))
        conn.commit()
        return {"id": cur.lastrowid, "ts": now(), "intent_id": str(intent_id or ""),
                "agent": str(agent or ""), "kind": str(kind or ""),
                "text": str(text or ""), "evidence": str(evidence or "")}
    finally:
        conn.close()


def trace_search(target, query="", limit=10):
    q = str(query or "").strip()
    conn = connect(target)
    try:
        if q:
            rows = conn.execute(
                "SELECT * FROM traces WHERE lower(text) LIKE ? OR lower(evidence) LIKE ? "
                "ORDER BY id DESC LIMIT ?",
                ("%" + q.lower() + "%", "%" + q.lower() + "%", int(limit))).fetchall()
        else:
            rows = conn.execute("SELECT * FROM traces ORDER BY id DESC LIMIT ?",
                                (int(limit),)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
