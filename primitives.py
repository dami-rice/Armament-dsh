#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""primitives.py —— 原语图 / 方法台账的导出与回写。

原则（constraints 43/46/48）：
- 状态只从 ``traffic.jsonl`` 与 ``evidence/req`` 推导，不手工改导出物；
- ``sync --apply`` 才写 state.db，默认 dry-run；
- 已 confirmed / ruled_out 的节点不被 traffic 覆盖；
- 历史 POST 的 ``es_method`` 从请求证据里补，不靠猜。
"""
import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import state  # noqa: E402
import target_paths  # noqa: E402

FINAL_STATUSES = ("confirmed", "ruled_out")
NUM_RE = re.compile(r"/\d+(?=/|$)")
UUID_RE = re.compile(r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
METHOD_RE = re.compile(r'method\s*[:=]\s*"([A-Za-z0-9_$.]+)"')
SERVICE_RE = re.compile(r'(?:service|serviceName)\s*[:=]\s*"([A-Za-z0-9_$.]+)"')


def node_of(url):
    try:
        path = urlsplit(str(url or "")).path or "/"
    except Exception:
        path = "/"
    path = UUID_RE.sub("/{uuid}", path)
    path = NUM_RE.sub("/{n}", path)
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    return path


def status_of(code):
    try:
        c = int(code)
    except Exception:
        return "unknown"
    if 200 <= c < 300:
        return "reachable_200"
    if c in (301, 302, 303, 307, 308):
        return "reachable_redirect"
    if c in (401, 403):
        return "reachable_auth_required"
    if c == 404:
        return "not_found"
    if c >= 500:
        return "error"
    return "reachable_%d" % c


def _read_jsonl(path):
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except Exception:
            continue
    return out


def _req_index(target):
    """evidence/req/<digest>.txt -> {digest, method, url, es_method, service}。"""
    out = {}
    root = target_paths.evidence_dir(target, "req")
    if not root.exists():
        return out
    for f in root.glob("*.txt"):
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        first = text.splitlines()[0] if text else ""
        parts = first.split(" ", 1)
        url = parts[1].strip() if len(parts) == 2 else ""
        m = METHOD_RE.search(text)
        svc = SERVICE_RE.search(text)
        out[f.stem] = {
            "url": url, "method": parts[0].strip() if parts else "",
            "es_method": m.group(1) if m else "",
            "service": svc.group(1) if svc else "",
        }
    return out


def derive(target):
    target = Path(target)
    rows = _read_jsonl(target_paths.traffic_path(target))
    reqs = _req_index(target)
    nodes, methods = {}, {}
    for r in rows:
        url = str(r.get("url") or "")
        if not url:
            continue
        node = node_of(url)
        st = status_of(r.get("status"))
        rec = nodes.setdefault(node, {"node_id": node, "status": "open_proof_gap",
                                     "kind": "url", "evidence": "", "note": "",
                                     "hits": 0, "statuses": {}, "http_status": st})
        rec["hits"] += 1
        rec["statuses"][str(r.get("status"))] = rec["statuses"].get(str(r.get("status")), 0) + 1
        if r.get("evidence"):
            rec["evidence"] = r["evidence"]
        # 原语节点只有三态；HTTP 可达性写进 note，不把 reachable_200 当结论。
        if st not in ("not_found", "error"):
            rec["http_status"] = st
        es = r.get("es_method") or ""
        svc = ""
        digest = Path(str(r.get("evidence") or "")).stem
        if digest in reqs:
            es = es or reqs[digest].get("es_method") or ""
            svc = reqs[digest].get("service") or ""
        if es and "." in str(es):
            svc, es = str(es).split(".", 1)
        if es and svc:
            key = (svc, es)
            slot = methods.setdefault(key, {"service": svc, "method": es,
                                            "statuses": {}, "count": 0})
            slot["count"] += 1
            slot["statuses"][str(r.get("status"))] = \
                slot["statuses"].get(str(r.get("status")), 0) + 1
    return nodes, methods


def sync(target, apply=False):
    target = Path(target)
    nodes, methods = derive(target)
    conn = state.connect(target)
    created = updated = skipped = 0
    try:
        for node, rec in sorted(nodes.items()):
            row = conn.execute("SELECT * FROM primitives WHERE node_id=?", (node,)).fetchone()
            if row is None:
                if apply:
                    conn.execute(
                        "INSERT INTO primitives(node_id,status,kind,evidence,note,updated_at) "
                        "VALUES(?,?,?,?,?,?)",
                        (node, rec["status"], "url", rec["evidence"],
                         "derived from traffic (%d hits, http=%s)"
                         % (rec["hits"], rec.get("http_status")), state.now()))
                created += 1
            else:
                if str(row["status"]) in FINAL_STATUSES:
                    skipped += 1
                    continue
                if apply and (row["status"] != rec["status"] or row["evidence"] != rec["evidence"]):
                    conn.execute(
                        "UPDATE primitives SET status=?,evidence=?,note=?,updated_at=? WHERE node_id=?",
                        (rec["status"], rec["evidence"],
                         "derived from traffic (%d hits, http=%s)"
                         % (rec["hits"], rec.get("http_status")), state.now(), node))
                    updated += 1
        if apply:
            for (svc, meth), rec in methods.items():
                for st, n in rec["statuses"].items():
                    try:
                        st_i = int(st)
                    except Exception:
                        continue
                    exists = conn.execute(
                        "SELECT count FROM methods WHERE service=? AND method=? AND status=?",
                        (svc, meth, st_i)).fetchone()
                    if exists:
                        conn.execute(
                            "UPDATE methods SET count=?,last_ts=? WHERE service=? AND method=? AND status=?",
                            (n, state.now(), svc, meth, st_i))
                    else:
                        conn.execute(
                            "INSERT INTO methods(service,method,status,count,last_ts) "
                            "VALUES(?,?,?,?,?)", (svc, meth, st_i, n, state.now()))
            conn.commit()
    finally:
        conn.close()
    if apply:
        state.export(target)
    return {"dry_run": not apply, "nodes": len(nodes), "created": created,
            "updated": updated, "skipped_final": skipped, "methods": len(methods)}


def main():
    ap = argparse.ArgumentParser(description="原语图/方法台账")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    ps = sub.add_parser("sync")
    ps.add_argument("--apply", action="store_true")
    sub.add_parser("show")
    sub.add_parser("methods")
    args = ap.parse_args()
    if args.cmd == "sync":
        print(json.dumps(sync(args.target, apply=args.apply), ensure_ascii=False))
        return 0
    if args.cmd == "show":
        print(json.dumps(state.show(args.target), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "methods":
        conn = state.connect(args.target)
        try:
            print(json.dumps(state.methods_from_db(conn), ensure_ascii=False, indent=2))
        finally:
            conn.close()
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
