# -*- coding: utf-8 -*-
"""capture.store —— 旁路流量库（artex 风格）的共享落盘/查询层。

产物（target/inventory/proxy-logs/）：
- flows.jsonl        每次 HTTP 交互一行（flow_id + 轻量索引 + blob 引用）
- blobs/aa/<sha>.txt 请求/响应正文（先做敏感键脱敏，按 sha256 去重，默认上限 512KB）
- url_index.jsonl / failed_index.jsonl  兼容旧版的按 URL 聚合索引
- params/{URLID}.json 参数详情
- bindings.jsonl     发现/复核与流量 flow 的可选绑定记录
- requests/{URLID}.log 兼容旧版文本摘要

红线：cookie / authorization / set-cookie 等敏感头一律不落原文；正文只保存
经 secretscan 脱敏后的文本；二进制/超大响应只记长度与哈希，不落正文。
录制流量是观察面，不是正式 finding 证据。
"""
from __future__ import annotations

import hashlib
import fastjson
import os
import re
import time
from pathlib import Path
from urllib.parse import urlparse

LOG_DIR_REL = "inventory/proxy-logs"
FLOWS_REL = LOG_DIR_REL + "/flows.jsonl"
URL_INDEX_REL = LOG_DIR_REL + "/url_index.jsonl"
FAILED_INDEX_REL = LOG_DIR_REL + "/failed_index.jsonl"
BLOBS_REL = LOG_DIR_REL + "/blobs"
PARAMS_REL = LOG_DIR_REL + "/params"
REQUESTS_REL = LOG_DIR_REL + "/requests"
BINDINGS_REL = LOG_DIR_REL + "/bindings.jsonl"

DEFAULT_BODY_MAX_BYTES = 512 * 1024
PREVIEW_CHARS = 200
SENSITIVE_HEADERS = {
    "cookie", "set-cookie", "authorization", "proxy-authorization",
    "www-authenticate", "proxy-authenticate", "x-api-key", "x-token",
    "x-auth-token", "x-csrf-token", "x-xsrf-token",
    "x-apf-session-ticket", "x-apf-bridge-key", "x-apf-fencing",
}
TEXT_CONTENT_HINTS = (
    "text/", "json", "xml", "javascript", "ecmascript", "x-www-form-urlencoded",
    "graphql", "html", "yaml", "csv",
)
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


_FSYNC_STATS = {}
_FSYNC_EVERY_LINES = 50
_FSYNC_EVERY_SECONDS = 0.2


def append_jsonl(path, row):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(fastjson.dumps(row, ensure_ascii=False) + "\n")
        fh.flush()
        # 任务卡 1-8：普通流量索引按行 flush（OS 立即可读、句柄随 with 关闭），
        # fsync 收敛为每 50 行或距上次 0.2s 才做一次，避免每条流量阻塞磁盘 fsync。
        key = str(path.resolve())
        st = _FSYNC_STATS.setdefault(key, {"n": 0, "ts": 0.0})
        st["n"] += 1
        now = time.monotonic()
        if (st["n"] % _FSYNC_EVERY_LINES == 0) or (now - float(st["ts"]) >= _FSYNC_EVERY_SECONDS):
            st["ts"] = now
            os.fsync(fh.fileno())


def read_jsonl(path):
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            row = fastjson.loads(line)
        except Exception:
            continue
        if isinstance(row, dict):
            out.append(row)
    return out


def _body_max_bytes():
    try:
        return max(1024, int(os.environ.get("APF_CAPTURE_BODY_MAX_BYTES") or DEFAULT_BODY_MAX_BYTES))
    except Exception:
        return DEFAULT_BODY_MAX_BYTES


def _is_text(content_type):
    ct = str(content_type or "").lower()
    if not ct:
        return True
    return any(h in ct for h in TEXT_CONTENT_HINTS)


def _redact_body_text(text):
    if not text:
        return ""
    try:
        import secretscan
        text, _findings = secretscan.redact_text(text)
    except Exception:
        pass
    return text


def sanitize_headers(headers):
    """返回可落盘的头字典：敏感头只留 <redacted>，其他头限制长度。"""
    out = {}
    items = []
    if isinstance(headers, dict):
        items = list(headers.items())
    else:
        for item in headers or []:
            if isinstance(item, dict) and item.get("name"):
                items.append((item["name"], item.get("value", "")))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                items.append((item[0], item[1]))
    for key, value in items:
        k = str(key).strip()
        if not k:
            continue
        kl = k.lower()
        if kl in SENSITIVE_HEADERS:
            out[k] = "<redacted>"
        else:
            val = str(value if value is not None else "").replace("\r", " ").replace("\n", " ")
            out[k] = val[:1000]
    return out


def prepare_body(raw, content_type):
    """把原始字节整理成可落盘的脱敏文本；返回 (text, raw_size, skipped, truncated)。"""
    if raw is None:
        raw = b""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    raw = bytes(raw)
    raw_size = len(raw)
    if not raw:
        return "", raw_size, "", False
    if not _is_text(content_type):
        return "", raw_size, "binary", False
    limit = _body_max_bytes()
    chunk = raw[:limit]
    truncated = raw_size > limit
    text = chunk.decode("utf-8", "replace")
    text = _redact_body_text(text)
    return text, raw_size, "", truncated


def store_blob(root, text):
    """按 sha256 去重写入正文 blob；返回 (sha, 相对路径)。空文本返回 ('','')。"""
    if not text:
        return "", ""
    data = text.encode("utf-8", "replace")
    sha = hashlib.sha256(data).hexdigest()
    rel = "%s/%s/%s.txt" % (BLOBS_REL, sha[:2], sha)
    path = Path(root) / rel
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".%d.tmp" % os.getpid())
        tmp.write_bytes(data)
        os.replace(str(tmp), str(path))
    return sha, rel


def _blob_path(root, sha="", rel=""):
    root = Path(root).resolve()
    if rel:
        p = (root / rel).resolve()
        try:
            p.relative_to(root)
        except ValueError:
            return None
        if p.exists() and p.is_file():
            return p
    sha = str(sha or "").strip().lower()
    if _SHA_RE.match(sha):
        p = root / BLOBS_REL / sha[:2] / (sha + ".txt")
        if p.exists() and p.is_file():
            return p
    return None


def read_blob(root, sha="", rel="", offset=0, limit=0):
    p = _blob_path(root, sha=sha, rel=rel)
    if p is None:
        return {"ok": False, "error": "BLOB_NOT_FOUND", "sha": sha}
    text = p.read_text(encoding="utf-8", errors="replace")
    total = len(text)
    try:
        offset = max(0, int(offset or 0))
    except Exception:
        offset = 0
    if limit:
        try:
            lim = max(1, int(limit))
        except Exception:
            lim = 4000
        chunk = text[offset:offset + lim]
        truncated = offset + lim < total
    else:
        chunk = text[offset:]
        truncated = False
    return {"ok": True, "sha": sha, "path": str(p.relative_to(Path(root).resolve())),
            "total_chars": total, "offset": offset, "text": chunk,
            "truncated": truncated}


def new_flow_id(run_id="", seq=0):
    stamp = time.strftime("%Y%m%d-%H%M%S")
    prefix = str(run_id or "").strip().replace("RUN-", "") or stamp
    return "F-%s-%05d" % (prefix, int(seq or 0))


def record_exchange(root, meta, req_body=b"", resp_body=b"", content_type=""):
    """写入一次 HTTP 交互到 flows.jsonl 并落正文 blob，返回完整 flow 行。

    meta 需含：uid/id, url, method, status, category, params(names), request_count,
    status_codes, first_seen, last_seen, error, source, run_id, request_headers,
    response_headers, seen_at, flow_id。
    """
    root = Path(root).resolve()
    url = str(meta.get("url") or "")
    parsed = urlparse(url)
    seen_at = str(meta.get("seen_at") or now_iso())
    ts = meta.get("ts")
    if ts is None:
        ts = round(time.time(), 3)
    ctype = str(content_type or meta.get("content_type") or "")
    req_text, req_raw_len, req_skip, req_trunc = prepare_body(req_body, ctype or "application/x-www-form-urlencoded")
    resp_text, resp_raw_len, resp_skip, resp_trunc = prepare_body(resp_body, ctype)
    req_sha, req_rel = store_blob(root, req_text)
    resp_sha, resp_rel = store_blob(root, resp_text)
    preview = resp_text[:PREVIEW_CHARS].replace("\r", " ").replace("\n", " ")
    row = {
        "schema": "proxy-flow/v2",
        "flow_id": str(meta.get("flow_id") or new_flow_id(meta.get("run_id"), 0)),
        "id": str(meta.get("uid") or meta.get("id") or ""),
        "run_id": str(meta.get("run_id") or ""),
        "source": str(meta.get("source") or "mproxy"),
        "ts": ts,
        "seen_at": seen_at,
        "url": url,
        "host": parsed.hostname or "",
        "netloc": parsed.netloc or "",
        "port": parsed.port or (443 if parsed.scheme == "https" else 80 if parsed.scheme == "http" else 0),
        "path": parsed.path or "/",
        "method": str(meta.get("method") or "GET").upper(),
        "methods": [str(meta.get("method") or "GET").upper()],
        "status": int(meta.get("status") or 0),
        "status_codes": list(meta.get("status_codes") or [int(meta.get("status") or 0)]),
        "content_type": ctype,
        "content_types": [ctype] if ctype else [],
        "category": str(meta.get("category") or "other"),
        "param_count": len(meta.get("params") or meta.get("names") or []),
        "param_names": list(meta.get("params") or meta.get("names") or []),
        "params": list(meta.get("params") or meta.get("names") or []),
        "request_count": int(meta.get("request_count") or 1),
        "request_size": req_raw_len,
        "response_size": resp_raw_len,
        "bytes": resp_raw_len,
        "first_seen": str(meta.get("first_seen") or seen_at),
        "last_seen": str(meta.get("last_seen") or seen_at),
        "error": str(meta.get("error") or ""),
        "request_headers": sanitize_headers(meta.get("request_headers")),
        "response_headers": sanitize_headers(meta.get("response_headers")),
        "request_body_sha": req_sha,
        "response_body_sha": resp_sha,
        "request_blob": req_rel,
        "response_blob": resp_rel,
        "request_body_len": len(req_text),
        "response_body_len": len(resp_text),
        "request_truncated": bool(req_trunc),
        "response_truncated": bool(resp_trunc),
        "request_body_skipped": req_skip,
        "response_body_skipped": resp_skip,
        "response_preview": preview,
        "intent_id": str(meta.get("intent_id") or ""),
        "intent_attribution": str(meta.get("intent_attribution") or ""),
    }
    append_jsonl(root / FLOWS_REL, row)
    return row


def load_flows(root):
    root = Path(root).resolve()
    return read_jsonl(root / FLOWS_REL)


def _row_hosts(row):
    hosts = set()
    for key in ("host", "netloc"):
        val = str(row.get(key) or "").lower()
        if val:
            hosts.add(val.split(":")[0])
    try:
        h = (urlparse(str(row.get("url") or "")).hostname or "").lower()
        if h:
            hosts.add(h)
    except Exception:
        pass
    return hosts


def _light(row):
    return {
        "flow_id": row.get("flow_id") or row.get("id") or "",
        "time": row.get("seen_at") or row.get("ts") or "",
        "method": row.get("method") or "GET",
        "url": row.get("url") or "",
        "status": row.get("status"),
        "resp_len": int(row.get("response_size") or row.get("bytes") or 0),
        "content_type": row.get("content_type") or "",
        "category": row.get("category") or "",
        "response_body_sha": row.get("response_body_sha") or "",
        "intent_id": row.get("intent_id") or "",
    }


def search_flows(root, host="", body_contains="", method="", status=None,
                 limit=5, offset=0, max_scan=2000):
    """流量检索：默认只返回极轻量索引；有 body_contains 时对正文 blob 全文搜索。"""
    root = Path(root).resolve()
    host_q = str(host or "").strip().lower().lstrip(".")
    contains = str(body_contains or "")
    if contains and len(contains) < 2:
        return {"ok": False, "error": "BODY_CONTAINS_TOO_SHORT", "results": []}
    try:
        limit = max(1, min(50, int(limit or 5)))
    except Exception:
        limit = 5
    try:
        offset = max(0, int(offset or 0))
    except Exception:
        offset = 0
    rows = load_flows(root)
    # 新的在前；旧版按 URL 聚合的行没有 flow_id，用 id 兜底
    rows = sorted(rows, key=lambda r: float(r.get("ts") or 0), reverse=True)
    results = []
    scanned = 0
    skipped = 0
    hit_limit = False
    for row in rows:
        if scanned >= max_scan:
            skipped += 1
            continue
        if method and str(row.get("method") or "").upper() != str(method).upper():
            continue
        if status is not None and str(row.get("status")) != str(status):
            continue
        if host_q:
            hosts = _row_hosts(row)
            if not any(h == host_q or h.endswith("." + host_q) for h in hosts):
                continue
        scanned += 1
        matched_in = []
        if contains:
            need = contains.lower()
            texts = []
            if row.get("response_blob") or row.get("response_body_sha"):
                rr = read_blob(root, sha=row.get("response_body_sha") or "", rel=row.get("response_blob") or "")
                if rr.get("ok"):
                    texts.append(("response", rr.get("text") or ""))
            if row.get("request_blob") or row.get("request_body_sha"):
                rr = read_blob(root, sha=row.get("request_body_sha") or "", rel=row.get("request_blob") or "")
                if rr.get("ok"):
                    texts.append(("request", rr.get("text") or ""))
            if not texts and row.get("response_preview"):
                texts.append(("preview", str(row.get("response_preview") or "")))
            for where, text in texts:
                if need in text.lower():
                    matched_in.append(where)
            if not matched_in:
                continue
        item = _light(row)
        if matched_in:
            item["matched_in"] = matched_in
        if offset > 0:
            offset -= 1
            continue
        results.append(item)
        if len(results) >= limit:
            hit_limit = True
            break
    return {"ok": True, "schema": "traffic-search/v1", "count": len(results),
            "scanned": scanned, "truncated": bool(skipped or hit_limit),
            "results": results}


def get_flow(root, flow_id, max_chars=4000, offset=0, include_request=True):
    root = Path(root).resolve()
    fid = str(flow_id or "").strip()
    rows = load_flows(root)
    found = None
    for row in reversed(rows):
        if str(row.get("flow_id") or "") == fid:
            found = row
            break
    if found is None:
        for row in reversed(rows):
            if str(row.get("id") or "") == fid:
                found = row
                break
    if found is None:
        return {"ok": False, "error": "FLOW_NOT_FOUND", "flow_id": fid}
    try:
        max_chars = max(1, min(200000, int(max_chars or 4000)))
    except Exception:
        max_chars = 4000
    try:
        offset = max(0, int(offset or 0))
    except Exception:
        offset = 0
    out = {k: found.get(k) for k in (
        "schema", "flow_id", "id", "source", "run_id", "seen_at", "url", "host",
        "netloc", "method", "status", "content_type", "category", "param_names",
        "intent_id", "intent_attribution",
        "request_count", "request_size", "response_size", "error",
        "request_headers", "response_headers", "request_body_sha", "response_body_sha",
        "request_blob", "response_blob", "request_body_len", "response_body_len",
        "response_truncated", "response_body_skipped", "response_preview",
    ) if k in found}
    resp = read_blob(root, sha=found.get("response_body_sha") or "",
                     rel=found.get("response_blob") or "", offset=offset, limit=max_chars)
    out["response"] = {
        "available": bool(resp.get("ok")),
        "total_chars": resp.get("total_chars", 0),
        "offset": offset,
        "text": resp.get("text", ""),
        "truncated": bool(resp.get("truncated")) or (offset > 0),
    }
    if include_request:
        req = read_blob(root, sha=found.get("request_body_sha") or "",
                        rel=found.get("request_blob") or "", offset=0, limit=max_chars)
        out["request"] = {
            "available": bool(req.get("ok")),
            "total_chars": req.get("total_chars", 0),
            "text": req.get("text", ""),
            "truncated": bool(req.get("truncated")),
        }
    return {"ok": True, "schema": "traffic-get/v1", "flow": out}


def append_binding(root, flow_ids, ref="", note="", actor=""):
    root = Path(root).resolve()
    ids = [str(x).strip() for x in (flow_ids or []) if str(x).strip()]
    if not ids:
        return {"ok": False, "error": "FLOW_IDS_REQUIRED"}
    rec = {"schema": "traffic-binding/v1", "ts": now_iso(), "flow_ids": ids,
           "ref": str(ref or ""), "note": str(note or ""), "actor": str(actor or "")}
    append_jsonl(root / BINDINGS_REL, rec)
    return {"ok": True, "binding": rec}