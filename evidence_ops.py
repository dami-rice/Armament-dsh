# -*- coding: utf-8 -*-
"""evidence_ops —— 证据运维：GC + PII 审计（v8.3.3 R5 / PV-5、SO-5）。

- ``gc``：按 mtime 清理过期证据，删除前默认保留 sha256 清单；
- ``audit_pii``：扫描 evidence/ 下文本证据中的 PII 正则命中，只报文件与
  kind/count，不回显命中原值；
- ``clean_stale``：清掉明显的陈旧临时文件（*.tmp*）但不碰锁文件。
"""
import hashlib
import json
import os
import re
import time
from pathlib import Path

import pii_scan
import target_paths


def parse_duration(text):
    """'30d' / '12h' / '60s' / '10m' / '2w' -> 秒；非法抛 ValueError。"""
    s = str(text or "").strip().lower()
    m = re.match(r"^(\d+)\s*([smhdw]?)$", s)
    if not m:
        raise ValueError("非法 --older-than: %r（示例 30d / 12h / 60s / 10m / 2w）" % text)
    n = int(m.group(1))
    unit = m.group(2) or "s"
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
    return n * mult


def _evidence_files(target):
    root = Path(target_paths.target_dir(target)).resolve() / "evidence"
    if not root.is_dir():
        return root, []
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        # 不跟随符号链接目录
        dirnames[:] = [d for d in sorted(dirnames)
                       if not Path(dirpath, d).is_symlink()]
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file():
                continue
            out.append(p)
    return root, out


def _sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def gc(target, older_than="30d", keep_hash=True, dry_run=False, now=None,
       clean_temp=False):
    """清理 evidence/ 下 mtime 早于 older_than 的文件。"""
    tdir = Path(target_paths.target_dir(target)).resolve()
    root, files = _evidence_files(tdir)
    seconds = parse_duration(older_than)
    now_ts = time.time() if now is None else float(now)
    cutoff = now_ts - seconds
    manifest = tdir / "evidence-gc-log.jsonl"
    scanned = 0
    deleted = 0
    bytes_freed = 0
    candidates = []
    errors = []
    entries = []
    for p in files:
        scanned += 1
        try:
            rel = p.relative_to(tdir).as_posix()
        except Exception:
            continue
        try:
            st = p.stat()
        except Exception as exc:
            errors.append({"path": rel, "error": str(exc)})
            continue
        if st.st_mtime >= cutoff:
            continue
        candidates.append(rel)
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "path": rel,
                 "size": int(st.st_size), "mtime": round(float(st.st_mtime), 3),
                 "dry_run": bool(dry_run)}
        if keep_hash:
            try:
                entry["sha256"] = _sha256(p)
            except Exception as exc:
                errors.append({"path": rel, "error": "hash:%s" % exc})
        if dry_run:
            entry["action"] = "would_delete"
            entries.append(entry)
            continue
        try:
            p.unlink()
            deleted += 1
            bytes_freed += int(st.st_size)
            entry["action"] = "deleted"
        except Exception as exc:
            entry["action"] = "failed"
            errors.append({"path": rel, "error": str(exc)})
        entries.append(entry)
    if entries and not dry_run:
        try:
            manifest.parent.mkdir(parents=True, exist_ok=True)
            with manifest.open("a", encoding="utf-8") as f:
                for e in entries:
                    f.write(json.dumps(e, ensure_ascii=False) + "\n")
        except Exception as exc:
            errors.append({"path": str(manifest), "error": str(exc)})
    temp_result = None
    if clean_temp and not dry_run:
        try:
            temp_result = clean_stale(tdir, older_than=older_than, dry_run=False)
        except Exception as exc:
            temp_result = {"ok": False, "error": str(exc)}
    return {
        "schema": "evidence-gc/v1",
        "ok": not errors,
        "target": str(tdir),
        "older_than": str(older_than),
        "older_than_seconds": seconds,
        "cutoff": round(cutoff, 3),
        "dry_run": bool(dry_run),
        "keep_hash": bool(keep_hash),
        "scanned": scanned,
        "candidate_count": len(candidates),
        "candidates": candidates,
        "deleted": deleted,
        "bytes_freed": bytes_freed,
        "manifest": str(manifest),
        "entries": entries,
        "temp_cleaned": temp_result,
        "errors": errors,
    }


def rotate_trace(target, max_bytes=None, keep_lines=500):
    """SO-5：action-trace.jsonl 超阈值时滚动：旧文件留 .1，当前文件保留尾部 keep_lines 行。"""
    p = target_paths.trace_path(target)
    if max_bytes is None:
        try:
            max_bytes = int(os.environ.get("APF_TRACE_MAX_BYTES") or (5 * 1024 * 1024))
        except Exception:
            max_bytes = 5 * 1024 * 1024
    if not p.exists():
        return {"schema": "trace-rotate/v1", "rotated": False, "size": 0}
    try:
        size = p.stat().st_size
    except Exception:
        return {"schema": "trace-rotate/v1", "rotated": False, "size": 0}
    if size <= int(max_bytes):
        return {"schema": "trace-rotate/v1", "rotated": False, "size": size}
    try:
        lines = [ln for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines()
                 if ln.strip()]
        backup = p.with_name(p.name + ".1")
        os.replace(p, backup)
        tail = lines[-max(1, int(keep_lines)):]
        tmp = p.with_name("%s.tmp.%d" % (p.name, os.getpid()))
        tmp.write_text("\n".join(tail) + ("\n" if tail else ""), encoding="utf-8")
        os.replace(tmp, p)
        return {"schema": "trace-rotate/v1", "rotated": True, "size": size,
                "lines_before": len(lines), "kept": len(tail),
                "backup": str(backup)}
    except Exception as exc:
        return {"schema": "trace-rotate/v1", "rotated": False, "size": size,
                "error": str(exc)}


def clean_stale(target, older_than="1d", dry_run=False):
    """SO-5：清理 target 内陈旧的 *.tmp* 临时文件（不碰 .lock/state.db）。"""
    tdir = Path(target_paths.target_dir(target)).resolve()
    seconds = parse_duration(older_than)
    cutoff = time.time() - seconds
    removed = []
    errors = []
    for dirpath, dirnames, filenames in os.walk(tdir):
        if ".git" in dirnames:
            dirnames.remove(".git")
        for name in filenames:
            if ".tmp" not in name:
                continue
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file():
                continue
            try:
                if p.stat().st_mtime >= cutoff:
                    continue
                rel = p.relative_to(tdir).as_posix()
                if not dry_run:
                    p.unlink()
                removed.append(rel)
            except Exception as exc:
                errors.append({"path": str(p), "error": str(exc)})
    return {"schema": "evidence-clean/v1", "ok": not errors, "removed": removed,
            "count": len(removed), "dry_run": bool(dry_run), "errors": errors}


def audit_pii(target, max_bytes=8 * 1024 * 1024):
    """扫描 evidence/ 下文件中的 PII；返回命中文件清单与 kind/count。"""
    tdir = Path(target_paths.target_dir(target)).resolve()
    root, files = _evidence_files(tdir)
    hits = []
    scanned = 0
    skipped_binary = 0
    for p in files:
        rel = p.relative_to(tdir).as_posix()
        if p.suffix.lower() in (".bin", ".png", ".jpg", ".jpeg", ".gif",
                                ".zip", ".gz", ".pdf", ".xlsx", ".docx"):
            skipped_binary += 1
            continue
        try:
            if p.stat().st_size > max_bytes:
                skipped_binary += 1
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            skipped_binary += 1
            continue
        scanned += 1
        res = pii_scan.scan_text(text)
        if res["pii"]:
            hits.append({"path": rel, "kinds": [h["kind"] for h in res["hits"]],
                         "counts": {h["kind"]: h["count"] for h in res["hits"]},
                         "pii": True})
    return {
        "schema": "audit-pii/v1",
        "ok": True,
        "target": str(tdir),
        "scanned": scanned,
        "skipped_binary": skipped_binary,
        "count": len(hits),
        "files": [h["path"] for h in hits],
        "hits": hits,
    }