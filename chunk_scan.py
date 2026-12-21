#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""chunk_scan.py —— 离线扫描本地 chunk，0 请求。

只做字面提取，不联网、不猜目录、不拼请求。输入是一份本地 JS/chunk
文件；输出 api-candidates.json，每条保留 source_file / offset / raw，
便于宿主复核原始上下文。

用法：
  python3 chunk_scan.py --file evidence/manual/app.js \
      --target targets/<slug> --out targets/<slug>/api-candidates.json
"""
import argparse
import json
import re
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

SCHEMA = "api-candidates/v1"
OUT_SCHEMA = "out-of-scope/v1"
MAX_ITEMS = 1000

# 只抓题目要求的几类字面痕迹；不做 JS 解析、不执行代码。
PATTERNS = (
    ("api_path", re.compile(r"/api/[A-Za-z0-9_./?=&%~${}@:+-]*")),
    ("login", re.compile(r"/login(?![A-Za-z0-9_])")),
    ("base_url", re.compile(r"baseURL\s*[:=]\s*[\"'][^\"']*[\"']")),
    ("request_call", re.compile(r"request\s*\(")),
    ("url_string", re.compile(r"url\s*:\s*[\"'][^\"']*[\"']")),
)
# v3.6：范围外引用只做标记，不生成候选、不发包。
URL_RE = re.compile(r"(?i)(?:https?|ws|wss)://[^\s\"'<>]+")
HOST_PORT_RE = re.compile(
    r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3}|(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+):\d{2,5}")


def _line_of(text, offset):
    return text.count("\n", 0, offset) + 1


def _scope_hosts(scope):
    return {str(h).strip().lower() for h in ((scope or {}).get("hosts") or [])
            if str(h).strip()}


def _host_of(raw):
    raw = str(raw or "").strip()
    try:
        parsed = urlsplit(raw)
        if parsed.scheme and parsed.netloc:
            return parsed.netloc.lower()
    except Exception:
        pass
    m = HOST_PORT_RE.search(raw)
    return m.group(0).lower() if m else ""


def _in_scope(host, scope_hosts):
    if not host:
        return True
    return host in scope_hosts


def _scope_refs(text, path):
    refs, seen = [], set()
    for regex, kind in ((URL_RE, "url"), (HOST_PORT_RE, "host_port")):
        for m in regex.finditer(text):
            raw = m.group(0)
            host = _host_of(raw)
            key = (m.start(), host, raw)
            if not host or key in seen or any(r["host"] == host for r in refs):
                continue
            seen.add(key)
            refs.append({
                "kind": kind,
                "source_file": str(path),
                "offset": m.start(),
                "line": _line_of(text, m.start()),
                "raw": raw,
                "host": host,
            })
    refs.sort(key=lambda x: (x["offset"], x["host"], x["raw"]))
    return refs


def scan_file(path, target=None, scope=None):
    """扫描一个本地文件；返回 {schema, source_file, count, items, out_of_scope}。"""
    p = Path(path)
    if not p.is_absolute():
        base = Path(target) if target else None
        # 已带 target 前缀的相对路径不重复拼接；纯文件名才拼到 target。
        if base and base not in p.parents:
            p = base / p
        p = p.resolve()
    if not p.is_file():
        raise FileNotFoundError("chunk 文件不存在: %s" % p)
    if scope is None and target:
        try:
            scope = json.loads((Path(target) / "scope.json").read_text(encoding="utf-8"))
        except Exception:
            scope = {}
    scope_hosts = _scope_hosts(scope or {})
    text = p.read_text(encoding="utf-8", errors="ignore")
    refs = _scope_refs(text, p)
    out_scope = [r for r in refs if not _in_scope(r["host"], scope_hosts)]
    items, seen = [], set()
    for kind, regex in PATTERNS:
        for m in regex.finditer(text):
            raw = m.group(0)
            key = (kind, m.start(), raw)
            if key in seen:
                continue
            host = _host_of(raw)
            if host and not _in_scope(host, scope_hosts):
                # 范围外引用只进 out-of-scope.json，绝不进候选。
                continue
            seen.add(key)
            items.append({
                "kind": kind,
                "source_file": str(p),
                "offset": m.start(),
                "line": _line_of(text, m.start()),
                "raw": raw,
                "scope_status": "in_scope",
            })
            if len(items) >= MAX_ITEMS:
                break
        if len(items) >= MAX_ITEMS:
            break
    items.sort(key=lambda x: (x["offset"], x["kind"], x["raw"]))
    return {
        "schema": SCHEMA,
        "generated": datetime.now().isoformat(timespec="seconds"),
        "source_file": str(p),
        "count": len(items),
        "items": items,
        "scope_hosts": sorted(scope_hosts),
        "out_of_scope_count": len(out_scope),
        "out_of_scope": out_scope,
        "network_requests": 0,
    }


def write_output(data, out):
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    # api-candidates.json 不混入范围外引用；范围外单独落盘。
    clean = {k: v for k, v in data.items() if k != "out_of_scope"}
    out.write_text(json.dumps(clean, ensure_ascii=False, indent=2), encoding="utf-8")
    return out


def write_out_of_scope(data, out):
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": OUT_SCHEMA,
        "generated": data.get("generated") or datetime.now().isoformat(timespec="seconds"),
        "source_file": data.get("source_file"),
        "count": int(data.get("out_of_scope_count") or 0),
        "scope_hosts": data.get("scope_hosts") or [],
        "items": data.get("out_of_scope") or [],
        "ground": "静态 chunk 引用；未探测；需 host 扩展授权",
        "network_requests": 0,
    }
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return out


def main():
    ap = argparse.ArgumentParser(description="离线扫描本地 chunk（0 请求）")
    ap.add_argument("--file", required=True, help="本地 chunk 文件")
    ap.add_argument("--target", help="目标目录；用于解析相对路径与默认输出位置")
    ap.add_argument("--out", help="输出路径；默认 target/api-candidates.json 或源文件旁")
    ap.add_argument("--out-of-scope", help="范围外引用输出；默认 target/out-of-scope.json")
    args = ap.parse_args()

    target = Path(args.target) if args.target else None
    file_path = Path(args.file)
    if (not file_path.is_absolute() and target
            and Path(target) not in file_path.parents):
        file_path = target / file_path
    data = scan_file(file_path, target=target)
    out = Path(args.out) if args.out else (
        (target / "api-candidates.json") if target else
        (file_path.parent / "api-candidates.json")
    )
    write_output(data, out)
    scope_out = Path(args.out_of_scope) if args.out_of_scope else (
        (target / "out-of-scope.json") if target else
        (file_path.parent / "out-of-scope.json")
    )
    write_out_of_scope(data, scope_out)
    print(json.dumps({
        "schema": data["schema"],
        "source_file": data["source_file"],
        "count": data["count"],
        "out": str(out),
        "out_of_scope_count": data["out_of_scope_count"],
        "out_of_scope": str(scope_out),
        "network_requests": 0,
        "first": data["items"][:5],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
