# -*- coding: utf-8 -*-
"""recon.js —— 包装 chunk_scan 的字面提取能力，0 请求、不执行 JS、不做 AST 求值。

只提取字面 API 路径 / baseURL / url 字符串；同 host 才入候选，
跨域引用只进 out_of_scope。每条保留 source offset 便于复核。
"""
from pathlib import Path
from urllib.parse import urljoin

import chunk_scan

from .model import split_url


def _host_of_url(url):
    parts = split_url(url)
    return parts[1] if parts else ""


def extract(text, source_url, scope_hosts):
    """对一段 JS 文本做字面提取；scope_hosts 为精确 host:port 集合。"""
    scope = {str(h).lower() for h in scope_hosts}
    items, out_scope, seen = [], [], set()
    for kind, regex in chunk_scan.PATTERNS:
        for m in regex.finditer(text or ""):
            raw = m.group(0)
            key = (kind, m.start(), raw)
            if key in seen:
                continue
            seen.add(key)
            host = chunk_scan._host_of(raw)
            if host and host not in scope:
                out_scope.append({"kind": kind, "ref": raw, "host": host,
                                  "offset": m.start(), "source": source_url})
                continue
            items.append({"kind": kind, "raw": raw, "offset": m.start(),
                          "line": chunk_scan._line_of(text, m.start()),
                          "source": source_url})
    # 绝对 URL 引用（含跨域）单独记录
    for m in chunk_scan.URL_RE.finditer(text or ""):
        raw = m.group(0)
        host = _host_of_url(raw)
        if host and host not in scope:
            if not any(x["ref"] == raw for x in out_scope):
                out_scope.append({"kind": "url", "ref": raw, "host": host,
                                  "offset": m.start(), "source": source_url})
    return {"schema": "recon-js/v1", "source": source_url,
            "items": items, "out_of_scope": out_scope,
            "network_requests": 0}


def candidates_from_items(items, base_url, scope_hosts):
    """把字面痕迹转成同 host 的 endpoint 候选 URL（只 GET 候选，不发包）。"""
    scope = {str(h).lower() for h in scope_hosts}
    out = []
    for it in items:
        raw = str(it.get("raw") or "")
        if it.get("kind") == "api_path" or raw.startswith("/"):
            path = raw.split("?")[0]
            if not path.startswith("/"):
                continue
            u = urljoin(base_url, path)
            parts = split_url(u)
            if parts and parts[1] in scope:
                out.append({"url": u, "offset": it.get("offset"),
                            "source": it.get("source") or base_url})
        elif it.get("kind") in ("base_url", "url_string"):
            # 只取引号内的字面值
            val = raw.split(":", 1)[-1].strip().strip("\"'").strip()
            if val.startswith("/"):
                u = urljoin(base_url, val.split("?")[0])
                parts = split_url(u)
                if parts and parts[1] in scope:
                    out.append({"url": u, "offset": it.get("offset"),
                                "source": it.get("source") or base_url})
    return out


def scan_local_file(path, target):
    """包装 chunk_scan.scan_file；输出路径相对 target，不写构建机绝对路径。"""
    data = chunk_scan.scan_file(path, target=target)
    root = Path(target).resolve()

    def rel(p):
        try:
            return Path(p).resolve().relative_to(root).as_posix()
        except Exception:
            return Path(p).name

    data["source_file"] = rel(data["source_file"])
    for it in data.get("items") or []:
        it["source_file"] = rel(it["source_file"])
    for it in data.get("out_of_scope") or []:
        it["source_file"] = rel(it["source_file"])
    return data