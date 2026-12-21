# -*- coding: utf-8 -*-
"""M2 轻量版：从代理日志/流量/既有清单构建 url-inventory.json。

M1 的 recorder 负责写 `inventory/proxy-logs/url_index.jsonl`；本模块消费它。
没有代理日志时回退到 traffic.jsonl / graph.jsonl，保证 M7 可先跑起来。
"""
import json
import re
from collections import OrderedDict
from pathlib import Path
from urllib.parse import urlparse, parse_qsl

from . import paths

INVENTORY = "inventory/url-inventory.json"
MINING_SCOPE = "inventory/mining-scope.json"
PROXY_INDEX = "inventory/proxy-logs/url_index.jsonl"
FAILED_INDEX = "inventory/proxy-logs/failed_index.jsonl"
PARAMS_DIR = "inventory/proxy-logs/params"
ALLOWED_CATEGORIES = ("page", "api", "js", "resource", "other", "unknown")


def url_id(method, url):
    """P1 ID 规则：sha1(method|url_without_query)[:12]，同 URL 不同方法可区分。"""
    parsed = urlparse(str(url))
    base = parsed._replace(query="", fragment="").geturl()
    return paths.safe_id("%s|%s" % (str(method or "GET").upper(), base), "URL-")



def _entry_dir(target):
    return paths.target_dir(target) / "inventory"


def _category(url, row=None):
    row = row or {}
    cat = str(row.get("category") or "").strip().lower()
    if cat in ALLOWED_CATEGORIES:
        return cat
    ctype = " ".join(row.get("content_types") or []).lower()
    path = urlparse(str(url)).path.lower()
    if "html" in ctype or path.endswith((".html", ".htm", ".php", ".jsp", ".asp", ".aspx")):
        return "page"
    if "json" in ctype or "/api/" in path or path.endswith(("/graphql", "/rest")):
        return "api"
    if path.endswith(".js"):
        return "js"
    if re.search(r"\.(png|jpg|jpeg|gif|svg|ico|css|woff2?|ttf)$", path):
        return "resource"
    return "other"


def _param_names(url, row=None):
    row = row or {}
    names = row.get("param_names") or row.get("params") or []
    if isinstance(names, dict):
        names = list(names.keys())
    out = []
    for name in names or []:
        name = str(name or "").strip()
        if name and name not in out:
            out.append(name)
    if not out:
        for name, _value in parse_qsl(urlparse(str(url)).query, keep_blank_values=True):
            name = str(name or "").strip()
            if name and name not in out:
                out.append(name)
    return out


def _scope_hosts(target):
    scope = paths.read_json(paths.target_dir(target) / "scope.json", {}) or {}
    hosts = []
    for item in scope.get("hosts") or []:
        if isinstance(item, dict):
            host = item.get("host") or ""
            port = item.get("port")
            if host:
                hosts.append("%s:%s" % (host, port) if port else host)
        elif item:
            hosts.append(str(item))
    return hosts


def _in_scope(url, hosts):
    if not hosts:
        return True
    netloc = urlparse(str(url)).netloc.lower()
    host = netloc.split("@")[-1]
    for allowed in hosts:
        allowed = str(allowed).lower()
        if host == allowed or host.split(":")[0] == allowed.split(":")[0]:
            return True
    return False


def _threat_urls(target):
    urls = set()
    p = paths.target_dir(target) / "threats.jsonl"
    for row in paths.read_jsonl(p):
        for key in ("url", "target", "endpoint"):
            if row.get(key):
                urls.add(str(row[key]))
        for obj in row.get("related_objects") or []:
            if isinstance(obj, dict):
                for key in ("url", "target", "endpoint"):
                    if obj.get(key):
                        urls.add(str(obj[key]))
            elif obj:
                urls.add(str(obj))
    return urls


def _proxy_rows(target):
    rows = paths.read_jsonl(paths.target_dir(target) / PROXY_INDEX)
    if rows:
        return rows
    return []


def _failed_rows(target):
    return paths.read_jsonl(paths.target_dir(target) / FAILED_INDEX)


def _param_names_from_file(target, url_id_value):
    path = paths.target_dir(target) / PARAMS_DIR / ("%s.json" % url_id_value)
    data = paths.read_json(path, {}) or {}
    rows = data.get("params") if isinstance(data, dict) else data
    return [str(r.get("name")) for r in rows or [] if isinstance(r, dict) and r.get("name")]


def _traffic_rows(target):
    rows = []
    for row in paths.read_jsonl(paths.target_dir(target) / "traffic.jsonl"):
        url = row.get("url") or ""
        status = row.get("status")
        if not url:
            continue
        if status is not None:
            try:
                code = int(str(status).split()[0])
            except (TypeError, ValueError):
                code = 0
            if not (200 <= code < 400):
                continue
        rows.append({"url": url, "methods": [row.get("method") or "GET"],
                     "request_count": 1,
                     "params": row.get("param_names") or []})
    return rows


def _graph_rows(target):
    rows = []
    for row in paths.read_jsonl(paths.target_dir(target) / "graph.jsonl"):
        payload = row.get("payload") or {}
        url = payload.get("url") or payload.get("target") or ""
        if url and str(url).startswith(("http://", "https://")):
            rows.append({"url": url, "methods": [payload.get("method") or "GET"],
                         "request_count": 1, "params": payload.get("param_names") or []})
    return rows


def build(target):
    root = paths.target_dir(target)
    rows = (_proxy_rows(target) + _failed_rows(target) + _traffic_rows(target)
            + _graph_rows(target))
    failed_rows = _failed_rows(target)
    existing = paths.read_json(root / INVENTORY, {}) or {}
    by_url = OrderedDict()
    for row in existing.get("entries") or []:
        url = str(row.get("url") or "").strip()
        if url:
            by_url[url] = dict(row)
    threat_urls = _threat_urls(target)
    hosts = _scope_hosts(target)
    browser = paths.read_json(root / "inventory" / "browser-access.json", {}) or {}
    if not isinstance(browser, dict):
        browser = {}
    row_counts = {}
    for row in rows:
        url = str(row.get("url") or "").strip()
        if url.startswith(("http://", "https://")):
            row_counts[url] = max(row_counts.get(url, 0), int(row.get("request_count") or 1))
    for row in rows:
        url = str(row.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            continue
        methods = row.get("methods") or [row.get("method") or "GET"]
        if isinstance(methods, str):
            methods = [methods]
        methods = sorted({str(x).upper() for x in methods if x})
        primary = methods[0] if methods else "GET"
        entry = by_url.get(url) or {}
        candidate_id = entry.get("url_id") or url_id(primary, url)
        params = _param_names(url, row)
        for name in _param_names_from_file(target, candidate_id):
            if name not in params:
                params.append(name)
        old_params = _param_names(url, entry)
        for name in params:
            if name not in old_params:
                old_params.append(name)
        failed_codes = []
        for frow in failed_rows:
            if str(frow.get("url") or "") != url:
                continue
            for code in frow.get("status_codes") or [frow.get("status")]:
                try:
                    failed_codes.append(int(code))
                except (TypeError, ValueError):
                    pass
        entry.update({
            "url_id": candidate_id,
            "url": url,
            "methods": sorted(set((entry.get("methods") or []) + methods)),
            "category": _category(url, row),
            "param_names": old_params,
            "param_count": len(old_params),
            "request_count": max(int(entry.get("request_count") or 0), row_counts.get(url, 1)),
            "first_seen": entry.get("first_seen") or paths.now_iso(),
            "last_seen": paths.now_iso(),
            "in_scope": _in_scope(url, hosts),
            "threat_linked": bool(entry.get("threat_linked") or url in threat_urls),
            "failed": bool(entry.get("failed") or failed_codes),
            "status_codes": sorted(set((entry.get("status_codes") or []) + failed_codes)),
        })
        b = browser.get(url) if isinstance(browser, dict) else {}
        if isinstance(b, dict):
            for key in ("html_path", "parsed", "js_read", "browser_via", "html_sha",
                        "screenshot", "download_status", "fully_read"):
                if key in b:
                    entry[key] = b[key]
        by_url[url] = entry
    # P5：浏览器走查到的 URL 本身就是 inventory 的来源。以前只读 traffic，
    # 浏览器走完 30 个页面，inventory 仍是 0 条，门禁只能审空气。
    for url, b in browser.items():
        if str(url).startswith("_") or not str(url).startswith(("http://", "https://")):
            continue
        if url in by_url:
            continue
        if not isinstance(b, dict):
            continue
        uid = url_id("GET", url)
        by_url[url] = {
            "url_id": uid, "url": url, "methods": ["GET"], "category": "page",
            "param_names": [], "param_count": 0, "request_count": 1,
            "first_seen": paths.now_iso(), "last_seen": paths.now_iso(),
            "in_scope": _in_scope(url, hosts), "threat_linked": url in threat_urls,
            "failed": False, "status_codes": [200],
            "html_path": b.get("html_path") or "", "parsed": bool(b.get("parsed")),
            "browser_via": b.get("browser_via") or "bib",
            "html_sha": b.get("html_sha") or "", "screenshot": b.get("screenshot") or "",
        }
    entries = list(by_url.values())
    data = {"schema": "url-inventory/v1", "generated_at": paths.now_iso(),
            "count": len(entries), "entries": entries}
    paths.write_json(root / INVENTORY, data)
    return data


def load(target):
    data = paths.read_json(paths.target_dir(target) / INVENTORY, {}) or {}
    if not data.get("entries"):
        data = build(target)
    return data


def entries(target):
    return list((load(target) or {}).get("entries") or [])


def mining_scope(target):
    rows = [row for row in entries(target)
            if row.get("in_scope", True)
            and str(row.get("category") or "") in ("page", "api")]
    data = {"schema": "mining-scope/v1", "generated_at": paths.now_iso(),
            "count": len(rows), "entries": rows}
    paths.write_json(paths.target_dir(target) / MINING_SCOPE, data)
    return data


def main():
    import argparse
    ap = argparse.ArgumentParser(description="url inventory (proto)")
    ap.add_argument("--target", required=True)
    ap.add_argument("cmd", nargs="?", default="build", choices=["build", "show"])
    args = ap.parse_args()
    print(json.dumps(load(args.target) if args.cmd == "show" else build(args.target),
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
