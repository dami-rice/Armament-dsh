# -*- coding: utf-8 -*-
"""P5 本机 Chrome/Edge 走查 runner（playwright channel="chrome"）。

只执行 GET 与页面交互；POST/写请求一律写 `pending-writes.jsonl`，交给
probe.py，runner 不自己发。页面 HTML 过 redact 后落 `evidence/pages-html/`，
并写 `inventory/browser-access.json` 供 inventory/gates 消费。

依赖缺失时 SKIP，不阻塞主流程。
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from proto import inventory, paths  # noqa: E402

try:
    import redact as _redact
except Exception:
    _redact = None


def _safe(text):
    text = str(text or "")
    if _redact:
        try:
            text, _findings = _redact.redact(text)
        except Exception:
            pass
    return text


def _write_json(path, data):
    paths.write_json(path, data)


def _load_access(target):
    p = paths.target_dir(target) / "inventory" / "browser-access.json"
    data = paths.read_json(p, {}) or {}
    if not isinstance(data, dict):
        data = {}
    return data


def _origin(url):
    from urllib.parse import urlsplit
    p = urlsplit(str(url or ""))
    return (p.scheme.lower(), p.netloc.lower())


def _norm_url(url):
    from urllib.parse import urlsplit, urlunsplit
    p = urlsplit(str(url or "").strip())
    if p.scheme not in ("http", "https"):
        return ""
    return urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))


def _is_asset(url):
    from urllib.parse import urlsplit
    suf = Path(urlsplit(url).path.lower()).suffix
    return suf in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".css",
                   ".js", ".woff", ".woff2", ".ttf", ".mp4", ".mp3", ".pdf", ".zip")


def _visit(page, target, url, origin, timeout_ms):
    """访问一个 GET 页面并落 HTML/截图/access，返回发现链接与表单。"""
    page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
    final_url = str(page.url or url)
    if _origin(final_url) != origin:
        raise RuntimeError("跳转到 scope 外：%s" % final_url)
    html = _safe(page.content())
    uid = inventory.url_id("GET", url)
    hp = target / "evidence" / "pages-html" / ("%s.html" % uid)
    hp.parent.mkdir(parents=True, exist_ok=True)
    hp.write_text(html, encoding="utf-8")
    shot = target / "evidence" / "screenshots" / ("%s.png" % uid)
    shot.parent.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(shot), full_page=True)
    _mark(target, url, html_path=str(hp), parsed=True, browser_via="chrome",
          screenshot=str(shot), html_sha=paths.safe_id(html, "", 16),
          title=page.title(), final_url=final_url)
    try:
        links = page.eval_on_selector_all(
            "a[href]", "els => els.map(e => e.href).filter(Boolean)")
    except Exception:
        links = []
    try:
        forms = page.eval_on_selector_all(
            "form", "els => els.map(f => ({action: f.action, method: (f.method || 'get')}))")
    except Exception:
        forms = []
    return {"url": url, "final_url": final_url, "html": str(hp),
            "title": page.title(), "links": links, "forms": forms}


def _crawl(page, target, base, origin, result, timeout_ms, max_pages, max_depth):
    """从入口按同源链接 BFS；只 GET，不碰表单写操作。"""
    start = _norm_url(base)
    if not start:
        result["crawl"] = {"status": "SKIP", "reason": "bad base"}
        return
    queue = [(start, 0)]
    seen = {start}
    visited = []
    while queue and len(visited) < max_pages:
        url, depth = queue.pop(0)
        try:
            v = _visit(page, target, url, origin, timeout_ms)
            visited.append({"url": url, "status": "done", "html": v["html"]})
            result["pages"] += 1
        except Exception as exc:
            visited.append({"url": url, "status": "error", "error": str(exc)[:200]})
            continue
        if depth >= max_depth:
            continue
        for nxt in list(v.get("links") or []):
            n = _norm_url(nxt)
            if not n or not n.startswith(("http://", "https://")):
                continue
            if _origin(n) != origin or _is_asset(n) or n in seen:
                continue
            # 跳过明显的登出/删除动作，降低只读走查的副作用风险。
            low = n.lower()
            if any(x in low for x in ("logout", "signout", "delete", "remove", "destroy")):
                continue
            seen.add(n)
            queue.append((n, depth + 1))
        for form in list(v.get("forms") or []):
            action = _norm_url(form.get("action") or "")
            method = str(form.get("method") or "get").upper()
            if not action or _origin(action) != origin:
                continue
            if method != "GET":
                paths.append_jsonl(target / "inventory" / "pending-writes.jsonl", {
                    "chain": "crawl", "method": method, "url": action,
                    "form": {"discovered_by": "crawl"}, "note": "crawl 不执行写表单",
                    "delegated_to_probe": True, "at": paths.now_iso()})
            elif action not in seen:
                seen.add(action)
                queue.append((action, depth + 1))
    result["crawl"] = {"status": "DONE", "visited": visited,
                       "queued": len(seen), "max_pages": max_pages,
                       "max_depth": max_depth}


def _mark(target, url, **fields):
    p = paths.target_dir(target) / "inventory" / "browser-access.json"
    data = _load_access(target)
    row = data.get(url) or {}
    row.update(fields)
    row["updated_at"] = paths.now_iso()
    data[url] = row
    _write_json(p, data)


def run(target, base, chains_path, proxy="", headless=True, timeout_ms=30000,
        crawl=False, max_pages=30, max_depth=2):
    target = paths.target_dir(target)
    chains = paths.read_json(chains_path, {}) or {}
    if isinstance(chains, list):
        chains = {"chains": chains}
    origin = _origin(base)
    result = {"schema": "browser-run/v1", "status": "SKIP", "pages": 0, "steps": 0,
              "reason": "", "chains": [], "crawl": {}}

    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        result["reason"] = "playwright missing: %s" % exc
        data = _load_access(target)
        data["_meta"] = {"browser_skipped": True, "reason": result["reason"],
                         "at": paths.now_iso()}
        _write_json(target / "inventory" / "browser-access.json", data)
        return result

    launch_args = ["--ignore-certificate-errors", "--proxy-bypass-list=<-loopback>"]
    launch_kw = {"channel": "chrome", "headless": bool(headless), "args": launch_args}
    if proxy:
        launch_kw["proxy"] = {"server": proxy}
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(**launch_kw)
            context = browser.new_context(ignore_https_errors=True)
            page = context.new_page()
            for chain in chains.get("chains") or []:
                cid = str(chain.get("id") or "chain")
                cresult = {"id": cid, "status": "done", "steps": []}
                for step in chain.get("steps") or []:
                    method = str(step.get("method") or "GET").upper()
                    url = str(step.get("url") or "")
                    if not url.startswith(("http://", "https://")):
                        url = base.rstrip("/") + "/" + url.lstrip("/")
                    result["steps"] += 1
                    if method != "GET":
                        pending = target / "inventory" / "pending-writes.jsonl"
                        paths.append_jsonl(pending, {"chain": cid, "method": method,
                                                     "url": url, "form": step.get("form") or {},
                                                     "note": step.get("note") or "",
                                                     "delegated_to_probe": True,
                                                     "at": paths.now_iso()})
                        cresult["steps"].append({"url": url, "status": "delegated"})
                        continue
                    try:
                        v = _visit(page, target, url, origin, timeout_ms)
                        result["pages"] += 1
                        cresult["steps"].append({"url": url, "status": "done",
                                                 "html": v["html"], "title": v["title"]})
                    except Exception as exc:
                        cresult["steps"].append({"url": url, "status": "error", "error": str(exc)})
                sts = [s.get("status") for s in cresult["steps"]]
                if sts and all(s == "error" for s in sts):
                    cresult["status"] = "error"
                elif any(s in ("error", "delegated") for s in sts):
                    cresult["status"] = "partial"
                else:
                    cresult["status"] = "done"
                (target / "evidence" / ("chain-%s.json" % cid)).parent.mkdir(parents=True, exist_ok=True)
                _write_json(target / "evidence" / ("chain-%s.json" % cid), {
                    "schema": "browser-chain/v1", "id": cid, "goal": chain.get("goal"),
                    "walkthrough_status": cresult["status"], "steps": cresult["steps"],
                    "at": paths.now_iso()})
                result["chains"].append(cresult)
            if crawl:
                _crawl(page, target, base, origin, result, timeout_ms,
                       max(1, int(max_pages)), max(0, int(max_depth)))
            context.close()
            browser.close()
        result["status"] = "DONE"
    except Exception as exc:
        result["status"] = "ERROR"
        result["reason"] = str(exc)
    try:
        inventory.build(target)
    except Exception:
        pass
    return result


def main():
    ap = argparse.ArgumentParser(description="P5 browser runner")
    ap.add_argument("--target", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--chains", default=str(Path(__file__).with_name("chains.json")))
    ap.add_argument("--proxy", default="")
    ap.add_argument("--no-headless", action="store_true")
    ap.add_argument("--crawl", action="store_true", help="从 base 入口 BFS 同源 GET 页面")
    ap.add_argument("--max-pages", type=int, default=30)
    ap.add_argument("--max-depth", type=int, default=2)
    args = ap.parse_args()
    out = run(args.target, args.base, args.chains, proxy=args.proxy,
               headless=not args.no_headless, crawl=args.crawl,
               max_pages=args.max_pages, max_depth=args.max_depth)
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
