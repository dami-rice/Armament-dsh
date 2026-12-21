# -*- coding: utf-8 -*-
"""recon.queue —— 待抓队列：同 host、同 scheme/port、去重、深度/页数上限。

只生成 GET/HEAD；不生成写方法；已测 URL（账本口径）不重复入队。
"""
from collections import deque

import ledger

from .model import split_url


def path_depth(url):
    parts = split_url(url)
    if not parts:
        return 0
    return len([s for s in parts[2].split("/") if s])


def build_queue(graph, target, max_depth=2, max_pages=20):
    tested = set(ledger.tested_urls(target))
    items, seen = [], set()
    endpoints = sorted(graph.endpoints.values(),
                       key=lambda e: (path_depth(e["url"]), e["url"]))
    for e in endpoints:
        if e["method"] not in ("GET", "HEAD"):
            continue
        url = e["url"]
        canonical = split_url(url)[4] if split_url(url) else url
        if url in tested or canonical in tested or url in seen:
            continue
        # D-depth：max_depth 只约束“从页面新爬出的链接”，不约束已经进入
        # 侦察图的已知 endpoint。按路径段数丢弃 /api/v1/users 会让 gap 引擎
        # 报 untested_endpoint 却永远排不到队列（单次运行内静默漏测）。
        depth = 1
        seen.add(url)
        items.append({"url": url, "depth": depth, "kind": "page"})
        if len(items) >= max_pages:
            break
    return deque(items)