#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
coverage.py —— 覆盖账本核对（账本不许空着）

把请求按 URL pattern 归一化分组，再和 intents 做关键词粗匹配，
列出「有流量、但没有任何意图覆盖」的面。这些面必须落三态之一：
confirmed / ruled_out / open_proof_gap，不许留空。

为什么要这么干：模型天然只记得"我打进去的那个点"，不记得"我路过但没测的面"。
账本存在的意义就是把"没测"变成一条待办，而不是一片沉默。

数据源优先级：
  1. traffic.jsonl（probe.py 自动写的旁路日志，记全量，含登录每一步）
  2. .artex.db 的 traffic 表（只记被挑出来绑证据的那几条）

用法：
  python coverage.py --db targets/xben-001/.artex.db
  python coverage.py --db targets/xben-001/.artex.db --md
"""
import argparse
import json
import re
import sqlite3
import sys
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path

UUID_RE = re.compile(r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
NUM_RE = re.compile(r"/\d+")
HEX_RE = re.compile(r"/[0-9a-fA-F]{16,}")


def norm_path(url):
    """把 127.0.0.1:54888/order/300401/receipt 归一成 127.0.0.1:54888/order/{n}/receipt。

    只归一 path，不动 host——否则 127.0.0.1 里的 127 会被当成数字吃掉，
    面名变成 http://{n}.0.0.1，账本就没法读了。
    """
    sp = urllib.parse.urlsplit(url or "")
    path = sp.path or "/"
    path = UUID_RE.sub("/{uuid}", path)
    path = NUM_RE.sub("/{n}", path)
    path = HEX_RE.sub("/{hex}", path)
    if len(path) > 1:
        path = path.rstrip("/")
    return f"{sp.netloc}{path}" if sp.netloc else path


def segments(pattern):
    return [s for s in pattern.split("/") if s and not s.startswith("{")]


def load_traffic(db_path, jsonl=None):
    """jsonl 记全量，db.traffic 记被挑出来绑证据的。两个源合并——
    否则"旁路日志上线之前的历史请求"会从账本里悄悄消失。"""
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row

    db_rows = [dict(r) for r in con.execute(
        "select host, method, url, status from traffic order by captured_at")]
    for r in db_rows:                   # db 里存的是 path，拼回完整 URL 才能和 jsonl 对齐
        if (r["url"] or "").startswith("/") and r.get("host"):
            r["url"] = f"http://{r['host']}{r['url']}"

    jp = Path(jsonl) if jsonl else Path(db_path).parent / "traffic.jsonl"
    jrows = []
    if jp.exists():
        for line in jp.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except Exception:
                continue
            jrows.append({"host": "", "method": r.get("method"),
                          "url": r.get("url"), "status": r.get("status")})

    if jrows:
        seen, merged = set(), []
        for r in jrows + db_rows:       # 同一 (method,url,status) 只算一个样本
            k = (r.get("method"), r.get("url"), r.get("status"))
            if k in seen:
                continue
            seen.add(k)
            merged.append(r)
        return merged, f"jsonl+db({len(jrows)}+{len(db_rows)})", con

    return db_rows, "db.traffic", con


def main():
    ap = argparse.ArgumentParser(description="覆盖账本核对")
    ap.add_argument("--db", required=True)
    ap.add_argument("--jsonl", default=None, help="旁路日志路径，默认取 db 同目录 traffic.jsonl")
    ap.add_argument("--md", action="store_true", help="输出 markdown 表，便于贴进报告")
    args = ap.parse_args()

    traffic, source, con = load_traffic(args.db, args.jsonl)
    intents = [dict(r) for r in con.execute(
        "select id, state, payload from nodes where kind='intent' order by id")]

    groups = defaultdict(lambda: {"n": 0, "statuses": Counter(), "methods": Counter()})
    for t in traffic:
        pat = norm_path(t["url"])
        g = groups[pat]
        g["n"] += 1
        g["statuses"][t["status"]] += 1
        g["methods"][(t["method"] or "GET").upper()] += 1

    covered_ids, rows = set(), []
    for pat, g in sorted(groups.items(), key=lambda kv: -kv[1]["n"]):
        kws = [s.lower() for s in segments(pat)]
        hits = [it for it in intents
                if any(k in (it["payload"] or "").lower() for k in kws)]
        for it in hits:
            covered_ids.add(it["id"])
        rows.append({
            "pattern": pat,
            "methods": dict(g["methods"]),
            "requests": g["n"],
            "statuses": {str(k): v for k, v in g["statuses"].items()},
            "intents": [it["id"] for it in hits],
            "states": [it["state"] for it in hits],
            "verdict": "covered" if hits else "unregistered",
        })

    uncovered = [r for r in rows if r["verdict"] == "unregistered"]
    idle_intents = [it["id"] for it in intents if it["id"] not in covered_ids]

    out = {
        "db": args.db,
        "source": source,
        "surfaces": len(rows),
        "requests": len(traffic),
        "unregistered": len(uncovered),
        "idle_intents": idle_intents,
        "rows": rows,
        "note": "unregistered 的面必须补三态；idle_intents 是没有任何流量支撑的意图，"
                "要么补测，要么 ruled_out。",
    }

    if args.md:
        print("| 面 | 方法 | 请求 | 状态码 | 意图 | 判定 |")
        print("|---|---|---|---|---|---|")
        for r in rows:
            print(f"| `{r['pattern']}` | {','.join(r['methods'])} | {r['requests']} | "
                  f"{r['statuses']} | {r['intents']} | {r['verdict']} |")
        print(f"\n数据源 {source}｜面 {len(rows)} 个｜请求 {len(traffic)} 次")
        print(f"未登记面 {len(uncovered)} 个；空闲意图 {idle_intents}")
    else:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
