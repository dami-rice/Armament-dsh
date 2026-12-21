# -*- coding: utf-8 -*-
"""digest.py —— P1-18：跨轮次 digest。

把 checkpoint / 当前图 / findings / 最近消息压成一页，供新窗口恢复上下文。
不替代原始证据，只给出“现在在哪、下一步是什么、不要重试什么”。
"""
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import body_api  # noqa: E402
import checkpoint  # noqa: E402
import graph  # noqa: E402


def build(target, limit=20):
    nodes = graph.load(target)
    intents = sorted([n for n in nodes.values() if n.get("kind") == "intent"],
                     key=lambda n: n.get("created_at") or "", reverse=True)[:limit]
    findings = [n for n in nodes.values() if n.get("kind") in graph.FINDING_KINDS
                and n.get("state") in ("confirmed", "pending")]
    cp = checkpoint.show(target)
    try:
        nxt = body_api.next_actions(target, limit=5)
    except Exception as exc:
        nxt = {"error": str(exc)}
    doc = {
        "schema": "cross-round-digest/v1", "ok": True,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "checkpoint": cp,
        "open_intents": [{"id": n.get("id"), "state": n.get("state"),
                          "summary": (n.get("payload") or {}).get("summary"),
                          "owner": n.get("owner")} for n in intents
                         if n.get("state") in ("open", "running", "blocked")],
        "recent_intents": [{"id": n.get("id"), "state": n.get("state"),
                            "summary": (n.get("payload") or {}).get("summary")}
                           for n in intents],
        "findings": [{"id": n.get("id"), "state": n.get("state"),
                      "title": (n.get("payload") or {}).get("title")}
                     for n in findings],
        "next": nxt,
        "do_not_retry": cp.get("do_not_retry") or [],
    }
    doc["markdown"] = render(doc)
    return doc


def render(doc):
    lines = ["# 跨轮次 digest", "",
             "- 生成时间：%s" % doc.get("generated_at"),
             "- checkpoint：%s" % ((doc.get("checkpoint") or {}).get("note") or "-"),
             "", "## 进行中的 intent", ""]
    for n in doc.get("open_intents") or []:
        lines.append("- `%s` [%s] %s" % (n.get("id"), n.get("state"),
                                         n.get("summary") or ""))
    lines += ["", "## findings", ""]
    for n in doc.get("findings") or []:
        lines.append("- `%s` [%s] %s" % (n.get("id"), n.get("state"),
                                         n.get("title") or ""))
    lines += ["", "## do_not_retry", ""]
    for x in doc.get("do_not_retry") or []:
        lines.append("- %s" % x)
    return "\n".join(lines) + "\n"


def write(target):
    doc = build(target)
    p = Path(target) / "digest.md"
    p.write_text(doc["markdown"], encoding="utf-8")
    (Path(target) / "digest.json").write_text(
        json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    doc["path"] = str(p)
    return doc