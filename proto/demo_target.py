# -*- coding: utf-8 -*-
"""生成最小 demo target，便于手测 proto CLI（不联网、不发包）。"""
import argparse
import json
from pathlib import Path

from . import inventory, mission_ext, paths, queue, roles

TEXT = """# 工作守则
- 只测 scope 内资产
- 不删除业务数据
- 不爆破

## 安全级别
security_level: medium
"""


def _json(path, value):
    paths.write_json(path, value)


def build(target):
    root = paths.target_dir(target)
    rows = [
        {"url": "http://example.test/admin", "methods": ["GET"], "category": "page",
         "content_types": ["text/html"], "params": ["q"]},
        {"url": "http://example.test/api/user", "methods": ["GET", "POST"],
         "category": "api", "content_types": ["application/json"], "params": ["id"]},
        {"url": "http://example.test/index.html", "methods": ["GET"], "category": "page",
         "content_types": ["text/html"], "params": []},
    ]
    paths.ensure_dir(root / "inventory" / "proxy-logs")
    (root / "inventory" / "proxy-logs" / "url_index.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
    _json(root / "scope.json", {"hosts": ["example.test"]})
    _json(root / "auth" / "sessions.json", {"sessions": [
        {"slot": "anon", "session_valid": True},
        {"slot": "admin", "session_valid": True},
        {"slot": "merchant1", "session_valid": True},
    ]})
    (root / "threats.jsonl").write_text(json.dumps({
        "id": "T1", "url": "http://example.test/admin",
        "verification_status": "pending"}, ensure_ascii=False) + "\n", encoding="utf-8")
    inventory.build(root)
    for e in inventory.entries(root):
        if e.get("category") in ("page", "api"):
            _json(root / "evidence" / "permission" / (e["url_id"] + ".json"),
                  {"url_id": e["url_id"], "anonymous": "denied", "admin": "allowed"})
        if int(e.get("param_count") or 0):
            _json(root / "vuln-matrix" / (e["url_id"] + ".json"), {
                "schema": "vuln-matrix/v1",
                "entries": [{"url_id": e["url_id"], "param": p, "status": "filtered",
                             "test_class": "xss", "note": "demo waf"}
                            for p in e["param_names"]],
            })
    (root / "graph.jsonl").write_text(json.dumps({
        "id": "F1", "kind": "finding", "state": "confirmed",
        "payload": {"status": "confirmed", "title": "demo finding",
                    "verification": {"result": "confirmed"}}}, ensure_ascii=False) + "\n",
        encoding="utf-8")
    mission_ext.init(root, text=TEXT, security_level="medium", force=True)
    m = mission_ext.load(root)
    m["budget_limit"] = 0
    _json(root / "mission.json", m)
    roles.ensure(root)
    queue.build(root)
    return {"target": str(root), "urls": len(inventory.entries(root)),
            "queue": queue.summary(root)}


def main():
    ap = argparse.ArgumentParser(description="生成 proto demo target")
    ap.add_argument("--target", required=True)
    args = ap.parse_args()
    print(json.dumps(build(args.target), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
