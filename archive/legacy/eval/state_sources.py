# -*- coding: utf-8 -*-
"""P6 状态源检查：state.db 是主源，findings.json 是视图，图节点只在读时并集。

用法：
    python -m eval.state_sources --target <target> [--json]
退出码：0 一致；2 发现缺源/重复/冲突。
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = next((p for p in Path(__file__).resolve().parents if (p / "runtime_env.py").exists()), Path(__file__).resolve().parents[1])
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import state  # noqa: E402
import graph  # noqa: E402
from proto import paths  # noqa: E402

KNOWN_KINDS = set(graph.STATES)


def run(target):
    root = Path(target)
    view = {}
    fp = root / "findings.json"
    if fp.exists():
        try:
            view = json.loads(fp.read_text(encoding="utf-8"))
        except Exception as exc:
            return {"ok": False, "error": "findings.json 解析失败: %s" % exc, "issues": []}
    rows = view.get("findings") if isinstance(view, dict) else []
    src = (view.get("source_of") or {}) if isinstance(view, dict) else {}
    ids = [str(r.get("id") or "") for r in rows if isinstance(r, dict)]
    dup = sorted({x for x in ids if ids.count(x) > 1})
    missing_src = [str(r.get("id")) for r in rows
                   if isinstance(r, dict) and not (r.get("_source") or
                                                   (src.get("findings") or {}).get(str(r.get("id"))))]
    graph_nodes = {}
    try:
        graph_nodes = graph.load(target)
    except Exception:
        pass
    graph_ids = {str((n.get("payload") or {}).get("find_id") or
                     (n.get("payload") or {}).get("finding_id") or n.get("id") or "")
                 for n in graph_nodes.values() if n.get("kind") in ("find", "finding")}
    graph_missing = sorted(x for x in graph_ids if x and x not in set(ids))
    issues = []
    md = root / "state.md"
    meta = root / "views-meta.json"
    if md.exists():
        if not meta.exists():
            issues.append({"code": "VIEW_META_MISSING", "match": "state.md"})
        else:
            try:
                sha = hashlib.sha256(md.read_bytes()).hexdigest()
                want = str((json.loads(meta.read_text(encoding="utf-8")) or {}).get("state_md_sha") or "")
                if want and sha != want:
                    issues.append({"code": "VIEW_DRIFT", "match": "state.md"})
            except Exception:
                issues.append({"code": "VIEW_META_BROKEN", "match": "views-meta.json"})
    try:
        for row in paths.read_jsonl(root / "graph.jsonl"):
            kind = str(row.get("kind") or "")
            if kind and kind not in KNOWN_KINDS:
                issues.append({"code": "GRAPH_UNKNOWN_KIND", "match": kind})
                break
    except Exception:
        pass
    if dup:
        issues.append({"code": "DUPLICATE_FINDING", "match": ",".join(dup)})
    if missing_src:
        issues.append({"code": "FINDING_WITHOUT_SOURCE", "match": ",".join(missing_src)})
    if graph_missing:
        issues.append({"code": "GRAPH_FIND_NOT_EXPORTED", "match": ",".join(graph_missing)})
    return {"ok": not issues, "target": str(root), "view_rows": len(rows),
            "graph_finds": len([x for x in graph_ids if x]),
            "issues": issues, "source_of": src}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    res = run(args.target)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print("state_sources: %s view=%d graph=%d issues=%d" % (
            "OK" if res["ok"] else "FAIL", res["view_rows"], res["graph_finds"],
            len(res.get("issues") or [])))
        for i in res.get("issues") or []:
            print("  %(code)s %(match)s" % i)
    return 0 if res["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
