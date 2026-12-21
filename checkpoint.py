#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""checkpoint.py —— 断点与 do_not_retry。

每 20 探针写一次；上下文压缩后先读 checkpoint.json / RESUME.md，
禁止重测 do_not_retry 里的面。
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import state  # noqa: E402
import target_paths  # noqa: E402


def write(target, note, hypothesis="", next_step="", do_not_retry=None):
    conn = state.connect(target)
    try:
        conn.execute(
            "INSERT INTO checkpoints(ts,note,hypothesis,next,do_not_retry_json) VALUES(?,?,?,?,?)",
            (state.now(), note or "", hypothesis or "", next_step or "",
             json.dumps(do_not_retry or [], ensure_ascii=False)))
        conn.commit()
        row = conn.execute("SELECT * FROM checkpoints ORDER BY id DESC LIMIT 1").fetchone()
        rec = dict(row)
    finally:
        conn.close()
    target_paths.checkpoint_path(target).write_text(
        json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["# RESUME", "", "- ts: %s" % rec.get("ts"),
             "- note: %s" % rec.get("note"),
             "- hypothesis: %s" % rec.get("hypothesis"),
             "- next: %s" % rec.get("next"), "", "## do_not_retry", ""]
    for item in do_not_retry or []:
        lines.append("- %s" % item)
    (Path(target) / "RESUME.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return rec


def show(target):
    p = target_paths.checkpoint_path(target)
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def main():
    ap = argparse.ArgumentParser(description="断点")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    pw = sub.add_parser("write")
    pw.add_argument("--note", required=True)
    pw.add_argument("--hypothesis", default="")
    pw.add_argument("--next", default="")
    pw.add_argument("--do-not-retry", action="append", default=[])
    sub.add_parser("show")
    args = ap.parse_args()
    if args.cmd == "write":
        rec = write(args.target, args.note, args.hypothesis, args.next, args.do_not_retry)
        print(json.dumps(rec, ensure_ascii=False, indent=2))
        return 0
    print(json.dumps(show(args.target), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
