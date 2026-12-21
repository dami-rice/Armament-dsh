#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""steer.py —— 人在环路操舵（v5.4）。

人不被逐项提问，人改方向：

  add-hint       下轮规划读到的方向提示
  add-intent     直投一条高优先级意图（方法不限，按 scope/constraints 放行）
  set-goal       新增目标；若有已停任务，写 resume.requested（自动拉回运行态）
  set-constraint allow/deny 注入下一轮（deny 优先）
  status         目标 / 线索 / 待批 / 最近裁决
  resume         清 resume 标记（不自动执行，下一步交给宿主 agent）

存储：target/steer.jsonl（追加事件）+ target/constraints.json + target/resume.json
"""
import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import goals  # noqa: E402
import target_paths  # noqa: E402

SCHEMA = "steer/v1"


def _dir(target):
    return Path(target_paths.target_dir(target))


def _events_path(target):
    return _dir(target) / "steer.jsonl"


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _events(target):
    p = _events_path(target)
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            out.append(json.loads(line))
        except Exception:
            continue
    return out


def _append(target, kind, payload):
    events = _events(target)
    seq = (events[-1].get("seq") if events else 0) + 1
    rec = {"schema": SCHEMA, "seq": seq, "ts": _now(), "kind": kind,
           "payload": payload, "consumed": False}
    _events_path(target).parent.mkdir(parents=True, exist_ok=True)
    with _events_path(target).open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def next_events(target, after_seq=0):
    return [e for e in _events(target) if int(e.get("seq") or 0) > int(after_seq or 0)]


def add_hint(target, text):
    text = str(text or "").strip()
    if not text:
        raise ValueError("hint 不能为空")
    return _append(target, "hint", {"text": text})


def add_intent(target, url, method="GET", why=""):
    method = str(method or "GET").upper()
    return _append(target, "intent", {"url": url, "method": method, "why": why})


def set_goal(target, text, metric=""):
    before = len(goals.load(target).get("goals") or [])
    data = goals.add(target, text, metric)
    after = len(data.get("goals") or [])
    _append(target, "goal", {"text": text, "metric": metric})
    if after > before:
        _write_resume(target, "new-goal")
    return data


def close_goal(target, goal_id, status="met", evidence=None, by=""):
    return goals.close(target, goal_id, status, evidence, by=by)


def set_constraint(target, allow=None, deny=None):
    p = _dir(target) / "constraints.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        data = {"allow": [], "deny": []}
    data.setdefault("allow", [])
    data.setdefault("deny", [])
    if allow:
        data["allow"].append(str(allow))
    if deny:
        data["deny"].append(str(deny))
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return data


def constraints(target):
    try:
        data = json.loads((_dir(target) / "constraints.json").read_text(encoding="utf-8"))
    except Exception:
        data = {"allow": [], "deny": []}
    data.setdefault("allow", [])
    data.setdefault("deny", [])
    return data


def _resume_path(target):
    return _dir(target) / "resume.json"


def _write_resume(target, reason):
    _resume_path(target).write_text(json.dumps(
        {"requested": True, "reason": reason, "ts": _now()}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")


def resume_requested(target):
    try:
        return bool(json.loads(_resume_path(target).read_text(encoding="utf-8")).get("requested"))
    except Exception:
        return False


def clear_resume(target):
    try:
        _resume_path(target).unlink()
    except Exception:
        pass


def hints_text(target, after_seq=0, limit=8):
    return [e["payload"].get("text") for e in next_events(target, after_seq)
            if e.get("kind") == "hint"]


def status(target):
    import intelligence
    return {"goals": goals.summary(target),
            "intelligence": intelligence.summary(target),
            "constraints": constraints(target),
            "resume_requested": resume_requested(target),
            "recent_steer": _events(target)[-5:]}


def main():
    ap = argparse.ArgumentParser(description="人在环路操舵：hint / intent / goal / constraint / status")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    ph = sub.add_parser("add-hint")
    ph.add_argument("--text", required=True)
    pi = sub.add_parser("add-intent")
    pi.add_argument("--url", required=True)
    pi.add_argument("--method", default="GET")
    pi.add_argument("--why", default="")
    pg = sub.add_parser("set-goal")
    pg.add_argument("--text", required=True)
    pg.add_argument("--metric", default="")
    pc = sub.add_parser("close-goal")
    pc.add_argument("--id", required=True)
    pc.add_argument("--status", choices=["met", "abandoned"], default="met")
    pc.add_argument("--by", required=True)
    pk = sub.add_parser("set-constraint")
    pk.add_argument("--allow", default="")
    pk.add_argument("--deny", default="")
    sub.add_parser("status")
    sub.add_parser("resume")
    args = ap.parse_args()
    if args.cmd == "add-hint":
        print(json.dumps(add_hint(args.target, args.text), ensure_ascii=False, indent=2))
    elif args.cmd == "add-intent":
        print(json.dumps(add_intent(args.target, args.url, args.method, args.why),
                         ensure_ascii=False, indent=2))
    elif args.cmd == "set-goal":
        print(json.dumps(set_goal(args.target, args.text, args.metric),
                         ensure_ascii=False, indent=2))
    elif args.cmd == "close-goal":
        print(json.dumps(close_goal(args.target, args.id, args.status, by=args.by),
                         ensure_ascii=False, indent=2))
    elif args.cmd == "set-constraint":
        print(json.dumps(set_constraint(args.target, args.allow or None, args.deny or None),
                         ensure_ascii=False, indent=2))
    elif args.cmd == "status":
        print(json.dumps(status(args.target), ensure_ascii=False, indent=2))
    else:
        # v7.5.0：resume 只清恢复标记，不再自动跑闭环。
        # 下一步由宿主 agent 决策（读 body status / frontier 候选后自己调 probe）。
        clear_resume(args.target)
        print(json.dumps({"schema": "steer-resume/v1", "ok": True,
                          "resumed": True, "auto_run": False,
                          "next": "由宿主 agent 读 body.py status 后决定下一步"},
                         ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
