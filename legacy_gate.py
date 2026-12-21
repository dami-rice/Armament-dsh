#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""legacy_gate.py —— 任务单预检（不再承担授权/模式证明）。

只检查 mission.json 是否存在、可解析、已确认。授权引用、host_authorized、
solo_authorized、legacy_migrated 等字段已从主路径移除。
"""
from __future__ import annotations

import json
from pathlib import Path

import target_paths


def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


def is_lab(target):
    """与 probe._lab 同义：manifest 明确 lab 即测试模式（不再要求回环地址）。"""
    try:
        from core.contracts import Target
        t = Target.from_path(Path(target).resolve())
        manifest = t.manifest or {}
        hosts = t.hosts or []
        return bool(manifest.get("lab")) and bool(hosts)
    except Exception:
        return False


def mission_state(target):
    p = Path(target_paths.mission_json_path(target))
    if not p.exists():
        return {"present": False, "confirmed": False, "mode": "", "unreadable": False}
    data = _read_json(p)
    if not isinstance(data, dict):
        return {"present": True, "confirmed": False, "mode": "", "unreadable": True}
    return {
        "present": True,
        "confirmed": bool(data.get("confirmed")),
        "mode": str(data.get("orchestration_mode") or "").strip().lower(),
        "unreadable": False,
    }


def problem(target, action="probe"):
    """只做合同可解析性检查；授权字段和模式授权标记已移除。"""
    st = mission_state(target)
    if not st["present"]:
        return None
    if st["unreadable"]:
        return {"ok": False, "gate": "preflight", "code": "MISSION_UNREADABLE",
                "reason": "mission.json 存在但无法解析；修好或重新 bootstrap",
                "action": action}
    if not st["confirmed"]:
        return {"ok": False, "gate": "preflight", "code": "MISSION_UNCONFIRMED",
                "reason": "任务单尚未确认；先 mission bootstrap",
                "action": action}
    return None


def main():
    import argparse
    ap = argparse.ArgumentParser(description="旧任务/模式预检（无授权字段）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--action", default="probe")
    args = ap.parse_args()
    print(json.dumps(problem(args.target, args.action) or {"ok": True},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
