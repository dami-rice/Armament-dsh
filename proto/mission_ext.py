# -*- coding: utf-8 -*-
"""M12：mission 扩展（work_guidelines / security_level / phase 状态机）。"""
import json
import re
from pathlib import Path

from . import gates, paths, queue

MISSION = "mission.json"
PHASES = ("prep", "breadth", "mining", "convergence", "report")
SECURITY_LEVELS = ("high", "medium", "low")


def _mission_path(target):
    return paths.target_dir(target) / MISSION


def _parse_guidelines(text):
    lines = str(text or "").splitlines()
    out = []
    active = False
    for line in lines:
        if re.match(r"^#{1,2}\s*工作守则\s*$", line.strip()):
            active = True
            continue
        if active:
            if re.match(r"^#{1,2}\s+\S", line) and not line.strip().startswith("###"):
                break
            out.append(line)
    while out and not out[0].strip():
        out.pop(0)
    while out and not out[-1].strip():
        out.pop()
    return "\n".join(out)


def init(target, text="", security_level="", force=False):
    root = paths.target_dir(target)
    p = _mission_path(target)
    old = paths.read_json(p, {}) or {}
    if old and not force:
        return old
    md = str(text or "")
    if not md:
        mp = root / "MISSION.md"
        if mp.exists():
            md = mp.read_text(encoding="utf-8", errors="replace")
    level = str(security_level or "").strip().lower()
    if level not in SECURITY_LEVELS:
        m = re.search(r"security_level\s*[:=]\s*(high|medium|low)", md, re.I)
        if m:
            level = m.group(1).lower()
        elif re.search(r"允许任何数据修改|允许修改任何数据", md):
            level = "low"
        else:
            level = "medium"
    guidelines = _parse_guidelines(md)
    data = {
        "schema": "mission/v1",
        "work_guidelines": guidelines,
        "guidelines_source": "MISSION.md#工作守则" if guidelines else "",
        "security_level": level,
        "security_level_source": "explicit" if security_level else "mission_or_default",
        "phase": "prep",
        "phase_history": [{"phase": "prep", "at": paths.now_iso(), "actor": "system"}],
        "created_at": paths.now_iso(),
    }
    paths.write_json(p, data)
    return data


def load(target):
    data = paths.read_json(_mission_path(target), {}) or {}
    if not data:
        data = init(target)
    return data


def phase(target):
    data = load(target)
    return data.get("phase") or "prep"


def _gate_for_next(nxt):
    return {"breadth": "breadth", "mining": "breadth", "convergence": "mining",
            "report": "convergence"}.get(nxt)


def advance(target, next_phase, actor="Leader"):
    data = load(target)
    nxt = str(next_phase or "").strip().lower()
    if nxt not in PHASES:
        raise ValueError("phase 必须是 %s" % (PHASES,))
    cur = data.get("phase") or "prep"
    if cur not in PHASES:
        cur = "prep"
    idx = PHASES.index(cur)
    if idx >= len(PHASES) - 1:
        raise RuntimeError("已到最终 phase: %s" % cur)
    if PHASES[idx + 1] != nxt:
        raise RuntimeError("phase 只能顺序推进：%s -> %s" % (cur, PHASES[idx + 1]))
    need = _gate_for_next(nxt)
    if need:
        res = gates.check(target, need, actor=actor)
        if res.get("blocking_count"):
            raise RuntimeError("前置门禁 %s 未通过：%s" % (need, res.get("blocking")))
    data["phase"] = nxt
    data.setdefault("phase_history", []).append({"phase": nxt, "at": paths.now_iso(), "actor": actor})
    paths.write_json(_mission_path(target), data)
    return data


def resume(target):
    data = load(target)
    cur = data.get("phase") or "prep"
    hints = {
        "prep": "建角色、inventory、sessions/permission 后再进 breadth",
        "breadth": "跑 gate check breadth；补 URL/会话/矩阵缺口",
        "mining": "queue next → claim → Worker 按 chain_hint 取证 → record_result",
        "convergence": "收 threats/bypass/report 三处 pending，再进 report",
        "report": "proto report build；报告必须贴真实门禁退出态",
    }
    return {"phase": cur, "next": hints.get(cur, ""),
            "phase_history": data.get("phase_history") or [],
            "work_guidelines": data.get("work_guidelines") or "",
            "security_level": data.get("security_level") or "medium"}


def brief(target, role="Worker"):
    data = load(target)
    gs = gates.status(target)
    gate_rows = {}
    for g in gates.GATE_NAMES:
        res = (gs.get("gates") or {}).get(g) or {}
        gate_rows[g] = {"status": res.get("status"), "blocking_count": res.get("blocking_count")}
    return {"role": role, "phase": data.get("phase") or "prep",
            "security_level": data.get("security_level") or "medium",
            "work_guidelines": data.get("work_guidelines") or "",
            "queue": queue.summary(target),
            "gates": gate_rows}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="mission extensions (proto)")
    ap.add_argument("--target", required=True)
    ap.add_argument("cmd", choices=["init", "show", "phase", "advance", "resume", "brief"])
    ap.add_argument("--text", default="")
    ap.add_argument("--security-level", default="")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--next", default="")
    ap.add_argument("--role", default="Worker")
    args = ap.parse_args()
    if args.cmd == "init":
        out = init(args.target, text=args.text, security_level=args.security_level, force=args.force)
    elif args.cmd == "phase":
        out = {"phase": phase(args.target)}
    elif args.cmd == "advance":
        out = advance(args.target, args.next)
    elif args.cmd == "resume":
        out = resume(args.target)
    elif args.cmd == "brief":
        out = brief(args.target, role=args.role)
    else:
        out = load(args.target)
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
