#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""summary.py —— 自动摘要（P4-2；P3 暂停输出复用）。

三段式：测过什么 / 没测什么+为什么 / 建议下一步。
三态计数 + 覆盖比例；不写"全部完毕/确定没洞"这种绝对结论。
"""
import json
from pathlib import Path

import state
from recon import coverage as cov_mod
from recon.model import ReconGraph


def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def build(target, stop_reason=""):
    target = Path(target)
    graph = ReconGraph(target)
    coverage = cov_mod.compute(target, graph)
    intents = state.intent_list(target)
    tested = []
    counts = {"confirmed": 0, "ruled_out": 0, "open_proof_gap": 0}
    for it in intents:
        v = it.get("verdict") or ""
        if v in counts:
            counts[v] += 1
        if it["status"] in ("done", "blocked", "exhausted"):
            tested.append({"intent": it["id"], "endpoint_id": it["endpoint_id"],
                           "test_class": it["test_class"], "verdict": v,
                           "status": it["status"], "evidence": it.get("evidence") or []})
    findings = _read_json(target / "findings.json", {}) or {}
    flist = findings.get("findings") or findings.get("items") or []
    confirmed_findings = [f for f in flist if f.get("status") == "confirmed"]
    # v5.3：登录面只读探测也计入「测过什么」（靶场/真实目标都看得见）
    surface_probes = []
    vp = target / "verdicts.jsonl"
    if vp.exists():
        for line in vp.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if rec.get("test_class") == "login_surface":
                surface_probes.append({"url": rec.get("url"), "method": rec.get("method"),
                                       "verdict": rec.get("verdict"),
                                       "reason": rec.get("reason"),
                                       "evidence": rec.get("evidence") or []})
    if surface_probes:
        tested.extend({"intent": "surface:%s" % p["method"], "endpoint_id": p["url"],
                       "test_class": "login_surface", "verdict": p["verdict"],
                       "status": "done", "evidence": p["evidence"]}
                      for p in surface_probes)
        for p in surface_probes:
            if p["verdict"] in counts:
                counts[p["verdict"]] += 1
    untested = [{"reason": g["reason"], "next": g["next"], "ref": g.get("ref", "")}
                for g in coverage["gaps"]]
    next_steps = []
    if stop_reason == "exhausted":
        next_steps.append("旧任务额度已尽：预算已改为按 intent 配额（无全渗透总上限），"
                          "新建/追加或恢复 intent 后继续，或重新初始化目标")
    if stop_reason == "watchdog":
        next_steps.append("触发异常停止：先读 STOP.md，由联系人确认后再决定是否恢复")
    if stop_reason == "routes_exhausted":
        next_steps.append("所有路线已封锁/用尽：看 route-exhaustion.json 的理由；"
                          "目标未达成时用 steer.py set-goal/add-hint 改方向后 resume")
    if stop_reason == "goal_met":
        next_steps.append("目标已由人关闭：本轮到目标态为止；新增目标会自动拉回运行态")
    if stop_reason == "cannot_close":
        next_steps.append("收口闸门拒绝：看 close_gate.reason / next_candidates，继续跑或改目标")
    if stop_reason == "external_brain":
        next_steps.append("外部大脑模式：用 body.py candidates/gate/record/can-close 驱动")
    if untested:
        next_steps.append("仍有未测面：按 coverage.gaps 的 next 逐项处理（需授权额度）")
    if not next_steps:
        next_steps.append("当前候选已收口；如需扩面，先 recon 再规划，不自动开下一轮")
    try:
        import goals
        import intelligence
        import routes
        extra = {"goals": goals.summary(target),
                 "routes": routes.summary(target)["counts"],
                 "intelligence": intelligence.summary(target)}
    except Exception:
        extra = {}
    return {"schema": "summary/v1", "target": target.name,
            "stop_reason": stop_reason, **extra,
            "tested": tested, "untested": untested,
            "counts": counts,
            "confirmed_findings": len(confirmed_findings),
            "coverage_ratio": coverage["coverage_ratio"],
            "endpoints_total": coverage["endpoints_total"],
            "endpoints_tested": coverage["endpoints_tested"],
            "next_steps": next_steps}


def render_md(summary):
    lines = ["# 自动摘要", "",
             "停止原因：%s" % (summary.get("stop_reason") or "（运行中）"), "",
             "## 一、测过什么", ""]
    if summary["tested"]:
        for t in summary["tested"]:
            lines.append("- %s %s → %s（%s）" % (
                t["test_class"], t["endpoint_id"], t["verdict"] or t["status"],
                ", ".join(t["evidence"][:2]) or "无证据"))
    else:
        lines.append("- （本轮尚无收口的测试）")
    lines += ["", "## 二、没测什么 + 为什么", ""]
    if summary["untested"]:
        for u in summary["untested"]:
            lines.append("- %s：%s（下一步：%s）" % (u["ref"] or "面", u["reason"], u["next"]))
    else:
        lines.append("- 当前规划候选均已收口；不代表目标无漏洞")
    lines += ["", "## 三、建议下一步", ""]
    for n in summary["next_steps"]:
        lines.append("- %s" % n)
    lines += ["", "三态计数：confirmed=%d ruled_out=%d open_proof_gap=%d" % (
        summary["counts"]["confirmed"], summary["counts"]["ruled_out"],
        summary["counts"]["open_proof_gap"]),
        "覆盖比例：endpoints=%.2f params=%.2f" % (
            summary["coverage_ratio"]["endpoints"], summary["coverage_ratio"]["params"]),
        "", "> 本摘要不声称已穷尽测试，也不声称目标无漏洞；未测面与不确定性已列出。", ""]
    return "\n".join(lines)


def write(target, summary):
    target = Path(target)
    (target / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (target / "summary.md").write_text(render_md(summary), encoding="utf-8")
    return target / "summary.json", target / "summary.md"


def main():
    import argparse
    ap = argparse.ArgumentParser(description="生成自动摘要 summary.json/md")
    ap.add_argument("--target", required=True)
    ap.add_argument("--stop-reason", default="")
    args = ap.parse_args()
    s = build(args.target, args.stop_reason)
    write(args.target, s)
    print(json.dumps(s, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())