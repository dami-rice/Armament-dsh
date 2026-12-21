#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""reporting/generic.py —— 平台无关的 JSON / Markdown 报告。

v5.2 增：generic-summary（自动摘要）/ generic-full（完整报告，证据强约束 + 去重）。
"""
import json
from pathlib import Path

from .base import Reporter, coverage, split


def _finding_view(f):
    try:
        ev = json.loads(f.get("evidence_json") or "[]")
    except Exception:
        ev = []
    try:
        gate = json.loads(f.get("gate_json") or "null")
    except Exception:
        gate = None
    return {
        "id": f.get("id"),
        "title": f.get("title"),
        "status": f.get("status"),
        "conclusion": f.get("conclusion") or "",
        "category": f.get("category"),
        "severity": f.get("severity_final") or f.get("severity"),
        "severity_auto": f.get("severity_auto") or "",
        "severity_final": f.get("severity_final") or f.get("severity") or "",
        "reportable": bool(f.get("reportable")),
        "missing_segments": f.get("missing_segments") or [],
        "reportable_reasons": f.get("reportable_reasons") or [],
        "note": f.get("note") or "",
        "evidence": ev if isinstance(ev, list) else [ev],
        "gate": gate or f.get("gate"),
    }


def _note(f):
    try:
        return json.loads(f.get("note") or "{}")
    except Exception:
        return {}


def _ev_list(f):
    try:
        ev = json.loads(f.get("evidence_json") or "[]")
    except Exception:
        ev = []
    return ev if isinstance(ev, list) else [ev]


def _has_evidence(f, target_path):
    ev = _ev_list(f)
    if not ev:
        return False
    root = Path(target_path or ".")
    return all((root / e).exists() for e in ev if e)


def _dedupe_rows(rows):
    """同 test_class+endpoint+param+root_cause 合并；证据并集，保留最高等级。"""
    import findings as F
    seen, out = {}, []
    for r in rows:
        note = _note(r)
        cls = r.get("category") or note.get("test_class") or ""
        rc = note.get("cwe") or F.CWE_MAP.get(cls, "") or cls
        key = (cls, note.get("endpoint_id") or "", note.get("param_id") or "", rc)
        if key in seen:
            cur = seen[key]
            merged = sorted(set(_ev_list(cur)) | set(_ev_list(r)))
            cur["evidence_json"] = json.dumps(merged, ensure_ascii=False)
            if F.SEV_ORDER.get(r.get("severity"), 0) > F.SEV_ORDER.get(cur.get("severity"), 0):
                cur["severity"] = r.get("severity")
        else:
            seen[key] = dict(r)
            out.append(seen[key])
    return out


def _auto_summary(data):
    p = Path(data.get("_target_path") or ".") / "summary.json"
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def build_payload(data, observations_only=False, full=False):
    confirmed, ruled_out, gaps = split(data)
    no_ev_confirmed = []
    if full and not observations_only:
        confirmed = _dedupe_rows(confirmed)
        tp = data.get("_target_path")
        no_ev_confirmed = [f for f in confirmed if not _has_evidence(f, tp)]
        confirmed = [f for f in confirmed if _has_evidence(f, tp)]
    cov = coverage(data)
    payload = {
        "schema": "report/generic-json/v1",
        "target": data["target"],
        "name": (data["manifest"].get("name") or ""),
        "lab": bool(data["manifest"].get("lab")),
        "generated": data["generated"],
        "mode": "observations-only" if observations_only else "full",
        "summary": {
            "confirmed": 0 if observations_only else len(confirmed),
            "ruled_out": 0 if observations_only else len(ruled_out),
            "open_proof_gap": len(gaps) + len(no_ev_confirmed),
            "reportable": 0 if observations_only else
            len([f for f in confirmed if f.get("reportable")]),
            "traffic_rows": data["traffic_rows"],
        },
        "A_confirmed": [] if observations_only else [_finding_view(f) for f in confirmed],
        "B_ruled_out": [] if observations_only else [_finding_view(f) for f in ruled_out],
        "C_open": [_finding_view(f) for f in gaps] +
                  [_finding_view(f) for f in no_ev_confirmed],
        "C_open_nodes": cov["open_nodes"],
        "observations": data["baseline"],
        "coverage": cov,
        "disclaimer": ("本报告只陈述 state.db 中已落库的事实；可达不等于可利用，"
                       "未收口的面一律列在 C 段，不作为结论。"),
    }
    if full:
        payload["auto_summary"] = _auto_summary(data)
        payload["evidence_policy"] = "无证据的 confirmed 一律降级到 C_open，不进 A 段"
    return payload


def _md(payload):
    lines = ["# 渗透测试报告 — %s" % (payload.get("name") or payload["target"]), ""]
    lines.append("- 生成时间：%s" % payload["generated"])
    lines.append("- 模式：%s" % payload["mode"])
    lines.append("- 目标：%s" % payload["target"])
    lines.append("- 授权：%s" % ("lab（本地靶场）" if payload["lab"] else "外部授权目标"))
    s = payload["summary"]
    lines += ["", "## 摘要", "",
              "| confirmed | ruled_out | open_proof_gap | reportable | traffic |",
              "|---|---|---|---|---|",
              "| %d | %d | %d | %d | %d |" % (
                  s["confirmed"], s["ruled_out"], s["open_proof_gap"],
                  s["reportable"], s["traffic_rows"])]

    lines += ["", "## A. 已确认（confirmed）", ""]
    if not payload["A_confirmed"]:
        lines.append("无。没有 confirmed finding 时，本报告不产生任何『可利用』结论。")
    for f in payload["A_confirmed"]:
        lines.append("### %s — %s" % (f["id"], f["title"]))
        lines.append("- 结论：%s；分类：%s；等级：%s（auto=%s）；可上报：%s"
                     % (f.get("conclusion") or "-", f["category"] or "-",
                        f.get("severity_final") or f.get("severity") or "-",
                        f.get("severity_auto") or "-",
                        "是" if f["reportable"] else "否（未过 gate）"))
        if not f.get("reportable") and f.get("missing_segments"):
            lines.append("- 缺哪一段：%s（reportable=0）" % ", ".join(f["missing_segments"]))
        if not f.get("reportable") and f.get("reportable_reasons"):
            lines.append("- 不可报原因：%s" % "；".join(f["reportable_reasons"]))
        lines.append("- 证据：%s" % ", ".join("`%s`" % e for e in f["evidence"]))
        if f["note"]:
            lines.append("- 说明：%s" % f["note"])
        _b = f.get("boundary") if isinstance(f.get("boundary"), dict) else {}
        try:
            if not _b and f.get("boundary_json"):
                _b = json.loads(f.get("boundary_json") or "{}")
        except Exception:
            _b = {}
        if _b:
            if _b.get("partial_confirm"):
                lines.append("- **部分确认（partial_confirm=true）**：本 finding 仅确认列明范围，未列明部分不得视为已确认")
            if _b.get("boundary"):
                lines.append("- 边界说明：%s" % _b.get("boundary"))
            if _b.get("confirmed_scope"):
                lines.append("- 已确认范围：%s" % _b.get("confirmed_scope"))
            if _b.get("unconfirmed_scope"):
                lines.append("- 未确认/未复现范围：%s" % _b.get("unconfirmed_scope"))
            if _b.get("split_from"):
                lines.append("- 拆分来源：%s" % _b.get("split_from"))
        if f["gate"]:
            lines.append("- gate：%s" % json.dumps(f["gate"], ensure_ascii=False))
        lines.append("")

    lines += ["## B. 已排除（ruled_out）", ""]
    if not payload["B_ruled_out"]:
        lines.append("无。")
    for f in payload["B_ruled_out"]:
        lines.append("- **%s** %s — %s" % (f["id"], f["title"], f["note"] or "无控制点说明"))
    lines.append("")

    lines += ["## C. 未收口（open_proof_gap / 观察）", ""]
    if not payload["C_open"]:
        lines.append("无。")
    for f in payload["C_open"]:
        lines.append("- **%s** %s（%s）" % (f["id"], f["title"], f["status"]))
    for n in payload.get("C_open_nodes") or []:
        lines.append("- 未收口节点：`%s`（三态之一：open_proof_gap）" % n)
    for o in payload["observations"]:
        lines.append("- 基线观察：%s %s -> %s，verdict=%s"
                     % (o.get("method"), o.get("url"), o.get("status"), o.get("verdict")))
    lines.append("")

    cov = payload["coverage"]
    lines += ["## D. 覆盖账本", "",
              "测过的面（%d 行流量）：" % cov["traffic_rows"], ""]
    for t in cov["tested_surfaces"]:
        lines.append("- `%s` × %d" % (t["surface"], t["count"]))
    lines += ["", "仍未收口的节点：", ""]
    if not cov["open_nodes"]:
        lines.append("无。")
    for n in cov["open_nodes"]:
        lines.append("- `%s`" % n)
    lines += ["", "> " + payload["disclaimer"]]
    return "\n".join(lines) + "\n"


class JsonReporter(Reporter):
    name = "generic-json"
    extension = ".json"

    def render(self, data, observations_only=False):
        return json.dumps(build_payload(data, observations_only), ensure_ascii=False, indent=2)


class MarkdownReporter(Reporter):
    name = "generic-markdown"
    extension = ".md"

    def render(self, data, observations_only=False):
        return _md(build_payload(data, observations_only))


class FullReporter(Reporter):
    """完整报告：证据强约束（无证据 confirmed 降 C 段）+ 同根因去重。"""
    name = "generic-full"
    extension = ".md"

    def render(self, data, observations_only=False):
        return _md(build_payload(data, observations_only, full=True))


class SummaryReporter(Reporter):
    """自动摘要：三段式 + 三态计数 + 覆盖比例；不写绝对结论。"""
    name = "generic-summary"
    extension = ".md"

    def render(self, data, observations_only=False):
        s = _auto_summary(data)
        confirmed, ruled_out, gaps = split(data)
        lines = ["# 自动摘要 — %s" % (data["manifest"].get("name") or data["target"]), ""]
        if s:
            lines.append("停止原因：%s" % (s.get("stop_reason") or "（运行中）"))
            lines += ["", "## 一、测过什么", ""]
            for t in s.get("tested") or []:
                lines.append("- %s %s → %s" % (t.get("test_class"), t.get("endpoint_id"),
                                               t.get("verdict") or t.get("status")))
            if not s.get("tested"):
                lines.append("- （尚无收口测试）")
            lines += ["", "## 二、没测什么 + 为什么", ""]
            for u in s.get("untested") or []:
                lines.append("- %s：%s（下一步：%s）" % (u.get("ref") or "面",
                                                       u.get("reason"), u.get("next")))
            if not s.get("untested"):
                lines.append("- 当前候选均已收口；不代表目标无漏洞")
            lines += ["", "## 三、建议下一步", ""]
            for n in s.get("next_steps") or []:
                lines.append("- %s" % n)
            c = s.get("counts") or {}
            lines += ["", "三态计数：confirmed=%s ruled_out=%s open_proof_gap=%s" % (
                c.get("confirmed", 0), c.get("ruled_out", 0), c.get("open_proof_gap", 0))]
            cr = s.get("coverage_ratio") or {}
            lines.append("覆盖比例：endpoints=%s params=%s" % (
                cr.get("endpoints", 0), cr.get("params", 0)))
        else:
            lines += ["（尚无 summary.json；先跑 summary.py 生成）", "",
                      "confirmed=%d ruled_out=%d open_proof_gap=%d" % (
                          len(confirmed), len(ruled_out), len(gaps))]
        lines += ["", "> 本摘要不声称已穷尽测试，也不声称目标无漏洞。", ""]
        return "\n".join(lines)


REPORTERS = {"generic-json": JsonReporter, "generic-markdown": MarkdownReporter,
             "markdown": MarkdownReporter, "json": JsonReporter,
             "generic-full": FullReporter, "generic-summary": SummaryReporter}
