# -*- coding: utf-8 -*-
"""M13：从 gates.json + findings + phase + residual 自动生成 md/html。
禁止手写“通过”：状态只来自 gate 真实退出态。
"""
import html
import json
from pathlib import Path

from . import gates, mission_ext, paths, queue, roles

REPORT_DIR = "reports"


def _findings(target):
    rows = []
    for row in paths.read_jsonl(paths.target_dir(target) / "graph.jsonl"):
        if str(row.get("kind")) == "finding":
            payload = row.get("payload") or {}
            rows.append({"id": row.get("id") or payload.get("id"),
                         "state": row.get("state") or payload.get("status"),
                         "title": payload.get("title") or payload.get("name") or "",
                         "url": payload.get("url") or "",
                         "severity": payload.get("severity") or "",
                         "verification": payload.get("verification") or payload.get("verification_status")})
    return rows


def _residual(target, gate_status):
    items = []
    for gate, res in (gate_status.get("gates") or {}).items():
        for b in res.get("blocking") or []:
            items.append({"gate": gate, "code": b.get("code"), "match": b.get("match"),
                          "detail": b.get("detail")})
        for a in res.get("acknowledged") or []:
            b = a.get("blocking") or {}
            items.append({"gate": gate, "code": b.get("code"), "match": b.get("match"),
                          "detail": b.get("detail"), "reason_code": (a.get("ack") or {}).get("reason_code"),
                          "note": (a.get("ack") or {}).get("note")})
    h = roles.health(target)
    if not h.get("ok"):
        items.append({"gate": "close", "code": "ROLE_HEALTH_GAP", "match": "roles",
                      "detail": "缺角色面: %s" % h.get("missing_definitions")})
    bp = paths.read_json(paths.target_dir(target) / "bypass-list.json", {}) or {}
    for r in bp.get("residual") or []:
        items.append({"gate": "convergence", "code": "ACCEPTED_RESIDUAL",
                      "match": r.get("batch_id"), "reason_code": "accepted_residual",
                      "detail": r.get("note") or "绕过无突破"})
    for b in (gate_status.get("close") or {}).get("blockers") or []:
        items.append({"gate": b.get("gate") or "close", "code": b.get("code"),
                      "match": b.get("match"), "detail": b.get("detail")})
    return items


def _remediation(code):
    return {
        "SESSION_GAP": "补 admin/merchant 登录会话，或按 precondition_unmet 记录残余缺口并说明缺哪一面",
        "PERMISSION_MATRIX_MISSING": "对每个 page/api 跑权限矩阵（匿名/用户/admin/merchant），落 evidence/permission/{url_id}.json",
        "INVENTORY_EMPTY": "先跑代理录制/构建 url-inventory，不允许空清单进下一阶段",
        "BREADTH_FIELD_INVALID": "修 inventory 条目字段（url_id/url/category/methods/param_names/in_scope）",
        "MINING_QUEUE_GAP": "从 inventory 重建 intent 队列，确保每个 page/api URL 都有批次",
        "MINING_MATRIX_MISSING": "对参数 URL 建 vuln-matrix/{url_id}.json，逐参数落状态",
        "MINING_MATRIX_INCOMPLETE": "补齐矩阵行的 url_id/param/status 并覆盖全部参数",
        "THREAT_PENDING": "逐条验证威胁线索，写 verification_status=verified/ruled_out",
        "BYPASS_PENDING": "跑 bypass next/record；绕不过的写 filtered 证据或 accepted_residual",
        "REPORT_PENDING": "复核待审报告，落 confirmed/ruled_out",
        "ROLE_HEALTH_GAP": "role ensure 后重新 issue 租约，收口前必须 health ok",
        "VERIFIER_GAP": "对 confirmed finding 补 verify 记录",
        "BUDGET_UNDERUSE": "继续 mining 到预算≥60%，或 accepted_residual + 已无新增面证据",
    }.get(str(code), "按门禁 detail 修复")


def _gate_table(gate_status):
    lines = ["| 门禁 | 真实退出态 | blocking | raw_blocking | 检查时间 |",
             "|---|---|---|---|---|"]
    for gate in gates.GATE_NAMES:
        res = (gate_status.get("gates") or {}).get(gate) or {}
        lines.append("| %s | %s | %s | %s | %s |" % (
            gate, res.get("status") or "not_checked", res.get("blocking_count", "-"),
            res.get("raw_blocking_count", "-"), res.get("checked_at") or "-"))
    close = gate_status.get("close") or {}
    lines.append("| close | %s | %s | - | %s |" % (
        "signed" if close.get("signed") else "not_signed", close.get("blocking_count", "-"),
        close.get("signed_at") or "-"))
    return "\n".join(lines)


def _safe_json(value):
    return html.escape(json.dumps(value, ensure_ascii=False, indent=2))


def build(target):
    root = paths.target_dir(target)
    gs = gates.status(target)
    ms = mission_ext.resume(target)
    finds = _findings(target)
    resid = _residual(target, gs)
    gate_rows = [(gs.get("gates") or {}).get(g) or {} for g in gates.GATE_NAMES]
    checked = [g for g in gate_rows if g.get("status")]
    close = gs.get("close") or {}
    if close and not close.get("signed"):
        status = "BLOCKED"
    elif any(int(g.get("blocking_count") or 0) > 0 for g in gate_rows):
        status = "BLOCKED"
    elif len(checked) < len(gates.GATE_NAMES):
        status = "INCOMPLETE"
    elif resid:
        status = "PASS_WITH_RESIDUAL"
    else:
        status = "PASS"
    md = []
    md.append("# APF v8.1.0 报告")
    md.append("")
    md.append("- 生成时间：%s" % paths.now_iso())
    md.append("- phase：%s" % ms.get("phase"))
    md.append("- security_level：%s" % ms.get("security_level"))
    md.append("- 总体门禁退出态：**%s**（机器判定，非手写）" % status)
    md.append("")
    md.append("## 门禁真实退出态")
    md.append("")
    md.append(_gate_table(gs))
    md.append("")
    qs = queue.summary(target)
    md.append("## 任务状态")
    md.append("")
    md.append("- intent 批次：%s（pending %s / claimed %s / done %s）" % (
        qs.get("count"), qs.get("pending"), qs.get("claimed"), qs.get("done")))
    md.append("- claims：%s；record 三元组：%s" % (qs.get("claims"), qs.get("records")))
    md.append("")
    md.append("## 残余缺口 / 已接受残余")
    md.append("")
    if resid:
        md.append("| gate | code | match | 原因 | 说明 |")
        md.append("|---|---|---|---|---|")
        for r in resid:
            md.append("| %s | %s | %s | %s | %s |" % (
                r.get("gate"), r.get("code"), r.get("match"),
                r.get("reason_code") or "-", str(r.get("detail") or r.get("note") or "").replace("|", "\\|")))
    else:
        md.append("（无）")
    md.append("")
    md.append("## 发现")
    md.append("")
    if finds:
        md.append("| id | state | severity | url | title |")
        md.append("|---|---|---|---|---|")
        for f in finds:
            md.append("| %s | %s | %s | %s | %s |" % (
                f.get("id"), f.get("state"), f.get("severity"), f.get("url"), f.get("title")))
    else:
        md.append("（无 finding 记录）")
    md.append("")
    md.append("## 修复建议")
    md.append("")
    seen = set()
    for r in resid:
        code = r.get("code")
        if code in seen:
            continue
        seen.add(code)
        md.append("- **%s**：%s" % (code, _remediation(code)))
    if not seen:
        md.append("- 当前无 blocking；仍建议复核证据链与报告覆盖。")
    md.append("")
    md.append("## 附录：门禁原始退出态")
    md.append("")
    md.append("```json")
    md.append(json.dumps(gs, ensure_ascii=False, indent=2))
    md.append("```")
    text = "\n".join(md) + "\n"
    paths.ensure_dir(root / REPORT_DIR)
    (root / REPORT_DIR / "final-report.md").write_text(text, encoding="utf-8")
    body = "<pre>" + html.escape(text) + "</pre>"
    page = ("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
            "<title>APF v8.1.0 报告</title><style>body{font-family:system-ui,-apple-system,"
            "'Segoe UI',sans-serif;max-width:1100px;margin:32px auto;padding:0 20px;line-height:1.6}"
            "pre{white-space:pre-wrap;background:#f6f8fa;padding:18px;border-radius:8px;overflow:auto}"
            "</style></head><body>" + body + "</body></html>")
    (root / REPORT_DIR / "final-report.html").write_text(page, encoding="utf-8")
    return {"status": status, "gate_status": gs, "residual": resid,
            "md": str(root / REPORT_DIR / "final-report.md"),
            "html": str(root / REPORT_DIR / "final-report.html")}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="report (proto)")
    ap.add_argument("--target", required=True)
    ap.add_argument("cmd", nargs="?", default="build", choices=["build"])
    args = ap.parse_args()
    print(json.dumps(build(args.target), ensure_ascii=False))


if __name__ == "__main__":
    main()
