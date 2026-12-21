#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""reporting/edusrc.py —— EDUSRC 定级插件（可选，不是框架默认闸门）。

order：范围 → 红线（水洞）→ 三段证据 → PII 阶梯 → 定级。
gate.py 只是兼容入口；换平台时换这个插件，不改 core/frontier。

v8.3.3 R6（CL-1/CL-2/CL-3）：
  - reportable / severity_auto / severity_final / conclusion 统一由实时
    evaluate() 计算；state.export_views 与 reporting.collect 都调用它，
    存储与现算保持一致（不再出现 findings.json 与 gate 两套真相）。
  - conclusion ∈ vuln | ruled_out | inconclusive，与 status 正交。
  - severity_auto 永远有值；不可报时 severity_final 保留原值或回退 auto。
"""
import argparse
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import state  # noqa: E402
import target_paths  # noqa: E402

GRADE = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "暂不收录",
}
CATEGORY_GRADE = {
    "rce": "critical", "command_exec": "critical", "deserialization": "critical",
    "sqli": "high", "sql_injection": "high", "ssrf": "high", "auth_bypass": "high",
    "upload": "high", "arbitrary_file_write": "high", "idor": "high", "lfi": "high",
    "xxe": "high", "unauthorized_access": "high",
    "xss": "medium", "csrf": "medium", "open_redirect": "medium",
    "info_leak": "medium", "config": "medium", "weak_auth": "medium",
    "other": "low", "info": "info",
}
SEGMENTS = ("sink", "entry", "controllability")
WATERHOLE_DEFAULT = ("demo_page", "default_page", "phpinfo", "test_page")
SEV_ORDER = ["info", "low", "medium", "high", "critical"]


def _finding(target, finding_id):
    conn = state.connect(target)
    try:
        row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def _ev_list(f):
    ev = f.get("evidence")
    if ev is None:
        ev = f.get("evidence_json") or "[]"
    if isinstance(ev, str):
        try:
            ev = json.loads(ev)
        except Exception:
            ev = [ev] if ev.strip() else []
    if not isinstance(ev, list):
        ev = [ev] if ev else []
    return [str(x).strip() for x in ev if str(x).strip()]


def _evidence_ok(target, f):
    ev = _ev_list(f)
    if not ev:
        return False, ["evidence_json 为空：没有可复现快照"]
    missing = []
    escaped = []
    for item in ev:
        for rel in str(item or "").split(","):
            rel = rel.strip()
            if not rel:
                continue
            try:
                norm = target_paths.safe_rel(target, rel)
            except ValueError:
                escaped.append(str(rel))
                continue
            if not norm or not (Path(target) / norm).exists():
                missing.append(str(rel))
    if escaped:
        return False, ["证据路径越出 target 根目录：%s" % ", ".join(escaped)]
    if missing:
        return False, ["证据路径不存在：%s" % ", ".join(missing)]
    return True, []


def _gate_dict(f):
    gate = f.get("gate")
    if isinstance(gate, dict) and gate:
        return gate
    raw = f.get("gate_json")
    if isinstance(raw, dict):
        return raw
    try:
        gate = json.loads(raw or "{}")
    except Exception:
        gate = {}
    return gate if isinstance(gate, dict) else {}


def _segments(f):
    gate = _gate_dict(f)
    seg = gate.get("segments") or {}
    note = str(f.get("note") or "")
    out = {}
    for k in SEGMENTS:
        out[k] = str(seg.get(k) or "").strip()
        if not out[k]:
            m = re.search(r"(?i)%s\s*[:=]\s*([^;；,，\n]+)" % k, note)
            if m and m.group(1).strip():
                out[k] = "note:%s" % m.group(1).strip()
    return out


def _pii_level(f):
    gate = _gate_dict(f)
    if gate.get("pii_level"):
        return str(gate["pii_level"])
    note = str(f.get("note") or "")
    if "批量" in note or "bulk" in note.lower():
        return "bulk"
    if "pii" in note.lower():
        return "single"
    return "none"


def _bump(severity):
    i = SEV_ORDER.index(severity) if severity in SEV_ORDER else 1
    return SEV_ORDER[min(len(SEV_ORDER) - 1, i + 1)]


def conclusion_for(status, evidence_ok=True):
    """R6 CL-3：结论与生命周期 status 正交。"""
    st = str(status or "").strip().lower()
    if st == "ruled_out":
        return "ruled_out"
    if st == "confirmed":
        return "vuln" if evidence_ok else "inconclusive"
    return "inconclusive"


def evaluate(target, f, waterholes=None):
    """纯函数式实时判定（不写库、不导出）。"""
    f = dict(f or {})
    waterholes = list(waterholes or [])
    reasons = []
    status = str(f.get("status") or "")
    if status != "confirmed":
        reasons.append("status=%s：未 confirmed，不产生可报结论" % status)

    ok_ev, ev_reasons = _evidence_ok(target, f)
    reasons.extend(ev_reasons)

    seg = _segments(f)
    missing = [k for k in SEGMENTS if not seg.get(k)]
    if missing:
        reasons.append(
            "三段证据不齐：%s（缺段只能是 open_proof_gap，不能写可利用；"
            "用 body record --kind finding --id <id> --append-evidence sink=/entry=/controllability= 补齐）"
            % ", ".join(missing))

    category = str(f.get("category") or "other").lower()
    title_note = ("%s %s" % (f.get("title") or "", f.get("note") or "")).lower()
    hole = ""
    for w in waterholes + list(WATERHOLE_DEFAULT):
        if w and (w.lower() in category or w.lower() in title_note):
            hole = w
            break
    if hole:
        reasons.append("水洞判据命中：%s（不收录，先补真实影响" % hole)

    pii = _pii_level(f)
    severity_auto = CATEGORY_GRADE.get(category, "low")
    if pii == "bulk" and severity_auto in ("low", "medium", "high"):
        severity_auto = _bump(severity_auto)
        reasons.append("PII 阶梯：bulk 量级，等级上调一档")

    reportable = bool(status == "confirmed" and ok_ev and not missing and not hole)
    if not reportable and not reasons:
        reasons.append("不满足可报条件")
    # v8.4.2 P1-04：定级来源/差异审计。初报（Worker）、复核（Verifier）与自动规则
    # 各自留痕；Leader/Verifier 可显式锁定 severity_locked，锁定后自动规则不再覆盖。
    old_sev = str(f.get("severity") or "").strip()
    declared = str(f.get("severity_declared") or "").strip()
    if not declared:
        declared = old_sev or severity_auto
    reviewed = str(f.get("severity_reviewed") or "").strip()
    locked = bool(f.get("severity_locked"))
    if declared not in GRADE:
        declared = severity_auto
    if reviewed and reviewed not in GRADE:
        reviewed = ""
    if locked and old_sev in GRADE:
        severity_final = old_sev
        reason = "locked: 人工/Leader 已锁定定级=%s，自动规则(%s)不覆盖" % (old_sev, severity_auto)
    elif reportable:
        severity_final = severity_auto
        reason = "auto: reportable=true，按 CATEGORY_GRADE[%s]=%s%s 重算" % (
            category, CATEGORY_GRADE.get(category, "low"),
            " + PII bulk 上调一档" if (pii == "bulk" and CATEGORY_GRADE.get(category, "low") in ("low", "medium", "high")) else "")
    else:
        severity_final = old_sev or severity_auto
        reason = "keep: reportable=false，保留原 severity=%s（无原值回退 auto=%s）" % (old_sev or "-", severity_auto)
    if severity_final not in GRADE:
        severity_final = severity_auto
    diffs = []
    if declared and declared != severity_auto:
        diffs.append({"stage": "declared->auto", "from": declared, "to": severity_auto})
    if reviewed and reviewed != severity_final:
        diffs.append({"stage": "reviewed->final", "from": reviewed, "to": severity_final})
    if old_sev and old_sev != severity_final:
        diffs.append({"stage": "previous->final", "from": old_sev, "to": severity_final})
    try:
        _old_audit = json.loads(f.get("severity_audit_json") or "{}")
    except Exception:
        _old_audit = {}
    audit = {
        "declared": declared,
        "reviewed": reviewed or declared,
        "auto": severity_auto,
        "final": severity_final,
        "locked": locked,
        "changed": bool(declared != severity_final),
        "reason": reason,
        "rule_source": "reporting.edusrc.CATEGORY_GRADE+PII_LADDER",
        "differences": diffs,
        "computed_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    if isinstance(_old_audit, dict) and _old_audit.get("lock_history"):
        audit["lock_history"] = list(_old_audit.get("lock_history") or [])[-20:]
    conclusion = conclusion_for(status, ok_ev)
    grade = GRADE.get(severity_final, "暂不收录")
    if not reportable:
        grade = "暂不收录"
    missing_fix = ""
    if missing:
        missing_fix = ("python body.py --target %s --role Body record --kind finding "
                       "--id %s --append-evidence sink=<证据> --append-evidence entry=<证据> "
                       "--append-evidence controllability=<证据>"
                       % (target, f.get("id") or "<finding_id>"))
    return {
        "ok": True,
        "finding_id": str(f.get("id") or ""),
        "status": status,
        "conclusion": conclusion,
        "reportable": reportable,
        "severity": severity_final,
        "severity_auto": severity_auto,
        "severity_final": severity_final,
        "severity_declared": declared,
        "severity_reviewed": reviewed or declared,
        "severity_locked": locked,
        "severity_reason": reason,
        "severity_diff": diffs,
        "severity_audit": audit,
        "grade": grade,
        "category": category,
        "pii_level": pii,
        "segments": seg,
        "missing_segments": missing,
        "missing_fix": missing_fix,
        "reasons": reasons,
        "waterholes": waterholes,
        "target": str(target),
    }


def enrich_findings(target, rows, waterholes=None):
    """把实时判定字段合并进 findings 行（供 state.export 与 reporting.collect 共用）。"""
    out = []
    for row in rows or []:
        f = dict(row or {})
        res = evaluate(target, f, waterholes=waterholes)
        f["reportable"] = bool(res["reportable"])
        f["severity_auto"] = res["severity_auto"]
        f["severity_final"] = res["severity_final"]
        f["severity"] = res["severity_final"]
        f["severity_declared"] = res.get("severity_declared") or ""
        f["severity_reviewed"] = res.get("severity_reviewed") or ""
        f["severity_locked"] = bool(res.get("severity_locked"))
        f["severity_reason"] = res.get("severity_reason") or ""
        f["severity_diff"] = list(res.get("severity_diff") or [])
        f["severity_audit"] = res.get("severity_audit") or {}
        f["conclusion"] = res["conclusion"]
        f["grade"] = res["grade"]
        f["missing_segments"] = list(res["missing_segments"])
        f["reportable_reasons"] = list(res["reasons"])
        f["missing_fix"] = res["missing_fix"]
        f["gate"] = res
        f["gate_json"] = json.dumps(res, ensure_ascii=False)
        out.append(f)
    return out


def gate(target, finding_id, waterholes=None, write_state=True):
    waterholes = list(waterholes or [])
    f = _finding(target, finding_id)
    if not f:
        return {"ok": False, "error": "finding 不存在：%s" % finding_id,
                "finding_id": finding_id, "reportable": False}
    result = evaluate(target, f, waterholes=waterholes)
    if write_state:
        conn = state.connect(target)
        try:
            conn.execute(
                "UPDATE findings SET severity=?, severity_auto=?, severity_final=?, "
                "severity_declared=?, severity_reviewed=?, severity_locked=?, "
                "severity_audit_json=?, conclusion=?, reportable=?, gate_json=?, "
                "missing_segments_json=?, updated_at=? WHERE id=?",
                (result["severity_final"], result["severity_auto"],
                 result["severity_final"],
                 result.get("severity_declared") or "",
                 result.get("severity_reviewed") or "",
                 1 if result.get("severity_locked") else 0,
                 json.dumps(result.get("severity_audit") or {}, ensure_ascii=False),
                 result["conclusion"],
                 1 if result["reportable"] else 0,
                 json.dumps(result, ensure_ascii=False),
                 json.dumps(result["missing_segments"], ensure_ascii=False),
                 state.now(), finding_id))
            conn.commit()
        finally:
            conn.close()
        state.export(target)
        result["state_written"] = True
    else:
        result["state_written"] = False
    return result


def set_severity_lock(target, finding_id, severity="", locked=True, by="Leader"):
    """v8.4.2 P1-04：显式锁定/解锁定级，并写审计。"""
    f = _finding(target, finding_id)
    if not f:
        return {"ok": False, "error": "finding 不存在：%s" % finding_id}
    sev = str(severity or "").strip().lower()
    if locked and sev and sev not in GRADE:
        return {"ok": False, "error": "非法 severity: %r" % severity,
                "allowed": list(GRADE.keys())}
    conn = state.connect(target)
    try:
        cur = conn.execute("SELECT severity_final, severity, severity_audit_json FROM findings WHERE id=?",
                           (finding_id,)).fetchone()
        base = sev or str((cur["severity_final"] if cur else "") or (cur["severity"] if cur else "") or "")
        old = {}
        try:
            old = json.loads((cur["severity_audit_json"] if cur else "") or "{}")
        except Exception:
            old = {}
        ts = time.strftime("%Y-%m-%dT%H:%M:%S")
        hist = list(old.get("lock_history") or [])
        hist.append({"at": ts, "by": str(by or ""), "locked": bool(locked), "severity": base})
        old["lock_history"] = hist[-20:]
        old["locked"] = bool(locked)
        old["locked_by"] = str(by or "") if locked else ""
        conn.execute(
            "UPDATE findings SET severity=?, severity_final=?, severity_locked=?, "
            "severity_audit_json=?, updated_at=? WHERE id=?",
            (base, base, 1 if locked else 0, json.dumps(old, ensure_ascii=False),
             state.now(), finding_id))
        conn.commit()
    finally:
        conn.close()
    res = gate(target, finding_id)
    res["lock_set"] = {"locked": bool(locked), "severity": base, "by": str(by or "")}
    return res


def main():
    ap = argparse.ArgumentParser(description="EDUSRC 定级闸门（默认只计算，--no-state-write 不写库）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--finding-id", required=True)
    ap.add_argument("--waterhole", action="append", default=[])
    ap.add_argument("--no-state-write", action="store_true")
    ap.add_argument("--lock-severity", default="", choices=["", "critical", "high", "medium", "low", "info"],
                    help="显式锁定定级（自动规则不再覆盖）")
    ap.add_argument("--unlock", action="store_true", help="解除定级锁定")
    ap.add_argument("--by", default="Leader")
    ap.add_argument("--json", action="store_true", help="兼容；输出始终为 JSON")
    args = ap.parse_args()
    if args.unlock or args.lock_severity:
        res = set_severity_lock(args.target, args.finding_id,
                                severity=args.lock_severity,
                                locked=not args.unlock, by=args.by)
    else:
        res = gate(args.target, args.finding_id, args.waterhole,
                   write_state=not args.no_state_write)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


class EdusrcReporter:
    """平台口径的 Markdown 视图：只加一段定级说明，不改 A/B/C 事实分段。"""
    name = "edusrc"
    extension = ".md"

    def render(self, data, observations_only=False):
        from .generic import MarkdownReporter
        body = MarkdownReporter().render(data, observations_only)
        head = [
            "> EDUSRC 口径：等级 = 严重 / 高危 / 中危 / 低危 / 暂不收录；",
            "> 只对 `gate.py` 判为 reportable 的 confirmed finding 定级；",
            "> 水洞、默认页、未补三段证据的面不进 A 段。",
            "",
        ]
        return "\n".join(head) + body


if __name__ == "__main__":
    sys.exit(main())