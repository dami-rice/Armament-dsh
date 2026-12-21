#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""report.py —— 从 state.db 生成报告（只读状态，不改 findings）。

默认按 target.json 的 reporting 字段选插件；`--format` 可覆盖。
`--observations-only` 只输出基线观察与 C 段，不产生 A/B 结论。
真实目标（lab=false）且有 baseline 时，默认走观察模式（v2.9 0.6）。
"""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import ledger  # noqa: E402
import reporting  # noqa: E402
import runtime_env  # noqa: E402
import state  # noqa: E402
import audit as audit_mod  # noqa: E402
import redact as redact_mod  # noqa: E402


def _rounds_path(target):
    return Path(target) / "ops" / "report-rounds.jsonl"


def _since_ts(target, since):
    """'3' 取第 3 轮报告的时间；否则按 ISO 时间/日期原样使用。"""
    s = str(since or "").strip()
    if not s:
        return ""
    if s.isdigit():
        p = _rounds_path(target)
        rows = []
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                try:
                    rows.append(json.loads(line))
                except Exception:
                    continue
        n = int(s)
        for r in rows:
            if int(r.get("round") or 0) == n:
                return str(r.get("ts") or "")
        raise ValueError("找不到第 %d 轮报告记录（%s）" % (n, p))
    return s


def _finding_ts(f):
    for k in ("updated_at", "created_at", "first_seen", "ts", "confirmed_at"):
        v = str(f.get(k) or "")
        if v:
            return v
    return ""


def _record_round(target):
    p = _rounds_path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
    n = len(rows) + 1
    row = {"round": n, "ts": __import__("datetime").datetime.now().isoformat(
        timespec="seconds")}
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return row


def main():
    ap = argparse.ArgumentParser(description="从 state.db 生成报告")
    ap.add_argument("--target", default=os.environ.get("APF_TARGET") or "",
                    help="target 目录或共享库项目 slug（默认 APF_TARGET）")
    ap.add_argument("--project", default=os.environ.get("APF_PROJECT") or "",
                    help="共享项目库项目 slug（默认 APF_PROJECT）")
    ap.add_argument("--format", default=None,
                    help="generic-json / generic-markdown / edusrc")
    ap.add_argument("--out", default=None)
    ap.add_argument("--observations-only", action="store_true")
    ap.add_argument("--full", action="store_true",
                    help="完整报告（generic-full）：证据强约束+去重")
    ap.add_argument("--from-campaign", action="store_true", help="兼容：仍从 state.db 取数")
    ap.add_argument("--allow-draft", action="store_true",
                    help="审计 FAIL/WARN 仍导出草稿（不能当最终报告）")
    ap.add_argument("--allow-final", action="store_true",
                    help="审计 PASS_WITH_WARNINGS 时仍允许出正式版（FAIL 仍拒绝）")
    ap.add_argument("--with-residual", dest="with_residual", action="store_true",
                    help="v8.1.1 P6：can_close 未通过时仍生成带残项报告（首屏列 RESIDUAL BLOCKERS）")
    ap.add_argument("--since", default="",
                    help="P2-12：只输出该轮次/时间之后的增量；轮次读 ops/report-rounds.jsonl")
    args = ap.parse_args()
    raw_target = str(args.target or "").strip()
    raw_project = str(getattr(args, "project", "") or "").strip()
    if not raw_target and not raw_project:
        ap.error("必须给 --target 或 --project <共享库项目 slug>")
    args.target = str(runtime_env.resolve_target_arg(
        target=raw_target or None, project=raw_project or None))

    target = Path(args.target)
    rel = state._rel_target(target)
    # v7.9.2 WP8 / v7.9.3：报告前先过 audit；FAIL 与 WARN 默认都不出正式版。
    audit_result = None
    draft = False
    if (target / "mission.json").exists():
        try:
            _audit_path, audit_result = audit_mod.audit(str(target))
            verdict = (audit_result.get("summary") or {}).get("verdict") or ""
            if verdict == "FAIL":
                if not args.allow_draft:
                    print(json.dumps({
                        "schema": "report-refused/v1", "ok": False,
                        "code": "AUDIT_FAIL",
                        "reason": "审计 FAIL；先修复预算/scope/证据链，或显式 --allow-draft 导出草稿",
                        "audit": audit_result.get("summary")},
                        ensure_ascii=False, indent=2))
                    return 3
                draft = True
            elif verdict == "PASS_WITH_WARNINGS":
                if args.allow_final:
                    pass
                elif args.allow_draft:
                    draft = True
                else:
                    print(json.dumps({
                        "schema": "report-refused/v1", "ok": False,
                        "code": "AUDIT_WARNINGS",
                        "reason": ("审计 PASS_WITH_WARNINGS；默认只允许草稿。"
                                   "确认可接受后加 --allow-final，或 --allow-draft 导出草稿"),
                        "audit": audit_result.get("summary")},
                        ensure_ascii=False, indent=2))
                    return 3
        except Exception as exc:
            if not args.allow_draft:
                print(json.dumps({"schema": "report-refused/v1", "ok": False,
                                  "code": "AUDIT_ERROR", "error": str(exc)},
                                 ensure_ascii=False, indent=2))
                return 3
            draft = True
    data = reporting.collect(target)
    # P2-12：增量报告。按 finding 时间过滤；没有时间字段的保守保留并标注。
    since_ts = _since_ts(target, args.since)
    incremental = {}
    if since_ts:
        kept, dropped, undated = [], 0, 0
        for f in data.get("findings") or []:
            ts = _finding_ts(f)
            if not ts:
                undated += 1
                kept.append(f)
            elif ts >= since_ts:
                kept.append(f)
            else:
                dropped += 1
        data["findings"] = kept
        incremental = {"since": since_ts, "kept": len(kept),
                       "dropped": dropped, "undated_kept": undated,
                       "round": int(args.since) if str(args.since).isdigit() else 0}
    data["incremental"] = incremental
    data["target"] = rel
    data["facts"] = audit_mod.report_facts(target)
    # v8.1.1 P6：交付口径统一。can_close 未通过就不许出正式报告；
    # --with-residual 只能出"带残项"版，且首屏必须列 RESIDUAL BLOCKERS。
    import delivery
    gate = delivery.gate(str(target))
    residual_block = ""
    if not gate.get("deliverable"):
        if not args.with_residual:
            print(json.dumps({
                "schema": "report-refused/v1", "ok": False,
                "code": "DELIVERY_BLOCKED",
                "reason": "can_close 未通过（%d 个硬阻塞）；先收口，或加 --with-residual 出带残项报告"
                          % int(gate.get("blocker_count") or 0),
                "blockers": delivery.top_blockers(gate, 5),
            }, ensure_ascii=False, indent=2))
            return 3
        residual_block = delivery.residual_block(gate)
    fmt = args.format or (data["manifest"].get("reporting") or "generic-json")
    if args.full and not args.format:
        fmt = "generic-full"
    observations_only = bool(args.observations_only)
    # v5.3：真目标默认也出完整结构；没有 findings 时才退化为观察模式。
    if (not observations_only and not data["manifest"].get("lab")
            and data["baseline"] and not data["findings"]):
        observations_only = True
    reporter = reporting.get_reporter(fmt)
    text = reporter.render(data, observations_only=observations_only)
    # v7.9.3：草稿与 solo 必须在正文第一屏可见，不能只藏在 JSON summary。
    mode = str((data.get("facts") or {}).get("orchestration_mode") or "")
    header = []
    if draft:
        header.append("> DRAFT：审计未通过最终版门禁；本报告只能作为草稿，不能作为交付结论。")
    if mode == "host":
        header.append("> ORCHESTRATION=HOST：宿主 agent 负责编排，平台子代理执行；不是 sidecar 单进程。")
    elif mode == "solo":
        header.append("> ORCHESTRATION=SOLO：本任务没有 sidecar 子代理进程，结论由单进程产生。")
    is_json = reporter.extension == ".json"
    if is_json:
        # v8.1.2：JSON 报告不能前缀 Markdown（会把 report.json 写坏）。
        # 草稿/残项/编排模式改为结构化字段，正文保持可解析。
        doc = json.loads(text)
        doc["draft"] = bool(draft)
        doc["orchestration_mode"] = mode
        if incremental:
            doc["incremental"] = incremental
        doc["delivery"] = {
            "deliverable": bool(gate.get("deliverable")),
            "residual_blockers": 0 if gate.get("deliverable")
            else int(gate.get("blocker_count") or 0),
            "blockers": [] if gate.get("deliverable") else delivery.top_blockers(gate, 5),
        }
        text = json.dumps(doc, ensure_ascii=False, indent=2)
        text, redactions = redact_mod.redact(text)
    else:
        if residual_block:
            text = residual_block + "\n" + text
        if header:
            text = "\n".join(header) + "\n\n" + text
        if incremental:
            text += ("\n\n---\n\n## 增量（自 %s 起）\n\n"
                     "- 保留 %d 条，过滤 %d 条旧记录，%d 条无时间戳保守保留。\n"
                     % (incremental["since"], incremental["kept"],
                        incremental["dropped"], incremental["undated_kept"]))
        # v7.9.2 WP8：报告正文统一脱敏；原始值留在 evidence/raw。
        text, redactions = redact_mod.redact(text)
        if redactions:
            text = text + ("\n\n---\n\n> 脱敏：报告已自动遮蔽 %d 处凭据/数据库标识；"
                           "原始值仅保存在受控 evidence 目录。\n" % len(redactions))
    out = Path(args.out) if args.out else target / ("report" + reporter.extension)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    summary = {
        "ok": True, "target": rel, "format": reporter.name,
        "observations_only": observations_only, "out": str(out),
        "draft": bool(draft), "unverified": False, "full": bool(args.full),
        "bytes": len(text.encode("utf-8")),
        "deliverable": bool(gate.get("deliverable")),
        "residual_blockers": 0 if gate.get("deliverable") else int(gate.get("blocker_count") or 0),
        "findings": len(data["findings"]),
        "traffic": max(int(data.get("traffic_rows") or 0), len(ledger.read(target))),
        "facts": data.get("facts") or {},
        "redactions": len(redactions),
        "incremental": incremental,
        "audit_verdict": ((audit_result or {}).get("summary") or {}).get("verdict") or "",
    }
    try:
        summary["round"] = _record_round(target)
    except Exception:
        pass
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    runtime_env.maybe_redirect(__file__)
    sys.exit(main())
