#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""delivery.py —— v8.1.1 P6：交付口径的唯一裁决。

问题（v8.1.0 实测）：can_close 已经算出 close=false / hard_blockers=9，但组织层
仍然交了"四门跑完"的摘要 —— 因为报告生成、宿主收尾、外部脚本各走各的路，
没有任何一处强制读 can_close。

本模块只做一件事：把 body_api.can_close 的结果翻译成"能不能交付"。
report.py / host next / 外部脚本统一调 gate()，不再各自解释。
"""
import body_api


def _audit_unproxied_evidence(target):
    """v8.4.2 P0-05：核对 evidence 中出现的 URL 是否有旁路 flows 记录。

    flows.jsonl 不存在时视为未启用旁路采集（skipped），不误报；
    存在 flows 但证据中的 URL 从未经过代理出现 → 标注为未捕获/不可复算。
    """
    import json as _json
    import re
    from pathlib import Path
    root = Path(str(target))
    flows_p = root / "inventory" / "proxy-logs" / "flows.jsonl"
    if not flows_p.is_file():
        return {"checked": False, "reason": "flows.jsonl 不存在（旁路采集未启动）",
                "unproxied": [], "unproxied_count": 0}
    seen = set()
    try:
        with flows_p.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    row = _json.loads(line)
                except Exception:
                    continue
                u = ""
                if isinstance(row, dict):
                    u = str(row.get("url") or "")
                    if not u and isinstance(row.get("request"), dict):
                        u = str(row["request"].get("url") or "")
                if u:
                    seen.add(u.split("#", 1)[0].split("?", 1)[0])
    except Exception as exc:
        return {"checked": False, "reason": "读取 flows.jsonl 失败：%s" % exc,
                "unproxied": [], "unproxied_count": 0}
    pat = re.compile(r"https?://[^\s\"'<>\]\)]+")
    missing = {}
    ev_dir = root / "evidence"
    if ev_dir.is_dir():
        for fp in ev_dir.rglob("*.json"):
            try:
                txt = fp.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            for raw in pat.findall(txt):
                u = raw.rstrip(".,;，。；)】]}")
                norm = u.split("#", 1)[0].split("?", 1)[0]
                if norm and norm not in seen:
                    missing.setdefault(norm, str(fp.relative_to(root)))
    rows = [{"url": u, "evidence_file": f} for u, f in sorted(missing.items())[:100]]
    return {"checked": True, "flows_urls": len(seen),
            "unproxied": rows, "unproxied_count": len(missing),
            "note": "未在 flows.jsonl 出现的证据 URL 标记为未捕获/不可复算，不得作为验收证据"}


def gate(target):
    """返回 {"deliverable": bool, "blockers": [...], "residual": [...]}。

    deliverable=False 时禁止生成正式报告；带 --with-residual 只能出"带残项"版，
    且首屏必须列 RESIDUAL BLOCKERS。
    """
    try:
        cc = body_api.can_close(target)
    except Exception as exc:
        return {"schema": "delivery-gate/v1", "deliverable": False,
                "code": "CAN_CLOSE_ERROR", "error": "%s: %s" % (type(exc).__name__, exc),
                "blockers": [], "residual": [str(exc)],
                "boundary_notes": [], "partial_confirm_count": 0,
                "residue": {}, "residue_ok": True,
                "unproxied_evidence": [], "unproxied_evidence_count": 0,
                "evidence_capture_checked": False}
    blockers = [dict(b) for b in (cc.get("hard_blockers") or [])]
    # v8.4.2 P2-01：收尾口径——部分确认/边界说明与残留核对一并交付披露。
    boundary_notes = []
    try:
        import json as _json
        import state as _state
        _conn = _state.connect(target)
        try:
            for row in _conn.execute("SELECT id,title,status,boundary_json FROM findings WHERE status IN ('confirmed','open_proof_gap')").fetchall():
                try:
                    _b = _json.loads(row["boundary_json"] or "{}")
                except Exception:
                    _b = {}
                if isinstance(_b, dict) and _b:
                    boundary_notes.append({"id": row["id"], "title": row["title"],
                                           "status": row["status"],
                                           "partial_confirm": bool(_b.get("partial_confirm")),
                                           "boundary": _b.get("boundary") or "",
                                           "confirmed_scope": _b.get("confirmed_scope") or "",
                                           "unconfirmed_scope": _b.get("unconfirmed_scope") or ""})
        finally:
            _conn.close()
    except Exception:
        boundary_notes = []
    residue = {}
    try:
        import fixture as _fixture
        residue = _fixture.residue(target)
    except Exception as exc:
        residue = {"ok": False, "error": str(exc)}
    try:
        ev_audit = _audit_unproxied_evidence(target)
    except Exception as exc:
        ev_audit = {"checked": False, "reason": str(exc),
                    "unproxied": [], "unproxied_count": 0}
    return {"schema": "delivery-gate/v1",
            "deliverable": bool(cc.get("close")),
            "verdict": cc.get("verdict"),
            "close": bool(cc.get("close")),
            "blockers": blockers,
            "blocker_count": len(blockers),
            "residual": list(cc.get("hard_reasons") or []),
            "soft": list(cc.get("soft_reasons") or []),
            "reason": cc.get("reason") or "",
            "boundary_notes": boundary_notes,
            "partial_confirm_count": sum(1 for b in boundary_notes if b.get("partial_confirm")),
            "residue": residue,
            "residue_ok": bool(residue.get("ok", True)),
            "evidence_capture_checked": bool(ev_audit.get("checked")),
            "unproxied_evidence": ev_audit.get("unproxied") or [],
            "unproxied_evidence_count": int(ev_audit.get("unproxied_count") or 0),
            "unproxied_evidence_note": ev_audit.get("note") or ev_audit.get("reason") or "",
            "can_close": cc}


def top_blockers(gate_result, n=5):
    """给宿主/报告用的前 N 条阻塞与修复命令。"""
    out = []
    for b in (gate_result.get("blockers") or [])[:n]:
        out.append({"kind": b.get("kind"), "id": b.get("id"),
                    "reason": (b.get("reason") or "")[:300],
                    "next_command": b.get("next_command") or ""})
    return out


def residual_block(gate_result):
    """报告首屏的 RESIDUAL BLOCKERS 段落（Markdown）。"""
    n = int(gate_result.get("blocker_count") or 0)
    lines = ["## RESIDUAL BLOCKERS: %d" % n, ""]
    if not n:
        lines.append("（无硬残项）")
    for i, row in enumerate(gate_result.get("blockers") or [], 1):
        lines.append("%d. [%s] %s：%s" % (i, row.get("kind") or "-",
                                          row.get("id") or "-",
                                          (row.get("reason") or "").strip()))
        if row.get("next_command"):
            lines.append("   - 修复：`%s`" % row["next_command"])
    for r in gate_result.get("residual") or []:
        if not any(r[:20] in str(b.get("reason") or "") for b in
                   (gate_result.get("blockers") or [])):
            lines.append("- %s" % r)
    lines.append("")
    return "\n".join(lines)


def main():
    import argparse
    import json
    ap = argparse.ArgumentParser(description="交付门禁（只读）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--top", type=int, default=5)
    args = ap.parse_args()
    g = gate(args.target)
    print(json.dumps({**{k: g[k] for k in ("schema", "deliverable", "verdict",
                                           "blocker_count", "residual")},
                      "top": top_blockers(g, args.top)},
                     ensure_ascii=False, indent=2))
    return 0 if g["deliverable"] else 3


if __name__ == "__main__":
    raise SystemExit(main())