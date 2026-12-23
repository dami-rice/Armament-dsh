# -*- coding: utf-8 -*-
"""lifecycle.py —— P1-15：finding 生命周期与复测。

状态机（只允许前进；失败可显式 reopen）：
  open -> confirmed -> reported -> fixed -> retested
复测不是“再打一次看 200”，而是重放 finding 记录里的断言（状态码/marker），
并把 before/after 都写进 finding-lifecycle.jsonl。
"""
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import graph  # noqa: E402
import runtime_http  # noqa: E402

STATES = ("open", "confirmed", "reported", "fixed", "retested")
FLOW = {"": {"open"}, "open": {"confirmed", "open"},
        "confirmed": {"reported", "confirmed", "open"},
        "reported": {"fixed", "reported", "open"},
        "fixed": {"retested", "fixed", "open"},
        "retested": {"retested"}}


def _path(target):
    return Path(target) / "finding-lifecycle.jsonl"


def _events(target, finding_id=""):
    rows = []
    p = _path(target)
    if not p.exists():
        return rows
    for line in p.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except Exception:
            continue
        if finding_id and str(row.get("finding_id")) != str(finding_id):
            continue
        rows.append(row)
    return rows


def current(target, finding_id):
    ev = _events(target, finding_id)
    return str(ev[-1].get("to") or "") if ev else ""


def _append(target, finding_id, frm, to, by, evidence=None, note="", **extra):
    row = {"schema": "finding-lifecycle/v1", "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
           "finding_id": str(finding_id), "from": frm, "to": to,
           "by": str(by or ""), "evidence": [str(x) for x in (evidence or [])],
           "note": str(note or "")}
    row.update(extra)
    p = _path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return row


def transition(target, finding_id, to, by="", evidence=None, note="", force=False):
    node = graph.resolve_finding(target, finding_id)
    fid = str((node.get("payload") or {}).get("finding_id")
              or (node.get("payload") or {}).get("find_id") or node.get("id"))
    to = str(to or "").strip().lower()
    if to not in STATES:
        raise ValueError("生命周期状态只能是 %s" % "/".join(STATES))
    frm = current(target, fid)
    if not frm:
        # 图里已 confirmed 的旧 finding 自动补 open->confirmed，不要求人工补历史。
        if node.get("state") == "confirmed":
            _append(target, fid, "", "open", by or "migration", note="backfill")
            _append(target, fid, "open", "confirmed", by or "migration",
                    note="backfill from graph")
            frm = "confirmed"
        else:
            frm = "open"
    if to not in FLOW.get(frm, set()) and not force:
        raise ValueError("非法生命周期跃迁 %s -> %s（允许 %s）"
                         % (frm, to, ",".join(sorted(FLOW.get(frm, set())))))
    if to == "confirmed" and node.get("state") != "confirmed" and not force:
        raise ValueError("finding 尚未被 Verifier confirm，不能置 confirmed")
    return _append(target, fid, frm, to, by, evidence, note, forced=bool(force))


def status(target, finding_id):
    node = graph.resolve_finding(target, finding_id)
    fid = str((node.get("payload") or {}).get("finding_id")
              or (node.get("payload") or {}).get("find_id") or node.get("id"))
    rows = _events(target, fid)
    return {"schema": "finding-lifecycle-status/v1", "ok": True,
            "finding_id": fid, "graph_state": node.get("state"),
            "lifecycle": current(target, fid) or "open",
            "history": rows}


def retest(target, finding_id, by="Verifier", url="", marker="", expect_status=200,
           note=""):
    node = graph.resolve_finding(target, finding_id)
    payload = node.get("payload") or {}
    fid = str(payload.get("finding_id") or payload.get("find_id") or node.get("id"))
    url = str(url or payload.get("url") or payload.get("endpoint") or "")
    if not url:
        raise ValueError("retest 需要 finding 记录里的 url 或显式 --url")
    assertion = payload.get("assertion") or {}
    marker = str(marker or assertion.get("marker") or payload.get("marker") or "")
    expect_status = int(assertion.get("expect_status") or expect_status or 200)
    rec = runtime_http.do_request(target, url, method="GET", note="finding-retest:%s" % fid,
                                  role=by, agent=by, expect_status=expect_status,
                                  rec_class="finding-retest")
    body = ""
    rel = str(rec.get("resp") or "")
    if rel:
        try:
            raw = (Path(target) / rel).read_bytes()
            cut = raw.find(b"\r\n\r\n")
            if cut < 0:
                cut = raw.find(b"\n\n")
            body = raw[cut + 4:].decode("utf-8", "ignore") if cut >= 0 else ""
        except Exception:
            body = ""
    passed = bool(rec.get("ok") and rec.get("status") == expect_status
                  and (not marker or marker in body))
    frm = current(target, fid) or "open"
    if frm in ("open", "confirmed", "reported"):
        # 复测即“认为已修”，允许从 early state 自动补 fixed，但事件仍留痕。
        frm = "fixed"
        _append(target, fid, current(target, fid) or "open", "fixed", by,
                note="retest implies fixed")
    row = _append(target, fid, frm, "retested" if passed else frm, by,
                  [rec.get("evidence") or rec.get("resp") or ""],
                  note or "retest replay", passed=passed,
                  expected_status=expect_status, actual_status=rec.get("status"),
                  marker=marker, marker_hit=bool(marker and marker in body))
    return {"schema": "finding-retest/v1", "ok": True, "passed": passed,
            "finding_id": fid, "lifecycle": "retested" if passed else frm,
            "expected_status": expect_status, "actual_status": rec.get("status"),
            "marker_hit": bool(marker and marker in body),
            "evidence": row.get("evidence"), "probe": rec}


def mark_reported(target, ids, by="Leader", note=""):
    out = []
    for fid in ids:
        try:
            out.append(transition(target, fid, "reported", by=by, note=note))
        except Exception as exc:
            out.append({"finding_id": fid, "error": str(exc)})
    return {"schema": "finding-reported/v1", "ok": True, "items": out}