# -*- coding: utf-8 -*-
"""M9 + 补充约束：三闸检查（只读判定）与 Leader 签署分离。

门禁退出态固定落盘到 target/gates.json；blocking 条目带 code/match/detail。
JSON/字段/枚举/矩阵缺失等 hygiene 类问题不可 ack 放行；SESSION_GAP 只能
reason_code=precondition_unmet，预算不足只能 accepted_residual + 无新增面证据。
"""
import json
import re
from pathlib import Path

from . import inventory, paths, queue, roles

GATES = "gates.json"
REQUIRED_SESSION_GROUPS = ("admin", "merchant")
VALID_REASONS = ("precondition_unmet", "accepted_residual", "filtered",
                 "probe_blocked", "out_of_scope", "duplicate")
NON_ACK_PATTERN = re.compile(
    r"(FORMAT|SCHEMA|FIELD|MATRIX|INVENTORY|QUEUE_GAP|THREAT|REPORT|BYPASS|"
    r"ROLE|BUDGET_FORMAT|EMPTY|MISSING|INVALID|PRECONDITION)", re.I)
# 可 ack 的 code 必须显式列白名单；卫生类（STATIC_PARAM_UNCOVERED /
# FILTER_PROBE_UNSTRUCTURED / CONFIRMED_WITHOUT_REPORT）不在这里，保持“必须修”。
ACKABLE_CODES = {
    "SESSION_GAP", "PAGE_HTML_MISSING", "JS_NOT_READ",
    "BROWSER_ACCESS_MISSING", "BUSINESS_CHAIN_UNDOCUMENTED",
    "BUDGET_UNDERUSE",
}
HYGIENE_CODES = {
    "STATIC_PARAM_UNCOVERED", "FILTER_PROBE_UNSTRUCTURED",
    "CONFIRMED_WITHOUT_REPORT", "PERMISSION_MATRIX_MISSING",
    "BREADTH_FIELD_INVALID", "MINING_MATRIX_MISSING",
    "MINING_MATRIX_INCOMPLETE", "MINING_QUEUE_GAP",
}
GATE_NAMES = ("breadth", "mining", "convergence")
# 前置门禁链：后一闸必须读取前一闸的真实退出态，未清零即不可流转
GATE_ORDER = {"breadth": (), "mining": ("breadth",), "convergence": ("breadth", "mining")}


def _preconditions(target, gate, data):
    """下一阶段门禁强制校验前置：前置 status != pass 直接报硬错误，且不可 ack。"""
    raw = []
    for prev in GATE_ORDER.get(gate, ()):
        prev_res = (data.get("gates") or {}).get(prev) or {}
        if str(prev_res.get("status") or "") != "pass":
            raw.append(_block(
                "PRECONDITION_GATE",
                "前置门禁 %s 未清零（blocking=%s）" % (prev, prev_res.get("blocking_count", "未检查")),
                match="gate:%s" % prev))
    return raw


def _gates_path(target):
    return paths.target_dir(target) / GATES


def _load(target):
    p = _gates_path(target)
    data = paths.read_json(p, {}) or {}
    data.setdefault("schema", "gates/v1")
    data.setdefault("gates", {})
    data.setdefault("acks", {})
    data.setdefault("close", {})
    return data


def _save(target, data):
    data["updated_at"] = paths.now_iso()
    paths.write_json(_gates_path(target), data)
    return data


def _block(code, detail, match="", **extra):
    row = {"code": str(code), "detail": str(detail), "match": str(match)}
    row.update(extra)
    return row


def _is_ackable(code):
    return str(code) in ACKABLE_CODES


def _apply_acks(raw, acks):
    used = []
    left = []
    for b in raw:
        matched = None
        for ack in acks:
            if ack.get("match") == b.get("match") and ack.get("code") == b.get("code"):
                matched = ack
                break
        if matched:
            used.append({"blocking": b, "ack": matched})
        else:
            left.append(b)
    return left, used


def _sessions(target):
    """兼容 dict/list 两种 sessions.json；返回 {slot: row}。

    P4：auth_context 现在写 auth/session.json（键 host#slot）；这里同时读，
    避免“会话已注入、门禁仍说缺槽位”的分裂。
    """
    p = paths.target_dir(target) / "auth" / "sessions.json"
    data = paths.read_json(p, {}) or {}
    rows = {}
    if isinstance(data, list):
        for row in data:
            if isinstance(row, dict):
                rows[str(row.get("slot") or row.get("name") or "")] = row
    elif isinstance(data, dict):
        for key in ("sessions", "slots"):
            if isinstance(data.get(key), list):
                for row in data[key]:
                    if isinstance(row, dict):
                        rows[str(row.get("slot") or row.get("name") or "")] = row
        for key, row in data.items():
            if isinstance(row, dict) and key not in ("sessions", "slots"):
                rows[str(row.get("slot") or key)] = row
    p2 = paths.target_dir(target) / "auth" / "session.json"
    data2 = paths.read_json(p2, {}) or {}
    if isinstance(data2, dict):
        for key, row in (data2.get("sessions") or {}).items():
            if not isinstance(row, dict):
                continue
            slot = str(row.get("slot") or (str(key).split("#", 1)[1] if "#" in str(key) else key))
            r = dict(row)
            r.setdefault("slot", slot)
            r.setdefault("session_valid", str(row.get("status") or "").lower()
                         in ("verified", "valid", "ok", "active"))
            rows[slot] = r
    return rows


def _slot_valid(row):
    if not isinstance(row, dict):
        return False
    for key in ("session_valid", "valid"):
        if key in row:
            value = row.get(key)
            if isinstance(value, str):
                return value.strip().lower() in ("1", "true", "yes", "valid", "ok")
            return bool(value)
    return str(row.get("status") or "").lower() in ("valid", "ok", "active")


def _session_blocking(target):
    rows = _sessions(target)
    out = []
    for group in REQUIRED_SESSION_GROUPS:
        matches = [k for k in rows if k.lower().startswith(group)]
        if not matches:
            out.append(_block("SESSION_GAP", "缺少 %s 会话槽位" % group, match=group,
                              reason_code="precondition_unmet"))
            continue
        if not any(_slot_valid(rows[k]) for k in matches):
            out.append(_block("SESSION_GAP", "%s 会话 session_valid=false" % group,
                              match=group, reason_code="precondition_unmet"))
    return out


def _permission_ids(target):
    root = paths.target_dir(target)
    ids = set()
    d = root / "evidence" / "permission"
    if d.is_dir():
        for p in d.glob("*.json"):
            data = paths.read_json(p, {}) or {}
            if data.get("url_id") or p.stem:
                ids.add(str(data.get("url_id") or p.stem))
    matrix = root / "evidence" / "permission-matrix.json"
    data = paths.read_json(matrix, {}) or {}
    for row in (data.get("entries") if isinstance(data, dict) else data) or []:
        if isinstance(row, dict) and row.get("url_id"):
            ids.add(str(row["url_id"]))
    return ids


def _browser_access(target):
    data = paths.read_json(paths.target_dir(target) / "inventory" / "browser-access.json", {}) or {}
    return data if isinstance(data, dict) else {}


def _path_exists(target, value):
    p = Path(str(value or ""))
    if not p.is_absolute():
        p = paths.target_dir(target) / p
    return p.exists()


def _html_coverage(target, entries):
    access = _browser_access(target)
    raw = []
    for e in entries:
        if str(e.get("category")) != "page":
            continue
        uid = str(e.get("url_id") or "")
        row = access.get(str(e.get("url"))) or {}
        direct = paths.target_dir(target) / "evidence" / "pages-html" / ("%s.html" % uid)
        html_path = row.get("html_path") or (str(direct) if direct.exists() else "")
        parsed = bool(row.get("parsed")) or direct.exists()
        if not html_path or not parsed or not _path_exists(target, html_path):
            raw.append(_block("PAGE_HTML_MISSING", "page 缺少浏览器 HTML/parsed=true",
                              match=uid or str(e.get("url"))))
    return raw


def _js_coverage(target, entries):
    access = _browser_access(target)
    raw = []
    for e in entries:
        if str(e.get("category")) != "js":
            continue
        row = access.get(str(e.get("url"))) or {}
        if row.get("js_read") or (row.get("download_status") == "ok" and row.get("fully_read") is True):
            continue
        raw.append(_block("JS_NOT_READ", "JS 未下载/未读完", match=str(e.get("url_id") or e.get("url"))))
    return raw


def _static_param_coverage(target, entries):
    root = paths.target_dir(target)
    data = paths.read_json(root / "url-static-params.json", {}) or {}
    if not data:
        return []
    rows = []
    if isinstance(data, dict):
        if isinstance(data.get("entries"), list):
            rows = data["entries"]
        else:
            for url, values in data.items():
                if isinstance(values, dict):
                    for name in values.get("params") or values.get("names") or []:
                        rows.append({"url": url, "param": name, "risk": values.get("risk") or "high"})
                elif isinstance(values, list):
                    for name in values:
                        rows.append({"url": url, "param": name, "risk": "high"})
    elif isinstance(data, list):
        rows = data
    params_by_url = {}
    for e in entries:
        params_by_url[str(e.get("url"))] = set(str(x) for x in e.get("param_names") or [])
    raw = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        risk = str(row.get("risk") or row.get("severity") or "high").lower()
        if risk not in ("high", "critical", "高"):
            continue
        url = str(row.get("url") or "")
        name = str(row.get("param") or row.get("name") or "")
        if url and name and name not in params_by_url.get(url, set()):
            raw.append(_block("STATIC_PARAM_UNCOVERED", "高风险静态参数未进 inventory: %s" % name,
                              match=url))
    return raw


def _browser_access_gap(target, entries):
    access = _browser_access(target)
    raw = []
    for e in entries:
        if str(e.get("category")) != "page":
            continue
        url = str(e.get("url"))
        row = access.get(url) or {}
        uid = str(e.get("url_id") or "")
        req_log = paths.target_dir(target) / "inventory" / "proxy-logs" / "requests" / ("%s.log" % uid)
        text = req_log.read_text(encoding="utf-8", errors="replace").lower() if req_log.exists() else ""
        ua_hit = bool(re.search(r"mozilla|chrome|safari|sec-fetch", text))
        bib_hit = (str(row.get("browser_via") or "") in ("bib", "chrome")
                   and bool(row.get("html_sha"))
                   and _path_exists(target, row.get("screenshot") or ""))
        if not ua_hit and not bib_hit:
            raw.append(_block("BROWSER_ACCESS_MISSING", "page 无浏览器 UA/等效 bib 证据",
                              match=uid or url, reason_code="precondition_unmet"))
    return raw


def _chain_undocumented(target):
    for p in (paths.target_dir(target) / "chains.json",
              paths.target_dir(target) / "evidence" / "chains.json"):
        data = paths.read_json(p, {}) or {}
        rows = data.get("chains") if isinstance(data, dict) else data
        if not rows:
            continue
        raw = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            cid = str(row.get("id") or "chain")
            status = row.get("walkthrough_status")
            if not status:
                # P5 runner 把实际状态写 evidence/chain-{id}.json；允许它回填，
                # 不必要求用户手改 chains.json。
                ev = paths.read_json(paths.target_dir(target) / "evidence" /
                                     ("chain-%s.json" % cid), {}) or {}
                status = (ev.get("walkthrough_status") if isinstance(ev, dict) else "")
            if not status:
                raw.append(_block("BUSINESS_CHAIN_UNDOCUMENTED", "业务链未记录 walkthrough_status",
                                  match=cid))
        return raw
    return []


def _eval_breadth(target):
    raw = []
    inv = inventory.load(target)
    entries = [e for e in inv.get("entries") or []]
    if not entries:
        raw.append(_block("INVENTORY_EMPTY", "url-inventory 无条目", match="inventory"))
    for e in entries:
        missing = [k for k in ("url_id", "url", "category", "methods", "param_names", "in_scope")
                   if k not in e or e.get(k) in (None, "")]
        if missing:
            raw.append(_block("BREADTH_FIELD_INVALID", "字段缺失: %s" % ",".join(missing),
                              match=str(e.get("url_id") or e.get("url") or "entry")))
    raw.extend(_session_blocking(target))
    permission_ids = _permission_ids(target)
    for e in entries:
        if str(e.get("category")) not in ("page", "api"):
            continue
        if str(e.get("url_id")) not in permission_ids:
            raw.append(_block("PERMISSION_MATRIX_MISSING",
                              "page/api 缺少权限矩阵记录", match=str(e.get("url_id"))))
    raw.extend(_html_coverage(target, entries))
    raw.extend(_js_coverage(target, entries))
    raw.extend(_static_param_coverage(target, entries))
    raw.extend(_browser_access_gap(target, entries))
    raw.extend(_chain_undocumented(target))
    return raw


def _matrix_rows(path):
    data = paths.read_json(path, {}) or {}
    if isinstance(data, list):
        return data
    for key in ("entries", "parameters", "params", "matrix", "rows"):
        if isinstance(data.get(key), list):
            return data[key]
    return []


def _eval_mining(target):
    raw = []
    q = queue.load(target)
    batches = q.get("batches") or []
    if not batches:
        raw.append(_block("MINING_QUEUE_GAP", "intent 队列为空", match="queue"))
    represented = set()
    for b in batches:
        for u in b.get("url_ids") or []:
            represented.add(str(u))
    for e in inventory.entries(target):
        if str(e.get("category")) not in ("page", "api") or not e.get("in_scope", True):
            continue
        if str(e.get("url_id")) not in represented:
            raw.append(_block("MINING_QUEUE_GAP", "URL 未进入 intent 队列",
                              match=str(e.get("url_id"))))
    for e in inventory.entries(target):
        if str(e.get("category")) not in ("page", "api") or int(e.get("param_count") or 0) == 0:
            continue
        uid = str(e.get("url_id"))
        p = paths.target_dir(target) / "vuln-matrix" / (uid + ".json")
        if not p.exists():
            raw.append(_block("MINING_MATRIX_MISSING", "参数 URL 缺少漏洞矩阵",
                              match=uid))
            continue
        rows = _matrix_rows(p)
        params = set(str(x) for x in e.get("param_names") or [])
        seen = set()
        valid = {"pending", "filtered", "confirmed", "ruled_out", "accepted_residual",
                 "open_proof_gap", "probe_blocked"}
        for row in rows:
            if not isinstance(row, dict):
                raw.append(_block("MINING_MATRIX_INCOMPLETE", "矩阵行不是对象", match=uid))
                continue
            if not row.get("url_id") or not row.get("param") or not row.get("status"):
                raw.append(_block("MINING_MATRIX_INCOMPLETE", "矩阵行缺 url_id/param/status",
                                  match=uid))
                continue
            if str(row.get("url_id")) != uid:
                raw.append(_block("MINING_MATRIX_INCOMPLETE", "矩阵 url_id 不一致", match=uid))
            if str(row.get("param")) not in params:
                raw.append(_block("MINING_MATRIX_INCOMPLETE", "矩阵 param 不在 inventory",
                                  match=uid))
            if str(row.get("status")) not in valid:
                raw.append(_block("MINING_MATRIX_INCOMPLETE", "矩阵 status 非法",
                                  match=uid))
            if str(row.get("status")) == "filtered" and (not row.get("evidence") or not row.get("tests")):
                raw.append(_block("FILTER_PROBE_UNSTRUCTURED",
                                  "filtered 行必须有 evidence 与 tests", match=uid))
            seen.add(str(row.get("param")))
        for param in params - seen:
            raw.append(_block("MINING_MATRIX_INCOMPLETE", "参数未覆盖: %s" % param,
                              match=uid))
    return raw


def _eval_convergence(target):
    raw = []
    root = paths.target_dir(target)
    for row in paths.read_jsonl(root / "threats.jsonl"):
        status = str(row.get("verification_status") or row.get("status") or "").lower()
        if status in ("pending", "open", "unverified", ""):
            raw.append(_block("THREAT_PENDING", "威胁线索未验证",
                              match=str(row.get("id") or row.get("url") or "threat")))
        if status in ("confirmed", "verified") and not row.get("verification_report_id"):
            raw.append(_block("CONFIRMED_WITHOUT_REPORT", "confirmed 威胁缺少 verification_report_id",
                              match=str(row.get("id") or row.get("url") or "threat")))
    bypass = paths.read_json(root / "bypass-list.json", {}) or {}
    for b in bypass.get("batches") or []:
        if str(b.get("status")) not in ("done", "accepted_residual"):
            raw.append(_block("BYPASS_PENDING", "绕过批次未收口",
                              match=str(b.get("id") or "bypass")))
    reports = paths.read_json(root / "vuln-reports.json", {}) or {}
    rows = reports.get("entries") if isinstance(reports, dict) else reports
    for row in rows or []:
        if isinstance(row, dict) and str(row.get("status") or "").lower() == "pending_review":
            raw.append(_block("REPORT_PENDING", "报告待复核",
                              match=str(row.get("id") or row.get("finding_id") or "report")))
    return raw


def _eval(target, gate):
    if gate == "breadth":
        return _eval_breadth(target)
    if gate == "mining":
        return _eval_mining(target)
    if gate == "convergence":
        return _eval_convergence(target)
    raise ValueError("未知门禁: %s" % gate)


def check(target, gate="breadth", actor="Body"):
    """任何角色可跑；只读判定并落盘真实退出态。"""
    data = _load(target)
    raw = _preconditions(target, gate, data) + _eval(target, gate)
    acks = [a for a in (data.get("acks", {}).get(gate) or [])
            if a.get("reason_code") in VALID_REASONS and a.get("note")]
    effective, used = _apply_acks(raw, acks)
    result = {
        "schema": "gate-result/v1", "gate": gate, "actor": str(actor),
        "checked_at": paths.now_iso(),
        "status": "pass" if not effective else "blocked",
        "blocking_count": len(effective),
        "raw_blocking_count": len(raw),
        "blocking": effective,
        "acknowledged": used,
    }
    data["gates"][gate] = result
    _save(target, data)
    return result


def ack(target, gate, code, match="", reason_code="precondition_unmet", note="", actor="Body"):
    if reason_code not in VALID_REASONS:
        raise ValueError("reason_code 必须是 %s" % (VALID_REASONS,))
    if code == "SESSION_GAP" and reason_code != "precondition_unmet":
        raise ValueError("SESSION_GAP 只允许 reason_code=precondition_unmet")
    if code == "BUDGET_UNDERUSE" and reason_code != "accepted_residual":
        raise ValueError("BUDGET_UNDERUSE 只允许 reason_code=accepted_residual")
    if code == "BUDGET_UNDERUSE" and ("无新增面" not in note and "exhausted" not in note.lower()):
        raise ValueError("BUDGET_UNDERUSE 的 note 必须写明「已无新增面」证据")
    if not note:
        raise ValueError("ack 必须写 note")
    if not _is_ackable(code):
        raise ValueError("hygiene 类门禁不可 ack: %s" % code)
    data = _load(target)
    row = {"schema": "gate-ack/v1", "gate": gate, "code": code, "match": match,
           "reason_code": reason_code, "note": note, "actor": str(actor),
           "created_at": paths.now_iso()}
    data["acks"].setdefault(gate, []).append(row)
    _save(target, data)
    return row


def status(target):
    data = _load(target)
    return {"gates": data.get("gates") or {}, "close": data.get("close") or {},
            "acks": data.get("acks") or {}}


def _verifier_coverage(target):
    root = paths.target_dir(target)
    confirmed = []
    for row in paths.read_jsonl(root / "graph.jsonl"):
        if str(row.get("kind")) != "finding":
            continue
        state = str(row.get("state") or "").lower()
        payload = row.get("payload") or {}
        status = str(payload.get("status") or "").lower()
        if state not in ("confirmed", "open") and status not in ("confirmed", "open"):
            continue
        confirmed.append(row)
    if not confirmed:
        return {"confirmed": 0, "verified": 0, "unverified": 0, "ok": True}
    verified = 0
    for row in confirmed:
        payload = row.get("payload") or {}
        v = payload.get("verification") or {}
        if isinstance(v, dict) and str(v.get("result") or "").lower() in ("confirm", "confirmed", "verified"):
            verified += 1
        elif str(payload.get("verification_status") or "").lower() in ("confirmed", "verified"):
            verified += 1
    return {"confirmed": len(confirmed), "verified": verified,
            "unverified": len(confirmed) - verified, "ok": verified == len(confirmed)}


def _budget_block(target):
    root = paths.target_dir(target)
    mission = paths.read_json(root / "mission.json", {}) or {}
    limit = int(mission.get("budget_limit") or mission.get("max_probes") or 0)
    used = len(paths.read_jsonl(root / "probe-ledger.jsonl"))
    pending = queue.unfinished_count(target)
    if limit and pending and used / float(limit) < 0.60:
        return _block("BUDGET_UNDERUSE", "probes_used/max_probes=%.2f<0.60 且队列非空" % (used / float(limit)),
                      match="budget")
    return None


def sign(target, actor="Leader"):
    """仅 Leader；先重跑三闸，再查 role health / verifier 覆盖 / 预算。"""
    if not str(actor).strip().lower().startswith("leader"):
        raise PermissionError("close sign 仅 Leader 可执行")
    for gate in GATE_NAMES:
        check(target, gate, actor=actor)
    data = _load(target)
    blockers = []
    for gate in GATE_NAMES:
        res = data["gates"].get(gate) or {}
        for b in res.get("blocking") or []:
            blockers.append({"gate": gate, "code": b.get("code"), "match": b.get("match"),
                             "detail": b.get("detail")})
    h = roles.health(target)
    if not h.get("ok"):
        blockers.append({"gate": "close", "code": "ROLE_HEALTH_GAP",
                         "match": "roles", "detail": str(h)})
    cov = _verifier_coverage(target)
    if not cov.get("ok"):
        blockers.append({"gate": "close", "code": "VERIFIER_GAP", "match": "findings",
                         "detail": "confirmed 未全部 verify: %s" % cov})
    bud = _budget_block(target)
    if bud:
        # 预算逃生口：accepted_residual + 明确「无新增面」证据。
        acks = data.get("acks", {}).get("close") or []
        escape = any(a.get("code") == "BUDGET_UNDERUSE" and a.get("reason_code") == "accepted_residual"
                     and ("无新增面" in str(a.get("note")) or "exhausted" in str(a.get("note")).lower())
                     for a in acks)
        if not escape:
            blockers.append({"gate": "close", "code": bud["code"], "match": bud["match"],
                             "detail": bud["detail"]})
    close = {"schema": "close-sign/v1", "actor": str(actor), "signed": not blockers,
             "signed_at": paths.now_iso() if not blockers else "",
             "blocking_count": len(blockers), "blockers": blockers}
    data["close"] = close
    _save(target, data)
    return close


def main():
    import argparse
    ap = argparse.ArgumentParser(description="gates (proto)")
    ap.add_argument("--target", required=True)
    ap.add_argument("cmd", choices=["check", "status", "ack", "sign"])
    ap.add_argument("--gate", default="breadth", choices=GATE_NAMES + ("close",))
    ap.add_argument("--actor", default="Body")
    ap.add_argument("--code", default="")
    ap.add_argument("--match", default="")
    ap.add_argument("--reason-code", default="precondition_unmet")
    ap.add_argument("--note", default="")
    args = ap.parse_args()
    if args.cmd == "check":
        out = check(args.target, args.gate, actor=args.actor)
    elif args.cmd == "status":
        out = status(args.target)
    elif args.cmd == "ack":
        out = ack(args.target, args.gate, args.code, match=args.match,
                  reason_code=args.reason_code, note=args.note, actor=args.actor)
    else:
        out = sign(args.target, actor=args.actor)
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
