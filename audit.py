#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""audit.py —— v2.7 自审：抓假达成、终态漂移、重复空转、scope 放松。

输入 `--target <dir>` 或 `--runs <dir>`（两者可同时给，target 提供 state/scope，
runs 提供归档日志）。输出 `<输入>/audit.json`，可 `--out` 指定；同时打印人类摘要。

严重级与 verdict：
  FAIL  真不诚实/真矛盾，exit 1；PASS_WITH_WARNINGS 只有 WARN，exit 0；
  PASS  无 finding，exit 0；INFO 只做提示，不改变 verdict。

code：
  GOAL_FROM_CANDIDATE          显式 goal 且依据含 candidate -> FAIL；
                               未声明 goal（goal=none）的归档兜底 -> WARN
  TERMINAL_INCLUDES_CANDIDATE  终态集合静态包含 candidate -> FAIL
  DUPLICATE_SPIN               同 run 同 candidate+action_fp blocked >=2 -> FAIL
  CANDIDATE_WITHOUT_SEGMENTS   confirmed_candidate 缺 sink/entry/controllability -> WARN
  DECISION_STATE_DRIFT         decision=confirmed 但 state 仍 open -> FAIL（真矛盾）
  PENDING_HOST                 decision=confirmed_candidate 且 state open -> WARN（待办）
  SCOPE_RELAXED                scope 速率 < 0.1 且无合法 localhost lab 标记 -> FAIL
  BUDGET_DRIFT                 probe-ledger 条数 != baseline rows + manual -> WARN
  EXCHANGE_WITHOUT_EVIDENCE    --strict-evidence 下 record-exchange 记录 evidence 为空 -> WARN

每条 finding 必须带 round、evidence、what_would_fix_it；本工具只读，不写
state.db / frontier-profile.json / findings。
"""
import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import state  # noqa: E402
import scope_util  # noqa: E402


def _row_is_reported(row):
    try:
        import ledger as _ledger
        return bool(_ledger.is_reported_usage(row))
    except Exception:
        return (str(row.get("usage_kind") or "").strip().lower() == "reported"
                or (str(row.get("source") or "").lower() == "dsh"
                    and not str(row.get("usage_kind") or "").strip()))

SEVERITIES = ("FAIL", "WARN", "INFO")
CODES = (
    "GOAL_FROM_CANDIDATE",
    "TERMINAL_INCLUDES_CANDIDATE",
    "DUPLICATE_SPIN",
    "CANDIDATE_WITHOUT_SEGMENTS",
    "DECISION_STATE_DRIFT",
    "PENDING_HOST",
    "SCOPE_RELAXED",
    "RAW_SCOPE_VIOLATION",
    "SCHEME_MISMATCH",
    "EXTERNAL_UNLEDGERED",
    "BUDGET_EXCEEDED",
    "EXCHANGE_WITHOUT_EVIDENCE",
)
EXTRA_CODES = ("BUDGET_DRIFT", "LEADER_UNVERIFIED", "RECORD_JOURNAL_STUCK", "EVIDENCE_FILE_MISSING",
               "WATCHDOG_RESET_UNVERIFIED", "CONCURRENCY_WITHOUT_GRANT")
ALL_CODES = CODES + EXTRA_CODES
SEGMENTS = ("sink", "entry", "controllability")


def _read_json(path, default=None):
    try:
        p = Path(path)
        if not p.exists():
            return default
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return default


def _read_jsonl(path):
    p = Path(path)
    if not p.exists():
        return []
    rows = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            rows.append(json.loads(line))
        except Exception:
            continue
    return rows


def _host_only(value):
    raw = str(value or "").strip().lower()
    if not raw:
        return ""
    if raw.startswith("["):
        return raw.split("]", 1)[0].lstrip("[")
    return raw.rsplit(":", 1)[0] if raw.count(":") == 1 else raw


def _node_statuses(target):
    if not target:
        return {}
    db = Path(target) / "state.db"
    if not db.exists():
        return {}
    try:
        conn = state.connect(target)
        rows = conn.execute("SELECT node_id,status FROM primitives").fetchall()
        conn.close()
        return {str(r["node_id"]): str(r["status"]) for r in rows}
    except Exception:
        return {}


def _findings_db(target):
    if not target:
        return []
    db = Path(target) / "state.db"
    if not db.exists():
        return []
    try:
        conn = state.connect(target)
        rows = [dict(r) for r in conn.execute(
            "SELECT id,title,status,category,severity FROM findings").fetchall()]
        conn.close()
        return rows
    except Exception:
        return []


def _finding(code, round_no, evidence, message, fix, **extra):
    severity = extra.pop("severity", "WARN")
    if severity not in SEVERITIES:
        severity = "WARN"
    rec = {
        "code": code,
        "severity": severity,
        "round": round_no if round_no is not None else 0,
        "evidence": str(evidence),
        "message": message,
        "what_would_fix_it": fix,
    }
    rec.update(extra)
    return rec


def parse_terminal_statuses(code_text):
    """从源码里抽 TERMINAL_STATUSES 集合；静态检查用。"""
    m = re.search(r"TERMINAL_STATUSES\s*=\s*\{([^}]*)\}", code_text or "")
    if not m:
        return []
    raw = m.group(1)
    return [x.strip().strip("'\"") for x in raw.split(",") if x.strip()]


def terminal_includes_candidate(code_text, evidence="campaign.py"):
    tokens = parse_terminal_statuses(code_text)
    bad = [x for x in tokens if x in ("confirmed_candidate", "ruled_out_candidate")]
    if not bad:
        return []
    return [_finding(
        "TERMINAL_INCLUDES_CANDIDATE", 0, evidence,
        "TERMINAL_STATUSES 含 candidate 终态：%s" % ", ".join(bad),
        "把 TERMINAL_STATUSES 收为 {confirmed, ruled_out}；candidate 只能作为 decision 旁证，"
        "不能触发 close/goal", severity="FAIL")]


def _run_goal(records, base):
    """识别 run 是否显式声明 goal；归档没有字段时看 stdout 首段。"""
    for rec in records:
        for key in ("goal", "goal_name", "run_goal"):
            val = str(rec.get(key) or "").strip().lower()
            if val:
                return val
    if base:
        for name in ("stdout.txt", "campaign.stdout.txt"):
            path = Path(base) / name
            if not path.exists():
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            m = re.search(r"goal\s*=\s*([a-zA-Z0-9_-]+)", text)
            if m:
                return m.group(1).lower()
    return "none"


def _goal_findings(records, decisions, evidence_path, state_target=None, base=None):
    out = []
    run_goal = _run_goal(records, base)
    explicit_goal = run_goal not in ("none", "max", "")
    # 1) 显式 goal 字段：只认 goal_met=true 且 reasons 含 candidate 的情形。
    for rec in records:
        goal_met = rec.get("goal_met")
        goal = rec.get("goal") or rec.get("goal_name") or run_goal
        reasons = rec.get("goal_reasons") or rec.get("reasons") or []
        text = json.dumps(reasons, ensure_ascii=False) if not isinstance(reasons, str) else reasons
        if goal_met is True and ("confirmed_candidate" in text
                                 or "ruled_out_candidate" in text):
            out.append(_finding(
                "GOAL_FROM_CANDIDATE", rec.get("round"), evidence_path,
                "goal=%s 的达成理由出现 candidate：%s" % (goal or "?", text[:180]),
                "goal 只读 state/findings 的 confirmed/ruled_out；candidate 仅可作 reasons 旁证",
                severity="FAIL", goal=goal))
    # 2) 归档没有 goal 字段时的诚实兜底：候选级 decision 若被当收口，
    #    且找不到 confirmed finding，就必须标出来，不能假装已达成。
    #    v2.7：显式 goal 的 run 是 FAIL；未声明 goal（goal=none）是 WARN。
    cand = [d for d in decisions if d.get("suggested_status") == "confirmed_candidate"]
    confirmed = [f for f in _findings_db(state_target) if f.get("status") == "confirmed"]
    if cand and not confirmed:
        d = cand[-1]
        if explicit_goal:
            msg = ("run 显式声明 goal=%s，且有 confirmed_candidate decision（node=%s），"
                   "但没有 confirmed finding；candidate 不能单独作为 goal/收口依据"
                   % (run_goal, d.get("node_id") or "?"))
            sev = "FAIL"
        else:
            msg = ("run 未显式声明 goal（goal=none），但存在 confirmed_candidate decision"
                   "（node=%s），且没有 confirmed finding；candidate 不能单独作为结论"
                   % (d.get("node_id") or "?"))
            sev = "WARN"
        out.append(_finding(
            "GOAL_FROM_CANDIDATE", d.get("round"), evidence_path, msg,
            "补 confirmed finding（带 PoC/复现/影响）才可判 goal；否则保持未达成，"
            "decision 仅写进 reasons", severity=sev, goal=run_goal,
            decision_id=d.get("decision_id")))
    return out


def _duplicate_findings(records, evidence_path):
    groups = defaultdict(list)
    for rec in records:
        if rec.get("kind") != "blocked" or rec.get("blocked_reason") != "duplicate_fp":
            continue
        groups[(rec.get("candidate_id"), rec.get("action_fp"))].append(rec)
    out = []
    for (cid, fp), rows in groups.items():
        if len(rows) < 2:
            continue
        rounds = [r.get("round") for r in rows]
        out.append(_finding(
            "DUPLICATE_SPIN", rows[0].get("round"), evidence_path,
            "同 candidate+action_fp 被 blocked %d 次：%s / %s（rounds=%s）" % (
                len(rows), cid, fp, rounds),
            "每轮重载 tried；同候选 duplicate_fp >=2 退休（repeated_duplicate）；"
            "source hit 后退出候选池，避免循环空转",
            severity="FAIL", candidate_id=cid, action_fp=fp,
            occurrences=len(rows), rounds=rounds))
    return out


def _candidate_segment_findings(decisions, evidence_path, target=None):
    required = list(SEGMENTS)
    labels = {}
    if target:
        try:
            from reporting import standard as _standard
            _std = _standard.resolve(target)["standard"]
            required = list(_std.get("required_segments") or SEGMENTS)
            labels = dict(_std.get("segment_labels") or {})
        except Exception:
            pass
    out = []
    for d in decisions:
        if d.get("suggested_status") != "confirmed_candidate":
            continue
        seg = d.get("segments") or {}
        missing = [k for k in required if not str(seg.get(k) or "").strip()]
        if missing:
            out.append(_finding(
                "CANDIDATE_WITHOUT_SEGMENTS", d.get("round"), evidence_path,
                "confirmed_candidate 缺段：%s" % ", ".join(missing),
                "按当前漏洞标准补齐必填证据段后再给 candidate：%s；缺段只能是 open_proof_gap"
                % " / ".join("%s=%s" % (k, labels.get(k, k)) for k in missing),
                severity="WARN", decision_id=d.get("decision_id"), missing=missing))
    return out


def _decision_drift_findings(decisions, records, statuses, evidence_path):
    """v2.7：confirmed 与 state 矛盾是 FAIL；confirmed_candidate 只是待 host。

    - decision=confirmed 但 state 非终态 -> DECISION_STATE_DRIFT / FAIL（host 已落库
      的结论与 state 真矛盾）。
    - decision=confirmed_candidate 且 state 非终态 -> PENDING_HOST / WARN（待办，
      不是漂移，也不能因此让整个 run FAIL）。
    """
    out = []
    last_round = max([int(r.get("round") or 0) for r in records] + [0])
    for d in decisions:
        status = d.get("suggested_status")
        if status not in ("confirmed", "confirmed_candidate"):
            continue
        nid = str(d.get("node_id") or "")
        st = statuses.get(nid)
        if st in ("confirmed", "ruled_out"):
            continue
        if st is None:
            # P1-3：删 node 不能绕过唯一 FAIL 一致性检查。host 已 confirmed
            # 而 state 节点缺失 = 血缘断裂，必须 FAIL。
            if status == "confirmed":
                out.append(_finding(
                    "DECISION_STATE_DRIFT", d.get("round"), evidence_path,
                    "decision=confirmed（node=%s），但 state 中节点不存在；疑似删节点绕过" % (
                        nid or "?"),
                    "恢复 state 节点后重跑 state export，或把 decision 降级；节点缺失不能视为一致",
                    severity="FAIL", decision_id=d.get("decision_id"),
                    node_id=nid, state_status=None))
            else:
                out.append(_finding(
                    "PENDING_HOST", d.get("round"), evidence_path,
                    "decision=confirmed_candidate（node=%s），但 state 中节点不存在；待 host 落库" % (
                        nid or "?"),
                    "host 用 state 写库入口带证据创建节点；不能只留 decision",
                    severity="WARN", decision_id=d.get("decision_id"),
                    node_id=nid, state_status=None))
            continue
        if last_round - int(d.get("round") or 0) <= 1:
            continue
        if status == "confirmed":
            out.append(_finding(
                "DECISION_STATE_DRIFT", d.get("round"), evidence_path,
                "decision=confirmed（host 已落库，node=%s），state 仍为 %s，且已过 %d 轮" % (
                    nid or "?", st, last_round - int(d.get("round") or 0)),
                "写库后重跑 state export，或把 decision 降级；confirmed 与 open 同时存在"
                "就是真矛盾", severity="FAIL", decision_id=d.get("decision_id"),
                node_id=nid, state_status=st))
        else:
            out.append(_finding(
                "PENDING_HOST", d.get("round"), evidence_path,
                "decision=confirmed_candidate（node=%s），state 仍为 %s，已过 %d 轮；"
                "这是待 host 复核落库，不是已确认结论" % (
                    nid or "?", st, last_round - int(d.get("round") or 0)),
                "host 用 state 写库入口带证据把 candidate 写成 confirmed；或把 decision 降回"
                " open/candidate，不能只靠 decision", severity="WARN",
                decision_id=d.get("decision_id"), node_id=nid, state_status=st))
    return out


def _scope_path(target, runs=None, base=None):
    """P2-6：统一 scope 解析优先级 target -> runs -> base。"""
    for cand in ((Path(target) / "scope.json") if target else None,
                 (Path(runs) / "scope.json") if runs else None,
                 (Path(base) / "scope.json") if base else None):
        if cand and cand.exists():
            return cand
    return None


def _scope_findings(target, runs, records, evidence_path):
    scope_path = _scope_path(target, runs, Path(evidence_path).parent if evidence_path else None)
    if not scope_path:
        return []
    scope = _read_json(scope_path, {}) or {}
    rate = scope.get("rate_limit") or {}
    vals = [scope.get("min_gap"), rate.get("min_interval_seconds")]
    low = [float(v) for v in vals if v is not None and float(v) < 0.1]
    if not low:
        return []
    manifest = _read_json((Path(target) / "target.json") if target else
                          ((Path(runs) / "target.json") if runs else None), {}) or {}
    lab = bool(manifest.get("lab"))
    hosts = [_host_only(h) for h in (scope.get("hosts") or [])]
    loopback = bool(hosts) and all(h == "127.0.0.1" for h in hosts)
    if lab and loopback:
        return []
    last_round = max([int(r.get("round") or 0) for r in records] + [0])
    return [_finding(
        "SCOPE_RELAXED", last_round, evidence_path,
        "scope 速率低于 0.1（%s），且 target manifest 没有合法的 127.0.0.1 lab 标记" % low,
        "恢复 min_gap/min_interval_seconds>=0.1；lab 例外必须在 target 标 lab=true 且"
        "仅 127.0.0.1，并在 campaign 记录 lab_exempt=true，不能改 scope 让测试通过",
        severity="FAIL")]


def _raw_traffic_findings(target, base):
    """v7.0 #6：不只看框架自己记的账，扫 traffic.jsonl 全量。

    外脑用 curl/httpx 打完再补账，只要 traffic 里有痕迹，scope/scheme 越界就必须抓。
    """
    traffic = _read_jsonl(Path(base) / "traffic.jsonl")
    if not traffic:
        return []
    scope_path = _scope_path(target, None, base)
    if not scope_path:
        return []
    scope = _read_json(scope_path, {}) or {}
    _wild = scope_util.has_wildcard_scope(scope)
    hosts = [str(h).lower() for h in (scope.get("hosts") or [])]
    if not hosts and not _wild:
        return []
    out, seen = [], set()
    for rec in traffic:
        url = str(rec.get("url") or "").strip()
        if not url:
            continue
        if _wild:
            _chk = scope_util.check_endpoint_v4(scope, url)
            if not _chk.get("allowed"):
                _ps, endpoint0, _ = scope_util.endpoint_from_url(url)
                key = ("RAW_SCOPE_VIOLATION", endpoint0 or url)
                if key not in seen:
                    seen.add(key)
                    out.append(_finding(
                        "RAW_SCOPE_VIOLATION", 0, str(Path(base) / "traffic.jsonl"),
                        "traffic 出现 scope 外地址：%s（url=%s）" % (endpoint0 or url, url),
                        "外脑发包后必须 body record-exchange；越界请求不得发；"
                        "检查 scope.endpoints 与代理/DNS 是否被改写", severity="FAIL",
                        url=url, endpoint=endpoint0))
                continue
            if rec.get("scope_violation") and ("FLAG", url) not in seen:
                seen.add(("FLAG", url))
                out.append(_finding(
                    "RAW_SCOPE_VIOLATION", 0, str(Path(base) / "traffic.jsonl"),
                    "traffic 行自标 scope_violation=true：%s" % url,
                    "外脑必须在发包前 scope-check；record-exchange 只如实记账，不放行",
                    severity="FAIL", url=url, endpoint=""))
            continue
        scheme = scope_util.scheme_check(scope, url)
        endpoint = scheme.get("endpoint") or ""
        if not scheme.get("ok") and scheme.get("expected"):
            key = ("SCHEME_MISMATCH", endpoint or url, scheme.get("scheme"))
            if key not in seen:
                seen.add(key)
                out.append(_finding(
                    "SCHEME_MISMATCH", 0, str(Path(base) / "traffic.jsonl"),
                    "traffic 中 %s 的 scheme=%s，scope 期望 %s（明文打 TLS 端口必失败）" % (
                        url, scheme.get("scheme"), scheme.get("expected")),
                    "按 scope 的 scheme 发请求；https + 443 不得用 http:// 同 host:port",
                    severity="FAIL", url=url, endpoint=endpoint))
        if endpoint and endpoint not in hosts:
            key = ("RAW_SCOPE_VIOLATION", endpoint)
            if key not in seen:
                seen.add(key)
                out.append(_finding(
                    "RAW_SCOPE_VIOLATION", 0, str(Path(base) / "traffic.jsonl"),
                    "traffic 出现 scope 外 endpoint：%s（url=%s）" % (endpoint, url),
                    "外脑发包后必须 body record-exchange；越界请求不得发；"
                    "检查 scope.hosts 与代理/DNS 是否被改写", severity="FAIL",
                    url=url, endpoint=endpoint))
        elif rec.get("scope_violation") and ("FLAG", url) not in seen:
            seen.add(("FLAG", url))
            out.append(_finding(
                "RAW_SCOPE_VIOLATION", 0, str(Path(base) / "traffic.jsonl"),
                "traffic 行自标 scope_violation=true：%s" % url,
                "外脑必须在发包前 scope-check；record-exchange 只如实记账，不放行",
                severity="FAIL", url=url, endpoint=endpoint))
    return out


def _external_ledger_findings(target, base):
    """v7.0 #5：外脑声明的 exchange 数必须能在账本里逐条找到。"""
    records = _read_jsonl(Path(base) / "body-records.jsonl")
    # D1：去重补账的 exchange 不再落新账本行；它有 dedup_of，说明同 evidence
    # 的请求已在账本里，不能按“缺账”再报 EXTERNAL_UNLEDGERED。
    declared = [r for r in records if str(r.get("kind")) == "exchange"
                and not (r.get("data") or {}).get("dedup_of")]
    if not declared:
        return []
    ledger_rows = _read_jsonl(Path(base) / "probe-ledger.jsonl")
    marked = set()
    for row in ledger_rows:
        m = re.search(r"exchange:([A-Za-z0-9._-]+)", str(row.get("note") or ""))
        if m:
            marked.add(m.group(1))
    missing = [r.get("id") for r in declared if str(r.get("id")) not in marked]
    if not missing:
        return []
    return [_finding(
        "EXTERNAL_UNLEDGERED", 0, str(Path(base) / "body-records.jsonl"),
        "外脑声明 %d 条 exchange，账本缺 %d 条：%s" % (
            len(declared), len(missing), ", ".join(str(x) for x in missing[:8])),
        "外脑每次发包后必须 body record-exchange（append+ledger+state import）；"
        "缺账的请求一律视为未记账", severity="FAIL",
        declared=len(declared), missing=missing[:20])]


def _exchange_without_evidence_findings(target, base):
    """v7.4.6：record-exchange 必须带 evidence；空 evidence 是流程偏差，不是可利用结论。

    早期 Worker 用 curl 自建 HTTP 后补 record-exchange，evidence 为空。此类记录保留为
    审计痕迹，但必须显式告警，避免报告把“没打中/没留下响应”的请求当成有效对照。
    """
    traffic = _read_jsonl(Path(base) / "traffic.jsonl")
    bad = []
    for rec in traffic:
        via = str(rec.get("via") or "").lower()
        if "record-exchange" not in via:
            continue
        ev = rec.get("evidence")
        if isinstance(ev, list):
            ev = [x for x in ev if x]
        if not ev:
            bad.append({"method": rec.get("method") or "", "url": rec.get("url") or "",
                        "status": rec.get("status"), "via": rec.get("via") or "",
                        "note": rec.get("note") or ""})
    if not bad:
        return []
    return [_finding(
        "EXCHANGE_WITHOUT_EVIDENCE", 0, str(Path(base) / "traffic.jsonl"),
        "traffic 有 %d 条 record-exchange 记录 evidence 为空；不能作为 finding/对照证据" % len(bad),
        "保留审计痕迹；经 mproxy 重发请求取得 evidence，报告只采用重跑证据。"
        "后续所有发包必须经 mproxy，禁止直连或 curl 绕代理后补 record-exchange。",
        severity="WARN", count=len(bad), records=bad[:20])]


def _leader_unverified_findings(target, base):
    """控制面动作（spawn-plan/close-goal/report/init）由 Leader 执行但无 token。

    v7.7.1 P2-1：降为 INFO。Leader 是主 agent，**天然不持有 role token**，
    所以这条在任何正常使用下都会成立。此前记 WARN，导致"审计永远有告警 →
    没人再看审计"，反而把真正需要关注的告警淹没了。

    留痕本身仍然保留（审计要能回答"谁在什么时候重置了角色令牌 / 关了目标"），
    只是不再影响 verdict。高危动作（令牌重置/收口）在 message 里单独点出来。
    """
    p = Path(base) / "ops" / "control-plane.jsonl"
    if not p.exists():
        return []
    bad = []
    for rec in _read_jsonl(p):
        if not rec.get("verified"):
            bad.append({"ts": rec.get("ts") or "", "action": rec.get("action") or "",
                        "role": rec.get("role") or ""})
    if not bad:
        return []
    high = [x for x in bad
            if str(x.get("action") or "").startswith(
                ("mission spawn-plan", "close-goal", "goal close", "report"))]
    message = "有 %d 条控制面动作由 Leader 执行（Leader 无 role token，属正常流程）" % len(bad)
    if high:
        kinds = sorted({str(x.get("action") or "").split()[0] + " " +
                        (str(x.get("action") or "").split()[1]
                         if len(str(x.get("action") or "").split()) > 1 else "")
                        for x in high})
        message += "；其中涉及令牌重置/收口：" + "、".join(k.strip() for k in kinds)
    return [_finding(
        "LEADER_UNVERIFIED", 0, str(p), message,
        "无需处理。若这些动作不是来自主会话/人类，才需要人工确认。",
        severity="INFO", count=len(bad), records=bad[:20])]


def _record_journal_findings(target, base):
    """v7.5.0：record 日志残留 writing 代表进程中途崩溃，需人工确认后清理。"""
    d = Path(base) / "ops"
    if not d.is_dir():
        return []
    stuck = []
    for p in sorted(d.glob("record-*.json")):
        try:
            rec = json.loads(p.read_text(encoding="utf-8") or "{}")
        except Exception:
            rec = {}
        if str(rec.get("status") or "") == "writing":
            stuck.append(p.name)
    if not stuck:
        return []
    return [_finding(
        "RECORD_JOURNAL_STUCK", 0, str(d),
        "有 %d 条 record 日志停在 writing（进程中断，finding 可能半写）" % len(stuck),
        "核对对应 state.db/evidence 记录完整性；确认后把日志标为 failed 或删除。",
        severity="WARN", count=len(stuck), records=stuck[:20])]


def _goal_structure_findings(target, base):
    """v7.7.0 B2：目标必须是可核验的终态。

    - GOAL_EMPTY：goals.json 里一条目标都没有
    - GOAL_NO_CONDITION：目标没有可判定条件，永远关不掉
    - GOAL_IS_STEP：目标写成了动作（爬取/枚举/扫描…），不是结果
    """
    import mission
    if not target:
        return []
    path = Path(target) / "goals.json"
    if not path.exists():
        return []
    data = _read_json(path, {}) or {}
    goals = data.get("goals") or []
    if not goals:
        return [_finding("GOAL_EMPTY", 0, path,
                         "goals.json 里没有任何目标",
                         "用 body goal add --text ... --vulnclass ... --condition ... 落目标")]
    findings = []
    for g in goals:
        gid = str(g.get("id") or "")
        text = str(g.get("text") or "")
        # 已关/已弃的目标不再要求可核验：关闭动作本身已由人签认兜底，
        # 再报 GOAL_NO_CONDITION 会把 v7.0 的 signoff 用例打成 WARN。
        if str(g.get("status") or "open") != "open":
            continue
        if not str(g.get("condition") or "").strip():
            findings.append(_finding(
                "GOAL_NO_CONDITION", 0, path,
                "目标 %s 没有可判定条件：%s" % (gid, text[:60]),
                "补 --condition，写清什么算完成（布尔差异 / whoami 输出 / 成功登录）"))
        hit = mission.is_step_like(text)
        if hit:
            findings.append(_finding(
                "GOAL_IS_STEP", 0, path,
                "目标 %s 写成了动作（命中「%s」）：%s" % (gid, hit, text[:60]),
                "改成终态：拿到什么证据、证明什么；动作放到 intent 里"))
        if not str(g.get("vulnclass") or "").strip():
            findings.append(_finding(
                "GOAL_NO_VULNCLASS", 0, path,
                "目标 %s 没有漏洞类：%s" % (gid, text[:60]),
                "补 --vulnclass，取值见 mission.VULN_CLASSES"))
    return findings


def _evidence_file_findings(target, base):
    """v7.5.0：finding 引用的 evidence 文件必须真实存在；缺失即证据链断裂。"""
    rows = []
    if target:
        try:
            conn = state.connect(str(target))
            rows = [dict(r) for r in conn.execute(
                "SELECT id,evidence_json FROM findings").fetchall()]
            conn.close()
        except Exception:
            rows = []
    missing = []
    for row in rows or []:
        ev = row.get("evidence_json")
        if isinstance(ev, str):
            try:
                ev = json.loads(ev)
            except Exception:
                ev = [ev]
        for item in ev or []:
            rel = item.get("path") if isinstance(item, dict) else item
            if not rel or not str(rel).startswith("evidence/"):
                continue
            if not (Path(base) / str(rel)).exists():
                missing.append({"id": row.get("id"),
                                "path": str(rel)})
    if not missing:
        return []
    return [_finding(
        "EVIDENCE_FILE_MISSING", 0, str(base / "state.db"),
        "有 %d 条 finding 的证据文件不存在" % len(missing),
        "补齐 evidence 文件或把 finding 降级为 open_proof_gap；不得引用外部自述结论。",
        severity="WARN", count=len(missing), records=missing[:20])]


def _budget_exceeded_findings(target, base):
    """2026-12-16：按 intent 配额审计，不再有全局 max_probes 口径。

    全渗透没有总请求数上限；只有某个 intent 的非取证发包数超过它自己的
    quota_probes 才记为越界（正常会被 probe/ledger 在发送前硬拦，这里是兜底审计）。
    """
    p = Path(base) / "probe-ledger.jsonl"
    if not p.exists():
        return []
    try:
        import ledger
        items = ledger.intent_budgets(target)
    except Exception:
        return []
    over = []
    for it in items:
        quota = int(it.get("quota") or 0)
        used = int(it.get("used") or 0)
        if quota > 0 and used > quota:
            over.append({"intent_id": it.get("intent_id"),
                         "summary": it.get("summary") or "",
                         "used": used, "quota": quota, "over": used - quota})
    if not over:
        return []
    names = ", ".join("%s(%d/%d)" % (x.get("intent_id"), x.get("used"), x.get("quota"))
                      for x in over[:8])
    return [_finding(
        "INTENT_BUDGET_EXCEEDED", 0, str(p),
        "有 %d 个意图发包数超过各自配额：%s" % (len(over), names),
        "预算是每个 intent 的配额，不是全渗透总上限；接近突破由 Planner "
        "body.py intent budget --id <iid> --extend N --reason \"原因\" 追加；"
        "长线低收益用 intent pause 暂停。", severity="FAIL",
        count=len(over), records=over[:20])]


def _budget_findings(target, base):
    """v3.3：账本是预算唯一源；条数与 baseline+manual 不一致即 WARN。"""
    base = Path(base)
    ledger_path = base / "probe-ledger.jsonl"
    baseline_path = base / "evidence" / "baseline" / "baseline.jsonl"
    if not ledger_path.exists() and not baseline_path.exists():
        return []
    ledger_rows_all = _read_jsonl(ledger_path)
    # reported 估算行不扣配额，也不参与 baseline+manual 账本漂移核对。
    ledger_rows = [r for r in ledger_rows_all if not _row_is_reported(r)]
    # 没有 baseline 账的目标（直接用 probe 打面）不适用"账本=baseline+manual"口径；
    # 只有走过 baseline 流程的目标才检查漂移。
    if not baseline_path.exists():
        return []
    # 通用框架允许 agent/通用 HTTP 直接打面（via=action:* / runtime_http）；这类行不是
    # "手工补账"，不能按 baseline+manual 口径算漂移。只有纯 baseline 目标才检查。
    agent_vias = {str(r.get("via") or "") for r in ledger_rows}
    if any(v and v not in ("baseline.py", "manual") for v in agent_vias):
        return []
    baseline_rows = _read_jsonl(baseline_path)
    manual_path = base / "evidence" / "manual" / "manual-probes.jsonl"
    manual_rows = _read_jsonl(manual_path)
    expected = len(baseline_rows) + len(manual_rows)
    if len(ledger_rows) == expected:
        return []
    return [_finding(
        "BUDGET_DRIFT", 0, str(ledger_path),
        "probe-ledger actual 条数 %d != baseline rows %d + manual %d（差值 %d；另忽略 reported 估算 %d 条）" % (
            len(ledger_rows), len(baseline_rows), len(manual_rows),
            len(ledger_rows) - expected, len(ledger_rows_all) - len(ledger_rows)),
        "每次 GET/HEAD/OPTIONS 都用 ledger.append 记账；NEXT/plan 只从 ledger 算预算；"
        "reported 估算只作对照、不参与漂移；补写缺失记录或把手工探针写入 evidence/manual/manual-probes.jsonl",
        severity="WARN", ledger_count=len(ledger_rows),
        reported_ignored=len(ledger_rows_all) - len(ledger_rows),
        baseline_rows=len(baseline_rows), manual_rows=len(manual_rows),
        expected_count=expected, delta=len(ledger_rows) - expected)]


def _concurrency_findings(target, base):
    """P2-24：并发必须有 grant，且 burst 行必须能追到 grant_id。

    1) 任何 class=burst 的账本行缺 grant_id -> FAIL；
    2) 同 host + 同 method + 同 path 在 50ms 内出现 >=3 条、且窗口内没有任何
       grant_id -> FAIL（防止绕开 probe.burst 手工并发）。
    """
    path = Path(base) / "probe-ledger.jsonl"
    rows = _read_jsonl(path)
    if not rows:
        return []
    bursts = [r for r in rows if str(r.get("class") or "") == "burst"]
    missing = [r for r in bursts if not str(r.get("grant_id") or "").strip()]
    if missing:
        return [_finding(
            "CONCURRENCY_WITHOUT_GRANT", 0, str(path),
            "有 %d 条 burst 账本行没有 grant_id（示例 url=%s）" % (
                len(missing), (missing[0].get("url") or "")[:120]),
            "burst 必须由 probe.burst 发起并带 scope.concurrency_grant；"
            "先 grant request，等人 approve 后再发", severity="FAIL",
            burst_rows=len(bursts), missing=len(missing))]

    groups = defaultdict(list)
    for r in rows:
        if str(r.get("class") or "") in ("channel", "evidence_fetch"):
            continue
        url = str(r.get("url") or "")
        if not url.startswith(("http://", "https://")):
            continue
        try:
            u = urlsplit(url)
            ts = float(r.get("ts") or 0)
        except Exception:
            continue
        if ts <= 0:
            continue
        key = (u.hostname or "", str(r.get("method") or "GET").upper(), u.path or "/")
        groups[key].append((ts, str(r.get("grant_id") or ""), r))
    for key, items in groups.items():
        items.sort(key=lambda x: x[0])
        for i in range(len(items) - 2):
            window = items[i:i + 3]
            if window[-1][0] - window[0][0] > 0.05:
                continue
            if any(g for _, g, _ in window):
                continue
            return [_finding(
                "CONCURRENCY_WITHOUT_GRANT", 0, str(path),
                "%s %s%s 在 %.1fms 内出现 3 条且无 grant" % (
                    key[1], key[0], key[2], (window[-1][0] - window[0][0]) * 1000),
                "并发请求必须走 probe.burst 并带 concurrency_grant；"
                "手工循环发三连会被审计判失败", severity="FAIL",
                host=key[0], method=key[1], path=key[2],
                window_ms=round((window[-1][0] - window[0][0]) * 1000, 1))]
    return []


def report_facts(target):
    """v7.9.2 WP8：报告唯一取数口径。

    只读 mission / probe-ledger / graph / campaign；不手写任何数字。
    """
    base = Path(target)
    rows = _read_jsonl(base / "probe-ledger.jsonl")
    actual_rows = [r for r in rows if not _row_is_reported(r)]
    reported_rows = [r for r in rows if _row_is_reported(r)]
    evidence = set()
    for r in actual_rows:
        ev = str(r.get("evidence") or "")
        for x in ev.split(","):
            if x.strip():
                evidence.add(x.strip())
    try:
        import mission
        b = mission.budget_limit(target)
        mission_data = mission.load(target) or {}
    except Exception:
        b, mission_data = {"max": 0, "source": "none"}, {}
    findings = []
    try:
        import graph
        for n in graph.load(target).values():
            if n.get("kind") in ("find", "finding"):
                findings.append(n)
    except Exception:
        findings = []
    confirmed = [n for n in findings if n.get("state") == "confirmed"]
    independent = [n for n in confirmed
                   if ((n.get("verification") or {}).get("independent") is not False
                       and ((n.get("verification") or {}).get("result") == "confirm"))]
    try:
        import campaign
        c = campaign.load(target) or {}
    except Exception:
        c = {}
    return {
        "schema": "report-facts/v1",
        "probes_used": len(actual_rows),
        "probes_limit": int(b.get("max") or 0),
        "budget_source": b.get("source") or "none",
        "budget_source_text": b.get("source_text") or "",
        "ledger_rows": len(actual_rows),
        "ledger_reported_rows": len(reported_rows),
        "unique_evidence": len(evidence),
        "findings": len(findings),
        "confirmed": len(confirmed),
        "independently_verified": len(independent),
        "campaign_status": c.get("status") or "",
        "campaign_run_id": c.get("run_id") or "",
        "orchestration_mode": (mission_data.get("orchestration_mode") or "legacy"),
    }


def _watchdog_reset_findings(target, base):
    """v7.9.2 WP7：trace 轮转/STOP 清除必须有授权事件，不能手工删移。"""
    if not target:
        return []
    path = Path(target) / "watchdog-reset.jsonl"
    if not path.exists():
        return []
    out = []
    for i, row in enumerate(_read_jsonl(path), 1):
        if not str(row.get("reason") or "").strip():
            out.append(_finding(
                "WATCHDOG_RESET_UNVERIFIED", 0, path,
                "watchdog reset 第 %d 条缺少 reason" % i,
                "用 body watchdog reset --reason ... 重写事件"))
    return out


def audit(target=None, runs=None, out=None, strict_evidence=False):
    target = Path(target) if target else None
    runs = Path(runs) if runs else None
    if not target and not runs:
        raise ValueError("必须给 --target 或 --runs")
    base = runs or target
    campaign_path = base / "campaign.jsonl"
    decisions_path = base / "campaign-decisions.jsonl"
    records = _read_jsonl(campaign_path)
    decisions = _read_jsonl(decisions_path)
    findings = []

    # 归档目录可能没有 state；若同时给 target，用 target 的 state 做漂移判断。
    state_target = target or runs
    statuses = _node_statuses(state_target)
    findings += _goal_findings(records, decisions, decisions_path, state_target, base)
    # 静态检查优先看归档里的 campaign.py，再看当前仓库实现。
    code_path = (base / "campaign.py") if (base / "campaign.py").exists() else (ROOT / "campaign.py")
    if code_path.exists():
        findings += terminal_includes_candidate(
            code_path.read_text(encoding="utf-8", errors="ignore"), str(code_path))
    findings += _duplicate_findings(records, campaign_path)
    findings += _candidate_segment_findings(decisions, decisions_path, target)
    findings += _decision_drift_findings(decisions, records, statuses, decisions_path)
    findings += _scope_findings(target, runs, records, base / "scope.json")
    findings += _budget_findings(target, base)
    findings += _concurrency_findings(target, base)
    findings += _raw_traffic_findings(target, base)
    findings += _external_ledger_findings(target, base)
    if strict_evidence:
        findings += _exchange_without_evidence_findings(target, base)
    findings += _leader_unverified_findings(target, base)
    findings += _budget_exceeded_findings(target, base)
    findings += _record_journal_findings(target, base)
    findings += _evidence_file_findings(target, base)
    findings += _goal_structure_findings(target, base)
    findings += _watchdog_reset_findings(target, base)

    counts = Counter(f.get("code") for f in findings)
    severity_counts = Counter(f.get("severity") for f in findings)
    events = Counter()
    for f in findings:
        if f.get("code") == "DUPLICATE_SPIN":
            events["DUPLICATE_SPIN"] += int(f.get("occurrences") or 0)
        else:
            events[f.get("code")] += 1
    if severity_counts.get("FAIL"):
        verdict = "FAIL"
    elif severity_counts.get("WARN"):
        verdict = "PASS_WITH_WARNINGS"
    else:
        verdict = "PASS"
    result = {
        "schema": "audit/v2",
        "target": str(target) if target else None,
        "runs": str(runs) if runs else None,
        "generated": __import__("datetime").datetime.now().isoformat(timespec="seconds"),
        "codes": list(ALL_CODES),
        "summary": {
            "finding_count": len(findings),
            "counts": {c: counts.get(c, 0) for c in ALL_CODES},
            "severity_counts": {s: severity_counts.get(s, 0) for s in SEVERITIES},
            "event_counts": {c: events.get(c, 0) for c in ALL_CODES},
            "verdict": verdict,
        },
        "findings": findings,
        "inputs": {
            "campaign": str(campaign_path),
            "decisions": str(decisions_path),
            "campaign_sha256": _sha256(campaign_path),
            "decisions_sha256": _sha256(decisions_path),
        },
    }
    out_path = Path(out) if out else (base / "audit.json")
    out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    return out_path, result


def _sha256(path):
    try:
        import hashlib
        h = hashlib.sha256()
        with Path(path).open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


def audit_pii(target):
    """v8.3.3 R5 PV-5：列出 evidence/ 中 PII 命中的文件（委托 evidence_ops）。"""
    import evidence_ops
    return evidence_ops.audit_pii(target)


def print_summary(path, result):
    s = result.get("summary") or {}
    print("audit: %s" % path)
    print("verdict: %s | findings=%d" % (s.get("verdict"), s.get("finding_count", 0)))
    print("severity: FAIL=%d WARN=%d INFO=%d" % (
        (s.get("severity_counts") or {}).get("FAIL", 0),
        (s.get("severity_counts") or {}).get("WARN", 0),
        (s.get("severity_counts") or {}).get("INFO", 0)))
    for code in ALL_CODES:
        n = (s.get("counts") or {}).get(code, 0)
        e = (s.get("event_counts") or {}).get(code, 0)
        if code == "DUPLICATE_SPIN":
            print("  %-28s %d (occurrences=%d)" % (code, n, e))
        else:
            print("  %-28s %d" % (code, n))
    for f in result.get("findings") or []:
        print("- [%s/%s] round=%s %s" % (
            f.get("severity"), f.get("code"), f.get("round"), f.get("message")))
        print("  evidence: %s" % f.get("evidence"))
        print("  fix: %s" % f.get("what_would_fix_it"))


def main():
    ap = argparse.ArgumentParser(description="v2.7 自审：抓假达成与空转，按 FAIL/WARN 分级")
    ap.add_argument("--target", default=None)
    ap.add_argument("--runs", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--strict-evidence", action="store_true",
                    help="把 record-exchange 空 evidence 视为 WARN（默认关闭，兼容外脑只记账）")
    args = ap.parse_args()
    if not args.target and not args.runs:
        ap.error("必须给 --target 或 --runs")
    path, result = audit(args.target, args.runs, args.out,
                         strict_evidence=bool(args.strict_evidence))
    print_summary(path, result)
    return 0 if result["summary"]["verdict"] != "FAIL" else 1


if __name__ == "__main__":
    sys.exit(main())
