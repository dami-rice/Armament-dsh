# -*- coding: utf-8 -*-
"""capture.guard —— 旁路代理层硬闸（v8.4.0 P2-3）。

旁路方案的边界：流量经 mproxy 时在 request 钩子先过同一套硬闸，再放行到上游：
  campaign 状态（STOP/PAUSED/TIME/STALE/CHANNEL）
  → Policy.check（kill switch / scope host+scheme / host_policy / constraints）
  → host 级限速原子占坑（ratelimit.acquire）
  → intent 级配额（ledger.intent_budget；与 ledger.intent_budget 同一口径）

静态资源/JS（category ∈ resource/js）跳过限速与配额：浏览器加载页面子资源
不应被 min_gap 误杀，也不应消耗攻击配额。

注意范围：本闸门只覆盖「确实经过 mproxy 的请求」。PAC 对 scope 外主机返回
DIRECT，out-of-scope 流量不会进入代理；scope 内主机若未走代理（未设环境变量/
未装 PAC）也无法在此拦截，仍由 mproxy guard/Policy 与 scope 边界约束。
"""
import json
import os
import time
from pathlib import Path
from urllib.parse import urlparse

SCHEMA = "capture-guard/v1"
STATIC_CATEGORIES = ("resource", "js")
FENCING_MODES = ("off", "audit", "dsh", "enforce")


def fencing_mode():
    """APF_CAPTURE_FENCING：默认 dsh（DSH owner 缺头/旧 token 直接 409）。

    off   = 关闭 fencing 校验；
    audit = 只记录事件不拦截；
    dsh   = DSH owner 强制，其他 owner 缺头只告警放行（默认）；
    enforce = 所有 owner 缺头都 409。
    """
    raw = str(os.environ.get("APF_CAPTURE_FENCING", "dsh")).strip().lower()
    return raw if raw in FENCING_MODES else "dsh"


def _has_planner_assignment_history(nodes):
    """nodes 中是否存在 Planner 派单历史（含已隔离/已 requeue 的旧派单字段）。"""
    for node in (nodes or {}).values():
        if not isinstance(node, dict) or node.get("kind") != "intent":
            continue
        payload = node.get("payload") or {}
        if payload.get("planner_assignment") or payload.get("assignment_mode") == "planner":
            return True
        if str(payload.get("quarantined_assignment_id") or "").strip():
            return True
        if str(payload.get("last_assignment_id") or "").strip():
            return True
    return False


def _missing_intent_fencing_required(target_dir, nodes=None):
    """目标是否存在 Planner 派单/DSH 管理的意图（含已隔离/已 requeue 的历史派单）。

    返回 (required, detail)。读取 intent 图失败时按 required=True 处理（fail-closed），
    避免状态文件异常时无 header 请求绕过 fencing。
    """
    if nodes is None:
        try:
            import graph as _graph
            nodes = _graph.load(target_dir) or {}
        except Exception as exc:
            return True, "读取 intent 图失败：%s" % exc
    if _has_planner_assignment_history(nodes):
        return True, ""
    for node in (nodes or {}).values():
        if not isinstance(node, dict) or node.get("kind") != "intent":
            continue
        payload = node.get("payload") or {}
        if str(node.get("owner") or "").startswith("dsh:"):
            return True, ""
        if str(payload.get("worker_owner") or "").startswith("dsh:"):
            return True, ""
        if str(payload.get("last_owner") or "").startswith("dsh:"):
            return True, ""
    return False, ""


def _target_has_planner_assignment(target_dir, nodes=None):
    """目标中是否已有任何 Planner 派单过的意图（planner_assignment 永久保留或历史派单字段）。

    读取失败时按 True 处理（fail-closed）：无法确认目标是否已进入 Planner 模式时，
    不允许 legacy_no_token 放行。纯旧 target 不受影响。
    """
    if nodes is None:
        try:
            import graph as _graph
            nodes = _graph.load(target_dir) or {}
        except Exception:
            return True
    return _has_planner_assignment_history(nodes)


def _fencing_alert(target_dir, intent_id, code, detail, event="fencing_header_missing",
                   throttle=30.0):
    """每 intent 节流写一条 fencing 告警事件，避免每个重试都刷 events。"""
    try:
        root = Path(target_dir)
        p = root / "state" / "fencing-alerts.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}
        now = time.time()
        cur = data.get(intent_id) or {}
        last = float(cur.get("ts") or 0)
        if now - last < float(throttle) and cur.get("code") == code:
            return False
        data[intent_id] = {"ts": now, "code": code,
                           "at": time.strftime("%Y-%m-%dT%H:%M:%S")}
        tmp = p.with_name(p.name + ".tmp.%d" % os.getpid())
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(str(tmp), str(p))
        try:
            import events as _events
            _events.append(target_dir, event,
                           {"id": intent_id, "code": code, "detail": str(detail)[:300]},
                           actor="capture-guard", ref=intent_id)
        except Exception:
            pass
        return True
    except Exception:
        return False


def _check_fencing(target_dir, intent_id, intent_owner, attempt_id, fencing_token):
    """校验 X-APF-Attempt / X-APF-Fencing 是否匹配当前活动租约。

    返回 None（旧 intent 无 token，跳过）或 {"allowed": bool, "fencing": ...}。
    """
    mode = fencing_mode()
    if mode == "off":
        return {"allowed": True, "fencing": "off"}
    try:
        import graph as _graph
        nodes = _graph.load(target_dir) or {}
        node = nodes.get(str(intent_id or ""))
    except Exception as exc:
        if mode == "audit":
            return {"allowed": True, "fencing": "audit_state_error"}
        return _deny("FENCING_STATE", "读取 intent 租约状态失败：%s" % exc,
                     "检查 target/graph.jsonl 与 graph 锁", status=409,
                     intent_id=intent_id)
    if not isinstance(node, dict) or node.get("kind") != "intent":
        # 显式 X-APF-Intent 指向不存在/非 intent 节点时绝不能落入 legacy_no_token 放行，
        # 否则随便写一个假 intent id 就能绕过 fencing（P0-1 绕过变体）。
        reason = ("请求头 X-APF-Intent=%s 在目标中不存在或不是 intent 节点；"
                  "不能作为 fencing/配额归因依据" % (intent_id or "(空)"))
        if mode == "audit":
            _fencing_alert(target_dir, intent_id, "FENCING_REQUIRED", reason)
            return {"allowed": True, "fencing": "audit_fencing_required"}
        return _deny("FENCING_REQUIRED", reason,
                     "使用 Planner 派单的 assignment_id 完成 armament_attach，并携带正确的 "
                     "X-APF-Intent、X-APF-Attempt、X-APF-Fencing；不要伪造/猜测意图 id。",
                     status=409, intent_id=intent_id, fencing_mode=mode)
    payload = node.get("payload") or {}
    expected_token = str(payload.get("fencing_token") or "").strip()
    expected_attempt = str(payload.get("attempt_id") or "").strip()
    owner = str(node.get("owner") or intent_owner or "")
    provided_attempt = str(attempt_id or "").strip()
    provided_token = str(fencing_token or "").strip()
    state = str(node.get("state") or "")
    # 旧 intent（上线 fencing 前创建的 running 节点）：无 token 且请求也没带凭据 → 跳过校验。
    # 若请求带了旧凭据但节点已不在 running（或 token 已清空），仍按 STALE_LEASE 处理。
    # Planner 单写者派单过的 intent 不享受 legacy 放行：即使 quarantined/requeued 已清空
    # token，未带凭据或旧凭据的请求一律拒绝，避免旧 Worker 绕过 fencing。
    planner_assigned = bool(payload.get("planner_assignment"))
    target_planner_managed = planner_assigned
    if not (provided_attempt or provided_token):
        if not planner_assigned:
            # P0-1：legacy_no_token 只适用于纯旧 target。目标一旦存在 Planner 派单，任何
            # 无凭据的 legacy intent 头也不能放行，否则旧 Worker 可借 legacy 意图 id 绕过。
            target_planner_managed = _target_has_planner_assignment(target_dir, nodes=nodes)
            if not expected_token and state == "running" and not target_planner_managed:
                return {"allowed": True, "fencing": "legacy_no_token"}
    violation = None
    lease_ts = float(payload.get("lease_ts") or 0)
    now = time.time()
    if not (provided_attempt or provided_token) and (planner_assigned or target_planner_managed) \
            and state != "running":
        violation = ("STALE_LEASE", "意图 %s 当前状态为 %s，不是 running；"
                     "该派单已关闭/隔离或该意图不在活动状态，旧 Worker 请求被拒绝"
                     % (intent_id, state or "unknown"))
    elif provided_attempt or provided_token:
        if state != "running":
            violation = ("STALE_LEASE", "意图 %s 当前状态为 %s，不是 running；旧租约发包被拒绝"
                         % (intent_id, state or "unknown"))
        elif expected_attempt and provided_attempt != expected_attempt:
            violation = ("STALE_LEASE", "attempt_id 不匹配：当前 %s，请求携带 %s；请重新 claim"
                         % (expected_attempt, provided_attempt or "(空)"))
        elif not expected_token or provided_token != expected_token:
            violation = ("STALE_LEASE", "fencing_token 与当前租约不匹配（旧 token）；请重新 claim")
        elif lease_ts and lease_ts <= now:
            violation = ("LEASE_EXPIRED", "意图 %s 租约已于 %s 过期；需重新 claim/续租"
                         % (intent_id, payload.get("lease_until") or "-"))
    elif owner.startswith("dsh:") or target_planner_managed:
        if mode in ("dsh", "enforce"):
            violation = ("FENCING_REQUIRED",
                         "请求缺少 X-APF-Attempt / X-APF-Fencing 请求头；"
                         "发往 Planner 管理的目标前必须使用当前派单租约凭据")
        else:
            _fencing_alert(target_dir, intent_id, "FENCING_REQUIRED",
                           "请求缺少 X-APF-Attempt / X-APF-Fencing（audit 放行）")
            return {"allowed": True, "fencing": "missing_alert"}
    else:
        # 非 DSH 旧脚本/人工请求缺头（纯 legacy target）：默认只告警放行，enforce 模式才拦截。
        if mode == "enforce":
            violation = ("FENCING_REQUIRED",
                         "请求缺少 X-APF-Attempt / X-APF-Fencing 请求头（enforce 模式）")
        else:
            _fencing_alert(target_dir, intent_id, "FENCING_REQUIRED",
                           "非 DSH owner 请求缺少 fencing 头（放行并告警）")
            return {"allowed": True, "fencing": "missing_alert"}
    if not violation:
        return {"allowed": True, "fencing": "ok"}
    code, reason = violation
    if mode == "audit":
        _fencing_alert(target_dir, intent_id, code, reason,
                       event="fencing_violation_audit")
        return {"allowed": True, "fencing": "audit_%s" % code.lower()}
    return _deny(code, reason,
                 "DSH Worker 请用 Planner 派发的 armament_attach 取得最新 attempt_id/fencing_token"
                 "（旧模式重新 claim），并把 X-APF-Intent、X-APF-Attempt、X-APF-Fencing "
                 "三个请求头带到每条发往目标的请求；旧派单/旧租约请求不要重试。",
                 status=409, intent_id=intent_id, fencing_mode=mode)


def enabled():
    """APF_CAPTURE_ENFORCE 默认开；显式 0/false/off/no 可临时关闭（仅供调试）。"""
    return str(os.environ.get("APF_CAPTURE_ENFORCE", "1")).strip().lower() not in (
        "0", "false", "off", "no")


def _deny(code, reason, fix="", **extra):
    out = {"schema": SCHEMA, "allowed": False, "code": code or "DENIED",
           "reason": reason or "旁路代理硬闸拒绝", "fix": fix or "",
           "status": 403}
    out.update(extra)
    return out


def evaluate(target_dir, method="GET", url="", intent_id="", intent_owner="",
             category="", attempt_id="", fencing_token=""):
    """对单个即将经代理发出的请求做硬闸判定。

    所有请求（包括通道恢复后的首批流量）都必须满足 fencing 与 campaign/策略闸门；
    不再存在任何绕过角色/租约检查的特殊健康探针豁免。

    返回 {"schema","allowed",...,"code","reason","fix"}；allowed=False 时调用方
    应拒绝转发（mitm_addon 返回 403 JSON）。本函数不修改目标状态，只有放行时
    才可能原子占用 host 限速坑位。
    """
    target_dir = Path(target_dir)
    method = str(method or "GET").upper()
    url = str(url or "")
    if not url:
        return _deny("BAD_URL", "空 URL")
    if not category:
        try:
            from . import recorder as _recorder
            category = _recorder.category(url)
        except Exception:
            category = "other"
    static = category in STATIC_CATEGORIES
    host = (urlparse(url).hostname or "").lower()
    try:
        from core.contracts import Action, Target
        from core.policy import Policy
    except Exception as exc:
        return _deny("GUARD_BOOT", "加载 core.policy 失败：%s" % exc,
                     "检查 framework 目录与 Python 路径")
    target = Target.from_path(target_dir)

    # 0) WP-1 租约栅栏：非静态请求必须携带当前活动租约的 attempt/fencing 凭据，
    #    旧租约/旧 token/过期租约直接 409，避免“租约丢失重领后旧脚本还在发包”。
    fencing = "not_checked"
    if not static and intent_id:
        fres = _check_fencing(target_dir, intent_id, intent_owner,
                              attempt_id, fencing_token)
        if fres is not None:
            if not fres.get("allowed"):
                return fres
            fencing = str(fres.get("fencing") or "ok")
    elif not static and not intent_id:
        # P0-1：不能因为请求省略 X-APF-Intent 就让归因失败变成 fencing 绕过。
        # dsh 模式下目标存在 Planner/DSH 意图（含已隔离、已 requeue、历史派单）时，
        # 无 intent 请求一律 409；enforce 模式对所有目标生效；audit 只告警放行。
        fmode = fencing_mode()
        required, detail = _missing_intent_fencing_required(target_dir)
        if fmode == "enforce":
            required = True
        if fmode in ("dsh", "enforce") and required:
            reason = ("请求缺少 X-APF-Intent 请求头，无法绑定当前派单/无法校验 fencing；"
                      "DSH 模式下禁止未归因请求发往存在 Planner/DSH 意图的目标")
            if detail:
                reason += "（%s）" % detail
            return _deny("FENCING_REQUIRED", reason,
                         "每条发往目标的请求都必须带 X-APF-Intent、X-APF-Attempt、"
                         "X-APF-Fencing；未 attach 先完成 armament_attach，被隔离/旧派单"
                         "则停止并报告 Planner 等待显式 requeue，不要省略请求头或重试旧请求。",
                         status=409, fencing_mode=fmode, intent_id="")
        if fmode == "audit" and required:
            _fencing_alert(target_dir, "_missing_intent", "FENCING_REQUIRED",
                           "请求缺少 X-APF-Intent 请求头（audit 放行）")
            fencing = "missing_alert"

    # 1) campaign 状态：STOP / PAUSED_TIME / STALE / PAUSED_CHANNEL 等一律拒绝。
    cg = None
    try:
        import campaign as _campaign
        try:
            cg = _campaign.guard(target_dir, host=host)
        except TypeError:
            cg = _campaign.guard(target_dir)
    except Exception:
        cg = None
    if isinstance(cg, dict) and not cg.get("ok"):
        return _deny(cg.get("code") or "CAMPAIGN_STOPPED",
                     cg.get("reason") or "campaign 当前不允许发包",
                     "查看 body.py campaign status；先修通道/时间盒并由 Leader 执行 campaign resume",
                     campaign=cg)

    # 2) 统一策略：kill switch → scope host/scheme → host_policy → constraints。
    action = Action(id="capture-proxy", kind="http",
                    params={"url": url, "method": method, "role": "Worker"})
    policy = Policy(target, allow_write=True)
    try:
        dec = policy.check(action, skip_rate=static)
    except TypeError:
        dec = policy.check(action)
        # 旧版 Policy.check 不认 skip_rate：静态资源若被其只读限速预检误拦，
        # 放宽为放行（权威限速占坑仍在下面非静态分支执行）。
        if static and not dec.allowed and str(getattr(dec, "code", "") or "") == "RATE":
            dec = type("_Allow", (), {"allowed": True})()
    if not dec.allowed:
        return _deny(dec.code or "POLICY_DENIED", dec.reason or "策略拒绝",
                     getattr(dec, "hint", "") or "",
                     policy=dec.to_dict() if hasattr(dec, "to_dict") else {})

    scope = target.scope or {}
    rate = scope.get("rate_limit") or {}
    gap = float(rate.get("min_interval_seconds") or scope.get("min_gap") or 0)
    window = float(rate.get("window_seconds") or 0)
    limit = int(rate.get("window_max_requests") or 0)
    rate_enforced = False

    # 3) host 级限速原子占坑（静态资源/JS 跳过，避免页面加载被误杀）。
    if not static and (gap > 0 or (window > 0 and limit > 0)):
        try:
            import ratelimit as _ratelimit
            rres = _ratelimit.acquire(
                target, url, gap=gap, window=window, limit=limit,
                wait=0.0, lane="capture-proxy")
        except Exception as exc:
            return _deny("RATE_STATE", "host 级限速状态不可用：%s" % exc,
                         "检查 target/state 目录可写性")
        if not rres.get("ok"):
            holder = rres.get("holder") or {}
            return _deny(rres.get("code") or "RATE",
                         rres.get("reason") or "host 级限速拒绝",
                         "等待 %.2fs 后重试（旁路请求不会排队）"
                         % float(rres.get("retry_after") or 0),
                         host=rres.get("host") or "",
                         retry_after=rres.get("retry_after"),
                         holder=holder)
        rate_enforced = True

    # 4) intent 级配额（唯一预算口径；与 ledger.intent_budget 同源）。
    if intent_id and not static:
        try:
            import ledger as _ledger
            ib = _ledger.intent_budget(target_dir, intent_id)
        except Exception as exc:
            return _deny("BUDGET_STATE", "intent 预算状态不可用：%s" % exc,
                         "检查 ledger.py / state 目录")
        quota = int(ib.get("quota") or 0)
        used = int(ib.get("used") or 0)
        held = int(ib.get("reserved") or 0)
        if quota > 0:
            ratio = float(used + held) / float(quota)
            if ratio >= 0.8 and used + held < quota:
                _budget_alert(target_dir, intent_id, "warn", quota, used, held,
                              intent_owner)
            if used + held >= quota:
                _budget_alert(target_dir, intent_id, "exhausted", quota, used, held,
                              intent_owner)
                return _deny(
                    "INTENT_BUDGET_EXCEEDED",
                    "意图预算已用尽：%s 已发 %d/%d（预留 %d）；该 intent 已自动暂停，"
                    "Worker 必须停止重试，等待 Planner 追加预算或改派"
                    % (intent_id, used, quota, held),
                    "Worker 立即停止该 intent 的 HTTP 重试并 intent finish/等待；"
                    "planner 追加预算：body.py intent budget --id %s --extend N --reason \"原因\""
                    % intent_id,
                    intent_id=intent_id, quota=quota, used=used, reserved=held,
                    auto_paused=True)

    return {"schema": SCHEMA, "allowed": True, "code": "OK",
            "reason": "allowed", "method": method, "url": url,
            "host": host, "category": category, "static": static,
            "intent_id": intent_id, "intent_owner": intent_owner,
            "rate_enforced": rate_enforced, "fencing": fencing,
            "fencing_mode": fencing_mode()}


def _budget_alert(target_dir, intent_id, level, quota, used, held, owner=""):
    """v8.4.2 P0-06：配额阈值/耗尽只告警一次（避免每个重试都刷事件）。

    80% 写 budget_threshold(warn) 唤醒 Planner 早做决策；100% 写
    budget_threshold(exhausted) 并自动 pause 该 intent，Worker 侧收到明确
    "停止重试" 指令。状态落盘 state/budget-alerts.json 做去重。
    """
    try:
        root = Path(target_dir)
        p = root / "state" / "budget-alerts.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}
        cur = data.get(intent_id) or {}
        if cur.get("level") == level and int(cur.get("quota") or 0) == int(quota):
            return
        cur.update({"level": level, "quota": int(quota), "used": int(used),
                    "reserved": int(held),
                    "at": __import__("time").strftime("%Y-%m-%dT%H:%M:%S")})
        data[intent_id] = cur
        tmp = p.with_name(p.name + ".tmp.%d" % os.getpid())
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(str(tmp), str(p))
        try:
            import events as _events
            _events.append(target_dir, "budget_threshold",
                           {"id": intent_id, "level": level, "quota": int(quota),
                            "used": int(used), "reserved": int(held),
                            "owner": owner,
                            "ratio": round(float(used + held) / max(1, int(quota)), 3)},
                           actor="capture-guard", ref=intent_id)
        except Exception:
            pass
        if level == "exhausted":
            try:
                import graph as _graph
                node = _graph.get(target_dir, intent_id) or {}
                if str(node.get("state") or "") == "running":
                    import body_api as _body_api
                    _body_api.intent_pause(
                        target_dir, intent_id,
                        reason="配额耗尽（%d/%d），旁路闸自动暂停；待 Planner 追加预算后 resume"
                               % (used + held, quota),
                        by="capture-guard")
            except Exception:
                pass
    except Exception:
        pass


def log_blocked(target_dir, row):
    """把被拦请求写入 inventory/proxy-logs/blocked_index.jsonl（不进 flows/ledger）。"""
    try:
        from . import store
        log_dir = Path(target_dir) / "inventory" / "proxy-logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        store.append_jsonl(log_dir / "blocked_index.jsonl", row)
        return True
    except Exception:
        return False


def block_body(res):
    """生成返回给客户端的 403 JSON 正文（bytes）。"""
    payload = {
        "ok": False, "blocked_by": "apf-capture-guard",
        "code": res.get("code") or "DENIED",
        "reason": res.get("reason") or "",
        "fix": res.get("fix") or "",
        "intent_id": res.get("intent_id") or "",
    }
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")