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
import math
import os
import re
import time
from pathlib import Path
from urllib.parse import urlparse

SCHEMA = "capture-guard/v1"
STATIC_CATEGORIES = ("resource", "js")
FENCING_MODES = ("off", "audit", "dsh", "enforce")
_EPOCH_HIGH_WATER = {}
_MAX_GUARD_BODY_BYTES = 2 * 1024 * 1024
_BODY_CON_CACHE = {}
_NON_BODY_CONSTRAINT_KINDS = {"method", "http", "filename", "role", "host", "path"}


def has_body_constraints(target_dir) -> bool:
    """当前项目是否配置了会读取 body/keyword 的约束（缓存按 constraints.json mtime/size 失效）。

    存在时 >2MB 请求体无法完整安检，必须 413 fail-closed；不存在时按总纲 667 截断前 2MB 普通审计。
    约束读取异常时保守返回 True（fail-closed）。
    """
    try:
        import constraints as _c
        p = _c.path_of(target_dir)
        try:
            st = p.stat()
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            sig = None
        ckey = str(p.resolve())
        ent = _BODY_CON_CACHE.get(ckey)
        if ent is not None and ent.get("sig") == sig:
            return bool(ent.get("val"))
        val = False
        try:
            data = _c.load(target_dir) or {}
            rules = list(data.get("deny") or []) + list(data.get("allow") or [])
            for r in rules:
                if isinstance(r, str):
                    val = True
                    break
                if isinstance(r, dict):
                    kind = str(r.get("kind") or "keyword").strip().lower()
                    if kind not in _NON_BODY_CONSTRAINT_KINDS:
                        val = True
                        break
        except Exception:
            val = True
        if len(_BODY_CON_CACHE) > 512:
            _BODY_CON_CACHE.clear()
        _BODY_CON_CACHE[ckey] = {"sig": sig, "val": bool(val)}
        return bool(val)
    except Exception:
        return True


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


def _check_fencing(target_dir, intent_id, intent_owner, attempt_id, fencing_token, nodes=None):
    """校验 X-APF-Attempt / X-APF-Fencing 是否匹配当前活动租约。

    返回 None（旧 intent 无 token，跳过）或 {"allowed": bool, "fencing": ...}。
    可传入已加载的 nodes 快照避免单次 evaluate 重复 graph.load。
    """
    mode = fencing_mode()
    if mode == "off":
        return {"allowed": True, "fencing": "off"}
    if nodes is not None:
        node = nodes.get(str(intent_id or ""))
    else:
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
    ok_ts, lease_ts = _parse_lease_ts(payload.get("lease_ts"))
    now = time.time()
    if not ok_ts:
        reason = "当前租约 lease_ts 非法（非有限非负数时间戳），拒绝发包"
        if mode == "audit":
            _fencing_alert(target_dir, intent_id, "LEASE_TIME_INVALID", reason,
                           event="fencing_violation_audit")
            return {"allowed": True, "fencing": "audit_lease_time_invalid"}
        return _deny("LEASE_TIME_INVALID", reason,
                     "重新 armament_attach 或重新 claim 获取有效租约",
                     status=409, intent_id=intent_id, fencing_mode=mode)
    violation = None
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
            violation = ("STALE_LEASE", "attempt_id 与当前活动租约不匹配；请重新 attach/claim")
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


def _parse_lease_ts(raw):
    """解析 payload.lease_ts。

    注意：lease_ts 是「租约过期时间戳」语义（claim_intent 设为 now+ttl），
    Planner 派单/attach_intent 固定写 0 表示不启用 TTL 过期检查。
    合法值：None/""/0/"0" -> 0.0（无 TTL），或有限且 >=0 的浮点数。
    NaN/±inf/非数字/负数一律非法（防 float('nan') 绕过过期比较）。
    """
    if raw is None or raw == "":
        return True, 0.0
    if isinstance(raw, bool):
        return False, 0.0
    try:
        v = float(raw)
    except Exception:
        return False, 0.0
    if not math.isfinite(v) or v < 0:
        return False, 0.0
    return True, v


_FENCE_RE = re.compile(r"fence-[A-Za-z0-9_-]+")


def _scrub_text(text, *secrets):
    out = str(text or "")
    for sec in secrets:
        s = str(sec or "").strip()
        if len(s) >= 4:
            out = out.replace(s, "[redacted]")
    out = _FENCE_RE.sub("[redacted]", out)
    return out


def _redact_guard_result(res, *secrets):
    out = dict(res or {})
    if not out.get("allowed"):
        try:
            st = int(out.get("status") or 403)
        except Exception:
            st = 403
        if st < 400 or st > 599:
            st = 403
        out["status"] = st
    for k in ("reason", "fix", "detail", "hint", "note"):
        if k in out and out[k]:
            out[k] = _scrub_text(out[k], *secrets)
    return out


def enabled():
    """APF_CAPTURE_ENFORCE 默认开；显式 0/false/off/no 可临时关闭（仅供调试）。"""
    return str(os.environ.get("APF_CAPTURE_ENFORCE", "1")).strip().lower() not in (
        "0", "false", "off", "no")


_VALID_GUARD_ACTIONS = ("none", "reattach", "backoff", "request_budget", "stop")
_ACTION_BY_CODE = {
    "INTENT_BUDGET_EXCEEDED": ("request_budget", False, 0),
    "RATE": ("backoff", True, None),
    "BUDGET_BUSY": ("backoff", True, None),
    "LEASE_EXPIRED": ("reattach", True, None),
    "FENCING_REQUIRED": ("reattach", True, None),
    "LEASE_SIG_INVALID": ("reattach", True, None),
    "LEASE_UNSIGNED": ("reattach", True, None),
    "STALE_LEASE": ("stop", False, 0),
    "ASSIGNMENT_STALE": ("stop", False, 0),
    "INTENT_PAUSED": ("stop", False, 0),
    "KILL_SWITCH": ("stop", False, 0),
    "LEASE_EPOCH_ROLLBACK": ("stop", False, 0),
}


def _apply_deny_contract(res):
    """统一拒绝决策契约：ok=False + code/status/reason/fix + action/retryable/retry_after。"""
    out = dict(res or {})
    out["ok"] = False
    out["allowed"] = False
    try:
        st = int(out.get("status") or 403)
    except Exception:
        st = 403
    out["status"] = st if 400 <= st <= 599 else 403
    code = str(out.get("code") or "DENIED")
    out["code"] = code
    m = _ACTION_BY_CODE.get(code)
    act = m[0] if m else "none"
    retryable = m[1] if m else False
    ra_raw = out.get("retry_after")
    ra = float(ra_raw) if isinstance(ra_raw, (int, float)) and not isinstance(ra_raw, bool) and math.isfinite(float(ra_raw)) else 0
    if code == "INTENT_BUDGET_EXCEEDED":
        retry_after, retryable = 0, False
        ra = 0
    else:
        retry_after = ra
    if out.get("action") in _VALID_GUARD_ACTIONS:
        act = str(out["action"])
    if "retryable" in out and code != "INTENT_BUDGET_EXCEEDED":
        retryable = bool(out["retryable"])
    fix_default = {
        "request_budget": "配额耗尽：立即停止该 intent 发包并调用 armament_finish 报告 Planner 追加预算，不要重试或绕过代理",
        "backoff": "按 retry_after 秒数退避后重试，保持 mproxy 代理通道与请求头不变",
        "reattach": "先执行 armament_attach 重新挂载/续租当前派单后再试，不要绕过代理",
        "stop": "停止当前派单发包并报告 Planner，等待显式处理",
        "none": "按原因修正请求或范围后再试；切勿绕过 mproxy 直连目标",
    }.get(act, "按原因修正后再试；禁止绕过代理直连")
    out["reason"] = str(out.get("reason") or "旁路代理硬闸拒绝")
    out["fix"] = str(out.get("fix") or fix_default)
    out["action"] = act
    out["retryable"] = bool(retryable)
    out["retry_after"] = retry_after
    return out


def _deny(code, reason, fix="", **extra):
    out = {"schema": SCHEMA, "ok": False, "allowed": False, "code": code or "DENIED",
           "reason": reason or "旁路代理硬闸拒绝", "fix": fix or "",
           "status": 403}
    out.update(extra)
    return _apply_deny_contract(out)


def evaluate(target_dir, method="GET", url="", intent_id="", intent_owner="",
             category="", attempt_id="", fencing_token="",
             role="Worker", body_text="", filenames=None, content_type="", request_key=""):
    """对单个即将经代理发出的请求做硬闸判定。

    返回 {"schema","allowed",...,"code","reason","fix"}；allowed=False 时调用方
    应拒绝转发。放行且带 intent_id 时原子 reserve 预留并返回 reservation_id 与
    ledger_class（非静态 probe / 静态 evidence_fetch），由调用方在响应收口用
    ledger.commit_and_release 精确结算。
    """
    try:
        res = _evaluate_impl(target_dir, method=method, url=url,
                             intent_id=intent_id, intent_owner=intent_owner,
                             category=category, attempt_id=attempt_id,
                             fencing_token=fencing_token,
                             role=role, body_text=body_text,
                             filenames=filenames, content_type=content_type,
                             request_key=request_key)
        if not isinstance(res, dict):
            return _deny("GUARD_INTERNAL_ERROR", "旁路硬闸返回非法结果",
                         "检查 capture.guard 与 core.policy", status=503)
        if not res.get("allowed"):
            res = _apply_deny_contract(res)
        return _redact_guard_result(res, fencing_token, attempt_id)
    except Exception as exc:
        return _deny("GUARD_INTERNAL_ERROR",
                     "旁路硬闸内部异常（已按 fail-closed 拒绝）：%s" % _scrub_text(exc, fencing_token, attempt_id),
                     "检查 scope/constraints/租约/限速状态存储；状态恢复前不放行",
                     status=503)


def _ensure_target_workspace_allowed(target_dir):
    """mproxy 由操作方以显式 APF_TARGET/--target 启动，该目录本身就是授权目标根；
    把 target_dir 自身追加进 APF_WORKSPACE（保留原默认允许根），避免 graph/ledger
    内部的 target_paths._check_workspace 在自定义目标路径下误抛 TARGET_OUTSIDE_WORKSPACE。
    """
    try:
        tdir = str(Path(target_dir).resolve())
        cur = str(os.environ.get("APF_WORKSPACE") or "").strip()
        if cur:
            parts = [p.strip() for p in cur.split(os.pathsep) if p.strip()]
        else:
            try:
                import runtime_env
                parts = [str(p) for p in runtime_env.workspace_roots()]
            except Exception:
                parts = []
        if tdir not in parts:
            parts.append(tdir)
            os.environ["APF_WORKSPACE"] = os.pathsep.join(parts)
    except Exception:
        pass


def _evaluate_impl(target_dir, method="GET", url="", intent_id="", intent_owner="",
                   category="", attempt_id="", fencing_token="",
                   role="Worker", body_text="", filenames=None, content_type="", request_key=""):
    """B2 `2-3` 固定过闸流水线（顺序固定、读写权威分离，详见 docs/OUTBOUND_ACCOUNTING.md）：

    1. URL / 2MB body 预检；category / static 判定与外层 project scope 匹配；
    2. 单次 graph.load 快照（claim 并发/epoch 在快照后由节点状态与 fencing 校验兜底）；
    3. target.intentId（租约 intent 归属、节点存在性）→ campaign/kill_switch（kill_switch 统一 HTTP 503，总纲字面 403 的偏离以 B2 红测契约为准并公开记录）；
    4. eff_role 推导 → 租约 HMAC 签名 / epoch / fencing_token（角色门同步校验：只认 X-APF-Role 声明与节点真实归属一致性，不信自报）；
    5. scope_schema.verify_scope_integrity（scope_mac HMAC + version 防回滚；失败统一 HTTP 503 SCOPE_ROLLBACK）；
    6. Policy.check（项目 Policy 权威：scheme → host/port scope → allowed_methods → host_policy → constraints → 项目内 rate）；
    7. intent_scope 派单收窄子集检查（字段存在但为空/非法一律 403 INTENT_SCOPE fail-closed，绝不退化为全项目 scope）；
    8. campaign / body constraints → ratelimit.acquire（统一限速接口）→ intent budget reserve（预占配额，失败返账）；
    9. 返回决策；mproxy 转发前剥离 X-APF-Fencing 与 X-APF-Attempt 等内部头，目标只收业务请求。
    """
    target_dir = Path(target_dir)
    _ensure_target_workspace_allowed(target_dir)
    method = str(method or "GET").upper()
    url = str(url or "")
    if not url:
        return _deny("BAD_URL", "空 URL", status=400)
    _b_enc = str(body_text or "").encode("utf-8")
    if len(_b_enc) > _MAX_GUARD_BODY_BYTES:
        if has_body_constraints(target_dir):
            return _deny("BODY_TOO_LARGE", "项目存在 body/keyword 约束，请求体超过 2MB 无法完整安检，按 fail-closed 拒绝",
                         "拆分请求或降低单包体大小", status=413, intent_id=intent_id)
        body_text = _b_enc[:_MAX_GUARD_BODY_BYTES].decode("utf-8", errors="replace")
    if not category:
        try:
            from . import recorder as _recorder
            category = _recorder.category(url)
        except Exception:
            category = "other"
    static = category in STATIC_CATEGORIES
    host = (urlparse(url).hostname or "").lower()

    # 单次 evaluate 只加载一次 graph 快照（完整性异常 fail-closed 503，绝不错误放行）。
    try:
        import graph as _graph
        nodes = _graph.load(target_dir) or {}
    except Exception as exc:
        return _deny("GRAPH_INTEGRITY", "graph 快照读取失败或完整性校验异常：%s" % exc,
                     "检查 target/graph.jsonl 是否损坏或被截断", status=503, intent_id=intent_id)
    node = nodes.get(str(intent_id or "")) if intent_id else None

    try:
        from core.contracts import Action, Target
        from core.policy import Policy
    except Exception as exc:
        return _deny("GUARD_BOOT", "加载 core.policy 失败：%s" % exc,
                     "检查 framework 目录与 Python 路径", status=503)
    try:
        target = Target.from_path(target_dir)
    except Exception as exc:
        return _deny("SCOPE_INVALID", "target.json/scope.json 解析失败：%s" % exc,
                     "检查 scope.json 必须是合法 JSON 对象且 hosts 为列表", status=503)
    if not isinstance(target.scope, dict):
        return _deny("SCOPE_INVALID", "scope 必须是 JSON 对象", status=503)
    if target.scope.get("_missing_scope_file"):
        return _deny("SCOPE_MISSING", "缺少 scope.json 文件，无法确定授权边界", status=503)
    if "hosts" in target.scope and not isinstance(target.scope.get("hosts"), list):
        return _deny("SCOPE_INVALID", "scope.hosts 必须是列表", status=503)
    # 固定过闸顺序 step1：kill_switch 最高优先（503，先于租约/fencing/scope/method/budget）
    if target.scope.get("kill_switch"):
        return _deny("KILL_SWITCH", "项目 scope.json 已开启 kill_switch（全局急停）",
                     "立即停止全部发包；由用户在确认现场安全后关闭 kill_switch", status=503, intent_id=intent_id)

    # 角色推导（总纲 1-1 618）：显式非默认 role 参数透传；role="Worker"（mproxy 固定传值）时按可信 node.owner 推导。
    # X-APF-Role 客户端请求头防伪造由 HTTP 入口 mitm_addon 负责（不采信该头，固定传 "Worker"）。
    eff_role = str(role or "Worker") or "Worker"
    owner_for_role = str(((node or {}).get("owner") if isinstance(node, dict) else "") or intent_owner or "")
    if eff_role == "Worker" and owner_for_role:
        low_o = owner_for_role.lower()
        if "verifier" in low_o:
            eff_role = "Verifier"
        elif "planner" in low_o:
            eff_role = "Planner"
        elif "worker" in low_o:
            eff_role = "Worker"

    fencing = "not_checked"
    fmode = fencing_mode()
    if intent_id:
        iid_key = str(intent_id)
        pl_node = (node.get("payload") or {}) if isinstance(node, dict) else {}
        has_sig = bool(str(pl_node.get("lease_sig") or "").strip())
        sig_mode = str(os.environ.get("APF_LEASE_SIG_MODE") or "enforce_new").strip().lower()
        if has_sig:
            import lease_auth as _lease_auth
            ok_sig, why_sig = _lease_auth.verify_lease(node)
            if not ok_sig:
                return _deny("LEASE_SIG_INVALID",
                             "租约 lease_sig 校验失败（%s）：租约快照被篡改或本代理未持有正确 lease_key"
                             % why_sig,
                             "确认后端与 mproxy 持有同一 lease_key 后重新 attach，勿修改 graph.jsonl",
                             status=409, intent_id=intent_id, fencing_mode=fmode)
            try:
                ep = int(pl_node.get("lease_epoch") or 0)
            except Exception:
                ep = 0
            hw = _EPOCH_HIGH_WATER.get(iid_key)
            if hw is not None and ep < hw:
                return _deny("LEASE_EPOCH_ROLLBACK",
                             "租约 lease_epoch=%d 低于本代理已见高水位 %d（graph.jsonl 疑似被截断回滚）"
                             % (ep, hw),
                             "停止发包并联系 Leader 重新派单；不得截断 graph.jsonl 复活旧租约",
                             status=409, intent_id=intent_id, fencing_mode=fmode)
            if len(_EPOCH_HIGH_WATER) > 4096:
                _EPOCH_HIGH_WATER.clear()
            _EPOCH_HIGH_WATER[iid_key] = ep
        elif sig_mode == "enforce_all":
            return _deny("LEASE_UNSIGNED",
                         "APF_LEASE_SIG_MODE=enforce_all 下未携带 lease_sig 的租约一律拒绝",
                         "请使用受 lease_key 签名保护的 Planner 派单租约重新 attach",
                         status=409, intent_id=intent_id, fencing_mode=fmode)

        fres = _check_fencing(target_dir, intent_id, intent_owner,
                              attempt_id, fencing_token, nodes=nodes)
        if fres is not None:
            if not fres.get("allowed"):
                return fres
            fencing = str(fres.get("fencing") or "ok")
    elif not intent_id:
        required, detail = _missing_intent_fencing_required(target_dir, nodes=nodes)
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

    # 固定过闸顺序 step5：scope_mac 完整性/版本防回滚（在策略与 intent_scope 之前，503 fail-closed）
    try:
        import scope_schema as _ss
        ok_integ, code_integ = _ss.verify_scope_integrity(str(target_dir), target.scope)
        if not ok_integ:
            return _deny("SCOPE_ROLLBACK",
                         "scope.json 完整性/版本水位校验失败（%s）：疑似手工篡改或旧版本回滚" % code_integ,
                         "停止发包并联系 Planner/用户通过合法 Scope Grant 重新签发 scope.json；禁止手工篡改",
                         status=503, intent_id=intent_id)
    except Exception as exc:
        return _deny("SCOPE_INVALID", "scope 完整性校验异常（已按 fail-closed 拒绝）：%s" % exc,
                     "检查 scope.json 与 scope_schema.py", status=503, intent_id=intent_id)

    # 统一策略（Policy.check 内部顺序：kill switch → scope host/scheme → method → host_policy → constraints → rate 预检）
    params = {"url": url, "method": method, "role": eff_role}
    if body_text:
        params["body_text"] = str(body_text)
        params["body"] = str(body_text)
    if filenames:
        params["filenames"] = [str(x) for x in filenames]
    if content_type:
        params["content_type"] = str(content_type)
    action = Action(id="capture-proxy", kind="http", params=params)
    policy = Policy(target)
    dec = policy.check(action, skip_rate=False)
    if not getattr(dec, "allowed", False):
        try:
            pst = int(getattr(dec, "status", None) or 403)
        except Exception:
            pst = 403
        if not (400 <= pst <= 599):
            pst = 403
        return _deny(dec.code or "POLICY_DENIED", dec.reason or "策略拒绝",
                     getattr(dec, "hint", "") or "",
                     status=pst,
                     policy=dec.to_dict() if hasattr(dec, "to_dict") else {})

    # 已过外层项目 scope 后校验 intent_scope 派单收窄子集（path 与 method）
    pl_is = (node.get("payload") or {}) if isinstance(node, dict) else {}
    _has_is_field = isinstance(pl_is, dict) and ("intent_scope" in pl_is) and (pl_is.get("intent_scope") is not None)
    i_scope = pl_is.get("intent_scope") if isinstance(pl_is, dict) else None
    if _has_is_field:
        if not isinstance(i_scope, dict) or not isinstance(i_scope.get("endpoints"), list) or not i_scope.get("endpoints"):
            return _deny("INTENT_SCOPE", "派单 intent_scope 字段存在但为空/非法，拒绝退化为全项目 scope 放行",
                         "请由 Planner 下发合法非空 intent_scope.endpoints 或重新派单", status=403, intent_id=intent_id)
        try:
            is_norm = _ss.as_canonical_scope(i_scope)
            is_chk = _ss.check_endpoint_scope(url, is_norm)
            if not is_chk.get("allowed"):
                return _deny("INTENT_SCOPE",
                             "请求超出本 intent 的 intent_scope 收窄范围：%s" % (is_chk.get("reason") or ""),
                             "只请求本 intent 派单 intent_scope 内的端点与路径；需要新路径请回报 Planner",
                             status=403, intent_id=intent_id)
            im_chk = _ss.check_method_scope(url, method, is_norm)
            if not im_chk.get("allowed"):
                return _deny("INTENT_SCOPE",
                             "请求方法超出本 intent 的 intent_scope 允许方法（%s）" % method,
                             "使用 intent_scope 允许的只读方法，或联系 Planner 调整意图授权", status=403, intent_id=intent_id)
        except Exception as exc:
            return _deny("INTENT_SCOPE", "intent_scope 评估异常（fail-closed）：%s" % exc,
                         "由 Planner 重新派单并下发合法 intent_scope", status=403, intent_id=intent_id)

    scope = target.scope or {}
    rate = scope.get("rate_limit") or {}
    gap = float(rate.get("min_interval_seconds") or scope.get("min_gap") or 0)
    window = float(rate.get("window_seconds") or 0)
    limit = int(rate.get("window_max_requests") or 0)
    rate_enforced = False

    # campaign 状态（已过 kill_switch/lease/fencing/scope/method/intent_scope）
    try:
        import campaign as _campaign
        cg = _campaign.guard(target_dir, host=host)
    except Exception as exc:
        return _deny("CAMPAIGN_STATE_UNAVAILABLE",
                     "campaign 状态检查异常，已 fail-closed 拒绝：%s" % exc,
                     "检查 campaign 状态文件并确认未处于 STOP/PAUSE", status=503)
    if isinstance(cg, dict) and not cg.get("ok"):
        try:
            cst = int(cg.get("status") or 403)
        except Exception:
            cst = 403
        if not (400 <= cst <= 599):
            cst = 403
        return _deny(cg.get("code") or "CAMPAIGN_STOPPED",
                     cg.get("reason") or "campaign 当前不允许发包",
                     "查看 body.py campaign status；先修通道/时间盒并由 Leader 执行 campaign resume",
                     status=cst, campaign=cg)

    # 3) host 级限速原子占坑：静态走独立 lane='capture-static'（不污染 capture-proxy 的 gap 计时）。
    if gap > 0 or (window > 0 and limit > 0):
        lane = "capture-static" if static else "capture-proxy"
        try:
            import ratelimit as _ratelimit
            rres = _ratelimit.acquire(
                target, url,
                gap=(0.0 if static else gap),
                window=(0.0 if static else window),
                limit=(0 if static else limit),
                wait=0.0, lane=lane)
        except Exception as exc:
            return _deny("RATE_STATE", "host 级限速状态不可用：%s" % exc,
                         "检查 target/state 目录可写性", status=503)
        if not rres.get("ok"):
            holder = rres.get("holder") or {}
            return _deny(rres.get("code") or "RATE",
                         rres.get("reason") or "host 级限速拒绝",
                         "等待 %.2fs 后重试（旁路请求不会排队）"
                         % float(rres.get("retry_after") or 0),
                         status=429,
                         host=rres.get("host") or "",
                         retry_after=rres.get("retry_after"),
                         holder=holder)
        rate_enforced = True

    # 4) intent 预算原子预留：显式 scope.intent_budget（含 0）覆盖 quota_probes；
    #    静态记 evidence_fetch 并独立 lane，默认不占 probe 配额但显式 intent_budget 仍约束。
    reservation_id = ""
    ledger_class = "evidence_fetch" if static else "probe"
    if intent_id:
        import ledger as _ledger
        scope_has_ib = "intent_budget" in scope
        scope_ib = None
        if scope_has_ib:
            try:
                scope_ib = max(0, int(scope.get("intent_budget") or 0))
            except Exception:
                scope_ib = 0
        if scope_ib == 0:
            return _deny(
                "INTENT_BUDGET_EXCEEDED",
                "显式 scope.intent_budget=0：该 intent 当前配额为 0（含静态资源），禁止发包",
                "配额耗尽：立即停止该 intent 发包并调用 armament_finish 报告 Planner 申请追加预算",
                status=403, action="request_budget", retryable=False, retry_after=0, intent_id=intent_id)
        node_for_reserve = None
        if isinstance(node, dict):
            node_for_reserve = dict(node)
            pl_r = dict(node.get("payload") or {})
            if scope_ib is not None and scope_ib > 0:
                pl_r["quota_probes"] = scope_ib
            node_for_reserve["payload"] = pl_r
        skip_quota = (static and scope_ib is None)
        try:
            reservation_id = _ledger.reserve(
                target_dir, need=1, key=str(request_key or ""), ttl=180.0,
                evidence=skip_quota, intent_id=str(intent_id), node=node_for_reserve) or ""
        except Exception as exc:
            if isinstance(exc, TimeoutError) or type(exc).__name__ == "LedgerLockTimeout":
                return _deny("BUDGET_BUSY", "预算锁忙（超时未获取 budget 锁），请短暂退避后重试：%s" % exc,
                             "等待 0.2s 后重试；不要绕过代理直连目标", status=429,
                             retry_after=0.2, intent_id=intent_id)
            if "INTENT_BUDGET_EXCEEDED" in str(exc):
                try:
                    _ib = _ledger.intent_budget(target_dir, str(intent_id))
                    _budget_alert(target_dir, str(intent_id), "exhausted",
                                  int(_ib.get("quota") or 0), int(_ib.get("used_actual") or 0),
                                  int(_ib.get("reserved") or 0), owner=str(intent_owner or ""))
                except Exception:
                    pass
                return _deny(
                    "INTENT_BUDGET_EXCEEDED",
                    "意图预算已用尽：%s" % str(exc)[:240],
                    "配额耗尽：立即停止该 intent 重试并调用 armament_finish 报告 Planner 追加预算",
                    status=403, action="request_budget", retryable=False, retry_after=0, intent_id=intent_id)
            return _deny("BUDGET_STATE", "intent 预算预留失败：%s" % exc,
                         "检查 ledger.py / state 目录权限与可写性", status=503, intent_id=intent_id)

    return {"schema": SCHEMA, "allowed": True, "code": "OK",
            "reason": "allowed", "method": method, "url": url,
            "host": host, "category": category, "static": static,
            "intent_id": intent_id, "intent_owner": intent_owner,
            "rate_enforced": rate_enforced, "fencing": fencing,
            "fencing_mode": fmode,
            "checks": [dict(c) for c in (getattr(dec, "checks", None) or []) if isinstance(c, dict)],
            "ledger_class": ledger_class, "reservation_id": reservation_id,
            "charge_quota": bool(reservation_id and not skip_quota),
            "role": eff_role}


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
            return False
        # 先写事件；只有事件写成功后才落去重标记（避免事件写失败后永久抑制该告警）。
        try:
            import events as _events
            _events.append(target_dir, "budget_threshold",
                           {"id": intent_id, "level": level, "quota": int(quota),
                            "used": int(used), "reserved": int(held),
                            "owner": owner,
                            "ratio": round(float(used + held) / max(1, int(quota)), 3)},
                           actor="capture-guard", ref=intent_id)
        except Exception:
            return False
        cur.update({"level": level, "quota": int(quota), "used": int(used),
                    "reserved": int(held),
                    "at": time.strftime("%Y-%m-%dT%H:%M:%S")})
        data[intent_id] = cur
        try:
            tmp = p.with_name(p.name + ".tmp.%d" % os.getpid())
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(str(tmp), str(p))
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
    """生成返回给客户端的拦截 JSON 正文（bytes）：含 code/status/reason/fix/action/retryable/retry_after，不含内部计数。"""
    norm = _apply_deny_contract(res if isinstance(res, dict) else {})

    def _clean_txt(v):
        s = str(v or "")
        s = re.sub(r"(?i)quota", "配额", s)
        s = re.sub(r"(?i)used", "已用", s)
        return s

    payload = {
        "ok": False, "blocked_by": "apf-capture-guard",
        "code": str(norm.get("code") or "DENIED"),
        "status": int(norm["status"]),
        "reason": _clean_txt(norm["reason"]),
        "fix": _clean_txt(norm["fix"]),
        "action": norm["action"],
        "retryable": norm["retryable"],
        "retry_after": norm["retry_after"],
        "intent_id": str(norm.get("intent_id") or ""),
    }
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")
