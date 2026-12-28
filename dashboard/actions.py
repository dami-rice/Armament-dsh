#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dashboard.actions —— 本地控制台写接口的业务实现（v8.4）。

所有函数都在本机 target 目录上操作，返回 JSON 可序列化 dict。
控制台操作者记为 dashboard-user，写入审计事件（events.jsonl）与
控制台动作日志（state/dashboard-actions.jsonl）。
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import body_api  # noqa: E402
import events  # noqa: E402
import goals as goals_mod  # noqa: E402
import ledger  # noqa: E402
import roles_runtime  # noqa: E402
import target_paths  # noqa: E402

ALLOWED_METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")


def _normalize_scope_host(raw, existing_scheme_by_host=None, default_scheme="http"):
    """把 host:port / 域名 / URL 规范化为 (host:port, scheme)。

    - www.example.com -> www.example.com:443 (https)
    - https://www.example.com -> www.example.com:443 (https)
    - http://example.com -> example.com:80 (http)
    - localhost:8081 -> localhost:8081，保留既有/默认 scheme（默认 http）
    """
    exist = existing_scheme_by_host if isinstance(existing_scheme_by_host, dict) else {}
    v = str(raw or "").strip()
    if not v:
        raise ValueError("资产范围不能为空")
    if any(ch.isspace() for ch in v):
        raise ValueError("资产范围不能包含空格：%s" % v)
    has_scheme = "://" in v
    if has_scheme:
        parsed = urlsplit(v)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise ValueError("只支持 http/https 资产范围：%s" % v)
    else:
        parsed = urlsplit("//" + v)
        scheme = ""
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        raise ValueError("无法识别资产范围：%s" % v)
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("资产范围端口无效：%s" % v)
    if not has_scheme:
        if port is not None:
            key = ("[%s]:%d" % (host, port)) if ":" in host else ("%s:%d" % (host, port))
            if key in exist:
                scheme = str(exist.get(key) or default_scheme)
            elif port == 443:
                scheme = "https"
            elif port == 80:
                scheme = "http"
            else:
                scheme = str(default_scheme or "http")
        else:
            is_local = (host == "localhost" or bool(re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host))
                        or ":" in host)
            scheme = str(exist.get(host) or (default_scheme if is_local else "https") or "http")
        if port is None:
            port = 443 if scheme == "https" else 80
    else:
        if port is None:
            port = 443 if scheme == "https" else 80
    if port < 1 or port > 65535:
        raise ValueError("资产范围端口超出范围：%s" % v)
    host_out = ("[%s]" % host) if ":" in host and not host.startswith("[") else host
    return "%s:%d" % (host_out, port), scheme


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _atomic_json(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp.%d" % os.getpid())
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _read_json(path: Path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _audit(target, action, detail=None):
    try:
        p = Path(target_paths.target_dir(target)) / "state" / "dashboard-actions.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        row = {"ts": _now(), "by": "dashboard-user", "action": action,
               "detail": detail or {}}
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _spawn_pending_path(target):
    return Path(target_paths.target_dir(target)) / "state" / "dashboard-spawn-pending.json"


def _leader_consumer_path(target):
    return Path(target_paths.target_dir(target)) / "state" / "leader-spawn-consumer.json"


@contextmanager
def _spawn_lock(target):
    """与 spawn_consumer.py 共用同一把跨进程读改写锁。"""
    lock_path = Path(target_paths.target_dir(target)) / ".dashboard-spawn.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(str(lock_path), "a+", encoding="utf-8") as fh:
        with ledger._FileLock(fh):
            yield


def _leader_consumer_status(target, max_age=90.0):
    """读取 Leader 自动拉起守护心跳；不在线时 auto_spawn=False。"""
    hb = _read_json(_leader_consumer_path(target), {}) or {}
    try:
        age = max(0.0, time.time() - float(hb.get("last_seen_epoch") or 0))
    except Exception:
        age = 1e12
    alive = bool(hb) and age <= float(max_age)
    return {
        "alive": alive,
        "consumer": str(hb.get("consumer") or ""),
        "state": str(hb.get("state") or ""),
        "last_seen": str(hb.get("last_seen") or ""),
        "age_seconds": None if age > 1e11 else round(age, 1),
    }


def _write_spawn_pending(target, role, card, action="add_worker"):
    p = _spawn_pending_path(target)
    now = _now()
    with _spawn_lock(target):
        data = _read_json(p, {}) or {}
        if not isinstance(data, dict):
            data = {}
        data.setdefault("schema", "dashboard-spawn-pending/v1")
        cards = data.get("cards") if isinstance(data.get("cards"), dict) else {}
        # 只保存 Leader 拉起所需的启动卡；控制台快照永不返回 nonce。
        saved = dict(card)
        saved["role"] = str(role)
        saved["request_id"] = os.urandom(8).hex()
        saved["requested_at"] = now
        saved["requested_action"] = str(action or "add_worker")
        cards[str(role)] = saved
        data["cards"] = cards
        data["updated_at"] = now
        _atomic_json(p, data)
    return saved


def adjust_budget(target, intent_id, extend=100, reason="用户从控制台追加", resume=False, grant_id=""):
    import grants as _grants
    iid = str(intent_id or "").strip()
    if not iid:
        raise ValueError("缺少 intent_id")
    try:
        ext = int(extend)
    except Exception:
        raise ValueError("追加数量必须是整数")
    if ext <= 0:
        raise ValueError("追加数量必须 > 0")

    def _do_adjust():
        out = body_api.intent_budget_adjust(
            str(target), iid, extend=ext,
            reason=(str(reason or "").strip() or "用户从控制台追加"),
            by="dashboard-user", resume=bool(resume))
        _audit(target, "budget_adjust", {"intent_id": iid, "extend": ext,
                                         "reason": reason, "resume": bool(resume)})
        return {"schema": "dashboard-action/v1", "ok": True, "action": "budget_adjust",
                "intent_id": iid, "old_quota": out.get("old_quota"),
                "quota": out.get("quota"), "delta": out.get("delta"),
                "state": out.get("state")}

    return _grants.run_budget_grant_transaction(str(target), grant_id, iid, ext, _do_adjust)


def pause_intent(target, intent_id, reason="用户从控制台暂停"):
    iid = str(intent_id or "").strip()
    if not iid:
        raise ValueError("缺少 intent_id")
    out = body_api.intent_pause(str(target), iid, reason=str(reason or ""),
                                by="dashboard-user")
    _audit(target, "intent_pause", {"intent_id": iid, "reason": reason})
    return {"schema": "dashboard-action/v1", "ok": True, "action": "intent_pause",
            "intent_id": iid, "state": "paused" if out.get("ok") else "unknown"}


def add_worker(target, n=1, session=""):
    try:
        n = max(1, min(8, int(n or 1)))
    except Exception:
        n = 1
    out = roles_runtime.add_workers(str(target), n=n, session=str(session or ""))
    added = out.get("added") or []
    if added:
        try:
            roles_runtime.mark_spawn(str(target), added, ttl=300)
        except Exception:
            pass
    for card in (out.get("cards") or []):
        _write_spawn_pending(target, card.get("role") or "", card, action="add_worker")
    events.append(target, "worker_added",
                  {"added": added, "workers": out.get("workers") or []},
                  actor="dashboard-user")
    _audit(target, "add_worker", {"added": added})
    consumer = _leader_consumer_status(target)
    auto = bool(consumer.get("alive"))
    if auto:
        message = ("已生成启动卡并通知 Leader 自动拉起守护（%s）；守护会创建独立 Worker 子代理，"
                   "hello 后自动在线。" % (consumer.get("consumer") or "leader-watch"))
    else:
        message = ("已生成启动卡并写入 state/dashboard-spawn-pending.json；"
                   "未检测到 Leader 自动拉起守护在线，等待 Leader 拉起；hello 后自动变为在线。")
    return {"schema": "dashboard-action/v1", "ok": True, "action": "add_worker",
            "added": added, "workers": out.get("workers") or [],
            "worker_pool_size": out.get("worker_pool_size"),
            "pending": True, "auto_spawn": auto,
            "leader_consumer": consumer,
            "message": message}


def rotate_role(target, role, agent="", ttl=0):
    role = str(role or "").strip()
    if not role:
        raise ValueError("缺少 role")
    out = roles_runtime.rotate(str(target), role, agent=str(agent or ""), ttl=ttl or None)
    card = out.get("card") or {}
    if card:
        _write_spawn_pending(target, card.get("role") or role, card, action="rotate_role")
    events.append(target, "role_changed",
                  {"role": role, "action": "rotate",
                   "pending": bool(out.get("spawning"))},
                  actor="dashboard-user")
    _audit(target, "rotate_role", {"role": role, "agent": str(agent or "")})
    consumer = _leader_consumer_status(target)
    auto = bool(consumer.get("alive"))
    if auto:
        message = ("已重签 %s 并通知 Leader 自动拉起守护（%s）；新代理 hello 后自动在线。"
                   % (role, consumer.get("consumer") or "leader-watch"))
    else:
        message = "已重签 %s 并生成启动卡；未检测到 Leader 自动拉起守护，等待 Leader 拉起后在线。" % role
    return {"schema": "dashboard-action/v1", "ok": True, "action": "rotate_role",
            "role": role, "agent_slot": out.get("agent_slot") or agent,
            "prompt_rev": card.get("prompt_rev") or roles_runtime.PROMPT_REV,
            "pending": True, "auto_spawn": auto,
            "leader_consumer": consumer,
            "message": message}


def remind_planner(target, message="", kind="remind"):
    text = str(message or "").strip()
    if not text:
        text = ("[remind] 控制台提醒：请立刻查看队列与最新事件，补足可领取意图；"
                "如低收益请换攻击面或发阻塞清单。")
    rec = {}
    msg_err = ""
    try:
        import msg as msg_mod
        rec = msg_mod.append(str(target), "status", "dashboard-user", "Planner",
                             text, ref="dashboard-remind") or {}
    except Exception as exc:  # noqa: BLE001
        msg_err = str(exc)
    deduped = bool(rec.get("deduped"))
    seq = int(rec.get("seq") or 0)
    if not deduped:
        events.append(target, "control",
                      {"action": "remind_planner", "text": text[:300],
                       "message_seq": seq},
                      actor="dashboard-user")
        _audit(target, "remind_planner", {"text": text[:300], "message_seq": seq})
    if msg_err:
        msg_txt = "提醒未写入 Planner 收件箱：%s" % msg_err
    elif deduped:
        msg_txt = "刚提醒过，同一条消息已在 Planner 收件箱（seq %d），未重复写入" % seq
    else:
        msg_txt = "已写入 Planner 收件箱（seq %d）；Planner 读取/响应后卡片状态会自动更新" % seq
    return {"schema": "dashboard-action/v1", "ok": not bool(msg_err),
            "action": "remind_planner", "message_seq": seq,
            "deduped": deduped, "message": msg_txt}


def _sync_constraints_methods(target, methods):
    """把 mission 来源的 method 约束同步为 scope.allowed_methods 口径。

    MISSION.md 解析出的 `allow method read_only` 会在 constraints.evaluate 中收窄
    方法；若只改 scope.json，POST 仍会被 CONSTRAINT_NOT_IN_ALLOW 挡住。仅调整
    source=mission 且非 write_auth/exception 的 method 规则，人工规则保持不动。
    """
    import constraints as cons_mod
    cons = cons_mod.load(str(target))
    if not isinstance(cons, dict) or cons.get("broken"):
        return False
    allow = cons.get("allow") if isinstance(cons.get("allow"), list) else []
    wanted = [str(m).upper() for m in methods]
    read_only = {"GET", "HEAD", "OPTIONS"}
    method_values = read_only | {"POST", "PUT", "PATCH", "DELETE"}
    target_val = "read_only" if set(wanted) <= read_only else wanted
    changed = False
    new_allow = []
    for r in allow:
        if not isinstance(r, dict):
            new_allow.append(r)
            continue
        old_val = r.get("value")
        vals = ([str(x).upper() for x in old_val] if isinstance(old_val, (list, tuple))
                else [str(old_val).upper()])
        is_mission_method = (str(r.get("kind") or "") == "method"
                             and str(r.get("source") or "") == "mission"
                             and not r.get("write_auth") and not r.get("exception"))
        is_gate = (any(v in ("READ_ONLY", "READONLY", "SAFE") for v in vals)
                   or (vals and all(v in method_values for v in vals)))
        if is_mission_method and is_gate:
            # 保留原规则字段，只换 value；why 标注同步来源便于审计。
            if r.get("value") != target_val:
                nr = dict(r)
                nr["value"] = target_val
                nr["why"] = "mission_update 同步 scope.allowed_methods"
                new_allow.append(nr)
                changed = True
                continue
        new_allow.append(r)
    if changed:
        cons["allow"] = new_allow
        cons_mod.save(str(target), cons)
    return changed


def update_mission(target, payload, by="dashboard-user"):
    """编辑任务合同：目标/范围 hosts/允许方法/禁止行为/注意事项。

    修改范围属于授权变更：控制台要求前端二次确认；后端只校验格式与写审计。
    写入 mission.json（contract + version）、scope.json、goals.json、
    constraints.json（dashboard-mission 来源的 keyword deny）。
    """
    if not isinstance(payload, dict):
        raise ValueError("任务合同必须是对象")
    tpath = Path(target_paths.target_dir(target))
    mission_p = target_paths.mission_json_path(target)
    scope_p = tpath / "scope.json"
    goals_p = tpath / "goals.json"

    mission = _read_json(mission_p, {}) or {}
    if not isinstance(mission, dict):
        mission = {}
    scope = _read_json(scope_p, {}) or {}
    if not isinstance(scope, dict):
        scope = {}
    contract = mission.get("contract") if isinstance(mission.get("contract"), dict) else {}
    goals_doc = goals_mod._read(str(target)) if hasattr(goals_mod, "_read") else _read_json(goals_p, {})
    if not isinstance(goals_doc, dict):
        goals_doc = {"schema": getattr(goals_mod, "SCHEMA", "goals/v1"), "goals": []}

    scope_payload = payload.get("scope") if isinstance(payload.get("scope"), dict) else {}
    recognized = any(k in payload for k in ("goals", "forbidden", "notes", "hosts",
                                            "allow_methods", "allowed_methods"))
    recognized = recognized or any(k in scope_payload for k in (
        "hosts", "allow_methods", "allowed_methods", "methods"))
    if not recognized:
        raise ValueError("没有可更新的字段：支持 goals/hosts/allow_methods/forbidden/notes，"
                         "或 scope={hosts, allow_methods}")

    # ---- goals ----
    goals_in = payload.get("goals")
    old_goals = list(goals_doc.get("goals") or [])
    old_by_id = {str(g.get("id") or ""): g for g in old_goals if isinstance(g, dict)}
    if isinstance(goals_in, list):
        new_goals = []
        for idx, g in enumerate(goals_in):
            if isinstance(g, str):
                g = {"text": g}
            if not isinstance(g, dict):
                continue
            text = str(g.get("text") or "").strip()
            if not text:
                continue
            metric = str(g.get("metric") or "").strip()
            gid = str(g.get("id") or "").strip()
            if gid and gid in old_by_id:
                merged = dict(old_by_id[gid])
                merged["text"] = text
                merged["metric"] = metric
                new_goals.append(merged)
            else:
                fresh = goals_mod._goal(text, metric=metric)
                new_goals.append(fresh)
        if not new_goals:
            raise ValueError("任务合同至少保留 1 个目标")
        goals_doc["goals"] = new_goals

    # ---- scope ----
    hosts_in = payload.get("hosts") if "hosts" in payload else scope_payload.get("hosts")
    if "allow_methods" in payload:
        methods_in = payload.get("allow_methods")
    elif "allowed_methods" in payload:
        methods_in = payload.get("allowed_methods")
    elif "allow_methods" in scope_payload:
        methods_in = scope_payload.get("allow_methods")
    elif "allowed_methods" in scope_payload:
        methods_in = scope_payload.get("allowed_methods")
    else:
        methods_in = scope_payload.get("methods")
    if isinstance(hosts_in, list):
        hosts = []
        old_scheme_map = scope.get("scheme_by_host") if isinstance(scope.get("scheme_by_host"), dict) else {}
        new_scheme_map = {}
        default_scheme = str(scope.get("scheme") or "http")
        for h in hosts_in:
            try:
                v, scheme = _normalize_scope_host(h, old_scheme_map, default_scheme)
            except ValueError as exc:
                raise ValueError(str(exc))
            if v not in hosts:
                hosts.append(v)
                new_scheme_map[v] = scheme
        if not hosts:
            raise ValueError("范围至少保留 1 个 host:port")
        scope["hosts"] = hosts
        scope["scheme_by_host"] = {
            k: str(v) for k, v in old_scheme_map.items() if k in hosts
        }
        scope["scheme_by_host"].update(new_scheme_map)
        # 清掉不在新 hosts 中的 host_policies，避免旧授权残留。
        hp = scope.get("host_policies")
        if isinstance(hp, dict):
            scope["host_policies"] = {k: v for k, v in hp.items() if k in hosts}
    if isinstance(methods_in, list):
        methods = []
        for m in methods_in:
            v = str(m or "").strip().upper()
            if not v:
                continue
            if v not in ALLOWED_METHODS:
                raise ValueError("不支持的 HTTP 方法：%s" % v)
            if v not in methods:
                methods.append(v)
        if not methods:
            raise ValueError("允许方法至少保留 1 个")
        scope["allowed_methods"] = methods
        _sync_constraints_methods(target, methods)

    # ---- forbidden → constraints(dashboard-mission keyword deny) ----
    forbidden_in = payload.get("forbidden")
    forbidden_provided = "forbidden" in payload and forbidden_in is not None
    if isinstance(forbidden_in, str):
        forbidden_in = [x.strip() for x in forbidden_in.splitlines() if x.strip()]
    if forbidden_provided and not isinstance(forbidden_in, list):
        raise ValueError("forbidden 必须是字符串数组或换行字符串")
    forbidden = []
    if forbidden_provided:
        for x in forbidden_in:
            v = str(x or "").strip()
            if v and v not in forbidden:
                forbidden.append(v[:120])
        try:
            import constraints as cons_mod
            cons = cons_mod.load(str(target))
            deny = []
            for r in (cons.get("deny") or []):
                if isinstance(r, dict) and str(r.get("source") or "") == "dashboard-mission" \
                        and str(r.get("kind") or "") == "keyword":
                    continue
                deny.append(r)
            cons["deny"] = deny
            cons_mod.save(str(target), cons)
            for v in forbidden:
                cons_mod.add(str(target), "keyword", v, side="deny",
                             why="控制台任务合同禁止行为",
                             source="dashboard-mission")
        except Exception as exc:
            raise ValueError("同步禁止行为约束失败：%s" % exc)
    else:
        for src in (contract.get("forbidden"), mission.get("forbidden")):
            for x in (src or []):
                if isinstance(x, str) and x.strip() and x not in forbidden:
                    forbidden.append(x.strip()[:120])

    # ---- notes / version ----
    notes = str(payload.get("notes") or "").strip() if "notes" in payload else ""
    if "notes" in payload:
        contract["notes"] = notes
    contract["goals"] = [{"id": g.get("id"), "text": g.get("text"), "metric": g.get("metric") or ""}
                         for g in (goals_doc.get("goals") or [])]
    if scope.get("schema_version") == "scope/v4":
        import scope_schema as _ss_contract
        _lv_contract = _ss_contract.legacy_view_for_target_scope(scope)
        _contract_hosts = list(_lv_contract.get("hosts") or [])
        _contract_methods = list(_lv_contract.get("allowed_methods") or [])
    else:
        _contract_hosts = list(scope.get("hosts") or [])
        _contract_methods = list(scope.get("allowed_methods") or [])
    contract["scope"] = {"hosts": _contract_hosts,
                         "allow_methods": _contract_methods}
    contract["forbidden"] = forbidden
    try:
        old_ver = int(mission.get("version") or 1)
    except Exception:
        old_ver = 1
    mission["contract"] = contract
    mission["forbidden"] = forbidden
    mission["version"] = old_ver + 1
    mission["updated_at"] = _now()
    mission["updated_by"] = str(by or "dashboard-user")

    with ledger.exclusive(str(target), "mission"):
        _atomic_json(mission_p, mission)
        _atomic_json(scope_p, scope)
        _atomic_json(goals_p, goals_doc)
    events.append(target, "mission_updated",
                  {"version": mission["version"], "hosts": _contract_hosts,
                   "allow_methods": _contract_methods,
                   "forbidden": forbidden},
                  actor=by)
    _audit(target, "update_mission", {"version": mission["version"],
                                      "hosts": _contract_hosts,
                                      "methods": _contract_methods})
    return {"schema": "dashboard-action/v1", "ok": True, "action": "update_mission",
            "version": mission["version"],
            "hosts": list(scope.get("hosts") or []),
            "allow_methods": list(scope.get("allowed_methods") or []),
            "message": "任务合同已保存为版本 %d" % mission["version"]}


# ---------------------------------------------------------------------------
# DSH Worker 回写接口（v8.4.6-dsh）
# 这些接口只服务 DSH 宿主工具，不接受任意模型输入直接构造命令；所有写入都
# 通过 Armament body_api 完成（复用 intent owner / evidence seal / event 机制），
# 让 DSH Worker 的领取、证据与收尾真实出现在仪表盘时间线和意图状态里。
# ---------------------------------------------------------------------------
DSH_AGENT_RE = re.compile(r"^dsh:[A-Za-z0-9_.-]{1,112}$")
DSH_SENSITIVE_KEYS = {
    "token", "role_token", "role-token", "authorization", "cookie", "set-cookie",
    "password", "passwd", "api_key", "apikey", "secret", "worker_token",
    "worker-token", "credential", "credentials",
}


def _dsh_agent(raw):
    agent = str(raw or "").strip()
    if not DSH_AGENT_RE.fullmatch(agent):
        raise ValueError("agent 必须是 dsh:<字母数字._->（3-118 字符）")
    return agent


def _dsh_intent_id(raw):
    iid = str(raw or "").strip()
    if not iid or len(iid) > 120 or any(ch.isspace() for ch in iid):
        raise ValueError("缺少或非法的 intent_id")
    return iid


def _dsh_clean_value(value, depth=0):
    """裁剪 DSH 回写载荷并剔除凭据字段，防止证据里写入不必要的秘密。"""
    if depth > 4:
        return "[已截断]"
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        return value[:4000]
    if isinstance(value, list):
        return [_dsh_clean_value(v, depth + 1) for v in value[:30]]
    if isinstance(value, dict):
        out = {}
        for k, v in list(value.items())[:40]:
            key = str(k)
            if key.strip().lower() in DSH_SENSITIVE_KEYS:
                continue
            out[key[:80]] = _dsh_clean_value(v, depth + 1)
        return out
    return str(value)[:500]


DSH_DEFAULT_LEASE_TTL = 600
DSH_MIN_LEASE_TTL = 60
DSH_MAX_LEASE_TTL = 7200


def _dsh_lease_ttl(ttl):
    """DSH 默认 600 秒正租约；ttl<=0 或缺省不再表示永久不回收。"""
    try:
        ttl_i = int(ttl) if ttl not in (None, "") else DSH_DEFAULT_LEASE_TTL
    except Exception:
        ttl_i = DSH_DEFAULT_LEASE_TTL
    if ttl_i <= 0:
        ttl_i = DSH_DEFAULT_LEASE_TTL
    return max(DSH_MIN_LEASE_TTL, min(DSH_MAX_LEASE_TTL, ttl_i))


def _dsh_assignment_view(target, node, include_token=False):
    node = node or {}
    payload = node.get("payload") or {}
    iid = node.get("id") or ""
    ib = ledger.intent_budget(target, iid) if iid else {}
    return {
        "intent_id": iid,
        "owner": node.get("owner") or "",
        "state": node.get("state") or "",
        "assignment_id": str(payload.get("assignment_id") or ""),
        "assignment_state": str(payload.get("assignment_state") or ""),
        "attempt_id": str(payload.get("attempt_id") or ""),
        "fencing_token": str(payload.get("fencing_token") or "") if include_token else "",
        "fencing_epoch": int(payload.get("fencing_epoch") or 0),
        "attempts": int(payload.get("attempts") or 0),
        "quota": int(ib.get("quota") or 0),
        "used": int(ib.get("used_actual") or 0),
        "used_actual": int(ib.get("used_actual") or 0),
        "used_reported": int(ib.get("used_reported") or 0),
        "remaining": ib.get("remaining"),
        "reconcile_warning": str(ib.get("reconcile_warning") or ""),
    }


def dsh_assign(target, intent_id, planner="", request_id="", worker_hint="", intent_scope=None):
    """Planner 单写者派单：在 spawn Worker 前原子占用 intent（支持 intent_scope 子集强制）。"""
    target = str(target)
    iid = _dsh_intent_id(intent_id)
    planner_s = _dsh_agent(planner or "dsh:planner")
    out = body_api.intent_assign(target, iid, planner_s,
                                 request_id=request_id, worker_hint=worker_hint,
                                 intent_scope=intent_scope)
    node = out.get("node") or {}
    view = _dsh_assignment_view(target, node)
    _audit(target, "dsh_assign", {"intent_id": iid, "planner": planner_s,
                                  "assignment_id": view["assignment_id"],
                                  "request_id": str(request_id or "")[:160]})
    return {"schema": "dashboard-dsh-assign/v1", "ok": True, "action": "dsh_assign", **view}


def dsh_attach(target, intent_id, assignment_id, agent):
    """Worker 启动后绑定 Planner 派单并取得 fencing 凭据。"""
    target = str(target)
    iid = _dsh_intent_id(intent_id)
    aid = str(assignment_id or "").strip()
    if not aid:
        raise ValueError("dsh_attach 需要 assignment_id")
    agent_s = _dsh_agent(agent)
    out = body_api.intent_attach(target, iid, aid, agent_s)
    node = out.get("node") or {}
    view = _dsh_assignment_view(target, node, include_token=True)
    _audit(target, "dsh_attach", {"intent_id": iid, "agent": agent_s,
                                  "assignment_id": aid,
                                  "attempt_id": view["attempt_id"]})
    return {"schema": "dashboard-dsh-attach/v1", "ok": True, "action": "dsh_attach", **view}


def dsh_assignment_close(target, intent_id, assignment_id="", mode="quarantined",
                         reason="", actor=""):
    """显式关闭/隔离/requeue Planner 派单；不再自动回 open 抢单池。"""
    target = str(target)
    iid = _dsh_intent_id(intent_id)
    mode_s = str(mode or "quarantined").strip().lower()
    if mode_s not in ("open", "quarantined", "requeue"):
        raise ValueError("mode 只允许 open/quarantined/requeue")
    actor_s = str(actor or "").strip() or "dsh-armament"
    out = body_api.intent_assignment_close(target, iid, mode=mode_s,
                                           assignment_id=str(assignment_id or ""),
                                           reason=str(reason or ""), actor=actor_s)
    node = out.get("node") or {}
    view = _dsh_assignment_view(target, node)
    _audit(target, "dsh_assignment_close", {"intent_id": iid, "mode": mode_s,
                                            "assignment_id": str(assignment_id or ""),
                                            "reason": str(reason or "")[:300],
                                            "actor": actor_s})
    return {"schema": "dashboard-dsh-assignment-close/v1", "ok": True,
            "action": "dsh_assignment_close", "mode": mode_s, **view}


def dsh_claim(target, intent_id, agent, ttl=0):
    target = str(target)
    iid = _dsh_intent_id(intent_id)
    agent = _dsh_agent(agent)
    # 默认 600 秒租约，由 DSH 插件每 60 秒 heartbeat 续租；插件崩溃后最多约 10 分钟可被接管。
    ttl_i = _dsh_lease_ttl(ttl)
    out = body_api.intent_claim(target, iid, agent, ttl=ttl_i)
    node = out.get("node") or {}
    payload = node.get("payload") or {}
    ib = ledger.intent_budget(target, node.get("id") or iid)
    _audit(target, "dsh_claim", {"intent_id": iid, "agent": agent, "ttl": ttl_i})
    return {
        "schema": "dashboard-dsh-claim/v1", "ok": True, "action": "dsh_claim",
        "intent_id": node.get("id") or iid,
        "owner": node.get("owner") or agent,
        "state": node.get("state") or "running",
        "summary": str(payload.get("summary") or "")[:600],
        "quota": int(ib.get("quota") or 0),
        "used": int(ib.get("used_actual") or 0),
        "used_actual": int(ib.get("used_actual") or 0),
        "used_reported": int(ib.get("used_reported") or 0),
        "remaining": ib.get("remaining"),
        "reconcile_warning": str(ib.get("reconcile_warning") or ""),
        "lease_until": node.get("lease_until") or payload.get("lease_until") or "",
        "ttl": ttl_i,
        "attempt_id": str(payload.get("attempt_id") or ""),
        "fencing_token": str(payload.get("fencing_token") or ""),
        "fencing_epoch": int(payload.get("fencing_epoch") or 0),
    }


def dsh_heartbeat(target, intent_id, agent, ttl=0):
    target = str(target)
    iid = _dsh_intent_id(intent_id)
    agent = _dsh_agent(agent)
    ttl_i = _dsh_lease_ttl(ttl)
    out = body_api.intent_heartbeat(target, iid, agent, ttl=ttl_i)
    _audit(target, "dsh_heartbeat", {"intent_id": iid, "agent": agent, "ttl": ttl_i})
    node = out.get("node") or {}
    payload = node.get("payload") or {}
    return {
        "schema": "dashboard-dsh-heartbeat/v1", "ok": bool(out.get("ok", True)),
        "action": "dsh_heartbeat", "intent_id": iid, "owner": agent,
        "lease_until": node.get("lease_until") or payload.get("lease_until") or "",
        "ttl": ttl_i,
    }


def dsh_usage(target, intent_id, agent, count=1, method="GET", url="",
              status=None, via="dsh", note="", attempt_id=""):
    """记录 DSH Worker 原生工具（pwsh/web_fetch/浏览器等）的请求估算。

    2026-12-21 起：该动作只写 usage_kind=reported 的估算行（used_reported，
    仅对照/异常提示），**不扣意图配额**；配额唯一扣减来源是 mproxy 旁路自动
    写入的 actual 行。
    """
    target = str(target)
    iid = _dsh_intent_id(intent_id)
    agent = _dsh_agent(agent)
    out = body_api.record_dsh_usage(
        target, iid, agent, count=count, method=method, url=url,
        status=status, via=via or "dsh", note=note, attempt_id=attempt_id)
    _audit(target, "dsh_usage", {"intent_id": iid, "agent": agent,
                                 "count": out.get("recorded") or 0,
                                 "attempt_id": str(attempt_id or "")[:160],
                                 "via": str(via or "dsh")[:60],
                                 "method": str(method or "GET").upper(),
                                 "url": str(url or "")[:300]})
    return {
        "schema": "dashboard-dsh-usage/v1", "ok": True, "action": "dsh_usage",
        "intent_id": iid, "agent": agent,
        "recorded": out.get("recorded") or 0,
        "usage_kind": "reported", "counts_budget": False,
        "attempt_id": out.get("attempt_id") or "",
        "budget": out.get("budget") or {},
    }


def dsh_record(target, intent_id, agent, kind="evidence", payload=None,
               related_intent_id="", force_new_finding=False, agent_pid=None):
    target = str(target)
    # Router 直接回写发现/独立复核证据时可以不挂 intent；Worker 仍会带自己的 intent_id，
    # body_api.record 会在有 intent_id 时执行 owner 校验。
    raw_iid = str(intent_id or "").strip()
    iid = _dsh_intent_id(raw_iid) if raw_iid else ""
    rel_raw = str(related_intent_id or "").strip()
    rel_iid = _dsh_intent_id(rel_raw) if rel_raw else ""
    agent = _dsh_agent(agent)
    k = str(kind or "evidence").strip().lower()
    if k == "find":
        k = "finding"
    if k not in ("evidence", "fact", "finding"):
        raise ValueError("DSH 回写 kind 只允许 evidence / fact / finding")
    if not isinstance(payload, dict):
        raise ValueError("payload 必须是对象")
    clean = _dsh_clean_value(payload)
    title = str(clean.get("title") or "").strip()
    summary = str(clean.get("summary") or clean.get("note") or "").strip()
    if not title:
        raise ValueError("记录证据/发现需要 title")
    if not summary:
        raise ValueError("记录证据/发现需要 summary")
    clean["title"] = title[:300]
    clean["summary"] = summary[:4000]
    clean.setdefault("source", "dsh-armament")
    if k == "finding":
        if not iid:
            clean["discovered_by"] = agent
        clean.setdefault("role", "Worker")
        # DSH 只能写“发现候选”，已确认结论必须走 Verifier 独立复核，防止 Worker 自证污染计数。
        clean["status"] = "open_proof_gap"
        clean.setdefault("note", summary[:2000])
        if force_new_finding:
            clean["force_new_finding"] = True
        ev = clean.get("evidence") if clean.get("evidence") is not None else clean.get("evidence_refs")
        clean["evidence"] = _dsh_evidence_refs(ev)
        cat = str(clean.get("category") or clean.get("vulnclass") or "").strip()
        if cat:
            clean["category"] = cat[:80]
            clean.setdefault("vulnclass", cat[:80])
        clean.setdefault("endpoint", str(clean.get("url") or "")[:400])
    else:
        clean.setdefault("role", "Worker")
    raw_json = json.dumps(clean, ensure_ascii=False)
    if len(raw_json) > 12000:
        raise ValueError("证据载荷过大（上限 12000 字符），请精简后再记录")
    out = body_api.record(target, k, clean, source="dsh-armament",
                          intent_id=iid, agent=agent,
                          related_intent_id=rel_iid,
                          role_pid=agent_pid)
    _audit(target, "dsh_record", {"intent_id": iid, "related_intent_id": rel_iid,
                                  "agent": agent, "kind": k,
                                  "evidence_id": out.get("id"), "path": out.get("path"),
                                  "merged": bool(out.get("merged"))})
    return {
        "schema": "dashboard-dsh-record/v1", "ok": True, "action": "dsh_record",
        "intent_id": iid, "related_intent_id": rel_iid, "kind": k,
        "evidence_id": out.get("id") or "",
        "finding_id": (out.get("id") or "") if k == "finding" else "",
        "duplicate_of": out.get("duplicate_of") or "",
        "merged": bool(out.get("merged")),
        "evidence_ref": out.get("path") or out.get("storage") or "",
        "graph_state": out.get("graph_state") or "",
        "downgraded": out.get("downgraded") or "",
    }


def dsh_standard(target, action="show", standard=None, by="user"):
    """DSH 漏洞标准：查看/校验/设置/重置目标级自定义标准。"""
    target = str(target)
    from reporting import standard as standard_mod
    act = str(action or "show").strip().lower()
    if act not in ("show", "validate", "set", "reset"):
        raise ValueError("action 只允许 show / validate / set / reset")
    if act == "show":
        return {
            "schema": "dashboard-dsh-standard/v1", "ok": True,
            "action": "show", "standard": standard_mod.summary(target),
        }
    if act == "validate":
        if standard is None or standard == "":
            raise ValueError("validate 需要提供 standard（JSON 对象或字符串）")
        res = standard_mod.validate_input(standard)
        return {
            "schema": "dashboard-dsh-standard/v1", "ok": True,
            "action": "validate", "valid": bool(res.get("valid")),
            "errors": list(res.get("errors") or []),
            "standard": res.get("standard") or None,
        }
    if act == "set":
        if standard is None or standard == "":
            raise ValueError("set 需要提供 standard（JSON 对象或字符串）")
        try:
            out = standard_mod.set_custom(target, standard, by=by)
        except standard_mod.StandardError as exc:
            raise ValueError(str(exc))
        _audit(target, "dsh_standard_set", {
            "id": (out.get("standard") or {}).get("id") or "",
            "name": (out.get("standard") or {}).get("name") or "",
            "version": (out.get("standard") or {}).get("version") or "",
            "sha256": out.get("standard", {}).get("sha256") or "",
            "by": str(by or "user"),
        })
        try:
            events.append(target, "vuln_standard_updated",
                          {"id": (out.get("standard") or {}).get("id") or "",
                           "version": (out.get("standard") or {}).get("version") or "",
                           "source": "custom"}, actor=str(by or "user"))
        except Exception:
            pass
        return {
            "schema": "dashboard-dsh-standard/v1", "ok": True,
            "action": "set", "standard": out.get("standard") or {},
        }
    out = standard_mod.reset_custom(target, by=by)
    _audit(target, "dsh_standard_reset", {"removed": bool(out.get("removed")),
                                           "by": str(by or "user")})
    try:
        events.append(target, "vuln_standard_updated",
                      {"id": (out.get("standard") or {}).get("id") or "",
                       "version": (out.get("standard") or {}).get("version") or "",
                       "source": "builtin"}, actor=str(by or "user"))
    except Exception:
        pass
    return {
        "schema": "dashboard-dsh-standard/v1", "ok": True,
        "action": "reset", "removed": bool(out.get("removed")),
        "standard": out.get("standard") or {},
    }


def _dsh_evidence_refs(raw):
    items = raw if isinstance(raw, list) else ([] if raw in (None, "") else [raw])
    out = []
    for item in items:
        ref = str(item or "").strip().replace("\\", "/")
        if not ref:
            continue
        if len(ref) > 300 or ref.startswith("/") or ".." in ref.split("/"):
            raise ValueError("非法证据引用：%s" % ref[:80])
        if ref not in out:
            out.append(ref)
    return out[:20]


def _dsh_lines(raw):
    if isinstance(raw, list):
        items = raw
    else:
        items = re.split(r"[\n,，]+", str(raw or ""))
    return [str(x).strip()[:300] for x in items if str(x).strip()][:20]


def dsh_release(target, intent_id, agent="", reason=""):
    """A1：释放 DSH Worker 结束/失败后仍停在 running 的意图（仅 running；不碰 blocked/finished）。"""
    target = str(target)
    iid = _dsh_intent_id(intent_id)
    agent_s = _dsh_agent(agent) if str(agent or "").strip() else ""
    import graph as graph_mod
    node = graph_mod.get(target, iid)
    if node is None or node.get("kind") != "intent":
        raise ValueError("intent 不存在: %s" % iid)
    payload = node.get("payload") or {}
    if payload.get("planner_assignment") or payload.get("assignment_mode") == "planner":
        # P2-2 方案 A：旧 /api/dsh/release 人工兜底只保留给 legacy 意图；新 Planner 派单
        # 必须走 /api/dsh/assignment 的 close/quarantine/requeue，禁止绕过确认与审计。
        raise ValueError(
            "Planner 派单禁止使用旧 release 人工兜底：intent %s（state=%s，assignment_id=%s）"
            "必须通过 /api/dsh/assignment 执行 close/quarantine，或显式 requeue 重派"
            % (iid, node.get("state") or "-",
               payload.get("assignment_id") or payload.get("last_assignment_id") or "-"))
    st = str(node.get("state") or "")
    if st != "running":
        return {"schema": "dashboard-dsh-release/v1", "ok": True, "action": "dsh_release",
                "intent_id": iid, "skipped": True, "state": st,
                "reason": "intent 已不在 running，无需释放"}
    owner = str(node.get("owner") or "")
    if agent_s and owner and owner != agent_s:
        raise ValueError("release 被拒：当前 owner=%s 与 agent=%s 不一致" % (owner, agent_s))
    why = str(reason or "").strip()[:500] or "DSH Worker 结束但未 finish，自动释放"
    out = body_api.intent_release(target, iid, owner or agent_s or "dsh-armament",
                                  force=True, reason=why, role="")
    _audit(target, "dsh_release", {"intent_id": iid, "agent": owner or agent_s,
                                   "previous_owner": owner, "reason": why})
    return {"schema": "dashboard-dsh-release/v1", "ok": True, "action": "dsh_release",
            "intent_id": iid, "skipped": False, "state": "open",
            "previous_owner": owner, "reason": why}


def dsh_finish(target, intent_id, agent, state="done", verdict="", reason="",
               evidence=None, tried=None, remaining="", blocked_by="",
               summary="", coverage_refs=None):
    target = str(target)
    iid = _dsh_intent_id(intent_id)
    agent = _dsh_agent(agent)
    st = str(state or "done").strip().lower()
    if st not in ("done", "exhausted", "blocked", "stopped"):
        raise ValueError("state 只允许 done/exhausted/blocked/stopped")
    vd = str(verdict or "").strip().lower()
    if vd and vd not in ("confirmed", "ruled_out", "open_proof_gap"):
        raise ValueError("verdict 只允许 confirmed/ruled_out/open_proof_gap")
    refs = _dsh_evidence_refs(evidence)
    tried_l = _dsh_lines(tried)
    out = body_api.intent_finish(
        target, iid, st,
        reason=str(reason or "").strip()[:2000],
        agent=agent,
        verdict=vd,
        evidence=refs,
        tried=tried_l,
        remaining=str(remaining or "").strip()[:1000],
        blocked_by=str(blocked_by or "").strip()[:500],
        summary=str(summary or "").strip()[:4000],
        coverage_refs=coverage_refs,
    )
    node = out.get("node") or {}
    payload = node.get("payload") or {}
    _audit(target, "dsh_finish", {"intent_id": iid, "agent": agent, "state": st,
                                  "verdict": vd, "evidence_count": len(refs),
                                  "summary_source": out.get("finish_summary_source") or ""})
    return {
        "schema": "dashboard-dsh-finish/v1", "ok": bool(out.get("ok", True)),
        "action": "dsh_finish", "intent_id": iid,
        "state": node.get("state") or st,
        "verdict": payload.get("verdict") or vd,
        "evidence_count": len(refs),
        "reason": str(payload.get("finish_reason") or reason or "")[:500],
        "summary": str(out.get("finish_summary") or payload.get("finish_summary") or "")[:4000],
        "summary_source": out.get("finish_summary_source") or payload.get("finish_summary_source") or "",
        "remaining": str(payload.get("remaining") or remaining or "")[:1000],
        "coverage_refs": out.get("coverage_refs") or [],
        "coverage_refs_requested": out.get("coverage_refs_requested") or [],
        "coverage_unavailable": out.get("coverage_unavailable") or "",
        "evidence_refs": refs,
        "blocked_downstream": out.get("blocked_downstream") or [],
    }

def dsh_finding_grade(target, finding_id, grade):
    """保存 AI 评分手册评级结果，并用 AI 定级覆盖正式 severity/severity_final。"""
    target = str(target)
    fid = str(finding_id or "").strip()
    if not fid:
        raise ValueError("缺少 finding_id")
    if not isinstance(grade, dict):
        raise ValueError("grade 必须是 JSON 对象")
    import state
    out = state.set_finding_rubric_grade(target, fid, grade)
    _audit(target, "dsh_finding_grade", {
        "finding_id": fid,
        "rubric_id": str(grade.get("rubric_id") or ""),
        "severity": str(grade.get("severity") or ""),
        "severity_applied": str(out.get("severity_applied") or ""),
        "total_score": grade.get("total_score"),
        "matched": [str((m or {}).get("code") or "") for m in (grade.get("matched") or []) if isinstance(m, dict)],
    })
    return {"schema": "dashboard-dsh-finding-grade/v1", **out}
