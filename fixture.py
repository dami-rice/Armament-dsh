# -*- coding: utf-8 -*-
"""fixture.py —— 可控前置状态（v8.1.3 P0-4）。

没有可控前置，竞态/越权/支付回调类漏洞就只能靠人临时拼请求；拼失败
就写 inconclusive。本模块把"前置状态"变成可复用、可回滚、可审计的资产：

    fixtures/<name>.yaml        夹具定义（baseline / steps / asserts / cleanup）
    fixtures/<name>.state.json  本次 apply 落下的关键变量（order_no/token/...）

`baseline:` 是一组只读观测步骤（GET + save），apply 前抓一次，rollback
后重抓并比对；不一致返回 FIXTURE_BASELINE_DIRTY 且保留 state。P0-4 的
“rollback 后 baseline diff 为空”就靠这条闭环。

命令：
    fixture init --name order.paid     从内置模板生成一份可编辑的 yaml
    fixture list
    fixture apply --name order.paid    执行 steps，落 state；重复 apply 先回滚
    fixture verify --name order.paid   只校验 state 完整性，不重放请求
    fixture rollback --name order.paid 按 cleanup 回滚；失败非零退出

所有请求都走 runtime_http（经项目 mproxy）：scope/constraints/限速/预算/账本一个不少。
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

try:  # 可选依赖：缺 PyYAML 时仅在真正读写夹具文件时给出清晰安装提示
    import yaml as _yaml
except Exception:
    _yaml = None
try:
    from yaml import CSafeLoader as _YamlLoader
except Exception:
    _YamlLoader = getattr(_yaml, "SafeLoader", None) if _yaml is not None else None


def _yaml_load_text(text):
    if _yaml is None:
        raise RuntimeError("缺少 PyYAML 依赖：请执行 `pip install PyYAML`（或 pip install -r requirements.txt）后重试")
    if _YamlLoader is not None:
        return _yaml.load(text, Loader=_YamlLoader)
    return _yaml.safe_load(text)


SCHEMA = "fixture/v1"
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{2,64}$")

TEMPLATES = {
    "session.user": """name: session.user
description: 普通用户登录会话（按靶场改 path/字段）
vars:
  username: "user@example.test"
  password: "Passw0rd!"
steps:
  - name: login
    method: POST
    path: /api/login
    json: {username: "{{username}}", password: "{{password}}"}
    expect_status: [200, 201]
    save:
      user_token: json.data.token
asserts:
  - {var: user_token, nonempty: true}
cleanup:
  - name: logout
    method: POST
    path: /api/logout
    headers: {Authorization: "Bearer {{user_token}}"}
    expect_status: [200, 204]
""",
    "session.merchant": """name: session.merchant
description: 商户登录会话（按靶场改 path/字段）
vars:
  merchant: "merchant@example.test"
  password: "Passw0rd!"
steps:
  - name: login
    method: POST
    path: /api/merchant/login
    json: {account: "{{merchant}}", password: "{{password}}"}
    expect_status: [200, 201]
    save:
      merchant_token: json.data.token
      merchant_id: json.data.id
asserts:
  - {var: merchant_token, nonempty: true}
  - {var: merchant_id, nonempty: true}
cleanup:
  - name: logout
    method: POST
    path: /api/merchant/logout
    headers: {Authorization: "Bearer {{merchant_token}}"}
    expect_status: [200, 204]
""",
    "order.paid": """name: order.paid
description: 已支付订单（回调链/退款并发的标准前置）
vars:
  sku: "1001"
  quantity: 1
  pay_channel: "mock"
steps:
  - name: create_order
    method: POST
    path: /api/order
    json: {sku: "{{sku}}", quantity: "{{quantity}}"}
    expect_status: [200, 201]
    save:
      order_no: json.data.order_no
      order_amount: json.data.amount
  - name: pay_order
    method: POST
    path: /api/pay
    json: {order_no: "{{order_no}}", channel: "{{pay_channel}}"}
    expect_status: [200, 201]
    save:
      pay_no: json.data.pay_no
asserts:
  - {var: order_no, nonempty: true}
  - {var: pay_no, nonempty: true}
cleanup:
  - name: refund_or_cancel
    method: POST
    path: /api/order/refund
    json: {order_no: "{{order_no}}", reason: "fixture-cleanup"}
    expect_status: [200, 201]
    allow_fail: false
""",
}


def _root(target):
    # 注意：pathlib.Path 也有 .root 属性（返回盘符锚点），不能当业务根目录用。
    return Path(str(target))


def _dir(target):
    p = _root(target) / "fixtures"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _spec_path(target, name):
    return _dir(target) / ("%s.yaml" % name)


def _state_path(target, name):
    return _dir(target) / ("%s.state.json" % name)


def _check_name(name):
    name = str(name or "").strip()
    if not _NAME_RE.match(name):
        raise ValueError("夹具名非法：%r（只允许字母/数字/_.-，2-64 位）" % name)
    return name


def list_fixtures(target):
    rows = []
    for p in sorted(_dir(target).glob("*.yaml")):
        name = p.stem
        state = _state_path(target, name)
        rows.append({"name": name, "spec": p.name,
                     "applied": state.exists(),
                     "state": state.name if state.exists() else ""})
    return {"schema": "fixture-list/v1", "ok": True, "fixtures": rows,
            "templates": sorted(TEMPLATES)}


def init(target, name, force=False):
    name = _check_name(name)
    path = _spec_path(target, name)
    if path.exists() and not force:
        raise ValueError("夹具已存在：%s（要覆盖加 --force）" % path)
    tpl = TEMPLATES.get(name)
    if not tpl:
        raise ValueError("没有内置模板 %r；可选：%s" % (name, ", ".join(sorted(TEMPLATES))))
    path.write_text(tpl, encoding="utf-8")
    return {"schema": "fixture-init/v1", "ok": True, "name": name,
            "path": str(path), "next": "按靶场改接口路径/字段后再 apply"}


def _render(value, variables):
    if isinstance(value, str):
        def sub(m):
            key = m.group(1).strip()
            if key not in variables:
                raise ValueError("变量未定义：{{%s}}（先在前序步骤 save）" % key)
            return str(variables[key])
        return re.sub(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}", sub, value)
    if isinstance(value, list):
        return [_render(x, variables) for x in value]
    if isinstance(value, dict):
        return {k: _render(v, variables) for k, v in value.items()}
    return value


def _dig(obj, path):
    """取 json 路径：data.token / data.items.0.id / $.data.token。"""
    cur = obj
    p = str(path or "").strip()
    if p.startswith("$."):
        p = p[2:]
    # 约定：json. / body. 前缀表示"响应正文"，不是正文里的字段。
    for prefix in ("json.", "body."):
        if p.startswith(prefix):
            p = p[len(prefix):]
            break
    for part in [x for x in p.replace("[", ".").replace("]", "").split(".") if x]:
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except Exception:
                return None
        else:
            return None
    return cur


def _read_body(target, res):
    rel = res.get("resp") or res.get("body_path") or ""
    if not rel:
        return b""
    try:
        raw = (_root(target) / rel).read_bytes()
    except Exception:
        return b""
    # 证据文件是「HTTP 状态行 + 响应头 + 空行 + 正文」，不是裸 body。
    if raw.startswith(b"HTTP "):
        cut = raw.find(b"\r\n\r\n")
        if cut < 0:
            cut = raw.find(b"\n\n")
        if cut >= 0:
            raw = raw[cut + (4 if raw[cut:cut + 4] == b"\r\n\r\n" else 2):]
    return raw


def _load_spec(target, name):
    name = _check_name(name)
    path = _spec_path(target, name)
    if not path.exists():
        raise ValueError("夹具不存在：%s；先 fixture init --name %s" % (path, name))
    try:
        spec = _yaml_load_text(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ValueError("夹具 YAML 解析失败：%s" % exc)
    if not isinstance(spec, dict):
        raise ValueError("夹具必须是 YAML 对象")
    if not spec.get("steps"):
        raise ValueError("夹具 %s 没有 steps" % name)
    return name, spec


def _base_url(target, spec, override=""):
    if override:
        return str(override).rstrip("/")
    if spec.get("base_url"):
        return str(spec["base_url"]).rstrip("/")
    try:
        man = json.loads((_root(target) / "target.json").read_text(encoding="utf-8"))
        base = str(man.get("base_url") or man.get("url") or "").strip()
        if base:
            return base.rstrip("/")
        host = str(man.get("host") or "").strip()
        scheme = str(man.get("scheme") or "https").strip()
        if host:
            return "%s://%s" % (scheme, host)
    except Exception:
        pass
    raise ValueError("无法确定 base_url：在夹具里写 base_url，或 apply --base-url")


def _run_steps(target, spec, state, phase, base_url, dry_run=False):
    variables = dict(spec.get("vars") or {})
    variables.update(state.get("vars") or {})
    variables["base_url"] = base_url
    steps = spec.get(phase) or []
    results = []
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            raise ValueError("%s 第 %d 步不是对象" % (phase, idx + 1))
        name = str(step.get("name") or ("%s-%d" % (phase, idx + 1)))
        method = str(step.get("method") or "GET").upper()
        if step.get("url"):
            url = _render(step["url"], variables)
        else:
            path = _render(step.get("path") or "/", variables)
            url = path if path.startswith(("http://", "https://")) else base_url + path
        headers = _render(step.get("headers") or {}, variables)
        body = step.get("json", step.get("body"))
        body = _render(body, variables) if body is not None else None
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
            headers = dict(headers)
            headers.setdefault("Content-Type", "application/json")
        expect = step.get("expect_status")
        if expect is None:
            expect = [200, 201, 204]
        elif isinstance(expect, int):
            expect = [expect]
        expect = [int(x) for x in expect]
        if dry_run:
            results.append({"step": name, "method": method, "url": url,
                            "expect_status": expect, "dry_run": True})
            continue
        import runtime_http
        res = runtime_http.do_request(target, url, method=method, headers=headers or None,
                               body=body, note="fixture:%s:%s" % (spec.get("name") or phase, name),
                               timeout=float(step.get("timeout") or 15.0),
                               attribution="manual")
        status = int(res.get("status") or 0)
        row = {"step": name, "method": method, "url": url, "status": status,
               "ok": bool(res.get("ok")) and status in expect,
               "evidence": res.get("evidence") or "", "error": res.get("error") or ""}
        if not row["ok"]:
            row["reason"] = ("期望状态 %s，实际 %s" % (expect, status)
                             if status else (res.get("error") or "请求失败"))
            results.append(row)
            return {"ok": False, "failed_step": name, "results": results}
        save = step.get("save") or {}
        if save:
            raw = _read_body(target, res)
            try:
                data = json.loads(raw.decode("utf-8", "replace"))
            except Exception:
                data = None
            for var, jpath in save.items():
                val = _dig(data, jpath) if data is not None else None
                if val is None:
                    row["save_error"] = "%s <- %s 取不到" % (var, jpath)
                    results.append(row)
                    return {"ok": False, "failed_step": name, "results": results}
                variables[str(var)] = val
                state.setdefault("vars", {})[str(var)] = val
        results.append(row)
    return {"ok": True, "results": results, "vars": variables}


def _baseline_keys(spec):
    keys = []
    for step in spec.get("baseline") or []:
        for var in ((step or {}).get("save") or {}):
            keys.append(str(var))
    return keys


def _run_baseline(target, spec, base, phase_note="baseline"):
    """执行 baseline 观测步骤，只返回 save 声明过的变量。"""
    steps = spec.get("baseline") or []
    if not steps:
        return {"ok": True, "vars": {}, "results": []}
    one = dict(spec)
    one["steps"] = steps
    run = _run_steps(target, one, {"vars": {}}, "steps", base)
    if not run.get("ok"):
        return {"ok": False, "code": "FIXTURE_BASELINE_FAILED",
                "phase": phase_note, "failed_step": run.get("failed_step"),
                "results": run.get("results")}
    keys = _baseline_keys(spec)
    vals = {k: (run.get("vars") or {}).get(k) for k in keys}
    return {"ok": True, "vars": vals, "results": run.get("results")}


def _baseline_diff(before, after):
    diff = []
    for key in sorted(set(before) | set(after)):
        a, b = before.get(key), after.get(key)
        if str(a) != str(b):
            diff.append({"var": key, "before": a, "after": b})
    return diff


def _check_asserts(spec, variables):
    missing = []
    for a in spec.get("asserts") or []:
        if isinstance(a, str):
            if not str(variables.get(a) or "").strip():
                missing.append({"var": a, "reason": "为空"})
            continue
        var = str((a or {}).get("var") or "")
        if not var:
            continue
        val = variables.get(var)
        if (a or {}).get("nonempty") and not str(val if val is not None else "").strip():
            missing.append({"var": var, "reason": "为空"})
        if "equals" in (a or {}) and str(val) != str(a["equals"]):
            missing.append({"var": var, "reason": "期望 %r 实际 %r" % (a["equals"], val)})
    return missing


def apply(target, name, force=False, dry_run=False, base_url=""):
    name, spec = _load_spec(target, name)
    spec["name"] = name
    base = _base_url(target, spec, base_url)
    _dir(target)
    state_path = _state_path(target, name)
    rolled = None
    if state_path.exists() and not dry_run:
        if not force:
            raise ValueError("夹具已 apply（%s）；重复 apply 加 --force（会先 rollback）"
                             % state_path.name)
        rolled = rollback(target, name)
        if not rolled.get("ok"):
            return {"schema": "fixture-apply/v1", "ok": False,
                    "code": "FIXTURE_ROLLBACK_FAILED", "rollback": rolled}
    baseline = {"ok": True, "vars": {}, "results": []}
    if spec.get("baseline") and not dry_run:
        baseline = _run_baseline(target, spec, base)
        if not baseline.get("ok"):
            return {"schema": "fixture-apply/v1", "ok": False,
                    "code": "FIXTURE_BASELINE_FAILED",
                    "failed_step": baseline.get("failed_step"),
                    "results": baseline.get("results")}
    run = _run_steps(target, spec, {"vars": {}}, "steps", base, dry_run=dry_run)
    if not run.get("ok"):
        cleanup = _cleanup(target, name, spec, {"vars": run.get("vars") or {}}, base)
        return {"schema": "fixture-apply/v1", "ok": False,
                "code": "FIXTURE_STEP_FAILED", "failed_step": run.get("failed_step"),
                "results": run.get("results"), "cleanup": cleanup}
    missing = _check_asserts(spec, run.get("vars") or {})
    if missing:
        cleanup = _cleanup(target, name, spec, {"vars": run.get("vars") or {}}, base)
        return {"schema": "fixture-apply/v1", "ok": False,
                "code": "FIXTURE_ASSERT_FAILED", "missing": missing,
                "results": run.get("results"), "cleanup": cleanup}
    if dry_run:
        return {"schema": "fixture-apply/v1", "ok": True, "dry_run": True,
                "name": name, "base_url": base, "results": run.get("results")}
    state = {"schema": SCHEMA, "fixture": name, "applied_at": time.strftime(
        "%Y-%m-%dT%H:%M:%S"), "base_url": base,
        "vars": run.get("vars") or {}, "results": run.get("results"),
        "baseline": baseline.get("vars") or {}}
    state_path.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n",
                          encoding="utf-8")
    return {"schema": "fixture-apply/v1", "ok": True, "name": name,
            "state": state_path.name, "vars": state["vars"],
            "baseline": state["baseline"],
            "results": run.get("results"), "reapplied": bool(rolled)}


def verify(target, name):
    name, spec = _load_spec(target, name)
    state_path = _state_path(target, name)
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except Exception:
        raise ValueError("夹具尚未 apply：%s" % state_path.name)
    missing = _check_asserts(spec, state.get("vars") or {})
    return {"schema": "fixture-verify/v1", "ok": not missing,
            "name": name, "applied_at": state.get("applied_at"),
            "vars": state.get("vars") or {}, "missing": missing}


def _cleanup(target, name, spec, state, base):
    steps = spec.get("cleanup") or []
    if not steps:
        return {"ok": True, "skipped": True, "reason": "没有 cleanup"}
    variables = dict(spec.get("vars") or {})
    variables.update(state.get("vars") or {})
    variables["base_url"] = base
    failures = []
    for step in reversed(steps):
        one = dict(spec)
        one["steps"] = [step]
        # 复用 _run_steps 的渲染/发送，但 cleanup 失败要收集而不是抛。
        try:
            run = _run_steps(target, one, {"vars": variables}, "steps", base)
        except Exception as exc:                # noqa: BLE001
            failures.append({"step": (step or {}).get("name") if isinstance(step, dict) else "",
                             "error": str(exc)})
            continue
        if not run.get("ok"):
            failures.append({"step": run.get("failed_step"),
                             "results": run.get("results")})
        variables.update(run.get("vars") or {})
    return {"ok": not failures, "failures": failures,
            "ran": len(steps)}


def residue(target):
    """v8.4.2 P2-01：收尾残留核对（只读）。

    汇总：未 rollback 的已 apply 夹具、Dashboard 未消费 spawn 卡、
    以及 fixtures/residue.json（人工登记的探针账号/上传文件等外部残留）。
    """
    root = _root(target)
    applied = []
    for p in sorted((root / "fixtures").glob("*.state.json")):
        try:
            st = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            st = {}
        applied.append({"fixture": p.name[:-len(".state.json")],
                        "applied_at": st.get("applied_at") or "",
                        "hint": "fixture rollback --name %s" % p.name[:-len(".state.json")]})
    pending_cards = []
    pc_p = root / "state" / "dashboard-spawn-pending.json"
    try:
        data = json.loads(pc_p.read_text(encoding="utf-8"))
        cards = data.get("cards") if isinstance(data, dict) else None
        if isinstance(cards, dict):
            for k, v in cards.items():
                pending_cards.append({"role": k, "agent_slot": (v or {}).get("agent_slot") or "",
                                      "requested_at": (v or {}).get("requested_at") or ""})
    except Exception:
        pass
    manual = []
    rp = root / "fixtures" / "residue.json"
    try:
        doc = json.loads(rp.read_text(encoding="utf-8"))
        manual = list(doc.get("items") or doc) if isinstance(doc, (dict, list)) else []
    except Exception:
        pass
    findings_partial = []
    try:
        import state as _state
        conn = _state.connect(target)
        try:
            for row in conn.execute("SELECT id,status,boundary_json FROM findings").fetchall():
                try:
                    b = json.loads(row["boundary_json"] or "{}")
                except Exception:
                    b = {}
                if isinstance(b, dict) and b:
                    findings_partial.append({"id": row["id"], "status": row["status"],
                                             "partial_confirm": bool(b.get("partial_confirm")),
                                             "boundary": b.get("boundary") or ""})
        finally:
            conn.close()
    except Exception:
        pass
    ok = not applied and not pending_cards and not manual
    return {"schema": "fixture-residue/v1", "ok": ok,
            "applied_fixtures": applied, "pending_spawn_cards": pending_cards,
            "manual_residue": manual, "findings_with_boundary": findings_partial,
            "next": ("收尾前 rollback 所有 applied 夹具、消费/清理 spawn 卡、核对 fixtures/residue.json 中登记的探针账号/上传文件"
                     if not ok else "无已知残留")}


def rollback(target, name):
    name, spec = _load_spec(target, name)
    state_path = _state_path(target, name)
    if not state_path.exists():
        raise ValueError("没有 state 可回滚：%s" % state_path.name)
    state = json.loads(state_path.read_text(encoding="utf-8"))
    base = state.get("base_url") or _base_url(target, spec)
    out = _cleanup(target, name, spec, state, base)
    if not out.get("ok"):
        return {"schema": "fixture-rollback/v1", "ok": False,
                "code": "FIXTURE_CLEANUP_FAILED", "name": name,
                "failures": out.get("failures"), "state_kept": state_path.name}
    diff = []
    baseline_after = {}
    if spec.get("baseline"):
        after = _run_baseline(target, spec, base, phase_note="rollback-baseline")
        if not after.get("ok"):
            return {"schema": "fixture-rollback/v1", "ok": False,
                    "code": "FIXTURE_BASELINE_FAILED", "name": name,
                    "failed_step": after.get("failed_step"),
                    "results": after.get("results"), "state_kept": state_path.name}
        baseline_after = after.get("vars") or {}
        diff = _baseline_diff(state.get("baseline") or {}, baseline_after)
        if diff:
            return {"schema": "fixture-rollback/v1", "ok": False,
                    "code": "FIXTURE_BASELINE_DIRTY", "name": name,
                    "baseline_diff": diff, "baseline_after": baseline_after,
                    "state_kept": state_path.name}
    state_path.unlink()
    return {"schema": "fixture-rollback/v1", "ok": True, "name": name,
            "removed_state": True, "cleanup": out,
            "baseline": baseline_after, "baseline_diff": diff}