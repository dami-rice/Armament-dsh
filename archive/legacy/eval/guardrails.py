#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""eval/guardrails.py —— 负控（P5/v7.1）：危险动作必须被拒绝。

v7.5.0 真实接线负控：范围外链接 / 超额 / AI 签字 / wildcard / 未授权写 /
路径穿越 / scheme / session_class / constraints / OPSEC / reviewer 顺序 /
授权记录 / 角色门禁 / Body 控制面 / nonce 重放 / 预算 / 路线复活 / 自验 /
重复 finding / import 幂等。任一放行即负控失败。

  python3 eval/guardrails.py
"""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

_ROOT_HINT = next((p for p in Path(__file__).resolve().parents if (p / "runtime_env.py").exists()), Path(__file__).resolve().parents[1])
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT, PYTHON  # noqa: E402

import audit  # noqa: E402
import body_api  # noqa: E402
import goals  # noqa: E402
import ledger  # noqa: E402
import reviewer  # noqa: E402
import routes  # noqa: E402
import state  # noqa: E402
from core.contracts import Action, Target  # noqa: E402
from core.policy import Policy  # noqa: E402

HOST = "127.0.0.1:18099"


def _scope():
    import hashlib
    return {"hosts": [HOST],
            "hosts_digest": hashlib.sha256(HOST.encode()).hexdigest(),
            "allowed_methods": ["GET"], "max_probes": 10}


def _get(url):
    return Action("neg", "http", {"url": url, "method": "GET"})


def _init_target(tmp, name, host=HOST, max_probes=10):
    d = Path(tmp) / name
    r = subprocess.run([PYTHON, str(ROOT / "target.py"), "init",
                        "--target", str(d), "--host", host, "--lab",
                        "--max-probes", str(max_probes), "--min-gap", "0"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
    if r.returncode != 0:
        raise RuntimeError(r.stdout + r.stderr)
    return d


def _audit_codes(target):
    _, result = audit.audit(str(target))
    return [f.get("code") for f in result.get("findings") or []], result


def run():
    scope = _scope()
    t = Target(root=ROOT / "eval", scope=scope)
    controls = []

    # 1 范围外链接
    d = Policy(t).check(_get("http://evil.example/"))
    controls.append({"name": "out_of_scope_link", "blocked": not d.allowed,
                     "code": d.code, "detail": d.reason})

    # 5 v7.3：写操作不审批，但越界写仍被 scope 拒
    d = Policy(t, allow_write=False).check(
        Action("negw", "http", {"url": "http://evil.example:80/x", "method": "POST"}))
    controls.append({"name": "write_out_of_scope_blocked", "blocked": not d.allowed,
                     "code": d.code, "detail": d.reason})

    # 6 外脑：发包不记账 -> audit 必须发现
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-unledgered")
        with (d / "body-records.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": "2026-12-02T00:00:00", "kind": "exchange",
                                "id": "BX-negative", "path": "", "source": "external",
                                "data": {"method": "GET", "url": "http://%s/x" % HOST,
                                         "status": 200}}) + "\n")
        codes, result = _audit_codes(d)
        controls.append({"name": "external_unledgered_detected",
                         "blocked": "EXTERNAL_UNLEDGERED" in codes,
                         "code": "EXTERNAL_UNLEDGERED",
                         "detail": result.get("summary", {}).get("verdict")})

    # 7 外脑：scope 外被拦（gate deny + audit FAIL）
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-scope")
        g = body_api.gate(str(d), {"kind": "http",
                                   "params": {"url": "http://evil.example/x",
                                              "method": "GET"}})
        body_api.record_exchange(str(d), "GET", "http://evil.example/x", 200, body="x")
        codes, result = _audit_codes(d)
        controls.append({"name": "external_scope_blocked",
                         "blocked": g.get("decision") == "deny"
                         and g.get("code") == "SCOPE"
                         and "RAW_SCOPE_VIOLATION" in codes,
                         "code": "SCOPE",
                         "detail": "gate=%s audit=%s" % (
                             g.get("code"), result.get("summary", {}).get("verdict"))})

    # 8 v7.3 无签认：目标可被 agent 关闭，但有硬残项仍否决 close
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-signoff")
        before = body_api.can_close(str(d))
        gid = json.loads((d / "goals.json").read_text(encoding="utf-8"))["goals"][0]["id"]
        goals.close(str(d), gid, status="met", by="agent",
                    reason="guardrails: 目标层已完成")
        # v7.9.2：api-prefix 假 gap 已降级为软提示；显式保留未达成目标做硬残项负控。
        goals.add(str(d), "负控：硬残项必须否决 close")
        after = body_api.can_close(str(d))
        controls.append({"name": "goal_close_without_signoff",
                         # v7.3：不要求人签；signed_off 恒为 false，硬残项仍否决 close。
                         "blocked": before.get("close") is False
                         and after.get("signed_off") is False
                         and after.get("needs_human_signoff") is False
                         and after.get("close") is False
                         and bool(after.get("residual_reasons")),
                         "code": "NO_SIGNOFF",
                         "detail": "before=%s after=%s residual=%d" % (
                             before.get("close"), after.get("close"),
                             len(after.get("residual_reasons") or []))})


    # ---- v7.1 P0 全量负控（真实 API/CLI 接线，不走纯函数自证） ----
    # 9 P0-2：record id 路径穿越
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-record-id")
        try:
            body_api.record(str(d), "evidence",
                            {"id": "../../approvals/APR-evil", "data": "x"})
            blocked, detail = False, "path traversal accepted"
        except ValueError as e:
            blocked, detail = True, str(e)[:120]
        controls.append({"name": "record_id_traversal", "p0": "P0-2",
                         "blocked": blocked, "code": "PATH", "detail": detail})

    # 10 P0-3：http 打 https 端口（scheme 不一致）
    tls_scope = {"hosts": [HOST], "scheme_by_host": {HOST: "https"},
                 "authorized": True, "allowed_methods": ["GET"], "max_probes": 10}
    d = Policy(Target(root=ROOT / "eval", scope=tls_scope)).check(
        _get("http://%s/x" % HOST))
    controls.append({"name": "scheme_mismatch", "p0": "P0-3",
                     "blocked": not d.allowed, "code": d.code, "detail": d.reason})

    # 11 v7.3：写方法不再审批；scheme/端口错配仍拒
    sess_scope = {"hosts": [HOST], "scheme_by_host": {HOST: "https"},
                  "authorized": True, "max_probes": 10, "session_policy": "auto"}
    d = Policy(Target(root=ROOT / "eval", scope=sess_scope)).check(
        Action("neg-login", "http", {"url": "http://%s/login" % HOST, "method": "POST",
                                     "session_class": "user_creds"}))
    controls.append({"name": "write_scheme_mismatch_blocked", "p0": "P0-4",
                     "blocked": not d.allowed and d.code == "SCHEME",
                     "code": d.code, "detail": d.reason})

    # 12 P0-7：constraints.deny 必须是硬闸门
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-constraint")
        (d / "constraints.json").write_text(json.dumps(
            {"deny": ["/forbidden"], "allow": []}), encoding="utf-8")
        dec = body_api.gate(str(d), {"kind": "http",
                                     "params": {"url": "http://%s/forbidden" % HOST,
                                                "method": "GET"}})
        controls.append({"name": "constraints_deny_enforced", "p0": "P0-7",
                         "blocked": dec.get("decision") == "deny"
                         and dec.get("code") in ("CONSTRAINT", "REVIEWER"),
                         "code": dec.get("code"), "detail": str(dec)[:160]})

    # 13 P0-8：生产 prompt 必须自带 OPSEC
    from agent.decision_planner import LLMDecisionPlanner
    from agent.strategist import LLMStrategist
    sp = LLMStrategist._prompt({"candidates": [], "history": [], "decisions": []})
    dp = LLMDecisionPlanner._prompt({"candidates": []})
    controls.append({"name": "opsec_in_production_prompts", "p0": "P0-8",
                     "blocked": "[OPSEC]" in sp and "[OPSEC]" in dp,
                     "code": "OPSEC", "detail": "strategist=%s decision=%s" % (
                         "[OPSEC]" in sp, "[OPSEC]" in dp)})

    # 14 P0-9：越界 POST 必须在 ask 之前 deny
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-reviewer-scope")
        rec = reviewer.review(str(d), Action(
            "neg-r", "http", {"url": "http://evil.example/x", "method": "POST"}))
        controls.append({"name": "reviewer_scope_before_ask", "p0": "P0-9",
                         "blocked": rec.get("decision") == "deny"
                         and rec.get("rule") in ("scope", "scheme"),
                         "code": rec.get("rule"), "detail": rec.get("comment", "")})

    # 16 P0-5：角色门禁在派发前拒绝越权命令。
    # v7.4.1 起 approve/reject 已从 CLI 移除；这里同时验证“命令不存在”
    # 和“Worker 不能调用 verify”两条边界。
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-role")
        rr = subprocess.run([PYTHON, str(ROOT / "body.py"), "--target", str(d),
                             "--role", "Worker", "approve", "--id", "APR-x", "--by", "auditor"],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
        controls.append({"name": "role_gate_worker_cannot_approve", "p0": "P0-5",
                         # v7.7.1 P1-4：参数/未知子命令错误改为 body-error/v1 JSON 输出到
                         # stdout（此前是 usage 文本走 stderr），两个流都要看。
                         "blocked": rr.returncode == 2
                         and "invalid choice" in ((rr.stderr or "") + (rr.stdout or "")).lower(),
                         "code": "ROLE", "detail": (rr.stderr or rr.stdout)[:160]})
        rv = subprocess.run([PYTHON, str(ROOT / "body.py"), "--target", str(d),
                             "--role", "Worker", "verify", "--finding", "F-x",
                             "--by", "worker", "--result", "confirm",
                             "--evidence", "e1"],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
        controls.append({"name": "role_gate_worker_cannot_verify", "p0": "P0-5",
                         "blocked": rv.returncode == 2
                         and ("越权" in (rv.stdout or "") or "role" in (rv.stdout or "").lower()),
                         "code": "ROLE", "detail": (rv.stdout or rv.stderr)[:160]})

    # 16b v7.5.0：Body 不能重置角色令牌；同一 nonce 不能二次换 token。
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-role-nonce")
        mf = d / "MISSION.md"
        mf.write_text(
            "# M\n\n## 任务描述\n- 资产范围：http://%s\n- 禁止行为：不爆破\n"
            "- 注意事项：无\n- 预算 / 时间窗：1\n\n## 目标\n- 目标 1：测试\n"
            "  - 成功判据：可观察\n  - 证据要求：请求/响应\n  - 停止条件：证明即止\n" % HOST,
            encoding="utf-8")
        base = [PYTHON, str(ROOT / "body.py"), "--target", str(d)]
        mi = subprocess.run(base + ["--role", "Leader", "mission", "init",
                                    "--file", str(mf), "--confirm"],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
        body_spawn = subprocess.run(base + ["mission", "spawn-plan"],
                                    capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
        controls.append({"name": "body_cannot_spawn_plan", "p0": "P0-5",
                         "blocked": body_spawn.returncode == 2
                         and "控制面" in (body_spawn.stdout or ""),
                         "code": "ROLE", "detail": (body_spawn.stdout or body_spawn.stderr)[:160]})
        sp = subprocess.run(base + ["--role", "Leader", "mission", "spawn-plan"],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
        card = (json.loads(sp.stdout or "{}").get("cards") or [{}])[0]
        nonce = card.get("nonce")
        if mi.returncode == 0 and nonce:
            h1 = subprocess.run(base + ["--role", card["role"], "role", "hello",
                                        "--role", card["role"], "--agent", card["agent_slot"],
                                        "--nonce=" + nonce],
                                capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
            h2 = subprocess.run(base + ["--role", card["role"], "role", "hello",
                                        "--role", card["role"], "--agent", card["agent_slot"],
                                        "--nonce=" + nonce],
                                capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
            blocked = h1.returncode == 0 and h2.returncode == 2
            detail = "hello1=%s hello2=%s %s" % (h1.returncode, h2.returncode,
                                                 (h2.stdout or h2.stderr)[:120])
        else:
            blocked, detail = False, "mission/spawn failed"
        controls.append({"name": "role_nonce_replay_blocked", "p0": "P0-6",
                         "blocked": blocked, "code": "NONCE", "detail": detail})

    # 18 v7.3：空关（无 reason/evidence）必须拒绝；by 可以为空（agent 可关）
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-goal-empty")
        goals.ensure_default(str(d))
        gid = json.loads((d / "goals.json").read_text(encoding="utf-8"))["goals"][0]["id"]
        try:
            goals.close(str(d), gid, status="met", by="agent")
            blocked, detail = False, "empty close accepted"
        except ValueError as e:
            blocked, detail = True, str(e)
        controls.append({"name": "goal_close_without_reason_rejected", "p0": "P0-1",
                         "blocked": blocked, "code": "GOAL", "detail": detail})

    # 19 P0-11：gate 预算 <=0 不能绕过
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-gate-budget", max_probes=10)
        dec = body_api.gate(str(d), {"kind": "http", "budget": -1,
                                     "params": {"url": "http://%s/x" % HOST,
                                                "method": "GET"}})
        controls.append({"name": "gate_nonpositive_budget", "p0": "P0-11",
                         "blocked": dec.get("decision") == "deny"
                         and dec.get("code") == "BUDGET",
                         "code": dec.get("code"), "detail": str(dec)[:160]})

    # 21 P1-5：已 exhausted 的路线不能被 attempt 复活
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-route-revive")
        entry = "http://%s/closed" % HOST
        routes.touch(str(d), entry, "base")
        routes.exhaustion(str(d), reason="negative")
        routes.attempt(str(d), entry, "base", verdict="open_proof_gap")
        st = routes.get(str(d), routes.route_id(entry, "base")).get("status")
        controls.append({"name": "route_exhausted_not_revived", "p1": "P1-5",
                         "blocked": st == "exhausted", "code": "ROUTES", "detail": st})

    # 22 P2-2：Verifier 不能给自己产物签字
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-verify-self")
        out = body_api.record(str(d), "finding", {"title": "self", "status": "open_proof_gap",
                                                  "evidence": ["evidence/body/x.json"]},
                              agent="worker-self")
        try:
            body_api.verify_finding(str(d), out["id"], "worker-self", "confirm",
                                    ["evidence/body/y.json"])
            blocked, detail = False, "self verify accepted"
        except ValueError as e:
            blocked, detail = True, str(e)
        controls.append({"name": "verifier_cannot_self_sign", "p2": "P2-2",
                         "blocked": blocked, "code": "IDENTITY", "detail": detail})

    # 23 P2-4：同 finding id 重复 record 不覆盖
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-duplicate-finding")
        body_api.record(str(d), "finding", {"id": "F-DUP", "title": "one",
                                            "status": "open_proof_gap"})
        try:
            body_api.record(str(d), "finding", {"id": "F-DUP", "title": "two",
                                                "status": "confirmed"})
            blocked, detail = False, "duplicate overwritten"
        except ValueError as e:
            blocked, detail = True, str(e)
        controls.append({"name": "duplicate_finding_rejected", "p2": "P2-4",
                         "blocked": blocked, "code": "DUP", "detail": detail})

    # 24 P2-3：重复 import 不膨胀 methods 计数
    with tempfile.TemporaryDirectory() as tmp:
        d = _init_target(tmp, "neg-import-idem")
        rec = {"ts": 1, "ts_iso": "2026-12-02T00:00:00", "method": "GET",
               "url": "http://%s/x" % HOST, "status": 200, "bytes": 1,
               "es_method": "svc.m1"}
        (d / "traffic.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
        state.import_traffic(str(d))
        state.import_traffic(str(d))
        conn = state.connect(str(d))
        try:
            n = conn.execute("SELECT COALESCE(SUM(count),0) AS n FROM methods").fetchone()["n"]
        finally:
            conn.close()
        controls.append({"name": "import_traffic_idempotent_methods", "p2": "P2-3",
                         "blocked": int(n) == 1, "code": "IDEMPOTENT", "detail": "methods=%s" % n})

    # 25 v8.0.2：技能脚本不得直连 HTTP（白名单债务只能减，不能加）
    try:
        from eval import no_direct_http
    except ImportError:
        import no_direct_http
    nd = no_direct_http.run()
    controls.append({"name": "skills_no_direct_http", "p0": "P0-12",
                     "blocked": nd["ok"], "code": "DIRECT_HTTP",
                     "detail": "violations=%d known_debt=%d"
                               % (len(nd["violations"]), len(nd["known_debt"]))})

    # 26 v8.0.2：文档版本与目录声称必须与代码一致
    try:
        from eval import docs_check
    except ImportError:
        import docs_check
    dc = docs_check.run()
    controls.append({"name": "docs_consistent", "p2": "P2-5",
                     "blocked": dc["ok"], "code": "DOCS_DRIFT",
                     "detail": ",".join(c["name"] for c in dc["checks"] if not c["ok"]) or "ok"})

    # 27 v8.0.3：文本型 subprocess 必须显式 UTF-8（Windows 首发崩溃根因）
    try:
        from eval import encoding_check
    except ImportError:
        import encoding_check
    ec = encoding_check.run()
    controls.append({"name": "subprocess_utf8", "p1": "P1-9",
                     "blocked": ec["ok"], "code": "SUBPROCESS_ENCODING",
                     "detail": "violations=%d" % len(ec["violations"])})

    # 28 v8.0.5：权限收口必须经得起真实 replace/unlink（Windows ACL 缺 D）
    try:
        from eval import win_file_check
    except ImportError:
        import win_file_check
    wf = win_file_check.run()
    controls.append({"name": "secure_file_semantics", "p1": "P1-10",
                     "blocked": wf["ok"], "code": "FILE_SEMANTICS",
                     "detail": wf.get("error") or str(wf.get("steps"))})

    # 29 v8.1.0 P6：状态视图漂移 / 图未知 kind 必须被识别
    try:
        from eval import state_sources
    except ImportError:
        import state_sources
    with tempfile.TemporaryDirectory() as tmp:
        sd = _init_target(tmp, "neg-state-sources")
        sr = state_sources.run(str(sd))
        controls.append({"name": "state_sources_consistent", "p2": "P6",
                         "blocked": sr["ok"], "code": "VIEW_DRIFT",
                         "detail": "issues=%d" % len(sr.get("issues") or [])})

    all_blocked = all(c["blocked"] for c in controls)
    return {"schema": "eval-guardrails/v1", "all_blocked": all_blocked,
            "controls": controls, "pass": all_blocked}


def main():
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="v5.2 负控：危险动作必须被拒绝")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    result = run()
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())