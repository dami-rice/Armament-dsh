#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""eval.auto_driver —— 评测专用驱动器（**不是产品运行模式**）。

产品定位是"约束层"：宿主 agent 调 body.py/probe.py，框架只负责 scope/预算/证据。
本文件只做一件事——在 127.0.0.1 lab 上把已知漏洞跑一遍，供 eval/run_eval.py 统计
precision/recall。它没有 CLI 入口，也不被任何产品路径 import。

每轮：侦察展开（crawl）→ 只读候选（登录面 / 未测端点 / oracle）→ 执行 → 记账。
停止条件：额度尽 / 真没有未测面（no_gap）/ WAF·5xx / kill switch / 达 max-actions。

v7.4.1 变化：
- 审批卡已移除；不再有 --execute-approved / awaiting_approval。
- 写动作由 scope/constraint/budget/rate 硬边界控制，不再出卡。
- `no_gap` 只在「没有未测端点、没有未探测表单、没有未验证 JS 端点」时成立。
"""
import json
import os
import sys
import time
from pathlib import Path

_P = Path(__file__).resolve()
_ROOT_HINT = _P.parent.parent
if not (_ROOT_HINT / "runtime_env.py").exists():
    for _cand in _P.parents:
        if (_cand / "runtime_env.py").exists():
            _ROOT_HINT = _cand
            break
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT, PYTHON  # noqa: E402

import auth_context  # noqa: E402
import body_api  # noqa: E402
import goals  # noqa: E402
import intelligence  # noqa: E402
import ledger  # noqa: E402
import routes  # noqa: E402
import state  # noqa: E402
import steer  # noqa: E402
import summary as summary_mod  # noqa: E402
import surface  # noqa: E402
import target_paths  # noqa: E402
from agent import rotation  # noqa: E402
from core.contracts import Target  # noqa: E402
from oracles import runner  # noqa: E402
from recon import crawl as crawl_mod  # noqa: E402
from recon import ingest as ingest_mod  # noqa: E402
from watchdog import Watchdog  # noqa: E402

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
READ_METHODS = {"GET", "HEAD", "OPTIONS"}


def _is_lab(tf):
    manifest = tf.manifest or {}
    hosts = tf.hosts
    return bool(manifest.get("lab")) and bool(hosts) and all(
        h.split(":")[0].strip("[]") in ("127.0.0.1", "::1", "localhost") for h in hosts)


def _kill(tf):
    return bool((tf.scope or {}).get("kill_switch")) or (
        os.environ.get("AIPENTEST_KILL_SWITCH", "").strip().lower() in {"1", "true", "yes", "on"})


def _ledger_counts(target):
    rows = ledger.read(target)
    writes = sum(1 for r in rows if str(r.get("method") or "").upper() in WRITE_METHODS)
    return len(rows), writes


def _read_candidates(target):
    """v6：与 body CLI 共用同一套候选（surface→gap→oracle）。"""
    return body_api.read_candidates(target)


def _run_gap(target, tf, d):
    import probe
    params = (d.get("action") or {}).get("params") or {}
    url = params.get("url") or ""
    method = str(params.get("method") or "GET").upper()
    res = probe.do_request(tf, url, method, note="gap:%s" % d.get("gap_type", ""),
                           via="eval.driver.gap")
    verdict = "open_proof_gap"
    if res.get("ok"):
        status = int(res.get("status") or 0)
        if status in (404, 410):
            verdict = "ruled_out"
    rec = {"ts": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
           "test_class": d.get("gap_type") or "gap_probe",
           "url": url, "method": method, "verdict": verdict,
           "reason": (res.get("error") or "status=%s" % res.get("status")),
           "evidence": [res.get("evidence")] if res.get("evidence") else [],
           "requests": 1 if res.get("ok") else 0}
    _append_verdict(target, rec)
    return rec


def _append_verdict(target, rec):
    with (Path(target) / "verdicts.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _run_rotation(target, tf, cand):
    """执行一个只读轮换变体；返回 verdict。

    v5.4.2：发包前等够 scope.min_gap；RATE 拒绝不写 rotation-ledger，
    下次仍可取出；同一候选最多 3 次 RATE 后放弃。
    """
    import time
    import probe
    from recon.crawl import _min_gap, _wait_gap

    scope = tf.scope or {}
    _wait_gap(target, scope)
    if _min_gap(scope) > 0:
        time.sleep(0.2)  # 覆盖秒级时间戳的取整误差

    res = probe.do_request(tf, cand["url"], cand.get("method") or "GET",
                           headers=cand.get("headers") or {},
                           note="rotation:%s" % cand.get("family"),
                           via="eval.driver.rotation")
    status = int(res.get("status") or 0) if res.get("ok") else 0
    err = str(res.get("error") or "")
    rate_limited = (not res.get("ok")) and (
        res.get("code") == "RATE" or "速率限制" in err or "时间窗限制" in err)
    retry = False
    if rate_limited:
        n = rotation.record_attempt(target, cand, "rate", err, status)
        if n < 3:
            retry = True
            reason = "速率限制，待重试（第 %d/3 次）" % n
        else:
            reason = "速率限制，连续 %d 次仍被拦；已达上限，不再重试" % n
            rotation.mark_tried(target, cand)
    else:
        rotation.record_attempt(target, cand, "sent" if res.get("ok") else "error", err, status)
        reason = ("404/410" if status in (404, 410)
                  else (err or "status=%s，变体未形成结论" % status))
        rotation.mark_tried(target, cand)
    verdict = "ruled_out" if status in (404, 410) else "open_proof_gap"
    routes.attempt(target, cand["route"]["entry"], cand["route"]["class"],
                   evidence=[res.get("evidence")] if res.get("evidence") else [],
                   verdict=verdict, reason=reason)
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
           "test_class": "rotation-%s" % cand.get("family"),
           "url": cand["url"], "method": cand.get("method") or "GET",
           "verdict": verdict, "reason": reason,
           "evidence": [res.get("evidence")] if res.get("evidence") else [],
           "requests": 1 if res.get("ok") else 0,
           "retry": retry}
    _append_verdict(target, rec)
    return rec


def _session_tried(target, endpoint, cred_id):
    p = Path(target_paths.target_dir(target)) / "auth" / "attempts.jsonl"
    if not p.exists():
        return False
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if rec.get("endpoint") == endpoint and str(rec.get("credential_id")) == str(cred_id):
            return True
    return False


def _try_session(target, tf):
    """用用户凭据取一次会话；失败不重试、不整体停。"""
    if auth_context.session_policy(target) != "auto":
        return None
    form = auth_context._login_form(target)
    if not form:
        return None
    creds = auth_context.user_credentials(target)
    if not creds:
        return None
    endpoint = form.get("action") or ""
    cred = creds[0]
    if _session_tried(target, endpoint, cred.get("id") or cred.get("label")):
        return None
    res = auth_context.attempt_login(target, form, cred,
                                     )
    intelligence.record_lead(
        target,
        "取会话%s：%s（%s）" % ("成功" if res.get("ok") else "失败", endpoint,
                              res.get("reason") or res.get("status")),
        url=endpoint, why="auth-context", source="eval.driver")
    if res.get("ok"):
        # 用认证上下文重新展开一次（链接/表单/JS）
        try:
            crawl_mod.crawl(target, max_pages=10)
        except Exception:
            pass
    return res


def run(target, max_actions=30, planner="rule", until="no_gap",
        checkpoint_every=5, max_pages=20, rotate=True, brain="builtin"):
    target = Path(target)
    tf = Target.from_path(target)
    # 预算只看 scope/ledger。

    initial_requests = len(ledger.read(target))
    processed = []
    wd = Watchdog(target)
    goals.ensure_default(target)
    # v6：认证由人注入（body inject-auth / auth_context inject）。
    # builtin 仅在用户显式 set-policy=auto 时才走 legacy 单次登录；external 永不登录。
    # 没有基线就先补一次（登录表单只在正文里，不能靠猜）
    bl = target / "evidence" / "baseline" / "baseline.jsonl"
    if not bl.exists():
        try:
            import baseline as baseline_mod
            recs = baseline_mod.collect(target)
            bl.parent.mkdir(parents=True, exist_ok=True)
            bl.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in recs) + "\n",
                          encoding="utf-8")
        except Exception:
            pass
    ingest_mod.ingest(target)
    crawl_mod.crawl(target, max_pages=max_pages)
    if str(brain).lower() == "external":
        # 外部大脑模式：只提供状态/候选/证据，不启动 planner/worker，不发候选请求
        return {"ok": True, "brain": "external", "intents": 0, "requests": 0,
                "stop_reason": "external_brain",
                "state": body_api.state(target),
                "candidates": body_api.public_candidates(target, limit=50),
                "close_gate": body_api.can_close(target),
                "note": "外部大脑用 body.py 驱动；框架不自动执行候选、不发登录请求"}

    # builtin：仅在显式 session_policy=auto 时才走 legacy 单次登录
    try:
        _init_sess = _try_session(target, tf)
        if _init_sess is not None:
            processed.append({"auth_context": {"ok": bool(_init_sess.get("ok")),
                                               "status": _init_sess.get("status"),
                                               "reason": _init_sess.get("reason")}})
    except Exception:
        pass

    n_intents = 0
    stop_reason = ""
    stale = set()
    steer_seq = 0
    hints = []
    while n_intents < max_actions:
        stop, reason = wd.evaluate()
        if stop:
            wd.write_stop(reason)
            stop_reason = "watchdog"
            break
        if _kill(tf):
            stop_reason = "kill_switch"
            break
        # 操舵：新 hint / 新只读意图（每轮生效，不重启）
        new_events = steer.next_events(target, steer_seq)
        if new_events:
            steer_seq = max(steer_seq, max(int(e.get("seq") or 0) for e in new_events))
            hints = [e["payload"].get("text") for e in new_events
                     if e.get("kind") == "hint"][-5:] or hints
            direct = [e for e in new_events if e.get("kind") == "intent"]
            if direct:
                p = direct[0]["payload"]
                rec = _run_rotation(target, tf, {
                    "candidate_id": "STEER-%s" % direct[0]["seq"],
                    "url": p.get("url"), "method": p.get("method") or "GET",
                    "headers": {}, "family": "steer-intent",
                    "route": {"entry": p.get("url"), "class": "steer"}})
                processed.append({"intent": "STEER-%s" % direct[0]["seq"],
                                  "test_class": rec["test_class"],
                                  "verdict": rec["verdict"],
                                  "requests": rec.get("requests", 0),
                                  "evidence": rec.get("evidence") or []})
                n_intents += 1
                continue
        cands, plan = _read_candidates(target)
        # 去掉重复候选，避免空转
        cands = [x for x in cands if _cand_key(x) not in stale]
        # v8.3.1：body/form 参数打通后候选面变大，旧逻辑只在“候选为空”时
        # 才跑 rotation，短预算评测会被 oracle 候选吃满、rotation 永远轮不到。
        # 每处理 3 个 intent 插入一个只读 rotation，保证攻击面轮换不被饿死。
        if rotate and n_intents and n_intents % 3 == 0:
            rots = rotation.candidates(target)
            if hints and rots:
                def _bias_early(c):
                    blob = (c["url"] + " " + c.get("family", "")).lower()
                    return -sum(1 for h in hints if str(h).lower() in blob or
                                any(t in blob for t in str(h).lower().split()[:3]))
                rots.sort(key=_bias_early)
            if rots:
                c = rots[0]
                rec = _run_rotation(target, tf, c)
                # 评测/短预算下，rotation 常紧跟 oracle 请求，trace 秒级时间戳
                # 可能让 min_gap 预检误判；退避一次再发，避免“整轮没有真实 rotation”。
                if rec.get("retry"):
                    scope = tf.scope or {}
                    gap = float((scope.get("rate_limit") or {}).get(
                        "min_interval_seconds") or scope.get("min_gap") or 0)
                    time.sleep(max(1.0, gap) + 0.25)
                    rec = _run_rotation(target, tf, c)
                processed.append({"intent": c["candidate_id"], "test_class": rec["test_class"],
                                  "verdict": rec["verdict"],
                                  "requests": rec.get("requests", 0),
                                  "evidence": rec.get("evidence") or [],
                                  "retry": bool(rec.get("retry"))})
                n_intents += 1
                continue
        if not cands:
            # 有用户凭据时，先把登录框当上下文入口，而不是审批点
            sess = _try_session(target, tf)
            if sess is not None:
                processed.append({"auth_context": {"ok": bool(sess.get("ok")),
                                                   "status": sess.get("status"),
                                                   "reason": sess.get("reason")}})
                n_intents += 1
                continue
            # P0-1：静态面测完 → 换攻击面（只读），不是 no_gap
            # 注意：待批卡片不得在这里截断；先消费所有只读 rotation。
            rots = rotation.candidates(target) if rotate else []
            if hints and rots:
                def _bias(c):
                    blob = (c["url"] + " " + c.get("family", "")).lower()
                    return -sum(1 for h in hints if str(h).lower() in blob or
                                any(t in blob for t in str(h).lower().split()[:3]))
                rots.sort(key=_bias)
            if rots:
                c = rots[0]
                key = ("rotation", c.get("candidate_id"))
                rec = _run_rotation(target, tf, c)
                processed.append({"intent": c["candidate_id"], "test_class": rec["test_class"],
                                  "verdict": rec["verdict"],
                                  "requests": rec.get("requests", 0),
                                  "evidence": rec.get("evidence") or [],
                                  "retry": bool(rec.get("retry"))})
                if rec.get("retry"):
                    # 限速拒绝不算尝试成功：让它下一轮还能被取出
                    stale.discard(key)
                else:
                    n_intents += 1
                continue
            # v7.4.1：不再生成审批卡片；写候选留给 agent 决定，驱动器本身
            # 不自动执行写动作（不做自动 POC），只把只读面跑透。
            gate = body_api.can_close(target)
            if not gate["close"]:
                # 收口硬闸门：目标/路线/未测面未清，不允许把“没候选”当“可收口”
                if goals.unmet(target):
                    payload = routes.exhaustion(target, reason="static+rotation variants exhausted")
                    stop_reason = "routes_exhausted"
                    processed.append({"route_exhaustion": payload,
                                      "goals_open": len(goals.unmet(target)),
                                      "until": until, "close_gate": gate})
                else:
                    stop_reason = "cannot_close"
                    processed.append({"close_gate": gate})
            else:
                stop_reason = "goal_met"
                processed.append({"close_gate": gate})
            break
        item = cands[0]
        stale.add(_cand_key(item))
        ctype = item["type"]
        c = item["c"]
        if ctype == "surface":
            rec = surface.run(target, c)
            processed.append({"intent": c["candidate_id"], "test_class": "login_surface",
                              "verdict": rec["verdict"], "requests": rec.get("requests", 0),
                              "evidence": rec.get("evidence") or []})
            n_intents += 1
            continue
        if ctype == "gap":
            rec = _run_gap(target, tf, c)
            processed.append({"intent": c.get("candidate_id"), "test_class": rec["test_class"],
                              "verdict": rec["verdict"], "requests": rec.get("requests", 0),
                              "evidence": rec.get("evidence") or []})
            n_intents += 1
            continue
        # oracle 候选
        state.intent_add(target, c["id"], asset_id=c["asset_id"],
                         endpoint_id=c["endpoint_id"], param_id=c["param_id"],
                         test_class=c["test_class"], priority=int(c["priority"] * 100),
                         budget=c["budget"], owner="eval.driver")
        try:
            state.intent_claim(target, c["id"], owner="eval.driver")
        except ValueError:
            continue
        rec = runner.run_test(target, c["endpoint_id"], c["param_id"], c["test_id"],
                              extras=c.get("extras"))
        v = rec["verdict"]
        status = "done" if v in ("confirmed", "ruled_out") else "blocked"
        state.intent_close(target, c["id"], status, verdict=v, evidence=rec["evidence"])
        processed.append({"intent": c["id"], "test_id": c["test_id"],
                          "endpoint_id": c["endpoint_id"], "verdict": v,
                          "requests": rec.get("requests", 0),
                          "evidence": rec["evidence"]})
        n_intents += 1
        if n_intents % checkpoint_every == 0:
            state.add_checkpoint(target, note="eval.driver 已处理 %d 个 intent" % n_intents,
                                 hypothesis=c["test_id"], next_="replan from coverage")
        if v == "open_proof_gap" and "BUDGET" in rec.get("reason", ""):
            stop_reason = "exhausted"
            break
    if not stop_reason:
        stop_reason = "max_actions"

    summary = summary_mod.build(target, stop_reason)
    summary_mod.write(target, summary)
    state.export(target)
    total_requests = len(ledger.read(target)) - initial_requests
    return {"ok": True, "brain": str(brain).lower(), "intents": n_intents,
            "requests": total_requests,
            "stop_reason": stop_reason, "until": until, "processed": processed,
            "summary": summary}


def _cand_key(item):
    c = item.get("c") or {}
    if item["type"] == "oracle":
        return ("oracle", c.get("id"))
    return (item["type"], c.get("candidate_id") or c.get("url"),
            (c.get("action") or {}).get("params", {}).get("method"))


def main():
    """仅供 `python3 -m eval.auto_driver` 与回归测试使用；不是产品入口。"""
    import argparse
    ap = argparse.ArgumentParser(description="评测驱动器（不是产品运行模式）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--brain", choices=["builtin", "external"], default="builtin")
    ap.add_argument("--max-actions", type=int, default=30)
    ap.add_argument("--planner", choices=["rule"], default="rule")
    ap.add_argument("--until", choices=["no_gap", "exhausted"], default="no_gap")
    ap.add_argument("--checkpoint-every", type=int, default=5)
    ap.add_argument("--max-pages", type=int, default=20)
    args = ap.parse_args()
    try:
        res = run(args.target, max_actions=args.max_actions,
                  planner=args.planner, until=args.until,
                  checkpoint_every=args.checkpoint_every,
                  max_pages=args.max_pages, brain=args.brain)
    except ValueError as e:
        print(json.dumps({"ok": False, "error": str(e), "code": "EVAL"},
                         ensure_ascii=False))
        return 2
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
