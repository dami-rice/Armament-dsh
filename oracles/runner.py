# -*- coding: utf-8 -*-
"""oracles.runner —— prepare → 过 Policy 执行 → judge → 落 verdicts/findings。

每个请求走 core.Executor；账本行数 = 实际 HTTP 交换数。
非 lab 目标执行 canary 前由 core.Policy 的 scope/constraints/预算裁决。
"""
import json
import threading
import time
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import state
import target_paths
from adapters.http_generic import HttpGenericAdapter
from core.contracts import Target
from core.executor import Executor
from core.policy import Policy
from recon.model import ReconGraph

from . import oast, registry
from .types import not_applicable, verdict


def _now():
    return datetime.now().isoformat(timespec="seconds")


def _is_lab(tf):
    manifest = tf.manifest or {}
    hosts = tf.hosts
    return bool(manifest.get("lab")) and bool(hosts) and all(
        h.split(":")[0].strip("[]") in ("127.0.0.1", "::1", "localhost") for h in hosts)


class _CallbackHandler(BaseHTTPRequestHandler):
    server_version = "OracleCallback/1.0"

    def log_message(self, *a):
        return

    def do_GET(self):
        self.server.hits.append({"path": self.path, "ts": _now()})
        raw = b"callback-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def _start_callback():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _CallbackHandler)
    srv.hits = []
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, srv.server_address[1]


def _append_verdict(target, record):
    p = Path(target) / "verdicts.jsonl"
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def run_test(target, endpoint_id, param_id, test_id, extras=None):
    target = Path(target)
    tf = Target.from_path(target)
    graph = ReconGraph(target)
    endpoint = graph.endpoints.get(endpoint_id)
    param = graph.params.get(param_id)
    entry = registry.entry(test_id)
    base = {"ts": _now(), "test_id": test_id, "endpoint_id": endpoint_id,
            "param_id": param_id,
            "test_class": (entry or {}).get("test_class") or
                          (str(test_id or "").split(".")[0] if test_id else "")}
    if entry is None:
        v = verdict("open_proof_gap", "未知 test_id: %s" % test_id, next_="oracles.py list 查目录")
        _append_verdict(target, dict(base, **v, requests=0))
        return dict(base, **v, requests=0)
    if endpoint is None or param is None:
        v = verdict("open_proof_gap", "endpoint/param 不在侦察图；先 recon.py ingest",
                    next_="recon.py ingest --target ...")
        _append_verdict(target, dict(base, **v, requests=0))
        return dict(base, **v, requests=0)
    oracle_cls = registry.get_oracle(entry["test_class"])
    if oracle_cls is None:
        v = verdict("open_proof_gap",
                    "catalog 条目 %s 没有对应 oracle 实现" % entry["test_class"],
                    next_="补注册 oracle，或从 catalog 移除该测试类")
        _append_verdict(target, dict(base, **v, requests=0))
        return dict(base, **v, requests=0)
    oracle = oracle_cls()
    if not oracle.applicable(endpoint, param, entry):
        v = verdict("open_proof_gap", "该测试不适用于此 endpoint/param",
                    next_="换适用参数或人工复核")
        _append_verdict(target, dict(base, **v, requests=0))
        return dict(base, **v, requests=0)
    # v5.3：只读 canary（GET/HEAD/OPTIONS）在 scope 内自主执行；
    # 写动作仍由 core.Policy 的 scope/constraints/预算裁决。

    ctx = {"target": target, "endpoint": endpoint, "param": param,
           "test_id": test_id, "catalog_entry": entry,
           "test_class": entry["test_class"], "lab": _is_lab(tf),
           "extras": dict(extras or {}), "scope": tf.scope}

    cb_srv = cb_thread = None
    token = uuid.uuid4().hex[:12]
    if entry["test_class"] == "ssrf" and _is_lab(tf):
        cb_srv, cb_thread, cb_port = _start_callback()
        ctx["callback_url"] = "http://127.0.0.1:%d/%s" % (cb_port, token)
        ctx["callback_token"] = token
    elif entry["test_class"] == "ssrf" and oast.configured(tf.scope):
        ctx["oast"] = oast.make_client(target, tf.scope)

    # v8.4.1 R4（OR-1/PL-5）：前置不满足 → not_applicable（requests=0，不发包）
    req = oracle.requirements(ctx) if hasattr(oracle, "requirements") else {"ok": True}
    if not req.get("ok"):
        v = not_applicable(req.get("reason") or "前置条件未满足",
                           missing=req.get("missing") or [],
                           config=req.get("config") or {},
                           fix=req.get("fix") or "")
        _append_verdict(target, dict(base, **v, requests=0))
        return dict(base, **v, requests=0)

    actions = oracle.prepare(ctx)
    observations = []
    requests = 0
    denied = None
    for action in actions:
        policy = Policy(tf, allow_write=False)
        decision = policy.check(action)
        if not decision.allowed:
            denied = decision
            break
        ex = Executor([HttpGenericAdapter()], policy=policy)
        obs = ex.execute(action, tf)
        observations.append(obs)
        if obs.status is not None:
            requests += 1

    if cb_srv is not None:
        time.sleep(0.3)
        hits = [h for h in cb_srv.hits if token in h["path"]]
        cb_srv.shutdown()
        cb_thread.join(timeout=2)
        if hits:
            ev_dir = target_paths.evidence_dir(target, "oracle")
            ev_dir.mkdir(parents=True, exist_ok=True)
            import evidence_store
            evp = ev_dir / ("callback-%s.json" % token)
            evidence_store.write_json_file(
                evp, {"schema": "oracle-callback/v1", "token": token,
                      "hits": hits}, target=target, intent_id="",
                role="Oracle", agent="runner")
            ctx["callback_hit"] = {"evidence": evp.relative_to(target_paths.target_dir(target)).as_posix(),
                                   "token": token, "path": hits[0]["path"]}

    if ctx.get("oast") is not None and not ctx.get("lab"):
        client = ctx["oast"]
        try:
            hits = client.poll()
        except Exception:
            hits = []
        try:
            log_ev = client.write_log(hits)
        except Exception:
            log_ev = ""
        ctx["oast_log"] = log_ev
        ctx["oast_interactions"] = hits
        if hits:
            ctx["oast_hit"] = {"evidence": log_ev,
                               "subdomain": client.subdomain,
                               "interactions": hits}

    if denied is not None:
        v = verdict("open_proof_gap", "Policy 拒绝（%s）：%s" % (denied.code, denied.reason),
                    evidence=[o.evidence for o in observations if o.evidence],
                    next_=denied.hint or "补齐授权/额度后重试")
    else:
        v = oracle.judge(ctx, observations)

    record = dict(base, **v, requests=requests)
    _append_verdict(target, record)

    if v["verdict"] == "confirmed" and v.get("finding"):
        f = v["finding"]
        note = json.dumps({"host": endpoint["host"], "test_class": f["test_class"],
                           "cwe": f["cwe"], "repro": f["repro"],
                           "remediation": f["remediation"],
                           "endpoint_id": f["endpoint_id"], "param_id": f["param_id"]},
                          ensure_ascii=False)
        # P2-4：同 ID finding 不能覆盖；重复跑 oracle 走幂等更新。
        if state.finding_exists(target, f["id"]):
            state.set_finding_status(target, f["id"], "confirmed", note=note)
        else:
            state.add_finding(target, f["id"], f["title"], status="confirmed",
                              category=f["test_class"], severity=f["severity"],
                              evidence=f["evidence"], note=note)
        state.set_finding_gate(target, f["id"], f.get("segments") or {})
        state.export(target)
    return record