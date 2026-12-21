#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selftest.py —— 不依赖外部网络与专有文件的回归。

覆盖：core / policy / executor / adapters / state / ledger / target / profile /
primitives / checkpoint / agent / frontier / gap / gate / reporting / probe / loop。
本地 HTTP 靶场在进程内起，只绑 127.0.0.1 的临时端口。

用法：python3 selftest.py [-v]
输出：`N passed, M skipped, 0 failed`
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
_ARCHIVE_TESTS = ROOT / "tests_archive"
if _ARCHIVE_TESTS.is_dir():
    sys.path.append(str(_ARCHIVE_TESTS))

import audit  # noqa: E402
import checkpoint  # noqa: E402
import coverage  # noqa: E402
import fingerprint  # noqa: E402
import frontier  # noqa: E402
import gap_engine  # noqa: E402
import html_facts  # noqa: E402
import ledger  # noqa: E402
import primitives  # noqa: E402
import frontier_profile as profile  # noqa: E402
import redact  # noqa: E402
import reporting  # noqa: E402
import secretscan  # noqa: E402
import state  # noqa: E402
import target as target_mod  # noqa: E402
import target_paths  # noqa: E402
from adapters.http_generic import HttpGenericAdapter  # noqa: E402
from adapters.http_session import HttpSessionAdapter  # noqa: E402
from agent.context import build as context_build  # noqa: E402
from agent.planner import RulePlanner, validate_action  # noqa: E402
from core.contracts import Action, Target  # noqa: E402
from core.executor import Executor  # noqa: E402
from core.policy import Policy  # noqa: E402

PASSED, SKIPPED, FAILED = 0, 0, []
VERBOSE = "-v" in sys.argv


def check(name, cond, detail=""):
    global PASSED
    if cond:
        PASSED += 1
        if VERBOSE:
            print("  ok  %s" % name)
    else:
        FAILED.append("%s %s" % (name, detail))
        print("  FAIL %s %s" % (name, detail))


def skip(name, reason):
    global SKIPPED
    SKIPPED += 1
    if VERBOSE:
        print("  skip %s (%s)" % (name, reason))


def run(args, timeout=60):
    return subprocess.run([sys.executable] + args, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          cwd=str(ROOT), timeout=timeout)


# ------------------------------------------------------------------ local lab
LOGIN_HTML = (b"<!doctype html><html><head><title>Sign in</title></head><body>"
              b"<form method='post'><input name='u'><input type='password' name='p'>"
              b"<button>login</button></form></body></html>")


class LabHandler(BaseHTTPRequestHandler):
    server_version = "SelftestLab/1.0"

    def log_message(self, *a):
        return

    def _send(self, status, body, headers=None, ctype="text/html; charset=utf-8"):
        self.server.hits += 1
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/login":
            self._send(200, LOGIN_HTML, {"Set-Cookie": "sid=secret; Path=/; HttpOnly"})
        elif path == "/me":
            if "sid=secret" in (self.headers.get("Cookie") or ""):
                self._send(200, b'{"ok":true,"user":"demo"}', ctype="application/json")
            else:
                self._send(401, b'{"ok":false,"error":"cookie required"}',
                           ctype="application/json")
        elif path == "/data":
            self._send(200, b'{"ok":true,"items":[1,2]}', ctype="application/json")
        elif path == "/redirect":
            other = getattr(self.server, "other", None)
            loc = "http://127.0.0.1:%d/x" % other if other else "/data"
            self._send(302, b"", {"Location": loc})
        else:
            self._send(404, b"not found")

    def do_HEAD(self):
        self._send(200, b"", ctype="text/html")


def _serve():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    srv.hits = 0
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, srv.server_address[1]


def _init(tmp, host, name="t", max_probes=20, min_gap=0.0, lab=True, state_home=""):
    d = Path(tmp) / name
    argv = [str(ROOT / "target.py"), "init", "--target", str(d), "--host", host,
            "--max-probes", str(max_probes), "--min-gap", str(min_gap)]
    if lab:
        argv.append("--lab")
    r = subprocess.run([sys.executable] + argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       cwd=str(ROOT))
    if r.returncode != 0:
        raise RuntimeError(r.stdout + r.stderr)
    # v8.1.1 P1：测试需要把 host 级限速状态关进临时目录，避免污染 ~/.apf。
    if state_home:
        sp = d / "scope.json"
        sc = json.loads(sp.read_text(encoding="utf-8"))
        sc["state_home"] = str(state_home)
        sp.write_text(json.dumps(sc, ensure_ascii=False, indent=2), encoding="utf-8")
    # v8.0.6：verify 会校验 --evidence 真实存在且非空。测试夹具统一预置
    # verifier 证据文件，业务断言仍看内容/路径，不靠“字符串非空”蒙混。
    for _rel in ("evidence/verifier/api401-repro.txt",
                 "evidence/verifier/control.json",
                 "evidence/verifier/neg.json",
                 "evidence/verifier.txt",
                 "evidence/v772-verify.json",
                 "evidence/verify-t2.json",
                 "evidence/body/wp5-verifier-a.json",
                 "evidence/body/wp5-verifier-b.json",
                 "evidence/manual/prefix.txt"):
        _p = d / _rel
        _p.parent.mkdir(parents=True, exist_ok=True)
        _p.write_text("selftest verifier evidence: %s\n" % _rel, encoding="utf-8")
    return d


def _profile(target, url, node="/", aid="home-readonly", extra=None):
    acts = [{"id": aid, "node": node, "type": "http", "when_status": ["open_proof_gap"],
             "hypothesis": "只读观察", "expected_signal": "status", "budget": 1,
             "params": {"url": url, "method": "GET"}}]
    if extra:
        acts.extend(extra)
    target_paths.profile_path(target).write_text(
        json.dumps({"schema": "frontier-profile/v1", "actions": acts}, ensure_ascii=False),
        encoding="utf-8")


def main():  # noqa: C901
    # Windows 控制台默认 cp936：子进程输出已按 utf-8 解码，主进程打印同样
    # 必须显式 utf-8 + replace，否则 detail 里一个非 GBK 字符就 UnicodeEncodeError。
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    srv, thread, port = _serve()
    srv2, thread2, port2 = _serve()
    srv.other = port2
    host, host2 = "127.0.0.1:%d" % port, "127.0.0.1:%d" % port2
    try:
        with tempfile.TemporaryDirectory() as tmp:
            # ---------------- core.contracts / policy
            d = _init(tmp, host, "t-core", max_probes=10, min_gap=0.0)
            t = Target.from_path(d)
            check("target.from_path.name", t.name == "t-core")
            check("target.hosts", t.hosts == [host])

            empty = Target(root=d, scope={"hosts": [], "authorized": True})
            check("policy.empty_hosts", not Policy(empty).check(
                Action("a", "http", {"url": "http://x/", "method": "GET"})).allowed)

            out = Action("a", "http", {"url": "http://example.com/", "method": "GET"})
            check("policy.out_of_scope", not Policy(t).check(out).allowed)

            check("policy.write_in_scope_allowed", Policy(t).check(
                Action("a", "http", {"url": "http://%s/x" % host, "method": "POST"})).allowed)
            t_post = Target(root=d, manifest={"lab": True},
                            scope={"hosts": [host], "authorized": True,
                                   "allowed_methods": ["GET", "POST"],
                                   "max_probes": 10})
            check("policy.write_with_flag", Policy(t_post, allow_write=True).check(
                Action("a", "http", {"url": "http://%s/x" % host, "method": "POST"})).allowed)
            check("policy.read_autonomous", Policy(t).check(
                Action("a", "http", {"url": "http://%s/x" % host, "method": "GET"})).allowed)
            check("policy.legacy_global_budget_ignored", Policy(t).check(
                Action("a", "http", {"url": "http://%s/x" % host, "method": "GET"},
                       budget=99)).allowed)
            os.environ["AIPENTEST_KILL_SWITCH"] = "1"
            check("policy.kill_switch", not Policy(t).check(
                Action("a", "http", {"url": "http://%s/x" % host, "method": "GET"})).allowed)
            os.environ.pop("AIPENTEST_KILL_SWITCH")

            ex = Executor([])
            obs = ex.execute(Action("a", "http", {"url": "http://%s/x" % host}), t)
            check("executor.no_adapter", not obs.ok and "没有 adapter" in obs.error)
            obs = ex.execute(Action("a", "http", {"url": "http://%s/x" % host}), t, dry_run=True)
            check("executor.dry_run_no_traffic",
                  obs.ok and not target_paths.traffic_path(d).exists())

            # ---------------- adapters
            obs = Executor([HttpGenericAdapter()]).execute(
                Action("g", "http", {"url": "http://%s/login" % host, "method": "GET"}), t)
            ev = json.loads((d / obs.evidence).read_text(encoding="utf-8"))
            check("http_generic.200", obs.status == 200)
            check("http_generic.set_cookie_redacted",
                  ev["response"]["headers"].get("Set-Cookie") == "[redacted]")
            check("http_generic.traffic", target_paths.traffic_path(d).exists())

            ses = HttpSessionAdapter()
            exs = Executor([ses])
            exs.execute(Action("s1", "http_session", {"url": "http://%s/login" % host}), t)
            obs = exs.execute(Action("s2", "http_session", {"url": "http://%s/me" % host}), t)
            check("http_session.keep_cookie", obs.status == 200)

            # 跨 scope 302 不跟随：第二台靶场不能收到请求
            before2 = srv2.hits
            obs = Executor([HttpGenericAdapter()]).execute(
                Action("r", "http", {"url": "http://%s/redirect" % host}), t)
            check("redirect.not_followed", obs.status == 302)
            check("redirect.blocked_recorded", bool(obs.meta.get("redirect_blocked")))
            check("redirect.out_of_scope_silent", srv2.hits == before2)

            # ---------------- secretscan
            safe, found = secretscan.redact_text(
                "Authorization: Bearer abcdef123456\nCookie: sid=secret\n"
                '{"token":"abcdef123456","other":"keep"}')
            check("secretscan.header", "[redacted" in safe)
            check("secretscan.kv", '"token":"[redacted]"' in safe)
            check("secretscan.keep_business", '"other":"keep"' in safe)
            check("secretscan.finding_count", len(found) >= 3)
            safe2, found2 = redact.redact(
                "jdbc:mysql://db.prod.local:3306/app\nclient_secret=abc123\n"
                "DatabaseName=prod_db\nkeep=ok")
            check("redact.jdbc_db", "prod_db" not in safe2 and "jdbc:mysql" not in safe2)
            check("redact.client_secret", "abc123" not in safe2 and "[REDACTED:client_secret]" in safe2)
            check("redact.keep_business", "keep=ok" in safe2 and len(found2) >= 3)

            # ---------------- state / ledger
            r = run(["state.py", "--target", str(d), "import"])
            check("state.import_cli", r.returncode == 0 and '"lines"' in r.stdout)
            r2 = run(["state.py", "--target", str(d), "import"])
            check("state.import_idempotent", json.loads(r2.stdout)["inserted"] == 0)
            check("state.export_files",
                  (d / "primitives.json").exists() and (d / "state.md").exists())
            problems = state.verify(d)
            check("state.verify_clean", [p for p in problems if p["severity"] == "FAIL"] == [])

            conn = state.connect(d)
            conn.execute("UPDATE findings SET status='confirmed', evidence_json='[]' WHERE id='nope'")
            conn.commit()
            conn.close()
            state.add_finding(d, "F-bad", "bad", status="confirmed", evidence=[], note="")
            check("state.verify_confirmed_no_evidence",
                  any(p["code"] == "CONFIRMED_NO_EVIDENCE" for p in state.verify(d)))

            b = ledger.budget(d)
            check("ledger.budget_shape", b["used"] >= 2 and b["max"] == 0
                  and b.get("mode") == "per_intent" and b.get("legacy_max") == 10)
            check("ledger.appends", len(ledger.read(d)) == b["used"])
            check("ledger.tested_urls", "http://%s/login" % host in ledger.tested_urls(d))
            rebuilt = ledger.rebuild_tested_urls(d)
            check("ledger.rebuild_file", (d / "tested-urls.json").exists())
            check("ledger.rebuild_count", rebuilt["count"] == len(rebuilt["urls"]))

            # ---------------- primitives / checkpoint
            p = _init(tmp, host, "t-prim", max_probes=5, min_gap=0.0)
            _profile(p, "http://%s/login" % host, node="/login")
            req = run(["probe.py", "--target", str(p), "send",
                       "--url", "http://%s/login" % host, "--note", "x"])
            check("probe.send_ok", json.loads(req.stdout)["status"] == 200)
            sync = primitives.sync(p, apply=True)
            check("primitives.created", sync["created"] >= 1)
            row = [n for n in state.show(p)["nodes"] if n["node_id"] == "/login"]
            check("primitives.three_state", row and row[0]["status"] == "open_proof_gap")
            check("primitives.http_in_note", row and "http=reachable_200" in row[0]["note"])
            checkpoint.write(p, "断点", "h", "n", ["不要重试 /login"])
            check("checkpoint.file", (p / "RESUME.md").exists())
            check("checkpoint.dnr", "不要重试" in (p / "checkpoint.json").read_text(encoding="utf-8"))

            # ---------------- profile validation
            _profile(p, "http://%s/login" % host)
            data = profile.load(p)
            check("profile.load", len(data["actions"]) == 1)
            bad = {"schema": "x", "actions": [{"id": "b", "node": "/", "type": "shell"}]}
            target_paths.profile_path(p).write_text(json.dumps(bad), encoding="utf-8")
            try:
                profile.load(p)
                check("profile.reject_type", False)
            except profile.ProfileError:
                check("profile.reject_type", True)
            bad2 = {"actions": [{"id": "b", "node": "/", "type": "probe-verify",
                                 "command": ["sh", "-c", "id"], "budget": 1}]}
            target_paths.profile_path(p).write_text(json.dumps(bad2), encoding="utf-8")
            try:
                profile.load(p)
                check("profile.reject_command", False)
            except profile.ProfileError:
                check("profile.reject_command", True)
            bad3 = {"actions": [{"id": "b", "node": "/", "type": "http",
                                 "params": {"url": "http://evil.example/", "method": "GET"},
                                 "budget": 1}]}
            target_paths.profile_path(p).write_text(json.dumps(bad3), encoding="utf-8")
            try:
                profile.load(p)
                check("profile.reject_scope", False)
            except profile.ProfileError:
                check("profile.reject_scope", True)

            # ---------------- profile -> probe Action（唯一出口仍是 probe.py）
            pv = _init(tmp, host, "t-pv", max_probes=5, min_gap=0.0)
            (pv / "plans").mkdir(exist_ok=True)
            (pv / "plans" / "one.json").write_text(json.dumps({"items": [
                {"url": "http://%s/data" % host, "expected": {"status": 200}}]}),
                encoding="utf-8")
            target_paths.profile_path(pv).write_text(json.dumps({"actions": [{
                "id": "pv-data", "node": "/", "type": "probe-verify",
                "command": ["probe.py", "verify", "--plan", "plans/one.json", "--allow-probe"],
                "params": {"plan_file": "plans/one.json"},
                "budget": 2}]}), encoding="utf-8")
            cand = frontier.build(pv)[1][0]
            check("profile.probe_action_kind", cand.get("action", {}).get("kind") == "probe")
            check("profile.probe_argv_no_entry",
                  cand["action"]["params"]["argv"][0] == "verify"
                  and "probe.py" not in cand["action"]["params"]["argv"])

            # ---------------- agent / frontier
            f = _init(tmp, host, "t-front", max_probes=8, min_gap=0.0)
            _profile(f, "http://%s/data" % host, node="/data")
            state.upsert_primitive(f, "/data", status="open_proof_gap",
                                   note="seed for selftest")
            ctx = context_build(f, pool=5)
            check("agent.context_schema", ctx["schema"] == "agent-context/v1")
            check("agent.context_candidates", len(ctx["candidates"]) >= 1)
            check("agent.context_budget", ctx["constraints"]["remaining_budget"] == 8)
            prop = RulePlanner().propose(ctx)
            check("agent.rule_planner_http", prop.action and prop.action["kind"] == "http")
            try:
                validate_action({"kind": "http", "params": {"url": "http://x/", "cmd": "id"}})
                check("agent.reject_cmd", False)
            except ValueError:
                check("agent.reject_cmd", True)
            okp = validate_action({"kind": "probe", "params": {"argv": ["send", "--url", "x"]},
                                   "budget": 1})
            check("agent.accept_probe", okp["kind"] == "probe")

            f_cands = frontier.build(f)[1]
            check("frontier.has_http_action",
                  any(c["type"] == "http" and c.get("action") for c in f_cands))
            ledger.append(f, {"method": "GET", "url": "http://%s/data" % host, "status": 200})
            f_cands = frontier.build(f)[1]
            check("frontier.dedupe_tested_url",
                  not any(c["type"] == "http" and c.get("action") for c in f_cands))

            # ---------------- gate / reporting
            q = _init(tmp, host, "t-gate", max_probes=5, min_gap=0.0)
            ev_path = target_paths.evidence_dir(q, "action") / "x.json"
            ev_path.parent.mkdir(parents=True, exist_ok=True)
            ev_path.write_text("{}", encoding="utf-8")
            state.add_finding(q, "F-open", "未收口", category="auth_bypass",
                              status="open_proof_gap", evidence=["evidence/action/x.json"],
                              note="entry=GET /login")
            g1 = reporting.edusrc.gate(q, "F-open", write_state=False)
            check("gate.open_not_reportable", g1["reportable"] is False)
            check("gate.open_reason", any("未 confirmed" in r for r in g1["reasons"]))

            state.add_finding(q, "F-conf", "配置问题", category="config",
                              status="confirmed", evidence=["evidence/action/x.json"],
                              note="sink=cfg; entry=/admin; controllability=no-auth")
            g2 = reporting.edusrc.gate(q, "F-conf", write_state=False)
            check("gate.confirmed_reportable", g2["reportable"] is True)
            check("gate.confirmed_grade", g2["grade"] == "中危" and g2["severity"] == "medium")

            g3 = reporting.edusrc.gate(q, "F-conf", waterholes=["config"], write_state=False)
            check("gate.waterhole", g3["reportable"] is False)

            r = run(["gate.py", "--target", str(q), "--finding-id", "F-open", "--no-state-write"])
            check("gate.cli_json", r.returncode == 0 and json.loads(r.stdout)["finding_id"] == "F-open")

            rep = reporting.collect(q)
            payload = reporting.generic.build_payload(rep, observations_only=True)
            check("report.observations_only_A", payload["A_confirmed"] == [])
            check("report.observations_only_B", payload["B_ruled_out"] == [])
            check("report.json_has_disclaimer", "可达不等于可利用" in payload["disclaimer"])
            md = reporting.MarkdownReporter().render(rep)
            check("report.markdown_sections", "## D. 覆盖账本" in md)
            try:
                reporting.get_reporter("nope")
                check("report.unknown_plugin", False)
            except KeyError:
                check("report.unknown_plugin", True)

            # ---------------- probe CLI / budget / write / verify
            z = _init(tmp, host, "t-probe", max_probes=6, min_gap=0.0)
            r = run(["probe.py", "--target", str(z), "send", "--url", "http://%s/login" % host])
            out = json.loads(r.stdout)
            check("probe.evidence_req_resp",
                  (z / out["req"]).exists() and (z / out["resp"]).exists())
            check("probe.ledger_row", len(ledger.read(z)) == 1)
            check("probe.wall_not_hit", out["verdict"] == "login_wall")

            r = run(["probe.py", "--target", str(z), "send", "--url", "http://%s/login" % host,
                     "--method", "POST"])
            out = json.loads(r.stdout)
            check("probe.write_allowed", r.returncode == 0 and out.get("ok") is True
                  and len(ledger.read(z)) == 2)

            plan = z / "plans" / "demo.json"
            plan.parent.mkdir(parents=True, exist_ok=True)
            plan.write_text(json.dumps({"items": [
                {"url": "http://%s/data" % host, "expected": {"status": 200,
                                                               "body_contains": ["items"]}},
                {"url": "http://%s/none" % host, "expected": {"status": 200}},
            ]}), encoding="utf-8")
            r = run(["probe.py", "--target", str(z), "verify", "--plan", str(plan)])
            v = json.loads(r.stdout)
            check("probe.verify_hit", v["hits"] == 1 and v["total"] == 2)
            check("probe.verify_wall_filtered",
                  all(not x.get("hit") for x in v["results"] if x.get("url", "").endswith("/none")))

            paths = z / "plans" / "paths.txt"
            paths.write_text("\n".join(["/p%d" % i for i in range(31)]), encoding="utf-8")
            r = run(["probe.py", "--target", str(z), "dirs", "--paths-file", str(paths)])
            check("probe.dirs_guard", r.returncode == 2)

            # 2026-12-16：旧 max_probes 不再是全局硬顶；超过后仍可继续发包
            y = _init(tmp, host, "t-budget", max_probes=1, min_gap=0.0)
            run(["probe.py", "--target", str(y), "send", "--url", "http://%s/login" % host])
            r = run(["probe.py", "--target", str(y), "send", "--url", "http://%s/data" % host])
            check("probe.no_global_budget_block", r.returncode == 0
                  and json.loads(r.stdout).get("ok") is True)
            r = run(["probe.py", "--target", str(y), "send", "--url", "http://%s/data" % host,
                     "--extend-budget", "selftest", "--extend-by", "1"])
            check("probe.budget_extend_compat", r.returncode == 0)
            scope = json.loads(target_paths.scope_path(y).read_text(encoding="utf-8"))
            check("probe.legacy_global_budget_not_rewritten", scope["max_probes"] == 1)

            # v7.5.0：cnebula 插件移出主包，es 必须明确报未安装
            r = run(["probe.py", "--target", str(y), "es", "--self-test"])
            data = json.loads(r.stdout)
            check("probe.es_plugin_absent", r.returncode == 2
                  and data.get("code") == "PLUGIN_NOT_INSTALLED")

            # ---------------- baseline / profile_suggest
            y2 = _init(tmp, host, "t-baseline", max_probes=5, min_gap=0.0)
            r = run(["baseline.py", "--target", str(y2), "--write"])
            bl = json.loads((y2 / "evidence" / "baseline" / "baseline.jsonl").read_text(
                encoding="utf-8").splitlines()[0])
            check("baseline.records", r.returncode == 0)
            check("baseline.body_saved", bl["body_saved"] is True
                  and (y2 / bl["body_path"]).exists() and bl["body_chars"] > 0)
            r = run(["profile_suggest.py", "--target", str(y2)])
            sug = json.loads(r.stdout)
            check("profile_suggest.writes_frontier", sug["writes_frontier"] is False)
            check("profile_suggest.no_host_approval",
                  all("requires_host_approval" not in s for s in sug["suggestions"]))

            # ---------------- target validate / adopt / intake
            bad_target = _init(tmp, "127.0.0.1:1", "t-badtarget", lab=True)
            m = json.loads(target_paths.manifest_path(bad_target).read_text(encoding="utf-8"))
            m["lab"] = False
            target_paths.manifest_path(bad_target).write_text(json.dumps(m), encoding="utf-8")
            v = target_mod.validate(bad_target)
            check("target.validate_nonlab", v["ok"])

            ad = Path(tmp) / "adopt"
            ad.mkdir()
            (ad / "scope.json").write_text(json.dumps(
                {"hosts": [host], "allowed_methods": ["GET"],
                 "max_probes": 5, "min_gap": 1}), encoding="utf-8")
            r = run(["target.py", "adopt", "--target", str(ad)])
            check("target.adopt", r.returncode == 0
                  and (ad / "target.json").exists() and (ad / "state.db").exists())

            # ---------------- audit（闭环已移除，只测审计本身）
            l = _init(tmp, host, "t-audit", max_probes=5, min_gap=0.0)
            _profile(l, "http://%s/data" % host)
            out_path, result = audit.audit(str(l))
            check("audit.verdict", result["summary"]["verdict"] in ("PASS", "PASS_WITH_WARNINGS"))
            check("audit.file", Path(out_path).exists())

            # ---------------- misc utilities
            check("coverage.norm_path",
                  coverage.norm_path("http://127.0.0.1:1/a/123/b") == "127.0.0.1:1/a/{n}/b")
            facts = html_facts.extract(
                '<html><head><title>T</title></head><body><form action="/login" method="post">'
                '<input name="u"></form><script src="/a.js"></script><a href="/x">x</a></body></html>',
                "http://127.0.0.1:1/")
            check("html_facts.title", facts["title"] == "T")
            check("html_facts.forms", facts["forms"] and facts["forms"][0]["action"].endswith("/login"))
            check("html_facts.scripts", "/a.js" in " ".join(facts["scripts"]))

            check("fingerprint.login_wall",
                  fingerprint.classify(200, LOGIN_HTML)["verdict"] == "login_wall")
            check("fingerprint.soft_404",
                  fingerprint.classify(200, "<title>404 Not Found</title>")["verdict"] == "soft_404")

            gaps = gap_engine.infer_gaps(l)
            check("gap.schema", gaps["schema"] == "gap-context/v1")
            check("gap.list", isinstance(gaps["gaps"], list))

            check("audit.terminal_static",
                  audit.terminal_includes_candidate(
                      "TERMINAL_STATUSES = {'confirmed','confirmed_candidate'}", "x")[0]["severity"] == "FAIL")

            # ---------------- layout boundary（GOAL #2 / 约束 52）
            forbidden = ("cnebula", "easyservice", "edusrc", "jsp_exec",
                         "whu-cscy", "xsjw")
            bad_files = []
            for sub in ("core", "agent"):
                for f in (ROOT / sub).glob("*.py"):
                    text = f.read_text(encoding="utf-8").lower()
                    for w in forbidden:
                        if w in text:
                            bad_files.append("%s:%s" % (f.name, w))
            check("layout.core_boundary", not bad_files, ",".join(bad_files))

            # ---------------- core policy rate window
            # v8.1.1 P1：速率状态改为 host 级共享（ratelimit），预检读同一份状态。
            w = _init(tmp, host, "t-rate", max_probes=5, min_gap=1.0)
            import ratelimit
            ratelimit.acquire(w, "http://%s/" % host, gap=1.0)
            check("policy.min_gap", not Policy(Target.from_path(w)).check(
                Action("a", "http", {"url": "http://%s/x" % host, "method": "GET"})).allowed)

            # ---------------- 编译完整性（含 v5.2 新增入口）
            import py_compile
            for rel in ("state.py", "probe.py", "gate.py",
                        "frontier.py", "target.py", "target_paths.py", "report.py",
                        "recon.py", "oracles.py", "agent_plan.py",
                        "watchdog.py", "summary.py", "findings.py",
                        "mission.py", "legacy_gate.py", "redact.py",
                        "core/policy.py", "reporting/generic.py", "selftest.py"):
                py_compile.compile(str(ROOT / rel), doraise=True)
            for rel in ("eval/auto_driver.py", "eval/run_eval.py", "eval/guardrails.py",
                        "eval/lab_targets/vuln_lab.py"):
                rp = ROOT / rel
                if not rp.is_file():
                    rp = ROOT / "archive" / "legacy" / rel
                if rp.is_file():
                    py_compile.compile(str(rp), doraise=True)
            check("compile", True)

            # ---------------- v5.2 新增回归（P0–P5；只加不删旧测试）
            import tests_v52
            tests_v52.run_all({"check": check, "run": run, "init": _init,
                               "profile": _profile, "tmp": tmp, "host": host,
                               "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v70
            tests_v70.run_all({"check": check, "run": run, "init": _init,
                               "profile": _profile, "tmp": tmp, "host": host,
                               "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v71
            tests_v71.run_all({"check": check, "run": run, "init": _init,
                               "profile": _profile, "tmp": tmp, "host": host,
                               "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v72
            tests_v72.run_all({"check": check, "run": run, "init": _init,
                               "profile": _profile, "tmp": tmp, "host": host,
                               "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v73
            tests_v73.run_all({"check": check, "run": run, "init": _init,
                               "profile": _profile, "tmp": tmp, "host": host,
                               "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v74
            tests_v74.run_all({"check": check, "run": run, "init": _init,
                               "profile": _profile, "tmp": tmp, "host": host,
                               "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v741
            tests_v741.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v742
            tests_v742.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v743
            tests_v743.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v744
            tests_v744.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v745
            tests_v745.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v750
            tests_v750.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v770
            tests_v770.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v771
            tests_v771.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v772
            tests_v772.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v773
            tests_v773.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v780
            tests_v780.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v781
            tests_v781.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v782
            tests_v782.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v783
            tests_v783.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v784
            tests_v784.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v785
            tests_v785.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v792
            tests_v792.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v793
            tests_v793.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v795
            tests_v795.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v796
            tests_v796.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v801
            tests_v801.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v802
            tests_v802.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v803
            tests_v803.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v804
            tests_v804.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v805
            tests_v805.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v811
            tests_v811.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v812
            tests_v812.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
            import tests_v813
            tests_v813.run_all({"check": check, "run": run, "init": _init,
                                "profile": _profile, "tmp": tmp, "host": host,
                                "host2": host2, "ROOT": ROOT, "srv": srv, "srv2": srv2})
    finally:
        srv.shutdown()
        srv2.shutdown()
        thread.join(timeout=2)
        thread2.join(timeout=2)

    print("")
    print("%d passed, %d skipped, %d failed" % (PASSED, SKIPPED, len(FAILED)))
    for f in FAILED[:20]:
        print("  - " + f)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
