#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WP-1 出站计量闭环回归测试（unittest，无需 pytest）。

覆盖：
  - claim 生成/轮换 attempt_id + fencing_token，release/reclaim 清零；
  - guard fencing 校验：有效 / 旧 token / 过期 / 缺头 / audit / legacy；
  - record_dsh_usage 拒绝旧 attempt（STALE_ATTEMPT）；
  - ledger.global_budget 阈值与历史花费隔离；
  - audit / dal efficiency 只统计 actual（过滤 reported 估算）；
  - dal capture 状态（mproxy_actual vs reported_only）。
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit  # noqa: E402
import body_api  # noqa: E402
import graph  # noqa: E402
import ledger  # noqa: E402
from capture import guard  # noqa: E402
from dashboard import actions, dal  # noqa: E402


class _AllowDecision:
    allowed = True
    code = "OK"
    reason = ""


def make_target():
    t = Path(tempfile.mkdtemp(prefix="dsh-outbound-test-"))
    (t / "reports").mkdir()
    return t


def add_intent(target, node_id="intent-test1", state="open", owner="", quota=100,
               payload_extra=None):
    payload = {"summary": "测试意图", "budget": quota, "quota": quota}
    if payload_extra:
        payload.update(payload_extra)
    return graph.append_node(target, "intent", state=state, owner=owner,
                             node_id=node_id, payload=payload)


def claim(target, node_id="intent-test1", agent="dsh:worker-1", ttl=600):
    return actions.dsh_claim(str(target), node_id, agent, ttl=ttl)


class FencingClaimTests(unittest.TestCase):
    def setUp(self):
        self.target = make_target()
        add_intent(self.target)

    def tearDown(self):
        shutil.rmtree(self.target, ignore_errors=True)

    def test_claim_issues_and_rotates_attempt_token(self):
        first = claim(self.target)
        self.assertTrue(first["attempt_id"].startswith("att-"))
        self.assertTrue(first["fencing_token"].startswith("fence-"))
        self.assertEqual(first["fencing_epoch"], 1)
        p1 = graph.get(str(self.target), "intent-test1")["payload"]
        self.assertEqual(p1["attempt_id"], first["attempt_id"])
        self.assertEqual(p1["fencing_token"], first["fencing_token"])

        graph.release_intent(str(self.target), "intent-test1", "dsh:worker-1")
        released = graph.get(str(self.target), "intent-test1")
        self.assertEqual(released["state"], "open")
        self.assertEqual(released["payload"].get("attempt_id"), "")
        self.assertEqual(released["payload"].get("fencing_token"), "")
        self.assertEqual(released["payload"].get("fencing_epoch"), 0)

        second = claim(self.target, agent="dsh:worker-2")
        self.assertNotEqual(second["attempt_id"], first["attempt_id"])
        self.assertNotEqual(second["fencing_token"], first["fencing_token"])
        self.assertEqual(second["fencing_epoch"], 2)
        self.assertTrue(second["fencing_token"].startswith("fence-"))

    def test_expired_lease_takeover_rotates_token(self):
        first = claim(self.target)
        graph.update_node(str(self.target), "intent-test1",
                          payload_merge={"lease_ts": time.time() - 10})
        second = claim(self.target, agent="dsh:worker-2")
        self.assertEqual(second["fencing_epoch"], 2)
        self.assertNotEqual(second["fencing_token"], first["fencing_token"])
        self.assertNotEqual(second["attempt_id"], first["attempt_id"])

    def test_reclaim_clears_fencing(self):
        claim(self.target)
        graph.update_node(str(self.target), "intent-test1",
                          payload_merge={"lease_ts": time.time() - 10})
        graph.reclaim_intent(str(self.target), "intent-test1")
        node = graph.get(str(self.target), "intent-test1")
        self.assertEqual(node["state"], "open")
        self.assertEqual(node["payload"].get("fencing_token"), "")
        self.assertEqual(node["payload"].get("attempt_id"), "")

    def test_record_dsh_usage_requires_current_attempt(self):
        out = claim(self.target)
        agent = "dsh:worker-1"
        good = body_api.record_dsh_usage(
            str(self.target), "intent-test1", agent, count=2,
            url="http://a.test/x", attempt_id=out["attempt_id"])
        self.assertTrue(good["ok"])
        self.assertEqual(good["usage_kind"], "reported")
        self.assertEqual(good["budget"]["used_actual"], 0)
        self.assertEqual(good["budget"]["used_reported"], 2)
        with self.assertRaises(ValueError) as ctx:
            body_api.record_dsh_usage(
                str(self.target), "intent-test1", agent, count=1,
                attempt_id="att-old-0-deadbeef")
        self.assertIn("STALE_ATTEMPT", str(ctx.exception))
        with self.assertRaises(ValueError) as ctx2:
            body_api.record_dsh_usage(
                str(self.target), "intent-test1", agent, count=1)
        self.assertIn("STALE_ATTEMPT", str(ctx2.exception))

    def test_dsh_usage_action_forwards_attempt(self):
        out = claim(self.target)
        rec = actions.dsh_usage(
            str(self.target), "intent-test1", "dsh:worker-1", count=1,
            attempt_id=out["attempt_id"])
        self.assertTrue(rec["ok"])
        self.assertEqual(rec["usage_kind"], "reported")
        self.assertFalse(rec["counts_budget"])
        with self.assertRaises(ValueError):
            actions.dsh_usage(str(self.target), "intent-test1", "dsh:worker-1",
                              attempt_id="att-wrong")


class GuardFencingTests(unittest.TestCase):
    def setUp(self):
        self.target = make_target()
        add_intent(self.target)
        self.out = claim(self.target)
        self.iid = "intent-test1"
        self.attempt = self.out["attempt_id"]
        self.token = self.out["fencing_token"]

    def tearDown(self):
        shutil.rmtree(self.target, ignore_errors=True)

    def _eval(self, **kw):
        params = dict(target_dir=str(self.target), method="GET",
                      url="http://a.test/api/x", intent_id=self.iid,
                      intent_owner="dsh:worker-1", category="api",
                      attempt_id=self.attempt, fencing_token=self.token)
        params.update(kw)
        with mock.patch("core.policy.Policy.check", return_value=_AllowDecision()):
            return guard.evaluate(**params)

    def test_valid_token_allowed(self):
        res = self._eval()
        self.assertTrue(res["allowed"], res)
        self.assertEqual(res["fencing"], "ok")

    def test_stale_token_denied_409(self):
        res = self._eval(fencing_token="fence-deadbeef")
        self.assertFalse(res["allowed"])
        self.assertEqual(res["code"], "STALE_LEASE")
        self.assertEqual(res["status"], 409)

    def test_stale_attempt_denied_409(self):
        res = self._eval(attempt_id="att-old-1-deadbeef")
        self.assertFalse(res["allowed"])
        self.assertEqual(res["code"], "STALE_LEASE")
        self.assertEqual(res["status"], 409)

    def test_released_intent_denied_409(self):
        graph.release_intent(str(self.target), self.iid, "dsh:worker-1")
        res = self._eval()
        self.assertFalse(res["allowed"])
        self.assertEqual(res["code"], "STALE_LEASE")
        self.assertEqual(res["status"], 409)

    def test_expired_lease_denied_409(self):
        graph.update_node(str(self.target), self.iid,
                          payload_merge={"lease_ts": time.time() - 10})
        res = self._eval()
        self.assertFalse(res["allowed"])
        self.assertEqual(res["code"], "LEASE_EXPIRED")
        self.assertEqual(res["status"], 409)

    def test_missing_header_dsh_denied_by_default(self):
        with mock.patch.dict(os.environ, {"APF_CAPTURE_FENCING": "dsh"}):
            res = self._eval(attempt_id="", fencing_token="")
        self.assertFalse(res["allowed"])
        self.assertEqual(res["code"], "FENCING_REQUIRED")
        self.assertEqual(res["status"], 409)

    def test_missing_header_audit_allows_and_logs(self):
        with mock.patch.dict(os.environ, {"APF_CAPTURE_FENCING": "audit"}):
            res = self._eval(attempt_id="", fencing_token="")
        self.assertTrue(res["allowed"], res)
        self.assertEqual(res["fencing"], "missing_alert")
        ev = self.target / "state" / "events.jsonl"
        self.assertTrue(ev.exists())
        types = [json.loads(x).get("type") for x in ev.read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertIn("fencing_header_missing", types)

    def test_stale_token_audit_allows_and_logs(self):
        with mock.patch.dict(os.environ, {"APF_CAPTURE_FENCING": "audit"}):
            res = self._eval(fencing_token="fence-deadbeef")
        self.assertTrue(res["allowed"], res)
        self.assertEqual(res["fencing"], "audit_stale_lease")

    def test_non_dsh_missing_header_allows_with_alert(self):
        with mock.patch.dict(os.environ, {"APF_CAPTURE_FENCING": "dsh"}):
            res = self._eval(attempt_id="", fencing_token="", intent_owner="Worker-1")
        # owner 仍以 graph 节点里的 dsh: 为准；显式模拟非 DSH owner 节点
        self.assertFalse(res["allowed"])  # graph owner 是 dsh:worker-1
        add_intent(self.target, node_id="intent-legacy-owner", state="running",
                   owner="Worker-1", quota=50,
                   payload_extra={"lease_ts": time.time() + 600,
                                  "fencing_token": "fence-legacy-owner",
                                  "attempt_id": "att-legacy-owner-1"})
        res2 = self._eval(intent_id="intent-legacy-owner", intent_owner="Worker-1",
                          attempt_id="", fencing_token="")
        self.assertTrue(res2["allowed"], res2)
        self.assertEqual(res2["fencing"], "missing_alert")

    def test_legacy_intent_without_token_allowed(self):
        add_intent(self.target, node_id="intent-legacy", state="running",
                   owner="dsh:legacy", quota=50,
                   payload_extra={"lease_ts": time.time() + 600})
        res = self._eval(intent_id="intent-legacy", intent_owner="dsh:legacy",
                         attempt_id="", fencing_token="")
        self.assertTrue(res["allowed"], res)
        self.assertEqual(res["fencing"], "legacy_no_token")

    def test_fencing_off_mode_allows(self):
        with mock.patch.dict(os.environ, {"APF_CAPTURE_FENCING": "off"}):
            res = self._eval(fencing_token="fence-wrong")
        self.assertTrue(res["allowed"], res)
        self.assertEqual(res["fencing"], "off")

    def test_enforce_mode_blocks_non_dsh_missing_header(self):
        add_intent(self.target, node_id="intent-legacy-owner", state="running",
                   owner="Worker-1", quota=50,
                   payload_extra={"lease_ts": time.time() + 600,
                                  "fencing_token": "fence-legacy-owner",
                                  "attempt_id": "att-legacy-owner-1"})
        with mock.patch.dict(os.environ, {"APF_CAPTURE_FENCING": "enforce"}):
            res = self._eval(intent_id="intent-legacy-owner", intent_owner="Worker-1",
                             attempt_id="", fencing_token="")
        self.assertFalse(res["allowed"])
        self.assertEqual(res["code"], "FENCING_REQUIRED")
        self.assertEqual(res["status"], 409)


class GlobalBudgetTests(unittest.TestCase):
    def setUp(self):
        self.target = make_target()
        add_intent(self.target, node_id="intent-run", quota=100)
        add_intent(self.target, node_id="intent-done", state="done", quota=500)
        claim(self.target, node_id="intent-run")
        self.target = str(self.target)

    def tearDown(self):
        shutil.rmtree(self.target, ignore_errors=True)

    def _actual(self, n, intent_id="", cls="probe"):
        for _ in range(n):
            rec = {"method": "GET", "url": "http://a.test/x", "status": 200,
                   "class": cls, "usage_kind": "actual", "via": "capture-proxy"}
            if intent_id:
                rec["intent_id"] = intent_id
            ledger.append(self.target, rec)

    def _reported(self, n, intent_id="intent-run"):
        for _ in range(n):
            ledger.append(self.target, {"method": "GET", "url": "http://a.test/x",
                                        "status": 200, "class": "probe",
                                        "usage_kind": "reported",
                                        "source": "dsh", "intent_id": intent_id})

    def test_global_budget_thresholds_and_isolation(self):
        self._actual(50, "intent-done")          # 已完成意图历史花费，不计入
        self._actual(70, "intent-run")
        self._actual(10, "")                     # 未归因 actual 计入
        self._reported(30)                       # reported 不扣配额
        self._actual(5, "intent-run", "evidence_fetch")  # 取证帧不计
        g = ledger.global_budget(self.target)
        self.assertEqual(g["running_quota"], 100)
        self.assertEqual(g["soft_cap"], 150)
        self.assertEqual(g["running_used"], 70)
        self.assertEqual(g["unattributed"], 10)
        self.assertEqual(g["used_actual"], 80)
        self.assertFalse(g["warn"])
        self.assertFalse(g["exceeded"])

        self._actual(40, "intent-run")
        g = ledger.global_budget(self.target)
        self.assertEqual(g["used_actual"], 120)
        self.assertEqual(g["ratio"], 0.8)
        self.assertTrue(g["warn"])
        self.assertFalse(g["exceeded"])

        self._actual(30, "intent-run")
        g = ledger.global_budget(self.target)
        self.assertEqual(g["used_actual"], 150)
        self.assertTrue(g["exceeded"])
        self.assertIn("软顶", g["hint"])

        b = ledger.budget(self.target)
        self.assertEqual(b["global_soft_cap"]["soft_cap"], 150)
        self.assertTrue(b["global_soft_cap"]["exceeded"])


class AuditDalAccountingTests(unittest.TestCase):
    def setUp(self):
        self.target = make_target()

    def tearDown(self):
        shutil.rmtree(self.target, ignore_errors=True)

    def _actual(self, n, intent_id="intent-a", via="capture-proxy"):
        for _ in range(n):
            ledger.append(str(self.target), {
                "method": "GET", "url": "http://a.test/api", "status": 200,
                "class": "probe", "usage_kind": "actual", "via": via,
                "source": "capture", "intent_id": intent_id})
        # 模拟 traffic.jsonl 同时收到同一批 actual 记录（真实路径由 state 导入/旁路追加）
        tp = self.target / "traffic.jsonl"
        for _ in range(n):
            with tp.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"method": "GET", "url": "http://a.test/api",
                                     "status": 200, "class": "probe",
                                     "usage_kind": "actual", "intent_id": intent_id}) + "\n")

    def _reported(self, n, intent_id="intent-a"):
        for _ in range(n):
            ledger.append(str(self.target), {
                "method": "GET", "url": "http://a.test/api", "status": 200,
                "class": "probe", "usage_kind": "reported", "via": "dsh",
                "source": "dsh", "intent_id": intent_id})
            with (self.target / "traffic.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"method": "GET", "url": "http://a.test/api",
                                     "status": 200, "class": "probe",
                                     "usage_kind": "reported", "source": "dsh",
                                     "intent_id": intent_id}) + "\n")

    def test_efficiency_and_report_facts_ignore_reported(self):
        self._actual(2)
        self._reported(3)
        eff = dal._collect_efficiency(
            self.target, [], {"confirmed": 0, "ruled_out": 0, "open_proof_gap": 0},
            {}, [], {}, [])
        self.assertEqual(eff["actual_ledger_rows"], 2)
        self.assertEqual(eff["reported_estimates"], 3)
        self.assertEqual(eff["probes"], 2)
        facts = audit.report_facts(str(self.target))
        self.assertEqual(facts["probes_used"], 2)
        self.assertEqual(facts["ledger_rows"], 2)
        self.assertEqual(facts["ledger_reported_rows"], 3)

    def test_budget_drift_ignores_reported_rows(self):
        base = self.target / "evidence" / "baseline"
        base.mkdir(parents=True)
        (base / "baseline.jsonl").write_text('{"url":"http://a.test/"}\n', encoding="utf-8")
        manual = self.target / "evidence" / "manual"
        manual.mkdir(parents=True)
        (manual / "manual-probes.jsonl").write_text('{"url":"http://a.test/m"}\n', encoding="utf-8")
        self._actual(2, via="baseline.py")
        self._reported(4)
        findings = audit._budget_findings(str(self.target), self.target)
        self.assertEqual(findings, [])

    def test_capture_status_mproxy_actual_when_port_listening(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            rec_dir = self.target / "inventory" / "proxy-logs"
            rec_dir.mkdir(parents=True)
            (rec_dir / "recorder.json").write_text(json.dumps({
                "status": "running", "port": port, "listen": "127.0.0.1:%d" % port,
                "target": str(self.target)}), encoding="utf-8")
            active = self.target.parent / ("active-%d.json" % os.getpid())
            active.write_text(json.dumps({
                "target": str(self.target), "host": "127.0.0.1", "port": port}),
                encoding="utf-8")
            try:
                st = dal._collect_capture_status(self.target, active_path=active)
                self.assertEqual(st["budget_source"], "mproxy_actual")
                self.assertTrue(st["active"])
                self.assertEqual(st["proxy_port"], port)
            finally:
                active.unlink(missing_ok=True)
        finally:
            srv.close()
        st2 = dal._collect_capture_status(self.target)
        self.assertEqual(st2["budget_source"], "reported_only")

    def test_capture_status_reported_only_when_port_closed_or_other_target(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.close()
        active = self.target.parent / ("active-%d.json" % os.getpid())
        active.write_text(json.dumps({"target": str(self.target), "host": "127.0.0.1",
                                      "port": port}), encoding="utf-8")
        try:
            st = dal._collect_capture_status(self.target, active_path=active)
            self.assertEqual(st["budget_source"], "reported_only")
            self.assertIn("未监听", st["detail"])
            active.write_text(json.dumps({"target": "D:/other/target", "host": "127.0.0.1",
                                          "port": 18080}), encoding="utf-8")
            st2 = dal._collect_capture_status(self.target, active_path=active)
            self.assertEqual(st2["budget_source"], "reported_only")
            self.assertIn("其他目标", st2["detail"])
        finally:
            active.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)