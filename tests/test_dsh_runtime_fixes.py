#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DSH 租约 / PID 证明链回归测试（unittest，无需 pytest）。"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import body_api  # noqa: E402
import graph  # noqa: E402
import ledger  # noqa: E402
from dashboard import actions, dal  # noqa: E402


def make_target():
    t = Path(tempfile.mkdtemp(prefix="dsh-lease-test-"))
    (t / "reports").mkdir()
    return str(t)


class DshLeaseTests(unittest.TestCase):
    def setUp(self):
        self.target = make_target()
        graph.append_node(
            self.target, "intent", state="open", node_id="intent-test1",
            payload={"summary": "测试意图", "budget": 100, "quota": 100},
        )

    def tearDown(self):
        shutil.rmtree(self.target, ignore_errors=True)

    def test_dsh_claim_and_heartbeat_default_positive_ttl(self):
        out = actions.dsh_claim(self.target, "intent-test1", "dsh:worker-1")
        self.assertEqual(out["ttl"], actions.DSH_DEFAULT_LEASE_TTL)
        self.assertTrue(out["lease_until"])
        node = graph.get(self.target, "intent-test1")
        lease_ts = float((node.get("payload") or {}).get("lease_ts") or 0)
        self.assertGreater(lease_ts, time.time() + 500)
        # ttl=0 也不再表示永久不回收
        hb = actions.dsh_heartbeat(self.target, "intent-test1", "dsh:worker-1", ttl=0)
        self.assertEqual(hb["ttl"], actions.DSH_DEFAULT_LEASE_TTL)
        self.assertTrue(hb["lease_until"])
        # 其他 owner 在租约有效时不能重复领取
        with self.assertRaises(ValueError):
            graph.claim_intent(self.target, "intent-test1", "dsh:worker-2")

    def test_legacy_zero_lease_dsh_uses_heartbeat_freshness(self):
        stale = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() - 1000))
        graph.append_node(
            self.target, "intent", state="running", owner="dsh:old-worker",
            node_id="intent-stale",
            payload={"summary": "旧零租约", "budget": 10, "quota": 10,
                     "lease_ts": 0, "lease_until": "", "heartbeat_at": stale},
        )
        out = graph.claim_intent(self.target, "intent-stale", "dsh:new-worker")
        self.assertEqual(out.get("owner"), "dsh:new-worker")
        self.assertEqual(out.get("state"), "running")

        fresh = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() - 5))
        graph.append_node(
            self.target, "intent", state="running", owner="dsh:live-worker",
            node_id="intent-live",
            payload={"summary": "旧零租约但心跳新鲜", "budget": 10, "quota": 10,
                     "lease_ts": 0, "lease_until": "", "heartbeat_at": fresh},
        )
        with self.assertRaises(ValueError):
            graph.claim_intent(self.target, "intent-live", "dsh:new-worker")

    def test_legacy_non_dsh_zero_lease_stays_locked(self):
        graph.append_node(
            self.target, "intent", state="running", owner="Worker-1",
            node_id="intent-legacy",
            payload={"summary": "旧脚本零租约", "budget": 10, "quota": 10,
                     "lease_ts": 0, "lease_until": ""},
        )
        with self.assertRaises(ValueError):
            graph.claim_intent(self.target, "intent-legacy", "dsh:new-worker")


class VerifyPidProofTests(unittest.TestCase):
    def setUp(self):
        self.target = make_target()

    def tearDown(self):
        shutil.rmtree(self.target, ignore_errors=True)

    def _find_node(self, fid):
        for node in graph.load(self.target).values():
            if node.get("kind") in ("finding", "find") and (
                node.get("id") == fid
                or (node.get("payload") or {}).get("finding_id") == fid
            ):
                return node
        return None

    def test_dsh_record_forwards_agent_pid(self):
        out = actions.dsh_record(
            self.target, "", "dsh:worker-1", kind="finding",
            payload={"title": "路由 PID 传递", "summary": "测试 dashboard 路由",
                     "category": "idor"},
            agent_pid=33333,
        )
        self.assertTrue(out.get("ok"))
        node = self._find_node(out.get("finding_id"))
        self.assertIsNotNone(node)
        self.assertEqual((node.get("payload") or {}).get("finder_pid"), 33333)

    def test_record_accepts_explicit_role_pid_and_verify_reports_pid_agent(self):
        rec = body_api.record(
            self.target, "finding",
            {"title": "PID 证明链测试", "summary": "测试角色进程绑定",
             "status": "open_proof_gap", "category": "idor",
             "endpoint": "/api/test"},
            source="dsh-armament", intent_id="", agent="dsh:worker-1",
            role_pid=11111,
        )
        fid = rec.get("id")
        nodes = graph.load(self.target)
        node = None
        for n in nodes.values():
            if n.get("kind") in ("finding", "find") and (n.get("id") == fid or
                    (n.get("payload") or {}).get("finding_id") == fid):
                node = n
                break
        self.assertIsNotNone(node, "finding node not found")
        self.assertEqual((node.get("payload") or {}).get("finder_pid"), 11111)

        ev_path = Path(self.target) / "reports" / "verify.txt"
        ev_path.write_text("independent proof\n", encoding="utf-8")
        out = body_api.verify_finding(
            self.target, fid, "Verifier", "confirm", ["reports/verify.txt"],
            note="independent replay", verifier_agent="Verifier",
            verifier_pid=22222,
        )
        verification = out.get("verification") or {}
        self.assertEqual(verification.get("independence_proof"), "pid+agent")
        self.assertEqual(verification.get("finder_pid"), 11111)
        self.assertEqual(verification.get("verifier_pid"), 22222)


class DshBudgetAccountingTests(unittest.TestCase):
    """2026-12-21：mproxy actual 唯一扣配额，DSH reported 只对照不扣配额。"""

    IID = "intent-budget-acc"

    def setUp(self):
        self.target = make_target()
        (Path(self.target) / "target.json").write_text(
            json.dumps({"name": "acc-test", "hosts": ["a.test"]}), encoding="utf-8")
        graph.append_node(
            self.target, "intent", state="running", owner="dsh:worker-1",
            node_id=self.IID,
            payload={"summary": "预算口径测试", "budget": 100, "quota": 100},
        )

    def tearDown(self):
        shutil.rmtree(self.target, ignore_errors=True)

    def _actual(self, n=1):
        for i in range(n):
            ledger.append(self.target, {
                "method": "GET", "url": "http://a.test/%d" % i, "status": 200,
                "source": "capture", "via": "capture-proxy",
                "intent_id": self.IID, "class": "probe", "usage_kind": "actual",
            })

    def test_dsh_estimate_is_reported_only_and_does_not_deduct_quota(self):
        out = body_api.record_dsh_usage(
            self.target, self.IID, "dsh:worker-1", count=3,
            method="GET", url="http://a.test/a", via="dsh:pwsh")
        self.assertEqual(out["usage_kind"], "reported")
        self.assertFalse(out["counts_budget"])
        rows = ledger.read(self.target)
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(ledger.usage_kind(r) == "reported" for r in rows))

        ib = ledger.intent_budget(self.target, self.IID)
        self.assertEqual(ib["used"], 0)
        self.assertEqual(ib["used_actual"], 0)
        self.assertEqual(ib["used_reported"], 3)
        self.assertEqual(ib["remaining"], 100)
        self.assertTrue(ib["actual_capture_missing"])
        self.assertIn("无 mproxy 实际流量", ib["reconcile_warning"])

        show = body_api.intent_show(self.target, self.IID)
        self.assertEqual(show["budget"]["used_actual"], 0)
        self.assertEqual(show["budget"]["used_reported"], 3)
        self.assertIn("无 mproxy 实际流量", show["budget"]["reconcile_warning"])
        listed = body_api.intent_list(self.target)["intents"][0]
        self.assertEqual(listed["used_actual"], 0)
        self.assertEqual(listed["used_reported"], 3)

    def test_actual_consumes_quota_and_reconciliation_warns_only_when_reported_exceeds(self):
        self._actual(5)
        body_api.record_dsh_usage(
            self.target, self.IID, "dsh:worker-1", count=2, via="dsh:web_fetch")
        ib = ledger.intent_budget(self.target, self.IID)
        self.assertEqual(ib["used_actual"], 5)
        self.assertEqual(ib["used_reported"], 2)
        self.assertEqual(ib["remaining"], 95)
        self.assertEqual(ib["reconcile_warning"], "")

        body_api.record_dsh_usage(
            self.target, self.IID, "dsh:worker-1", count=8, via="dsh:manual")
        ib = ledger.intent_budget(self.target, self.IID)
        self.assertEqual(ib["used_actual"], 5)
        self.assertEqual(ib["used_reported"], 10)
        self.assertEqual(ib["remaining"], 95)
        self.assertFalse(ib["actual_capture_missing"])
        self.assertIn("高于 mproxy 实际 5 条", ib["reconcile_warning"])

    def test_legacy_dsh_rows_without_usage_kind_are_reported(self):
        ledger.append(self.target, {
            "method": "GET", "url": "http://a.test/legacy", "status": 200,
            "source": "dsh", "via": "dsh:pwsh",
            "intent_id": self.IID, "class": "probe",
        })
        ib = ledger.intent_budget(self.target, self.IID)
        self.assertEqual(ib["used_actual"], 0)
        self.assertEqual(ib["used_reported"], 1)
        self.assertTrue(ib["actual_capture_missing"])

    def test_reserve_ignores_reported_rows(self):
        body_api.record_dsh_usage(
            self.target, self.IID, "dsh:worker-1", count=50, via="dsh:pwsh")
        # reported 不扣配额：仍可正常预留，不应报 INTENT_BUDGET_EXCEEDED
        ledger.reserve(self.target, need=10, key="r-test", intent_id=self.IID)
        self.assertGreater(ledger.intent_budget(self.target, self.IID)["remaining"], 0)

    def test_budget_and_dashboard_card_report_actual_and_reported(self):
        self._actual(2)
        body_api.record_dsh_usage(
            self.target, self.IID, "dsh:worker-1", count=3, via="dsh:pwsh")
        b = ledger.budget(self.target)
        self.assertEqual(b["used_actual"], 2)
        self.assertEqual(b["used_reported"], 3)
        self.assertEqual(b["intent_used"], 2)
        stats = dal._project_card_stats(Path(self.target))
        card = stats["intent_budget"]
        self.assertEqual(card["used"], 2)
        self.assertEqual(card["used_actual"], 2)
        self.assertEqual(card["used_reported"], 3)
        self.assertEqual(card["allocated"], 100)


if __name__ == "__main__":
    unittest.main()