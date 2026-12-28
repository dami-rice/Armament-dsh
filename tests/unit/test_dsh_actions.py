import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import graph  # noqa: E402
from dashboard import actions  # noqa: E402


class DshActionOwnerTests(unittest.TestCase):
    """Smoke tests for the DSH Worker owner gate in record/finish."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="dsh-action-test-")
        self.target = os.path.join(self.tmp, "target")
        os.makedirs(self.target)
        node = graph.append_node(
            self.target, "intent", payload={"summary": "测试意图"}, state="open", owner=""
        )
        self.intent_id = node["id"]
        assigned = graph.assign_intent(
            self.target, self.intent_id, "dsh:planner", request_id="req-test-1"
        )
        self.assignment_id = assigned["payload"]["assignment_id"]
        graph.attach_intent(
            self.target, self.intent_id, self.assignment_id, "dsh:worker-1"
        )

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_attach_replaces_placeholder_owner(self):
        node = graph.get(self.target, self.intent_id)
        self.assertEqual(node["owner"], "dsh:worker-1")
        self.assertEqual(node["state"], "running")

    def test_record_requires_matching_owner(self):
        with self.assertRaises(ValueError) as ctx:
            actions.dsh_record(
                self.target,
                self.intent_id,
                "dsh:other",
                kind="evidence",
                payload={"title": "t", "summary": "s"},
            )
        self.assertIn("禁止写别人的意图", str(ctx.exception))

        out = actions.dsh_record(
            self.target,
            self.intent_id,
            "dsh:worker-1",
            kind="evidence",
            payload={"title": "t", "summary": "s"},
        )
        self.assertTrue(out["ok"])
        self.assertTrue(out["evidence_ref"].startswith("evidence/body/"))

    def test_finish_requires_matching_owner_and_closes_intent(self):
        with self.assertRaises(ValueError) as ctx:
            actions.dsh_finish(
                self.target,
                self.intent_id,
                "dsh:other",
                state="exhausted",
                reason="done",
                remaining="无剩余",
            )
        self.assertIn("只有 claim 该 intent 的 agent 才能 finish", str(ctx.exception))

        out = actions.dsh_finish(
            self.target,
            self.intent_id,
            "dsh:worker-1",
            state="exhausted",
            reason="已试完",
            remaining="无剩余",
            summary="最小冒烟",
        )
        self.assertTrue(out["ok"])
        self.assertEqual(out["state"], "exhausted")
        node = graph.get(self.target, self.intent_id)
        self.assertEqual(node["state"], "exhausted")

    def test_finding_grade_overwrites_severity_and_locks(self):
        import state
        from reporting import standard

        state.add_finding(self.target, "F-grade", "假 404 绕过", status="confirmed", category="sqli", severity="low")
        out = actions.dsh_finding_grade(self.target, "F-grade", {
            "rubric_id": "edusrc", "severity": "critical", "total_score": 10,
            "matched": [{"code": "S1", "score": 10, "reason": "RCE"}], "basis": "命中 S1",
        })
        self.assertTrue(out["ok"])
        self.assertEqual(out["severity_applied"], "critical")
        self.assertTrue(out["severity_locked"])

        conn = state.connect(self.target)
        try:
            row = dict(conn.execute(
                "SELECT severity, severity_final, severity_locked, rubric_grade_json FROM findings WHERE id=?",
                ("F-grade",)).fetchone())
        finally:
            conn.close()
        self.assertEqual(row["severity"], "critical")
        self.assertEqual(row["severity_final"], "critical")
        self.assertEqual(row["severity_locked"], 1)
        self.assertIn('"rubric_id":"edusrc"', row["rubric_grade_json"])
        # Standard auto-enrich must not overwrite the AI grade for reportable findings.
        evaluated = standard.evaluate(self.target, row)
        self.assertEqual(evaluated["severity_final"], "critical")

    def test_finding_grade_none_maps_to_info_and_rejects_invalid(self):
        import state

        state.add_finding(self.target, "F-none", "info finding", status="confirmed", category="other", severity="low")
        out = actions.dsh_finding_grade(self.target, "F-none", {
            "rubric_id": "edusrc", "severity": "none", "total_score": 0,
            "matched": [], "basis": "暂不收录",
        })
        self.assertEqual(out["severity_applied"], "info")
        conn = state.connect(self.target)
        try:
            row = conn.execute(
                "SELECT severity, severity_final, severity_locked FROM findings WHERE id=?",
                ("F-none",)).fetchone()
        finally:
            conn.close()
        self.assertEqual(row["severity"], "info")
        self.assertEqual(row["severity_final"], "info")
        self.assertEqual(row["severity_locked"], 1)

        state.add_finding(self.target, "F-bad", "bad grade", status="confirmed", category="other", severity="low")
        with self.assertRaises(ValueError):
            actions.dsh_finding_grade(self.target, "F-bad", {"severity": "bogus", "rubric_id": "edusrc"})


if __name__ == "__main__":
    unittest.main()