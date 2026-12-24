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


if __name__ == "__main__":
    unittest.main()