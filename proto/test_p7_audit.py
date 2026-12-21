# -*- coding: utf-8 -*-
"""P7 假 confirmed 清洗测试。"""
import tempfile
import unittest
from pathlib import Path

import graph
import audit_findings


class AuditFindingsTest(unittest.TestCase):
    def test_downgrade_on_load_and_apply(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            n = graph.append_node(str(root), "find", state="confirmed",
                                  payload={"find_id": "F1", "title": "空壳 confirmed"})
            nid = n["id"]
            nodes = graph.load(str(root))
            self.assertEqual(nodes[nid]["state"], "pending")
            bad = audit_findings.scan(str(root))
            self.assertEqual(len(bad), 1)
            out = audit_findings.run(str(root), apply=True)
            self.assertEqual(out["downgraded"], 1)
            self.assertEqual(audit_findings.scan(str(root)), [])

    def test_evidence_keeps_confirmed(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            n = graph.append_node(str(root), "find", state="confirmed",
                                  payload={"find_id": "F2", "title": "有证据"},
                                  evidence=["evidence/req/x.txt"])
            self.assertEqual(graph.load(str(root))[n["id"]]["state"], "confirmed")

    def test_verification_criteria(self):
        cases = [
            ("result-not-confirm", {"result": "fail", "independent": True}, "verification_not_confirmed"),
            ("not-independent", {"result": "confirm", "independent": False}, "verification_not_independent"),
            ("self-review", {"result": "confirm", "independent": True, "self_review": True}, "verification_self_review"),
        ]
        for name, verification, reason in cases:
            with tempfile.TemporaryDirectory() as d:
                root = Path(d)
                n = graph.append_node(str(root), "find", state="confirmed",
                                      payload={"find_id": name, "title": name,
                                               "verification": verification},
                                      evidence=["evidence/req/x.txt"])
                self.assertEqual(graph.load(str(root))[n["id"]]["state"], "pending")
                bad = audit_findings.scan(str(root))
                self.assertEqual([x["reason"] for x in bad], [reason])


if __name__ == "__main__":
    unittest.main(verbosity=2)
