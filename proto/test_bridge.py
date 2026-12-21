# -*- coding: utf-8 -*-
"""P3 can-close 与三闸一致性测试。"""
import json
import tempfile
import unittest
from pathlib import Path

import body_api
from proto import gates, paths


class CanCloseGatesTest(unittest.TestCase):
    def test_canclose_respects_gates(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "scope.json").write_text('{"hosts":["example.test"]}', encoding="utf-8")
            gates.check(root, "breadth", actor="Worker")
            out = body_api.can_close(str(root))
            self.assertFalse(out["gates_never_run"])
            self.assertIn("gate_blockers", out)
            # 人为造一个 blocking，确认 can-close 不再分裂。
            data = paths.read_json(root / "gates.json", {}) or {}
            data["gates"]["breadth"] = {"status": "blocked", "blocking_count": 1,
                                        "blocking": [{"code": "PAGE_HTML_MISSING",
                                                      "match": "x", "detail": "missing"}]}
            paths.write_json(root / "gates.json", data)
            out2 = body_api.can_close(str(root))
            self.assertFalse(out2["close"])
            self.assertTrue(any(b.get("kind") == "gate" for b in out2["hard_blockers"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
