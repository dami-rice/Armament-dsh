# -*- coding: utf-8 -*-
"""P4 权限矩阵定向测试：request 被 mock，不产生真实流量。"""
import tempfile
import unittest
from pathlib import Path

import auth_context
import probe
from proto import permission, paths, gates


class PermissionTest(unittest.TestCase):
    def test_matrix_and_difference(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            paths.write_json(root / "scope.json", {"hosts": ["example.test"]})
            auth_context.put_session(str(root), "example.test", {"sid": "x"},
                                     slot="admin", status="verified")
            calls = []

            def fake_do_request(target, url, method="GET", **kw):
                calls.append((url, kw.get("session_slot"), kw.get("no_auth")))
                st = 200 if kw.get("session_slot") == "admin" else 403
                return {"ok": True, "status": st, "evidence": "ev/%s.json" % st,
                        "response": {"body": "admin" if st == 200 else "deny"}}

            old = probe.do_request
            probe.do_request = fake_do_request
            try:
                data = permission.build(str(root), urls=[{"url": "http://example.test/admin"}],
                                        roles=[{"role": "anon", "slot": None},
                                               {"role": "admin", "slot": "admin"}])
            finally:
                probe.do_request = old
            self.assertEqual(len(calls), 2)
            self.assertEqual(data["differences"][0]["verdict"], "confirmed")
            self.assertEqual(data["source"], "verified")
            self.assertTrue((root / "evidence" / "permission-matrix.json").exists())
            # gates 的 _permission_ids 能从矩阵取到 url_id
            self.assertTrue(gates._permission_ids(str(root)))

    def test_fake_marker_not_verified(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            paths.write_json(root / "scope.json", {"hosts": ["example.test"]})
            auth_context.put_session(str(root), "example.test", {"sid": "x"},
                                     slot="admin", status="verified")
            old = probe.do_request
            probe.do_request = lambda *a, **k: {"ok": True, "status": 200,
                                                "response": {"body": "x"}}
            try:
                data = permission.build(str(root), urls=[{"url": "http://example.test/a"}],
                                        roles=[{"role": "admin", "slot": "admin"}],
                                        marker="fake-fixture")
            finally:
                probe.do_request = old
            self.assertEqual(data["source"], "unverified")


if __name__ == "__main__":
    unittest.main(verbosity=2)
