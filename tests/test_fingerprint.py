#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fingerprint 响应指纹与假阳性墙识别的回归测试（原 __main__ 自测迁入此处）。"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import fingerprint  # noqa: E402


class FingerprintTests(unittest.TestCase):
    def test_classify_login_soft_404_hit_and_baseline(self):
        login = ('HTTP 200\ncontent-type: text/html\n\n<html><head><title>用户登录</title></head>'
                 '<body><form><input type="text" name="u"><input type="password" name="p"></form></body></html>')
        nf = 'HTTP 200\n\n<html><head><title>404 Not Found</title></head><body>x</body></html>'
        real = 'HTTP 200\n\n<html><head><title>probe</title></head><body>ABC</body></html>'
        st, body = fingerprint.split_evidence(login)
        self.assertEqual(st, 200)
        self.assertIn("password", body)

        c1 = fingerprint.classify_evidence(login)
        c2 = fingerprint.classify_evidence(nf)
        c3 = fingerprint.classify_evidence(real)
        self.assertEqual(c1["verdict"], "login_wall", c1)
        self.assertEqual(c1["wall_by"], "heuristic", c1)
        self.assertEqual(c2["verdict"], "soft_404", c2)
        self.assertEqual(c3["verdict"], "hit", c3)

        with tempfile.TemporaryDirectory() as td:
            # 登记后同一 sha 必须走 baseline 命中；不同尺寸的同款登录页走启发式
            fingerprint.register(td, "login_wall", c3, url="http://x/", note="手工确认")
            bl = fingerprint.load_baselines(td)
            c4 = fingerprint.classify_evidence(real, bl)
            self.assertEqual(c4["verdict"], "login_wall", c4)
            self.assertEqual(c4["wall_by"], "baseline", c4)
            c5 = fingerprint.classify_evidence(login, bl)
            self.assertEqual(c5["verdict"], "login_wall", c5)
            self.assertEqual(c5["wall_by"], "heuristic", c5)
            self.assertEqual(fingerprint.classify(0, b"", bl)["verdict"], "unreachable")
            self.assertEqual(fingerprint.classify(404, b"x", bl)["verdict"], "not_found")


if __name__ == "__main__":
    unittest.main()