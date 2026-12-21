# -*- coding: utf-8 -*-
"""M1 recorder 单元测试：HAR 回退导入 + inventory 合并。"""
import json
import tempfile
import unittest
from pathlib import Path

from proto import inventory, recorder


def _write(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")


class RecorderTest(unittest.TestCase):
    def test_har_rows_metadata(self):
        har = {"log": {"entries": [
            {"request": {"method": "GET", "url": "http://example.test/api/x?id=1"},
             "response": {"status": 200, "content": {"mimeType": "application/json", "size": 42}}},
            {"request": {"method": "POST", "url": "http://example.test/login"},
             "response": {"status": 403, "content": {"mimeType": "text/html", "size": 20}}},
        ]}}
        rows = recorder._har_rows(har)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["category"], "api")
        self.assertEqual(rows[0]["param_names"], ["id"])
        self.assertEqual(rows[1]["category"], "page")
        self.assertEqual(rows[1]["status"], 403)

    def test_ingest_har_to_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _write(root / "scope.json", {"hosts": ["example.test"]})
            har = {"log": {"entries": [
                {"request": {"method": "GET", "url": "http://example.test/api/products"},
                 "response": {"status": 200, "content": {"mimeType": "application/json", "size": 2588}}},
                {"request": {"method": "GET", "url": "http://example.test/actuator/env"},
                 "response": {"status": 200, "content": {"mimeType": "application/json", "size": 100}}},
            ]}}
            hp = root / "sample.har"
            _write(hp, har)
            out = recorder.ingest_har(root, hp)
            self.assertEqual(out["rows"], 2)
            self.assertEqual(out["inventory"]["count"], 2)
            urls = [e["url"] for e in inventory.entries(root)]
            self.assertIn("http://example.test/api/products", urls)
            self.assertIn("http://example.test/actuator/env", urls)

    def test_status_without_start(self):
        with tempfile.TemporaryDirectory() as d:
            st = recorder.status(d)
            self.assertFalse(st["running"])
            self.assertEqual(st["flows"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
