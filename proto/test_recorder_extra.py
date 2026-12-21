# -*- coding: utf-8 -*-
"""P1 recorder 四类落盘定向测试。"""
import json
import tempfile
import unittest
from pathlib import Path

from proto import inventory, param_extract, recorder, paths


def _write(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")


class RecorderExtraTest(unittest.TestCase):
    def test_url_id_stable_and_method_aware(self):
        a = inventory.url_id("GET", "http://example.test/api/x?id=1")
        b = inventory.url_id("GET", "http://example.test/api/x?id=2")
        c = inventory.url_id("POST", "http://example.test/api/x")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertTrue(a.startswith("URL-"))

    def test_json_flatten_and_redact(self):
        rows = param_extract.extract(
            "POST", "http://example.test/api/x",
            {"content-type": "application/json"},
            b'{"a":{"b":"v"},"token":"secret-value","arr":[1,2]}')
        names = [r["name"] for r in rows]
        self.assertIn("b", names)
        self.assertIn("arr", names)
        joined = json.dumps(rows, ensure_ascii=False)
        self.assertNotIn("secret-value", joined)
        self.assertIn("a.b", [r["nested_path"] for r in rows])

    def test_har_failed_split_and_files(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _write(root / "scope.json", {"hosts": ["example.test"]})
            har = {"log": {"entries": [
                {"request": {"method": "GET", "url": "http://example.test/ok",
                             "headers": [{"name": "Cookie", "value": "sid=SHOULD_NOT_LEAK"}]},
                 "response": {"status": 200, "headers": [{"name": "Set-Cookie", "value": "sid=SHOULD_NOT_LEAK"}],
                              "content": {"mimeType": "text/html", "size": 10, "text": "<html>ok</html>"}}},
                {"request": {"method": "GET", "url": "http://example.test/missing"},
                 "response": {"status": 404, "content": {"mimeType": "application/json", "size": 2, "text": "{}"}}},
            ]}}
            hp = root / "sample.har"
            _write(hp, har)
            out = recorder.ingest_har(root, hp)
            self.assertEqual(out["rows"], 2)
            self.assertGreaterEqual(out["failed_urls"], 1)
            self.assertGreaterEqual(out["params_files"], 0)
            success = paths.read_jsonl(root / "inventory/proxy-logs/url_index.jsonl")
            failed = paths.read_jsonl(root / "inventory/proxy-logs/failed_index.jsonl")
            self.assertEqual(len(success), 1)
            self.assertEqual(len(failed), 1)
            self.assertTrue((root / "inventory/proxy-logs/requests" / (success[0]["id"] + ".log")).exists())
            text = (root / "inventory/proxy-logs/requests" / (success[0]["id"] + ".log")).read_text(encoding="utf-8")
            self.assertNotIn("SHOULD_NOT_LEAK", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
