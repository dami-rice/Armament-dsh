# -*- coding: utf-8 -*-
"""B2 审计补强测试（直接发包模式保留项）。

mproxy/capture 已移除；保留迁移备份、v4 scope 快速任务单等仍适用的回归测试。
"""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _sandbox as sb_mod  # noqa: E402


def _parse_first_json(text):
    s = str(text or "")
    idx = s.find("{")
    if idx < 0:
        return {}
    obj, _ = json.JSONDecoder().raw_decode(s[idx:])
    return obj


class B2AuditHardeningTests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox("apf-b2-audit-")
        self.addCleanup(self.sb.close)

    def _env_patch(self, t):
        from unittest import mock
        return mock.patch.dict(os.environ, {
            "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
            "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
            "APF_TARGET": str(t), "APF_CAPTURE_ENFORCE": "1",
            "APF_CAPTURE_FENCING": "dsh", "APF_SYSTEM_PAC": "0",
        }, clear=False)

    def test_03_explicit_migrate_warnings_and_bak_backup(self):
        import scope_schema as ss

        key_hex = secrets.token_hex(32)
        legacy = {
            "schema": "apf-scope/v1",
            "hosts": ["http://example.com/app/login"],
            "scheme": "http",
            "allowed_methods": ["GET"],
        }
        # 1) 纯函数带 warnings 迁移（不改写原文件）
        m, w = ss.migrate_scope_with_warnings(legacy)
        self.assertEqual(m.get("schema_version"), "scope/v4")
        self.assertEqual(m["endpoints"][0]["include_paths"], ["/app/login"],
                         "URL 字符串迁移必须把 /app/login 路径收敛为 include_paths，不得放大为整站 /")
        self.assertTrue(any("已从输入 URL 推导" in str(x) for x in w),
                        f"warnings 必须包含 URL 推导 include_paths 提示：{w}")

        # 2) 显式落盘迁移：备份 scope.v3.bak.json + 写签名 v4 scope.json
        t = self.sb.target("migrate-bak")
        t.mkdir(parents=True, exist_ok=True)
        (t / "scope.json").write_text(json.dumps(legacy, ensure_ascii=False, indent=2), encoding="utf-8")
        out = ss.migrate_scope_file(str(t), lease_key=key_hex)
        self.assertIsInstance(out, dict)
        self.assertTrue(out.get("ok"), f"migrate_scope_file 应返回 ok:True：{out}")
        bak = t / "scope.v3.bak.json"
        self.assertTrue(bak.exists(), "显式迁移写盘前必须备份原 scope.json 为 scope.v3.bak.json")
        bak_doc = json.loads(bak.read_text(encoding="utf-8"))
        self.assertEqual(bak_doc.get("schema"), "apf-scope/v1", "备份文件必须保留原 legacy 原文结构")
        disk_now = json.loads((t / "scope.json").read_text(encoding="utf-8"))
        self.assertEqual(disk_now.get("schema_version"), "scope/v4")
        self.assertEqual(disk_now["endpoints"][0]["include_paths"], ["/app/login"])
        self.assertTrue((disk_now.get("_integrity") or {}).get("scope_mac"), "落盘迁移后的 v4 scope 应带 scope_mac")
        self.assertGreaterEqual(int(disk_now.get("version") or 0), 1)

    def test_04_pure_v4_scope_without_hosts_supports_quick_mission(self):
        """纯 v4 签名 scope.json（无顶层 hosts）下 mission.ensure_quick_mission 必须能从 endpoints 推导 hosts。"""
        import scope_schema as ss
        import mission

        key_hex = secrets.token_hex(32)
        t = self.sb.target("quick-mission-pure-v4")
        t.mkdir(parents=True, exist_ok=True)
        doc = {
            "schema_version": "scope/v4",
            "version": 1,
            "endpoints": [{
                "scheme": "http", "host": "127.0.0.1", "port": 51234, "subdomains": False,
                "include_paths": ["/app"], "exclude_paths": [],
                "allowed_methods": ["GET", "HEAD", "OPTIONS"],
            }],
            "allowed_methods": ["GET", "HEAD", "OPTIONS"],
        }
        written = ss.sign_and_write_scope(str(t), doc, lease_key=key_hex)
        self.assertNotIn("hosts", written, "前置条件确认：sign_and_write_scope 写出的规范 v4 顶层不含 legacy hosts")
        with self._env_patch(t):
            dest = mission.ensure_quick_mission(str(t), objective="B2 DoD4 快速启动任务单测试")
        self.assertTrue(Path(dest).is_file(), "ensure_quick_mission 应生成任务单文件")
        content = Path(dest).read_text(encoding="utf-8")
        self.assertIn("127.0.0.1:51234", content, f"任务单资产范围应包含从 v4 endpoints 推导的 127.0.0.1:51234：{content[:400]}")
