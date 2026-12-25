# -*- coding: utf-8 -*-
"""B2 第 2 轮独立审计补强测试（先红后绿）。

覆盖首轮 24 条红测未覆盖到的真实跨进程与边界缺口：
1. 生产 `service.js` 以独立 Python 子进程运行 `capture.py ensure` 拉起 mproxy 时 `lease_key` 断链
   （子进程内存 `lease_auth` 为空 → mitmdump 无 lease_key → 已签名 lease_sig 全被拒，且 scope_mac 无法验 HMAC）；
   要求支持 `--stdio-keys`（stdin 传 {"lease_key": hex}，绝不走 env/argv）：
   - 无 key 的 `capture.py ensure` 拉起的 mproxy 对签名租约 fail-closed（证明旧调用链自锁）；
   - 随后带 `--stdio-keys` 的 `ensure` 能把运行中的无 key mproxy 自愈替换为带 key 的 mproxy，并对存量未签名 v4 scope 补签 scope_mac；
   - 新 mproxy 放行合法签名租约请求（200 且 Mock 命中 +1），且对同版本篡改与删 MAC 抬 version 篡改均 503 SCOPE_ROLLBACK（Mock 零新增命中）。
2. `intent_scope` 被写成空对象 `{}` 或空 endpoints 数组时，`guard.evaluate` 不得因 truthy 判断跳过收窄检查，必须 403 INTENT_SCOPE fail-closed。
3. 显式迁移接口 `migrate_scope_with_warnings` / `migrate_scope_file`：URL 字符串路径收敛为 include_paths 并返回中文 warnings，
   落盘迁移前备份原 scope 为 `scope.v3.bak.json`，并用 sign_and_write_scope 写入带 scope_mac 的递增 version。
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

    def test_01_external_capture_process_delivers_lease_key_and_mac_e2e(self):
        import lease_auth
        from capture import recorder

        key_hex = secrets.token_hex(32)
        lease_auth.set_lease_key(key_hex)
        self.addCleanup(lease_auth.clear_lease_key)

        with sb_mod.MockHTTPServer("127.0.0.1") as mock_srv:
            t = self.sb.target("ext-cap-key-proj")
            h, p = mock_srv.host, mock_srv.port
            sb_mod.write_project(t, host=h, port=p, allowed_methods=["GET", "HEAD", "OPTIONS"])
            # 模拟 createProject 初始写入的未签名 v4 scope.json（捕获 mproxy 启动前必须补签 MAC）
            v4_unsigned = {
                "schema_version": "scope/v4", "version": 1,
                "endpoints": [{
                    "scheme": "http", "host": h, "port": p, "subdomains": False,
                    "include_paths": ["/app"], "exclude_paths": [],
                    "allowed_methods": ["GET", "HEAD", "OPTIONS"],
                }],
                "allowed_methods": ["GET", "HEAD", "OPTIONS"],
            }
            (t / "scope.json").write_text(json.dumps(v4_unsigned, ensure_ascii=False, indent=2), encoding="utf-8")
            lease = sb_mod.make_attached_lease(t, quota=30)
            lease_auth.set_lease_key(key_hex)
            hdrs = dict(lease["headers"])

            # 停掉本项目 mproxy 的清理钩子（只停 recorder.json 记录的本沙箱 mitmdump）
            def _cleanup_cap():
                try:
                    recorder.stop(str(t))
                except Exception:
                    pass
            self.addCleanup(_cleanup_cap)

            env = self.sb.env(target=t, extra={
                "APF_TARGET": str(t), "APF_CAPTURE_ENFORCE": "1", "APF_CAPTURE_FENCING": "dsh",
                "APF_SYSTEM_PAC": "0", "APF_PAC_PORT": "", "APF_PAC_FILE": "",
            })
            env.pop("APF_NO_CAPTURE_AUTOSTART", None)
            cap_py = str(ROOT / "capture.py")

            # A. 复现旧生产路径（无 --stdio-keys、stdin 直接 EOF）拉起的独立 mproxy：
            #    mproxy 内存无 lease_key -> 对签名租约必须 fail-closed 且 Mock 零命中（证明旧路径自锁实证）。
            free_p = sb_mod.free_port()
            r1 = subprocess.run(
                [sys.executable, "-B", cap_py, "--target", str(t), "ensure",
                 "--no-system-hooks", "--port", str(free_p)],
                cwd=str(ROOT), env=env, input=b"", capture_output=True, timeout=60,
            )
            self.assertEqual(r1.returncode, 0, f"旧路径 capture.py ensure 本身应能启动 mproxy：{r1.stderr[-800:]}")
            out1 = _parse_first_json(r1.stdout.decode("utf-8", "replace"))
            self.assertTrue(out1.get("ok"), f"旧路径 ensure 应返回 ok：{out1}")
            st_state = recorder.status(str(t)).get("state") or {}
            old_port = int(st_state.get("port") or free_p)
            proxy_old = f"http://127.0.0.1:{old_port}"
            st_old, _, _ = sb_mod.wire_proxy_request(
                proxy_old, "GET", f"{mock_srv.url}/app/ok", headers=dict(hdrs), timeout=15.0)
            self.assertNotEqual(st_old, 200, "无 lease_key 的 mproxy 不得放行带 lease_sig 的签名租约（fail-closed）")
            self.assertEqual(mock_srv.count, 0, "无 lease_key 的 mproxy 拒绝请求时 Mock 命中必须为 0")

            # B. 修复后生产正确调用方式：--stdio-keys 经 stdin 交付 lease_key。
            #    必须在已有无 key mproxy 运行时自愈替换之、补签 scope.json 的 scope_mac 后拉起带 key 的 mproxy。
            r2 = subprocess.run(
                [sys.executable, "-B", cap_py, "--target", str(t), "--stdio-keys", "ensure",
                 "--no-system-hooks", "--port", str(old_port)],
                cwd=str(ROOT), env=env,
                input=(json.dumps({"lease_key": key_hex}) + "\n").encode("utf-8"),
                capture_output=True, timeout=75,
            )
            self.assertEqual(r2.returncode, 0,
                             f"capture.py --stdio-keys ensure 应成功退出 0，实得 rc={r2.returncode} stderr={r2.stderr.decode('utf-8', 'replace')[-1200:]}")
            out2 = _parse_first_json(r2.stdout.decode("utf-8", "replace"))
            self.assertTrue(out2.get("ok"), f"--stdio-keys ensure 应返回 ok:true，实得 {out2} stderr={r2.stderr.decode('utf-8', 'replace')[-600:]}")

            # 磁盘 scope.json 应已带有效 scope_mac
            import scope_schema
            disk_scope = json.loads((t / "scope.json").read_text(encoding="utf-8"))
            self.assertTrue((disk_scope.get("_integrity") or {}).get("scope_mac"),
                            "capture.py 在拉起 mproxy 前应给未签名 v4 scope.json 补签 scope_mac")
            ok_s, why_s = scope_schema.verify_scope_integrity(str(t), disk_scope, key=key_hex)
            self.assertTrue(ok_s, f"补签后的 scope_mac 用 key_hex 验证应通过：{why_s}")

            # 新 mproxy 必须带正确 lease_key：合法签名租约 GET 200 且到达 Mock
            st_state2 = recorder.status(str(t)).get("state") or {}
            new_port = int(st_state2.get("port") or old_port)
            proxy_new = f"http://127.0.0.1:{new_port}"
            st_ok, _, b_ok = sb_mod.wire_proxy_request(
                proxy_new, "GET", f"{mock_srv.url}/app/ok", headers=dict(hdrs), timeout=15.0)
            self.assertEqual(st_ok, 200,
                             f"带 key mproxy 放行合法签名租约应 200，实得 {st_ok} body={b_ok[:300]!r}")
            self.assertEqual(mock_srv.count, 1, "合法放行请求应恰好到达 Mock 1 次")

            # C1. 同 version 篡改 scope（改大路径、MAC 不重算）-> 503 SCOPE_ROLLBACK 且 Mock 零新增
            s_t = json.loads(json.dumps(disk_scope))
            s_t["endpoints"][0]["include_paths"] = ["/"]
            (t / "scope.json").write_text(json.dumps(s_t, ensure_ascii=False), encoding="utf-8")
            st_t1, ht1, bt1 = sb_mod.wire_proxy_request(
                proxy_new, "GET", f"{mock_srv.url}/app/ok", headers=dict(hdrs), timeout=15.0)
            code_t1 = ht1.get("x-apf-guard") or ""
            if not code_t1 and bt1:
                try:
                    code_t1 = json.loads(bt1.decode("utf-8", "replace")).get("code") or ""
                except Exception:
                    pass
            self.assertEqual(st_t1, 503, f"同 version 篡改 scope_mac 应 503，实得 {st_t1} {bt1[:200]!r}")
            self.assertEqual(code_t1, "SCOPE_ROLLBACK")
            self.assertEqual(mock_srv.count, 1, "被 SCOPE_ROLLBACK 拒绝的请求不得到达 Mock")

            # C2. 删除 _integrity 且把 version 抬到 999（尝试降级为 unsigned_legacy 绕过 HMAC）-> 仍须 503 SCOPE_ROLLBACK
            s_t2 = json.loads(json.dumps(v4_unsigned))
            s_t2["version"] = 999
            s_t2["endpoints"][0]["include_paths"] = ["/"]
            (t / "scope.json").write_text(json.dumps(s_t2, ensure_ascii=False), encoding="utf-8")
            st_t2, ht2, bt2 = sb_mod.wire_proxy_request(
                proxy_new, "GET", f"{mock_srv.url}/app/ok", headers=dict(hdrs), timeout=15.0)
            code_t2 = ht2.get("x-apf-guard") or ""
            if not code_t2 and bt2:
                try:
                    code_t2 = json.loads(bt2.decode("utf-8", "replace")).get("code") or ""
                except Exception:
                    pass
            self.assertEqual(st_t2, 503, f"删 MAC 抬 version 到 999 不得绕过防回滚，实得 {st_t2}")
            self.assertEqual(code_t2, "SCOPE_ROLLBACK")
            self.assertEqual(mock_srv.count, 1, "降级绕过尝试 Mock 仍必须零新增命中")

    def test_02_intent_scope_empty_or_invalid_dict_fails_closed(self):
        from capture import guard
        import graph

        with sb_mod.MockHTTPServer("127.0.0.1") as mock_srv:
            t = self.sb.target("intent-scope-empty")
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(t, quota=20)
            iid = lease["intent_id"]
            hdrs = lease["headers"]
            for idx, bad_is in enumerate([
                {"endpoints": []},
                {},
                {"endpoints": [] , "allowed_methods": []},
            ]):
                with self.subTest(bad_intent_scope=bad_is):
                    graph.update_node(str(t), iid, payload_merge={"intent_scope": bad_is})
                    with self._env_patch(t):
                        dec = guard.evaluate(
                            str(t), method="GET", url=f"http://{mock_srv.host}:{mock_srv.port}/narrow/should-deny",
                            intent_id=iid, attempt_id=hdrs["X-APF-Attempt"],
                            fencing_token=hdrs["X-APF-Fencing"])
                    self.assertFalse(dec.get("allowed"),
                                     f"intent_scope={bad_is} 时不得跳过 intent_scope 收窄检查直接放行：{dec}")
                    self.assertEqual(int(dec.get("status") or 0), 403, f"应 403 fail-closed：{dec}")
                    self.assertEqual(dec.get("code"), "INTENT_SCOPE", f"code 应为 INTENT_SCOPE：{dec}")
                    self.assertEqual(mock_srv.count, 0, f"intent_scope={bad_is} 被 403 拦截时 Mock 命中必须为 0")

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
