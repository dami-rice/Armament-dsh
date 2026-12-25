# -*- coding: utf-8 -*-
"""B2 任务卡 2-3（固定过闸顺序 + action 契约）与 2-7（scope_mac 防篡改防回滚）测试。"""
import json
import os
from pathlib import Path
import secrets
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _sandbox as sb_mod  # noqa: E402

VALID_ACTIONS = {"none", "reattach", "backoff", "request_budget", "stop"}


class ScopeGuardIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox("apf-b2-guard-")
        self.addCleanup(self.sb.close)

    def _env_patch(self, t):
        return mock.patch.dict(os.environ, {
            "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
            "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
            "APF_TARGET": str(t), "APF_CAPTURE_ENFORCE": "1",
            "APF_CAPTURE_FENCING": "dsh", "APF_SYSTEM_PAC": "0",
        }, clear=False)

    def _assert_decision_contract(self, dec):
        self.assertFalse(dec.get("allowed"), f"预期拒绝的决策实得 allowed=True：{dec}")
        self.assertIs(dec.get("ok"), False, f"_deny 契约应含 ok: False：{dec}")
        for k in ("code", "status", "reason", "fix", "action", "retryable", "retry_after"):
            self.assertIn(k, dec, f"dec 缺少契约字段 {k}：{dec}")
        self.assertIsInstance(dec.get("reason"), str)
        self.assertIsInstance(dec.get("fix"), str)
        self.assertIsInstance(dec.get("retryable"), bool)
        self.assertIn(dec.get("action"), VALID_ACTIONS, f"action 不在枚举内：{dec}")
        self.assertIsInstance(dec.get("retry_after"), (int, float))

    def test_01_guard_fixed_order_and_action_contract(self):
        from capture import guard

        with sb_mod.MockHTTPServer("127.0.0.1") as mock_srv:
            t = self.sb.target("order-proj")
            ep_host = mock_srv.host
            ep_port = mock_srv.port
            sb_mod.write_project(t, host=ep_host, port=ep_port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"],
                                 extra_scope={"host_policies": {f"{ep_host}:{ep_port}": {"include_paths": ["/"]}}})
            lease = sb_mod.make_attached_lease(t, quota=50)
            iid = lease["intent_id"]
            hdrs = lease["headers"]
            i_scope = {"scheme": "http", "host": ep_host, "port": ep_port,
                       "include_paths": ["/narrow"], "allowed_methods": ["GET"]}

            # 1) intent_scope 收窄 + 拒绝过宽范围时（携带有效租约）必须 403 INTENT_SCOPE
            import graph
            graph.update_node(str(t), iid, payload_merge={"intent_scope": {"endpoints": [i_scope], "allowed_methods": ["GET"]}})
            with self._env_patch(t):
                d_narrow = guard.evaluate(str(t), method="GET", url=f"http://{ep_host}:{ep_port}/outside",
                                          intent_id=iid, attempt_id=hdrs["X-APF-Attempt"],
                                          fencing_token=hdrs["X-APF-Fencing"])
            self._assert_decision_contract(d_narrow)
            self.assertEqual(int(d_narrow["status"]), 403, f"intent_scope 超界应 403：{d_narrow}")
            self.assertEqual(d_narrow["code"], "INTENT_SCOPE", f"step4 应返回 INTENT_SCOPE：{d_narrow}")
            self.assertEqual(mock_srv.count, 0, "intent_scope 收窄拦截时 Mock 命中必须为 0")

            # intent_scope 内的路径正常放行
            with self._env_patch(t):
                d_ok = guard.evaluate(str(t), method="GET", url=f"http://{ep_host}:{ep_port}/narrow/a",
                                      intent_id=iid, attempt_id=hdrs["X-APF-Attempt"],
                                      fencing_token=hdrs["X-APF-Fencing"])
            self.assertTrue(d_ok.get("allowed"), f"intent_scope 内路径应放行：{d_ok}")

            # 2) scope (step5) 必须先于 allowed_methods (step6)：
            # 用一个越界 host + 不允许的 POST 方法 -> 必须命中 SCOPE 而不是 METHOD
            with self._env_patch(t):
                d_both = guard.evaluate(str(t), method="POST", url=f"http://127.0.0.99:{ep_port}/outside",
                                        intent_id=iid, attempt_id=hdrs["X-APF-Attempt"],
                                        fencing_token=hdrs["X-APF-Fencing"])
            self._assert_decision_contract(d_both)
            self.assertEqual(int(d_both["status"]), 403)
            self.assertEqual(d_both["code"], "SCOPE",
                             f"scope 在 allowed_methods 之前：越界 host + POST 应报 SCOPE，实得 {d_both['code']}")
            self.assertEqual(mock_srv.count, 0, "越界 host + POST 被 SCOPE 拦截时 Mock 命中必须为 0")

            # 3) kill_switch (step1) 必须先于租约/scope，返回 503 KILL_SWITCH
            sf = t / "scope.json"
            s_orig = json.loads(sf.read_text(encoding="utf-8"))
            s_kill = dict(s_orig, kill_switch=True)
            sf.write_text(json.dumps(s_kill), encoding="utf-8")
            try:
                with self._env_patch(t):
                    d_kill = guard.evaluate(str(t), method="GET", url="http://evil.invalid/",
                                            intent_id="", fencing_token="")
                self.assertFalse(d_kill.get("allowed"))
                self.assertEqual(int(d_kill.get("status") or 0), 503, f"kill_switch 应 503：{d_kill}")
                self.assertEqual(d_kill.get("code"), "KILL_SWITCH")
                self.assertEqual(mock_srv.count, 0, "kill_switch 拦截时 Mock 命中必须为 0")
            finally:
                sf.write_text(json.dumps(s_orig), encoding="utf-8")

            # 4) lease (step2/3) 必须先于 scope：无有效租约访问越界 host -> 不得返回 SCOPE/METHOD
            with self._env_patch(t):
                d_lease = guard.evaluate(str(t), method="GET", url="http://evil.invalid/",
                                         intent_id=iid, attempt_id="wrong-attempt",
                                         fencing_token="wrong-token")
            self.assertFalse(d_lease.get("allowed"))
            self.assertNotIn(d_lease.get("code"), ("SCOPE", "SCOPE_POLICY", "METHOD"),
                             f"无效租约必须先于 scope 拦截，实得 {d_lease}")
            self._assert_decision_contract(d_lease)
            self.assertEqual(mock_srv.count, 0, "无效租约优先拦截时 Mock 命中必须为 0")

            # 5) budget (step10) 配额耗尽 -> 403 INTENT_BUDGET_EXCEEDED + action=request_budget + retryable=False + retry_after=0
            # 用真实 scope.intent_budget=0 分支触发（无需 mock ledger）
            graph.update_node(str(t), iid, payload_merge={})
            s_ib0 = json.loads(json.dumps(s_orig))
            s_ib0["intent_budget"] = 0
            sf.write_text(json.dumps(s_ib0), encoding="utf-8")
            try:
                # 清掉节点 intent_scope 免得干扰 budget 阶段测试
                import graph as _g2
                # 直接把 payload.intent_scope 去掉（payload_merge 不支持删键时用 scope 范围内路径 /narrow）
                with self._env_patch(t):
                    d_budget = guard.evaluate(str(t), method="GET", url=f"http://{ep_host}:{ep_port}/narrow/ok",
                                              intent_id=iid, attempt_id=hdrs["X-APF-Attempt"],
                                              fencing_token=hdrs["X-APF-Fencing"])
                self._assert_decision_contract(d_budget)
                self.assertEqual(d_budget.get("code"), "INTENT_BUDGET_EXCEEDED")
                self.assertEqual(int(d_budget.get("status") or 0), 403,
                                 f"总纲 2-3 step10 要求配额耗尽 403 INTENT_BUDGET_EXCEEDED，实得 {d_budget['status']}")
                self.assertEqual(d_budget.get("action"), "request_budget")
                self.assertFalse(d_budget.get("retryable"))
                self.assertEqual(float(d_budget.get("retry_after") or 0), 0.0)
                self.assertEqual(mock_srv.count, 0, "预算耗尽拦截时 Mock 命中必须为 0")

                # block_body 只暴露安全字段 + action，不泄露内部 used/quota 计数
                body_json = json.loads(guard.block_body(d_budget).decode("utf-8"))
                self.assertEqual(body_json.get("code"), "INTENT_BUDGET_EXCEEDED")
                self.assertEqual(body_json.get("action"), "request_budget")
                self.assertNotIn("used", body_json)
                self.assertNotIn("quota", body_json)
                self.assertNotIn("used", json.dumps(body_json, ensure_ascii=False))
            finally:
                sf.write_text(json.dumps(s_orig), encoding="utf-8")

    def test_02_mproxy_block_headers_lease_gate_and_scope_rollback_e2e(self):
        import lease_auth

        try:
            import scope_schema
        except Exception as exc:
            self.fail(f"scope_schema 未实现：{exc}")
            return

        key_hex = secrets.token_hex(32)
        lease_auth.set_lease_key(key_hex)
        self.addCleanup(lease_auth.clear_lease_key)

        with sb_mod.MockHTTPServer("127.0.0.1") as mock_srv:
            t = self.sb.target("rollback-proj")
            h, p = mock_srv.host, mock_srv.port
            sb_mod.write_project(t, host=h, port=p, allowed_methods=["GET", "HEAD", "OPTIONS"])
            v4_doc = {
                "schema_version": "scope/v4", "version": 1,
                "endpoints": [{
                    "scheme": "http", "host": h, "port": p, "subdomains": False,
                    "include_paths": ["/app"], "exclude_paths": [],
                    "allowed_methods": ["GET", "HEAD", "OPTIONS"],
                }],
                "allowed_methods": ["GET", "HEAD", "OPTIONS"],
            }
            scope_schema.sign_and_write_scope(str(t), v4_doc, lease_key=key_hex)
            signed_v1_bytes = (t / "scope.json").read_bytes()
            lease = sb_mod.make_attached_lease(t, quota=50)
            lease_auth.set_lease_key(key_hex)  # make_attached_lease 不改 key，但防御性重申

            mp = sb_mod.start_mitmdump_direct(str(t), self.sb, lease_key=key_hex)
            self.addCleanup(mp.stop)
            hdrs = lease["headers"]

            def get_via_proxy(path):
                return sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"{mock_srv.url}{path}", headers=dict(hdrs), timeout=15.0)

            # A. 正常 v4 范围内请求 -> 200
            st0, _, b0 = get_via_proxy("/app/ok")
            self.assertEqual(st0, 200, f"签名 v4 范围内请求应 200，实得 {st0} body={b0[:200]!r}")
            mock_cnt_ok = mock_srv.count

            # B. 越出 endpoint include_paths（/outside 不在 /app 下）-> 403 + X-APF-Guard + body action + lease_gate.json
            st_b, hb, bb = get_via_proxy("/outside")
            self.assertEqual(st_b, 403, f"v4 include_paths 外请求必须 403，实得 {st_b} hdrs={hb}")
            self.assertTrue(hb.get("x-apf-guard"), f"必须有 X-APF-Guard 头：{hb}")
            try:
                jb = json.loads(bb.decode("utf-8", "replace"))
            except Exception:
                jb = {}
            self.assertIn(jb.get("action"), VALID_ACTIONS, f"拦截 JSON 体必须带 action：{jb}")
            self.assertIn("reason", jb)
            self.assertIn("fix", jb)
            self.assertIn("retry_after", jb)
            self.assertNotIn("used", jb)
            self.assertEqual(mock_srv.count, mock_cnt_ok, "越出 include_paths 被 403 拦截的请求 Mock 命中不得新增")

            lg_path = Path(t) / "inventory" / "proxy-logs" / "lease_gate.json"
            self.assertTrue(lg_path.exists(), "拦截必须写入 inventory/proxy-logs/lease_gate.json")
            lg = json.loads(lg_path.read_text(encoding="utf-8"))
            self.assertEqual(lg.get("code"), jb.get("code"))
            self.assertEqual(lg.get("action"), jb.get("action"))

            # C. 篡改 scope.json allowed_methods（不重算 MAC）-> 后续请求 503 SCOPE_ROLLBACK 且 Mock 零命中
            s_tamper = json.loads((t / "scope.json").read_text(encoding="utf-8"))
            s_tamper["allowed_methods"] = ["GET", "HEAD", "OPTIONS", "POST"]
            (t / "scope.json").write_text(json.dumps(s_tamper, ensure_ascii=False, indent=2), encoding="utf-8")
            cnt_before_t = mock_srv.count
            st_t, ht, bt = get_via_proxy("/app/ok")
            code_t = ht.get("x-apf-guard") or (json.loads(bt.decode("utf-8", "replace")).get("code") if bt else "")
            self.assertEqual(st_t, 503, f"篡改 scope_mac 后 mproxy 必须 503 拒绝，实得 {st_t} body={bt[:200]!r}")
            self.assertEqual(code_t, "SCOPE_ROLLBACK", f"篡改 scope 应报 SCOPE_ROLLBACK：{ht} {bt[:200]!r}")
            self.assertEqual(mock_srv.count, cnt_before_t, "被 SCOPE_ROLLBACK 拦截的请求不得打到 Mock")

            # D. 合法签发 version=2 恢复放行 -> 再用旧 version=1 覆盖回滚 -> 503 SCOPE_ROLLBACK
            v4_v2 = json.loads(json.dumps(v4_doc))
            v4_v2["version"] = 2
            scope_schema.sign_and_write_scope(str(t), v4_v2, lease_key=key_hex)
            st_r, _, _ = get_via_proxy("/app/ok")
            self.assertEqual(st_r, 200, f"合法 version=2 签名更新后应恢复 200，实得 {st_r}")

            cnt_before_rb = mock_srv.count
            (t / "scope.json").write_bytes(signed_v1_bytes)
            st_rb, hrb, brb = get_via_proxy("/app/ok")
            code_rb = hrb.get("x-apf-guard") or (json.loads(brb.decode("utf-8", "replace")).get("code") if brb else "")
            self.assertEqual(st_rb, 503, f"回滚旧 version=1 必须 503，实得 {st_rb} body={brb[:200]!r}")
            self.assertEqual(code_rb, "SCOPE_ROLLBACK")
            self.assertEqual(mock_srv.count, cnt_before_rb, "版本回滚拦截后 Mock 不得新增命中")


if __name__ == "__main__":
    unittest.main(verbosity=2)
