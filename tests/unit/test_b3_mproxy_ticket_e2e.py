# -*- coding: utf-8 -*-
"""任务卡 3-5 / 3-6：mproxy 会话票据与 __ping 真伪 magic 端到端红灯测试。

单个测试类 setUpClass 只拉起 1 个隔离 mitmdump + 1 个 Mock HTTP 服务（避免反复重启 mitmproxy 拖慢门禁）。
所有请求均走本测试进程临时沙箱，绝不触碰线上 mproxy/8799/PAC。
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
for p in (str(ROOT), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

import graph  # noqa: E402
import lease_auth  # noqa: E402
import _sandbox as sb_mod  # noqa: E402

BRIDGE_KEY = "b3-test-bridge-key-" + secrets.token_hex(12)
WRONG_BRIDGE_KEY = "wrong-bridge-key-" + secrets.token_hex(6)


def expected_target_hash(target_dir) -> str:
    norm = os.path.normcase(os.path.abspath(str(target_dir)))
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:12]


class MproxyTicketE2ETests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = sb_mod.Sandbox(prefix="apf-b3-ticket-")
        cls.key = secrets.token_hex(32)
        graph.set_lease_key(cls.key)
        try:
            lease_auth.set_lease_key(cls.key)
        except Exception:
            pass
        cls.mock_srv = sb_mod.MockHTTPServer(bind_host="127.0.0.2")
        cls.mock_srv.__enter__()
        cls.t = cls.sb.target("proj-b3-ticket")
        sb_mod.write_project(str(cls.t), host=cls.mock_srv.host, port=cls.mock_srv.port,
                             allowed_methods=["GET", "HEAD", "OPTIONS"], graph_jsonl=True)
        cls.lease = sb_mod.make_attached_lease(str(cls.t), worker="dsh:worker-b3-ticket", quota=500, intent_id="b3-ticket-intent-a")
        cls.lease2 = sb_mod.make_attached_lease(str(cls.t), worker="dsh:worker-b3-quar", quota=500, intent_id="b3-ticket-intent-b")
        cls.mp = sb_mod.start_mitmdump_direct(
            str(cls.t), cls.sb, port=sb_mod.free_port(), lease_key=cls.key, bridge_key=BRIDGE_KEY)
        cls.proxy_url = cls.mp.proxy_url
        time.sleep(0.3)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.mp.stop()
        except Exception:
            pass
        try:
            cls.mock_srv.__exit__(None, None, None)
        except Exception:
            pass
        try:
            lease_auth.set_lease_key(None)
            graph.set_lease_key(None)
        except Exception:
            pass
        cls.sb.close()

    def _req(self, method, url, headers=None, body=None, timeout=10.0):
        return sb_mod.wire_proxy_request(self.proxy_url, method, url, headers=headers, body=body, timeout=timeout)

    def _flows_text(self):
        p = self.t / "inventory" / "proxy-logs" / "flows.jsonl"
        return p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""

    def _register_ticket(self, ticket, *, intent_id=None, attempt_id=None, fencing=None, ttl=120, exp=None, bridge_key=BRIDGE_KEY):
        h = {"Content-Type": "application/json"}
        if bridge_key is not None:
            h["X-APF-Bridge-Key"] = bridge_key
        payload = {
            "ticket": ticket,
            "intent_id": intent_id if intent_id is not None else self.lease["intent_id"],
            "attempt_id": attempt_id if attempt_id is not None else self.lease["headers"]["X-APF-Attempt"],
            "fencing_token": fencing if fencing is not None else self.lease["headers"]["X-APF-Fencing"],
            "exp": float(exp if exp is not None else (time.time() + ttl)),
        }
        st, rh, raw = self._req("POST", "http://apf-control.internal/__ticket",
                                headers=h, body=json.dumps(payload), timeout=8.0)
        js = {}
        try:
            js = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            pass
        return st, rh, js, raw

    # 1) __ping magic + target_hash 校验，且不落 flows / 不进上游
    def test_01_ping_magic_target_hash_and_zero_records(self):
        m_before = self.mock_srv.count
        f_before = self._flows_text()
        st, rh, raw = self._req("GET", "http://apf-control.internal/__ping", headers={})
        self.assertEqual(st, 200, f"__ping 必须返回 200，实得 {st} body={raw[:200]}")
        js = json.loads(raw.decode("utf-8"))
        self.assertIs(js.get("apf_mproxy"), True, f"__ping 缺少 magic apf_mproxy:true：{js}")
        self.assertEqual(str(js.get("target_hash")), expected_target_hash(self.t),
                         f"__ping target_hash 应等于目标目录规范化 sha256 前12位：{js}")
        self.assertEqual(self.mock_srv.count, m_before, "__ping 绝不转发上游 Mock")
        self.assertEqual(self._flows_text(), f_before, "__ping 不得写入 flows.jsonl")

    # 2) 无 bridge_key / 错 bridge_key 注入假票据 403 且票据表无变化；非 POST/DELETE 405
    def test_02_ticket_injection_requires_bridge_key(self):
        fake_ticket = "bt_" + secrets.token_urlsafe(32)
        m_before = self.mock_srv.count
        st1, _, _, _ = self._register_ticket(fake_ticket, bridge_key=None)
        self.assertEqual(st1, 403, f"无 bridge_key 注入票据必须 403，实得 {st1}")

        st2, _, _, _ = self._register_ticket(fake_ticket, bridge_key=WRONG_BRIDGE_KEY)
        self.assertEqual(st2, 403, f"错 bridge_key 注入票据必须 403，实得 {st2}")

        # 用刚才伪造的 ticket 直接打目标：若票据表未变化则查不到票据，必须 403 且 Mock 0
        st_use, _, raw_use = self._req("GET", f"{self.mock_srv.url}/forged-ticket",
                                       headers={"X-APF-Session-Ticket": fake_ticket})
        self.assertIn(st_use, (403, 409), f"伪造票据不得在目标请求中生效，实得 {st_use}")
        self.assertEqual(self.mock_srv.count, m_before, "伪造票据请求 Mock 命中必须为 0")

        # 方法约束：GET /__ticket 即使带对 bridge_key 也返回 405（拒绝走非规定方法）
        st_get, _, _ = self._req("GET", "http://apf-control.internal/__ticket",
                                 headers={"X-APF-Bridge-Key": BRIDGE_KEY})
        self.assertEqual(st_get, 405, f"GET /__ticket 必须 405，实得 {st_get}")
        self.assertEqual(self.mock_srv.count, m_before)

    # 3) 有效票据请求 scope 内 URL → 200，覆盖伪造租约头，Mock 收不到 X-APF-Session-Ticket / X-APF-Fencing
    def test_03_valid_ticket_200_strips_internal_headers_overrides_fencing(self):
        ticket = "bt_" + secrets.token_urlsafe(32)
        st_reg, _, js_reg, raw_reg = self._register_ticket(ticket, ttl=120)
        self.assertEqual(st_reg, 200, f"有效 bridge_key 注册票据应 200，实得 {st_reg} {raw_reg[:200]}")
        self.assertTrue(js_reg.get("ok"), f"注册响应 ok 应为 True：{js_reg}")

        before_n = len(self.mock_srv.requests)
        # 故意携带错误的 X-APF-Intent / X-APF-Fencing / X-APF-Attempt：票据中的租约必须覆盖它们
        st, rh, raw = self._req(
            "GET", f"{self.mock_srv.url}/ticket-ok?from=browser",
            headers={
                "X-APF-Session-Ticket": ticket,
                "X-APF-Intent": "intent-attacker-wrong",
                "X-APF-Attempt": "attempt-attacker-wrong",
                "X-APF-Fencing": "fencing-attacker-wrong",
            })
        self.assertEqual(st, 200, f"有效票据请求 scope 内 URL 应 200，实得 {st} body={raw[:300]}")
        new_reqs = self.mock_srv.requests[before_n:]
        self.assertEqual(len(new_reqs), 1, f"Mock 应恰好收到 1 个有效票据请求，实得 {len(new_reqs)}")
        got = new_reqs[0]
        self.assertEqual(got["path"].split("?")[0], "/ticket-ok")
        for k in got["headers"]:
            self.assertNotEqual(k.lower(), "x-apf-session-ticket", "上游收到了 X-APF-Session-Ticket 头！")
            self.assertNotEqual(k.lower(), "x-apf-fencing", "上游收到了 X-APF-Fencing 头！")
            self.assertFalse(k.lower().startswith("x-apf-"), f"上游收到了内部 X-APF-* 头：{k}")

        # 撤销（DELETE）后该票据立即失效 → 403 且 Mock 0
        st_del, _, _ = self._req("DELETE", f"http://apf-control.internal/__ticket?ticket={ticket}",
                                 headers={"X-APF-Bridge-Key": BRIDGE_KEY})
        self.assertIn(st_del, (200, 204), f"DELETE 撤销票据应成功，实得 {st_del}")
        m_before = self.mock_srv.count
        st_after_del, _, _ = self._req("GET", f"{self.mock_srv.url}/after-revoke",
                                       headers={"X-APF-Session-Ticket": ticket})
        self.assertIn(st_after_del, (403, 409), "撤销后的票据必须失效")
        self.assertEqual(self.mock_srv.count, m_before, "撤销后票据请求 Mock 命中必须为 0")

    # 4) 有效票据请求 scope 外 URL → 403 且 Mock 0
    def test_04_ticket_out_of_scope_blocked_mock_zero(self):
        ticket = "bt_" + secrets.token_urlsafe(32)
        st_reg, _, _, raw_reg = self._register_ticket(ticket, ttl=120)
        self.assertEqual(st_reg, 200, f"票据注册应 200：{raw_reg[:200]}")

        m_before = self.mock_srv.count
        # a) 端口越界（不在 scope hosts 内）
        st_a, _, _ = self._req("GET", f"http://{self.mock_srv.host}:{self.mock_srv.port + 1}/out-of-scope-port",
                               headers={"X-APF-Session-Ticket": ticket})
        self.assertIn(st_a, (403, 409), f"scope 外端口必须拒绝，实得 {st_a}")
        # b) 未授权写方法 POST（allowed_methods 仅 GET/HEAD/OPTIONS）
        st_b, _, _ = self._req("POST", f"{self.mock_srv.url}/out-of-scope-method",
                               headers={"X-APF-Session-Ticket": ticket, "Content-Type": "text/plain"},
                               body="hello")
        self.assertIn(st_b, (403, 409), f"未授权方法必须拒绝，实得 {st_b}")
        self.assertEqual(self.mock_srv.count, m_before,
                         f"scope 外票据请求到达 Mock 数量必须为 0，实得新增 {self.mock_srv.count - m_before}")

    # 5) 票据过期或 intent 被 quarantine → 403/409 Mock 0
    def test_05_expired_ticket_and_quarantined_intent_rejected(self):
        # a) 过期票据
        exp_ticket = "bt_" + secrets.token_urlsafe(32)
        self._register_ticket(exp_ticket, exp=time.time() - 30, ttl=-30)
        m_before = self.mock_srv.count
        st_exp, _, raw_exp = self._req("GET", f"{self.mock_srv.url}/expired-ticket",
                                       headers={"X-APF-Session-Ticket": exp_ticket})
        self.assertIn(st_exp, (403, 409), f"过期票据必须 403/409，实得 {st_exp} body={raw_exp[:200]}")
        self.assertIn("BROWSER_TICKET", raw_exp.decode("utf-8", "replace").upper(),
                      f"过期票据错误响应应包含 BROWSER_TICKET_EXPIRED 码，实得 {raw_exp[:250]}")
        self.assertEqual(self.mock_srv.count, m_before, "过期票据请求 Mock 命中必须为 0")

        # b) 票据有效但 intent 被 quarantine（实时查 graph 租约状态，fencing 失效自动拦截）
        q_ticket = "bt_" + secrets.token_urlsafe(32)
        st_reg, _, _, raw_reg = self._register_ticket(q_ticket, intent_id=self.lease2["intent_id"],
                                                      attempt_id=self.lease2["headers"]["X-APF-Attempt"],
                                                      fencing=self.lease2["headers"]["X-APF-Fencing"], ttl=180)
        self.assertEqual(st_reg, 200, f"quarantine 前票据注册应 200：{raw_reg[:200]}")
        # 先确认未隔离前能 200（排除测试自身构造错误）
        st_pre, _, raw_pre = self._req("GET", f"{self.mock_srv.url}/pre-quarantine-ok",
                                       headers={"X-APF-Session-Ticket": q_ticket})
        self.assertEqual(st_pre, 200, f"隔离前票据应能正常 200（否则测试前提不成立）：{st_pre} {raw_pre[:250]}")

        graph.close_assignment(str(self.t), self.lease2["intent_id"], mode="quarantined",
                               assignment_id=self.lease2["assignment_id"], reason="b3-ticket-quarantine-test")
        time.sleep(0.2)
        m_after_pre = self.mock_srv.count
        st_q, _, _ = self._req("GET", f"{self.mock_srv.url}/post-quarantine",
                               headers={"X-APF-Session-Ticket": q_ticket})
        self.assertIn(st_q, (403, 409), f"intent 隔离后旧票据必须 403/409，实得 {st_q}")
        self.assertEqual(self.mock_srv.count, m_after_pre, "quarantine 后票据请求 Mock 命中必须为 0")

    # 6) 全流程卫生：apf-control.internal / 票据 / bridge_key / fencing_token 均不出现在 flows.jsonl 或上游
    def test_06_control_plane_and_secrets_never_recorded_or_forwarded(self):
        ticket = "bt_secret_" + secrets.token_hex(24)
        self._register_ticket(ticket, ttl=60)
        st, _, _ = self._req("GET", f"{self.mock_srv.url}/sanity-recorded",
                             headers={"X-APF-Session-Ticket": ticket})
        self.assertEqual(st, 200)
        self._req("GET", "http://apf-control.internal/__ping")
        self._req("POST", "http://apf-control.internal/__nonexistent-local",
                  headers={"X-APF-Bridge-Key": WRONG_BRIDGE_KEY}, body="{}")

        flows = self._flows_text()
        self.assertNotIn("apf-control.internal", flows, "flows.jsonl 不得记录 apf-control.internal 控制请求")
        self.assertNotIn(ticket, flows, "flows.jsonl 不得落盘会话票据原文")
        self.assertNotIn(BRIDGE_KEY, flows, "flows.jsonl 不得落盘 bridge_key 原文")
        self.assertNotIn(self.lease["headers"]["X-APF-Fencing"], flows,
                         "flows.jsonl 不得落盘 fencing_token 原文（含票据使用的租约 fencing）")
        for req in self.mock_srv.requests:
            h_raw = req.get("headers", {})
            h_txt = h_raw if isinstance(h_raw, str) else json.dumps(h_raw, ensure_ascii=False)
            self.assertNotIn("apf-control.internal", h_txt, "上游收到的 Host/头中不得出现 apf-control.internal")
