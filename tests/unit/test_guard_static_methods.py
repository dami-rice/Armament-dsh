# -*- coding: utf-8 -*-
"""任务卡 0-1（取消 static 安全豁免、计费解耦）+ 用户批准的最小 1-2 allowed_methods 默认值集红灯测试。

全部在 Sandbox 临时目录内进行；mproxy 测试用 start_mitmdump_direct（不碰系统钩子/PAC/注册表）。
"""
import json
import os
from pathlib import Path
import sys
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _sandbox as sb_mod  # noqa: E402


def _env_overrides(target, sb):
    return {
        "HOME": str(sb.home), "USERPROFILE": str(sb.home),
        "APF_CONFIG_DIR": str(sb.home / ".apf"),
        "APF_TARGET": str(target),
        "APF_CAPTURE_ENFORCE": "1",
        "APF_CAPTURE_LEDGER_SYNC": "1",
        "APF_CAPTURE_FENCING": "dsh",
    }


class GuardStaticMethodsTests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox("apf-0-1-")
        self.addCleanup(self.sb.close)

    # ---------------- 卡 0-1 指定 4 个测试（名字与卡内保持一致） ----------------

    def test_paused_intent_static_js_returns_409_and_zero_mock_hit(self):
        import graph
        with sb_mod.MockHTTPServer(
                responder=lambda e: (200, {"Content-Type": "application/javascript"}, b"console.log(1)")) as mock_srv:
            target = self.sb.target("proj-pause")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=20)
            iid = lease["intent_id"]
            graph.update_node(str(target), iid, state="paused")
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            with mock.patch.dict(os.environ, _env_overrides(target, self.sb), clear=False):
                st, hdrs, body = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"{mock_srv.url}/static/app.js",
                    headers=lease["headers"])
            self.assertEqual(st, 409, f"已暂停 intent 请求 /app.js 应 409，实得 {st} hdrs={hdrs} body={body[:200]!r}")
            self.assertEqual(mock_srv.count, 0, "被拦请求 Mock 命中必须为 0")

    def test_missing_intent_static_css_denied_on_dsh_target(self):
        with sb_mod.MockHTTPServer(
                responder=lambda e: (200, {"Content-Type": "text/css"}, b"body{}")) as mock_srv:
            target = self.sb.target("proj-nohdr")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            # 造一条 DSH/Planner 派单历史，使 _missing_intent_fencing_required 为 True
            sb_mod.make_attached_lease(target, quota=20)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            with mock.patch.dict(os.environ, _env_overrides(target, self.sb), clear=False):
                st, hdrs, body = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"{mock_srv.url}/static/a.css", headers={})
            code = hdrs.get("x-apf-guard") or ""
            if not code:
                try:
                    code = json.loads(body.decode("utf-8", "replace")).get("code") or ""
                except Exception:
                    code = ""
            self.assertEqual(st, 409, f"DSH 目标无头静态请求应 409，实得 {st} hdrs={hdrs}")
            self.assertEqual(code, "FENCING_REQUIRED", f"code 应为 FENCING_REQUIRED，实得 {code}")
            self.assertEqual(mock_srv.count, 0)

    def test_out_of_scope_path_static_still_denied(self):
        with sb_mod.MockHTTPServer(
                responder=lambda e: (200, {"Content-Type": "application/javascript"}, b"x")) as mock_srv:
            target = self.sb.target("proj-oop")
            ep = f"{mock_srv.host}:{mock_srv.port}"
            sb_mod.write_project(
                target, host=mock_srv.host, port=mock_srv.port,
                allowed_methods=["GET", "HEAD", "OPTIONS"],
                extra_scope={"host_policies": {ep: {"include_paths": ["/app"]}}})
            lease = sb_mod.make_attached_lease(target, quota=20)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            with mock.patch.dict(os.environ, _env_overrides(target, self.sb), clear=False):
                st, _, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"{mock_srv.url}/outside/app.js",
                    headers=lease["headers"])
            self.assertEqual(st, 403, f"scope 外路径静态请求应 403，实得 {st}")
            self.assertEqual(mock_srv.count, 0)

    def test_attached_static_success_counts_as_evidence_fetch_not_probe(self):
        import ledger
        with sb_mod.MockHTTPServer(
                responder=lambda e: (200, {"Content-Type": "application/javascript"}, b"var a=1;")) as mock_srv:
            target = self.sb.target("proj-ledger")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=20)
            iid = lease["intent_id"]
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            ib0 = ledger.intent_budget(str(target), iid)
            with mock.patch.dict(os.environ, _env_overrides(target, self.sb), clear=False):
                st, _, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"{mock_srv.url}/static/app.js",
                    headers=lease["headers"])
            self.assertEqual(st, 200, f"合法租约访问 .js 应 200，实得 {st}")
            self.assertEqual(mock_srv.count, 1)
            # response 钩子在 mitmproxy 线程中异步落账：最多等 4s
            deadline = time.time() + 4.0
            rows = []
            while time.time() < deadline:
                rows = [r for r in ledger.read(str(target)) if str(r.get("intent_id")) == iid]
                if rows:
                    break
                time.sleep(0.2)
            ib1 = ledger.intent_budget(str(target), iid)
            self.assertTrue(rows, f"放行后的请求应写入 ledger（intent_id={iid} 归因不可丢）")
            ef_rows = [r for r in rows if r.get("class") == "evidence_fetch"]
            self.assertEqual(len(ef_rows), 1,
                             f"静态成功请求在 ledger 中 class 应为 evidence_fetch，实得 {[r.get('class') for r in rows]}")
            self.assertEqual(int(ib1["used_actual"]), int(ib0["used_actual"]),
                             f"evidence_fetch 不得消耗 used_actual（探针配额）：{ib0} -> {ib1}")
            self.assertEqual(int(ib1["used_evidence"]), int(ib0["used_evidence"]) + 1,
                             f"used_evidence 应 +1：{ib0} -> {ib1}")

    # ---------------- 0-1 补充不变量：方法闸、限速预检、内部头剥离 ----------------

    def test_post_static_js_denied_and_zero_mock(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            target = self.sb.target("proj-postjs")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=20)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            with mock.patch.dict(os.environ, _env_overrides(target, self.sb), clear=False):
                st, hdrs, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "POST", f"{mock_srv.url}/a.js",
                    headers=lease["headers"], body=b"x=1")
            self.assertEqual(st, 403, f"POST /a.js 应返回 403，实得 {st} {hdrs}")
            self.assertEqual(mock_srv.count, 0)

    def test_05_static_request_still_checks_fencing(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            target = self.sb.target("proj-badfence")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=20)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            bad_headers = {**lease["headers"], "X-APF-Fencing": "WRONG-OLD-FENCING"}
            with mock.patch.dict(os.environ, _env_overrides(target, self.sb), clear=False):
                st, hdrs, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"{mock_srv.url}/static/app.js",
                    headers=bad_headers)
            self.assertIn(st, (401, 403, 409), f"错误 fencing 的静态请求必须非 2xx 拒绝，实得 {st}")
            self.assertEqual(mock_srv.count, 0)

    def test_06_static_request_checks_host_rate_precheck_and_policy_flags(self):
        from core.policy import Policy
        import ratelimit
        from capture import guard as capture_guard

        target = self.sb.target("proj-rate")
        sb_mod.write_project(
            target, host="127.0.0.1", port=18098, allowed_methods=["GET", "HEAD", "OPTIONS"],
            extra_scope={"rate_limit": {"window_seconds": 60, "window_max_requests": 2}})
        lease = sb_mod.make_attached_lease(target, quota=20)
        captured_policy_kwargs = []
        captured_skip_rate = []
        real_policy_init = Policy.__init__
        orig_check = Policy.check

        def fake_policy_init(self, tgt, *args, **kwargs):
            captured_policy_kwargs.append(dict(kwargs))
            real_policy_init(self, tgt, *args, **kwargs)

        def spy_check(self, action, skip_rate=False):
            captured_skip_rate.append(skip_rate)
            return orig_check(self, action, skip_rate=skip_rate)

        with mock.patch.dict(os.environ, _env_overrides(target, self.sb), clear=False), \
                mock.patch.object(Policy, "__init__", fake_policy_init), \
                mock.patch.object(Policy, "check", spy_check), \
                mock.patch.object(ratelimit, "peek", return_value={"exists": True, "events": 5, "last_age": 999}):
            res = capture_guard.evaluate(
                str(target), method="GET", url="http://127.0.0.1:18098/assets/site.css",
                intent_id=lease["intent_id"], attempt_id=lease["headers"]["X-APF-Attempt"],
                fencing_token=lease["headers"]["X-APF-Fencing"])
        self.assertFalse(res.get("allowed"), f"窗口已超限的静态请求必须被限速预检拒绝：{res}")
        self.assertEqual(res.get("code"), "RATE")
        self.assertTrue(captured_skip_rate, "应调用过 Policy.check")
        self.assertTrue(all(v is False for v in captured_skip_rate),
                        f"Policy.check 必须统一 skip_rate=False，实得 {captured_skip_rate}")
        for kw in captured_policy_kwargs:
            self.assertNotEqual(kw.get("allow_write"), True, "mproxy guard 不得传 Policy(..., allow_write=True)")

    def test_08_x_apf_no_ledger_does_not_drop_intent_attribution(self):
        from capture import mitm_addon

        headers = {
            "X-APF-Intent": "intent-real-123",
            "X-APF-Attempt": "att-1",
            "X-APF-Fencing": "tok-1",
            "X-APF-No-Ledger": "1",
        }
        out = mitm_addon._intent_for_request(headers, "other")
        self.assertEqual(out[0], "intent-real-123",
                         f"带 X-APF-No-Ledger 时 intent_id 不应被清空，实得 {out}")
        out2 = mitm_addon._intent_for_request({**headers, "X-APF-No-Ledger": "false"}, "other")
        self.assertEqual(out2[0], "intent-real-123")

    # ---------------- 已批准的最小 1-2 allowed_methods 默认值集 ----------------

    def test_1_2_allowed_methods_default_and_trace_strip(self):
        import body_api
        import constraints
        import scope_util
        from core.contracts import Action, Target
        from core.policy import Policy

        fn = getattr(scope_util, "effective_allowed_methods", None)
        self.assertTrue(callable(fn), "scope_util.effective_allowed_methods 必须存在")
        for m in ("TRACE", "TRACK", "CONNECT"):
            self.assertNotIn(m, fn({"allowed_methods": ["GET", m]}))
        self.assertEqual(set(fn({})), {"GET", "HEAD", "OPTIONS"})
        self.assertEqual(set(fn({"allowed_methods": None})), {"GET", "HEAD", "OPTIONS"})
        self.assertEqual(set(fn({"allowed_methods": []})), {"GET", "HEAD", "OPTIONS"})
        self.assertNotIn("TRACE", constraints.READ_ONLY_METHODS)

        port = 18097
        for raw in ("OMIT", None, [], ["TRACE"], ["TRACE", "CONNECT", "TRACK"]):
            with self.subTest(allowed_methods=raw):
                target = self.sb.target(f"def-{abs(hash(str(raw))) % 100000}")
                sb_mod.write_project(target, host="127.0.0.1", port=port, allowed_methods=raw)
                with mock.patch.dict(os.environ, {
                    "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
                    "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
                }, clear=False):
                    pol = Policy(Target.from_path(target))
                    for m in ("TRACE", "TRACK", "CONNECT", "POST", "PUT", "PATCH", "DELETE"):
                        dec = pol.check(Action(id="a", kind="http", params={
                            "url": f"http://127.0.0.1:{port}/x", "method": m}))
                        self.assertFalse(dec.allowed, f"allowed_methods={raw} 时 {m} 必须被拒")
                        g = body_api.gate(str(target), {"kind": "http", "params": {
                            "url": f"http://127.0.0.1:{port}/x", "method": m}})
                        self.assertEqual(g.get("decision"), "deny",
                                         f"body_api.gate allowed_methods={raw} 时 {m} 也必须拒：{g}")
                    for m in ("GET", "HEAD", "OPTIONS"):
                        dec = pol.check(Action(id="a", kind="http", params={
                            "url": f"http://127.0.0.1:{port}/x", "method": m}))
                        self.assertTrue(dec.allowed, f"allowed_methods={raw} 时 {m} 应放行：{dec.reason}")

        # 显式 ["GET","POST"] 与 ["TRACE"] 不剥夺 GET
        t2 = self.sb.target("explicit-gp")
        sb_mod.write_project(t2, host="127.0.0.1", port=port, allowed_methods=["GET", "POST"])
        with mock.patch.dict(os.environ, {
            "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
            "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
        }, clear=False):
            pol = Policy(Target.from_path(t2))
            for m in ("GET", "POST"):
                self.assertTrue(pol.check(Action(id="a", kind="http", params={
                    "url": f"http://127.0.0.1:{port}/x", "method": m})).allowed)
            for m in ("PUT", "DELETE", "TRACE"):
                self.assertFalse(pol.check(Action(id="a", kind="http", params={
                    "url": f"http://127.0.0.1:{port}/x", "method": m})).allowed)
        t3 = self.sb.target("explicit-trace-only")
        sb_mod.write_project(t3, host="127.0.0.1", port=port, allowed_methods=["TRACE"])
        with mock.patch.dict(os.environ, {
            "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
            "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
        }, clear=False):
            pol = Policy(Target.from_path(t3))
            self.assertTrue(pol.check(Action(id="a", kind="http", params={
                "url": f"http://127.0.0.1:{port}/x", "method": "GET"})).allowed)
            self.assertFalse(pol.check(Action(id="a", kind="http", params={
                "url": f"http://127.0.0.1:{port}/x", "method": "TRACE"})).allowed)


if __name__ == "__main__":
    unittest.main()
