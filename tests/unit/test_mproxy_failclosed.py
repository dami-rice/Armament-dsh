# -*- coding: utf-8 -*-
"""任务卡 0-6：mproxy / guard fail-closed 红灯测试（卡 0-6 第 499-505 行 5 项 + CONNECT/剥头补充）。

铁律：每条集成用例同时断言「客户端非 2xx」且「Mock 命中数 == 0」，专抓 addon 报错仍转发 200 的 bug。
"""
import asyncio
import http.server
import json
import os
from pathlib import Path
from types import SimpleNamespace
import socket
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _sandbox as sb_mod  # noqa: E402


class MproxyFailClosedTests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox("apf-0-6-")
        self.addCleanup(self.sb.close)

    def _patch_env(self, target):
        return mock.patch.dict(os.environ, {
            "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
            "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
            "APF_TARGET": str(target),
            "APF_CAPTURE_ENFORCE": "1",
            "APF_CAPTURE_FENCING": "dsh",
        }, clear=False)

    def _eval(self, target, url="http://127.0.0.1:18901/api/x", method="GET", intent_id="", lease=None):
        from capture import guard as capture_guard
        headers = (lease or {}).get("headers") or {}
        return capture_guard.evaluate(
            str(target), method=method, url=url,
            intent_id=intent_id or (lease or {}).get("intent_id", ""),
            attempt_id=headers.get("X-APF-Attempt", ""),
            fencing_token=headers.get("X-APF-Fencing", ""))

    def _wire_assert_blocked(self, mp, url, headers, mock_srv, expected_codes=None):
        st, hdrs, body = sb_mod.wire_proxy_request(mp.proxy_url, "GET", url, headers=headers)
        self.assertFalse(200 <= st < 300, f"应非 2xx 拒绝，实得 {st} body={body[:200]!r}")
        self.assertGreater(st, 0, f"应收到 HTTP JSON 拒绝响应而非 TCP reset/超时（st={st}）：{hdrs}")
        self.assertEqual(mock_srv.count, 0, f"被拒请求 Mock 命中必须为 0，实得 {mock_srv.count}")
        if expected_codes:
            self.assertIn(st, expected_codes, f"期望状态码 {expected_codes}，实得 {st}")
        return hdrs, body

    # ---------------- 卡 0-6 第 1/2 项：scope.json 非 dict / 损坏 JSON（真实 mproxy E2E） ----------------

    def test_01_scope_json_non_dict_e2e_503_and_zero_mock(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            target = self.sb.target("scope-list")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port)
            lease = sb_mod.make_attached_lease(target, quota=20)
            (target / "scope.json").write_text("[1,2,3]", encoding="utf-8")
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            self._wire_assert_blocked(mp, f"{mock_srv.url}/api/x", lease["headers"], mock_srv,
                                      expected_codes=(403, 503))
        # 函数级也返回 503 不抛裸异常
        (target / "scope.json").write_text("[1,2,3]", encoding="utf-8")
        with self._patch_env(target):
            try:
                res = self._eval(target, url="http://127.0.0.1:18901/api/x", lease=lease)
            except Exception as exc:
                self.fail(f"guard.evaluate 不得因 scope.json 为数组抛裸异常：{exc}")
        self.assertFalse(res.get("allowed"))
        self.assertEqual(int(res.get("status") or 0), 503, f"非 dict scope 应 503：{res}")

    def test_02_scope_json_broken_syntax_e2e_non2xx_and_zero_mock(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            target = self.sb.target("scope-broken")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port)
            lease = sb_mod.make_attached_lease(target, quota=20)
            (target / "scope.json").write_text('{"hosts": [', encoding="utf-8")
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            self._wire_assert_blocked(mp, f"{mock_srv.url}/api/x", lease["headers"], mock_srv,
                                      expected_codes=(403, 503))

    def test_02b_missing_scope_with_graph_and_corrupt_target_json_503(self):
        target = self.sb.target("missing-scope")
        sb_mod.write_project(target, host="127.0.0.1", port=18901, graph_jsonl=True)
        sb_mod.make_attached_lease(target, quota=10)
        (target / "scope.json").unlink()
        with self._patch_env(target):
            res = self._eval(target)
        self.assertFalse(res.get("allowed"), f"有 graph 但缺 scope.json 必须拒：{res}")
        self.assertIn(int(res.get("status") or 0), (403, 503),
                      f"缺 scope.json 按 0-6 契约返回 SCOPE(403)/SCOPE_MISSING(503)，实得 {res}")

        (target / "scope.json").write_text(json.dumps(
            {"hosts": ["127.0.0.1:18901"], "scheme": "http", "allowed_methods": ["GET"]}), encoding="utf-8")
        (target / "target.json").write_text('{"target": "http://127.0.0.1:18901/', encoding="utf-8")
        with self._patch_env(target):
            res2 = self._eval(target)
        self.assertFalse(res2.get("allowed"))
        self.assertEqual(int(res2.get("status") or 0), 503)

    # ---------------- 卡 0-6 第 3 项：lease_ts 非数/NaN/inf ----------------

    def test_03_lease_ts_invalid_nan_inf_returns_409(self):
        import graph
        target = self.sb.target("lease-bad")
        sb_mod.write_project(target, host="127.0.0.1", port=18901)
        lease = sb_mod.make_attached_lease(target, quota=20)
        iid = lease["intent_id"]
        orig_lines = (Path(target) / "graph.jsonl").read_text(encoding="utf-8")

        for bad in ("BAD_NOT_NUMBER", "nan", "NaN", "inf", "-inf"):
            with self.subTest(lease_ts=bad):
                (Path(target) / "graph.jsonl").write_text(orig_lines, encoding="utf-8")
                nodes = graph.load(str(target))
                pl = dict(nodes[iid].get("payload") or {})
                pl["lease_ts"] = bad
                p = Path(target) / "graph.jsonl"
                out = []
                for ln in orig_lines.splitlines():
                    if not ln.strip():
                        continue
                    row = json.loads(ln)
                    if str(row.get("id")) == str(iid):
                        row["payload"] = pl
                    out.append(json.dumps(row, ensure_ascii=False))
                p.write_text("\n".join(out) + "\n", encoding="utf-8")
                with self._patch_env(target):
                    try:
                        res = self._eval(target, lease=lease)
                    except Exception as exc:
                        self.fail(f"lease_ts={bad!r} 时 guard.evaluate 不得抛裸异常：{exc}")
                self.assertFalse(res.get("allowed"), f"非法 lease_ts={bad!r} 必须拒绝：{res}")
                self.assertEqual(int(res.get("status") or 0), 409, f"非法 lease_ts 应 409：{res}")
                self.assertIn("LEASE", str(res.get("code") or "").upper())

    def test_03b_lease_ts_bad_in_real_mproxy_zero_mock(self):
        target = self.sb.target("lease-bad-e2e")
        with sb_mod.MockHTTPServer() as mock_srv:
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port)
            lease = sb_mod.make_attached_lease(target, quota=20)
            p = Path(target) / "graph.jsonl"
            iid = lease["intent_id"]
            out = []
            for ln in p.read_text(encoding="utf-8").splitlines():
                if ln.strip():
                    row = json.loads(ln)
                    if str(row.get("id")) == str(iid):
                        row["payload"]["lease_ts"] = "BAD_NOT_NUMBER"
                    out.append(json.dumps(row, ensure_ascii=False))
            p.write_text("\n".join(out) + "\n", encoding="utf-8")
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            self._wire_assert_blocked(mp, f"{mock_srv.url}/api/lease", lease["headers"], mock_srv,
                                      expected_codes=(409, 503))

    # ---------------- 卡 0-6 第 4 项：campaign.guard / _guard.evaluate 抛异常 fail-closed ----------------

    def test_04_campaign_guard_exception_fails_closed_503(self):
        import campaign
        target = self.sb.target("camp-err")
        sb_mod.write_project(target, host="127.0.0.1", port=18901)
        lease = sb_mod.make_attached_lease(target, quota=20)
        with self._patch_env(target), mock.patch.object(campaign, "guard", side_effect=RuntimeError("campaign broken")):
            try:
                res = self._eval(target, url=f"http://127.0.0.1:18901/api/x", lease=lease)
            except Exception as exc:
                self.fail(f"campaign.guard 抛异常时 guard.evaluate 不得冒泡：{exc}")
        self.assertFalse(res.get("allowed"), f"campaign 状态不可用时必须拒绝：{res}")
        self.assertEqual(int(res.get("status") or 0), 503)

    def test_04b_addon_guard_evaluate_exception_returns_http_503_json_not_crash(self):
        """mitm_addon.request 内 _guard.evaluate 抛 RuntimeError（含 fencing 明文）→ 捕获并合成 503 JSON、脱敏钥匙。"""
        from capture import mitm_addon

        class FakeHeaders(dict):
            pass

        req = SimpleNamespace(
            method="GET", url="http://127.0.0.1:18999/secret",
            headers=FakeHeaders({"X-APF-Fencing": "fence-supersecret-999", "X-APF-Intent": "i-1"}),
            host="127.0.0.1", port=18999,
        )
        flow = SimpleNamespace(
            id="flow-fc-1", request=req, response=None, metadata={},
            kill=lambda: None, error=None,
        )
        target = self.sb.target("addon-err")
        sb_mod.write_project(target, host="127.0.0.1", port=18999)
        with self._patch_env(target), \
                mock.patch.dict(os.environ, {"APF_TARGET": str(target)}, clear=False), \
                mock.patch.object(mitm_addon._guard, "evaluate",
                                  side_effect=RuntimeError("boom fence-supersecret-999")):
            try:
                asyncio.run(mitm_addon.request(flow))
            except Exception as exc:
                self.fail(f"mitm_addon.request 不得让 _guard.evaluate 异常逃逸（否则 mitmproxy 会放行上游）：{exc}")
        self.assertIsNotNone(flow.response, "addon 捕获异常后必须写 flow.response（mitmproxy 才不会转发上游）")
        resp = flow.response
        self.assertEqual(int(resp.status_code), 503, f"fail-closed 状态码应为 503，实得 {resp.status_code}")
        raw = bytes(resp.content)
        self.assertNotIn(b"fence-supersecret-999", raw, f"拒绝响应中绝不能出现 fencing_token 明文：{raw[:300]!r}")
        parsed = json.loads(raw.decode("utf-8"))  # 必须是合法 JSON，不是 TCP reset/空包
        self.assertIsInstance(parsed, dict)

    def test_04c_mitmdump_subprocess_guard_crash_returns_503_json_zero_mock(self):
        """卡 0-6 第 503 行：用测试临时目录 PYTHONPATH 放置 sitecustomize 让 _guard.evaluate 抛 RuntimeError，
        起真实 mitmdump，客户端必须收到 HTTP 503 JSON（不是 TCP reset）且 Mock 命中 == 0。"""
        with sb_mod.MockHTTPServer() as mock_srv:
            target = self.sb.target("subproc-crash")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=20)
            inj_dir = self.sb.root / "pyinj"
            inj_dir.mkdir(parents=True, exist_ok=True)
            (inj_dir / "sitecustomize.py").write_text(
                "import os, sys, threading, time\n"
                "def _try_patch():\n"
                "    for _ in range(80):\n"
                "        m = sys.modules.get('capture.guard')\n"
                "        if m is not None and hasattr(m, 'evaluate'):\n"
                "            def _boom(*a, **kw):\n"
                "                raise RuntimeError('sitecustomize injected guard crash')\n"
                "            m.evaluate = _boom\n"
                "            return\n"
                "        time.sleep(0.1)\n"
                "if os.environ.get('APF_TEST_CRASH_GUARD') == '1':\n"
                "    threading.Thread(target=_try_patch, daemon=True).start()\n",
                encoding="utf-8")
            mp = sb_mod.start_mitmdump_direct(
                target, self.sb,
                extra_env={"PYTHONPATH": str(inj_dir), "APF_TEST_CRASH_GUARD": "1"})
            self.addCleanup(mp.stop)
            self._wire_assert_blocked(mp, f"{mock_srv.url}/crash-me", lease["headers"], mock_srv,
                                      expected_codes=(503,))

    def test_05_policy_and_ratelimit_peek_exception_fail_closed(self):
        import ratelimit
        from core.policy import Policy
        target = self.sb.target("pol-err")
        sb_mod.write_project(
            target, host="127.0.0.1", port=18901,
            extra_scope={"rate_limit": {"window_seconds": 60, "window_max_requests": 10}})
        lease = sb_mod.make_attached_lease(target, quota=20)
        with self._patch_env(target), mock.patch.object(Policy, "check", side_effect=RuntimeError("policy crash")):
            res = self._eval(target, url="http://127.0.0.1:18901/api/x", lease=lease)
        self.assertFalse(res.get("allowed"))
        self.assertEqual(int(res.get("status") or 0), 503)

        with self._patch_env(target), mock.patch.object(ratelimit, "peek", side_effect=OSError("disk locked")):
            res2 = self._eval(target, url="http://127.0.0.1:18901/api/x", lease=lease)
        self.assertFalse(res2.get("allowed"), f"ratelimit.peek 异常必须 fail-closed 拒绝：{res2}")

    # ---------------- 卡 0-6 第 5 项：import capture.mitm_addon 零监听副作用 ----------------

    def test_06_pure_import_mitm_addon_starts_no_pac_listener(self):
        pac_port = sb_mod.free_port()
        target = self.sb.target("import-only")
        sb_mod.write_project(target, host="127.0.0.1", port=18901)
        pac_file = self.sb.home / "test-proxy.pac"
        pac_file.write_text("function FindProxyForURL(u,h){return 'DIRECT';}", encoding="utf-8")
        env = self.sb.env(target=target, extra={
            "APF_PAC_PORT": str(pac_port),
            "APF_PAC_FILE": str(pac_file),
            "APF_SYSTEM_PAC": "1",
        })
        code = (
            "import socket, sys, threading\n"
            "import capture.mitm_addon\n"
            "pac_threads = [t.name for t in threading.enumerate() if 'pac' in t.name.lower()]\n"
            "s = socket.socket(); s.settimeout(0.5)\n"
            "try:\n"
            "    rc = s.connect_ex(('127.0.0.1', %d))\n"
            "finally:\n"
            "    s.close()\n"
            "print('PAC_LISTENING', rc == 0, 'THREADS', pac_threads, flush=True)\n"
            "sys.exit(4 if rc == 0 else 0)\n"
        ) % pac_port
        proc = subprocess.run([sys.executable, "-B", "-c", code], cwd=str(ROOT), env=env,
                              capture_output=True, text=True, timeout=25)
        self.assertEqual(proc.returncode, 0,
                         f"仅 import capture.mitm_addon 不得监听 PAC 端口：out={proc.stdout} err={proc.stderr[-500:]}")

    # ---------------- 剥头 / 内部头不外泄 / 控制面端口 ----------------

    def test_07_upstream_strips_all_x_apf_headers_and_keeps_guard_response_header(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            target = self.sb.target("strip-proj")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=20)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            hdrs = {
                **lease["headers"],
                "X-APF-Custom-Internal": "internal-secret",
                "Proxy-Authorization": "Basic dGVzdDp0ZXN0",
            }
            st, _, _ = sb_mod.wire_proxy_request(mp.proxy_url, "GET", f"{mock_srv.url}/hdr",
                                                 headers=hdrs)
            self.assertEqual(st, 200, f"带租约请求应 200，实得 {st}")
            self.assertEqual(mock_srv.count, 1)
            seen = mock_srv.requests[0]["headers"]
            leaked = [k for k in seen if k.startswith("x-apf-") or k == "proxy-authorization"]
            self.assertEqual(leaked, [], f"上游不得收到内部头/代理鉴权头，实收：{[(k, seen[k]) for k in leaked]}")

            bad_hdrs = {**lease["headers"], "X-APF-Fencing": "WRONG"}
            bst, bhdr, _ = sb_mod.wire_proxy_request(mp.proxy_url, "GET", f"{mock_srv.url}/blk",
                                                     headers=bad_hdrs)
            self.assertFalse(200 <= bst < 300)
            self.assertIn("x-apf-guard", bhdr, f"mproxy 拒绝响应应保留 X-APF-Guard 头，实得 {bhdr}")
            self.assertEqual(mock_srv.count, 1)

    def test_08_control_plane_ports_and_http_connect_unit(self):
        from capture import mitm_addon
        fn = getattr(mitm_addon, "_control_plane_ports", None)
        self.assertTrue(callable(fn), "mitm_addon._control_plane_ports() 必须存在")
        with mock.patch.dict(os.environ, {"APF_CONTROL_PORTS": "39123,39124"}, clear=False):
            ports = fn()
        self.assertIn(8799, ports)
        self.assertIn(39123, ports)
        self.assertIn(39124, ports)

        self.assertTrue(hasattr(mitm_addon, "http_connect"), "mitm_addon 必须实现 http_connect(flow) 钩子")
        target = self.sb.target("conn-unit")
        sb_mod.write_project(target, host="127.0.0.1", port=18991,
                             allowed_methods=["GET", "HEAD", "OPTIONS"])
        with self._patch_env(target), mock.patch.dict(os.environ, {
            "APF_CONTROL_PORTS": "39125", "APF_ALLOW_LOOPBACK_CONTROL": "",
        }, clear=False):
            def fake_flow(host, port):
                return SimpleNamespace(
                    id=f"cf-{host}-{port}",
                    request=SimpleNamespace(host=host, port=int(port), method="CONNECT", headers={}),
                    response=None, metadata={}, kill=lambda: None,
                )
            f_ctrl = fake_flow("127.0.0.1", 39125)
            asyncio.run(mitm_addon.http_connect(f_ctrl))
            self.assertIsNotNone(f_ctrl.response)
            self.assertEqual(int(f_ctrl.response.status_code), 403)

            f_out = fake_flow("127.0.0.1", 18992)
            asyncio.run(mitm_addon.http_connect(f_out))
            self.assertIsNotNone(f_out.response)
            self.assertEqual(int(f_out.response.status_code), 403)

            f_in = fake_flow("127.0.0.1", 18991)
            asyncio.run(mitm_addon.http_connect(f_in))
            self.assertIsNone(f_in.response, f"scope 内 endpoint 的 CONNECT 应放行：{getattr(f_in.response, 'status_code', None)}")

    def test_09_real_mproxy_connect_non_scope_and_control_ports_not_200(self):
        with sb_mod.MockHTTPServer() as ctrl_mock, sb_mod.MockHTTPServer() as out_mock:
            target = self.sb.target("conn-e2e")
            sb_mod.write_project(target, host="127.0.0.1", port=18995,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            mp = sb_mod.start_mitmdump_direct(
                target, self.sb, extra_env={"APF_CONTROL_PORTS": str(ctrl_mock.port)})
            self.addCleanup(mp.stop)
            st_c, _, _ = sb_mod.http_request(None, proxy=mp.proxy_url,
                                             raw_connect_authority=f"127.0.0.1:{ctrl_mock.port}")
            st_o, _, _ = sb_mod.http_request(None, proxy=mp.proxy_url,
                                             raw_connect_authority=f"{out_mock.host}:{out_mock.port}")
            self.assertNotEqual(st_c, 200, f"裸 CONNECT 到控制面端口应非 200，实得 {st_c}")
            self.assertNotEqual(st_o, 200, f"裸 CONNECT 到越界端口应非 200，实得 {st_o}")
            self.assertEqual(ctrl_mock.count, 0)
            self.assertEqual(out_mock.count, 0)


if __name__ == "__main__":
    unittest.main()
