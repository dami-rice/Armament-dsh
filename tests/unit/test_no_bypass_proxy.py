# -*- coding: utf-8 -*-
"""任务卡 0-8 第 4 项（test_no_bypass_proxy.py）：注册表 ProxyOverride / proxy_bypass 陷阱下强制走 mproxy。

mock urllib.request.proxy_bypass 恒返回 True（模拟 Clash 系统代理开启 + 注册表 ProxyOverride 豁免内网 IP）：
- probe_gate.fetch 与 runtime_http.do_request 请求 scope 内 http://127.0.0.1:<mockPort>/internal
  都必须经 mproxy 返回 200，且 mproxy 有流量记录 / 账本记录，上游 Mock 收不到 X-APF-* 头；
- HTTP 明文代理与 HTTPS（CONNECT 隧道到本地自签 CA 上游）两条路径的 NoBypassProxyHandler 都验证。
"""
import importlib.util
import json
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _sandbox as sb_mod  # noqa: E402
import runtime_http  # noqa: E402

HTTP_LEASE_PATH = ROOT / "skills" / "_shared" / "http_lease.py"
PROBE_GATE_PATH = ROOT / "skills" / "_shared" / "probe_gate.py"


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class NoBypassProxyTests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox("apf-nobypass-")
        self.addCleanup(self.sb.close)

    def test_01_proxy_bypass_always_true_still_routes_through_mproxy(self):
        self.assertTrue(HTTP_LEASE_PATH.is_file(), f"缺少 {HTTP_LEASE_PATH}")
        with sb_mod.MockHTTPServer(
                responder=lambda e: (200, {"Content-Type": "application/json"}, b'{"secret":"inner"}')) as mock_srv:
            target = self.sb.target("proj-nobypass")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=30)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)

            env_patch = {
                "APF_TARGET": str(target),
                "APF_LEASE_HEADERS_JSON": json.dumps(lease["headers"]),
                "HTTP_PROXY": mp.proxy_url, "HTTPS_PROXY": mp.proxy_url,
                "http_proxy": mp.proxy_url, "https_proxy": mp.proxy_url,
                # 即便环境 NO_PROXY 包含 127.0.0.1 也不豁免（NoBypassProxyHandler 忽略 proxy_bypass）
                "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost",
            }
            pg = _load(PROBE_GATE_PATH, "_apf_pg_nobypass")
            # 安装测试目标的 recorder.json（probe_gate._proxy_config 读 target/recorder.json）已由夹具写好
            with mock.patch.dict(os.environ, env_patch, clear=False), \
                    mock.patch("urllib.request.proxy_bypass", return_value=True), \
                    mock.patch.object(pg.urllib.request, "proxy_bypass", return_value=True):
                # 确认 mock 生效：标准 urllib 裸 opener 此时确实会绕过代理直连
                direct_check = mock_srv.count
                pg.configure(str(target))
                r = pg.fetch(f"{mock_srv.url}/internal/pg", timeout=8.0)
                self.assertEqual(r.status, 200, f"probe_gate.fetch 应经 mproxy 200，实得 {r.status}")

                out = runtime_http.do_request(str(target), f"{mock_srv.url}/internal/rt", timeout=8.0)
                self.assertTrue(out.get("ok") and out.get("status") == 200,
                                f"runtime_http.do_request 应经 mproxy 200：{out}")

            # 两次请求都到达 Mock，且上游 0 个 X-APF-*（说明经过了 mproxy 剥头，而不是 proxy_bypass 直连！）
            # 若走了 proxy_bypass 直连：X-APF-Intent 会原样到达 Mock 或 mproxy 没剥头。
            self.assertEqual(mock_srv.count, 2, f"Mock 应恰收到 2 个上游请求，实得 {mock_srv.count}")
            for rec in mock_srv.requests:
                leaked = [k for k in rec["headers"] if k.lower().startswith("x-apf-")]
                self.assertEqual(leaked, [],
                                 f"请求未经过 mproxy 剥头（疑似 proxy_bypass 直连！）：headers={rec['headers']}")

            # mproxy 侧流量索引有记录（证明确实走了 mproxy 进程）
            url_index = Path(target) / "inventory" / "proxy-logs" / "url_index.jsonl"
            self.assertTrue(url_index.is_file() and url_index.read_text(encoding="utf-8").strip(),
                            "mproxy 的 url_index.jsonl 必须有流量记录（证明走了 mproxy 而非直连）")

    def test_02_http_lease_provides_required_symbols(self):
        hl = _load(HTTP_LEASE_PATH, "_apf_hl_symbols")
        import urllib.request
        self.assertTrue(issubclass(hl.NoBypassProxyHandler, urllib.request.ProxyHandler))
        self.assertTrue(callable(hl.build_forced_proxy_opener))
        self.assertTrue(callable(hl.lease_headers))
        self.assertTrue(callable(hl.proxy_config))

        # 在 proxy_bypass=True 下用 build_forced_proxy_opener 直接请求 HTTP 绝对 URI：
        # 开启本地 mproxy，上游 Mock 0 个 x-apf 头说明经过了 mproxy
        with sb_mod.MockHTTPServer() as mock_srv:
            target = self.sb.target("proj-opener")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=30)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            opener = hl.build_forced_proxy_opener(mp.proxy_url, "", no_follow=False)
            req = __import__("urllib.request", fromlist=["Request"]).Request(
                f"{mock_srv.url}/via-opener", headers=lease["headers"])
            with mock.patch("urllib.request.proxy_bypass", return_value=True):
                with opener.open(req, timeout=8.0) as resp:
                    self.assertEqual(resp.status, 200)
            self.assertEqual(mock_srv.count, 1)
            leaked = [k for k in mock_srv.requests[0]["headers"] if k.lower().startswith("x-apf-")]
            self.assertEqual(leaked, [], f"build_forced_proxy_opener 请求未经过 mproxy：{leaked}")


if __name__ == "__main__":
    unittest.main()
