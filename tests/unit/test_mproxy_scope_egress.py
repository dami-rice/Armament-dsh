# -*- coding: utf-8 -*-
"""任务卡 0-4：mproxy 严格出口边界（去 allow_hosts 后 CONNECT/HTTP/TCP 三层收口）红灯测试。"""
import json
import os
from pathlib import Path
import socket
import sys
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _sandbox as sb_mod  # noqa: E402
from core.contracts import Action, Target  # noqa: E402
from core.policy import Policy  # noqa: E402


class MproxyScopeEgressTests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox("apf-0-4-")
        self.addCleanup(self.sb.close)

    def _env(self, target, extra=None):
        e = {
            "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
            "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
            "APF_TARGET": str(target), "APF_CAPTURE_ENFORCE": "1",
            "APF_CAPTURE_FENCING": "dsh",
        }
        e.update(extra or {})
        return mock.patch.dict(os.environ, e, clear=False)

    def test_01_http_to_port_outside_scope_403_zero_mock_and_blocked_index(self):
        with sb_mod.MockHTTPServer(bind_host="127.0.0.2") as m_a, \
                sb_mod.MockHTTPServer(bind_host="127.0.0.2") as m_b:
            self.assertNotEqual(m_a.port, m_b.port)
            target = self.sb.target("proj-eg1")
            sb_mod.write_project(target, host=m_a.host, port=m_a.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=50)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            with self._env(target):
                st_b, _, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "POST", f"http://{m_b.host}:{m_b.port}/bypass",
                    headers=lease["headers"], body=b"probe=1")
            self.assertEqual(st_b, 403, f"发往同 IP 不同端口（越界端口）应 403，实得 {st_b}")
            self.assertEqual(m_b.count, 0, "越界端口 Mock B 命中必须为 0")

            blocked_file = Path(target) / "inventory" / "proxy-logs" / "blocked_index.jsonl"
            self.assertTrue(blocked_file.is_file(), "被拒出口请求必须写 blocked_index.jsonl")
            lines = [ln for ln in blocked_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertTrue(lines, "blocked_index.jsonl 不得为空")
            self.assertTrue(any(str(m_b.port) in ln for ln in lines),
                            f"blocked_index.jsonl 应记录被拒端口 {m_b.port}：{lines[-2:]}")

            with self._env(target):
                st_a, _, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"http://{m_a.host}:{m_a.port}/ok", headers=lease["headers"])
            self.assertEqual(st_a, 200, f"scope 内端口对照请求应 200，实得 {st_a}")
            self.assertEqual(m_a.count, 1)
            self.assertEqual(m_b.count, 0)

    def test_02_raw_connect_to_port_outside_scope_not_200(self):
        with sb_mod.MockHTTPServer(bind_host="127.0.0.2") as m_a, \
                sb_mod.MockHTTPServer(bind_host="127.0.0.2") as m_b:
            target = self.sb.target("proj-eg2")
            sb_mod.write_project(target, host=m_a.host, port=m_a.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            st, _, _ = sb_mod.http_request(
                None, proxy=mp.proxy_url,
                raw_connect_authority=f"{m_b.host}:{m_b.port}")
            self.assertNotEqual(st, 200, f"CONNECT 越界端口必须在 CONNECT 阶段拒绝（非 200），实得 {st}")
            self.assertGreaterEqual(st, 400, f"应返回 4xx/5xx 拒绝响应，实得 {st}")
            self.assertEqual(m_b.count, 0)

    def test_03_loopback_127_0_0_2_vs_127_0_0_1_and_unlisted_subdomain(self):
        # 0.0.0.0 监听：同端口同时可由 127.0.0.1 与 127.0.0.2 到达，精准检验 host 区分
        with sb_mod.MockHTTPServer(bind_host="0.0.0.0") as m_all:
            port = m_all.port
            target = self.sb.target("proj-loop")
            sb_mod.write_project(target, host="127.0.0.2", port=port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=50)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            with self._env(target):
                st_bad, _, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"http://127.0.0.1:{port}/loop-other", headers=lease["headers"])
                st_ok, _, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"http://127.0.0.2:{port}/loop-ok", headers=lease["headers"])
            self.assertEqual(st_bad, 403, f"scope 声明 127.0.0.2 时 127.0.0.1 不得放行，实得 {st_bad}")
            self.assertEqual(st_ok, 200, f"scope 内 127.0.0.2 应 200，实得 {st_ok}")
            self.assertEqual(m_all.count, 1, "Mock 只应收到 127.0.0.2 那 1 次请求")
            self.assertEqual(m_all.requests[0]["path"], "/loop-ok")

        # 未声明子域：scope example.com:80 不含 sub.example.com
        t2 = self.sb.target("proj-subdom")
        sb_mod.write_project(t2, host="example.com", port=80, allowed_methods=["GET"])
        with self._env(t2):
            pol = Policy(Target.from_path(t2))
            ok_main = pol.check(Action(id="s", kind="http", params={
                "url": "http://example.com/index", "method": "GET"}))
            no_sub = pol.check(Action(id="s", kind="http", params={
                "url": "http://sub.example.com/index", "method": "GET"}))
        self.assertTrue(ok_main.allowed)
        self.assertFalse(no_sub.allowed, "scope 声明 example.com 时不得放行未声明子域 sub.example.com")

    def test_04_control_port_denied_even_when_written_into_scope(self):
        with sb_mod.MockHTTPServer() as ctrl_mock:
            port = ctrl_mock.port
            target = self.sb.target("proj-ctrlport")
            # 故意把控制面端口写进 scope.hosts（卡 0-4：控制面端口一律拒，不能因进 scope 就放行）
            sb_mod.write_project(target, host="127.0.0.1", port=port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=20)
            mp = sb_mod.start_mitmdump_direct(
                target, self.sb, extra_env={"APF_CONTROL_PORTS": str(port)})
            self.addCleanup(mp.stop)
            with self._env(target):
                st_http, h_http, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"http://127.0.0.1:{port}/api/health",
                    headers=lease["headers"])
                st_conn, _, _ = sb_mod.http_request(
                    None, proxy=mp.proxy_url, raw_connect_authority=f"127.0.0.1:{port}")
            self.assertEqual(st_http, 403, f"控制面端口 HTTP 即便在 scope 中也应 403，实得 {st_http}")
            self.assertNotEqual(st_conn, 200, f"控制面端口 CONNECT 必须非 200，实得 {st_conn}")
            self.assertEqual(ctrl_mock.count, 0, "控制面 Mock 收到任何请求即失败（必须 0 命中）")

    def test_05_raw_tcp_bytes_inside_connect_never_reach_tcp_echo(self):
        received = bytearray()
        accepted = [0]
        stop_flag = [False]
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        srv.settimeout(0.3)
        echo_port = srv.getsockname()[1]

        def run_echo():
            while not stop_flag[0]:
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                accepted[0] += 1
                conn.settimeout(0.3)
                try:
                    while not stop_flag[0]:
                        data = conn.recv(4096)
                        if not data:
                            break
                        received.extend(data)
                        try:
                            conn.sendall(b"ECHO:" + data)
                        except OSError:
                            break
                except Exception:
                    pass
                finally:
                    conn.close()

        th = threading.Thread(target=run_echo, daemon=True)
        th.start()
        self.addCleanup(lambda: (stop_flag.__setitem__(0, True), srv.close()))

        target = self.sb.target("proj-rawtcp")
        sb_mod.write_project(target, host="127.0.0.1", port=echo_port + 1,
                             allowed_methods=["GET", "HEAD", "OPTIONS"])
        mp = sb_mod.start_mitmdump_direct(target, self.sb)
        self.addCleanup(mp.stop)

        s = socket.create_connection(("127.0.0.1", mp.port), timeout=4.0)
        try:
            s.sendall(f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode())
            buf = b""
            s.settimeout(3.0)
            while b"\r\n\r\n" not in buf:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
            status = int(buf.split(b" ")[1]) if len(buf.split(b" ")) > 1 else 0
            self.assertNotEqual(status, 200, f"越界 CONNECT 隧道不得建立（200），实得 {status}")
            try:
                s.sendall(b"PING-RAW-TCP-SHOULD-NEVER-PASS")
                time.sleep(0.6)
            except OSError:
                pass
        finally:
            s.close()
        time.sleep(0.3)
        self.assertEqual(bytes(received), b"", f"原始 TCP 字节穿透了 mproxy 到达 echo：{bytes(received)!r}")
        self.assertEqual(accepted[0], 0, f"echo 不应有来自 mproxy 的上游连接（accepted={accepted[0]}）")

    def test_06_url_authority_and_host_header_mismatch_400(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            target = self.sb.target("proj-authmm")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=20)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            hdrs = {**lease["headers"], "Host": f"attacker-controlled.example:{mock_srv.port}"}
            st, rh, body = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/victim", headers=hdrs)
            self.assertEqual(st, 400, f"URL authority 与 Host 头不一致应 400，实得 {st} {body[:200]!r}")
            code = rh.get("x-apf-guard") or ""
            if not code:
                try:
                    code = json.loads(body.decode("utf-8")).get("code") or ""
                except Exception:
                    pass
            self.assertEqual(code, "AUTHORITY_MISMATCH", f"错误码应为 AUTHORITY_MISMATCH，实得 {code}")
            self.assertEqual(mock_srv.count, 0)


if __name__ == "__main__":
    unittest.main()
