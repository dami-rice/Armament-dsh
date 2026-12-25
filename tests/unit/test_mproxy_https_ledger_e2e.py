# -*- coding: utf-8 -*-
"""mproxy HTTPS 拦截 + 账本落账端到端回归。

根因回归：recorder 曾传 `--set tcp_hosts=`，mitmproxy 把空串解析成 ['']（匹配所有主机），
所有 HTTPS 流量走原始 TCP 透传，addon 的 HTTP guard/记账完全不触发，probe-ledger 无 actual 行。
本测试起真实 mitmdump + 本地自签 TLS 上游，断言 HTTPS GET 被 HTTP 层拦截并写入
flows.jsonl / probe-ledger.jsonl（usage_kind=actual），且意图预算 used_actual 增长。
"""
import datetime
import ipaddress
import json
import secrets
import ssl
import sys
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
for p in (str(ROOT), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

import graph  # noqa: E402
import lease_auth  # noqa: E402
import ledger  # noqa: E402
import _sandbox as sb_mod  # noqa: E402


def _make_self_signed(cert_dir: Path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    cert_dir.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                       critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = cert_dir / "upstream-cert.pem"
    key_path = cert_dir / "upstream-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    return cert_path, key_path


class MproxyHttpsLedgerE2ETests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import cryptography  # noqa: F401
        except Exception as exc:  # pragma: no cover
            raise unittest.SkipTest(f"cryptography 不可用，跳过 HTTPS mproxy E2E：{exc}")
        cls.sb = sb_mod.Sandbox(prefix="apf-https-ledger-")
        cls.key = secrets.token_hex(32)
        graph.set_lease_key(cls.key)
        try:
            lease_auth.set_lease_key(cls.key)
        except Exception:
            pass

        cert_path, key_path = _make_self_signed(cls.sb.root / "tls-upstream")
        cls.upstream_hits = []
        hits = cls.upstream_hits

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_GET(self):
                hits.append(self.path)
                body = json.dumps({"ok": True, "path": self.path}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        cls.httpd.socket = ctx.wrap_socket(cls.httpd.socket, server_side=True)
        cls.tls_port = int(cls.httpd.server_address[1])
        cls.srv_thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.srv_thread.start()

        cls.t = cls.sb.target("proj-https-ledger")
        sb_mod.write_project(str(cls.t), host="127.0.0.1", port=cls.tls_port,
                             scheme="https", allowed_methods=["GET"], graph_jsonl=True)
        cls.lease = sb_mod.make_attached_lease(
            str(cls.t), worker="dsh:worker-https-ledger", quota=50,
            intent_id="https-ledger-intent")
        cls.mp = sb_mod.start_mitmdump_direct(
            str(cls.t), cls.sb, port=sb_mod.free_port(), lease_key=cls.key,
            extra_mitm_args=["--set", "ssl_insecure=true"])
        # 等 mitmproxy 生成 CA 证书
        ca = cls.mp.confdir / "mitmproxy-ca-cert.pem"
        deadline = time.time() + 8.0
        while time.time() < deadline and not ca.is_file():
            time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.mp.stop()
        except Exception:
            pass
        try:
            cls.httpd.shutdown()
            cls.httpd.server_close()
        except Exception:
            pass
        try:
            lease_auth.set_lease_key(None)
            graph.set_lease_key(None)
        except Exception:
            pass
        cls.sb.close()

    def test_https_request_is_intercepted_and_counted_in_ledger(self):
        ca = self.mp.confdir / "mitmproxy-ca-cert.pem"
        self.assertTrue(ca.is_file(), "mitmproxy 未生成 CA 证书")
        ctx = ssl.create_default_context()
        ctx.load_verify_locations(cafile=str(ca))
        opener = urllib.request.build_opener(
            sb_mod._NoBypassProxyHandler({"https": self.mp.proxy_url, "http": self.mp.proxy_url}),
            urllib.request.HTTPSHandler(context=ctx),
        )
        url = f"https://127.0.0.1:{self.tls_port}/https-ledger-probe?x=1"
        req = urllib.request.Request(url, headers={**self.lease["headers"], "Connection": "close"})
        with opener.open(req, timeout=15) as resp:
            self.assertEqual(resp.status, 200)
            body = json.loads(resp.read().decode("utf-8"))
        self.assertTrue(body.get("ok"), f"上游响应异常：{body}")
        self.assertIn("/https-ledger-probe?x=1", self.upstream_hits,
                      "HTTPS 请求未被 mitmproxy 正常转发到上游")

        log_dir = self.t / "inventory" / "proxy-logs"
        flows_p = log_dir / "flows.jsonl"
        ledger_p = self.t / "probe-ledger.jsonl"
        deadline = time.time() + 5.0
        actual_rows = []
        while time.time() < deadline:
            if ledger_p.is_file():
                rows = []
                for line in ledger_p.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not line.strip():
                        continue
                    try:
                        rows.append(json.loads(line))
                    except Exception:
                        pass
                actual_rows = [r for r in rows
                               if r.get("usage_kind") == "actual"
                               and "https-ledger-probe" in str(r.get("url") or "")]
            if actual_rows and flows_p.is_file() and "https-ledger-probe" in flows_p.read_text(
                    encoding="utf-8", errors="replace"):
                break
            time.sleep(0.2)

        self.assertTrue(flows_p.is_file(), "flows.jsonl 未生成：HTTPS 可能仍走原始 TCP 透传")
        flows_text = flows_p.read_text(encoding="utf-8", errors="replace")
        self.assertIn("/https-ledger-probe", flows_text,
                      "flows.jsonl 缺少本次 HTTPS 请求记录：addon request/response 未触发")
        self.assertTrue(actual_rows, "probe-ledger.jsonl 缺少 usage_kind=actual 的 HTTPS 记录")
        row = actual_rows[-1]
        self.assertEqual(str(row.get("intent_id") or ""), self.lease["intent_id"],
                         f"账本 actual 行必须归属本次租约意图：{row}")
        self.assertEqual(str(row.get("class") or ""), "probe")
        budget = ledger.intent_budget(str(self.t), self.lease["intent_id"])
        self.assertGreaterEqual(int(budget.get("used_actual") or 0), 1,
                                f"intent used_actual 应累计为 1：{budget}")

        mitm_log = (log_dir / "mitm.log").read_text(encoding="utf-8", errors="replace")
        self.assertNotIn("-> tcp ->", mitm_log,
                         "mitm.log 出现原始 TCP 透传标记 -> tcp ->，tcp_hosts 仍未禁用")


if __name__ == "__main__":
    unittest.main()