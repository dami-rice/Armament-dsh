# -*- coding: utf-8 -*-
"""任务卡 0-8（Python 侧）：http_lease 唯一共享模块、probe_gate/runtime_http 与 5 个内置脚本租约契约测试。

覆盖卡 0-8 第 2、3、4 条 Python 契约与第 598-605 行测试 3、5：
- http_lease.lease_headers / proxy_config / NoBypassProxyHandler / build_forced_proxy_opener；
- probe_gate.current_target / _lease_headers / _proxy_config / fetch 对外签名不变；
- runtime_http._merge_lease_headers / do_request 返回字段不变；
- 5 个 probe_gate 脚本只设 armament_exec 环境变量即可经 mproxy 访问 Mock；
  代理端口改指向关闭端口时全部报错/连接失败且 Mock 直连命中数 == 0（绝不回退直连）。
"""
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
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


def load_module_from(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_http_lease():
    if not HTTP_LEASE_PATH.is_file():
        raise AssertionError(f"缺少唯一共享模块 {HTTP_LEASE_PATH}（卡 0-8 要求新建）")
    return load_module_from(HTTP_LEASE_PATH, "_apf_http_lease_test")


def closed_local_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class HttpLeaseContractTests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox("apf-0-8-py-")
        self.addCleanup(self.sb.close)

    def test_01_lease_headers_json_authority_and_fallback(self):
        hl = load_http_lease()
        js = json.dumps({
            "x-apf-intent": "lease-iid-001",
            "X-APF-Attempt": "lease-att-001",
            "X-APF-Fencing": "fence-lease-001",
        })
        env = {"APF_LEASE_HEADERS_JSON": js,
               "APF_INTENT": "env-should-lose", "APF_FENCING": "env-fence-lose"}
        caller = {
            "Content-Type": "application/json",
            "x-apf-intent": "caller-wrong",
            "X-APF-Attempt": "caller-wrong-att",
            "X-APF-No-Ledger": "1",
        }
        out = hl.lease_headers(caller, env=env)
        self.assertEqual(out.get("Content-Type"), "application/json")
        self.assertEqual(out.get("X-APF-Intent"), "lease-iid-001")
        self.assertEqual(out.get("X-APF-Attempt"), "lease-att-001")
        self.assertEqual(out.get("X-APF-Fencing"), "fence-lease-001")
        for canon in ("x-apf-intent", "x-apf-attempt", "x-apf-fencing"):
            keys = [k for k in out if k.lower() == canon]
            self.assertEqual(len(keys), 1, f"{canon} 只能保留 1 个头，实得 {keys} -> {out}")
        self.assertNotIn("x-apf-no-ledger", {k.lower() for k in out})

        # JSON 为空时：用 6 个单 env 补齐缺失三头，不覆盖调用方显式非空头；绝不输出 No-Ledger
        out2 = hl.lease_headers({"X-APF-Intent": "caller-explicit"}, env={
            "APF_LEASE_HEADERS_JSON": "",
            "APF_INTENT": "env-i", "APF_ATTEMPT_ID": "env-a", "APF_FENCING_TOKEN": "env-f",
        })
        self.assertEqual(out2.get("X-APF-Intent"), "caller-explicit")
        self.assertEqual(out2.get("X-APF-Attempt"), "env-a")
        self.assertEqual(out2.get("X-APF-Fencing"), "env-f")
        self.assertNotIn("x-apf-no-ledger", {k.lower() for k in out2})

        # 调用方传 X-APF-No-Ledger 时，任何分支都剥离
        out3 = hl.lease_headers({"X-APF-No-Ledger": "true"}, env={})
        self.assertNotIn("x-apf-no-ledger", {k.lower() for k in out3})

    def test_02_proxy_config_priority_and_missing_fails_empty(self):
        hl = load_http_lease()
        target = self.sb.target("proj-pcfg")
        sb_mod.write_project(target, host="127.0.0.1", port=18960)
        logd = target / "inventory" / "proxy-logs"
        logd.mkdir(parents=True, exist_ok=True)
        pem = logd / "mitm-ca.pem"
        pem.write_text("dummy-pem", encoding="utf-8")
        (logd / "recorder.json").write_text(json.dumps({
            "port": 18777, "host": "127.0.0.1", "ca_cert": str(pem),
        }), encoding="utf-8")

        # 1) env HTTP_PROXY 优先于 recorder.json
        p, c = hl.proxy_config(target, env={
            "HTTP_PROXY": "http://127.0.0.1:18888",
            "CURL_CA_BUNDLE": str(logd / "nonexistent.pem"),
            "REQUESTS_CA_BUNDLE": str(pem),
        })
        self.assertEqual(p, "http://127.0.0.1:18888")
        self.assertEqual(c, str(pem), f"CURL_CA_BUNDLE 文件不存在时应回退到存在的 REQUESTS_CA_BUNDLE：{c}")

        # 2) 仅 http_proxy 小写
        p2, _ = hl.proxy_config(target, env={"http_proxy": "http://127.0.0.1:18889"})
        self.assertEqual(p2, "http://127.0.0.1:18889")

        # 3) 都没有 → recorder.json
        p3, c3 = hl.proxy_config(target, env={})
        self.assertEqual(p3, "http://127.0.0.1:18777")
        self.assertEqual(c3, str(pem))

        # 4) recorder.json 也不存在 → ("", "") 绝不返回直连 None 语义代理
        empty_t = self.sb.target("empty-proj")
        empty_t.mkdir(parents=True, exist_ok=True)
        p4, c4 = hl.proxy_config(empty_t, env={})
        self.assertEqual((p4, c4), ("", ""))

    def test_03_probe_gate_signatures_unchanged_and_target_priority(self):
        pg = load_module_from(PROBE_GATE_PATH, "_apf_probe_gate_t3")
        import inspect
        for name in ("configure", "current_target", "fetch", "build_opener"):
            self.assertTrue(callable(getattr(pg, name, None)), f"probe_gate.{name} 必须保留")
        for cls_name in ("Response", "ProbeGateError"):
            self.assertTrue(hasattr(pg, cls_name), f"probe_gate.{cls_name} 必须保留")
        sig = inspect.signature(pg.fetch)
        for p in ("url", "method", "headers", "body", "timeout", "no_follow"):
            self.assertIn(p, sig.parameters, f"probe_gate.fetch 签名参数 {p} 不得丢失")

        target = self.sb.target("proj-pgt")
        target.mkdir(parents=True, exist_ok=True)
        # _TARGET 为空时只设 APF_TARGET 也应可用（卡 0-8 契约 3：优先级 _TARGET → APF_TARGET → ...）
        with mock.patch.dict(os.environ, {
            "APF_TARGET": str(target), "APF_PROJECT": "",
            "ARMAMENT_TARGET_DIR": "", "ARMAMENT_TARGET_DIR_WIN": "",
        }, clear=False):
            self.assertEqual(Path(pg.current_target()).resolve(), target.resolve())

    def test_04_probe_gate_and_runtime_http_json_wins_over_wrong_env_and_headers(self):
        with sb_mod.MockHTTPServer(
                responder=lambda e: (200, {"Content-Type": "application/json"}, b'{"ok":true}')) as mock_srv:
            target = self.sb.target("proj-pgfetch")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=30)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)

            env_patch = {
                "APF_TARGET": str(target),
                "APF_LEASE_HEADERS_JSON": json.dumps(lease["headers"]),
                # 故意放错误的 6 单 env：JSON 存在时必须由 JSON 权威胜出
                "APF_INTENT": "wrong-single-i", "APF_INTENT_ID": "wrong-single-i2",
                "APF_ATTEMPT": "wrong-single-a", "APF_ATTEMPT_ID": "wrong-single-a2",
                "APF_FENCING": "wrong-single-f", "APF_FENCING_TOKEN": "wrong-single-f2",
                "HTTP_PROXY": mp.proxy_url, "HTTPS_PROXY": mp.proxy_url,
                "NO_PROXY": "", "no_proxy": "",
            }
            pg = load_module_from(PROBE_GATE_PATH, "_apf_probe_gate_t4")
            with mock.patch.dict(os.environ, env_patch, clear=False):
                pg.configure(str(target))
                # probe_gate 调用方故意传错头：JSON 权威时必须被清洗覆盖
                r = pg.fetch(f"{mock_srv.url}/pg-one", headers={"x-apf-intent": "caller-wrong-1",
                                                                 "X-APF-Intent": "caller-wrong-2"})
                self.assertEqual(r.status, 200, f"probe_gate.fetch 经 mproxy 应 200，实得 {r.status}")

                # runtime_http 也走同一契约
                out = runtime_http.do_request(
                    str(target), f"{mock_srv.url}/rt-one",
                    headers={"X-APF-Intent": "wrong-caller-rt"})
                self.assertTrue(out.get("ok"), f"runtime_http.do_request 应 ok=True：{out}")
                self.assertEqual(out.get("status"), 200)
                for key in ("headers", "resp", "evidence", "body_excerpt", "bytes", "resp_sha256", "elapsed_ms"):
                    self.assertIn(key, out, f"runtime_http 返回字段 {key} 不得丢：{out}")

            # 两次请求到达 Mock，且上游 0 个 X-APF-* 头
            paths = sorted(r["path"] for r in mock_srv.requests)
            self.assertEqual(paths, ["/pg-one", "/rt-one"], f"Mock 应恰收到 2 次请求：{paths}")
            for req in mock_srv.requests:
                leaked = [k for k in req["headers"] if k.lower().startswith("x-apf-")]
                self.assertEqual(leaked, [], f"上游泄露了 X-APF-* 头：{req['headers']}")

    def test_05_closed_proxy_port_never_falls_back_to_direct(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            target = self.sb.target("proj-deadproxy")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=30)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            # recorder.json 里有真实可用 mproxy，但 env HTTP_PROXY 指向关闭端口：
            # proxy_config 优先 HTTP_PROXY → 连接失败必须报错且 Mock 0 命中（绝不回退 recorder.json 或直连）
            dead_port = closed_local_port()
            dead_proxy = f"http://127.0.0.1:{dead_port}"
            env_patch = {
                "APF_TARGET": str(target),
                "APF_LEASE_HEADERS_JSON": json.dumps(lease["headers"]),
                "HTTP_PROXY": dead_proxy, "HTTPS_PROXY": dead_proxy,
                "http_proxy": dead_proxy, "https_proxy": dead_proxy,
                "NO_PROXY": "", "no_proxy": "",
            }
            pg = load_module_from(PROBE_GATE_PATH, "_apf_probe_gate_t5")
            with mock.patch.dict(os.environ, env_patch, clear=False):
                pg.configure(str(target))
                before = mock_srv.count
                with self.assertRaises(pg.ProbeGateError):
                    pg.fetch(f"{mock_srv.url}/should-never-arrive", timeout=3.0)
                out = runtime_http.do_request(
                    str(target), f"{mock_srv.url}/rt-dead", timeout=3.0)
                self.assertFalse(out.get("ok"), f"代理不可达时 runtime_http 必须返回 ok=False：{out}")
                self.assertEqual(mock_srv.count, before,
                                 f"代理端口关闭时绝不允许回退直连或绕过 HTTP_PROXY：Mock 新增 {mock_srv.count - before}")

    def test_06_five_builtin_skill_scripts_json_lease_via_mproxy_and_dead_port_no_direct(self):
        def responder(e):
            p = (e["path"] if isinstance(e, dict) else e.path).split("?", 1)[0]
            if p.endswith(".js"):
                return (200, {"Content-Type": "application/javascript"}, b"console.log('ok');")
            if p.startswith("/api"):
                return (200, {"Content-Type": "application/json"}, b'{"ok":true}')
            return (200, {"Content-Type": "text/html"}, b"<html><body>ok</body></html>")

        with sb_mod.MockHTTPServer(responder=responder) as mock_srv:
            target = self.sb.target("proj-5scripts")
            sb_mod.write_project(target, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "HEAD", "OPTIONS"])
            lease = sb_mod.make_attached_lease(target, quota=200)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)

            finding_file = self.sb.root / "finding-b0.json"
            finding_file.write_text(json.dumps({
                "id": "f-b0-1", "url": f"{mock_srv.url}/vp-check", "method": "GET",
            }), encoding="utf-8")

            sk = ROOT / "skills"
            t_str = str(target)
            cases = [
                ("api_probe", sk / "api-semantics" / "scripts" / "api_probe.py",
                 [f"{mock_srv.url}/api-info", "--target", t_str, "--methods", "GET",
                  "--accepts", "application/json", "--min-gap", "0",
                  "--out", str(self.sb.root / "out-api")], "/api-info"),
                ("probe_auth", sk / "auth-bypass" / "scripts" / "probe_auth.py",
                 [mock_srv.url, "--target", t_str, "--paths", "/pa1", "--min-gap", "0"], "/pa1"),
                ("harvest_static", sk / "recon-web" / "scripts" / "harvest_static.py",
                 ["--target", t_str, f"{mock_srv.url}/index.html", str(self.sb.root / "out-harv")], "/index.html"),
                ("spider_mpa", sk / "recon-web" / "scripts" / "spider_mpa.py",
                 [f"{mock_srv.url}/start", str(self.sb.root / "out-spider"),
                  "--target", t_str, "--max-pages", "1", "--min-gap", "0"], "/start"),
                ("verify_poc", sk / "vuln-verify" / "scripts" / "verify_poc.py",
                 ["--finding", str(finding_file), "--mode", "replay", "--min-gap", "0",
                  "--target", t_str, "--out", str(self.sb.root / "out-vp")], "/vp-check"),
            ]

            base_env = self.sb.env(target=target, extra={
                "APF_TARGET": t_str,
                "APF_LEASE_HEADERS_JSON": json.dumps(lease["headers"]),
                # 6 个单 env 故意给错值：armament_exec 只保证 JSON 与单 env 同步；
                # 契约要求 JSON 权威，因此脚本必须仍 200 打通
                "APF_INTENT": "wrong-6env-int", "APF_ATTEMPT": "wrong-6env-att",
                "APF_FENCING": "wrong-6env-fence",
                "HTTP_PROXY": mp.proxy_url, "HTTPS_PROXY": mp.proxy_url,
                "NO_PROXY": "", "no_proxy": "",
            })

            for name, script, args, expect_prefix in cases:
                with self.subTest(script=name):
                    before = mock_srv.count
                    proc = subprocess.run(
                        [sys.executable, "-B", str(script)] + args,
                        cwd=str(self.sb.root), env=base_env,
                        capture_output=True, text=True, timeout=60)
                    after = mock_srv.count
                    matched = [r for r in mock_srv.requests[before:] if r["path"].split("?", 1)[0].startswith(expect_prefix)]
                    self.assertGreaterEqual(
                        len(matched), 1,
                        f"{name} 应经 mproxy 带正确租约头成功命中 Mock {expect_prefix}，"
                        f"实得退出码 {proc.returncode}、Mock 总新增 {after - before}\n"
                        f"stdout={proc.stdout[-1200:]}\nstderr={proc.stderr[-1200:]}")

            # 全部上游收到的请求均不含任何 x-apf-* 头（0-4 剥头契约）
            for req in mock_srv.requests:
                leaked = [k for k in req["headers"] if k.lower().startswith("x-apf-")]
                self.assertEqual(leaked, [], f"内置脚本请求泄露 X-APF-* 给上游：{req}")

            # 负面对照：5 个脚本在 HTTP_PROXY 指向关闭端口时，Mock 命中数不得新增（绝不直连回退）
            dead = f"http://127.0.0.1:{closed_local_port()}"
            dead_env = dict(base_env)
            dead_env.update({"HTTP_PROXY": dead, "HTTPS_PROXY": dead,
                             "http_proxy": dead, "https_proxy": dead,
                             "NO_PROXY": "", "no_proxy": ""})
            for name, script, args, _ in cases:
                with self.subTest(dead_proxy=name):
                    before = mock_srv.count
                    try:
                        proc = subprocess.run(
                            [sys.executable, "-B", str(script)] + args,
                            cwd=str(self.sb.root), env=dead_env,
                            capture_output=True, text=True, timeout=35)
                        rc = proc.returncode
                    except subprocess.TimeoutExpired:
                        rc = -999
                    self.assertEqual(mock_srv.count, before,
                                     f"{name} 在代理关闭时产生了 Mock 命中（可能绕过代理直连）：+{mock_srv.count - before}")
                    self.assertNotEqual(rc, 0, f"{name} 在代理不可达时应非零退出/报错，实得 rc={rc}")


if __name__ == "__main__":
    unittest.main()
