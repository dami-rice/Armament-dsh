# -*- coding: utf-8 -*-
"""任务卡 3-6 / 3-7：mproxy 真伪状态核验、跨进程启动锁、原子 JSON 写、证据保留与 .curlrc 卫生红灯测试。

纯 Python 进程内/本地小 socket 测试（不启动完整 mitmdump），运行快、沙箱隔离、绝不碰系统代理/PAC。
"""
import hashlib
import http.server
import inspect
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
for p in (str(ROOT), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)


def _expected_hash(target_dir) -> str:
    norm = os.path.normcase(os.path.abspath(str(target_dir)))
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:12]


class _ProxyStubServer:
    """模拟监听在 recorder.json port 上的本地 HTTP 端点，可配置对 /__ping 返回不同内容。"""

    def __init__(self, mode="non_magic", target_dir=None):
        self.mode = mode
        self.target_dir = target_dir
        self.hits = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *args):
                pass

            def do_GET(self):
                outer.hits.append({"path": self.path, "headers": dict(self.headers)})
                if outer.mode == "closed":
                    self.send_response(502)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if outer.mode == "non_magic":
                    body = json.dumps({"ok": True, "some_normal_server": True}).encode("utf-8")
                    self.send_response(200)
                elif outer.mode == "wrong_target":
                    body = json.dumps({"apf_mproxy": True, "target_hash": "000000000000_wrong"}).encode("utf-8")
                    self.send_response(200)
                else:  # magic
                    body = json.dumps({
                        "apf_mproxy": True, "ok": True,
                        "target_hash": _expected_hash(outer.target_dir),
                    }).encode("utf-8")
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass


class RecorderAndHygieneTests(unittest.TestCase):
    def setUp(self):
        import _sandbox as sb_mod
        self.sb = sb_mod.Sandbox("b3-rec-hyg-")
        self.addCleanup(self.sb.close)
        import capture.recorder as recorder
        self.recorder = recorder

    def _write_state(self, target, port, pid=None):
        log_dir = Path(target) / "inventory" / "proxy-logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        state = {
            "schema": "capture-recorder/v2", "status": "running",
            "pid": int(pid or os.getpid()), "port": int(port), "host": "127.0.0.1",
            "listen": f"127.0.0.1:{port}", "target": str(Path(target).resolve()),
            "ca_cert": str(log_dir / "mitm-conf" / "mitmproxy-ca-cert.pem"),
        }
        (log_dir / "recorder.json").write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
        return state

    # 1) recorder.status 对关闭端口/普通 HTTP 假代理/错误 target_hash 判 running=False（stale）
    def test_01_recorder_status_verifies_ping_magic_and_target_hash(self):
        t = self.sb.target("stale-check")
        t.joinpath("scope.json").write_text(json.dumps({
            "schema": "apf-scope/v1", "hosts": ["127.0.0.2:9"], "scheme": "http",
            "allowed_methods": ["GET", "HEAD", "OPTIONS"],
        }), encoding="utf-8")

        # a) 关闭端口（不写 _read_jsonl 计数，flows 计数保持 0）
        closed_port = self._closed_port()
        self._write_state(t, closed_port)
        st_a = self.recorder.status(str(t))
        self.assertFalse(st_a.get("running"), f"recorder.json 端口不可连时 status.running 必须为 False：{st_a.get('running')}")

        # b) 端口活着但返回普通非 magic JSON
        srv_bad = _ProxyStubServer(mode="non_magic", target_dir=t)
        self.addCleanup(srv_bad.close)
        self._write_state(t, srv_bad.port)
        st_b = self.recorder.status(str(t))
        self.assertFalse(st_b.get("running"),
                         f"普通 HTTP 服务返回非 magic 时 status.running 必须为 False（假活代理），实得 True")

        # c) magic 匹配但 target_hash 是别的项目（防 A 项目流量串入 B 项目 mproxy）
        srv_other = _ProxyStubServer(mode="wrong_target", target_dir=t)
        self.addCleanup(srv_other.close)
        self._write_state(t, srv_other.port)
        st_c = self.recorder.status(str(t))
        self.assertFalse(st_c.get("running"), "target_hash 不匹配的 mproxy 必须视为非本项目运行中（running=False）")

        # d) magic + target_hash 全匹配 → running=True 且带 mproxy_verified/verified 标识字段
        srv_ok = _ProxyStubServer(mode="magic", target_dir=t)
        self.addCleanup(srv_ok.close)
        self._write_state(t, srv_ok.port)
        st_d = self.recorder.status(str(t))
        self.assertTrue(st_d.get("running"), f"真 magic + 正确 target_hash 应判 running=True：{st_d}")

        # e) 未运行状态（status=stopped）不应额外 ping（保持零网络开销）
        log_dir = Path(t) / "inventory" / "proxy-logs"
        (log_dir / "recorder.json").write_text(json.dumps({
            "status": "stopped", "pid": os.getpid(), "port": closed_port,
        }), encoding="utf-8")
        before_hits = len(srv_bad.hits)
        self.recorder.status(str(t))
        self.assertEqual(len(srv_bad.hits), before_hits, "stopped 状态不应发起 ping")

    def _closed_port(self):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", 0))
            p = s.getsockname()[1]
        finally:
            s.close()
        return p

    # 2) recorder.start / autostart.ensure 支持 bridge_key 参数且通过 stdin 传递、绝不写值入 recorder.json
    def test_02_bridge_key_stdin_plumbing_and_disk_only_boolean(self):
        sig_start = inspect.signature(self.recorder.start)
        self.assertIn("bridge_key", sig_start.parameters, "recorder.start 须接受 bridge_key 参数（默认空）")
        import capture.autostart as autostart
        sig_ensure = inspect.signature(autostart.ensure)
        self.assertIn("bridge_key", sig_ensure.parameters, "autostart.ensure 须接受 bridge_key 参数")

        # 用假 Popen 拦截真实 spawn，捕获传给子进程 stdin 的字节，验证 bridge_key 走 stdin 且 recorder.json 不含原值
        secret_bk = "bk-must-never-touch-disk-" + os.urandom(8).hex()
        captured = {}
        t = self.sb.target("bridge-stdin")
        t.joinpath("scope.json").write_text(json.dumps({
            "schema": "apf-scope/v1", "hosts": ["127.0.0.1:18999"], "scheme": "http",
        }), encoding="utf-8")
        port = self._closed_port()

        fake_proc = _FakeProcWithStdin()

        real_popen = subprocess.Popen
        orig_status = self.recorder.status
        orig_wait_port = getattr(self.recorder, "_wait_port", None)
        try:
            # 避免真等端口：monkeypatch recorder 内部端口等待函数为 True
            def fake_popen(cmd, **kw):
                captured["cmd"] = list(cmd)
                captured["env"] = dict(kw.get("env") or {})
                captured["proc"] = fake_proc
                return fake_proc

            subprocess.Popen = fake_popen
            self.recorder._wait_port = lambda *a, **k: True
            # 屏蔽 status 初检，返回未运行
            self.recorder.status = lambda target, **kw: {"running": False}
            st = self.recorder.start(str(t), host="127.0.0.1", port=port, bridge_key=secret_bk)
            state_disk = (t / "inventory" / "proxy-logs" / "recorder.json").read_text(encoding="utf-8")
            stdin_bytes = b"".join(fake_proc.stdin.written).decode("utf-8", "replace")
            line = stdin_bytes.strip().splitlines()[0] if stdin_bytes.strip() else "{}"
            js = json.loads(line)
            self.assertEqual(js.get("bridge_key"), secret_bk,
                             f"mitmdump stdin 首行 JSON 必须包含 bridge_key 原值：{line[:120]}")
            self.assertEqual(st.get("has_bridge_key"), True, "返回 state 应含布尔 has_bridge_key=True")
            self.assertIs(st.get("has_bridge_key"), True)
            self.assertNotIn(secret_bk, state_disk, "recorder.json 磁盘文件不得写入 bridge_key 原值！")
            self.assertNotIn(secret_bk, json.dumps(captured["env"]), "bridge_key 不得写入 mitmdump 环境变量！")
            self.assertNotIn(secret_bk, " ".join(captured["cmd"]), "bridge_key 不得写入命令行 argv！")
            self.assertFalse(fake_proc.terminated_flag, "启动成功路径不应 terminate 假进程")
        finally:
            subprocess.Popen = real_popen
            self.recorder.status = orig_status
            if orig_wait_port is not None:
                self.recorder._wait_port = orig_wait_port

    # 3) 跨进程启动文件锁互斥（3 个独立子进程同时争锁，临界区绝不交错）
    def test_03_cross_process_start_lock_mutual_exclusion(self):
        t = self.sb.target("lock-target")
        log_path = self.sb.root / "lock-order.log"
        # 确认 recorder 暴露锁上下文或锁路径常量（测试同时支持锁函数与路径常量约定）
        lock_fn = getattr(self.recorder, "recorder_start_lock", None) or getattr(self.recorder, "_start_lock", None)
        self.assertTrue(callable(lock_fn) or hasattr(self.recorder, "_recorder_start_lock"),
                        "recorder.py 须提供跨进程启动锁上下文管理器（.recorder-start.lock）")
        cm_name = "recorder_start_lock" if hasattr(self.recorder, "recorder_start_lock") else (
            "_start_lock" if hasattr(self.recorder, "_start_lock") else "_recorder_start_lock")

        worker_code = (
            "import sys, time\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from capture import recorder as R\n"
            f"fn = getattr(R, {cm_name!r})\n"
            f"logp = Path({str(log_path)!r})\n"
            f"with fn({str(t)!r}, timeout=15.0):\n"
            "    with open(logp, 'a', encoding='utf-8') as f: f.write('ENTER\\n'); f.flush()\n"
            "    time.sleep(0.25)\n"
            "    with open(logp, 'a', encoding='utf-8') as f: f.write('EXIT\\n'); f.flush()\n"
        )
        env = self.sb.env(extra={"PYTHONDONTWRITEBYTECODE": "1"})
        procs = [subprocess.Popen([sys.executable, "-B", "-c", worker_code], env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for _ in range(3)]
        self.addCleanup(lambda: [p.kill() for p in procs if p.poll() is None])
        for p in procs:
            out, err = p.communicate(timeout=25)
            self.assertEqual(p.returncode, 0, f"锁子进程异常退出：{out}\n{err}")
        lines = log_path.read_text(encoding="utf-8").split()
        self.assertEqual(lines, ["ENTER", "EXIT", "ENTER", "EXIT", "ENTER", "EXIT"],
                         f"跨进程锁临界区发生交错：{lines}")

    # 4) _write_json 与 proxy_hooks 写 JSON / env 原子写（并发写同路径不出现半截/坏 JSON，也不留固定 .tmp 碰撞）
    def test_04_atomic_json_and_env_writes(self):
        out_dir = self.sb.root / "atomic"
        out_dir.mkdir(parents=True, exist_ok=True)
        target_json = out_dir / "state.json"
        errors = []

        def worker(n):
            try:
                for i in range(25):
                    self.recorder._write_json(target_json, {"writer": n, "seq": i, "pad": "x" * 512})
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=15)
        self.assertEqual(errors, [], f"并发 _write_json 抛异常（固定 .tmp 竞争）：{errors[:3]}")
        final_obj = json.loads(target_json.read_text(encoding="utf-8"))
        self.assertIn("writer", final_obj)
        self.assertFalse((out_dir / "state.json.tmp").exists(), "不得遗留固定文件名 .tmp")

        # proxy_hooks._write_json 并发测试
        import capture.proxy_hooks as ph
        target_j2 = out_dir / "hooks.json"
        errs2 = []

        def worker2(n):
            try:
                for i in range(25):
                    ph._write_json(target_j2, {"w": n, "i": i, "v": "y" * 300})
            except Exception as e:
                errs2.append(e)

        ts = [threading.Thread(target=worker2, args=(n,)) for n in range(6)]
        for th in ts:
            th.start()
        for th in ts:
            th.join(timeout=15)
        self.assertEqual(errs2, [], f"proxy_hooks._write_json 并发写异常：{errs2[:3]}")
        self.assertIsInstance(json.loads(target_j2.read_text(encoding="utf-8")), dict)

        # 源码层面：proxy_hooks.write_env_files 不得直接 write_text 非原子覆盖（须 os.replace / NamedTemporaryFile）
        src = inspect.getsource(ph.write_env_files)
        self.assertTrue("os.replace" in src or "_atomic_write" in src or "write_atomic" in src or "tempfile" in src,
                        "proxy_hooks.write_env_files 必须采用原子写（os.replace/tempfile）")

    # 5) 敏感头脱敏：票据、bridge_key、fencing 全部 <redacted>
    def test_05_sensitive_headers_cover_ticket_bridge_fencing(self):
        from capture import store
        out = store.sanitize_headers({
            "X-APF-Session-Ticket": "bt_super_secret_ticket_value",
            "X-APF-Bridge-Key": "super_secret_bridge_key_value",
            "X-APF-Fencing": "super_secret_fencing_value",
            "X-Custom-Normal": "visible-ok",
        })
        self.assertEqual(out.get("X-APF-Session-Ticket"), "<redacted>")
        self.assertEqual(out.get("X-APF-Bridge-Key"), "<redacted>")
        self.assertEqual(out.get("X-APF-Fencing"), "<redacted>")
        self.assertEqual(out.get("X-Custom-Normal"), "visible-ok")
        self.assertTrue({"x-apf-session-ticket", "x-apf-bridge-key", "x-apf-fencing"}.issubset(set(store.SENSITIVE_HEADERS)))

    # 6) runtime_http 证据保留：keep=2000 / 14天、成对删、节流、绝不碰其他模块文件
    def test_06_runtime_http_evidence_retention_policy(self):
        import runtime_http
        prune = getattr(runtime_http, "_prune_runtime_http_evidence", None)
        self.assertTrue(callable(prune), "runtime_http 须提供 _prune_runtime_http_evidence 清理函数")

        ev_dir = self.sb.root / "evidence" / "action"
        ev_dir.mkdir(parents=True, exist_ok=True)
        now = time.time()
        # 造 12 组 runtime_http 证据（文件名时间戳与 mtime 都距 now 约 1 小时内，按时间递增前缀）
        tokens = []
        for i in range(12):
            epoch_i = now - 3600 + i * 60
            ts_prefix = time.strftime("%Y%m%d-%H%M%S", time.localtime(epoch_i))
            tok = f"{ts_prefix}-" + f"{0xabcdef0000 + i:010x}"
            tokens.append(tok)
            (ev_dir / f"{tok}.resp").write_bytes(b"resp-body")
            (ev_dir / f"{tok}.json").write_text(json.dumps({"kind": "runtime_http", "ts": now - 3600 + i}),
                                               encoding="utf-8")
        # 其他模块写入的文件与同目录非 runtime_http 文件：绝不能被碰
        other_files = ["manual-evidence.json", "keep-me.resp", "notes.txt"]
        for name in other_files:
            (ev_dir / name).write_text("important other evidence", encoding="utf-8")
        # 同命名格式但 kind 非 runtime_http 的文件：绝不删（校验内容 kind 后跳过）
        alien_tok = "20260101-999999-deadbeef00"
        (ev_dir / f"{alien_tok}.json").write_text(json.dumps({"kind": "vuln_verify"}), encoding="utf-8")
        (ev_dir / f"{alien_tok}.resp").write_text("alien", encoding="utf-8")

        # 按最新保留 keep=5 组（删最旧 7 组）
        prune(ev_dir, keep=5, max_age_seconds=14 * 86400, force=True, now=now)
        remain = sorted(p.name for p in ev_dir.iterdir())
        for tok in tokens[:7]:
            self.assertNotIn(f"{tok}.json", remain, f"超出 keep 的最旧 json 未删：{tok}")
            self.assertNotIn(f"{tok}.resp", remain, f"超出 keep 的最旧 resp 未成对删除：{tok}")
        for tok in tokens[7:]:
            self.assertIn(f"{tok}.json", remain)
            self.assertIn(f"{tok}.resp", remain)
        # 重新生成带最近时间戳的 alien_tok（15 天前的文件名时间戳也会触发超期，此处 alien 用近期前缀隔离验证 kind 保护）
        alien_now_tok = time.strftime("%Y%m%d-%H%M%S", time.localtime(now - 120)) + "-1234567890"
        (ev_dir / f"{alien_now_tok}.json").write_text(json.dumps({"kind": "vuln_verify"}), encoding="utf-8")
        (ev_dir / f"{alien_now_tok}.resp").write_text("alien2", encoding="utf-8")
        prune(ev_dir, keep=2000, max_age_seconds=14 * 86400, force=True, now=now)
        remain_a = [p.name for p in ev_dir.iterdir()]
        self.assertIn(f"{alien_now_tok}.json", remain_a, "近期 kind 非 runtime_http 的文件绝不可删")
        self.assertIn(f"{alien_now_tok}.resp", remain_a)

        # 14 天超期清理：把 tokens[7] 的文件名时间戳与 mtime 都设到 15 天前，force 后应成对删除且不影响最新组
        old_ts = now - 15 * 86400
        old_ts_prefix = time.strftime("%Y%m%d-%H%M%S", time.localtime(old_ts))
        old_tok = f"{old_ts_prefix}-" + f"{0xbcdef00000:010x}"
        (ev_dir / f"{old_tok}.json").write_text(json.dumps({"kind": "runtime_http"}), encoding="utf-8")
        (ev_dir / f"{old_tok}.resp").write_text("old-resp", encoding="utf-8")
        os.utime(ev_dir / f"{old_tok}.json", (old_ts, old_ts))
        os.utime(ev_dir / f"{old_tok}.resp", (old_ts, old_ts))
        prune(ev_dir, keep=2000, max_age_seconds=14 * 86400, force=True, now=now)
        remain2 = [p.name for p in ev_dir.iterdir()]
        self.assertNotIn(f"{old_tok}.json", remain2, "超过 14 天的 runtime_http 证据未清理")
        self.assertNotIn(f"{old_tok}.resp", remain2, "超过 14 天的 .resp 未成对清理")
        self.assertIn(f"{tokens[-1]}.json", remain2, "最新证据不得被误删")
        self.assertIn(f"{alien_now_tok}.json", remain2)

        # 节流验证：do_request 源码里调用节流包装（每 50 次写或 >60s 间隔才扫目录）
        src = inspect.getsource(runtime_http.do_request)
        self.assertTrue("prune" in src.lower(), "do_request 写完证据后须调用证据保留清理（带节流）")
        if hasattr(runtime_http, "_maybe_prune_runtime_http_evidence"):
            # 直接调用节流包装两次，第二次在 60s 内应跳过目录扫描
            scans = []
            real_scandir = os.scandir

            def counting_scandir(*a, **kw):
                scans.append(1)
                return real_scandir(*a, **kw)

            os.scandir = counting_scandir
            try:
                if hasattr(runtime_http, "_LAST_PRUNE_MONO"):
                    runtime_http._LAST_PRUNE_MONO = 0.0
                runtime_http._maybe_prune_runtime_http_evidence(ev_dir)
                n1 = len(scans)
                runtime_http._maybe_prune_runtime_http_evidence(ev_dir)
                n2 = len(scans)
                self.assertEqual(n2, n1, "60s 节流窗口内的第二次调用不应再次扫描目录")
            finally:
                os.scandir = real_scandir

    # 7) .curlrc 卫生：proxy_hooks 写项目内 inventory/proxy-logs/curlrc，不在 HOME 或 target 根写 .curlrc/_curlrc
    def test_07_no_home_or_target_root_curlrc_writes(self):
        import capture.proxy_hooks as ph
        t = self.sb.target("curlrc-target")
        home = self.sb.home
        env_patch = self.sb.env(target=t, extra={"CURL_HOME": str(home)})
        code = (
            "import os, sys, json\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from capture import proxy_hooks as ph\n"
            f"t = {str(t)!r}\n"
            f"state = {{'target': t, 'port': 18080, 'host': '127.0.0.1', 'ca_cert': ''}}\n"
            "out = ph.install_curl(state, root=t)\n"
            "print(json.dumps(out))\n"
        )
        r = subprocess.run([sys.executable, "-B", "-c", code], env=env_patch,
                           capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(r.returncode, 0, f"install_curl 子进程失败：{r.stdout}\n{r.stderr}")
        # 全盘检查临时 HOME 与 target 根目录无 .curlrc/_curlrc
        for root_dir in (home, t):
            for dirpath, dirnames, filenames in os.walk(root_dir):
                for fn in filenames:
                    self.assertNotIn(fn.lower(), (".curlrc", "_curlrc"),
                                     f"在 HOME/target 内发现了 curl 配置文件残留：{Path(dirpath) / fn}")
        proj_curlrc = t / "inventory" / "proxy-logs" / "curlrc"
        self.assertTrue(proj_curlrc.is_file(), "项目专属 curlrc 应位于 inventory/proxy-logs/curlrc")

        # write_env_files 调用后也绝不在 HOME 或 target 根写 .curlrc / _curlrc
        r2 = subprocess.run(
            [sys.executable, "-B", "-c",
             "import sys; sys.path.insert(0, " + repr(str(ROOT)) + "); "
             "from capture import proxy_hooks as ph; "
             f"ph.write_env_files({str(t)!r}, {{'target': {str(t)!r}, 'port': 18080, 'host': '127.0.0.1', 'ca_cert': ''}})"],
            env=env_patch, capture_output=True, text=True, encoding="utf-8", timeout=30,
        )
        self.assertEqual(r2.returncode, 0, f"write_env_files 执行失败：{r2.stderr}")
        for root_dir in (home, t):
            for dirpath, dirnames, filenames in os.walk(root_dir):
                for fn in filenames:
                    self.assertNotIn(fn.lower(), (".curlrc", "_curlrc"),
                                     f"write_env_files 后发现了 curl 配置文件残留：{Path(dirpath) / fn}")

    def test_08_3_7_sitecustomize_uses_shared_http_lease(self):
        # 验证 sitecustomize 模板委托 http_lease.lease_headers 而不是维护第二套租约解析逻辑
        sys.path.insert(0, str(ROOT / "skills" / "_shared"))
        try:
            import http_lease
        finally:
            if str(ROOT / "skills" / "_shared") in sys.path:
                sys.path.remove(str(ROOT / "skills" / "_shared"))
        self.assertTrue(hasattr(http_lease, "lease_headers"))

        # 实际运行一个隔离 Python 子进程加载 PORTABLE_SITECUSTOMIZE 生成的 sitecustomize.py，测试头合并行为与 http_lease 一致
        env_in = {
            "APF_LEASE_HEADERS_JSON": json.dumps({"X-APF-Intent": "i-json", "X-APF-Fencing": "f-json"}),
            "APF_INTENT": "i-single-env-wrong",
            "APF_INTENT_ID": "i-single-env-wrong",
            "APF_FENCING": "f-single-env-wrong",
        }
        tmp_sc = self.sb.root / "sc-site"
        tmp_sc.mkdir(parents=True, exist_ok=True)
        r_gen = subprocess.run(
            ["node", "--input-type=module", "-e",
             "import { PORTABLE_SITECUSTOMIZE } from './portable_runtime.js'; process.stdout.write(PORTABLE_SITECUSTOMIZE);"],
            cwd=str(ROOT), env=self.sb.env(), capture_output=True, text=True, encoding="utf-8", timeout=30,
        )
        self.assertEqual(r_gen.returncode, 0, f"读取 PORTABLE_SITECUSTOMIZE 失败：{r_gen.stderr}")
        self.assertIn("http_lease", r_gen.stdout,
                      "PORTABLE_SITECUSTOMIZE 必须复用 skills/_shared/http_lease.py（消除三处租约解析漂移）")
        (tmp_sc / "sitecustomize.py").write_text(r_gen.stdout, encoding="utf-8")

        env_child = self.sb.env(extra={
            "PYTHONPATH": f"{tmp_sc}{os.pathsep}{ROOT / 'skills' / '_shared'}",
            "APF_HTTP_LEASE_DIR": str(ROOT / "skills" / "_shared"),
            **env_in,
        })
        probe = (
            "import json, os, sys, urllib.request\n"
            "r = urllib.request.Request('http://example.invalid/x', headers={"
            "  'x-apf-intent': 'caller-evil', 'X-APF-Fencing': 'caller-f-evil',"
            "  'Proxy-Authorization': 'Basic evil', 'X-APF-No-Ledger': '1', 'X-Normal': 'keep'})"
            "\n"
            "hs = {str(k): str(v) for k, v in r.header_items()}\n"
            "print('RESULT_JSON=' + json.dumps(hs, ensure_ascii=False))\n"
        )
        rc = subprocess.run([sys.executable, "-B", "-c", probe], env=env_child,
                            capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(rc.returncode, 0, f"sitecustomize 子进程异常：{rc.stdout}\n{rc.stderr}")
        line = next((l for l in rc.stdout.splitlines() if l.startswith("RESULT_JSON=")), None)
        self.assertIsNotNone(line, f"未获取合并结果：{rc.stdout}")
        merged = json.loads(line.split("=", 1)[1])
        low = {k.lower(): v for k, v in merged.items()}
        self.assertEqual(low.get("x-apf-intent"), "i-json")
        self.assertEqual(low.get("x-apf-fencing"), "f-json")
        self.assertNotIn("proxy-authorization", low)
        self.assertNotIn("x-apf-no-ledger", low)
        self.assertEqual(low.get("x-normal"), "keep")
        # 无重复小写 x-apf-intent 键残留（大小写不敏感键唯一）
        keys_low = [k.lower() for k in merged]
        self.assertEqual(len(keys_low), len(set(keys_low)), f"存在大小写重复头键：{merged}")


class _FakeStdin:
    def __init__(self):
        self.written = []
        self.closed_flag = False

    def write(self, b):
        self.written.append(bytes(b) if isinstance(b, (bytes, bytearray)) else str(b).encode())
        return len(b)

    def flush(self):
        pass

    def close(self):
        self.closed_flag = True


class _FakeProc:
    def __init__(self):
        self.pid = 999999
        self.stdin = _FakeStdin()
        self.terminated_flag = False

    def poll(self):
        return None

    def terminate(self):
        self.terminated_flag = True


def _FakeProcWithStdin():
    return _FakeProc()


if __name__ == "__main__":
    unittest.main()
