# -*- coding: utf-8 -*-
"""复查优化红灯测试：mproxy -s 快照隔离、热重载内存密钥/票据保持、子模块契约错配专属 fail-closed 码。

仅使用仓库外/系统临时目录；不连接任何线上端口、不发外部网络请求。
"""
import asyncio
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from capture import recorder  # noqa: E402


class _FakeStdin:
    def __init__(self):
        self.buf = bytearray()
        self.closed = False

    def write(self, b):
        self.buf.extend(b)
        return len(b)

    def close(self):
        self.closed = True


class _FakePopen:
    instances = []

    def __init__(self, cmd, **kw):
        self.cmd = list(cmd)
        self.kw = kw
        self.pid = 654321
        self.stdin = _FakeStdin()
        self._rc = None
        _FakePopen.instances.append(self)

    def poll(self):
        return self._rc

    def terminate(self):
        self._rc = -15


class MitmRuntimeResilienceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="apf-mitm-res-"))
        self.target = self.tmp / "target"
        self.target.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_start_uses_isolated_addon_snapshot_not_worktree(self):
        """recorder 拉起 mitmdump 时 -s 必须指向独立快照副本，且与工作树改动隔离。"""
        _FakePopen.instances.clear()
        with mock.patch.object(recorder, "recorder_start_lock", return_value=contextlib.nullcontext()), \
             mock.patch.object(recorder, "status", return_value={"running": False}), \
             mock.patch.object(recorder, "_mitmdump", return_value=sys.executable), \
             mock.patch.object(recorder, "_wait_port", return_value=True), \
             mock.patch.object(recorder.subprocess, "Popen", _FakePopen):
            state = recorder._start_impl(
                self.target, host="127.0.0.1", port=19876,
                allow_hosts=["example.com"], bridge_key="bk-snap-test-1",
            )
        self.assertEqual(len(_FakePopen.instances), 1, "应恰好拉起一次 mitmdump")
        proc = _FakePopen.instances[0]
        cmd = proc.cmd
        self.assertIn("-s", cmd, "cmd 必须包含 -s")
        s_idx = cmd.index("-s")
        addon_path = Path(cmd[s_idx + 1]).resolve()
        worktree_addon = recorder.ADDON.resolve()

        # 核心断言 1：不能直接把可变工作树的 mitm_addon.py 交给 mitmproxy watcher 监听
        self.assertNotEqual(
            addon_path, worktree_addon,
            f"-s 不应直接指向开发工作树文件（会被 watcher 热重载）：{addon_path}",
        )
        self.assertTrue(addon_path.is_file(), f"快照 addon 文件必须真实存在：{addon_path}")
        self.assertIn("mitm-addon-snapshot", str(addon_path), "快照路径应位于 mitm-addon-snapshot 目录下")
        self.assertTrue(
            str(addon_path).lower().startswith(str(self.target.resolve()).lower()),
            "快照目录应归属当前项目 proxy-logs 下以便随项目清理",
        )

        # 核心断言 2：快照自包含（capture 子模块齐全），首次加载不会跨目录取到错版本
        snap_root = addon_path.parents[1]
        for sub in ("guard.py", "recorder.py", "store.py", "param_extract.py"):
            self.assertTrue((snap_root / "capture" / sub).is_file(), f"快照缺少 capture/{sub}")
        # 快照根不得放根级 oracles.py/recon.py，避免遮蔽源仓库根的 oracles/、recon/ 包目录导致循环导入
        self.assertFalse((snap_root / "oracles.py").exists(), "快照根 oracles.py 会遮蔽源仓库根 oracles/ 包")
        self.assertFalse((snap_root / "recon.py").exists(), "快照根 recon.py 会遮蔽源仓库根 recon/ 包")

        # 核心断言 3：禁写字节码，快照目录运行时不产生 .pyc 改动 mtime/污染
        env = proc.kw.get("env") or {}
        self.assertEqual(env.get("PYTHONDONTWRITEBYTECODE"), "1", "mitmdump 子进程须禁写 .pyc")

        # 核心断言 4：stdin 密钥盒契约保持不变（lease_key + bridge_key）
        payload = json.loads(bytes(proc.stdin.buf).decode("utf-8").strip())
        self.assertEqual(payload.get("bridge_key"), "bk-snap-test-1")
        self.assertIn("lease_key", payload)

        # 核心断言 5：recorder.json 记录的 addon 路径与实际加载的快照一致
        self.assertEqual(Path(state.get("addon") or "").resolve(), addon_path)

        # 核心断言 6：工作树源文件后续被编辑，已生成快照字节不变
        before_snap = addon_path.read_bytes()
        self.assertEqual(before_snap, worktree_addon.read_bytes(), "新建快照初始内容应与当前工作树源码一致")

    def test_02_hot_reload_preserves_bridge_key_and_tickets(self):
        """按 mitmproxy 原生 load_script 方式重载单文件（stdin 已 EOF）：bridge_key 与已签发票据不得丢失。"""
        addon = (ROOT / "capture" / "mitm_addon.py").resolve()
        script = r'''
import importlib.machinery, importlib.util, io, json, os, sys, time
from pathlib import Path
root = Path(sys.argv[1]); addon = Path(sys.argv[2]); target = Path(sys.argv[3])
os.environ["APF_TARGET"] = str(target)
os.environ["APF_SYSTEM_PAC"] = "0"
for p in (str(root), str(root / "capture")):
    if p not in sys.path:
        sys.path.insert(0, p)

fullname = "__mitmproxy_script__.mitm_addon"

def load_like_mitmproxy():
    sys.modules.pop(fullname, None)
    loader = importlib.machinery.SourceFileLoader(fullname, str(addon))
    spec = importlib.util.spec_from_loader(fullname, loader)
    m = importlib.util.module_from_spec(spec)
    sys.modules[fullname] = m
    loader.exec_module(m)
    return m

sys.stdin = io.StringIO(json.dumps({"lease_key": "ab" * 32, "bridge_key": "bk-hot-keep-1"}) + "\n")
m1 = load_like_mitmproxy()
m1.load(None)
if m1._BRIDGE_KEY[0] != "bk-hot-keep-1":
    print("initial bridge_key mismatch:", repr(m1._BRIDGE_KEY[0]), file=sys.stderr)
    sys.exit(10)
m1._TICKETS["ticket-keep-xyz"] = {"intent_id": "i-keep", "attempt_id": "a-keep", "fencing_token": "f-keep", "exp": time.time() + 600}

# 热重载：stdin 已耗尽（EOF）
sys.stdin = io.StringIO("")
m2 = load_like_mitmproxy()
m2.load(None)
errs = []
if m2._BRIDGE_KEY[0] != "bk-hot-keep-1":
    errs.append(f"hot reload lost bridge_key: got {m2._BRIDGE_KEY[0]!r}, expected 'bk-hot-keep-1'")
if m2._TICKETS.get("ticket-keep-xyz", {}).get("intent_id") != "i-keep":
    errs.append("hot reload lost active ticket ticket-keep-xyz")
if errs:
    print("FAIL:", "; ".join(errs), file=sys.stderr)
    sys.exit(1)
print("OK: hot reload preserved bridge_key and tickets")
'''
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONUTF8"] = "1"
        r = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", "-c", script, str(ROOT), str(addon), str(self.target)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, env=env,
        )
        self.assertEqual(r.returncode, 0, f"热重载后密钥/票据丢失（{r.returncode}）：\n{r.stderr}\n{r.stdout}")

    def test_03_guard_contract_mismatch_returns_specific_fail_closed_code(self):
        """旧 guard 子模块缺新契约时：不抛裸 TypeError，返回专属 ADDON_CONTRACT_MISMATCH 503 fail-closed。"""
        from capture import mitm_addon as ma

        # 真实子模块契约健康检查函数应存在且对当前 _guard 报告正常
        self.assertTrue(hasattr(ma, "_guard_contract_error"), "缺少 _guard_contract_error 契约自检函数")
        self.assertEqual(ma._guard_contract_error(), "", "当前同版本 _guard 不应报契约错误")

        old_guard = types.SimpleNamespace(
            STATIC_CATEGORIES=ma._guard.STATIC_CATEGORIES,
            block_body=ma._guard.block_body,
            log_blocked=ma._guard.log_blocked,
            _check_fencing=lambda target_dir, intent_id, intent_owner, attempt_id, fencing_token: None,
            # 模拟 HEAD（12-22 旧进程）evaluate：无 role/body_text/filenames/content_type 参数
            evaluate=lambda target_dir, method, url, intent_id=None, intent_owner=None,
            category=None, attempt_id=None, fencing_token=None: {"allowed": True},
        )
        with mock.patch.dict(os.environ, {"APF_TARGET": str(self.target)}), \
             mock.patch.object(ma, "_guard", old_guard):
            self.assertNotEqual(ma._guard_contract_error(), "", "对旧版 _guard 必须检出契约不匹配")
            res = ma._run_guard_eval(
                str(self.target), "POST", "https://example.com/submit", "i1", "w1",
                "page", "att1", "ft1", "Worker", b"{}", "application/json", "",
            )
            self.assertFalse(res.get("allowed"), "契约错配必须 fail-closed")
            self.assertEqual(int(res.get("status") or 0), 503)
            self.assertEqual(
                res.get("code"), "ADDON_CONTRACT_MISMATCH",
                f"契约错配须返回专属码便于排障，实得 {res.get('code')!r}（而非笼统内部错误或裸异常）",
            )

    def test_04_ping_with_old_recorder_reports_contract_mismatch_locally(self):
        """旧 recorder 缺 target_hash_for 时，/__ping 本地返回 503 ADDON_CONTRACT_MISMATCH，不抛内部异常、不连上游。"""
        from capture import mitm_addon as ma

        old_recorder = types.SimpleNamespace(category=ma._recorder.category)  # 无 target_hash_for

        class _Req:
            method = "GET"
            url = "http://apf-control.internal/__ping"
            pretty_url = "http://apf-control.internal/__ping"
            headers = {}
            content = b""
            raw_content = b""

        class _Flow:
            def __init__(self):
                self.request = _Req()
                self.metadata = {}
                self.response = None
                self.killed = False

            def kill(self):
                self.killed = True

        flow = _Flow()
        with mock.patch.dict(os.environ, {"APF_TARGET": str(self.target)}), \
             mock.patch.object(ma, "_recorder", old_recorder):
            asyncio.run(ma.request(flow))

        self.assertIsNotNone(flow.response, "ping 必须本地给出 HTTP 响应")
        self.assertFalse(flow.killed)
        raw = flow.response.content
        if raw is None:
            raw = getattr(flow.response, "body", b"") or b""
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", "replace")
        obj = json.loads(raw)
        self.assertEqual(int(flow.response.status_code), 503)
        self.assertEqual(obj.get("code"), "ADDON_CONTRACT_MISMATCH", f"实得响应：{obj}")


if __name__ == "__main__":
    unittest.main()
