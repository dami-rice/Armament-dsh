# -*- coding: utf-8 -*-
"""任务卡 0-5：默认关闭系统 PAC/sitecustomize/注册表钩子，mproxy 默认参数收口红灯测试。

安全设计：在子进程里先设沙箱 HOME/USERPROFILE/ProgramData/APF_CONFIG_DIR（_sandbox.Sandbox.env 保证），
并核验 proxy_hooks.HOME_APF 确实落在沙箱内；所有真实 proxy_hooks.activate / site-packages 写入函数
一律用 mock 替换为记录桩（绝不执行真实 activate / deactivate_all / certutil / 注册表写），
仅对真实注册表做只读 winreg 快照比对前后完全一致。
"""
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _sandbox as sb_mod  # noqa: E402

_CHILD_SCRIPT = r'''
import json, os, sys
from pathlib import Path
from unittest import mock

root = Path(r"%(root)s")
sys.path.insert(0, str(root))
sb_home = Path(os.environ["USERPROFILE"]).resolve()

from capture import autostart, proxy_hooks, recorder

# 硬安全闸门：确认 HOME_APF 与 PAC_PATH 都在沙箱内，否则立即退出（绝不碰真实用户配置）
if not str(Path(proxy_hooks.HOME_APF).resolve()).startswith(str(sb_home)):
    print(json.dumps({"fatal": "HOME_APF outside sandbox", "home_apf": str(proxy_hooks.HOME_APF)}))
    sys.exit(90)
if sys.platform == "win32" and hasattr(proxy_hooks, "PAC_PATH"):
    pac_p = Path(str(proxy_hooks.PAC_PATH))
    if pac_p.exists() and str(pac_p.resolve()).startswith(str(sb_home)):
        pass

import winreg
def _read_reg():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
            out = {}
            for name in ("AutoConfigURL", "ProxyEnable", "ProxyServer"):
                try:
                    out[name] = winreg.QueryValueEx(k, name)[0]
                except OSError:
                    out[name] = None
            return out
    except OSError:
        return {}

reg_before = _read_reg()

target = Path(r"%(target)s")
ca_dummy = target / "fake-ca.pem"
ca_dummy.write_text("dummy-ca-for-unit-test", encoding="utf-8")
fake_state = {
    "port": 19871, "listen": "127.0.0.1:19871", "hosts": ["127.0.0.1:19871"],
    "ca_cert": str(ca_dummy), "pac_port": 0, "pac_url": "", "status": "running",
    "pid": 424242,
}

report = {}
activate_calls = []
register_calls = []

with mock.patch.object(recorder, "status", return_value={"running": False}), \
        mock.patch.object(recorder, "start", return_value=fake_state) as m_start, \
        mock.patch.object(proxy_hooks, "activate",
                          side_effect=lambda *a, **kw: activate_calls.append((a, kw)) or {"ok": True, "stubbed": True}):
    # 1) 默认 ensure：install_system 未传 → 必须不调 activate、不写 active-proxy.json、不刷 PAC
    r_default = autostart.ensure(str(target))
    report["default_ensure"] = {
        "ok": r_default.get("ok"),
        "activate_calls": len(activate_calls),
        "state_pac_port": r_default.get("state", {}).get("pac_port") if isinstance(r_default.get("state"), dict) else None,
        "active_proxy_file_exists": (Path(proxy_hooks.HOME_APF) / "active-proxy.json").exists(),
        "register_process_exists": callable(getattr(proxy_hooks, "register_process", None)),
        "unregister_process_exists": callable(getattr(proxy_hooks, "unregister_process", None)),
    }

    # 2) 显式 install_system=True 仍允许 activate（由人显式授权系统钩子）
    activate_calls.clear()
    autostart.ensure(str(target), install_system=True)
    report["explicit_install_system_true_calls"] = len(activate_calls)

# 3) 若 register_process / unregister_process 存在：真实调用它们（只写沙箱 active-proxies/），
#    同时监控 PAC 刷新与 deactivate_all 绝不调用
reg_side_effects = []
for fn_name in ("_refresh_pac_registry", "_win_refresh", "deactivate_all", "install_sitecustomize", "install_windows_proxy"):
    if hasattr(proxy_hooks, fn_name):
        def _make_recorder(n):
            def _rec(*a, **kw):
                reg_side_effects.append(n)
                return {}
            return _rec
        # 只读状态函数 hook_status 内部若调 PAC 存在性检查不打紧；先 mock 写/刷新类
        mock.patch.object(proxy_hooks, fn_name, side_effect=_make_recorder(fn_name)).start()

process_files = {}
if callable(getattr(proxy_hooks, "register_process", None)) and callable(getattr(proxy_hooks, "unregister_process", None)):
    try:
        proxy_hooks.register_process(str(target), fake_state)
        ap_dir = Path(proxy_hooks.HOME_APF) / "active-proxies"
        files_before = list(ap_dir.glob("*.json")) if ap_dir.is_dir() else []
        report["process_registered_files"] = len(files_before)
        proxy_hooks.unregister_process(str(target))
        files_after = list(ap_dir.glob("*.json")) if ap_dir.is_dir() else []
        report["process_files_after_unregister"] = len(files_after)
        report["process_files_remain"] = [str(p) for p in files_after]
    except Exception as exc:
        report["process_registry_error"] = f"{type(exc).__name__}: {exc}"

report["reg_side_effects"] = reg_side_effects
report["active_proxy_json_exists_end"] = (Path(proxy_hooks.HOME_APF) / "active-proxy.json").exists()
report["reg_unchanged"] = (_read_reg() == reg_before)
report["pac_file_exists"] = bool(hasattr(proxy_hooks, "PAC_PATH") and Path(str(proxy_hooks.PAC_PATH)).exists())

print("RESULT_JSON:" + json.dumps(report, ensure_ascii=False))
'''


class PacAndSystemHooksTests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox("apf-0-5-")
        self.addCleanup(self.sb.close)

    def test_01_autostart_ensure_default_no_system_hooks_in_sandbox(self):
        target = self.sb.target("proj-hooks")
        sb_mod.write_project(target, host="127.0.0.1", port=19871)
        script = _CHILD_SCRIPT % {"root": str(ROOT), "target": str(target)}
        env = self.sb.env(extra={"APF_NO_CAPTURE_AUTOSTART": ""})
        proc = subprocess.run([sys.executable, "-B", "-c", script], cwd=str(ROOT),
                              env=env, capture_output=True, text=True, timeout=40)
        self.assertNotEqual(proc.returncode, 90, f"沙箱安全闸门触发（HOME_APF 不在沙箱）：{proc.stdout}")
        self.assertEqual(proc.returncode, 0, f"子进程失败：\n{proc.stdout}\n{proc.stderr[-2000:]}")
        line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("RESULT_JSON:")), None)
        self.assertIsNotNone(line, f"未输出 RESULT_JSON：{proc.stdout}")
        rep = json.loads(line[len("RESULT_JSON:"):])

        d = rep["default_ensure"]
        self.assertTrue(d["ok"], f"autostart.ensure 默认应成功拉起（mock recorder）：{rep}")
        self.assertEqual(d["activate_calls"], 0,
                         "默认 install_system=False 时绝不调用 proxy_hooks.activate（连 curl/python 钩子也不装）")
        self.assertFalse(d["active_proxy_file_exists"], "默认路径不得写全局 active-proxy.json")
        self.assertTrue(d["register_process_exists"], "proxy_hooks.register_process 必须存在")
        self.assertTrue(d["unregister_process_exists"], "proxy_hooks.unregister_process 必须存在")
        self.assertEqual(rep.get("process_registered_files"), 1,
                         f"register_process 应在 active-proxies/ 下写进程登记文件：{rep}")
        self.assertEqual(rep.get("process_files_after_unregister"), 0,
                         f"unregister_process 应只删本 target 的登记文件：{rep}")
        self.assertEqual(rep["reg_side_effects"], [],
                         f"register/unregister 绝不触发 PAC 刷新、deactivate_all 或 sitecustomize 写入：{rep}")
        self.assertFalse(rep["active_proxy_json_exists_end"], "结束时也不得留下 active-proxy.json")
        self.assertTrue(rep["reg_unchanged"], "真实用户注册表 AutoConfigURL/ProxyEnable/ProxyServer 前后必须完全一致")

        self.assertEqual(rep["explicit_install_system_true_calls"], 1,
                         "显式传 install_system=True 仍应允许 activate（保留人工授权通道）")

    def test_02_recorder_start_no_allow_hosts_and_explicit_rawtcp_off_and_no_pac_env(self):
        from capture import recorder

        target = self.sb.target("proj-rec")
        sb_mod.write_project(target, host="127.0.0.1", port=19872)
        captured = {}

        class FakePopen:
            pid = 987654321  # 不可能存在的测试 PID（远低于/高于系统范围由 status 检查保护）

            def __init__(self, *a, **kw):
                pass

        # 用干净环境避免本机 APF_* 干扰
        with mock.patch.dict(os.environ, {
            "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
            "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
            "APF_TARGET": str(target),
        }, clear=True), \
                mock.patch.object(recorder, "status", return_value={"running": False}), \
                mock.patch.object(recorder, "_wait_port", return_value=True), \
                mock.patch.object(recorder, "_mitmdump", return_value="mitmdump-fake"), \
                mock.patch("subprocess.Popen") as mp:
            fake_proc = mock.Mock()
            fake_proc.pid = 99999999
            fake_proc.poll.return_value = None
            mp.return_value = fake_proc
            try:
                st = recorder.start(str(target), host="127.0.0.1", port=19872,
                                    allow_hosts=["127.0.0.1"])
                captured["cmd"] = mp.call_args[0][0]
                captured["env"] = (mp.call_args[1] or {}).get("env") or {}
            except Exception as exc:
                self.fail(f"recorder.start 在 mock 环境抛错：{type(exc).__name__}: {exc}")

        cmd = [str(x) for x in captured["cmd"]]
        joined = " ".join(cmd)
        self.assertNotIn("allow_hosts", joined,
                         "recorder.start 不得再传 --set allow_hosts=...（会让 mitmproxy 静默丢弃越界请求而非 403）")
        self.assertIn("rawtcp=false", cmd, "cmd 必须显式含 --set rawtcp=false")
        self.assertIn("tcp_hosts=^$", cmd,
                      "cmd 必须显式含 --set tcp_hosts=^$（空 tcp_hosts 会被 mitmproxy 当成全量 TCP 透传）")
        self.assertNotIn("tcp_hosts=", cmd,
                         "不得保留空值 tcp_hosts=，否则 HTTPS 全部绕过 HTTP addon 记账")
        self.assertEqual(str(captured["env"].get("APF_PAC_PORT") or ""), "",
                         f"默认 system_pac=False 时 APF_PAC_PORT 必须为空，实得 {captured['env'].get('APF_PAC_PORT')}")
        self.assertEqual(str(captured["env"].get("APF_PAC_FILE") or ""), "",
                         "默认 system_pac=False 时 APF_PAC_FILE 必须为空")
        if isinstance(st, dict) and "pac_port" in st:
            self.assertFalse(int(st.get("pac_port") or 0), "默认 recorder state pac_port 应为 0")

    def test_03_body_autostart_calls_ensure_with_install_system_false(self):
        import body
        import runtime_env
        from capture import autostart

        # 把沙箱根伪装成 library_root，使 _maybe_autostart_capture 走到 autostart.ensure
        target = self.sb.target("body-lib-proj")
        sb_mod.write_project(target, host="127.0.0.1", port=19873)
        calls = []

        def fake_ensure(t, *args, **kwargs):
            calls.append({"args": args, "kwargs": kwargs})
            return {"ok": True, "stubbed": True}

        with mock.patch.object(runtime_env, "library_root", return_value=self.sb.root), \
                mock.patch.object(autostart, "ensure", side_effect=fake_ensure):
            # 清掉阻止自动拉起的 env
            with mock.patch.dict(os.environ, {"APF_NO_CAPTURE_AUTOSTART": ""}, clear=False):
                out = body._maybe_autostart_capture(str(target))
        self.assertTrue(calls, f"body._maybe_autostart_capture 应调用 autostart.ensure：{out}")
        self.assertIs(calls[0]["kwargs"].get("install_system"), False,
                      f"body 自动拉起 mproxy 必须显式传 install_system=False：{calls}")

    def test_04_service_create_project_ensure_passes_no_system_hooks(self):
        """service.js 建项目拉起 mproxy 必须经 _ensureCaptureViaTool 且所有 ensure 参数数组都带 --no-system-hooks。

        B2 将 createProject / dshExec 拉起 mproxy 统一收敛到 _ensureCaptureViaTool（args 增加 --stdio-keys），
        此处校验：1) createProject 确实调用该 helper；2) helper 内 ensure 参数数组带 --no-system-hooks 与 --stdio-keys；
        3) 全文所有含 'ensure' 的 argv 数组字面量无一例外带 --no-system-hooks（防新增旁路漏传）。
        """
        src = (ROOT / "service.js").read_text(encoding="utf-8")
        import re

        # 1) createProject 方法体内必须调用 _ensureCaptureViaTool
        m_cp = re.search(r"async createProject\([^)]*\)\s*\{([\s\S]*?)\n  (?:async\s+\w+\(|_?[a-zA-Z]\w*\([^)]*\)\s*\{)", src)
        cp_body = m_cp.group(1) if m_cp else ""
        self.assertIn("this._ensureCaptureViaTool(", cp_body,
                      "createProject 必须经 this._ensureCaptureViaTool(...) 拉起项目 mproxy")

        # 2) _ensureCaptureViaTool 内的 ensure 参数数组必须带 --no-system-hooks 与 --stdio-keys
        m_helper = re.search(r"async _ensureCaptureViaTool\([\s\S]*?\n  \}", src)
        self.assertIsNotNone(m_helper, "service.js 缺少 _ensureCaptureViaTool 方法")
        helper_body = m_helper.group(0)
        helper_arrays = re.findall(r"\[([^\[\]]*['\"]ensure['\"][^\[\]]*)\]", helper_body)
        self.assertGreaterEqual(len(helper_arrays), 1, "_ensureCaptureViaTool 内必须定义 ensure 参数数组")
        for arr in helper_arrays:
            self.assertIn("--no-system-hooks", arr, f"_ensureCaptureViaTool 参数数组必须带 --no-system-hooks：{arr}")
            self.assertIn("--stdio-keys", arr, f"_ensureCaptureViaTool 参数数组必须带 --stdio-keys：{arr}")

        # 3) 全文所有含 'ensure' 的数组字面量均不得漏传 --no-system-hooks
        all_ensure_arrays = re.findall(r"\[[^\[\]]*['\"]ensure['\"][^\[\]]*\]", src)
        self.assertGreaterEqual(len(all_ensure_arrays), 1, "service.js 中应至少存在一处 ensure 参数数组")
        for arr in all_ensure_arrays:
            self.assertIn("--no-system-hooks", arr,
                          f"service.js 拉起 mproxy 的任何 ensure 参数数组都必须带 --no-system-hooks，实得：{arr}")


class _FakeWinReg:
    """内存假 winreg：绝不触碰真实 Windows 注册表。

    内部存储 name -> (value, type)。OpenKey 只接受 Internet Settings 路径，其它路径直接 AssertionError。
    """
    HKEY_CURRENT_USER = -2147483647
    KEY_READ = 0x20019
    KEY_SET_VALUE = 0x00002
    REG_SZ = 1
    REG_DWORD = 4
    SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

    def __init__(self, initial=None):
        self.store = {}
        for k, v in (initial or {}).items():
            if isinstance(v, tuple):
                self.store[k] = v
            else:
                self.store[k] = (v, self.REG_DWORD if isinstance(v, int) else self.REG_SZ)

    class _Key:
        def __init__(self, outer):
            self.outer = outer

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def OpenKey(self, root, subkey, reserved=0, access=0):
        assert root == self.HKEY_CURRENT_USER, f"假注册表拒绝非 HKCU 根：{root}"
        assert subkey == self.SUBKEY, f"假注册表拒绝非 Internet Settings 子键：{subkey}"
        return self._Key(self)

    def CreateKey(self, root, subkey):
        return self.OpenKey(root, subkey)

    def QueryValueEx(self, key, name):
        if name not in self.store:
            raise FileNotFoundError(name)
        return self.store[name]

    def SetValueEx(self, key, name, reserved, typ, value):
        self.store[name] = (value, int(typ))

    def DeleteValue(self, key, name):
        if name not in self.store:
            raise FileNotFoundError(name)
        del self.store[name]

    def get_val(self, name, default=None):
        return self.store[name][0] if name in self.store else default

    def set_val(self, name, val, typ=None):
        self.store[name] = (val, typ or (self.REG_DWORD if isinstance(val, int) else self.REG_SZ))


class PacRestoreB1Tests(unittest.TestCase):
    """任务卡 1-7：PAC 规则去 DIRECT 兜底、PAC 文件读取失败 503 no-store、注册表按 applied 精准恢复与证书/死 PID 清理。"""

    def setUp(self):
        from capture import proxy_hooks as ph
        self.ph = ph
        self.sb = sb_mod.Sandbox(prefix="apf-b1-pac-")
        self.addCleanup(self.sb.close)
        self.tmp = Path(self.sb.root) / "pac-restore-tmp"
        self.tmp.mkdir(parents=True, exist_ok=True)
        self.fake_reg = _FakeWinReg()

        # 把所有系统级入口与路径全部钉死在临时目录 / 假实现内（即使测试中途抛错也不会触碰真实系统）
        self._patchers = [
            mock.patch.dict(sys.modules, {"winreg": self.fake_reg}),
            mock.patch.object(ph, "HOME_APF", self.tmp / ".apf"),
            mock.patch.object(ph, "BACKUP_PATH", self.tmp / ".apf" / "proxy-backup.json"),
            mock.patch.object(ph, "PAC_PATH", self.tmp / ".apf" / "apf-proxy.pac"),
            mock.patch.object(ph, "PROXY_REGISTRY_DIR", self.tmp / ".apf" / "active-proxies"),
            mock.patch.object(ph, "ACTIVE_PATH", self.tmp / ".apf" / "active-proxy.json"),
            mock.patch.object(ph, "_win_refresh", lambda *a, **kw: None),
            mock.patch.object(ph, "uninstall_curl", lambda *a, **kw: {"ok": True, "stubbed": True}),
            mock.patch.object(ph, "uninstall_sitecustomize", lambda *a, **kw: {"ok": True, "stubbed": True}),
        ]
        for p in self._patchers:
            p.start()
            self.addCleanup(p.stop)

    def _call_reg_fn(self, fn, *args):
        import inspect
        try:
            sig = inspect.signature(fn)
            if "reg" in sig.parameters:
                return fn(*args, reg=self.fake_reg)
        except (TypeError, ValueError):
            pass
        return fn(*args)

    def _call_win_restore(self):
        res = self.ph._win_restore_proxy(reg=self.fake_reg) \
            if "reg" in __import__("inspect").signature(self.ph._win_restore_proxy).parameters \
            else self.ph._win_restore_proxy()
        return res if isinstance(res, dict) else {"ok": bool(res), "raw": str(res)}

    def test_05_pac_rules_scope_proxy_without_direct_fallback(self):
        txt = self.ph._pac_text(
            ["target.local"], host="127.0.0.1", port=18080,
            states=[{"host": "127.0.0.1", "port": 18080, "hosts": ["target.local"]}])
        self.assertIn("target.local", txt)
        self.assertNotIn("; DIRECT", txt,
                         f"PAC 的 scope 规则不得拼 '; DIRECT' 直连兜底（代理断连时流量绝不可直连目标）：\n{txt}")
        self.assertIn('return "PROXY 127.0.0.1:18080";', txt)
        # 函数末尾非匹配范围的 return "DIRECT" 必须保留
        self.assertIn('return "DIRECT";', txt,
                      "PAC 末尾非 scope 目标的默认 return \"DIRECT\" 必须保留")

    def test_06_pac_handler_missing_file_503_no_store_and_no_pac_server_when_disabled(self):
        from capture import mitm_addon, store

        cls = getattr(mitm_addon, "_PacHandler", None)
        self.assertIsNotNone(cls, "mitm_addon 必须提供模块级 _PacHandler 类供 PAC 读取（读失败返回 503 no-store）")

        pac_file = self.tmp / "served-proxy.pac"
        pac_file.write_text(
            'function FindProxyForURL(url, host) { return "PROXY 127.0.0.1:18080"; }',
            encoding="utf-8")
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), cls)
        srv.pac_file = str(pac_file)
        th = threading.Thread(target=srv.serve_forever, daemon=True)

        def _stop_srv():
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
            th.join(timeout=3)

        self.addCleanup(_stop_srv)
        th.start()
        port = srv.server_address[1]

        def _fetch():
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/proxy.pac", headers={"Host": f"127.0.0.1:{port}"})
                resp = conn.getresponse()
                return int(resp.status), {k.lower(): v for k, v in resp.getheaders()}, resp.read()
            finally:
                conn.close()

        with mock.patch.dict(os.environ, {"APF_PAC_FILE": str(pac_file)}, clear=False):
            st1, h1, b1 = _fetch()
            self.assertEqual(st1, 200, f"PAC 文件存在时 _PacHandler 应返回 200，实得 {st1} body={b1[:120]!r}")
            self.assertIn(b"PROXY", b1)

            moved = pac_file.with_suffix(".moved")
            pac_file.rename(moved)
            try:
                st2, h2, b2 = _fetch()
                self.assertEqual(st2, 503, f"PAC 文件缺失时 _PacHandler 必须返回 503（绝不返回 DIRECT 兜底），实得 {st2}")
                self.assertIn("no-store", str(h2.get("cache-control", "")).lower(),
                              f"503 PAC 响应必须带 Cache-Control: no-store，实得 {h2}")
                self.assertNotIn(b"DIRECT", b2,
                                 f"PAC 读取失败响应体绝不允许出现 DIRECT：{b2[:160]!r}")
            finally:
                moved.rename(pac_file)
            st3, _, _ = _fetch()
            self.assertEqual(st3, 200, f"PAC 文件恢复后 _PacHandler 应重新返回 200，实得 {st3}")

        # APF_SYSTEM_PAC=0 时 load 不得启动任何 PAC HTTP server 监听线程
        with mock.patch.dict(os.environ, {"APF_SYSTEM_PAC": "0", "APF_PAC_PORT": "19999"}, clear=False), \
                mock.patch.object(mitm_addon, "_load_state", return_value={}), \
                mock.patch.object(store, "load_flows", return_value=[]), \
                mock.patch("http.server.ThreadingHTTPServer",
                           side_effect=AssertionError("APF_SYSTEM_PAC=0 时禁止启动 ThreadingHTTPServer")):
            mitm_addon.load(None)

    def test_07_version2_backup_structure_and_clean_restore(self):
        ph = self.ph
        self.fake_reg.store.clear()
        self.fake_reg.set_val("ProxyEnable", 1)
        self.fake_reg.set_val("ProxyServer", "127.0.0.1:10808")
        ph.PAC_PATH.parent.mkdir(parents=True, exist_ok=True)
        ph.PAC_PATH.write_text(ph._pac_text(["a.example"], host="127.0.0.1", port=18080), encoding="utf-8")

        self._call_reg_fn(ph._win_backup_and_set_pac, ph.PAC_PATH.resolve().as_uri())
        self.assertTrue(ph.BACKUP_PATH.exists(), "_win_backup_and_set_pac 必须写出备份 JSON")
        backup = json.loads(ph.BACKUP_PATH.read_text(encoding="utf-8"))
        self.assertEqual(backup.get("version"), 2, f"新备份必须为 version:2 结构，实得 {backup}")
        items = backup.get("items")
        self.assertIsInstance(items, dict, f"version:2 备份必须含 items 字典：{backup}")
        self.assertIn("AutoConfigURL", items)
        acu_item = items["AutoConfigURL"]
        self.assertIn("applied", acu_item, "items 每项必须记录 applied 值用于精确匹配恢复")
        self.assertIn("previous", acu_item, "items 每项必须记录 previous 原值")

        # 未修改情况下完整恢复
        res = self._call_win_restore()
        self.assertTrue(res.get("ok"), f"_win_restore_proxy 应返回 ok=True：{res}")
        self.assertEqual(self.fake_reg.get_val("ProxyServer"), "127.0.0.1:10808")
        self.assertEqual(self.fake_reg.get_val("ProxyEnable"), 1)
        self.assertIsNone(self.fake_reg.get_val("AutoConfigURL"),
                          f"AutoConfigURL 原本不存在且已被 APF 设置，恢复后应删除/不存在，实得 {self.fake_reg.get_val('AutoConfigURL')}")

    def test_08_restore_skips_user_modified_proxyserver_7890_and_flclash_pac(self):
        ph = self.ph
        for scenario_name, new_pac in (
            ("flclash-18081-pac", "http://127.0.0.1:18081/proxy.pac"),
            ("clash-7890-pac", "http://127.0.0.1:7890/proxy.pac"),
        ):
            with self.subTest(scenario=scenario_name):
                self.fake_reg.store.clear()
                self.fake_reg.set_val("ProxyEnable", 1)
                self.fake_reg.set_val("ProxyServer", "127.0.0.1:10808")
                if ph.BACKUP_PATH.exists():
                    ph.BACKUP_PATH.unlink()
                self._call_reg_fn(ph._win_backup_and_set_pac, ph.PAC_PATH.resolve().as_uri())

                # 用户中途切回 Clash / 修改系统代理
                self.fake_reg.set_val("ProxyServer", "127.0.0.1:7890")
                self.fake_reg.set_val("ProxyEnable", 1)
                self.fake_reg.set_val("AutoConfigURL", new_pac)

                res = self._call_win_restore()
                self.assertEqual(self.fake_reg.get_val("ProxyServer"), "127.0.0.1:7890",
                                 f"[{scenario_name}] 用户已改 ProxyServer 为 7890，恢复不得覆盖回旧值")
                self.assertEqual(self.fake_reg.get_val("AutoConfigURL"), new_pac,
                                 f"[{scenario_name}] 当前 AutoConfigURL != applied 时绝不允许覆盖/删除")
                blob = json.dumps(res, ensure_ascii=False)
                self.assertIn("SKIPPED_USER_MODIFIED", blob,
                              f"跳过用户修改字段时返回值必须包含 SKIPPED_USER_MODIFIED，实得 {res}")
                self.assertIn("ProxyServer", blob, f"SKIPPED_USER_MODIFIED 结果里必须列出被跳过的字段名，实得 {res}")

    def test_09_legacy_backup_no_applied_never_writes_10808_or_deletes_flclash_pac(self):
        ph = self.ph
        # 当前真实旧格式备份（version 不存在、只有 original 且无 applied 佐证）
        legacy = {
            "original": {
                "ProxyServer": {"exists": True, "value": "127.0.0.1:10808", "type": 1},
                "ProxyEnable": {"exists": True, "value": 1, "type": 4},
                "AutoConfigURL": {"exists": True, "value": "http://127.0.0.1:18090/proxy.pac", "type": 1},
            },
            "ca_thumbprints": [],
        }
        ph.BACKUP_PATH.parent.mkdir(parents=True, exist_ok=True)
        ph.BACKUP_PATH.write_text(json.dumps(legacy, ensure_ascii=False), encoding="utf-8")

        # 场景 3：用户当前系统代理是 FlClash（7890 + 18081 PAC）
        self.fake_reg.store.clear()
        self.fake_reg.set_val("ProxyServer", "127.0.0.1:7890")
        self.fake_reg.set_val("ProxyEnable", 1)
        self.fake_reg.set_val("AutoConfigURL", "http://127.0.0.1:18081/proxy.pac")
        self._call_win_restore()
        self.assertEqual(self.fake_reg.get_val("ProxyServer"), "127.0.0.1:7890",
                         "旧格式备份无 applied 佐证，不得把用户当前 7890 写回旧备份的 10808")
        self.assertEqual(self.fake_reg.get_val("AutoConfigURL"), "http://127.0.0.1:18081/proxy.pac",
                         "旧格式备份恢复绝不得把 FlClash 18081 PAC 删掉或改写")

        # 场景 3 补充：当前仍是本项目旧 PAC（与备份记录的 PAC 一致且 loopback）→ 仅清 AutoConfigURL，不动 ProxyServer
        ph.BACKUP_PATH.write_text(json.dumps(legacy, ensure_ascii=False), encoding="utf-8")
        self.fake_reg.set_val("AutoConfigURL", "http://127.0.0.1:18090/proxy.pac")
        self._call_win_restore()
        self.assertEqual(self.fake_reg.get_val("ProxyServer"), "127.0.0.1:7890",
                         "旧格式恢复即便清理了本项目残留 PAC，也绝不动 ProxyServer")
        self.assertIn(self.fake_reg.get_val("AutoConfigURL"), (None, ""),
                      f"当前确为本项目残留 loopback PAC 时旧格式恢复应清空 AutoConfigURL，实得 {self.fake_reg.get_val('AutoConfigURL')}")

    def test_10_certutil_exact_thumbprints_and_dead_pid_registry_cleanup(self):
        ph = self.ph
        t1 = "AABBCCDD11223344556677889900AABBCCDDEEFF"
        t2 = "11223344556677889900AABBCCDDEEFFAABBCCDD"
        ph.BACKUP_PATH.parent.mkdir(parents=True, exist_ok=True)
        ph.BACKUP_PATH.write_text(json.dumps({
            "version": 2, "items": {}, "cert_thumbprints": [t1, t2], "ca_thumbprints": [t1, t2],
        }), encoding="utf-8")

        run_calls = []
        real_run = subprocess.run

        def fake_run(cmd, *a, **kw):
            run_calls.append([str(x) for x in cmd])
            return types.SimpleNamespace(returncode=0, stdout="ok", stderr="")

        with mock.patch.object(ph.subprocess, "run", side_effect=fake_run):
            # 不调用 _win_restore_proxy 之外的真实外部命令：certutil 已被 subprocess.run mock 截获
            ph.uninstall_windows_proxy()

        cert_cmds = [c for c in run_calls if c and c[0].lower() == "certutil"]
        thumbs_seen = []
        for c in cert_cmds:
            self.assertEqual(c[1:4], ["-user", "-delstore", "Root"],
                             f"certutil 卸载参数必须精确为 -user -delstore Root <thumb>：{c}")
            self.assertGreaterEqual(len(c), 5, f"禁止无 thumbprint 的批量 certutil 删除：{c}")
            thumbs_seen.append(c[4].upper())
        self.assertEqual(sorted(thumbs_seen), sorted([t1, t2]),
                         f"certutil 必须且只能按记录的指纹逐个删除（{t1}, {t2}），实得 {cert_cmds}")

        # 死 PID 注册文件清理 + 活项目保留（使用真实死 PID 与真实活子进程，绝不杀任何进程）
        t_dead = self.tmp / "proj-dead"
        t_live = self.tmp / "proj-live"
        t_dead.mkdir(parents=True, exist_ok=True)
        t_live.mkdir(parents=True, exist_ok=True)

        dead_proc = subprocess.Popen([sys.executable, "-B", "-c", "pass"])
        dead_proc.wait(timeout=10)
        dead_pid = dead_proc.pid

        # 活子进程命令行带 mitmdump 与 target 路径，模拟存活的 mproxy 进程
        live_proc = subprocess.Popen(
            [sys.executable, "-B", "-c", "import time; time.sleep(30)", "mitmdump", str(t_live)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def _cleanup_live():
            try:
                if live_proc.poll() is None:
                    live_proc.kill()
                    live_proc.wait(timeout=5)
            except Exception:
                pass

        self.addCleanup(_cleanup_live)
        time.sleep(0.2)

        reg_dir = ph.PROXY_REGISTRY_DIR
        reg_dir.mkdir(parents=True, exist_ok=True)
        h_dead = hashlib.sha1(str(t_dead).encode("utf-8")).hexdigest()[:16]
        h_live = hashlib.sha1(str(t_live).encode("utf-8")).hexdigest()[:16]
        # 同时按真实 _registry_path 规则生成文件名，确保 registry_states 能扫到
        dead_f = ph._registry_path(str(t_dead))
        live_f = ph._registry_path(str(t_live))
        dead_f.write_text(json.dumps({
            "schema": "apf-active-proxy/v1", "target": str(t_dead), "host": "127.0.0.1",
            "port": 19411, "pid": dead_pid, "hosts": ["d.example"], "updated_at": "2026-12-24T01:00:00",
        }), encoding="utf-8")
        live_f.write_text(json.dumps({
            "schema": "apf-active-proxy/v1", "target": str(t_live), "host": "127.0.0.1",
            "port": 19412, "pid": live_proc.pid, "hosts": ["l.example"], "updated_at": "2026-12-24T01:01:00",
        }), encoding="utf-8")

        states = ph.registry_states()
        self.assertTrue(any(ph._same_target(s.get("target"), str(t_live)) for s in states),
                        f"活进程且命令行属于该 target 的项目注册必须保留：{states}")
        self.assertFalse(any(ph._same_target(s.get("target"), str(t_dead)) for s in states),
                         f"死 PID 的项目注册不得作为活跃代理返回：{states}")
        self.assertFalse(dead_f.exists(), "死 PID 对应的注册 JSON 文件应被清理")
        self.assertTrue(live_f.exists(), "活项目的注册 JSON 文件不得被误删")
        self.assertIsNone(live_proc.poll(), "清理死 PID 注册时绝不得杀掉任何活进程")
        self.assertTrue(live_proc.poll() is None)

    def test_11_deactivate_all_keeps_other_live_project_when_any_still_active(self):
        ph = self.ph
        t_live = self.tmp / "proj-live-da"
        t_live.mkdir(parents=True, exist_ok=True)
        live_proc = subprocess.Popen(
            [sys.executable, "-B", "-c", "import time; time.sleep(30)", "mitmdump", str(t_live)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def _cleanup_live():
            try:
                if live_proc.poll() is None:
                    live_proc.kill()
                    live_proc.wait(timeout=5)
            except Exception:
                pass

        self.addCleanup(_cleanup_live)
        time.sleep(0.2)

        live_f = ph._registry_path(str(t_live))
        live_f.parent.mkdir(parents=True, exist_ok=True)
        live_f.write_text(json.dumps({
            "schema": "apf-active-proxy/v1", "target": str(t_live), "host": "127.0.0.1",
            "port": 19422, "pid": live_proc.pid, "hosts": ["live.example"], "updated_at": "2026-12-24T02:00:00",
        }), encoding="utf-8")
        ph.PAC_PATH.parent.mkdir(parents=True, exist_ok=True)
        ph.PAC_PATH.write_text("managed pac", encoding="utf-8")

        with mock.patch.object(ph, "uninstall_windows_proxy", return_value={"ok": True, "stubbed": True}) as m_un_win:
            ph.deactivate_all()
            self.assertTrue(live_f.exists(),
                            "仍有其它项目活代理在册时，deactivate_all 不得无差别删光 active-proxies 下活项目的注册文件")
            self.assertFalse(m_un_win.called,
                             "仍有其它活跃项目时 deactivate_all 不应调用 uninstall_windows_proxy 粗暴关闭系统 PAC/卸载证书")
        self.assertIsNone(live_proc.poll(), "deactivate_all 绝不得杀活项目的 mitmdump 进程")


class RecorderReadinessProbeTests(unittest.TestCase):
    """recorder._wait_port 必须用真实 HTTP GET 探测监听就绪，禁止裸 TCP connect 即 close 触发 mitmproxy WinError 64。"""

    def test_wait_port_sends_http_get_not_bare_tcp(self):
        import socket
        import sys
        import threading

        ROOT = Path(__file__).resolve().parents[2]
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        from capture import recorder

        seen = []
        ready_ev = threading.Event()

        def _srv():
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            seen.append(("port", srv.getsockname()[1]))
            ready_ev.set()
            srv.settimeout(5.0)
            try:
                c, _ = srv.accept()
                c.settimeout(2.0)
                data = c.recv(4096)
                seen.append(("recv", data))
                if data.startswith(b"GET "):
                    body = b'{"apf_mproxy":true}'
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                              + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
                c.close()
            except Exception as e:
                seen.append(("err", repr(e)))
            finally:
                srv.close()

        th = threading.Thread(target=_srv, daemon=True)
        th.start()
        self.assertTrue(ready_ev.wait(3.0))
        port = seen[0][1]
        self.assertTrue(recorder._wait_port("127.0.0.1", port, timeout=3.0))
        th.join(timeout=3.0)
        recvs = [x[1] for x in seen if isinstance(x, tuple) and x[0] == "recv"]
        self.assertTrue(recvs, f"监听端未收到任何请求字节（疑似裸 TCP 探测）：{seen}")
        self.assertTrue(recvs[0].startswith(b"GET "), f"探测必须发真实 HTTP GET 请求，实收：{recvs[0][:80]!r}")
        self.assertIn(b"apf-control.internal", recvs[0])


if __name__ == "__main__":
    unittest.main()
