# -*- coding: utf-8 -*-
"""任务卡 3-2 / 3-3：便携运行时锁版本与打包白名单、安装脚本安全契约、版本号单源化红灯测试。

所有安装器函数级测试均在临时目录执行，绝不写入真实 %USERPROFILE%\\.dsh\\armament 或修改系统设置。
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
PY = sys.executable


class PortableRuntimeAndVersionTests(unittest.TestCase):
    def setUp(self):
        import _sandbox as sb_mod
        self.sb = sb_mod.Sandbox("b3-rt-ver-")
        self.addCleanup(self.sb.close)

    def _env(self, extra=None):
        return self.sb.env(extra=extra)

    def test_01_requirements_lock_and_narrowed_bounds(self):
        lock = ROOT / "requirements-lock.txt"
        self.assertTrue(lock.is_file(), "缺少根目录 requirements-lock.txt")
        lines = []
        for raw in lock.read_text(encoding="utf-8").splitlines():
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            lines.append(s)
        self.assertGreaterEqual(len(lines), 2, "requirements-lock.txt 至少锁定 mitmproxy 与 PyYAML")
        joined = "\n".join(lines).lower()
        self.assertRegex(joined, r"(?m)^pyyaml==6\.0\.3(?:\s|$)", f"PyYAML 必须精确锁定 6.0.3：{lines}")
        self.assertRegex(joined, r"(?m)^mitmproxy==12\.3\.1(?:\s|$)", f"mitmproxy 必须精确锁定 12.3.1：{lines}")
        for item in lines:
            self.assertIn("==", item, f"锁文件中出现未精确钉死版本条目：{item}")

        req_txt = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        self.assertRegex(req_txt, r"PyYAML>=6\.0\.3\s*,\s*<\s*7",
                         f"requirements.txt 须收窄 PyYAML 兼容区间：\n{req_txt}")
        self.assertRegex(req_txt, r"mitmproxy>=12\.3\.1\s*,\s*<\s*13",
                         f"requirements.txt 须声明 mitmproxy 兼容区间：\n{req_txt}")

        pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
        files = pkg.get("files") or []
        self.assertIn("requirements-lock.txt", files, "package.json files 必须包含 requirements-lock.txt")
        self.assertIn("browser", files)
        self.assertIn("scripts", files)
        self.assertIn("docs", files)
        self.assertNotIn("archive", files, "package.json files 不得包含 archive")
        self.assertNotIn("runtime", files, "package.json files 不得包含 runtime")

        # 生产代码无 archive 导入
        prod_files = list(ROOT.glob("*.py")) + list(ROOT.glob("*.js")) + list((ROOT / "dashboard").rglob("*.py"))
        for p in prod_files:
            t = p.read_text(encoding="utf-8", errors="replace")
            self.assertNotRegex(t, r"(?m)^\s*(from\s+archive\b|import\s+archive\b|require\(['\"]archive)",
                                f"生产文件 {p.name} 仍 import/require archive")

    def test_02_npm_pack_dry_run_clean_whitelist(self):
        npm_cmd = ["cmd", "/c", "npm", "pack", "--dry-run", "--json", "--ignore-scripts"] if os.name == "nt" \
            else ["npm", "pack", "--dry-run", "--json", "--ignore-scripts"]
        r = subprocess.run(npm_cmd, cwd=str(ROOT), env=self._env(), capture_output=True,
                           text=True, encoding="utf-8", timeout=90)
        self.assertEqual(r.returncode, 0, f"npm pack --dry-run --json 失败：{r.stdout}\n{r.stderr}")
        data = json.loads(r.stdout)
        files = [str(f.get("path") or "").replace("\\", "/") for f in data[0]["files"]]
        self.assertGreater(len(files), 50, "打包文件列表异常为空")
        self.assertIn("requirements-lock.txt", files)
        for f in files:
            self.assertFalse(f.startswith("archive/"), f"包内混入 archive/ 文件：{f}")
            self.assertFalse(f.startswith("runtime/"), f"包内混入 runtime/ 文件：{f}")
            self.assertFalse("__pycache__/" in f or f.endswith(".pyc"), f"包内混入字节码缓存：{f}")
            self.assertFalse(f.startswith("tests/"), f"包内混入 tests/ 测试目录：{f}")
            self.assertFalse(f.endswith(".log"), f"包内混入 .log 文件：{f}")
        # 根目录不得留下实际 .tgz
        self.assertEqual(list(ROOT.glob("dsh-armament-*.tgz")), [], "dry-run 不得生成 .tgz 文件")

    def test_03_install_script_static_and_functional_contracts(self):
        ps1 = ROOT / "scripts" / "install-portable-runtime.ps1"
        text = ps1.read_text(encoding="utf-8")
        self.assertNotIn("D:\\肖", text)
        self.assertNotIn("D:/肖", text)
        self.assertNotIn("Documents\\pentest", text, "Find-PythonRoot 不得保留个人目录特征猜测路径")
        self.assertIn("requirements-lock.txt", text)
        self.assertNotRegex(text, r"pip.*install[^\r\n]*--upgrade[^\r\n]*PyYAML",
                            "安装脚本不得对 PyYAML 使用 --upgrade 浮动安装")
        self.assertIn("--disable-pip-version-check", text)
        self.assertIn("--no-input", text)
        self.assertIn("runtime-manifest.json", text)
        self.assertIn("python.org/ftp/python/", text, "须使用 python.org 官方 Embeddable 固定 URL")
        self.assertIn("MinGit", text, "须使用 MinGit 官方 release zip")
        self.assertIn("get-pip.py", text)
        self.assertIn("junction 模式引用本机已有 Python/Git，不可直接拷到其它机器使用", text,
                      "junction 模式须打印指定中文警告")
        self.assertRegex(text, r"\[string\]\$Mode\s*=\s*['\"]embedded['\"]",
                         "默认 -Mode 必须是 embedded（独立嵌入式运行时）而非 junction/copy")
        self.assertIn("-PythonPath", text, "须支持 -PythonPath 参数")
        # 默认脚本中不写死任何未解析占位哈希（64 位 hex 且非全 0）
        lock_json = ROOT / "scripts" / "runtime-lock.json"
        self.assertTrue(lock_json.is_file(), "缺少 scripts/runtime-lock.json 固定下载哈希清单")
        lock_data = json.loads(lock_json.read_text(encoding="utf-8"))
        raw_lock = json.dumps(lock_data)
        hexes = re.findall(r'"([0-9a-fA-F]{64})"', raw_lock)
        self.assertGreaterEqual(len(hexes), 3, "runtime-lock.json 至少包含 Python embed、get-pip.py、MinGit 三项 64 位 SHA256")
        for h in hexes:
            self.assertNotEqual(h.lower(), "0" * 64, "SHA256 不得是全 0 占位")

        # 函数级沙箱验证（通过 -RunFunctionsOnly 点源方式只加载函数不执行安装主体）
        pwsh = shutil.which("pwsh")
        self.assertTrue(pwsh, "需要 pwsh 执行 PowerShell 函数级测试")
        tmp_dir = self.sb.root / "fn-harness"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        marker_file = tmp_dir / "manifest-check.json"
        test_script = tmp_dir / "probe.ps1"
        test_script.write_text(
            "$ErrorActionPreference = 'Stop'\n"
            f". '{ps1.as_posix()}' -FunctionsOnly\n"
            f"$tmp = '{tmp_dir.as_posix()}'\n"
            "# 1) SHA256 校验函数存在且错哈希抛异常\n"
            "$f = Join-Path $tmp 'sample.bin'\n"
            "[System.IO.File]::WriteAllText($f, 'apf-b3-payload')\n"
            "$real = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLower()\n"
            "Assert-FileSha256 -Path $f -ExpectedSha256 $real\n"
            "$threw = $false\n"
            "try { Assert-FileSha256 -Path $f -ExpectedSha256 ('0' * 64) } catch { $threw = $true }\n"
            "if (-not $threw) { throw 'wrong sha256 did not throw' }\n"
            "# 2) runtime-manifest.json 自检门控：三项自检未全过不写，全过才写\n"
            "$mPath = Join-Path $tmp 'rt-out/runtime-manifest.json'\n"
            "Write-RuntimeSuccessManifest -TargetDir (Join-Path $tmp 'rt-out') -Checks @{ bash = $true; python = $true; mitmdump = $false } -LinkMode 'embedded'\n"
            "$wroteWhenFalse = Test-Path -LiteralPath $mPath\n"
            "Write-RuntimeSuccessManifest -TargetDir (Join-Path $tmp 'rt-out') -Checks @{ bash = $true; python = $true; mitmdump = $true } -LinkMode 'embedded'\n"
            "$wroteWhenTrue = Test-Path -LiteralPath $mPath\n"
            "# 3) 裸 venv copy 被拒绝（返回失败/抛错，不复制 pyvenv.cfg）\n"
            "$venvSrc = Join-Path $tmp 'fake-venv'\nNew-Item -ItemType Directory -Path $venvSrc -Force | Out-Null\n"
            "Set-Content -LiteralPath (Join-Path $venvSrc 'pyvenv.cfg') -Value 'home = C:\\other-machine\\python'\n"
            "$copyRejected = $false\n"
            "try { Copy-VenvMode -Source $venvSrc -Destination (Join-Path $tmp 'venv-dst') } catch { $copyRejected = $true }\n"
            "@{ wrongThrew = $threw; wroteWhenFalse = $wroteWhenFalse; wroteWhenTrue = $wroteWhenTrue; copyRejected = $copyRejected } | ConvertTo-Json | Set-Content -LiteralPath "
            f"'{marker_file.as_posix()}' -Encoding utf8\n",
            encoding="utf-8",
        )
        r = subprocess.run([pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(test_script)],
                           env=self._env(), capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(r.returncode, 0, f"PowerShell 函数测试失败：\n{r.stdout}\n{r.stderr}")
        out = json.loads(marker_file.read_text(encoding="utf-8"))
        self.assertTrue(out["wrongThrew"], "SHA256 不匹配必须抛异常")
        self.assertFalse(out["wroteWhenFalse"], "自检三项未全部返回 0 时绝不能写 runtime-manifest.json")
        self.assertTrue(out["wroteWhenTrue"], "自检三项全部通过后才写 runtime-manifest.json")
        self.assertTrue(out["copyRejected"], "裸 venv copy 模式必须废弃/拒绝（避免 pyvenv.cfg home 跨机失效）")

    def test_04_version_single_source_and_sync_check(self):
        pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
        v = str(pkg["version"])
        self.assertRegex(v, r"^\d+\.\d+\.\d+$")
        version_file = ROOT / "VERSION"
        self.assertTrue(version_file.is_file(), "VERSION 文件应保留并由 sync-version.mjs 生成")
        self.assertEqual(version_file.read_text(encoding="utf-8").strip(), v,
                         "VERSION 文件内容必须与 package.json.version 一致")

        for rel in ("dashboard/server.py", "dashboard/__init__.py"):
            src = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn('"0.3.0"', src, f"{rel} 不得硬编码 0.3.0")
            self.assertNotIn("'0.3.0'", src, f"{rel} 不得硬编码 0.3.0")
            self.assertNotIn('"0.8.0"', src, f"{rel} 不得硬编码 0.8.0")
            self.assertNotIn('APFDashboard/0.3"', src, f"{rel} server_version 不得硬编码 0.3")

        # service.js 动态从 package.json 读取 PLUGIN_VERSION
        node_check = subprocess.run(
            ["node", "--input-type=module", "-e",
             f"import {{ PLUGIN_VERSION }} from 'file:///{(ROOT / 'service.js').as_posix()}'; "
             "console.log(PLUGIN_VERSION)"],
            cwd=str(ROOT), env=self._env(), capture_output=True, text=True, encoding="utf-8", timeout=30,
        )
        self.assertEqual(node_check.returncode, 0, f"读取 PLUGIN_VERSION 失败：{node_check.stderr}")
        self.assertEqual(node_check.stdout.strip(), v, "service.js PLUGIN_VERSION 必须等于 package.json.version")

        sys.path.insert(0, str(ROOT))
        try:
            import importlib
            import dashboard
            importlib.reload(dashboard)
            self.assertEqual(dashboard.__version__, v, "dashboard.__version__ 必须与 package.json.version 一致")
            import dashboard.server as srv
            self.assertEqual(srv.DashboardHandler.server_version, f"APFDashboard/{v}",
                             "DashboardHandler.server_version 必须与版本单源一致")
        finally:
            if str(ROOT) in sys.path:
                sys.path.remove(str(ROOT))

        sync_script = ROOT / "scripts" / "sync-version.mjs"
        self.assertTrue(sync_script.is_file(), "缺少 scripts/sync-version.mjs")
        sr = subprocess.run(["node", str(sync_script), "--check"], cwd=str(ROOT), env=self._env(),
                            capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(sr.returncode, 0, f"sync-version.mjs --check 返回非零：{sr.stdout}\n{sr.stderr}")

    def test_05_dashboard_health_public_vs_auth_and_server_header(self):
        import _sandbox as sb_mod
        t = self.sb.target("ver-h")
        sb_mod.write_project(t, host="127.0.0.1", port=18971, allowed_methods=["GET"])
        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace, mode="managed", default_target=t)
        self.addCleanup(d.stop)
        pkg_v = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))["version"]

        st, rh, body = sb_mod.raw_http(d.port, "GET", "/api/health")
        self.assertEqual(st, 200)
        js = json.loads(body.decode("utf-8"))
        self.assertTrue(js.get("ok"))
        self.assertEqual(js.get("auth_protocol"), 1)
        self.assertTrue(js.get("auth_required"))
        for k in ("version", "workspace", "target", "pid", "manage"):
            self.assertNotIn(k, js, f"未认证 health 不得泄露 {k}")

        st2, rh2, body2 = sb_mod.raw_http(
            d.port, "GET", "/api/health", headers={"X-APF-Dashboard-Token": d.ui_token})
        self.assertEqual(st2, 200)
        js2 = json.loads(body2.decode("utf-8"))
        self.assertEqual(str(js2.get("version")), str(pkg_v))
        self.assertEqual(js2.get("auth_protocol"), 1)
        server_hdr = str(rh2.get("server") or rh.get("server") or "")
        self.assertTrue(server_hdr.startswith(f"APFDashboard/{pkg_v}"),
                        f"HTTP Server 头应携带单源版本号，实得 {server_hdr!r}，期望前缀 APFDashboard/{pkg_v}")


if __name__ == "__main__":
    unittest.main()
