# -*- coding: utf-8 -*-
"""任务卡 3-1 / 3-7：提示词与文档单一事实源生成、禁用旧命令扫描、错误指引表一致性红灯测试。

只在临时目录副本上做篡改与同步脚本写入测试；绝不修改真实仓库文件或真实外部技能目录。
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PY = sys.executable

SOURCE_FILES = (
    "common_exec.md", "worker_role.md", "planner_role.md",
    "verifier_role.md", "errors_playbook.md",
)

# 总纲 3-1 明确列出的扫描文件集合，并额外覆盖 worker_prompt.js / tools.js / prompts/planner.md / prompts/verifier.md
SCAN_FILES = (
    "prompts/core.md", "prompts/worker.md", "prompts/planner.md", "prompts/verifier.md",
    "agents/Planner.md", "agents/Verifier.md", "agents/Worker.md",
    "cordis.patch.yml", "references/01-quickstart.md", "references/04-evidence.md",
    "worker_prompt.js", "tools.js",
)

FORBIDDEN_SUBSTRINGS = ("curl -q", "capture.py run", "probe.py", "/tmp/arm-preflight.txt")
PROXY_ENV_CONTEXT_RE = re.compile(r"禁止|不得|无需|不要|不应|不手动|禁用|诊断参考|仅供检查|不要加载")
PATH_JOIN_LINE_RE = re.compile(r"\bjoin(?:Path)?\s*\(")


def _copy_rel(src_root: Path, dst_root: Path, rel: str):
    s = src_root / rel
    if not s.exists():
        return
    d = dst_root / rel
    d.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(s, d)


class PromptsSingleSourceTests(unittest.TestCase):
    def _py_env(self, cwd: Path):
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        home = tempfile.mkdtemp(prefix="b3-prompts-home-")
        self.addCleanup(shutil.rmtree, home, True)
        env["HOME"] = home
        env["USERPROFILE"] = home
        env["APF_CONFIG_DIR"] = str(Path(home) / ".apf")
        return env

    def test_01_source_files_exist_and_non_empty(self):
        src = ROOT / "prompts" / "source"
        for name in SOURCE_FILES:
            p = src / name
            self.assertTrue(p.is_file(), f"缺少唯一真源文件 prompts/source/{name}")
            self.assertGreater(len(p.read_text(encoding="utf-8").strip()), 120, f"{name} 内容过短")

    def test_02_build_prompts_check_clean_and_tamper_detection(self):
        script = ROOT / "scripts" / "build_prompts.py"
        self.assertTrue(script.is_file(), "缺少 scripts/build_prompts.py")
        r = subprocess.run(
            [PY, "-B", str(script), "--check"], cwd=str(ROOT), env=self._py_env(ROOT),
            capture_output=True, text=True, encoding="utf-8", timeout=60,
        )
        self.assertEqual(r.returncode, 0, f"干净状态下 build_prompts.py --check 必须退出 0：\n{r.stdout}\n{r.stderr}")

        # 复制最小受管集合到临时目录做三类篡改（非标记区、标记区内、删除标记）+ frontmatter 保留测试
        tmp = Path(tempfile.mkdtemp(prefix="b3-prompts-tamper-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        for rel in (
            "scripts/build_prompts.py", "role_cards.py", "prompts/core.md", "prompts/worker.md",
            "prompts/planner.md", "prompts/verifier.md", "agents/Planner.md", "agents/Worker.md",
            "agents/Verifier.md", "worker_prompt.js", "tools.js", "cordis.patch.yml",
            "references/01-quickstart.md", "references/04-evidence.md",
        ):
            _copy_rel(ROOT, tmp, rel)
        for name in SOURCE_FILES:
            _copy_rel(ROOT, tmp, f"prompts/source/{name}")

        # 给一个 agents 文件加真实 YAML frontmatter 验证保留能力（先把 frontmatter 放到受管生成文件上，
        # 再跑一次 build_prompts 正式渲染，随后 --check 必须为 0 且 frontmatter 原样保留）
        wp = tmp / "agents" / "Worker.md"
        original_fm = "---\nname: armament-worker-test\ntoolset: custom-123\n---\n"
        wp.write_text(original_fm + wp.read_text(encoding="utf-8"), encoding="utf-8")
        rb = subprocess.run(
            [PY, "-B", str(script), "--root", str(tmp)], cwd=str(tmp), env=self._py_env(tmp),
            capture_output=True, text=True, encoding="utf-8", timeout=60,
        )
        self.assertEqual(rb.returncode, 0, f"临时副本生成失败：\n{rb.stdout}\n{rb.stderr}")
        after_fm = wp.read_text(encoding="utf-8")
        self.assertTrue(after_fm.startswith(original_fm), "agents/*.md 的 YAML frontmatter 未被原样保留")

        rc0 = subprocess.run(
            [PY, "-B", str(script), "--root", str(tmp), "--check"], cwd=str(tmp), env=self._py_env(tmp),
            capture_output=True, text=True, encoding="utf-8", timeout=60,
        )
        self.assertEqual(rc0.returncode, 0, f"生成后 --check 应为 0：{rc0.stdout}\n{rc0.stderr}")

        def _expect_dirty(label: str, rel: str, mutator):
            p = tmp / rel
            before = p.read_bytes()
            try:
                p.write_text(mutator(before.decode("utf-8")), encoding="utf-8")
                rr = subprocess.run(
                    [PY, "-B", str(script), "--root", str(tmp), "--check"], cwd=str(tmp), env=self._py_env(tmp),
                    capture_output=True, text=True, encoding="utf-8", timeout=60,
                )
                self.assertNotEqual(rr.returncode, 0, f"{label} 后 --check 必须非零退出")
            finally:
                p.write_bytes(before)

        # 1) 标记文件非标记区篡改
        _expect_dirty("标记文件非标记区篡改", "worker_prompt.js",
                      lambda t: t + "\n// tamper-non-marker-zone-b3\n")
        # 2) 标记区内篡改
        def _mut_inner(t):
            idx = t.find("AUTO-GEN:EXEC_RULES")
            self.assertGreater(idx, 0, "worker_prompt.js 缺少 AUTO-GEN:EXEC_RULES 标记")
            return t[:idx + 20] + "TAMPERED_INNER " + t[idx + 20:]
        _expect_dirty("标记区内篡改", "worker_prompt.js", _mut_inner)
        # 3) 删除标记
        def _del_marker(t):
            return t.replace("// </AUTO-GEN:EXEC_RULES>", "")
        _expect_dirty("删除结束标记", "worker_prompt.js", _del_marker)
        # 4) 整文件生成物篡改（prompts/core.md 与 agents/Planner.md）
        _expect_dirty("整文件生成物篡改", "prompts/core.md", lambda t: t + "\nTAMPERED\n")
        _expect_dirty("frontmatter 被篡改", "agents/Worker.md",
                      lambda t: t.replace("custom-123", "tampered-toolset"))
        # 5) references HTML 标记篡改
        _expect_dirty("references 标记区篡改", "references/04-evidence.md",
                      lambda t: t.replace("<!-- /AUTO-GEN:EXEC_RULES -->", ""))

    def test_03_forbidden_legacy_commands_absent(self):
        for rel in SCAN_FILES:
            text = (ROOT / rel).read_text(encoding="utf-8")
            for bad in FORBIDDEN_SUBSTRINGS:
                self.assertNotIn(bad, text, f"{rel} 仍包含禁用旧命令/字符串 {bad!r}")
            for lineno, line in enumerate(text.splitlines(), 1):
                if "proxy-env.ps1" in line:
                    self.assertTrue(
                        PROXY_ENV_CONTEXT_RE.search(line) or PATH_JOIN_LINE_RE.search(line),
                        f"{rel}:{lineno} 提及 proxy-env.ps1 但不是「禁止使用」语境：{line}",
                    )

    def test_04_positive_guidance_and_cordis_yaml_valid(self):
        core = (ROOT / "prompts/core.md").read_text(encoding="utf-8")
        worker = (ROOT / "prompts/worker.md").read_text(encoding="utf-8")
        self.assertIn("armament_exec", core)
        self.assertTrue("HTTP_PROXY" in core or "http_proxy" in core, "core.md 须正向说明自动注入 HTTP_PROXY/代理")
        self.assertIn("租约", core)
        self.assertIn("armament_finish", worker)
        self.assertIn("actionRef", core + worker)
        self.assertIn("INTENT_BUDGET_EXCEEDED", core + worker)
        # 浏览器票据入口正向指引
        playbook = (ROOT / "prompts/source/errors_playbook.md").read_text(encoding="utf-8")
        self.assertTrue("票据" in playbook or "createBrowserSession" in playbook or "票据" in core + worker)

        try:
            import yaml
        except Exception as exc:
            self.fail(f"需要 PyYAML 解析 cordis.patch.yml：{exc}")
        cordis_text = (ROOT / "cordis.patch.yml").read_text(encoding="utf-8")
        parsed = yaml.safe_load(cordis_text)
        self.assertIsInstance(parsed, (list, dict), "cordis.patch.yml 必须是合法 YAML")
        self.assertIn("armament_exec", cordis_text)
        self.assertIn("apf-control.internal/__selfcheck", cordis_text)
        self.assertIn("${TMPDIR:-/tmp}", cordis_text)
        self.assertIn("armament_exec", (ROOT / "worker_prompt.js").read_text(encoding="utf-8"))
        self.assertIn("armament_exec", (ROOT / "tools.js").read_text(encoding="utf-8"))

    def test_05_errors_playbook_codes_are_real_and_consistent_with_guidance(self):
        playbook = (ROOT / "prompts/source/errors_playbook.md").read_text(encoding="utf-8")
        # 错误码表行：| CODE | action | ... |
        rows = []
        for line in playbook.splitlines():
            m = re.match(r"^\|\s*`?([A-Z][A-Z0-9_]{3,})`?\s*\|\s*([a-z_]+)\s*\|", line.strip())
            if m:
                rows.append((m.group(1), m.group(2)))
        self.assertGreaterEqual(len(rows), 8, "errors_playbook.md 应包含 action/code 处理表（至少 8 个常见错误码行）")
        corpus_parts = []
        for rel in ("guard.py", "body.py", "worker_guidance.js", "tools.js", "service.js",
                    "capture/guard.py", "capture/mitm_addon.py"):
            p = ROOT / rel
            if p.is_file():
                corpus_parts.append(p.read_text(encoding="utf-8", errors="replace"))
        corpus = "\n".join(corpus_parts)
        allowed_actions = {"none", "reattach", "backoff", "request_budget", "stop"}
        for code, action in rows:
            self.assertIn(action, allowed_actions, f"错误码 {code} 的 action={action} 不在允许集合 {allowed_actions} 内")
            self.assertIn(code, corpus, f"errors_playbook.md 列出的错误码 {code} 在真实代码中不存在（编造错误码）")

        # worker_guidance.js 中声明的主要拦截错误码在 errors_playbook.md 中均有处理说明
        for code in ("INTENT_BUDGET_EXCEEDED", "SCOPE", "METHOD", "LEASE_EXPIRED", "FENCING_REQUIRED"):
            self.assertIn(code, playbook, f"errors_playbook.md 缺少关键错误码 {code}")

    def test_06_role_cards_sync_consistent_and_frontmatter_parser(self):
        sys.path.insert(0, str(ROOT))
        try:
            import importlib
            import role_cards
            importlib.reload(role_cards)
            for role, filename, _ in role_cards._AGENT_DOCS:
                disk = (ROOT / "agents" / filename).read_text(encoding="utf-8").replace("\r\n", "\n")
                rendered = role_cards.render_agent_doc(role).replace("\r\n", "\n")
                # render_agent_doc 若支持 frontmatter 参数也测一下；默认文件当前无 frontmatter 时必须字节一致
                self.assertEqual(disk, rendered, f"{filename} 与 role_cards.render_agent_doc 不一致（存在双生成器漂移）")
            # 验证 render_agent_doc 对已有 YAML frontmatter 的保留能力（若签名支持 base_frontmatter/existing 参数）
            import inspect
            sig = inspect.signature(role_cards.render_agent_doc)
            params = list(sig.parameters)
            if len(params) >= 2:
                fm = "---\nname: x-agent\n---\n"
                out = role_cards.render_agent_doc("Worker", existing_text=fm + "# body\n") if "existing_text" in sig.parameters \
                    else role_cards.render_agent_doc("Worker", fm)
                self.assertTrue(out.startswith(fm))
        finally:
            if str(ROOT) in sys.path:
                sys.path.remove(str(ROOT))

    def test_07_target_mission_method_policy_consistent(self):
        target_txt = (ROOT / "target.py").read_text(encoding="utf-8")
        mission_txt = (ROOT / "mission.py").read_text(encoding="utf-8")
        for label, txt in (("target.py", target_txt), ("mission.py", mission_txt)):
            self.assertIn("GET/HEAD/OPTIONS", txt, f"{label} 须明确默认只读 GET/HEAD/OPTIONS")
            self.assertIn("Scope Grant", txt, f"{label} 须明确写/上传/删除与扩大 hosts 需 Scope Grant 授权")
        # 统一口径短语同时出现在两处生成文本模板中
        canon = "写/上传/删除与扩大 hosts 需 Scope Grant 授权"
        self.assertIn(canon, target_txt, "target.py 未统一为 Scope Grant 口径")
        self.assertIn(canon, mission_txt, "mission.py 未统一为 Scope Grant 口径（仍在写用户明确授权旧口径）")

    def test_08_sync_armament_skill_dry_run_and_apply_in_sandbox(self):
        ps1 = ROOT / "scripts" / "sync_armament_skill.ps1"
        self.assertTrue(ps1.is_file(), "缺少 scripts/sync_armament_skill.ps1")
        pwsh = shutil.which("pwsh") or shutil.which("powershell")
        self.assertTrue(pwsh, "未找到 PowerShell 可执行文件")

        tmp = Path(tempfile.mkdtemp(prefix="b3-skill-sync-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        src = tmp / "src"
        dst = tmp / "dst"
        (src / "references").mkdir(parents=True)
        (src / "agents").mkdir(parents=True)
        (src / "skills" / "demo").mkdir(parents=True)
        (src / "SKILL.md").write_text("NEW SKILL CONTENT\n", encoding="utf-8")
        (src / "references" / "01-quickstart.md").write_text("NEW QUICKSTART\n", encoding="utf-8")
        (src / "agents" / "Worker.md").write_text("NEW WORKER\n", encoding="utf-8")
        (src / "skills" / "demo" / "SKILL.md").write_text("NEW DEMO SKILL\n", encoding="utf-8")

        dst.mkdir(parents=True)
        (dst / "references").mkdir(parents=True, exist_ok=True)
        (dst / "framework").mkdir(parents=True, exist_ok=True)
        (dst / "SKILL.md").write_text("OLD SKILL\n", encoding="utf-8")
        (dst / "references" / "stale-old.md").write_text("STALE\n", encoding="utf-8")
        (dst / "framework" / "keep.txt").write_text("KEEP FRAMEWORK\n", encoding="utf-8")

        env = self._py_env(tmp)

        # 与 scripts/run-tests.mjs 的 windowsHide:true 保持一致：用 CREATE_NO_WINDOW 子进程跑 pwsh，
        # 真实覆盖无窗口控制台继承系统 OEM 代码页（如中文系统 CP936/GBK）的场景。
        # errors="replace" 保证任何异常字节都不会打断 _readerthread 导致 r.stdout 变 None。
        no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

        # 1) 默认（无 -Apply，含 -WhatIf）只预览不写入
        for extra in ([], ["-WhatIf"]):
            r = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(ps1), "-SourceDir", str(src),
                 "-TargetDirs", str(dst)] + extra,
                env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=60, creationflags=no_window,
            )
            self.assertEqual(r.returncode, 0, f"预览执行失败：{r.stdout}\n{r.stderr}")
            self.assertEqual((dst / "SKILL.md").read_text(encoding="utf-8"), "OLD SKILL\n",
                             "未加 -Apply 时绝不允许写入目标目录")
            self.assertTrue((dst / "references" / "stale-old.md").exists(), "预览模式不得删除目标文件")
            self.assertTrue("SKILL.md" in (r.stdout + r.stderr), "预览输出应列出将同步的文件清单")
            self.assertNotIn("\ufffd", r.stdout + r.stderr,
                             "预览输出含非 UTF-8 乱码替换符（\\ufffd），ps1 脚本 stdout 必须显式输出 UTF-8")

        # 2) -Apply 真正镜像同步：内容一致、stale 被清理、生成 .bak-<timestamp> 备份、输出哈希复验通过
        r2 = subprocess.run(
            [pwsh, "-NoProfile", "-File", str(ps1), "-SourceDir", str(src),
             "-TargetDirs", str(dst), "-Apply"],
            env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=90, creationflags=no_window,
        )
        self.assertEqual(r2.returncode, 0, f"-Apply 同步失败：{r2.stdout}\n{r2.stderr}")
        for rel in ("SKILL.md", "references/01-quickstart.md", "agents/Worker.md", "skills/demo/SKILL.md"):
            self.assertEqual((dst / rel).read_bytes(), (src / rel).read_bytes(), f"-Apply 后 {rel} 内容不一致")
        self.assertFalse((dst / "references" / "stale-old.md").exists(), "镜像同步应移除受管目录内不在源清单内的陈旧文件")
        self.assertEqual((dst / "framework" / "keep.txt").read_text(encoding="utf-8"), "KEEP FRAMEWORK\n",
                         "目标目录中非本次受管镜像范围的内容（如 framework/ 目录）不得被粗暴清空")
        baks = sorted(tmp.glob("dst.bak-*"))
        self.assertTrue(baks, "-Apply 覆盖前必须把原目标目录备份为 <Target>.bak-<timestamp>")
        self.assertEqual((baks[-1] / "SKILL.md").read_text(encoding="utf-8"), "OLD SKILL\n",
                         "备份目录应保存覆盖前的原始内容")
        combined = (r2.stdout + r2.stderr).lower()
        self.assertNotIn("\ufffd", combined,
                         "-Apply 输出含非 UTF-8 乱码替换符（\\ufffd），ps1 脚本 stdout 必须显式输出 UTF-8")
        self.assertTrue("diff 预览" in combined or "新增" in combined or "修改" in combined or "同步" in combined,
                        "-Apply 输出须包含 UTF-8 可读的 diff/变更摘要")
