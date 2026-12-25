# -*- coding: utf-8 -*-
"""capture.recorder.cleanup_inactive_addon_snapshots 与 start() 联动清理单元测试。

纯文件系统沙箱测试（不启动 mitmdump、不触碰系统代理/PAC）。
"""
import contextlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
for p in (str(ROOT), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

from capture import recorder  # noqa: E402


class TestRecorderSnapshotCleanup(unittest.TestCase):
    def setUp(self):
        self._tmp = Path(tempfile.mkdtemp(prefix="apf-snap-clean-test-"))
        self.target = self._tmp / "target"
        self.target.mkdir(parents=True, exist_ok=True)
        self.base = self.target / "inventory" / "proxy-logs" / "mitm-addon-snapshot"
        self.base.mkdir(parents=True, exist_ok=True)
        self.recorder_json = self.target / "inventory" / "proxy-logs" / "recorder.json"

    def tearDown(self):
        for p in self._tmp.rglob("*"):
            try:
                os.chmod(p, 0o700)
            except OSError:
                pass
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _make_snap(self, name, age_seconds=7200, readonly=False):
        d = self.base / name
        cap = d / "capture"
        cap.mkdir(parents=True, exist_ok=True)
        (cap / "mitm_addon.py").write_text("# snapshot %s\n" % name, encoding="utf-8")
        if age_seconds is not None:
            old_t = time.time() - float(age_seconds)
            os.utime(d, (old_t, old_t))
            # 注意：不能改写子文件后再 utime 子目录导致 mtime 被刷新——目录 mtime 最后设定，上面已最后设定。
        if readonly:
            for p in d.rglob("*"):
                os.chmod(p, 0o444)
            os.chmod(d, 0o555)
        return d

    def _write_recorder_addon(self, addon_path):
        self.recorder_json.parent.mkdir(parents=True, exist_ok=True)
        self.recorder_json.write_text(
            json.dumps({"running": True, "port": 18080, "addon": str(addon_path)}, ensure_ascii=False),
            encoding="utf-8",
        )

    @staticmethod
    def _link_dir(link_path, target_path):
        """优先建符号链接，Windows 无权限时回退 junction；均失败返回 None（调用方跳过链接断言）。"""
        try:
            os.symlink(str(target_path), str(link_path), target_is_directory=True)
            return "symlink"
        except OSError:
            pass
        if os.name == "nt":
            r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link_path), str(target_path)],
                               capture_output=True, text=True, timeout=15)
            if r.returncode == 0:
                return "junction"
        return None

    def test_01_removes_old_unreferenced_and_keeps_recent(self):
        old_d = self._make_snap("20200101-000000-aaaaaaa001", age_seconds=7200)
        new_d = self._make_snap("20990101-000000-bbbbbbb002", age_seconds=60)
        res = recorder.cleanup_inactive_addon_snapshots(str(self.target))
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["removed"], [str(old_d.resolve())])
        self.assertFalse(old_d.exists(), "超龄且未被引用的快照应被删除")
        self.assertTrue(new_d.exists(), "1 小时内的近期快照必须保留")
        self.assertIn(str(new_d.resolve()), res["kept_recent"])

    def test_02_keeps_recorder_json_active_snapshot_even_when_old(self):
        active_d = self._make_snap("20200101-000000-ccccccc003", age_seconds=86400 * 30)
        stale_d = self._make_snap("20200101-000000-ddddddd004", age_seconds=7200)
        self._write_recorder_addon(active_d / "capture" / "mitm_addon.py")
        res = recorder.cleanup_inactive_addon_snapshots(str(self.target))
        self.assertTrue(res["ok"], res)
        self.assertTrue(active_d.exists(), "recorder.json 引用的活动快照再老也绝不能删")
        self.assertFalse(stale_d.exists())
        self.assertIn(str(active_d.resolve()), res["kept_active"])
        self.assertEqual(res["removed"], [str(stale_d.resolve())])

    def test_03_keeps_explicit_keep_paths_and_ancestor_match(self):
        k1 = self._make_snap("20200101-000000-eeeeeee005", age_seconds=86400)
        k2 = self._make_snap("20200101-000000-fffffff006", age_seconds=86400)
        del1 = self._make_snap("20200101-000000-ggggggg007", age_seconds=86400)
        res = recorder.cleanup_inactive_addon_snapshots(
            str(self.target),
            keep=[str(k1), str(k2 / "capture" / "mitm_addon.py")],
        )
        self.assertTrue(res["ok"], res)
        self.assertTrue(k1.exists())
        self.assertTrue(k2.exists(), "keep 传入快照内文件路径也应保护整个快照目录")
        self.assertFalse(del1.exists())
        self.assertEqual(sorted(res["kept_explicit"]), sorted([str(k1.resolve()), str(k2.resolve())]))

    def test_04_dry_run_removes_nothing_but_reports_candidates(self):
        old_d = self._make_snap("20200101-000000-hhhhhhh008", age_seconds=7200)
        res = recorder.cleanup_inactive_addon_snapshots(str(self.target), dry_run=True)
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["dry_run"])
        self.assertEqual(res["removed"], [str(old_d.resolve())])
        self.assertTrue(old_d.exists(), "dry_run=True 绝不实际删除目录")

    def test_05_min_age_seconds_zero_still_protects_active(self):
        active_d = self._make_snap("20200101-000000-iiiiiii009", age_seconds=1)
        fresh_other = self._make_snap("20200101-000000-jjjjjjj010", age_seconds=1)
        self._write_recorder_addon(active_d / "capture" / "mitm_addon.py")
        res = recorder.cleanup_inactive_addon_snapshots(str(self.target), min_age_seconds=0)
        self.assertTrue(res["ok"], res)
        self.assertTrue(active_d.exists())
        self.assertFalse(fresh_other.exists())

    def test_06_ignores_plain_files_and_links_and_targets_outside(self):
        external_target = self._tmp / "external-important"
        external_target.mkdir(parents=True, exist_ok=True)
        (external_target / "keep-me.txt").write_text("precious", encoding="utf-8")

        plain_file = self.base / "stray.txt"
        plain_file.write_text("not a directory", encoding="utf-8")

        link_path = self.base / "20200101-000000-kkkkkkk011"
        link_kind = self._link_dir(link_path, external_target)

        sibling_outside = self.target / "inventory" / "proxy-logs" / "other-keep"
        sibling_outside.mkdir(parents=True, exist_ok=True)

        old_real = self._make_snap("20200101-000000-lllllll012", age_seconds=86400)
        res = recorder.cleanup_inactive_addon_snapshots(str(self.target), min_age_seconds=0)
        self.assertTrue(res["ok"], res)
        self.assertFalse(old_real.exists())
        self.assertTrue(plain_file.exists(), "非目录普通文件不得删除")
        self.assertTrue(sibling_outside.exists(), "快照目录之外的目录绝不允许触碰")
        self.assertTrue((external_target / "keep-me.txt").exists(), "链接目标绝不因清理被删除")
        if link_kind is not None:
            self.assertTrue(link_path.exists() or link_path.is_symlink(),
                            "base 下的链接/junction 本身也不被删除（避免误删 junction）")
            reasons = [x["reason"] for x in res["kept_skipped"] if str(Path(x["path"]).resolve()) == str(external_target.resolve()) or Path(x["path"]).name == link_path.name]
            self.assertTrue(any("link" in r or "dir" in r for r in reasons), res["kept_skipped"])

    def test_07_base_itself_is_link_or_junction_refuses_traversal(self):
        external_base = self._tmp / "external-base"
        victim = external_base / "20200101-000000-mmmmmmm013"
        victim.mkdir(parents=True, exist_ok=True)
        (victim / "precious.txt").write_text("do not delete", encoding="utf-8")

        shutil.rmtree(self.base)
        self.assertIsNotNone(self._link_dir(self.base, external_base), "测试环境应能创建目录链接")

        res = recorder.cleanup_inactive_addon_snapshots(str(self.target), min_age_seconds=0)
        self.assertFalse(res["ok"], "base 自身是符号链接/junction 时拒绝操作并标记 ok=False")
        self.assertEqual(res["removed"], [])
        self.assertTrue(victim.exists(), "base 为链接时绝不顺着链接删除外部目录内容")

    def test_08_missing_base_returns_ok_empty(self):
        shutil.rmtree(self.base)
        res = recorder.cleanup_inactive_addon_snapshots(str(self.target))
        self.assertTrue(res["ok"])
        self.assertEqual(res["removed"], [])
        self.assertEqual(res["failed"], [])

    def test_09_rmtree_failure_recorded_never_raises(self):
        old_d = self._make_snap("20200101-000000-nnnnnnn014", age_seconds=7200)
        with mock.patch.object(recorder.shutil, "rmtree", side_effect=PermissionError("locked by process")):
            res = recorder.cleanup_inactive_addon_snapshots(str(self.target))
        self.assertFalse(res["ok"])
        self.assertEqual(len(res["failed"]), 1)
        self.assertIn("locked by process", res["failed"][0]["error"])
        self.assertTrue(old_d.exists())

    def test_10_readonly_files_cleaned_via_chmod_retry(self):
        old_ro = self._make_snap("20200101-000000-ooooooo015", age_seconds=7200, readonly=True)
        res = recorder.cleanup_inactive_addon_snapshots(str(self.target))
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["removed"], [str(old_ro.resolve())])
        self.assertFalse(old_ro.exists())

    def test_11_relative_addon_in_recorder_json_resolved_under_target(self):
        active_d = self._make_snap("20200101-000000-ppppppp016", age_seconds=86400)
        rel_addon = str((active_d / "capture" / "mitm_addon.py").relative_to(self.target))
        self._write_recorder_addon(rel_addon)
        stale_d = self._make_snap("20200101-000000-qqqqqqq017", age_seconds=7200)
        res = recorder.cleanup_inactive_addon_snapshots(str(self.target))
        self.assertTrue(res["ok"], res)
        self.assertTrue(active_d.exists(), "recorder.json 里相对路径 addon 也应正确保护")
        self.assertFalse(stale_d.exists())

    def test_12_start_calls_cleanup_outside_lock_and_swallows_errors(self):
        order = []
        fake_state = {"running": True, "addon": str(self.base / "new-snap" / "capture" / "mitm_addon.py")}

        @contextlib.contextmanager
        def fake_lock(_target, timeout=30.0):
            order.append("lock_enter")
            try:
                yield
            finally:
                order.append("lock_exit")

        def fake_impl(*a, **kw):
            order.append("impl")
            return dict(fake_state)

        def fake_cleanup(t, keep=None, **kw):
            order.append(("cleanup", t, tuple(keep or [])))
            raise RuntimeError("simulated cleanup bug")

        with mock.patch.object(recorder, "recorder_start_lock", fake_lock), \
             mock.patch.object(recorder, "_start_impl", fake_impl), \
             mock.patch.object(recorder, "cleanup_inactive_addon_snapshots", fake_cleanup):
            ret = recorder.start(str(self.target), port=18999, bridge_key="bk")

        self.assertEqual(ret["addon"], fake_state["addon"], "清理抛异常绝不能影响 start 返回启动 state")
        self.assertEqual(order[0], "lock_enter")
        self.assertEqual(order[1], "impl")
        self.assertEqual(order[2], "lock_exit", "清理必须放在 recorder_start_lock 锁外执行")
        self.assertEqual(order[3][0], "cleanup")
        self.assertEqual(order[3][2], (fake_state["addon"],))


if __name__ == "__main__":
    unittest.main()
