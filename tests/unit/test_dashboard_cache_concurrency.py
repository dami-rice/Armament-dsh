# -*- coding: utf-8 -*-
"""仪表盘快照/目标列表锁竞争回归：写通道不被慢扫描或全局 _BUILD_LOCK 阻塞。"""
import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "dashboard"))

from dashboard import server as srv  # noqa: E402
import dashboard.v2 as dal_v2  # noqa: E402


class DashboardCacheConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self._orig_build = srv.dal.build_snapshot
        self._orig_v2 = dal_v2.build_v2
        self._orig_list = srv._list_targets
        dal_v2.build_v2 = lambda target, snap: snap
        srv._invalidate_caches(include_targets=True)
        self.addCleanup(self._restore)

    def _restore(self):
        srv.dal.build_snapshot = self._orig_build
        dal_v2.build_v2 = self._orig_v2
        srv._list_targets = self._orig_list
        srv._invalidate_caches(include_targets=True)

    def test_snapshot_build_is_per_target_and_does_not_block_write_or_targets_lock(self):
        started = threading.Event()
        release = threading.Event()
        calls = []

        def fake_build(target):
            calls.append(target)
            if target == "/tmp/t1":
                started.set()
                release.wait(5.0)
            return {"schema": "test/v1", "target": target, "seq": len(calls)}

        srv.dal.build_snapshot = fake_build
        list_calls = []
        srv._list_targets = lambda include_stats=True: (list_calls.append(include_stats) or [{"name": "t1"}])

        out = {}
        th = threading.Thread(target=lambda: out.setdefault("t1", srv._get_snapshot("/tmp/t1", max_age=0)))
        th.start()
        self.assertTrue(started.wait(2.0), "t1 快照构建应已开始")

        # 1) _BUILD_LOCK 被项目级操作占住时，写缓存失效必须立即可用（不等待任何构建）
        #    2) 另一个 target 的快照构建不被 t1 拖住
        #    3) /api/targets 的列表缓存路径不依赖 _BUILD_LOCK
        with srv._BUILD_LOCK:
            t0 = time.monotonic()
            srv._invalidate_caches()
            self.assertLess(time.monotonic() - t0, 0.2, "写后清缓存不得被慢快照构建阻塞")
            t0 = time.monotonic()
            items = srv._get_targets_cached()
            self.assertEqual(items[0]["name"], "t1")
            self.assertLess(time.monotonic() - t0, 0.5, "_get_targets_cached 不应等待 _BUILD_LOCK")
            t2_out = {}
            t2 = threading.Thread(target=lambda: t2_out.setdefault(
                "snap", srv._get_snapshot("/tmp/t2", max_age=0)))
            t2.start()
            t2.join(2.0)
            self.assertFalse(t2.is_alive(), "不同 target 的快照构建不应被 t1 的构建锁互斥")
            self.assertEqual(t2_out["snap"]["target"], "/tmp/t2")

        release.set()
        th.join(3.0)
        self.assertFalse(th.is_alive())
        self.assertEqual(out["t1"]["target"], "/tmp/t1")

        # t1 构建期间发生过失效：其结果不得写回缓存；再次读取必须重新构建
        calls_before = len(calls)
        t3_out = srv._get_snapshot("/tmp/t1", max_age=10.0)
        self.assertGreater(len(calls), calls_before,
                           "构建中途发生写入失效后，旧快照不得回填缓存")
        self.assertEqual(t3_out["target"], "/tmp/t1")

    def test_targets_cache_ttl_and_invalidation_scope(self):
        calls = []
        srv._list_targets = lambda include_stats=True: (calls.append(include_stats) or [{"name": "cached"}])
        a = srv._get_targets_cached()
        b = srv._get_targets_cached()
        self.assertEqual(a, b)
        self.assertEqual(len(calls), 1, "TTL 内重复读应命中 targets 缓存")

        # DSH 写回只清快照缓存，不应每 2s 打掉项目卡片列表缓存
        srv._invalidate_caches()
        srv._get_targets_cached()
        self.assertEqual(len(calls), 1, "仅清快照缓存不应使 targets 缓存失效")

        # 项目目录变更时清 targets 缓存
        srv._invalidate_caches(include_targets=True)
        srv._get_targets_cached()
        self.assertEqual(len(calls), 2, "include_targets=True 应使 targets 缓存失效")

        # 过期后重新扫描
        srv._TARGETS_CACHE["at"] = time.monotonic() - (srv._TARGETS_CACHE_TTL + 1.0)
        srv._get_targets_cached()
        self.assertEqual(len(calls), 3, "targets 缓存超过 TTL 应重新扫描")

    def test_get_targets_fresh_bypasses_ttl_cache(self):
        calls = []
        srv._list_targets = lambda include_stats=True: (
            calls.append(include_stats) or [{"name": "new-%d" % len(calls)}]
        )
        first = srv._get_targets_cached()
        self.assertEqual(first[0]["name"], "new-1")
        # TTL 内普通读取仍命中缓存
        self.assertEqual(srv._get_targets_cached()[0]["name"], "new-1")
        # 显式 fresh 必须绕过 TTL 缓存重新扫描并回填缓存
        fresh = srv._get_targets_fresh()
        self.assertEqual(fresh[0]["name"], "new-2")
        self.assertEqual(srv._get_targets_cached()[0]["name"], "new-2")
        self.assertEqual(len(calls), 2, "fresh 扫描应立即看到刚创建的项目")


if __name__ == "__main__":
    unittest.main()