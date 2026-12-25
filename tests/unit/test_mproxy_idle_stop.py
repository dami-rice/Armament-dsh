# -*- coding: utf-8 -*-
"""capture.idle_stop 与 dashboard 空闲看门狗单元测试。

纯文件系统沙箱测试（不启动 mitmdump、不触碰系统代理/PAC）。
"""
import json
import os
from pathlib import Path
import shutil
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

from capture import idle_stop  # noqa: E402


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts))


class _Base(unittest.TestCase):
    def setUp(self):
        self._tmp = Path(tempfile.mkdtemp(prefix="apf-idle-stop-test-"))
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _target(self, name="proj"):
        d = self._tmp / name
        (d / "inventory" / "proxy-logs").mkdir(parents=True, exist_ok=True)
        return d

    def _write_recorder(self, target, status="running", port=18080, started_at=None):
        state = {
            "schema": "capture-recorder/v2", "status": status, "pid": 999999,
            "listen": "127.0.0.1:%d" % port, "host": "127.0.0.1", "port": port,
            "target": str(target), "started_at": started_at or _iso(time.time()),
        }
        p = target / "inventory" / "proxy-logs" / "recorder.json"
        p.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
        return p

    def _touch(self, target, rel, ts):
        p = target / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("{}\n", encoding="utf-8")
        os.utime(p, (ts, ts))
        return p

    def _make_idle_target(self, name, now, idle_ago=1200):
        """所有活动信号都停在 now-idle_ago。"""
        t = self._target(name)
        ts = now - idle_ago
        rec = self._write_recorder(t, started_at=_iso(ts))
        os.utime(rec, (ts, ts))
        for rel in idle_stop.SIGNAL_FILES:
            self._touch(t, rel, ts)
        return t


class IdleStopEnvTests(_Base):
    def test_env_timeout_parsing(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(idle_stop.ENV_IDLE, None)
            self.assertEqual(idle_stop.timeout_sec(), 600.0, "默认空闲超时应为 600 秒")
        with mock.patch.dict(os.environ, {idle_stop.ENV_IDLE: "120"}):
            self.assertEqual(idle_stop.timeout_sec(), 120.0)
        for word in ("0", "off", "false", "no", "disabled", "none", ""):
            with mock.patch.dict(os.environ, {idle_stop.ENV_IDLE: word}):
                if word == "":
                    self.assertEqual(idle_stop.timeout_sec(), 600.0, "空串按未设置取默认值")
                else:
                    self.assertEqual(idle_stop.timeout_sec(), 0.0, "%r 应关闭空闲自动停" % word)
        with mock.patch.dict(os.environ, {idle_stop.ENV_IDLE: "abc"}):
            self.assertEqual(idle_stop.timeout_sec(), 600.0, "非法值回退默认")

    def test_check_interval_parsing(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(idle_stop.ENV_CHECK, None)
            self.assertEqual(idle_stop.check_interval_sec(), 60.0)
        with mock.patch.dict(os.environ, {idle_stop.ENV_CHECK: "15"}):
            self.assertEqual(idle_stop.check_interval_sec(), 15.0)
        with mock.patch.dict(os.environ, {idle_stop.ENV_CHECK: "0.2"}):
            self.assertEqual(idle_stop.check_interval_sec(), 1.0, "检查周期下限 1 秒")
        with mock.patch.dict(os.environ, {idle_stop.ENV_CHECK: "off"}):
            self.assertEqual(idle_stop.check_interval_sec(), 60.0)


class IdleStopEvaluateTests(_Base):
    def test_non_running_or_missing_recorder_not_due(self):
        t = self._target("idle-none")
        ev = idle_stop.evaluate(t, timeout_sec=600, now=time.time())
        self.assertFalse(ev["running"])
        self.assertFalse(ev["due"])
        self._write_recorder(t, status="stopped")
        ev2 = idle_stop.evaluate(t, timeout_sec=600, now=time.time())
        self.assertFalse(ev2["running"])
        self.assertFalse(ev2["due"])

    def test_fresh_flow_keeps_mproxy_alive(self):
        now = time.time()
        t = self._target("fresh")
        rec = self._write_recorder(t, started_at=_iso(now - 1200))
        os.utime(rec, (now - 1200, now - 1200))
        for rel in idle_stop.SIGNAL_FILES:
            self._touch(t, rel, now - 1200)
        # 最近一条流量写入 → 活跃
        self._touch(t, idle_stop.SIGNAL_FILES[0], now - 30)
        ev = idle_stop.evaluate(t, timeout_sec=600, now=now)
        self.assertTrue(ev["running"])
        self.assertFalse(ev["busy"])
        self.assertFalse(ev["due"], "30 秒前还有新流量，不应判定空闲")
        self.assertLess(ev["idle_sec"], 60)

    def test_idle_past_timeout_is_due(self):
        now = time.time()
        t = self._make_idle_target("idle", now, idle_ago=1200)
        ev = idle_stop.evaluate(t, timeout_sec=600, now=now)
        self.assertTrue(ev["running"])
        self.assertFalse(ev["busy"])
        self.assertTrue(ev["due"], "超过 600 秒无任何活动应判定 due")
        self.assertGreaterEqual(ev["idle_sec"], 1100)

    def test_busy_exec_inflight_blocks_stop(self):
        now = time.time()
        t = self._make_idle_target("inflight", now, idle_ago=1200)
        act = t / idle_stop.ACTIVITY_REL
        act.write_text(json.dumps({
            "exec_last_at": now, "exec_inflight": 1, "browser_sessions": 0, "updated_at": now,
        }), encoding="utf-8")
        ev = idle_stop.evaluate(t, timeout_sec=600, now=now + 3000)
        self.assertTrue(ev["busy"])
        self.assertEqual(ev["busy_reason"], "exec_inflight")
        self.assertFalse(ev["due"], "在途 exec 期间（未超 1 小时陈旧阈值）不可自动停")

    def test_stale_exec_inflight_does_not_block_forever(self):
        now = time.time()
        t = self._make_idle_target("stale-inflight", now, idle_ago=1200)
        old = now - 7200  # > INFLIGHT_STALE_SEC(3600)
        (t / idle_stop.ACTIVITY_REL).write_text(json.dumps({
            "exec_last_at": old, "exec_inflight": 1, "browser_sessions": 0, "updated_at": old,
        }), encoding="utf-8")
        ev = idle_stop.evaluate(t, timeout_sec=600, now=now)
        self.assertFalse(ev["busy"], "陈旧的 exec_inflight 计数不应永久阻塞")
        self.assertTrue(ev["due"])

    def test_busy_browser_session_blocks_stop(self):
        now = time.time()
        t = self._make_idle_target("browser", now, idle_ago=1200)
        (t / idle_stop.ACTIVITY_REL).write_text(json.dumps({
            "exec_last_at": now - 1200, "exec_inflight": 0, "browser_sessions": 1, "updated_at": now,
        }), encoding="utf-8")
        ev = idle_stop.evaluate(t, timeout_sec=600, now=now + 1800)
        self.assertTrue(ev["busy"])
        self.assertEqual(ev["busy_reason"], "browser_sessions")
        self.assertFalse(ev["due"])
        # 超过 2 小时仍未更新 → 视为陈旧，不再阻塞
        ev2 = idle_stop.evaluate(t, timeout_sec=600, now=now + idle_stop.BROWSER_STALE_SEC + 60)
        self.assertFalse(ev2["busy"])
        self.assertTrue(ev2["due"])

    def test_recent_exec_resets_idle_timer(self):
        now = time.time()
        t = self._make_idle_target("exec-recent", now, idle_ago=1200)
        (t / idle_stop.ACTIVITY_REL).write_text(json.dumps({
            "exec_last_at": now - 60, "exec_inflight": 0, "browser_sessions": 0, "updated_at": now - 60,
        }), encoding="utf-8")
        ev = idle_stop.evaluate(t, timeout_sec=600, now=now)
        self.assertFalse(ev["due"], "1 分钟前刚执行过 armament_exec，不应判定空闲")
        self.assertLess(ev["idle_sec"], 120)
        # 再等 600 秒 → due
        ev2 = idle_stop.evaluate(t, timeout_sec=600, now=now + 600)
        self.assertTrue(ev2["due"])


class IdleStopSweepTests(_Base):
    def test_sweep_stops_only_idle_running_targets(self):
        now = time.time()
        idle = self._make_idle_target("sweep-idle", now, idle_ago=1200)
        fresh = self._target("sweep-fresh")
        rec = self._write_recorder(fresh, started_at=_iso(now))
        os.utime(rec, (now, now))
        self._touch(fresh, idle_stop.SIGNAL_FILES[0], now - 5)
        busy = self._make_idle_target("sweep-busy", now, idle_ago=1200)
        (busy / idle_stop.ACTIVITY_REL).write_text(json.dumps({
            "exec_last_at": now, "exec_inflight": 1, "browser_sessions": 0, "updated_at": now,
        }), encoding="utf-8")
        stopped = []

        res = idle_stop.sweep_targets(
            [idle, fresh, busy, idle, self._tmp / "missing"],
            timeout_sec=600, now=now, stop_fn=lambda p: stopped.append(p),
        )
        self.assertEqual(stopped, [str(idle.resolve())], "只应停止空闲且无在途 exec 的目标")
        self.assertEqual(len(res["stopped"]), 1)
        self.assertEqual(res["stopped"][0]["reason"], "idle_timeout")
        self.assertGreaterEqual(res["stopped"][0]["idle_sec"], 1100)
        self.assertEqual(len(res["busy"]), 1)
        self.assertEqual(res["busy"][0]["reason"], "exec_inflight")
        self.assertEqual(res["checked"], 4, "重复路径去重；不存在的目录仍计入 checked 但不报错")
        log = idle / idle_stop.IDLE_LOG_REL
        self.assertTrue(log.is_file(), "自动停后应追加 idle-stop.jsonl 审计日志")
        line = json.loads(log.read_text(encoding="utf-8").strip().splitlines()[-1])
        self.assertEqual(line["port"], 18080)
        self.assertEqual(line["reason"], "idle_timeout")

    def test_sweep_disabled_when_timeout_zero(self):
        now = time.time()
        t = self._make_idle_target("sweep-off", now, idle_ago=5000)
        called = []
        res = idle_stop.sweep_targets([t], timeout_sec=0, now=now, stop_fn=lambda p: called.append(p))
        self.assertEqual(res.get("skipped"), "disabled")
        self.assertEqual(called, [])
        self.assertFalse((t / idle_stop.IDLE_LOG_REL).exists())

    def test_sweep_records_stop_error_without_crashing(self):
        now = time.time()
        t = self._make_idle_target("sweep-err", now, idle_ago=1200)

        def boom(_p):
            raise RuntimeError("stop failed")

        res = idle_stop.sweep_targets([t], timeout_sec=600, now=now, stop_fn=boom)
        self.assertEqual(res["stopped"], [])
        self.assertEqual(len(res["errors"]), 1)
        self.assertIn("stop failed", res["errors"][0]["error"])


class DashboardWatchdogHookTests(_Base):
    def test_server_sweep_once_uses_config_target_and_stop_fn(self):
        from dashboard import server as srv
        now = time.time()
        t = self._make_idle_target("srv-idle", now, idle_ago=1200)
        old_target = srv._CONFIG.get("target")
        old_ws = srv._CONFIG.get("workspace")
        stopped = []
        try:
            srv._CONFIG["target"] = str(t)
            srv._CONFIG["workspace"] = ""
            with mock.patch.dict(os.environ, {idle_stop.ENV_IDLE: "600"}):
                res = srv._mproxy_idle_sweep_once(now=now, stop_fn=lambda p: stopped.append(p))
            self.assertTrue(res.get("ok"))
            self.assertEqual(stopped, [str(t.resolve())], "看门狗单次扫描应命中配置的当前 target 并触发 stop")
        finally:
            srv._CONFIG["target"] = old_target or ""
            srv._CONFIG["workspace"] = old_ws or ""

    def test_server_sweep_once_disabled_by_env(self):
        from dashboard import server as srv
        with mock.patch.dict(os.environ, {idle_stop.ENV_IDLE: "off"}):
            res = srv._mproxy_idle_sweep_once()
        self.assertEqual(res.get("skipped"), "disabled")

    def test_dal_capture_status_exposes_idle_fields(self):
        from dashboard import dal
        now = time.time()
        t = self._make_idle_target("dal-idle", now, idle_ago=1200)
        with mock.patch.dict(os.environ, {idle_stop.ENV_IDLE: "600"}):
            st = dal._collect_capture_status(t)
        self.assertEqual(st.get("recorder_status"), "running")
        self.assertEqual(st.get("idle_timeout_sec"), 600)
        self.assertTrue(st.get("last_activity_at"), "快照应暴露最近活动时间供只读徽标展示")
        self.assertIn(st.get("busy"), (False, True))
        self.assertIn("busy_reason", st)


if __name__ == "__main__":
    unittest.main()