# -*- coding: utf-8 -*-
"""0.8.8：campaign 时间盒实时判定、可选启用、续期语义与面板控制路由回归。"""
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
UNIT_DIR = Path(__file__).resolve().parent
if str(UNIT_DIR) not in sys.path:
    sys.path.insert(0, str(UNIT_DIR))

import campaign  # noqa: E402
import _sandbox as sb_mod  # noqa: E402


class CampaignLiveTimeboxTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="apf-camp-088-")
        self.addCleanup(self._tmp.cleanup)
        self.target = Path(self._tmp.name) / "proj"
        self.target.mkdir(parents=True, exist_ok=True)
        self._old_ws = os.environ.get("APF_WORKSPACE")
        os.environ["APF_WORKSPACE"] = self._tmp.name
        self.addCleanup(self._restore_ws)

    def _restore_ws(self):
        if self._old_ws is None:
            os.environ.pop("APF_WORKSPACE", None)
        else:
            os.environ["APF_WORKSPACE"] = self._old_ws

    def _campaign_path(self):
        return self.target / "campaign.json"

    def _patch_campaign(self, **updates):
        data = json.loads(self._campaign_path().read_text(encoding="utf-8"))
        data.update(updates)
        self._campaign_path().write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return data

    def test_guard_and_status_live_expire_without_tick(self):
        campaign.start(str(self.target), max_minutes=120)
        started = time.time() - 121 * 60
        self._patch_campaign(started_ts=started)  # 存储状态仍是 RUNNING，模拟 DSH 无 ticker

        g = campaign.guard(str(self.target))
        self.assertFalse(g["ok"])
        self.assertEqual(g["code"], "CAMPAIGN_PAUSED_TIME")
        self.assertEqual(g["state"], "PAUSED_TIME")
        self.assertGreaterEqual(g["elapsed_minutes"], 121.0)

        st = campaign.status(str(self.target))
        self.assertEqual(st["effective_status"], "PAUSED_TIME",
                         "live 时间盒到期时 status 必须显示 PAUSED_TIME，而非 STALE")
        self.assertFalse(st["guard_ok"])
        self.assertTrue(st["timebox"]["enabled"])
        self.assertTrue(st["timebox"]["expired"])
        self.assertEqual(st["timebox"]["remaining_minutes"], 0.0)

    def test_resume_with_extend_preserves_elapsed_and_adds_cap(self):
        campaign.start(str(self.target), max_minutes=120)
        started = time.time() - 121 * 60
        self._patch_campaign(started_ts=started)

        out = campaign.resume(str(self.target), by="user", extend_minutes=60)
        self.assertEqual(out["status"], "RUNNING")
        self.assertEqual(out["max_minutes"], 180)
        self.assertAlmostEqual(float(out["started_ts"]), started, delta=1.0)
        self.assertEqual(out["timebox_resets"] if "timebox_resets" in out else 0, 0)
        self.assertTrue(campaign.guard(str(self.target))["ok"],
                        "上限 120+60 分钟后，已用 121 分钟应恢复放行")

    def test_resume_without_extend_starts_new_round(self):
        campaign.start(str(self.target), max_minutes=120)
        old_started = time.time() - 121 * 60
        self._patch_campaign(started_ts=old_started)

        out = campaign.resume(str(self.target), by="user", extend_minutes=0)
        self.assertEqual(out["status"], "RUNNING")
        self.assertEqual(out["max_minutes"], 120)
        self.assertGreater(float(out["started_ts"]), old_started + 1000)
        self.assertEqual(int(out.get("timebox_resets") or 0), 1)
        self.assertTrue(campaign.guard(str(self.target))["ok"])

    def test_resume_stopped_after_timebox_expiry_resets_round(self):
        campaign.start(str(self.target), max_minutes=120)
        old_started = time.time() - 121 * 60
        self._patch_campaign(started_ts=old_started)
        campaign.stop(str(self.target), by="user")
        out = campaign.resume(str(self.target), by="user", extend_minutes=0)
        self.assertEqual(out["status"], "RUNNING")
        self.assertGreater(float(out["started_ts"]), old_started + 1000)
        self.assertTrue(campaign.guard(str(self.target))["ok"])

    def test_extend_running_and_enable_unbounded(self):
        campaign.start(str(self.target), max_minutes=120)
        started = time.time() - 60 * 60
        self._patch_campaign(started_ts=started)
        out = campaign.extend(str(self.target), minutes=30, by="user")
        self.assertEqual(out["max_minutes"], 150)
        self.assertAlmostEqual(float(out["started_ts"]), started, delta=1.0)
        self.assertEqual(out["status"], "RUNNING")

        # 未启用时间盒（max_minutes=0）的 campaign 可通过 extend 开启
        os.remove(self._campaign_path())
        campaign.start(str(self.target), max_minutes=0)
        out2 = campaign.extend(str(self.target), minutes=120, by="user")
        self.assertEqual(out2["max_minutes"], 120)
        self.assertTrue(campaign.guard(str(self.target))["ok"])

    def test_extend_paused_time_rejected_with_resume_hint(self):
        campaign.start(str(self.target), max_minutes=120)
        self._patch_campaign(started_ts=time.time() - 121 * 60)
        with self.assertRaises(ValueError) as cm:
            campaign.extend(str(self.target), minutes=60, by="user")
        self.assertIn("campaign resume", str(cm.exception))
        self.assertIn("--extend-minutes", str(cm.exception))

    def test_extend_worker_scope_rejected(self):
        campaign.start(str(self.target), max_minutes=120)
        with self.assertRaises(ValueError):
            campaign.extend(str(self.target), minutes=60, by="worker-1")


class DashboardCampaignRouteTests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox("apf-camp-route-088-")
        self.addCleanup(self.sb.close)

    def _headers_ui(self, d):
        return {"X-APF-Dashboard-Token": d.ui_token, "Content-Type": "application/json",
                "Origin": f"http://127.0.0.1:{d.port}"}

    def _post(self, d, path, payload):
        st, _hdrs, raw = sb_mod.raw_http(
            d.port, "POST", path, headers=self._headers_ui(d),
            body=json.dumps(payload, ensure_ascii=False))
        try:
            js = json.loads(raw.decode("utf-8", "replace") or "{}")
        except Exception:
            js = {"_raw": raw.decode("utf-8", "replace")[:400]}
        return st, js

    def test_campaign_routes_start_extend_stop_resume(self):
        t = self.sb.target("camp-route")
        sb_mod.write_project(t, host="example.com", port=443, scheme="https",
                             allowed_methods=["GET", "HEAD", "OPTIONS"])
        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace,
                                   mode="managed", default_target=t)
        self.addCleanup(d.stop)

        st, js = self._post(d, "/api/campaign/start", {"target": str(t), "max_minutes": 120})
        self.assertEqual(st, 200, js)
        self.assertTrue(Path(t, "campaign.json").exists())
        self.assertEqual(json.loads(Path(t, "campaign.json").read_text(encoding="utf-8"))["max_minutes"], 120)

        st, js = self._post(d, "/api/campaign/extend", {"target": str(t), "minutes": 60})
        self.assertEqual(st, 200, js)
        data = json.loads(Path(t, "campaign.json").read_text(encoding="utf-8"))
        self.assertEqual(data["max_minutes"], 180)

        # 插件面板读取的 v2 snapshot 必须带 campaign/timebox/paused_reason 等展示字段
        st_s, _h, raw_s = sb_mod.raw_http(
            d.port, "GET", f"/api/snapshot?t={t}",
            headers={"X-APF-Dashboard-Token": d.ui_token, "Host": f"localhost:{d.port}"})
        self.assertEqual(st_s, 200, raw_s[:200])
        snap = json.loads(raw_s.decode("utf-8", "replace") or "{}")
        proj = snap.get("project") or {}
        self.assertTrue(proj.get("campaign_present"))
        self.assertTrue((proj.get("timebox") or {}).get("enabled"))
        self.assertEqual((proj.get("timebox") or {}).get("max_minutes"), 180)
        self.assertTrue(str(proj.get("campaign_status_cn") or ""))
        self.assertTrue(snap.get("banner"))
        self.assertEqual(((snap.get("debug") or {}).get("campaign") or {}).get("timebox", {}).get("max_minutes"), 180)

        st, js = self._post(d, "/api/campaign/stop", {"target": str(t), "by": "worker-1"})
        self.assertEqual(st, 200, js)
        self.assertEqual(json.loads(Path(t, "campaign.json").read_text(encoding="utf-8"))["status"], "STOPPED")

        st, js = self._post(d, "/api/campaign/resume", {"target": str(t), "extend_minutes": 60, "by": "worker-1"})
        self.assertEqual(st, 200, js)
        data = json.loads(Path(t, "campaign.json").read_text(encoding="utf-8"))
        self.assertEqual(data["status"], "RUNNING")
        self.assertEqual(data["max_minutes"], 240)
        self.assertEqual(data["stop_by"], "")


if __name__ == "__main__":
    unittest.main()