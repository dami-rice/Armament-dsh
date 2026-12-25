# -*- coding: utf-8 -*-
"""0.8.7: campaign 时间盒提前告警单元测试。"""
import os
import time
import unittest
from unittest import mock
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import campaign  # noqa: E402


class CampaignTimeboxWarningTests(unittest.TestCase):
    def test_warning_within_default_threshold(self):
        now = time.time()
        data = {"status": "RUNNING", "max_minutes": 120, "started_ts": now - (120 * 60 - 300)}
        w = campaign._timebox_warning(data, now=now)
        self.assertIsNotNone(w)
        self.assertEqual(w["code"], "CAMPAIGN_TIMEBOX_SOON")
        self.assertEqual(w["threshold_seconds"], 600)
        self.assertGreaterEqual(w["remaining_seconds"], 295)
        self.assertLessEqual(w["remaining_seconds"], 305)
        self.assertIn("PAUSED_TIME", w["reason"])

    def test_no_warning_outside_threshold_or_expired(self):
        now = time.time()
        far = {"status": "RUNNING", "max_minutes": 120, "started_ts": now - (120 * 60 - 900)}
        self.assertIsNone(campaign._timebox_warning(far, now=now))
        expired = {"status": "RUNNING", "max_minutes": 120, "started_ts": now - 121 * 60}
        self.assertIsNone(campaign._timebox_warning(expired, now=now))
        self.assertIsNone(campaign._timebox_warning({"max_minutes": 0, "started_ts": now}, now=now))

    def test_env_override_threshold(self):
        now = time.time()
        data = {"status": "RUNNING", "max_minutes": 120, "started_ts": now - (120 * 60 - 20)}
        with mock.patch.dict(os.environ, {"APF_CAMPAIGN_TIMEBOX_WARN_SEC": "30"}):
            w = campaign._timebox_warning(data, now=now)
            self.assertIsNotNone(w)
            self.assertEqual(w["threshold_seconds"], 30)
        with mock.patch.dict(os.environ, {"APF_CAMPAIGN_TIMEBOX_WARN_SEC": "10"}):
            self.assertIsNone(campaign._timebox_warning(data, now=now))


if __name__ == "__main__":
    unittest.main(verbosity=2)