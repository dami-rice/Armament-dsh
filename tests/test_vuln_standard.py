#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DSH 漏洞标准回归测试（unittest，无需 pytest）。

覆盖：内置标准、覆盖层校验与合并、目标级自定义标准生效/回退/重置、
reportable 门槛、定级调整、排除词、DSH 回写 segments 持久化。
"""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reporting import standard as std  # noqa: E402
from dashboard import actions  # noqa: E402
import state  # noqa: E402


def make_target():
    t = Path(tempfile.mkdtemp(prefix="dsh-std-test-"))
    (t / "reports").mkdir()
    (t / "reports" / "proof.txt").write_text("proof\n", encoding="utf-8")
    return t


def sample_finding(**overrides):
    f = {
        "id": "F-1", "status": "confirmed", "category": "sqli",
        "title": "SQL 注入", "note": "", "evidence": ["reports/proof.txt"],
        "gate": {"segments": {
            "entry": "GET /a?id=1 无认证",
            "controllability": "id=1' and '1'='1 正常，id=1' and '1'='2 返回空",
            "sink": "布尔盲注可逐位读取数据库版本",
        }},
    }
    f.update(overrides)
    return f


class StandardTests(unittest.TestCase):
    def setUp(self):
        self.target = make_target()

    def tearDown(self):
        shutil.rmtree(self.target, ignore_errors=True)

    def test_builtin_defaults(self):
        info = std.resolve(self.target)
        self.assertEqual(info["source"], "builtin")
        self.assertEqual(info["standard"]["id"], "dsh")
        self.assertEqual(info["standard"]["required_segments"], ["entry", "controllability", "sink"])
        self.assertEqual(list(info["standard"]["levels"].keys()), ["critical", "high", "medium", "low", "info"])
        self.assertEqual(std.evaluate(str(self.target), sample_finding(category="rce"))["severity_final"], "critical")

    def test_validate_rejects_unknown_and_bad_schema(self):
        bad = {"schema": "vuln-standard/v1", "required_segments": ["entry", "nope"]}
        out = std.validate_input(bad)
        self.assertFalse(out["valid"])
        self.assertTrue(any("nope" in e for e in out["errors"]))
        out2 = std.validate_input({"required_segments": ["entry"]})
        self.assertFalse(out2["valid"])
        self.assertTrue(any("schema" in e for e in out2["errors"]))
        out3 = std.validate_input({"schema": "vuln-standard/v1", "unknown": 1})
        self.assertFalse(out3["valid"])
        self.assertTrue(any("未知字段" in e for e in out3["errors"]))

    def test_custom_overlay_set_resolve_and_reset(self):
        overlay = {
            "schema": "vuln-standard/v1", "id": "team-x", "name": "团队 X", "version": "2.0",
            "based_on": "dsh@1.0",
            "required_segments": ["entry", "sink"],
            "reportable": {"min_severity": "medium", "exclude_keywords": ["测试环境"]},
            "grading": {"category_defaults": {"info-disclosure": "low"}},
        }
        res = std.set_custom(self.target, overlay, by="tester", reexport=False)
        self.assertTrue(res["ok"])
        self.assertEqual(res["standard"]["source"], "custom")
        self.assertEqual(res["standard"]["required_segments"], ["entry", "sink"])
        self.assertEqual(res["standard"]["grading"]["default_level"], "medium")  # 继承默认
        self.assertTrue((self.target / "vuln-standard.json").is_file())
        self.assertTrue((self.target / "ops" / "standard-audit.jsonl").is_file())

        # 自定义标准只要求 entry+sink：缺 controllability 仍可报告
        f = sample_finding(gate={"segments": {"entry": "e", "sink": "s"}})
        ev = std.evaluate(str(self.target), f)
        self.assertTrue(ev["reportable"])
        self.assertEqual(ev["severity_final"], "high")

        # 非法自定义文件回退内置并报错
        (self.target / "vuln-standard.json").write_text("{broken", encoding="utf-8")
        info = std.resolve(self.target)
        self.assertEqual(info["source"], "builtin-fallback")
        self.assertIn("自定义漏洞标准无效", info["error"])

        # reset 删除并恢复内置
        out = std.reset_custom(self.target, by="tester", reexport=False)
        self.assertTrue(out["removed"])
        self.assertEqual(out["standard"]["source"], "builtin")

    def test_reportable_requires_all_segments_and_evidence_and_severity(self):
        t = str(self.target)
        ev = std.evaluate(t, sample_finding())
        self.assertTrue(ev["reportable"])
        self.assertEqual(ev["severity_final"], "high")

        missing = std.evaluate(t, sample_finding(gate={"segments": {"entry": "e", "sink": "s"}}))
        self.assertFalse(missing["reportable"])
        self.assertEqual(missing["missing_segments"], ["controllability"])
        self.assertIn("三段证据不齐", missing["reasons"][0])

        no_ev = std.evaluate(t, sample_finding(evidence=[]))
        self.assertFalse(no_ev["reportable"])
        self.assertTrue(any("evidence_json 为空" in r for r in no_ev["reasons"]))

        missing_file = std.evaluate(t, sample_finding(evidence=["reports/missing.txt"]))
        self.assertFalse(missing_file["reportable"])

        info = std.evaluate(t, sample_finding(category="info"))
        self.assertFalse(info["reportable"])  # info 低于 min_severity=low
        self.assertEqual(info["severity_final"], "info")

        downgraded = std.evaluate(t, sample_finding(auth_required=True, conditional=True))
        self.assertEqual(downgraded["severity_final"], "low")
        bulk = std.evaluate(t, sample_finding(gate={**sample_finding()["gate"], "pii_level": "bulk"}))
        self.assertEqual(bulk["severity_final"], "critical")

    def test_custom_exclude_keywords_and_min_severity(self):
        std.set_custom(self.target, {
            "schema": "vuln-standard/v1", "id": "team-x", "name": "X", "version": "1.0",
            "reportable": {"min_severity": "medium", "exclude_keywords": ["测试环境"]},
            "grading": {"category_defaults": {"info-disclosure": "low"}},
        }, reexport=False)
        ev = std.evaluate(str(self.target), sample_finding(
            category="info-disclosure", title="测试环境信息泄露", summary="测试环境返回版本信息"))
        self.assertFalse(ev["reportable"])
        self.assertEqual(ev["severity_final"], "low")
        self.assertTrue(any("排除词" in r for r in ev["reasons"]))
        self.assertTrue(any("低于可报告最低等级" in r for r in ev["reasons"]))

    def test_record_segments_persisted_to_gate(self):
        out = actions.dsh_record(str(self.target), intent_id="", agent="dsh:router", kind="finding", payload={
            "title": "测试 SQL 注入", "summary": "端点 /a 参数 id 存在注入",
            "category": "sqli", "severity": "high", "endpoint": "GET /a?id=1", "evidence": [],
            "segments": {"entry": "GET /a?id=1 无认证", "controllability": "1=1 与 1=2 差分", "sink": "响应返回数据库版本"},
        })
        self.assertTrue(out["ok"])
        conn = state.connect(self.target)
        try:
            row = conn.execute("SELECT status, gate_json, reportable FROM findings WHERE id=?", (out["finding_id"],)).fetchone()
        finally:
            conn.close()
        self.assertEqual(row["status"], "open_proof_gap")
        gate = json.loads(row["gate_json"] or "{}")
        self.assertEqual(gate.get("segments", {}).get("sink"), "响应返回数据库版本")
        self.assertEqual(gate.get("missing_segments"), [])
        self.assertEqual(row["reportable"], 0)

    def test_actions_dsh_standard_crud(self):
        show = actions.dsh_standard(str(self.target), action="show")
        self.assertEqual(show["standard"]["source"], "builtin")
        val = actions.dsh_standard(str(self.target), action="validate", standard=json.dumps({
            "schema": "vuln-standard/v1", "reportable": {"min_severity": "high"}}))
        self.assertTrue(val["valid"])
        act = actions.dsh_standard(str(self.target), action="set", by="tester", standard=json.dumps({
            "schema": "vuln-standard/v1", "id": "team-x", "name": "X", "version": "1.0",
            "reportable": {"min_severity": "high"}}))
        self.assertEqual(act["standard"]["source"], "custom")
        self.assertEqual(act["standard"]["reportable"]["min_severity"], "high")
        reset = actions.dsh_standard(str(self.target), action="reset", by="tester")
        self.assertTrue(reset["removed"])
        self.assertEqual(reset["standard"]["source"], "builtin")


if __name__ == "__main__":
    unittest.main(verbosity=2)