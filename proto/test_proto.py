# -*- coding: utf-8 -*-
"""M7–M13 定向测试；不依赖真实目标，不跑全量 tests_v805。"""
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from proto import bypass, gates, inventory, mission_ext, queue, report, roles, paths

GUIDELINES = """# 工作守则
- 只测 scope 内资产
- 不删除数据
- 不爆破
# 其它
- 无关
"""


def _write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


def _write_jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
                    encoding="utf-8")


def seed(root, n_api=11):
    root = Path(root)
    _write_json(root / "scope.json", {"hosts": ["example.test"]})
    rows = [
        {"url": "http://example.test/admin", "methods": ["GET"], "category": "page",
         "content_types": ["text/html"], "params": ["q"], "request_count": 1},
        {"url": "http://example.test/index.html", "methods": ["GET"], "category": "page",
         "content_types": ["text/html"], "params": [], "request_count": 1},
    ]
    for i in range(n_api):
        rows.append({"url": "http://example.test/api/item%d" % i, "methods": ["GET", "POST"],
                     "category": "api", "content_types": ["application/json"],
                     "params": ["id"], "request_count": 1})
    for i in range(16):
        rows.append({"url": "http://example.test/p%d.html" % i, "methods": ["GET"],
                     "category": "page", "content_types": ["text/html"], "params": [],
                     "request_count": 1})
    rows.append({"url": "http://example.test/app.js", "methods": ["GET"],
                 "category": "js", "content_types": ["application/javascript"], "params": [],
                 "request_count": 1})
    _write_jsonl(root / "inventory" / "proxy-logs" / "url_index.jsonl", rows)
    _write_jsonl(root / "threats.jsonl", [{
        "id": "T1", "url": "http://example.test/admin",
        "verification_status": "pending", "title": "后台可疑"}])
    _write_json(root / "auth" / "sessions.json", {"sessions": [
        {"slot": "anon", "session_valid": True},
        {"slot": "admin", "session_valid": True},
        {"slot": "merchant1", "session_valid": True},
    ]})
    inventory.build(root)
    entries = inventory.entries(root)
    for e in entries:
        if e.get("category") in ("page", "api"):
            _write_json(root / "evidence" / "permission" / (e["url_id"] + ".json"),
                        {"url_id": e["url_id"], "anonymous": "denied", "user": "limited",
                         "admin": "allowed", "merchant": "limited"})
        if int(e.get("param_count") or 0) > 0:
            _write_json(root / "vuln-matrix" / (e["url_id"] + ".json"), {
                "schema": "vuln-matrix/v1",
                "entries": [{"url_id": e["url_id"], "param": p, "status": "filtered",
                              "test_class": "xss", "note": "waf",
                              "evidence": "ev/waf-%s" % p, "tests": ["xss-basic"]}
                            for p in e.get("param_names") or []]})
    _write_jsonl(root / "graph.jsonl", [{
        "id": "F1", "kind": "finding", "state": "confirmed",
        "payload": {"status": "confirmed", "title": "反射 XSS", "url": "http://example.test/admin?q=1",
                    "severity": "medium", "verification": {"result": "confirmed"}}}])
    mission_ext.init(root, text=GUIDELINES, security_level="medium", force=True)
    m = mission_ext.load(root)
    m["budget_limit"] = 0
    _write_json(root / "mission.json", m)
    roles.ensure(root)
    # P2/P5：给每个 page 一份浏览器 HTML + 截图，JS 标记已读；否则新门禁会报
    # PAGE_HTML_MISSING / BROWSER_ACCESS_MISSING / JS_NOT_READ。
    access = {}
    for e in entries:
        cat = str(e.get("category") or "")
        uid = e["url_id"]
        if cat == "page":
            hp = root / "evidence" / "pages-html" / ("%s.html" % uid)
            hp.parent.mkdir(parents=True, exist_ok=True)
            hp.write_text("<html>fixture</html>", encoding="utf-8")
            sp = root / "evidence" / "screenshots" / ("%s.png" % uid)
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_bytes(b"png")
            access[e["url"]] = {"html_path": str(hp), "parsed": True,
                                "browser_via": "chrome", "html_sha": paths.safe_id("fixture", "", 16),
                                "screenshot": str(sp)}
        elif cat == "js":
            access[e["url"]] = {"js_read": True, "download_status": "ok", "fully_read": True}
    _write_json(root / "inventory" / "browser-access.json", access)
    inventory.build(root)
    return root


class ProtoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = seed(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_inventory_and_queue_priority(self):
        inv = inventory.load(self.root)
        self.assertGreaterEqual(inv["count"], 20)
        q = queue.build(self.root)
        kinds = [b["kind"] for b in q["batches"]]
        self.assertEqual(kinds[0], "threat")
        threat = q["batches"][0]
        self.assertLessEqual(len(threat["url_ids"]), 5)
        param = [b for b in q["batches"] if b["kind"] == "param"]
        self.assertTrue(param)
        self.assertLessEqual(len(param[0]["url_ids"]), 5)
        plain = [b for b in q["batches"] if b["kind"] == "plain"]
        self.assertTrue(plain)
        self.assertEqual(len(plain[0]["url_ids"]), 15)
        hint = threat["chain_hint"]
        self.assertIn("不要读取", hint["note"])
        self.assertNotIn("confirmed", json.dumps(hint, ensure_ascii=False))

    def test_claim_atomic_and_triple(self):
        q = queue.build(self.root)
        plain = [b for b in q["batches"] if b["kind"] == "plain"][0]
        self.assertGreaterEqual(len(plain["url_ids"]), 3)
        for i, uid in enumerate(plain["url_ids"][:3], 1):
            c = queue.claim(self.root, plain["id"], uid, "worker-%d" % i, "anon")
            self.assertEqual(c["intent_id"], plain["id"])
        with self.assertRaises(RuntimeError):
            queue.claim(self.root, plain["id"], plain["url_ids"][0], "worker-1", "anon")
        with self.assertRaises(ValueError):
            queue.claim(self.root, plain["id"], plain["url_ids"][3], "worker-4", "anon")
        p = queue.tmp_path(self.root, plain["url_ids"][0], plain["id"])
        self.assertIn(plain["url_ids"][0], str(p))
        queue.record_result(self.root, plain["id"], plain["url_ids"][0], "", "no_finding",
                            evidence="ev/1")
        with self.assertRaises(RuntimeError):
            queue.record_result(self.root, plain["id"], plain["url_ids"][0], "", "no_finding")
        with self.assertRaises(RuntimeError):
            queue.record_result(self.root, plain["id"], plain["url_ids"][0], "id", "no_finding")
        queue.record_result(self.root, plain["id"], plain["url_ids"][1], "", "no_finding")

    def test_role_definitions_lease_and_respawn(self):
        roles.ensure(self.root)
        st = roles.status(self.root)
        self.assertEqual(len([d for d in st["definitions"] if d["slot"].startswith("worker")]), 3)
        lease = roles.issue(self.root, "Worker", agent="agent-old")
        self.assertTrue(lease["token"])
        fresh = roles.maybe_refresh(self.root, lease["token"], ttl=1800)
        self.assertFalse(fresh["refreshed"])
        # 把剩余时间压到 20% 以下，触发自动换租约。
        lp = Path(self.root) / "roles" / "leases.json"
        data = paths.read_json(lp, {}) or {}
        h = roles._hash(lease["token"])
        data["entries"][h]["expires_at"] = time.time() + 1
        data["entries"][h]["ttl"] = 10
        _write_json(lp, data)
        fresh = roles.maybe_refresh(self.root, lease["token"], ttl=1800)
        self.assertTrue(fresh["refreshed"])
        self.assertTrue(roles.token_valid(self.root, fresh["token"]))
        hb = roles.heartbeat(self.root, fresh["token"])
        self.assertIn("token", hb)
        resp = roles.respawn(self.root, "worker-2", agent="agent-new")
        self.assertEqual(resp["slot"], "worker-2")
        self.assertTrue(resp["token"])
        self.assertTrue(roles.health(self.root)["ok"])

    def test_gates_ack_and_hygiene(self):
        q = queue.build(self.root)
        self.assertEqual(gates.check(self.root, "breadth", actor="Worker")["blocking_count"], 0)
        self.assertEqual(gates.check(self.root, "mining", actor="Planner")["blocking_count"], 0)
        conv = gates.check(self.root, "convergence", actor="Body")
        self.assertGreater(conv["blocking_count"], 0)  # threats pending
        # 会话缺口可 ack，但只能 precondition_unmet。
        sp = Path(self.root) / "auth" / "sessions.json"
        data = paths.read_json(sp, {}) or {}
        data["sessions"] = [r for r in data["sessions"] if r["slot"] != "admin"]
        _write_json(sp, data)
        res = gates.check(self.root, "breadth", actor="Worker")
        self.assertTrue(any(b["code"] == "SESSION_GAP" for b in res["blocking"]))
        gates.ack(self.root, "breadth", "SESSION_GAP", match="admin",
                  reason_code="precondition_unmet", note="缺 admin 会话，breadth 残面")
        with self.assertRaises(ValueError):
            gates.ack(self.root, "breadth", "SESSION_GAP", match="admin",
                      reason_code="accepted_residual", note="错误 reason")
        res = gates.check(self.root, "breadth", actor="Verifier")
        self.assertEqual(res["blocking_count"], 0)
        # 矩阵缺失属于 hygiene，不允许 ack。
        with self.assertRaises(ValueError):
            gates.ack(self.root, "breadth", "PERMISSION_MATRIX_MISSING", match="x",
                      reason_code="accepted_residual", note="试图放行")

    def test_breadth_html_and_browser(self):
        # 删掉一个 page 的 HTML/截图，breadth 必须报 PAGE_HTML_MISSING；ack 后放行。
        page = [e for e in inventory.entries(self.root) if e.get("category") == "page"][0]
        hp = Path(page["html_path"])
        hp.unlink()
        res = gates.check(self.root, "breadth", actor="Worker")
        self.assertTrue(any(b["code"] == "PAGE_HTML_MISSING" for b in res["blocking"]))
        with self.assertRaises(ValueError):
            gates.ack(self.root, "breadth", "PAGE_HTML_MISSING", match=page["url_id"],
                      reason_code="not-a-reason", note="x")
        gates.ack(self.root, "breadth", "PAGE_HTML_MISSING", match=page["url_id"],
                  reason_code="precondition_unmet", note="页面被验证码挡住")
        gates.ack(self.root, "breadth", "BROWSER_ACCESS_MISSING", match=page["url_id"],
                  reason_code="precondition_unmet", note="无浏览器 UA，bib 待补")
        self.assertEqual(gates.check(self.root, "breadth", actor="Verifier")["blocking_count"], 0)

    def test_ack_whitelist(self):
        with self.assertRaises(ValueError):
            gates.ack(self.root, "breadth", "STATIC_PARAM_UNCOVERED", match="x",
                      reason_code="accepted_residual", note="卫生类不能放行")
        gates.ack(self.root, "breadth", "PAGE_HTML_MISSING", match="x",
                  reason_code="precondition_unmet", note="可 ack")
        self.assertIn("PAGE_HTML_MISSING", gates.ACKABLE_CODES)
        self.assertIn("STATIC_PARAM_UNCOVERED", gates.HYGIENE_CODES)


        q = queue.build(self.root)
        gates.check(self.root, "breadth", actor="Leader")
        gates.check(self.root, "mining", actor="Leader")
        tp = Path(self.root) / "threats.jsonl"
        _write_jsonl(tp, [{"id": "T1", "url": "http://example.test/admin",
                           "verification_status": "verified",
                           "verification_report_id": "R1"}])
        gates.check(self.root, "convergence", actor="Leader")
        with self.assertRaises(PermissionError):
            gates.sign(self.root, actor="Worker")
        # budget_limit=0 时不受 60% 约束。
        close = gates.sign(self.root, actor="Leader")
        self.assertTrue(close["signed"], close)
        # 预算低于 60% 且队列非空 → blocking；只有 accepted_residual + 无新增面证据可放行。
        m = mission_ext.load(self.root)
        m["budget_limit"] = 10
        _write_json(Path(self.root) / "mission.json", m)
        close = gates.sign(self.root, actor="Leader")
        self.assertFalse(close["signed"])
        self.assertTrue(any(b["code"] == "BUDGET_UNDERUSE" for b in close["blockers"]))
        with self.assertRaises(ValueError):
            gates.ack(self.root, "close", "BUDGET_UNDERUSE", match="budget",
                      reason_code="accepted_residual", note="没有证据")
        gates.ack(self.root, "close", "BUDGET_UNDERUSE", match="budget",
                  reason_code="accepted_residual", note="已无新增面：全量探针无新参数")
        close = gates.sign(self.root, actor="Leader")
        self.assertTrue(close["signed"], close)

    def test_bypass_batch_and_residual(self):
        q = queue.build(self.root)
        b = bypass.build(self.root)
        self.assertGreaterEqual(len(b["batches"]), 2)
        first = b["batches"][0]
        self.assertLessEqual(len(first["urls"]), 5)
        # 第一批给一个成功手法，第二批应能读到同类型提示。
        u = first["urls"][0]
        bypass.record(self.root, first["id"], u["url_id"], u["params"][0],
                      result="found", technique="double-encode")
        nxt = bypass.next_batches(self.root, 2)
        self.assertTrue(any("double-encode" in json.dumps(x) for x in nxt))
        # 重新构建，全部 filtered：连续两批无突破后，第三批转 accepted_residual。
        bypass.build(self.root)
        data = bypass.load(self.root)
        for batch in data["batches"][:2]:
            for u in batch["urls"]:
                for p in u.get("params") or [""]:
                    bypass.record(self.root, batch["id"], u["url_id"], p, result="filtered",
                                  evidence="ev/bypass-%s" % u["url_id"])
        st = bypass.status(self.root)
        self.assertTrue(st["residual"])

    def test_mission_phase_and_guidelines(self):
        m = mission_ext.init(self.root, text=GUIDELINES, security_level="medium", force=True)
        self.assertIn("不删除数据", m["work_guidelines"])
        self.assertEqual(m["security_level"], "medium")
        self.assertEqual(mission_ext.phase(self.root), "prep")
        with self.assertRaises(RuntimeError):
            mission_ext.advance(self.root, "mining")
        gates.check(self.root, "breadth", actor="Leader")
        mission_ext.advance(self.root, "breadth", actor="Leader")
        self.assertEqual(mission_ext.phase(self.root), "breadth")
        gates.check(self.root, "mining", actor="Leader")
        mission_ext.advance(self.root, "mining", actor="Leader")
        self.assertEqual(mission_ext.phase(self.root), "mining")
        self.assertIn("phase", mission_ext.brief(self.root, "Worker"))

    def test_report_reflects_real_gates(self):
        gates.check(self.root, "breadth", actor="Worker")
        gates.check(self.root, "mining", actor="Worker")
        gates.check(self.root, "convergence", actor="Worker")
        out = report.build(self.root)
        self.assertIn("真实退出态", out["md"] and Path(out["md"]).read_text(encoding="utf-8"))
        # 制造 breadth 缺口后，报告必须变为 BLOCKED 并列出残余。
        sp = Path(self.root) / "auth" / "sessions.json"
        data = paths.read_json(sp, {}) or {}
        data["sessions"] = [r for r in data["sessions"] if r["slot"] != "admin"]
        _write_json(sp, data)
        gates.check(self.root, "breadth", actor="Worker")
        out = report.build(self.root)
        self.assertEqual(out["status"], "BLOCKED")
        text = Path(out["md"]).read_text(encoding="utf-8")
        self.assertIn("SESSION_GAP", text)
        self.assertIn("残余缺口", text)
        self.assertNotIn("总体门禁退出态：**PASS", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
