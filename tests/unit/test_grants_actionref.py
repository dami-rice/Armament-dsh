# -*- coding: utf-8 -*-
"""B2 任务卡 2-4（Scope Grant / actionRef / 预算配额消费）先红后绿测试。

使用真实隔离 dashboard.server（_sandbox.start_dashboard，stdin 托管三钥匙），
通过真实 HTTP（ui_token / bridge_key / Origin / Content-Type / confirm）验证。
"""
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _sandbox as sb_mod  # noqa: E402


class GrantsActionRefTests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox("apf-b2-grant-")
        self.addCleanup(self.sb.close)

    def _mk_target(self, name):
        t = self.sb.target(name)
        sb_mod.write_project(t, host="example.com", port=443, scheme="https",
                             allowed_methods=["GET", "HEAD", "OPTIONS"],
                             extra_scope={"scheme": "https", "version": 1})
        return t

    def _start(self, t):
        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace, mode="managed", default_target=t)
        self.addCleanup(d.stop)
        return d

    def _h_ui(self, d, origin=None):
        return {"X-APF-Dashboard-Token": d.ui_token, "Content-Type": "application/json",
                "Origin": origin or f"http://127.0.0.1:{d.port}"}

    def _h_br(self, d):
        return {"X-APF-Bridge-Key": d.bridge_key, "Content-Type": "application/json"}

    def _post(self, d, path, payload, headers):
        st, hdrs, raw = sb_mod.raw_http(d.port, "POST", path, headers=headers,
                                        body=json.dumps(payload, ensure_ascii=False))
        try:
            js = json.loads(raw.decode("utf-8", "replace") or "{}")
        except Exception:
            js = {"_raw": raw.decode("utf-8", "replace")[:500]}
        return st, js

    def _scope_sha(self, t):
        return hashlib.sha256((Path(t) / "scope.json").read_bytes()).hexdigest()

    def _quota_of(self, t, iid):
        """直接读 graph.jsonl 最后一行该节点快照，避免跨进程内存缓存。"""
        lines = (Path(t) / "graph.jsonl").read_text(encoding="utf-8").splitlines()
        last = None
        for line in reversed(lines):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            if row.get("id") == iid:
                last = row
                break
        self.assertIsNotNone(last, f"graph.jsonl 找不到节点 {iid}")
        return int((last.get("payload") or {}).get("quota_probes") or 0)

    def _read_grants_file(self, t):
        p = Path(t) / "inventory" / "scope-grants.json"
        if not p.exists():
            return []
        doc = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(doc, dict):
            return doc.get("grants") or []
        return doc if isinstance(doc, list) else []

    @staticmethod
    def _ref_from(js):
        return str(js.get("action_ref") or js.get("actionRef") or js.get("ref") or "")

    def _mint(self, d, t, payload):
        st, js = self._post(d, "/api/internal/actionref",
                            {"target": str(t), "payload": payload}, self._h_br(d))
        self.assertEqual(st, 200, f"mint actionRef 应 200，实得 {st} {js}")
        ref = self._ref_from(js)
        self.assertEqual(len(ref), 32, f"actionRef 应为 32 位 hex，实得 {ref!r}")
        int(ref, 16)
        return ref

    def test_01_by_quote_forgery_refused_and_regex_removed(self):
        import grants
        t = self._mk_target("g1")
        scope_before = self._scope_sha(t)

        # by 含数字不应被“人名正则黑名单”误杀；有合法 ui_token + confirm:true 就能审批发 Grant
        d = self._start(t)
        st_no_confirm, js_nc = self._post(
            d, "/api/grant/approve",
            {"target": str(t), "payload": {"kind": "concurrency", "limit": 4, "by": "测试3号", "quote": "短"},
             "confirm": False},
            self._h_ui(d))
        self.assertEqual(st_no_confirm, 400, f"ui_token 缺 confirm:true 必须 400，实得 {st_no_confirm} {js_nc}")

        st, js = self._post(
            d, "/api/grant/approve",
            {"target": str(t), "payload": {"kind": "concurrency", "limit": 4, "by": "测试3号", "quote": "短"},
             "confirm": True},
            self._h_ui(d))
        self.assertEqual(st, 200, f"有 ui_token+confirm 的审批不应被人名/quote 正则拦截：{st} {js}")
        gid = js.get("grant_id") or (js.get("grant") or {}).get("id") or ""
        self.assertTrue(gid.startswith("G-"), f"返回 grant_id 应为 G- 前缀：{js}")
        grants_rows = self._read_grants_file(t)
        self.assertTrue(any(g.get("id") == gid and g.get("status") == "active" for g in grants_rows),
                        f"inventory/scope-grants.json 应记录 active Grant：{grants_rows}")

        # 直接调 grants.add(by=..., quote=...) 伪造人类审批必须被拒（不再凭 by/quote 字符串直接发有效 Grant）
        with self.assertRaises((ValueError, PermissionError, RuntimeError)):
            grants.add(str(t), kind="concurrency", by="王工", quote="用户说可以", lanes=5)
        scope_after = self._scope_sha(t)
        self.assertEqual(scope_after, scope_before, "grants 任何接口都不应直接改写 scope.json 绕过 version/scope_mac")

        # 源码层面不得残留人名黑名单与 quote 长度伪审批
        src = Path(grants.__file__).read_text(encoding="utf-8")
        self.assertNotIn("_HUMAN_BLACKLIST", src)
        self.assertNotIn("_check_quote", src)
        self.assertNotIn("_check_human", src)

    def test_02_actionref_only_bridge_key_loopback_and_ttl_300(self):
        import grants
        t = self._mk_target("g2")
        d = self._start(t)
        payload = {"kind": "scope_relax", "note": "only-bridge-test"}

        # ui_token 调 /api/internal/actionref -> 403 BRIDGE_KEY_REQUIRED
        st_ui, js_ui = self._post(d, "/api/internal/actionref", {"target": str(t), "payload": payload}, self._h_ui(d))
        self.assertEqual(st_ui, 403, f"ui_token 不能调 /api/internal/actionref，实得 {st_ui} {js_ui}")
        self.assertEqual(js_ui.get("code"), "BRIDGE_KEY_REQUIRED")

        # 无 token -> 401/403
        st_no, _ = self._post(d, "/api/internal/actionref", {"target": str(t), "payload": payload},
                              {"Content-Type": "application/json"})
        self.assertIn(st_no, (401, 403))

        # 跨源 Origin -> 403
        h_evil = dict(self._h_br(d), Origin="http://evil.example.com")
        st_evil, _ = self._post(d, "/api/internal/actionref", {"target": str(t), "payload": payload}, h_evil)
        self.assertEqual(st_evil, 403)

        # 非 JSON Content-Type -> 415
        st_ct, _, _ = sb_mod.raw_http(
            d.port, "POST", "/api/internal/actionref",
            headers={"X-APF-Bridge-Key": d.bridge_key, "Content-Type": "text/plain"},
            body=json.dumps({"target": str(t), "payload": payload}))
        self.assertEqual(st_ct, 415)

        ref = self._mint(d, t, payload)
        self.assertTrue(ref)

        # 进程内验证 _ACTION_REFS 记录字段与 300s 上限
        self.assertIsInstance(getattr(grants, "_ACTION_REFS", None), dict)
        r1 = grants.create_action_ref({"kind": "k", "n": 1}, role="bridge", ttl=300)
        rec = grants._ACTION_REFS.get(r1)
        self.assertIsInstance(rec, dict)
        self.assertIn("payload_hash", rec)
        self.assertFalse(rec.get("used"))
        self.assertAlmostEqual(float(rec["exp"]) - time.time(), 300, delta=10)
        r2 = grants.create_action_ref({"kind": "k", "n": 2}, role="bridge", ttl=9999)
        rec2 = grants._ACTION_REFS.get(r2)
        self.assertLessEqual(float(rec2["exp"]) - time.time(), 301.0, "actionRef TTL 必须封顶 300 秒")

    def test_03_actionref_single_use_hash_and_expiry(self):
        import grants
        t = self._mk_target("g3")
        d = self._start(t)
        payload = {"kind": "scope_relax", "scope": "p1"}
        ref = self._mint(d, t, payload)

        # 第一次使用成功
        st1, js1 = self._post(d, "/api/grant/issue",
                              {"target": str(t), "actionRef": ref, "payload": payload}, self._h_br(d))
        self.assertEqual(st1, 200, f"首次使用 actionRef 应成功：{st1} {js1}")
        gid = js1.get("grant_id") or (js1.get("grant") or {}).get("id") or ""
        self.assertTrue(gid.startswith("G-"), f"消费 actionRef 后应生成 G- Grant：{js1}")
        self.assertTrue(any(g.get("id") == gid for g in self._read_grants_file(t)))

        # 第二次使用 -> 403 ACTION_REF_USED
        st2, js2 = self._post(d, "/api/grant/issue",
                              {"target": str(t), "actionRef": ref, "payload": payload}, self._h_br(d))
        self.assertEqual(st2, 403, f"重放 actionRef 必须 403：{st2} {js2}")
        self.assertEqual(js2.get("code"), "ACTION_REF_USED")

        # payload_hash 不匹配 -> 拒绝且不创建新 Grant
        before_n = len(self._read_grants_file(t))
        ref_b = self._mint(d, t, payload)
        st_b, _ = self._post(d, "/api/grant/issue",
                             {"target": str(t), "actionRef": ref_b,
                              "payload": {"kind": "scope_relax", "scope": "TAMPERED"}}, self._h_br(d))
        self.assertIn(st_b, (400, 403), f"payload_hash 不匹配必须拒绝，实得 {st_b}")
        self.assertEqual(len(self._read_grants_file(t)), before_n, "哈希不匹配不得写入新 Grant")

        # 过期 -> ACTION_REF_EXPIRED（进程内 mock 时间）
        ref_e = grants.create_action_ref({"kind": "budget_extend", "amount": 10}, ttl=20)
        with mock.patch.object(grants.time, "time", return_value=time.time() + 600):
            out_e = grants.consume_action_ref(ref_e, {"kind": "budget_extend", "amount": 10})
        self.assertIsInstance(out_e, dict)
        self.assertFalse(out_e.get("ok"))
        self.assertEqual(out_e.get("code"), "ACTION_REF_EXPIRED")

        # 进程内双用同样返回 ACTION_REF_USED
        out_l1 = grants.consume_action_ref(ref_e, {"kind": "budget_extend", "amount": 10})
        # 上面在时间过期窗口内 consumed 已失败/或此处新起一个干净 ref 测双用
        ref_l = grants.create_action_ref({"kind": "budget_extend", "amount": 20}, ttl=300)
        c1 = grants.consume_action_ref(ref_l, {"kind": "budget_extend", "amount": 20})
        c2 = grants.consume_action_ref(ref_l, {"kind": "budget_extend", "amount": 20})
        self.assertTrue(c1.get("ok"), f"本地首次消费应 ok：{c1}")
        self.assertFalse(c2.get("ok"))
        self.assertEqual(c2.get("code"), "ACTION_REF_USED")

    def test_04_revoke_exact_no_concurrency_pop_and_no_legacy_files(self):
        import grants
        t = self._mk_target("g4")
        d = self._start(t)

        st1, js1 = self._post(d, "/api/grant/approve",
                              {"target": str(t), "payload": {"kind": "concurrency", "limit": 4}, "confirm": True},
                              self._h_ui(d))
        st2, js2 = self._post(d, "/api/grant/approve",
                              {"target": str(t), "payload": {"kind": "concurrency", "limit": 8}, "confirm": True},
                              self._h_ui(d))
        self.assertEqual(st1, 200)
        self.assertEqual(st2, 200)
        g1 = js1.get("grant_id") or (js1.get("grant") or {}).get("id")
        g2 = js2.get("grant_id") or (js2.get("grant") or {}).get("id")
        self.assertNotEqual(g1, g2, "两次签发必须使用不碰撞的 G-<uuid> 形式，不能靠毫秒时间戳")

        # 撤销 G1 不影响 G2
        grants.revoke(str(t), g1)
        rows = {g.get("id"): g for g in self._read_grants_file(t)}
        self.assertEqual((rows.get(g1) or {}).get("status"), "revoked")
        self.assertEqual((rows.get(g2) or {}).get("status"), "active", "撤 G1 不得影响 G2")

        # scope.json 中放置 concurrency_grant 与伪造审批人字段，撤任意 Grant 也不得删 scope.concurrency_grant
        sf = Path(t) / "scope.json"
        sdoc = json.loads(sf.read_text(encoding="utf-8"))
        sdoc["concurrency_grant"] = {"approver": "历史遗留", "lanes": 5, "grant_id": "G-unrelated"}
        sf.write_text(json.dumps(sdoc, ensure_ascii=False), encoding="utf-8")
        before_sha = self._scope_sha(t)
        try:
            grants.revoke(str(t), "不存在的审批人名字")
        except Exception:
            pass
        try:
            grants.revoke(str(t), g2)
        except Exception:
            pass
        self.assertEqual(self._scope_sha(t), before_sha,
                         "grants.revoke 绝不能顺手删除或重写 scope.json 里的 concurrency_grant")

        # 旧 grant 文件（非 inventory/scope-grants.json）一律不被读取或消费
        legacy_dir = Path(t) / "grants"
        legacy_dir.mkdir(exist_ok=True)
        (legacy_dir / "G-legacy-fake.json").write_text(json.dumps({
            "id": "G-legacy-fake", "kind": "concurrency", "status": "approved", "approver": "王工"}), encoding="utf-8")
        (Path(t) / "inventory" / "grants.json").write_text(json.dumps({
            "grants": [{"id": "G-inv-fake", "status": "approved"}]}), encoding="utf-8")
        st_g, _, raw_g = sb_mod.raw_http(d.port, "GET", f"/api/grants?t={t}", headers=self._h_ui(d))
        if st_g == 200:
            ids = [g.get("id") for g in (json.loads(raw_g.decode("utf-8")).get("grants") or [])]
            self.assertNotIn("G-legacy-fake", ids)
            self.assertNotIn("G-inv-fake", ids)
        else:
            # 没有 GET /api/grants 也必须有 grants.status/list 不读旧文件
            if hasattr(grants, "status"):
                st_txt = json.dumps(grants.status(str(t)), ensure_ascii=False)
                self.assertNotIn("G-legacy-fake", st_txt)
            if hasattr(grants, "list_grants"):
                st_txt = json.dumps(grants.list_grants(str(t)), ensure_ascii=False)
                self.assertNotIn("G-legacy-fake", st_txt)

        # 悬空 concurrency_grant / reserve_burst 清理（任务卡 2-4）
        gsrc = Path(grants.__file__).read_text(encoding="utf-8")
        self.assertNotIn("concurrency_grant", gsrc)
        rsrc = (ROOT / "ratelimit.py").read_text(encoding="utf-8")
        self.assertNotIn("def reserve_burst(", rsrc)

    def test_05_mission_update_relax_vs_tighten_actionref(self):
        t = self._mk_target("g5")
        d = self._start(t)

        # 1) 放宽 allowed_methods（加 POST）无 actionRef -> 403 SCOPE_CHANGE_NEEDS_GRANT，scope 不变
        h0 = self._scope_sha(t)
        st_relax, js_relax = self._post(
            d, "/api/mission/update",
            {"target": str(t), "allowed_methods": ["GET", "HEAD", "OPTIONS", "POST"],
             "reason": "试图放宽写方法", "confirm": True},
            self._h_ui(d))
        self.assertEqual(st_relax, 403, f"无 actionRef 放宽 methods 必须 403：{st_relax} {js_relax}")
        self.assertIn("SCOPE_CHANGE_NEEDS_GRANT", json.dumps(js_relax))
        self.assertEqual(self._scope_sha(t), h0)

        # 2) 伪造 actionRef -> 403
        st_fake, _ = self._post(
            d, "/api/mission/update",
            {"target": str(t), "allowed_methods": ["GET", "HEAD", "OPTIONS", "POST"],
             "actionRef": "f" * 32, "payload": {"kind": "scope_relax"},
             "reason": "伪造 token", "confirm": True},
            self._h_ui(d))
        self.assertEqual(st_fake, 403)
        self.assertEqual(self._scope_sha(t), h0)

        # 3) 合法 actionRef（payload_hash 完全匹配）-> 200，写入 v4 scope，version 递增且带 scope_mac
        old_ver = int(json.loads((Path(t) / "scope.json").read_text(encoding="utf-8")).get("version") or 1)
        payload = {"kind": "scope_relax", "add_methods": ["POST"], "for": "g5"}
        ref = self._mint(d, t, payload)
        st_ok, js_ok = self._post(
            d, "/api/mission/update",
            {"target": str(t), "allowed_methods": ["GET", "HEAD", "OPTIONS", "POST"],
             "actionRef": ref, "payload": payload,
             "reason": "用户点击确认放宽写方法", "confirm": True},
            self._h_ui(d))
        self.assertEqual(st_ok, 200, f"携带合法 actionRef 放宽应成功：{st_ok} {js_ok}")
        s_after = json.loads((Path(t) / "scope.json").read_text(encoding="utf-8"))
        self.assertIn("POST", s_after.get("allowed_methods") or [])
        self.assertEqual(s_after.get("schema_version"), "scope/v4")
        self.assertGreater(int(s_after.get("version") or 0), old_ver, "放宽后 version 必须 +1 递增")
        self.assertTrue((s_after.get("_integrity") or {}).get("scope_mac"), "更新 scope 必须带 _integrity.scope_mac")

        # 重放同一个 actionRef 再放宽 -> 403 ACTION_REF_USED
        st_replay, js_replay = self._post(
            d, "/api/mission/update",
            {"target": str(t), "allowed_methods": ["GET", "HEAD", "OPTIONS", "POST", "PUT"],
             "actionRef": ref, "payload": payload,
             "reason": "重放 actionRef", "confirm": True},
            self._h_ui(d))
        self.assertEqual(st_replay, 403)
        self.assertEqual(js_replay.get("code"), "ACTION_REF_USED")

        # 4) 收紧（allowed_methods 缩为 ["GET"]）无需 actionRef，ui_token 即可，version 再递增
        ver_before_tight = int(s_after.get("version"))
        st_tight, js_tight = self._post(
            d, "/api/mission/update",
            {"target": str(t), "allowed_methods": ["GET"], "reason": "收紧为只读 GET", "confirm": True},
            self._h_ui(d))
        self.assertEqual(st_tight, 200, f"收紧 allowed_methods 仅需身份认证，不应 403：{st_tight} {js_tight}")
        s_tight = json.loads((Path(t) / "scope.json").read_text(encoding="utf-8"))
        self.assertEqual(s_tight.get("allowed_methods"), ["GET"])
        self.assertGreater(int(s_tight.get("version") or 0), ver_before_tight)

    def test_06_intent_budget_requires_grant_and_no_change_on_failure(self):
        import graph
        t = self._mk_target("g6")
        n = graph.append_node(str(t), "intent", payload={"summary": "预算 Grant 测试", "quota_probes": 200},
                              state="open")
        iid = n["id"]
        n_other = graph.append_node(str(t), "intent", payload={"summary": "另一个意图", "quota_probes": 200},
                                    state="open", business_key="other-intent-b2")
        iid_other = n_other["id"]
        d = self._start(t)
        self.assertEqual(self._quota_of(t, iid), 200)

        # bridge_key 直接调 /api/intent/budget（无 grant_id）-> 拒绝，quota 不变
        st_b, _ = self._post(d, "/api/intent/budget",
                             {"target": str(t), "intent_id": iid, "extend": 50, "reason": "桥接直接追加无 Grant"},
                             self._h_br(d))
        self.assertIn(st_b, (400, 403), f"无 grant_id 的 bridge budget extend 必须被拒：{st_b}")
        self.assertEqual(self._quota_of(t, iid), 200)

        # ui_token + confirm:true + by/quote（伪造审批人）无 grant_id -> 仍拒绝
        st_q, _ = self._post(d, "/api/intent/budget",
                             {"target": str(t), "intent_id": iid, "extend": 50, "by": "王工",
                              "quote": "王工已经同意追加五十", "reason": "伪造 by quote 测试", "confirm": True},
                             self._h_ui(d))
        self.assertIn(st_q, (400, 403))
        self.assertEqual(self._quota_of(t, iid), 200)

        # 不存在的 grant_id -> 拒绝且 quota 不变
        st_bad, _ = self._post(d, "/api/intent/budget",
                               {"target": str(t), "intent_id": iid, "extend": 50,
                                "reason": "无效 Grant 测试", "confirm": True, "grant_id": "G-nonexistent"},
                               self._h_ui(d))
        self.assertIn(st_bad, (400, 403))
        self.assertEqual(self._quota_of(t, iid), 200)

        # 发给别的 intent 的 budget_extend Grant 不能跨 intent 用
        st_g_other, js_g_other = self._post(
            d, "/api/grant/approve",
            {"target": str(t), "payload": {"kind": "budget_extend", "intent_id": iid_other, "amount": 50},
             "confirm": True},
            self._h_ui(d))
        self.assertEqual(st_g_other, 200, f"签发 budget_extend Grant 应成功：{js_g_other}")
        gid_other = js_g_other.get("grant_id") or (js_g_other.get("grant") or {}).get("id")
        st_mis, _ = self._post(d, "/api/intent/budget",
                               {"target": str(t), "intent_id": iid, "extend": 50,
                                "reason": "跨 intent 使用 Grant", "confirm": True, "grant_id": gid_other},
                               self._h_ui(d))
        self.assertIn(st_mis, (400, 403), f"跨 intent 使用 budget Grant 必须拒绝：{st_mis}")
        self.assertEqual(self._quota_of(t, iid), 200)

        # 正确 budget_extend Grant：有效 -> quota 200->250；同一 Grant 额度用完后第二次被拒
        st_g, js_g = self._post(
            d, "/api/grant/approve",
            {"target": str(t), "payload": {"kind": "budget_extend", "intent_id": iid, "amount": 50},
             "confirm": True},
            self._h_ui(d))
        self.assertEqual(st_g, 200)
        gid = js_g.get("grant_id") or (js_g.get("grant") or {}).get("id")
        self.assertTrue(str(gid).startswith("G-"))

        st_use1, js_use1 = self._post(d, "/api/intent/budget",
                                      {"target": str(t), "intent_id": iid, "extend": 50,
                                       "reason": "凭有效 budget_extend Grant 追加", "confirm": True,
                                       "grant_id": gid},
                                      self._h_ui(d))
        self.assertEqual(st_use1, 200, f"有效 Grant 追加预算应 200：{st_use1} {js_use1}")
        self.assertEqual(self._quota_of(t, iid), 250)

        st_use2, _ = self._post(d, "/api/intent/budget",
                                {"target": str(t), "intent_id": iid, "extend": 50,
                                 "reason": "重复使用同一笔 50 额度 Grant", "confirm": True, "grant_id": gid},
                                self._h_ui(d))
        self.assertIn(st_use2, (400, 403), f"单笔额度已耗尽的 Grant 第二次使用必须被拒：{st_use2}")
        self.assertEqual(self._quota_of(t, iid), 250, "被拒后 quota_probes 必须保持不变")

        # 撤销后 Grant 也不能用
        st_g3, js_g3 = self._post(
            d, "/api/grant/approve",
            {"target": str(t), "payload": {"kind": "budget_extend", "intent_id": iid, "amount": 100},
             "confirm": True},
            self._h_ui(d))
        gid3 = js_g3.get("grant_id")
        grants_mod_src = (ROOT / "grants.py").read_text(encoding="utf-8")
        self.assertIn("def revoke", grants_mod_src)
        st_rev, _ = self._post(d, "/api/grant/revoke",
                               {"target": str(t), "grant_id": gid3}, self._h_ui(d))
        self.assertEqual(st_rev, 200)
        st_use3, _ = self._post(d, "/api/intent/budget",
                                {"target": str(t), "intent_id": iid, "extend": 50,
                                 "reason": "已撤销 Grant 测试", "confirm": True, "grant_id": gid3},
                                self._h_ui(d))
        self.assertIn(st_use3, (400, 403))
        self.assertEqual(self._quota_of(t, iid), 250)

    def test_07_ui_scope_grant_approve_returns_one_time_actionref_and_updates_scope(self):
        """面板保存任务合同放宽 scope：/grant/approve 签发 Scope Grant + 一次性 actionRef，再带同一 payload 调 /mission/update。"""
        t = self._mk_target("g7")
        d = self._start(t)
        scope_payload = {
            "kind": "scope_relax",
            "hosts": ["example.com"],
            "allowed_methods": ["GET", "HEAD", "OPTIONS", "POST"],
        }
        # 1) 未带 actionRef 的放宽仍必须 403（门槛不能被绕过）
        st0, js0 = self._post(
            d, "/api/mission/update",
            {"target": str(t),
             "mission": {"hosts": ["example.com"], "allow_methods": ["GET", "HEAD", "OPTIONS", "POST"]},
             "reason": "面板无 actionRef 放宽", "confirm": True},
            self._h_ui(d))
        self.assertEqual(st0, 403, f"无 actionRef 放宽仍应 403：{st0} {js0}")
        self.assertEqual(js0.get("code"), "SCOPE_CHANGE_NEEDS_GRANT")

        # 2) 面板确认后调用 /grant/approve：返回 Grant 和绑定同一 payload 的一次性 actionRef
        st1, js1 = self._post(
            d, "/api/grant/approve",
            {"target": str(t), "payload": scope_payload, "confirm": True},
            self._h_ui(d))
        self.assertEqual(st1, 200, f"/grant/approve scope_relax 应 200：{st1} {js1}")
        self.assertTrue(str(js1.get("grant_id") or "").startswith("G-"))
        ref = self._ref_from(js1)
        self.assertEqual(len(ref), 32, f"scope_relax 审批应返回 32 位一次性 actionRef：{js1}")
        int(ref, 16)

        # 3) 带同一 payload + actionRef 调 /mission/update 成功放宽
        st2, js2 = self._post(
            d, "/api/mission/update",
            {"target": str(t),
             "mission": {"hosts": ["example.com"], "allow_methods": ["GET", "HEAD", "OPTIONS", "POST"]},
             "actionRef": ref, "payload": scope_payload,
             "reason": "用户点击面板确认放宽", "confirm": True},
            self._h_ui(d))
        self.assertEqual(st2, 200, f"带 UI 签发 actionRef 放宽应成功：{st2} {js2}")
        s_after = json.loads((Path(t) / "scope.json").read_text(encoding="utf-8"))
        self.assertIn("POST", s_after.get("allowed_methods") or [])

        # 4) 同一 actionRef 重放被拒
        st3, js3 = self._post(
            d, "/api/mission/update",
            {"target": str(t),
             "mission": {"hosts": ["example.com"], "allow_methods": ["GET", "HEAD", "OPTIONS", "POST", "PUT"]},
             "actionRef": ref, "payload": scope_payload,
             "reason": "重放 UI actionRef", "confirm": True},
            self._h_ui(d))
        self.assertEqual(st3, 403)
        self.assertEqual(js3.get("code"), "ACTION_REF_USED")

        # 5) 预算等其它 kind 的 Grant 审批不返还 actionRef（避免被挪用于范围放宽）
        st4, js4 = self._post(
            d, "/api/grant/approve",
            {"target": str(t), "payload": {"kind": "budget_extend", "intent_id": "i-x", "amount": 10},
             "confirm": True},
            self._h_ui(d))
        self.assertEqual(st4, 200)
        self.assertFalse(js4.get("actionRef") or js4.get("action_ref"))

    def test_08_mission_update_preserves_https_scheme_and_supports_explicit_http_grant(self):
        """v0.8.7：保存 mission hosts 不能把 https 降级成 http；显式 URL scheme 可经 Grant 切换。"""
        t = self._mk_target("g8")
        d = self._start(t)

        # 1) 同 host:port 原样保存（不带 scheme）不应被误判为放宽，也不能把 https:443 改成 http:80
        st0, js0 = self._post(
            d, "/api/mission/update",
            {"target": str(t), "mission": {"hosts": ["example.com"]}, "confirm": True},
            self._h_ui(d))
        self.assertEqual(st0, 200, f"同范围保存应 200：{st0} {js0}")
        scope0 = json.loads((Path(t) / "scope.json").read_text(encoding="utf-8"))
        import scope_schema as _ss_t
        canon0 = _ss_t.as_canonical_scope(scope0)
        eps0 = canon0.get("endpoints") or []
        self.assertEqual(len(eps0), 1)
        self.assertEqual((eps0[0]["scheme"], eps0[0]["host"], eps0[0]["port"]), ("https", "example.com", 443))

        # 2) 仅追加 POST（不传 hosts）也要保留 https scheme
        payload_m = {"kind": "scope_relax", "hosts": ["example.com:443"],
                     "allowed_methods": ["GET", "HEAD", "OPTIONS", "POST"]}
        st1, js1 = self._post(
            d, "/api/grant/approve",
            {"target": str(t), "payload": payload_m, "confirm": True},
            self._h_ui(d))
        self.assertEqual(st1, 200, f"签发方法放宽 Grant 失败：{st1} {js1}")
        ref_m = self._ref_from(js1)
        st2, js2 = self._post(
            d, "/api/mission/update",
            {"target": str(t),
             "mission": {"allow_methods": ["GET", "HEAD", "OPTIONS", "POST"]},
             "actionRef": ref_m, "payload": payload_m, "confirm": True},
            self._h_ui(d))
        self.assertEqual(st2, 200, f"仅放宽方法应 200：{st2} {js2}")
        scope1 = json.loads((Path(t) / "scope.json").read_text(encoding="utf-8"))
        eps1 = scope1.get("endpoints") or []
        self.assertEqual(len(eps1), 1)
        self.assertEqual((eps1[0]["scheme"], eps1[0]["host"], eps1[0]["port"]), ("https", "example.com", 443),
                         "仅放宽方法后必须仍是 https:443")
        self.assertIn("POST", scope1.get("allowed_methods") or [])

        # 3) 显式 http:// URL：无 actionRef 拒绝；签发 Grant 后切换为 http:80
        payload_http = {"kind": "scope_relax", "hosts": ["http://example.com:80"],
                        "allowed_methods": ["GET", "HEAD", "OPTIONS"]}
        st3, js3 = self._post(
            d, "/api/mission/update",
            {"target": str(t),
             "mission": {"hosts": ["http://example.com"], "allow_methods": ["GET", "HEAD", "OPTIONS"]},
             "confirm": True},
            self._h_ui(d))
        self.assertEqual(st3, 403)
        self.assertEqual(js3.get("code"), "SCOPE_CHANGE_NEEDS_GRANT")
        st4, js4 = self._post(
            d, "/api/grant/approve",
            {"target": str(t), "payload": payload_http, "confirm": True},
            self._h_ui(d))
        self.assertEqual(st4, 200, f"签发切 http Grant 失败：{st4} {js4}")
        ref_h = self._ref_from(js4)
        st5, js5 = self._post(
            d, "/api/mission/update",
            {"target": str(t),
             "mission": {"hosts": ["http://example.com"], "allow_methods": ["GET", "HEAD", "OPTIONS"]},
             "actionRef": ref_h, "payload": payload_http, "confirm": True},
            self._h_ui(d))
        self.assertEqual(st5, 200, f"带 Grant 切换 http 应 200：{st5} {js5}")
        scope2 = json.loads((Path(t) / "scope.json").read_text(encoding="utf-8"))
        eps2 = scope2.get("endpoints") or []
        self.assertEqual(len(eps2), 1)
        self.assertEqual((eps2[0]["scheme"], eps2[0]["host"], eps2[0]["port"]), ("http", "example.com", 80))


if __name__ == "__main__":
    unittest.main(verbosity=2)
