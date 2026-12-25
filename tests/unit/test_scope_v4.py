# -*- coding: utf-8 -*-
"""B2 任务卡 2-1 / 2-2 / intent_scope 子集（先红后绿）红灯测试。

全部使用临时 Sandbox；不访问外网、不碰系统代理/PAC/注册表。
"""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _sandbox as sb_mod  # noqa: E402

VECTORS_PATH = ROOT / "schemas" / "scope_v4_vectors.json"


def _vectors():
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


class ScopeV4Tests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox("apf-b2-scope-")
        self.addCleanup(self.sb.close)

    def _ss(self):
        try:
            import scope_schema
        except Exception as exc:
            self.fail(f"scope_schema 模块尚未实现或无法导入：{type(exc).__name__}: {exc}")
            return None
        return scope_schema

    def test_01_normalize_scope_strict_and_defaults(self):
        ss = self._ss()
        self.assertEqual(ss.SCHEMA_VERSION, "scope/v4")
        doc = {
            "schema_version": "scope/v4",
            "endpoints": [{"host": "Example.COM", "port": 443, "scheme": "https"}],
        }
        norm = ss.normalize_scope(doc)
        self.assertEqual(norm["schema_version"], "scope/v4")
        self.assertEqual(norm["allowed_methods"], ["GET", "HEAD", "OPTIONS"])
        self.assertIsInstance(norm.get("version"), int)
        self.assertGreaterEqual(norm["version"], 1)
        self.assertEqual(len(norm["endpoints"]), 1)
        e0 = norm["endpoints"][0]
        self.assertEqual(e0["host"], "example.com")
        self.assertEqual(e0["port"], 443)
        self.assertEqual(e0["scheme"], "https")
        self.assertFalse(e0["subdomains"])
        self.assertEqual(e0["include_paths"], ["/"])
        self.assertEqual(e0["exclude_paths"], [])
        self.assertEqual(e0["allowed_methods"], ["GET", "HEAD", "OPTIONS"])
        self.assertIs(norm["kill_switch"], False)
        # 规范化幂等（忽略 _integrity 派生字段）
        norm2 = ss.normalize_scope(norm)
        self.assertEqual(norm2, norm)

        v = _vectors()
        self.assertGreaterEqual(len(v["normalize_invalid"]), 15)
        for item in v["normalize_invalid"]:
            with self.subTest(note=item["note"]):
                with self.assertRaises(ValueError, msg=f"应拒绝非法输入：{item['note']}"):
                    ss.normalize_scope(item["doc"])

    def test_02_is_subset_and_path_set_subset(self):
        ss = self._ss()
        for item in _vectors()["subset_vectors"]:
            with self.subTest(note=item["note"]):
                got = ss.is_subset(item["child"], item["parent"])
                self.assertEqual(got, item["expected"],
                                 f"is_subset 不符：{item['note']}；期望 {item['expected']} 实得 {got}")

        # 段边界与 exclude 组合的直接 path_set_subset 断言
        self.assertTrue(ss.path_set_subset(["/app"], [], ["/app"], []))
        self.assertFalse(ss.path_set_subset(["/application"], [], ["/app"], []))
        self.assertFalse(ss.path_set_subset(["/app"], [], ["/app"], ["/app/admin"]))
        self.assertTrue(ss.path_set_subset(["/app/public"], [], ["/app"], ["/app/admin"]))
        self.assertTrue(ss.path_set_subset(["/"], [], ["/"], []))
        self.assertFalse(ss.path_set_subset(["/app/admin"], [], ["/app"], ["/app/admin"]))

    def test_03_migrate_legacy_scope_to_v4(self):
        ss = self._ss()
        for mv in _vectors()["migrate_vectors"]:
            with self.subTest(old=mv["old"]):
                m = ss.migrate_scope_to_v4(mv["old"])
                self.assertEqual(m["schema_version"], "scope/v4")
                self.assertTrue(m["endpoints"])
                for url, method, exp_allowed in mv["checks"]:
                    res = ss.check_scope(url, m, method)
                    self.assertEqual(res["allowed"], exp_allowed,
                                     f"migrate 后 {method} {url} 应 {exp_allowed}，实得 {res}")
        # 对已 v4 的文档幂等迁移
        v4 = ss.migrate_scope_to_v4({"schema_version": "scope/v4",
                                     "endpoints": [{"scheme": "https", "host": "a.example.com", "port": 443}]})
        self.assertEqual(v4["endpoints"][0]["host"], "a.example.com")

    def test_04_shared_url_vectors_python(self):
        ss = self._ss()
        uv = _vectors()["url_vectors"]
        self.assertGreaterEqual(len(uv), 100, "共享向量 url_vectors 必须 >= 100 条")
        codes_seen = set()
        for idx, row in enumerate(uv):
            scope_doc, url, method, exp_allowed, exp_code = row
            codes_seen.add(exp_code)
            with self.subTest(idx=idx, url=url, method=method):
                norm = ss.normalize_scope(scope_doc)
                res = ss.check_scope(url, norm, method)
                self.assertEqual(bool(res.get("allowed")), exp_allowed,
                                 f"向量#{idx} {method} {url} allowed 期望 {exp_allowed}，实得 {res}")
                self.assertEqual(res.get("code"), exp_code,
                                 f"向量#{idx} {method} {url} code 期望 {exp_code}，实得 {res}")
                self.assertEqual(bool(ss.url_in_scope(url, norm, method)), exp_allowed,
                                 f"url_in_scope 布尔结果与 check_scope 不一致（向量#{idx}）")
        self.assertTrue({"ALLOW", "SCOPE", "METHOD"}.issubset(codes_seen))

    def test_05_intent_scope_subset_enforced_at_assign(self):
        import graph
        import graph as _g
        self._ss()

        def write_scope_v4_or_legacy(t):
            sb_mod.write_project(
                t, host="example.com", port=443, scheme="https",
                allowed_methods=["GET", "HEAD", "OPTIONS"],
                extra_scope={"scheme": "https"},
            )

        t1 = self.sb.target("assign-subset-api")
        write_scope_v4_or_legacy(t1)
        node = graph.append_node(str(t1), "intent",
                                 payload={"summary": "B2 intent_scope API 测试", "quota_probes": 200},
                                 state="open")
        iid = node["id"]
        bad_scope = {
            "endpoints": [{"scheme": "https", "host": "evil.example.org", "port": 443}],
            "allowed_methods": ["GET"],
        }
        with self.assertRaises(ValueError, msg="graph.assign_intent 必须拒绝超界 intent_scope") as cm:
            graph.assign_intent(str(t1), iid, "dsh:planner", request_id="req-bad-1", intent_scope=bad_scope)
        exc = cm.exception
        self.assertIn("INTENT_SCOPE_NOT_SUBSET", str(exc) + str(getattr(exc, "code", "")))
        offending_txt = json.dumps(getattr(exc, "offending", None) or [], ensure_ascii=False)
        self.assertIn("evil.example.org", offending_txt + str(exc),
                      "异常必须包含违规端点信息（offending 属性或 message）")
        cur = graph.get(str(t1), iid)
        self.assertEqual(cur.get("state"), "open", "超界被拒绝后 intent 必须仍为 open")
        self.assertFalse((cur.get("payload") or {}).get("assignment_id"), "拒绝后不得产生 assignment_id")

        # 收窄合法 intent_scope 可正常派单并落入 payload.intent_scope
        good_scope = {
            "endpoints": [{"scheme": "https", "host": "example.com", "port": 443, "include_paths": ["/api"]}],
            "allowed_methods": ["GET"],
        }
        assigned = graph.assign_intent(str(t1), iid, "dsh:planner", request_id="req-good-1",
                                       intent_scope=good_scope)
        self.assertEqual(assigned.get("state"), "running")
        pl = assigned.get("payload") or {}
        self.assertIsInstance(pl.get("intent_scope"), dict, "intent_scope 应规范化写入 intent.payload.intent_scope")
        self.assertEqual(pl["intent_scope"]["endpoints"][0]["include_paths"], ["/api"])

        # HTTP /api/dsh/assign 超界返回 400 + code=INTENT_SCOPE_NOT_SUBSET + 违规端点
        t2 = self.sb.target("assign-subset-http")
        write_scope_v4_or_legacy(t2)
        n2 = graph.append_node(str(t2), "intent",
                               payload={"summary": "B2 HTTP intent_scope", "quota_probes": 200}, state="open")
        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace, mode="managed", default_target=t2)
        self.addCleanup(d.stop)
        body = {
            "target": str(t2), "intent_id": n2["id"], "planner": "dsh:planner",
            "request_id": "req-http-bad-1",
            "intent_scope": {"endpoints": [{"scheme": "https", "host": "evil.example.net", "port": 443}],
                             "allowed_methods": ["GET"]},
        }
        st, _, raw = sb_mod.raw_http(
            d.port, "POST", "/api/dsh/assign",
            headers={"X-APF-Bridge-Key": d.bridge_key, "Content-Type": "application/json"},
            body=json.dumps(body, ensure_ascii=False))
        js = json.loads(raw.decode("utf-8", "replace") or "{}")
        self.assertEqual(st, 400, f"超界 intent_scope HTTP 派单必须 400，实得 {st} {js}")
        self.assertEqual(js.get("code"), "INTENT_SCOPE_NOT_SUBSET", f"错误码必须精确为 INTENT_SCOPE_NOT_SUBSET：{js}")
        self.assertIn("evil.example.net", json.dumps(js, ensure_ascii=False), "响应须给出违规端点")
        cur2 = _g.get(str(t2), n2["id"])
        self.assertEqual(cur2.get("state"), "open")

    def test_06_constraints_host_port_semantics(self):
        import constraints
        f_80 = constraints._action_fields({"kind": "http", "params": {"url": "http://example.com:80/x", "method": "GET"}})
        f_8080 = constraints._action_fields({"kind": "http", "params": {"url": "http://example.com:8080/x", "method": "GET"}})
        f_def = constraints._action_fields({"kind": "http", "params": {"url": "http://example.com/y", "method": "GET"}})

        h_noport, _ = constraints._match({"kind": "host", "value": "example.com"}, f_80)
        self.assertTrue(h_noport, "host:example.com（无端口）应匹配 http://example.com:80/x")
        h_noport_2, _ = constraints._match({"kind": "host", "value": "example.com"}, f_8080)
        self.assertTrue(h_noport_2, "host:example.com（无端口）应匹配任意端口的 example.com")

        h_p8080_a, _ = constraints._match({"kind": "host", "value": "example.com:8080"}, f_8080)
        h_p8080_b, _ = constraints._match({"kind": "host", "value": "example.com:8080"}, f_80)
        self.assertTrue(h_p8080_a, "host:example.com:8080 必须匹配 http://example.com:8080/x")
        self.assertFalse(h_p8080_b, "host:example.com:8080 绝不能匹配 http://example.com:80/x")

        # 通过 constraints.evaluate 端到端验证 deny host:example.com 拦带显式端口请求
        t = self.sb.target("host-port-cons")
        sb_mod.write_project(t, host="example.com", port=80)
        (t / "constraints.json").write_text(json.dumps({
            "schema": "constraints/v2", "allow": [],
            "deny": [{"kind": "host", "value": "example.com", "why": "禁止 example.com"}],
        }), encoding="utf-8")
        res80 = constraints.evaluate(str(t), {"kind": "http", "params": {"url": "http://example.com:80/a", "method": "GET"}})
        res8080 = constraints.evaluate(str(t), {"kind": "http", "params": {"url": "http://example.com:8080/a", "method": "GET"}})
        self.assertFalse(res80.get("allowed"), f"deny host:example.com 应拦截 example.com:80，实得 {res80}")
        self.assertFalse(res8080.get("allowed"), f"deny host:example.com 应拦截 example.com:8080，实得 {res8080}")

    def test_07_policy_and_target_v4_legacy_view(self):
        from core.contracts import Action, Target
        from core.policy import Policy

        t = self.sb.target("v4-view")
        t.mkdir(parents=True, exist_ok=True)
        v4 = {
            "schema_version": "scope/v4",
            "version": 1,
            "endpoints": [
                {"scheme": "https", "host": "example.com", "port": 443, "subdomains": False,
                 "include_paths": ["/app"], "exclude_paths": [], "allowed_methods": ["GET"]},
                {"scheme": "http", "host": "::1", "port": 8080, "subdomains": False,
                 "include_paths": ["/"], "exclude_paths": [], "allowed_methods": ["GET", "HEAD", "OPTIONS"]},
            ],
            "allowed_methods": ["GET", "HEAD", "OPTIONS"],
            "kill_switch": False,
        }
        (t / "scope.json").write_text(json.dumps(v4), encoding="utf-8")
        (t / "target.json").write_text(json.dumps({"schema": "target/v1", "name": t.name, "scope": "scope.json"}),
                                       encoding="utf-8")
        target = Target.from_path(str(t))
        hosts = list(target.hosts or [])
        self.assertIn("example.com:443", hosts, f"v4 派生的 target.hosts 应含 example.com:443，实得 {hosts}")
        self.assertIn("[::1]:8080", hosts, f"v4 派生的 IPv6 target.hosts 应带方括号与端口 [::1]:8080，实得 {hosts}")

        pol = Policy(target)
        ok1 = pol.check(Action(id="a1", kind="http", params={"url": "https://example.com/app/x", "method": "GET"}),
                        skip_rate=True)
        self.assertTrue(ok1.allowed, f"v4 scope 内 https://example.com/app/x GET 应放行，实得 {ok1.code}: {ok1.reason}")
        bad_scheme = pol.check(Action(id="a2", kind="http",
                                     params={"url": "http://example.com:80/app/x", "method": "GET"}), skip_rate=True)
        self.assertFalse(bad_scheme.allowed, "v4 endpoint 是 https:443，http:80 不应放行")
        ok_v6 = pol.check(Action(id="a3", kind="http",
                                 params={"url": "http://[::1]:8080/ok", "method": "GET"}), skip_rate=True)
        self.assertTrue(ok_v6.allowed, f"v4 IPv6 端点应放行，实得 {ok_v6.code}: {ok_v6.reason}")
        bad_path = pol.check(Action(id="a4", kind="http",
                                   params={"url": "https://example.com/other", "method": "GET"}), skip_rate=True)
        self.assertFalse(bad_path.allowed, "v4 include_paths 外的路径必须被 Policy 拒绝")

    def test_08_scope_mac_and_version_unit(self):
        ss = self._ss()
        t = self.sb.target("scope-mac")
        t.mkdir(parents=True, exist_ok=True)
        key_hex = "11" * 32
        d1 = {
            "schema_version": "scope/v4", "version": 1,
            "endpoints": [{"scheme": "http", "host": "example.com", "port": 80, "include_paths": ["/app"]}],
            "allowed_methods": ["GET", "HEAD", "OPTIONS"],
        }
        p1 = ss.sign_and_write_scope(str(t), d1, lease_key=key_hex)
        self.assertEqual(int(p1.get("version")), 1)
        self.assertTrue((p1.get("_integrity") or {}).get("scope_mac"))
        loaded1 = json.loads((t / "scope.json").read_text(encoding="utf-8"))
        ok1, why1 = ss.verify_scope_integrity(str(t), loaded1, key=key_hex)
        self.assertTrue(ok1, f"刚写入的 v1 签名 scope 应通过校验：{why1}")

        d2 = dict(d1)
        d2["version"] = 2
        d2["allowed_methods"] = ["GET", "HEAD", "OPTIONS", "POST"]
        p2 = ss.sign_and_write_scope(str(t), d2, lease_key=key_hex)
        ok2, why2 = ss.verify_scope_integrity(str(t), p2, key=key_hex)
        self.assertTrue(ok2, f"v2 签名 scope 应通过：{why2}")

        # 篡改 allowed_methods 不重算 MAC -> 拒
        tampered = json.loads(json.dumps(p2))
        tampered["allowed_methods"].append("DELETE")
        ok_t, code_t = ss.verify_scope_integrity(str(t), tampered, key=key_hex)
        self.assertFalse(ok_t, "篡改 allowed_methods 后必须校验失败")
        self.assertEqual(code_t, "SCOPE_ROLLBACK")

        # 篡改 endpoints 不重算 MAC -> 拒
        tampered2 = json.loads(json.dumps(p2))
        tampered2["endpoints"][0]["include_paths"] = ["/"]
        ok_t2, code_t2 = ss.verify_scope_integrity(str(t), tampered2, key=key_hex)
        self.assertFalse(ok_t2)
        self.assertEqual(code_t2, "SCOPE_ROLLBACK")

        # 回滚 version=1 旧签名 -> 拒（版本低于已见 v2）
        ok_old, code_old = ss.verify_scope_integrity(str(t), loaded1, key=key_hex)
        self.assertFalse(ok_old, "version 回滚到已见过的旧版本必须拒绝")
        self.assertEqual(code_old, "SCOPE_ROLLBACK")

        # 删掉 _integrity -> 拒（已见签名目标不得降级为无签名）
        no_mac = json.loads(json.dumps(p2))
        no_mac.pop("_integrity", None)
        ok_nm, code_nm = ss.verify_scope_integrity(str(t), no_mac, key=key_hex)
        self.assertFalse(ok_nm)
        self.assertEqual(code_nm, "SCOPE_ROLLBACK")

        # 未签名的纯 legacy scope 在未见过签名时仍兼容读取（不破坏 B0/B1）
        legacy = {"schema": "apf-scope/v1", "hosts": ["example.com:80"]}
        ok_l, _ = ss.verify_scope_integrity(str(self.sb.target("legacy-never-seen")), legacy, key=key_hex)
        self.assertTrue(ok_l, "从未出现过签名的新旧 legacy scope 应兼容放行")


if __name__ == "__main__":
    unittest.main(verbosity=2)
