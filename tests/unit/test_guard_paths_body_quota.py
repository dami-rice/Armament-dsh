# -*- coding: utf-8 -*-
"""任务卡 0-2：路径前缀粘连、编码与点段绕过最小止血（文件名与卡 0-2 第 318 行一致）。"""
import json
import os
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _sandbox as sb_mod  # noqa: E402
import constraints  # noqa: E402
import host_policy  # noqa: E402
import scope_util  # noqa: E402
from core.contracts import Action, Target  # noqa: E402
from core.policy import Policy  # noqa: E402


class ScopePathTests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox("apf-0-2-")
        self.addCleanup(self.sb.close)

    def test_01_path_prefix_matches_segment_boundary(self):
        fn = getattr(scope_util, "path_prefix_matches", None)
        self.assertTrue(callable(fn), "scope_util.path_prefix_matches 必须存在")
        self.assertTrue(fn("/app", "/app"))
        self.assertTrue(fn("/app/", "/app"))
        self.assertTrue(fn("/app/user", "/app"))
        self.assertTrue(fn("/app/user", "/app/"))
        self.assertTrue(fn("/anything", "/"))
        self.assertFalse(fn("/application", "/app"))
        self.assertFalse(fn("/application-secret", "/app"))
        self.assertFalse(fn("/application/secret", "/app/"))
        # 尾通配 /app/* 显式前缀
        self.assertTrue(fn("/app/a/b", "/app/*"))
        self.assertFalse(fn("/application", "/app/*"))

    def test_02_normalize_path_views_contract(self):
        fn = getattr(scope_util, "normalize_path_views", None)
        self.assertTrue(callable(fn), "scope_util.normalize_path_views 必须存在")
        # 卡 0-2 契约 1：控制字符 / NUL / 非法 UTF-8 → ok=False
        for bad in ("/app/\x00admin", "/app/\x01x", "/app/%00admin", "/app/%ff%fe"):
            v = fn(bad)
            self.assertFalse(v.get("ok", True), f"控制字符/NUL/非法 UTF-8 应 ok=False：{bad!r} -> {v}")
            self.assertFalse(scope_util.path_prefix_matches(bad, "/app"))

        # 编码分隔符 / 点段遍历 / 反斜杠：suspicious=True 且 canonical 不含 .. 段
        susp_samples = [
            "/app/public/../admin/panel",
            "/app/%2e%2e/admin",
            "/app/..%2fadmin",
            "/%252e%252e/admin",
            "/app\\..\\admin",
            "/app/%2e%2e%2fadmin",
        ]
        for raw in susp_samples:
            with self.subTest(raw=raw):
                v = fn(raw)
                self.assertIn("suspicious", v)
                self.assertTrue(v.get("ok") is False or v.get("suspicious") is True,
                                f"遍历/编码分隔符样本必须 ok=False 或 suspicious=True：{raw} -> {v}")
                if v.get("ok"):
                    self.assertNotIn("..", str(v.get("canonical", "")).split("/"),
                                     f"canonical 必须消除点段：{raw} -> {v}")

    def test_03_card_12_bypass_samples_via_policy_and_positive_controls(self):
        """卡 0-2 第 319-320 行：12 组样本在 include /app 或 exclude /admin 下全部被拒且正向对照通过。"""
        target = self.sb.target("proj-bypass")
        ep = "127.0.0.1:18091"
        sb_mod.write_project(
            target, host="127.0.0.1", port=18091, allowed_methods=["GET", "HEAD", "OPTIONS"],
            extra_scope={"host_policies": {ep: {
                "include_paths": ["/app"],
                "exclude_paths": ["/admin"],
            }}})
        bypass_samples = [
            "/application-secret",
            "/application",
            "/app/public/../admin/panel",
            "/app/%2e%2e/admin",
            "/app/..%2fadmin",
            "/%252e%252e/admin",
            "/app/%252e%252e/admin",
            "/app\\..\\admin",
            "/app\\sub\\..\\..\\admin",
            "/app/%2e/admin",
            "/app/%2e%2e%2fadmin",
            "/app/%252e%252e%252fadmin",
        ]
        # 注：/app/%61dmin 解码后是 /app/admin，用于 exclude_paths 含 /admin 单独验证
        with mock.patch.dict(os.environ, {
            "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
            "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
        }, clear=False):
            pol = Policy(Target.from_path(target))
            for p in bypass_samples:
                with self.subTest(bypass=p):
                    dec = pol.check(Action(id="t", kind="http", params={
                        "url": f"http://127.0.0.1:18091{p}", "method": "GET"}))
                    self.assertFalse(dec.allowed, f"{p} 必须被拒，实得 {dec.to_dict()}")
            # exclude /admin 覆盖编码后的 admin（%61dmin → admin）
            dec_adm = pol.check(Action(id="t", kind="http", params={
                "url": f"http://127.0.0.1:18091/app/%61dmin", "method": "GET"}))
            # %61dmin 在 canonical 中是 /app/admin：若策略有路径约束需拒绝编码混淆到敏感段，至少纯 exclude /admin 直接命中
            t_ex = self.sb.target("proj-excl")
            sb_mod.write_project(
                t_ex, host="127.0.0.1", port=18091, allowed_methods=["GET", "HEAD", "OPTIONS"],
                extra_scope={"host_policies": {ep: {"exclude_paths": ["/admin"]}}})
            pol_ex = Policy(Target.from_path(t_ex))
            self.assertFalse(pol_ex.check(Action(id="t", kind="http", params={
                "url": f"http://127.0.0.1:18091/%61dmin", "method": "GET"})).allowed,
                "/%61dmin 解码为 /admin 时 exclude_paths ['/admin'] 必须命中")
            self.assertFalse(pol_ex.check(Action(id="t", kind="http", params={
                "url": f"http://127.0.0.1:18091/admin", "method": "GET"})).allowed)

            for ok_p in ("/app", "/app/", "/app/index.html", "/app/a/b?next=/admin", "/app/%61/list"):
                with self.subTest(positive=ok_p):
                    dec_ok = pol.check(Action(id="t", kind="http", params={
                        "url": f"http://127.0.0.1:18091{ok_p}", "method": "GET"}))
                    self.assertTrue(dec_ok.allowed, f"正向对照 {ok_p} 应放行：{dec_ok.to_dict()}")

    def test_04_host_policy_matches_and_constraints_segment_boundary(self):
        self.assertFalse(host_policy._matches("/application-secret", "/app"))
        self.assertFalse(host_policy._matches("/application", "/app"))
        self.assertTrue(host_policy._matches("/app/users", "/app"))
        self.assertTrue(host_policy._matches("/app", "/app"))

        target = self.sb.target("proj-cons")
        sb_mod.write_project(target, host="127.0.0.1", port=18092)
        (target / "constraints.json").write_text(json.dumps({
            "schema": "constraints/v2",
            "allow": [],
            "deny": [{"kind": "path", "value": "/admin", "why": "forbid admin"}],
        }), encoding="utf-8")
        with mock.patch.dict(os.environ, {
            "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
            "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
        }, clear=False):
            f_administrator = constraints._action_fields({
                "kind": "http", "params": {"url": "http://127.0.0.1:18092/administrator", "method": "GET"}})
            hit, _ = constraints._match({"kind": "path", "value": "/admin"}, f_administrator)
            self.assertFalse(hit, "path 规则 /admin 不得按裸 startswith 粘连 /administrator")
            f_admin = constraints._action_fields({
                "kind": "http", "params": {"url": "http://127.0.0.1:18092/admin/panel", "method": "GET"}})
            hit2, _ = constraints._match({"kind": "path", "value": "/admin"}, f_admin)
            self.assertTrue(hit2, "path 规则 /admin 应段边界匹配 /admin/panel")

            # constraints 配置了 path 规则时，编码分隔符/点段路径必须保守拒绝（卡 0-2 契约 4）
            for p in ("/app/%252e%252e/admin", "/app/%2e%2e/admin", "/app/..%2fadmin"):
                res = constraints.evaluate(str(target), {
                    "kind": "http", "params": {"url": f"http://127.0.0.1:18092{p}", "method": "GET"}})
                self.assertFalse(res.get("allowed"),
                                 f"有 path 约束时编码/遍历请求 {p} 必须被拒，实得 {res}")

    def test_05_mproxy_wire_bypass_zero_mock_and_positive_200(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            target = self.sb.target("proj-wire")
            ep = f"{mock_srv.host}:{mock_srv.port}"
            sb_mod.write_project(
                target, host=mock_srv.host, port=mock_srv.port, allowed_methods=["GET", "HEAD", "OPTIONS"],
                extra_scope={"host_policies": {ep: {"include_paths": ["/app"], "exclude_paths": ["/admin"]}}})
            lease = sb_mod.make_attached_lease(target, quota=20)
            mp = sb_mod.start_mitmdump_direct(target, self.sb)
            self.addCleanup(mp.stop)
            with mock.patch.dict(os.environ, {
                "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
                "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
                "APF_TARGET": str(target),
                "APF_CAPTURE_ENFORCE": "1", "APF_CAPTURE_FENCING": "dsh",
            }, clear=False):
                for p in ("/application-secret", "/app/%252e%252e/admin", "/app/%2e%2e/admin",
                          "/app/..%2fadmin", "/app/%2f..%2fadmin"):
                    st, _, _ = sb_mod.wire_proxy_request(
                        mp.proxy_url, "GET", f"{mock_srv.url}{p}", headers=lease["headers"])
                    self.assertFalse(200 <= st < 300, f"{p} 经 mproxy 不得返回 2xx（实得 {st}）")
                self.assertEqual(mock_srv.count, 0, "所有越界/遍历请求 Mock 命中应为 0")
                for ok_p in ("/app", "/app/index.html", "/app/a/b?next=/admin"):
                    st_ok, _, _ = sb_mod.wire_proxy_request(
                        mp.proxy_url, "GET", f"{mock_srv.url}{ok_p}", headers=lease["headers"])
                    self.assertEqual(st_ok, 200, f"合法 {ok_p} 应 200，实得 {st_ok}")
                self.assertEqual(mock_srv.count, 3)


class QuotaAtomicSettlementB1Tests(unittest.TestCase):
    """任务卡 1-3：intent 级配额原子结算（reserve 占坑 → commit_and_release 结算 / 精确 rid 释放）。"""

    def setUp(self):
        self.sb = sb_mod.Sandbox(prefix="apf-b1-quota-")
        self.addCleanup(self.sb.close)

    def _env_patch(self, target):
        return mock.patch.dict(os.environ, {
            "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
            "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
            "APF_TARGET": str(target), "APF_CAPTURE_ENFORCE": "1", "APF_CAPTURE_FENCING": "dsh",
            "APF_SYSTEM_PAC": "0",
        }, clear=False)

    def _active_reservations_for(self, target, iid):
        import ledger
        res = ledger._reservations(str(target))
        return {k: v for k, v in res.items() if str(v.get("intent_id") or "") == str(iid)}

    def test_01_commit_and_release_contract_idempotency_and_atomicity(self):
        import ledger
        self.assertTrue(hasattr(ledger, "commit_and_release"),
                        "ledger.commit_and_release 未实现（契约：commit_and_release(target, rid, row) -> dict）")
        self.assertTrue(hasattr(ledger, "_append_unlocked"),
                        "ledger._append_unlocked 未实现（锁内写 actual 行并 fsync 的内部实现）")

        t = self.sb.target("cr-unit")
        sb_mod.write_project(t, host="127.0.0.2", port=19981)
        lease = sb_mod.make_attached_lease(t, quota=5)
        iid = lease["intent_id"]

        rid = ledger.reserve(str(t), need=1, intent_id=iid, key="flow|t1")
        self.assertTrue(rid, "reserve 应返回非空 rid")
        row = {"intent_id": iid, "method": "GET", "url": "http://127.0.0.2:19981/api/a",
               "class": "probe", "usage_kind": "actual", "status": 200}
        out1 = ledger.commit_and_release(str(t), rid, dict(row))
        self.assertIsInstance(out1, dict)
        self.assertTrue(out1.get("ok"), f"首次 commit_and_release 应成功：{out1}")
        self.assertNotIn(rid, ledger._reservations(str(t)), "结算成功后 rid 必须从预留表移除")
        ib = ledger.intent_budget(str(t), iid)
        self.assertEqual(ib.get("used_actual"), 1, f"结算后 used_actual 应为 1，实得 {ib}")

        # 幂等：重复结算同一 rid 返回 RESERVATION_NOT_FOUND，绝不重复写账本
        out2 = ledger.commit_and_release(str(t), rid, dict(row))
        self.assertIsInstance(out2, dict)
        self.assertFalse(out2.get("ok"), f"重复结算同一 rid 不得成功：{out2}")
        self.assertEqual(out2.get("code"), "RESERVATION_NOT_FOUND",
                         f"重复结算 code 应为 RESERVATION_NOT_FOUND，实得 {out2}")
        self.assertEqual(ledger.intent_budget(str(t), iid).get("used_actual"), 1,
                         "重复结算导致账本 used_actual 被重复累加！")

        # 失败原子性：_append_unlocked 写账本抛异常时，绝不释放 rid
        rid2 = ledger.reserve(str(t), need=1, intent_id=iid, key="flow|t2")
        with mock.patch.object(ledger, "_append_unlocked",
                               side_effect=OSError("simulated disk full")):
            failed = False
            try:
                ledger.commit_and_release(str(t), rid2, dict(row))
            except Exception:
                failed = True
        self.assertIn(rid2, ledger._reservations(str(t)),
                      "账本写入失败（无论返回失败还是抛异常）都绝不允许释放 rid 预留！")

    def test_02_30_concurrency_quota5_exactly_5_reach_mock_no_leak(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        import ledger

        with sb_mod.MockHTTPServer() as mock_srv:
            t = self.sb.target("conc30")
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port)
            lease = sb_mod.make_attached_lease(t, quota=5)
            iid = lease["intent_id"]
            mp = sb_mod.start_mitmdump_direct(t, self.sb, port=sb_mod.free_port())
            self.addCleanup(mp.stop)

            barrier = threading.Barrier(30)

            def fire(i):
                barrier.wait(timeout=15)
                st, _, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"{mock_srv.url}/api/item?k={i}",
                    headers=lease["headers"], timeout=20.0)
                return st

            with ThreadPoolExecutor(max_workers=30) as pool:
                statuses = list(pool.map(fire, range(30)))

            ok_count = sum(1 for s in statuses if s == 200)
            non2xx = [s for s in statuses if not (200 <= s < 300)]
            self.assertEqual(ok_count, 5, f"quota=5 应恰好 5 个 200，实得 {ok_count}，statuses={statuses}")
            self.assertEqual(len(non2xx), 25)
            for s in non2xx:
                self.assertTrue(400 <= s < 500, f"超配额请求应以 4xx（如 429/409）拒绝，实得 {s}（全量 {statuses}）")
            self.assertEqual(mock_srv.count, 5, f"到达 Mock 的请求总数必须恰好为 5，实得 {mock_srv.count}")

            # 等待在途响应结算完成后核对账本与预留零泄漏
            deadline = time.time() + 5.0
            ib = ledger.intent_budget(str(t), iid)
            while time.time() < deadline:
                ib = ledger.intent_budget(str(t), iid)
                rem = self._active_reservations_for(t, iid)
                if ib.get("used_actual") == 5 and not rem:
                    break
                time.sleep(0.1)
            self.assertEqual(ib.get("used_actual"), 5, f"最终 used_actual 必须为 5，实得 {ib}")
            self.assertEqual(self._active_reservations_for(t, iid), {},
                             "所有请求结束后不得残留该 intent 的预算预留（rid 泄漏）")

    def test_03_slow_response_and_expired_lease_ts_still_settle(self):
        import threading
        import graph
        import ledger

        def slow_responder(entry):
            time.sleep(0.6)
            return 200, {"Content-Type": "application/json"}, '{"slow":true}'

        with sb_mod.MockHTTPServer(responder=slow_responder) as mock_srv:
            t = self.sb.target("slow-settle")
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port)
            lease = sb_mod.make_attached_lease(t, quota=5)
            iid = lease["intent_id"]
            mp = sb_mod.start_mitmdump_direct(t, self.sb, port=sb_mod.free_port())
            self.addCleanup(mp.stop)

            box = {}

            def _send():
                box["res"] = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"{mock_srv.url}/api/slow", headers=lease["headers"], timeout=15.0)

            th = threading.Thread(target=_send, daemon=True)
            th.start()
            # 在慢响应在途期间把租约关闭（等价于租约失效/超时后响应才回来）
            time.sleep(0.2)
            graph.close_assignment(str(t), iid, mode="quarantined",
                                   assignment_id=lease["assignment_id"], reason="b1-slow-inflight-close")
            th.join(timeout=10)
            self.assertIn("res", box, "慢请求线程未在超时内返回")
            st, _, _ = box["res"]
            self.assertEqual(st, 200, f"guard 放行后的在途慢响应即使租约随后被关闭也应返回 200，实得 {st}")

            deadline = time.time() + 4.0
            ib = ledger.intent_budget(str(t), iid)
            while time.time() < deadline:
                ib = ledger.intent_budget(str(t), iid)
                if ib.get("used_actual") == 1 and not self._active_reservations_for(t, iid):
                    break
                time.sleep(0.1)
            self.assertEqual(ib.get("used_actual"), 1,
                             f"在途放行请求响应晚到仍应结算 1 次 actual（不因租约过期而丢账或重复计），实得 {ib}")
            self.assertEqual(self._active_reservations_for(t, iid), {}, "慢响应结算后预留必须清零")

    def test_04_explicit_scope_intent_budget_overrides_quota_probes_including_zero(self):
        import ledger

        # 1) 显式 scope["intent_budget"] = 0：非静态与静态都必须立即 429/4xx，Mock 0 命中（覆盖 quota_probes=20）。
        with sb_mod.MockHTTPServer() as mock_srv:
            t0 = self.sb.target("explicit-zero")
            sb_mod.write_project(t0, host=mock_srv.host, port=mock_srv.port,
                                 extra_scope={"intent_budget": 0})
            lease0 = sb_mod.make_attached_lease(t0, quota=20)
            mp0 = sb_mod.start_mitmdump_direct(t0, self.sb, port=sb_mod.free_port())
            self.addCleanup(mp0.stop)

            st_nonstatic, _, _ = sb_mod.wire_proxy_request(
                mp0.proxy_url, "GET", f"{mock_srv.url}/api/item", headers=lease0["headers"])
            self.assertFalse(200 <= st_nonstatic < 300,
                             f"显式 intent_budget=0 时非静态请求必须立即拒绝，实得 {st_nonstatic}")

            st_static, _, _ = sb_mod.wire_proxy_request(
                mp0.proxy_url, "GET", f"{mock_srv.url}/static/app.js",
                headers=lease0["headers"], timeout=15.0)
            self.assertFalse(200 <= st_static < 300,
                             f"显式 scope.intent_budget=0 时静态请求同样受约束（修正 15），实得 {st_static}")
            self.assertEqual(mock_srv.count, 0, f"intent_budget=0 时 Mock 命中必须为 0，实得 {mock_srv.count}")

        # 2) 显式 scope["intent_budget"] = 3 覆盖 payload.quota_probes = 20：恰好 3 个 200，其余 429/4xx。
        with sb_mod.MockHTTPServer() as mock_srv:
            t3 = self.sb.target("explicit-three")
            sb_mod.write_project(t3, host=mock_srv.host, port=mock_srv.port,
                                 extra_scope={"intent_budget": 3})
            lease3 = sb_mod.make_attached_lease(t3, quota=20)
            mp3 = sb_mod.start_mitmdump_direct(t3, self.sb, port=sb_mod.free_port())
            self.addCleanup(mp3.stop)
            statuses = []
            for i in range(5):
                st, _, _ = sb_mod.wire_proxy_request(
                    mp3.proxy_url, "GET", f"{mock_srv.url}/api/seq?i={i}", headers=lease3["headers"])
                statuses.append(st)
            self.assertEqual(sum(1 for s in statuses if s == 200), 3,
                             f"显式 intent_budget=3 应覆盖 quota_probes=20 只放行 3 次，实得 {statuses}")
            self.assertEqual(mock_srv.count, 3, f"Mock 应只命中 3 次，实得 {mock_srv.count}")

    def test_05_static_and_nonstatic_rate_lanes_and_evidence_fetch_class(self):
        import ledger
        import ratelimit
        from capture import guard as capture_guard

        with sb_mod.MockHTTPServer() as mock_srv:
            t = self.sb.target("static-lane")
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port,
                                 extra_scope={"rate_limit": {"min_interval_seconds": 0.05}})
            lease = sb_mod.make_attached_lease(t, quota=20)
            iid = lease["intent_id"]
            hdrs = lease["headers"]

            calls = []
            real_acquire = ratelimit.acquire

            def spy_acquire(*a, **kw):
                lane = kw.get("lane")
                if lane is None and len(a) >= 6:
                    lane = a[5]
                calls.append({"lane": lane, "args": len(a)})
                return real_acquire(*a, **kw)

            with self._env_patch(t), mock.patch.object(ratelimit, "acquire", new=spy_acquire):
                try:
                    r_static = capture_guard.evaluate(
                        str(t), method="GET", url=f"{mock_srv.url}/assets/app.js",
                        intent_id=iid, attempt_id=hdrs["X-APF-Attempt"],
                        fencing_token=hdrs["X-APF-Fencing"], category="js", request_key="k-static-1")
                except TypeError as exc:
                    self.fail(f"guard.evaluate 不接受 category/request_key 参数：{exc}")
                self.assertTrue(r_static.get("allowed"), f"静态请求在配额充足时应放行，实得 {r_static}")
                self.assertEqual(r_static.get("ledger_class"), "evidence_fetch",
                                 f"静态请求 guard 返回 ledger_class 应为 evidence_fetch，实得 {r_static}")
                static_lanes = [c["lane"] for c in calls]
                self.assertIn("capture-static", static_lanes,
                              f"静态请求必须走 ratelimit.acquire(lane='capture-static')，实得 lanes={static_lanes}")
                if r_static.get("reservation_id"):
                    ledger.release(str(t), r_static["reservation_id"])

                calls.clear()
                r_nonstatic = capture_guard.evaluate(
                    str(t), method="GET", url=f"{mock_srv.url}/api/nonstatic-lane",
                    intent_id=iid, attempt_id=hdrs["X-APF-Attempt"],
                    fencing_token=hdrs["X-APF-Fencing"], category="api", request_key="k-api-1")
                self.assertTrue(r_nonstatic.get("allowed"), f"非静态请求应放行，实得 {r_nonstatic}")
                self.assertEqual(r_nonstatic.get("ledger_class"), "probe",
                                 f"非静态 ledger_class 应为 probe，实得 {r_nonstatic}")
                self.assertIn("capture-proxy", [c["lane"] for c in calls],
                              f"非静态请求必须走 ratelimit.acquire(lane='capture-proxy')，实得 {calls}")
                if r_nonstatic.get("reservation_id"):
                    ledger.release(str(t), r_nonstatic["reservation_id"])

            # 真实 mproxy 静态证据行验证：class=evidence_fetch、usage_kind=actual、计 used_evidence 不计 used_actual。
            mp = sb_mod.start_mitmdump_direct(t, self.sb, port=sb_mod.free_port())
            self.addCleanup(mp.stop)
            st_e, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/assets/evidence_probe.js",
                headers=hdrs, timeout=15.0)
            self.assertEqual(st_e, 200, f"未设显式 intent_budget 时静态证据请求应 200，实得 {st_e}")
            deadline = time.time() + 4.0
            ib = ledger.intent_budget(str(t), iid)
            while time.time() < deadline:
                ib = ledger.intent_budget(str(t), iid)
                if ib.get("used_evidence", 0) >= 1:
                    break
                time.sleep(0.1)
            rows = [r for r in ledger.read(str(t))
                    if str(r.get("url", "")).endswith("/assets/evidence_probe.js")]
            self.assertTrue(rows, "静态请求应写入实际账本行")
            for row in rows:
                self.assertEqual(row.get("class"), "evidence_fetch")
                self.assertEqual(row.get("usage_kind"), "actual")
            self.assertGreaterEqual(int(ib.get("used_evidence") or 0), 1)
            self.assertEqual(int(ib.get("used_actual") or 0), 0,
                             f"纯静态 evidence_fetch 行不得计入 used_actual，实得 {ib}")

    def test_06_identical_concurrent_slow_requests_release_exact_rid_and_count_exact(self):
        """总纲 1-3 必测：完全相同的 URL 并发慢请求——不能用 method+URL 模糊释放预留导致少算或误释放。"""
        import threading
        from concurrent.futures import ThreadPoolExecutor
        import ledger

        def slow_responder(entry):
            time.sleep(0.6)
            return 200, {"Content-Type": "application/json"}, '{"same":true}'

        with sb_mod.MockHTTPServer(responder=slow_responder) as mock_srv:
            t = self.sb.target("same-url-conc")
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port)
            lease = sb_mod.make_attached_lease(t, quota=4)
            iid = lease["intent_id"]
            mp = sb_mod.start_mitmdump_direct(t, self.sb, port=sb_mod.free_port())
            self.addCleanup(mp.stop)

            url = f"{mock_srv.url}/api/same"  # 5 个请求完全相同的 URL！
            results = {}

            def _one(tag):
                results[tag] = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", url, headers=lease["headers"], timeout=15.0)[0]

            pool = ThreadPoolExecutor(max_workers=5)
            self.addCleanup(pool.shutdown, wait=True)
            futs = [pool.submit(_one, f"w1-{i}") for i in range(2)]
            # 等第一波 2 个完全相同的请求都到达 Mock（确认它们已在途并持有预留）
            deadline = time.time() + 4.0
            while time.time() < deadline and mock_srv.count < 2:
                time.sleep(0.05)
            self.assertEqual(mock_srv.count, 2, f"第一波 2 个慢请求应先到达 Mock，实得 {mock_srv.count}")
            futs += [pool.submit(_one, f"w2-{i}") for i in range(3)]
            for f in futs:
                f.result(timeout=15)

            statuses = list(results.values())
            ok_count = sum(1 for s in statuses if s == 200)
            self.assertEqual(mock_srv.count, 4,
                             f"quota=4 且完全相同 URL 并发，到达 Mock 必须恰好 4 个（实得 {mock_srv.count}，statuses={statuses}）")
            self.assertEqual(ok_count, 4, f"成功 200 必须恰好 4 个，实得 {ok_count}（{statuses}）")

            deadline = time.time() + 5.0
            ib = ledger.intent_budget(str(t), iid)
            while time.time() < deadline:
                ib = ledger.intent_budget(str(t), iid)
                if ib.get("used_actual") == 4 and not self._active_reservations_for(t, iid):
                    break
                time.sleep(0.1)
            self.assertEqual(ib.get("used_actual"), 4,
                             f"账本 used_actual 必须恰好 4（不能因 method+URL 模糊释放而少记），实得 {ib}")
            self.assertEqual(self._active_reservations_for(t, iid), {},
                             "全部完成后预留表必须无该 intent 残留 rid（精确释放）")


if __name__ == "__main__":
    unittest.main()
