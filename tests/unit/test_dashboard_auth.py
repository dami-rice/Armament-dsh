# -*- coding: utf-8 -*-
"""任务卡 0-3：8799 控制面双层认证、DNS-Rebinding/CSRF 防护、桥接特权收口与 attach 加固红灯测试。

全部 dashboard 实例均起在沙箱临时端口、沙箱 workspace/HOME/trash 内；不碰线上 8799。
"""
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "dashboard"))

import graph  # noqa: E402
import _sandbox as sb_mod  # noqa: E402

JSON_CT = {"Content-Type": "application/json"}


class DashboardAuthTests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox("apf-0-3-")
        self.addCleanup(self.sb.close)

    def _mk_target(self, name="proj"):
        t = self.sb.target(name)
        sb_mod.write_project(t, host="127.0.0.1", port=18950, allowed_methods=["GET", "HEAD", "OPTIONS"],
                             graph_jsonl=True)
        node = graph.append_node(str(t), "intent", payload={"summary": "auth test"}, state="open")
        return t, node["id"]

    def _ui_h(self, d):
        return {"X-APF-Dashboard-Token": d.ui_token}

    def _br_h(self, d):
        return {"X-APF-Bridge-Key": d.bridge_key}

    def _post(self, d, path, body, headers=None, ct="application/json"):
        h = dict(headers or {})
        if ct is not None:
            h["Content-Type"] = ct
        raw = json.dumps(body) if body is not None else b""
        st, rh, rb = sb_mod.raw_http(d.port, "POST", path, headers=h, body=raw)
        try:
            js = json.loads(rb.decode("utf-8", "replace")) if rb else {}
        except Exception:
            js = {}
        return st, rh, js, rb

    # 1) 无 token 只读接口 401/403；/api/health 脱敏最小字段
    def test_01_no_token_read_endpoints_and_health_minimal(self):
        t, _ = self._mk_target("p1")
        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace, mode="managed",
                                   default_target=t)
        self.addCleanup(d.stop)
        for ep in ("/api/snapshot", "/api/targets"):
            st, _, _ = sb_mod.raw_http(d.port, "GET", f"{ep}?t={t}")
            self.assertIn(st, (401, 403), f"无 token GET {ep} 必须 401/403，实得 {st}")

        st, _, body = sb_mod.raw_http(d.port, "GET", "/api/health")
        self.assertEqual(st, 200)
        js = json.loads(body.decode("utf-8"))
        self.assertTrue(js.get("ok"))
        self.assertEqual(js.get("auth_protocol"), 1)
        for secret_key in ("workspace", "target", "pid", "version", "manage"):
            self.assertNotIn(secret_key, js, f"未认证 /api/health 不得泄露 {secret_key}：{js}")
        self.assertEqual(js.get("auth_required"), True)

        # 带 ui_token 的 health 返回版本与 pid，且版本与 package.json 一致
        st2, _, body2 = sb_mod.raw_http(d.port, "GET", "/api/health", headers=self._ui_h(d))
        self.assertEqual(st2, 200)
        js2 = json.loads(body2.decode("utf-8"))
        pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(str(js2.get("version")), str(pkg.get("version")), f"版本应取自 package.json：{js2}")

    # 2) Host / Origin / Sec-Fetch-Site 防 DNS Rebinding 与跨站
    def test_02_host_origin_sec_fetch_site_rejected(self):
        t, _ = self._mk_target("p2")
        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace, mode="managed",
                                   default_target=t)
        self.addCleanup(d.stop)
        # 正确 token + 恶意 Host
        st1, _, b1 = sb_mod.raw_http(
            d.port, "GET", "/api/snapshot", headers={**self._ui_h(d), "Host": "evil-rebind.example"})
        self.assertEqual(st1, 403, f"恶意 Host 应 403，实得 {st1}")
        self.assertIn(b"HOST_FORBIDDEN", b1)

        # 正确 token + 跨站 Origin
        st2, _, b2 = sb_mod.raw_http(
            d.port, "GET", f"/api/snapshot?t={t}",
            headers={**self._ui_h(d), "Origin": "http://evil-rebind.example"})
        self.assertEqual(st2, 403)
        self.assertIn(b"ORIGIN_FORBIDDEN", b2)

        # 正确 token + Sec-Fetch-Site: cross-site
        st3, _, b3 = sb_mod.raw_http(
            d.port, "GET", "/api/snapshot",
            headers={**self._ui_h(d), "Sec-Fetch-Site": "cross-site"})
        self.assertEqual(st3, 403)
        self.assertIn(b"CROSS_SITE_FORBIDDEN", b3)

        # 正常 localhost Host（去端口后 localhost）允许
        st_ok, _, _ = sb_mod.raw_http(
            d.port, "GET", "/api/targets",
            headers={**self._ui_h(d), "Host": f"localhost:{d.port}"})
        self.assertEqual(st_ok, 200)

    # 3) Content-Type 在鉴权后 415；OPTIONS 403 且无 CORS Allow 头
    def test_03_content_type_415_and_options_no_cors(self):
        t, _ = self._mk_target("p3")
        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace, mode="managed",
                                   default_target=t)
        self.addCleanup(d.stop)
        # 无 token text/plain 必须先被鉴权拒绝（401/403）而不是 415 或 200
        st_noauth, _, _ = sb_mod.raw_http(
            d.port, "POST", "/api/planner/remind", headers={"Content-Type": "text/plain"}, body=b"{}")
        self.assertIn(st_noauth, (401, 403))

        st_ct, _, js, _ = self._post(d, "/api/planner/remind",
                                     {"target": str(t), "message": "hi"},
                                     headers=self._ui_h(d), ct="text/plain")
        self.assertEqual(st_ct, 415, f"合法 token + text/plain 必须 415，实得 {st_ct} {js}")
        self.assertIn("UNSUPPORTED_MEDIA_TYPE", str(js.get("code") or js))

        st_opt, h_opt, _ = sb_mod.raw_http(
            d.port, "OPTIONS", "/api/dsh/claim",
            headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "POST"})
        self.assertFalse(200 <= st_opt < 300)
        self.assertNotIn("access-control-allow-origin", h_opt)

        # 响应安全头（卡 0-3 契约要求）
        _, h_health, _ = sb_mod.raw_http(d.port, "GET", "/api/health")
        self.assertEqual(h_health.get("cross-origin-resource-policy"), "same-origin")
        self.assertEqual(h_health.get("x-frame-options"), "DENY")

    # 4) 仅 ui_token 调所有 /api/dsh/* 一律 403 BRIDGE_KEY_REQUIRED 且 graph 零变化
    def test_04_ui_token_cannot_call_any_dsh_bridge_route(self):
        t, iid = self._mk_target("p4")
        import dashboard.server as srv
        dsh_routes = sorted(p for p in srv.POST_ROUTES if p.startswith("/api/dsh/"))
        self.assertGreaterEqual(len(dsh_routes), 10, f"/api/dsh/* 路由应完整列出，实得 {dsh_routes}")

        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace, mode="managed",
                                   default_target=t)
        self.addCleanup(d.stop)
        gf = Path(t) / "graph.jsonl"
        before_bytes = gf.read_bytes()
        before_nodes = graph.load(str(t))

        for route in dsh_routes:
            with self.subTest(route=route):
                body = {
                    "target": str(t), "intent_id": iid, "agent": "dsh:worker-impersonate",
                    "assignment_id": "asg-forged", "planner": "dsh:evil",
                    "reason": "forged bridge call", "mode": "quarantined",
                    "kind": "finding", "payload": {"title": "forged", "summary": "forged"},
                    "count": 1,
                }
                st, _, js, _ = self._post(d, route, body, headers=self._ui_h(d))
                self.assertEqual(st, 403, f"仅 ui_token 调 {route} 必须 403，实得 {st} {js}")
                self.assertEqual(str(js.get("code") or ""), "BRIDGE_KEY_REQUIRED",
                                 f"{route} 拒绝码应为 BRIDGE_KEY_REQUIRED：{js}")
        self.assertEqual(gf.read_bytes(), before_bytes, "ui_token 尝试桥接接口不得改动 graph.jsonl 任何字节")
        self.assertEqual(graph.load(str(t)), before_nodes)

        # 额外核对：ui_token 调 /api/intent/budget 缺 confirm:true 必须 400（B0 确认规则）
        st_b, _, js_b, _ = self._post(
            d, "/api/intent/budget",
            {"target": str(t), "intent_id": iid, "extend": 10, "reason": "test budget"},
            headers=self._ui_h(d))
        self.assertEqual(st_b, 400, f"ui_token 调 budget 缺 confirm:true 应 400，实得 {st_b} {js_b}")

    # 5) bridge_key 正常 assign+attach 得真 fencing_token；record intent_id 空 400；origin 标记
    def test_05_bridge_key_real_assign_attach_and_record_validation(self):
        t, iid = self._mk_target("p5")
        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace, mode="managed",
                                   default_target=t)
        self.addCleanup(d.stop)
        bh = self._br_h(d)

        st_a, _, js_a, raw_a = self._post(
            d, "/api/dsh/assign",
            {"target": str(t), "intent_id": iid, "planner": "dsh:planner", "request_id": "req-b0-auth-1"},
            headers=bh)
        self.assertEqual(st_a, 200, f"bridge_key assign 应 200：{js_a} {raw_a[:200]!r}")
        node_after_a = graph.load(str(t))[iid]
        aid = str(node_after_a["payload"].get("assignment_id") or "")
        self.assertTrue(aid)

        st_at, _, js_at, _ = self._post(
            d, "/api/dsh/attach",
            {"target": str(t), "intent_id": iid, "assignment_id": aid, "agent": "dsh:worker-sec"},
            headers=bh)
        self.assertEqual(st_at, 200, f"bridge_key attach 应 200：{js_at}")
        token_now = str(graph.load(str(t))[iid]["payload"].get("fencing_token") or "")
        self.assertTrue(token_now)
        self.assertEqual(str(js_at.get("fencing_token") or ""), token_now,
                         f"attach 响应应返回当前真 fencing_token：{js_at}")

        # 合法 bridge record：origin 标记为 dsh-bridge
        st_rec, _, js_rec, _ = self._post(
            d, "/api/dsh/record",
            {"target": str(t), "intent_id": iid, "agent": "dsh:worker-sec",
             "kind": "evidence", "payload": {"title": "ev1", "summary": "evidence ok"}},
            headers=bh)
        self.assertEqual(st_rec, 200, f"合法 bridge record 应 200：{js_rec}")
        self.assertEqual(str(js_rec.get("origin") or ""), "dsh-bridge",
                         f"/api/dsh/record 返回必须带 origin='dsh-bridge'：{js_rec}")

        # intent_id="" 传 finding：必须 400 且不新增 finding
        findings_before = [n for n in graph.load(str(t)).values()
                           if isinstance(n, dict) and n.get("kind") in ("finding", "find")]
        st_bad, _, _, _ = self._post(
            d, "/api/dsh/record",
            {"target": str(t), "intent_id": "", "agent": "dsh:worker-sec",
             "kind": "finding", "payload": {"title": "no-intent", "summary": "should fail"}},
            headers=bh)
        findings_after = [n for n in graph.load(str(t)).values()
                          if isinstance(n, dict) and n.get("kind") in ("finding", "find")]
        self.assertEqual(st_bad, 400, f"record intent_id='' 必须 400，实得 {st_bad}")
        self.assertEqual(len(findings_after), len(findings_before))

        # Router 工具显式 router_write=true 且 intent_id 为空：允许落 finding（无 owner 锁，但仍归因可选）
        st_rw, _, js_rw, _ = self._post(
            d, "/api/dsh/record",
            {"target": str(t), "intent_id": "", "router_write": True,
             "related_intent_id": iid, "agent": "dsh:router-session",
             "kind": "finding", "payload": {"title": "router-finding", "summary": "router write ok"}},
            headers=bh)
        self.assertEqual(st_rw, 200, f"Router finding_record 空 intent 应被 router_write 放行：{js_rw}")
        self.assertEqual(str(js_rw.get("origin") or ""), "dsh-bridge")
        self.assertTrue(str(js_rw.get("finding_id") or ""), f"应返回 finding_id：{js_rw}")
        nodes_now = graph.load(str(t))
        rw_fid = str(js_rw.get("finding_id") or "")
        self.assertTrue(any(
            str((n.get("payload") or {}).get("finding_id") or (n.get("payload") or {}).get("find_id")
                or n.get("id") or "") == rw_fid
            for n in nodes_now.values()), "Router 桥接回写的 finding 必须落进 graph.jsonl")

        # router_write 必须是显式布尔 true；字符串 "true" 仍按原规则 400
        findings_before2 = [n for n in graph.load(str(t)).values()
                            if isinstance(n, dict) and n.get("kind") in ("finding", "find")]
        st_rw_str, _, _, _ = self._post(
            d, "/api/dsh/record",
            {"target": str(t), "intent_id": "", "router_write": "true",
             "agent": "dsh:worker-sec", "kind": "finding",
             "payload": {"title": "string-flag", "summary": "should fail"}},
            headers=bh)
        self.assertEqual(st_rw_str, 400, "router_write 字符串不得视为显式开启")
        findings_after2 = [n for n in graph.load(str(t)).values()
                           if isinstance(n, dict) and n.get("kind") in ("finding", "find")]
        self.assertEqual(len(findings_after2), len(findings_before2))

        # Router 无 intent 写通道不允许裸写普通 evidence；但 Verifier 独立复核证据（带 evidence_for）允许
        st_bare_ev, _, _, _ = self._post(
            d, "/api/dsh/record",
            {"target": str(t), "intent_id": "", "router_write": True,
             "agent": "dsh:router-session", "kind": "evidence",
             "payload": {"title": "bare", "summary": "no evidence_for"}},
            headers=bh)
        self.assertEqual(st_bare_ev, 400, "router_write 裸写 evidence 必须拒绝")
        finding_id = str(js_rw.get("finding_id") or "")
        st_ver, _, js_ver, _ = self._post(
            d, "/api/dsh/record",
            {"target": str(t), "intent_id": "", "router_write": True,
             "related_intent_id": iid, "agent": "dsh:router-session", "kind": "evidence",
             "payload": {"title": "独立复核证据", "summary": "verified", "role": "Verifier",
                         "evidence_for": finding_id, "verdict": "confirmed"}},
            headers=bh)
        self.assertEqual(st_ver, 200, f"Router Verifier 复核证据应放行：{js_ver}")
        self.assertEqual(str(js_ver.get("origin") or ""), "dsh-bridge")

    # 6) managed=False 独立模式下 /api/dsh/* 一律非 2xx（409/403）且状态不变
    def test_06_standalone_mode_blocks_dsh_bridge_even_with_forged_headers(self):
        t, iid = self._mk_target("p6")
        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace, mode="standalone",
                                   default_target=t)
        self.addCleanup(d.stop)
        gf = Path(t) / "graph.jsonl"
        before = gf.read_bytes()
        for fake_h in ({}, self._ui_h(d), self._br_h(d)):
            h = {**fake_h, "X-APF-Bridge-Key": d.bridge_key, "X-APF-Dashboard-Token": d.ui_token}
            st, _, js, _ = self._post(
                d, "/api/dsh/claim",
                {"target": str(t), "intent_id": iid, "agent": "dsh:rogue"}, headers=h)
            self.assertFalse(200 <= st < 300, f"独立模式 /api/dsh/claim 必须非 2xx，实得 {st} {js}")
            self.assertIn(st, (403, 409))
        self.assertEqual(gf.read_bytes(), before, "独立模式伪造桥接头不得改动 graph.jsonl")

    # 7) ui_token 不能改 mission/update 中的范围字段（SCOPE_CHANGE_NEEDS_CONFIRM）
    def test_07_ui_token_cannot_change_mission_scope(self):
        t, _ = self._mk_target("p7")
        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace, mode="managed",
                                   default_target=t)
        self.addCleanup(d.stop)
        scope_file = Path(t) / "scope.json"
        h0 = hashlib.sha256(scope_file.read_bytes()).hexdigest()

        st, _, js, _ = self._post(
            d, "/api/mission/update",
            {"target": str(t), "hosts": ["evil-out-of-scope.example:443"]},
            headers=self._ui_h(d))
        h1 = hashlib.sha256(scope_file.read_bytes()).hexdigest()
        self.assertEqual(st, 403, f"ui_token 改 scope hosts 必须 403，实得 {st} {js}")
        self.assertIn("SCOPE_CHANGE_NEEDS_CONFIRM", json.dumps(js, ensure_ascii=False))
        self.assertEqual(h1, h0, "拒绝改范围后 scope.json 哈希不得变化")

    # 8) 会话通道：POST /api/auth/session → apf_sess HttpOnly Cookie → /api/stream；/api/auth/check
    def test_08_session_cookie_for_stream_and_auth_check(self):
        t, _ = self._mk_target("p8")
        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace, mode="managed",
                                   default_target=t)
        self.addCleanup(d.stop)

        # auth/check 带有效 ui_token → 200 {ok:true}
        st_c, _, b_c = sb_mod.raw_http(d.port, "GET", "/api/auth/check", headers=self._ui_h(d))
        self.assertEqual(st_c, 200)
        self.assertTrue(json.loads(b_c.decode("utf-8")).get("ok"))
        st_c_no, _, _ = sb_mod.raw_http(d.port, "GET", "/api/auth/check")
        self.assertIn(st_c_no, (401, 403))

        # 无 token /api/stream 拒绝
        st_s_no, _ = sb_mod.http_stream_status(d.port, f"/api/stream?t={t}")
        self.assertIn(st_s_no, (401, 403))

        # 换 Cookie
        st_s, h_s, js_s, _ = self._post(d, "/api/auth/session", {}, headers=self._ui_h(d))
        self.assertEqual(st_s, 200, f"POST /api/auth/session 应 200，实得 {st_s} {js_s}")
        sc = h_s.get("set-cookie") or ""
        self.assertIn("apf_sess=", sc)
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Strict", sc)
        cookie_pair = sc.split(";", 1)[0]
        st_stream, _ = sb_mod.http_stream_status(
            d.port, f"/api/stream?t={t}", headers={"Cookie": cookie_pair})
        self.assertEqual(st_stream, 200, f"带有效 apf_sess Cookie 的 /api/stream 应 200，实得 {st_stream}")

    # 9) 静态壳无 token 可读且 HTML/JS 不含 token
    def test_09_static_shell_public_and_contains_no_tokens(self):
        t, _ = self._mk_target("p9")
        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace, mode="managed",
                                   default_target=t)
        self.addCleanup(d.stop)
        st, _, body = sb_mod.raw_http(d.port, "GET", "/")
        self.assertEqual(st, 200)
        self.assertNotIn(d.ui_token.encode(), body)
        self.assertNotIn(d.bridge_key.encode(), body)
        st_js, _, body_js = sb_mod.raw_http(d.port, "GET", "/static/app.js")
        self.assertEqual(st_js, 200)
        self.assertNotIn(d.ui_token.encode(), body_js)
        self.assertNotIn(d.bridge_key.encode(), body_js)

    # 10) graph.attach_intent 不泄露 aid、dispatching 非占位 owner 防改绑；set_lease_key 可调用
    def test_10_attach_intent_no_aid_leak_and_no_rebind_and_set_lease_key(self):
        t = self.sb.target("p10-graph")
        sb_mod.write_project(t, host="127.0.0.1", port=18951)

        # 10a: aid 不匹配时错误消息不得含完整 assignment_id
        n1 = graph.append_node(str(t), "intent", payload={"summary": "g1"}, state="open")
        assigned1 = graph.assign_intent(str(t), n1["id"], "dsh:planner")
        cur_aid = assigned1["payload"]["assignment_id"]
        wrong_aid = "asg-totally-wrong-secret-777"
        with self.assertRaises(ValueError) as cm:
            graph.attach_intent(str(t), n1["id"], wrong_aid, "dsh:worker-x")
        msg = str(cm.exception)
        self.assertNotIn(cur_aid, msg, f"错误消息泄露了真实 assignment_id：{msg}")
        self.assertNotIn(wrong_aid, msg, f"错误消息泄露了传入的完整 assignment_id：{msg}")
        self.assertIn("aid_sha256", msg)

        # 10b: dispatching 状态 owner 已被非占位真实 Worker 占用时不得改绑给另一个 worker
        n2 = graph.append_node(str(t), "intent", payload={"summary": "g2"}, state="open")
        assigned2 = graph.assign_intent(str(t), n2["id"], "dsh:planner")
        aid2 = assigned2["payload"]["assignment_id"]
        graph.update_node(str(t), n2["id"], owner="dsh:real-bound-worker")
        with self.assertRaises(ValueError):
            graph.attach_intent(str(t), n2["id"], aid2, "dsh:other-worker")
        self.assertEqual(graph.load(str(t))[n2["id"]]["owner"], "dsh:real-bound-worker",
                         "dispatching 已绑定真实 Worker 后拒绝改绑")

        # 10c: set_lease_key 存在且兼容 bytes 与 hex str
        self.assertTrue(callable(getattr(graph, "set_lease_key", None)),
                        "graph.set_lease_key 必须存在（B0 占位，B1 做 HMAC）")
        graph.set_lease_key(bytes.fromhex("ab" * 32))
        graph.set_lease_key("ab" * 32)

    def test_11_early_reject_post_drains_body_no_rst_and_stream_aligned(self):
        """鉴权早拒 403 发生在 _read_json_body 之前：必须先排干请求体，严禁 RST 顶掉响应或错位后续请求。"""
        import socket
        import time

        t, _ = self._mk_target("p11")
        d = sb_mod.start_dashboard(self.sb, workspace=self.sb.workspace, mode="managed",
                                   default_target=t)
        self.addCleanup(d.stop)

        def _recv_http_response(sock):
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(65536)
                if not chunk:
                    raise AssertionError(f"响应头未收完整连接即 EOF：{buf!r}")
                buf += chunk
            head, body = buf.split(b"\r\n\r\n", 1)
            cl = 0
            for ln in head.split(b"\r\n"):
                if ln.lower().startswith(b"content-length:"):
                    cl = int(ln.split(b":", 1)[1].strip())
            while len(body) < cl:
                chunk = sock.recv(65536)
                if not chunk:
                    raise AssertionError(f"响应体未收完整连接即 EOF：{len(body)}/{cl}")
                body += chunk
            status_line = head.split(b"\r\n", 1)[0].decode("latin1")
            return status_line, head.decode("latin1"), body, body[cl:]

        # A) Connection: close + 分段发 body（先 headers，80ms 后才发 body）：
        #    服务端不得因未读 body 残留而发出 RST 把 403 顶掉（WinError 10053/10054）。
        body_a = json.dumps({"pad": "x" * 800}).encode("utf-8")
        hdr_a = (
            f"POST /api/dsh/usage HTTP/1.1\r\nHost: 127.0.0.1:{d.port}\r\n"
            f"Content-Type: application/json\r\nX-APF-Dashboard-Token: {d.ui_token}\r\n"
            f"Content-Length: {len(body_a)}\r\nConnection: close\r\n\r\n"
        ).encode()
        s = socket.create_connection(("127.0.0.1", d.port), timeout=5)
        s.settimeout(5.0)
        try:
            s.sendall(hdr_a)
            time.sleep(0.08)
            s.sendall(body_a)
            st_line, hdrs_txt, body, _ = _recv_http_response(s)
            self.assertTrue(st_line.startswith("HTTP/1.1 403 "), f"实得状态行：{st_line}")
            self.assertIn(b"BRIDGE_KEY_REQUIRED", body)
            self.assertIn("connection: close", hdrs_txt.lower(), "Connection: close 请求应有明确关闭语义响应头")
            # 正常 EOF 收尾，不得抛 ConnectionResetError / ConnectionAbortedError / TimeoutError
            tail = s.recv(64)
            self.assertEqual(tail, b"", "排空 body 后关连接应收到干净 FIN，不应残留字节或超时")
        finally:
            s.close()

        # B) HTTP/1.1 keep-alive 早拒 403 后，同一连接再发 GET /api/health：残留 body 若被当下一请求解析必然失败。
        body_b = json.dumps({"pad": "y" * 2000}).encode("utf-8")
        hdr_b = (
            f"POST /api/dsh/record HTTP/1.1\r\nHost: 127.0.0.1:{d.port}\r\n"
            f"Content-Type: application/json\r\nX-APF-Dashboard-Token: {d.ui_token}\r\n"
            f"Content-Length: {len(body_b)}\r\nConnection: keep-alive\r\n\r\n"
        ).encode()
        next_req = (
            f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{d.port}\r\nConnection: close\r\n\r\n"
        ).encode()
        s2 = socket.create_connection(("127.0.0.1", d.port), timeout=5)
        s2.settimeout(5.0)
        try:
            s2.sendall(hdr_b + body_b)
            st1, hdrs1, b1, extra1 = _recv_http_response(s2)
            self.assertTrue(st1.startswith("HTTP/1.1 403 "), f"第一请求实得状态行：{st1}")
            self.assertEqual(extra1, b"", "不应有跨响应多吐字节")
            # keep-alive 下若服务端选择关连接也必须头里声明 Connection: close；本实现排空后保持流对齐。
            s2.sendall(next_req)
            st2, _, b2, _ = _recv_http_response(s2)
            self.assertTrue(st2.startswith("HTTP/1.1 200 "), f"同连接后续 /api/health 应 200（流对齐），实得：{st2} hdrs={hdrs1!r}")
            self.assertIn(b'"ok"', b2)
        finally:
            s2.close()


if __name__ == "__main__":
    unittest.main()

