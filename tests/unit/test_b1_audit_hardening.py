# -*- coding: utf-8 -*-
"""B1 第二轮合同审计补强红灯测试（先红后绿留证）。

覆盖首轮测试未覆盖的审计缺口：
- 1-6: lease_epoch 未纳入 HMAC 导致截断+改大 epoch 绕过高水位回滚；_seq 只校验不写入/重放行未拒；
- 1-1: X-APF-Role 客户端请求头伪造角色绕过 host_policies.roles 约束；
- 1-4: 无 body/keyword 约束时 >2MB 未按合同 667 截断审计而是 413；表单 filename 精确解析；
- 1-8: reserve 预留文件未同步 fsync（合同 802），普通请求详情日志仍逐条 os.fsync；
- 1-5: __selfcheck 在 mproxy 未拿到 lease_key（no_key_in_process）时未 fail-closed、返回缺 via/fencing 字段。
"""
import copy
import json
import os
import secrets
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for p in (str(ROOT), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _sandbox as sb_mod  # noqa: E402
import graph  # noqa: E402
import lease_auth  # noqa: E402
import ledger  # noqa: E402
from capture import guard  # noqa: E402
from capture import mitm_addon as ma  # noqa: E402
from capture import recorder as rec  # noqa: E402


def _clear_keys():
    try:
        graph.set_lease_key(None)
    except Exception:
        pass
    try:
        lease_auth.set_lease_key(None)
    except Exception:
        pass


def _write_constraints(target, deny=None, allow=None):
    data = {"schema": "constraints/v2", "allow": list(allow or []), "deny": list(deny or [])}
    (Path(target) / "constraints.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _last_idx_for_intent(lines, iid):
    for i in range(len(lines) - 1, -1, -1):
        if not lines[i].strip():
            continue
        try:
            row = json.loads(lines[i])
        except Exception:
            continue
        if isinstance(row, dict) and str(row.get("id")) == str(iid):
            return i
    return -1


class B1AuditHardeningTests(unittest.TestCase):
    def setUp(self):
        _clear_keys()
        self.sb = sb_mod.Sandbox(prefix="apf-b1-audit-")
        self.addCleanup(self.sb.close)
        self.addCleanup(_clear_keys)
        self.key = secrets.token_hex(32)

    def _start_mproxy(self, target, lease_key=None):
        mp = sb_mod.start_mitmdump_direct(
            target, self.sb, port=sb_mod.free_port(), lease_key=lease_key)
        self.addCleanup(mp.stop)
        return mp

    def test_01_lease_epoch_signed_and_epoch_bump_rollback_blocked(self):
        t = self.sb.target("ep-hmac")
        with sb_mod.MockHTTPServer() as mock_srv:
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port)
            graph.set_lease_key(self.key)
            lease = sb_mod.make_attached_lease(str(t), worker="dsh:worker-ep", quota=20)
            iid = lease["intent_id"]
            aid = lease["assignment_id"]
            node = graph.get(str(t), iid)

            with self.subTest(part="epoch_in_hmac"):
                ok0, why0 = lease_auth.verify_lease(node)
                self.assertTrue(ok0, f"原签名节点验签应通过：{why0}")
                tampered = copy.deepcopy(node)
                tampered["payload"]["lease_epoch"] = int(tampered["payload"].get("lease_epoch") or 0) + 7
                ok1, why1 = lease_auth.verify_lease(tampered)
                self.assertFalse(ok1, "仅篡改 payload.lease_epoch 时 verify_lease 必须判签名不匹配（lease_epoch 必须纳入 HMAC）")
                self.assertEqual(why1, "sig_mismatch")

            with self.subTest(part="sign_lease_public_api"):
                fn = getattr(lease_auth, "sign_lease", None)
                self.assertTrue(callable(fn), "总纲 1-6 指定公开签名函数 sign_lease(node, key=None) 必须存在")
                if callable(fn):
                    self.assertEqual(fn(node), lease_auth.compute_sig(node))

            mp = self._start_mproxy(t, lease_key=self.key)
            st0, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/ep", headers=lease["headers"])
            self.assertEqual(st0, 200, f"隔离前正常请求应 200，实得 {st0}")
            self.assertEqual(mock_srv.count, 1)

            graph.close_assignment(str(t), iid, mode="quarantined", assignment_id=aid, reason="audit-ep")
            st_q, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/ep", headers=lease["headers"])
            self.assertFalse(200 <= st_q < 300)
            self.assertEqual(mock_srv.count, 1)

            # 攻击者截掉 quarantined 行，并把残留 running 行的 lease_epoch 改成 quarantine 的高水位值（不改正文其它字段）
            gp = Path(t) / "graph.jsonl"
            lines = gp.read_text(encoding="utf-8").splitlines()
            q_idx = _last_idx_for_intent(lines, iid)
            q_row = json.loads(lines[q_idx])
            q_epoch = int((q_row.get("payload") or {}).get("lease_epoch") or 0)
            del lines[q_idx]
            r_idx = _last_idx_for_intent(lines, iid)
            r_row = json.loads(lines[r_idx])
            self.assertEqual(r_row.get("state"), "running")
            r_row["payload"]["lease_epoch"] = q_epoch  # 精确等于 mproxy 内存高水位（ep < hw 不成立）
            lines[r_idx] = json.dumps(r_row, ensure_ascii=False)
            gp.write_text("\n".join(lines) + "\n", encoding="utf-8")

            with self.subTest(part="bump_epoch_e2e"):
                st_e, _, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"{mock_srv.url}/api/ep", headers=lease["headers"])
                self.assertFalse(
                    200 <= st_e < 300,
                    f"[安全绕过复现] 截断 quarantine 后仅改大 running 行 lease_epoch={q_epoch}，旧租约竟被放行（实得 {st_e}）")
                self.assertEqual(mock_srv.count, 1, "epoch 篡改回滚后请求绝不允许到达 Mock")

    def test_02_seq_written_monotonic_and_replay_lines_rejected(self):
        t = self.sb.target("seq-mono")
        sb_mod.write_project(t, host="127.0.0.2", port=19988)
        graph.set_lease_key(self.key)
        lease = sb_mod.make_attached_lease(str(t), worker="dsh:worker-seq", quota=20)
        iid = lease["intent_id"]
        for k in range(3):
            graph.update_node(str(t), iid, payload_merge={"audit_mark": k})

        gp = Path(t) / "graph.jsonl"
        lines = gp.read_text(encoding="utf-8").splitlines()
        rows = []
        for ln in lines:
            if not ln.strip():
                continue
            r = json.loads(ln)
            if r.get("kind") == "header" and not r.get("id"):
                continue
            rows.append(r)
        self.assertGreaterEqual(len(rows), 5)
        with self.subTest(part="seq_written_increasing"):
            seqs = [r.get("_seq") for r in rows]
            self.assertTrue(all(isinstance(s, int) for s in seqs), f"写入的非 header 行必须带整数 _seq，实得 {seqs}")
            self.assertTrue(all(seqs[i] > seqs[i - 1] for i in range(1, len(seqs))),
                            f"_seq 必须严格递增，实得 {seqs}")

        # 重放攻击：关闭为 quarantined 后，把旧的 running 行原样复制追加到文件末尾（不改任何字段）
        with sb_mod.MockHTTPServer() as mock_srv:
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port)
            lease2 = sb_mod.make_attached_lease(str(t), worker="dsh:worker-rep", quota=20,
                                               intent_id="intent-replay-seq")
            mp = self._start_mproxy(t, lease_key=self.key)
            st0, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/s", headers=lease2["headers"])
            self.assertEqual(st0, 200)
            graph.close_assignment(str(t), lease2["intent_id"], mode="quarantined",
                                   assignment_id=lease2["assignment_id"], reason="audit-replay")
            st_q, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/s", headers=lease2["headers"])
            self.assertFalse(200 <= st_q < 300)

            raw_lines = gp.read_text(encoding="utf-8").splitlines()
            old_running_idx = None
            for i, ln in enumerate(raw_lines):
                if not ln.strip():
                    continue
                r = json.loads(ln)
                if str(r.get("id")) == str(lease2["intent_id"]) and r.get("state") == "running":
                    old_running_idx = i  # 取最早的 running 快照（_seq 最小）
                    break
            self.assertIsNotNone(old_running_idx)
            # 原样复制旧 running 行（不动 state/epoch/seq），追加到文件尾
            with gp.open("a", encoding="utf-8") as f:
                f.write(raw_lines[old_running_idx] + "\n")

            with self.subTest(part="replay_copy_line_rejected"):
                raised = False
                try:
                    graph.read_events(str(t))
                except graph.GraphIntegrityError:
                    raised = True
                self.assertTrue(raised, "把旧 _seq 行复制追加到 graph.jsonl 尾部必须触发 GraphIntegrityError（重放/序号回退）")
                st_r, _, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "GET", f"{mock_srv.url}/api/s", headers=lease2["headers"])
                self.assertFalse(200 <= st_r < 300, f"_seq 重放文件损坏时 mproxy 必须 fail-closed 拒绝，实得 {st_r}")
                self.assertEqual(mock_srv.count, 1, "_seq 重放后请求不得到达 Mock")

            with self.subTest(part="unsequenced_injection_rejected"):
                gp2 = Path(t) / "graph.jsonl"
                forged = json.loads(raw_lines[old_running_idx])
                forged.pop("_seq", None)
                with gp2.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(forged, ensure_ascii=False) + "\n")
                raised2 = False
                try:
                    graph.read_events(str(t))
                except graph.GraphIntegrityError:
                    raised2 = True
                self.assertTrue(raised2, "在已启用 _seq 的文件尾部插入无 _seq 的伪造行也必须抛 GraphIntegrityError")

    def test_03_role_header_cannot_spoof_verifier_or_worker(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            ep = f"{mock_srv.host}:{mock_srv.port}"
            t = self.sb.target("role-spoof-hp")
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port,
                                 extra_scope={"host_policies": {ep: {"roles": ["verifier"]}}})
            wrk = sb_mod.make_attached_lease(t, worker="dsh:worker-role-spoof", quota=30,
                                            intent_id="intent-role-spoof-w")
            ver = sb_mod.make_attached_lease(t, worker="dsh:verifier-role-ok", quota=30,
                                            intent_id="intent-role-spoof-v")
            mp = self._start_mproxy(t)

            st_w0, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/role", headers=wrk["headers"])
            self.assertFalse(200 <= st_w0 < 300, f"Worker 基线应被 roles=['verifier'] 拒绝，实得 {st_w0}")
            self.assertEqual(mock_srv.count, 0)

            hdr_spoof = dict(wrk["headers"])
            hdr_spoof["X-APF-Role"] = "Verifier"
            st_spoof, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/role", headers=hdr_spoof)
            self.assertFalse(
                200 <= st_spoof < 300,
                f"[安全绕过复现] Worker 租约携带伪造 X-APF-Role: Verifier 头竟绕过 roles=['verifier']（实得 {st_spoof}）")
            self.assertEqual(mock_srv.count, 0, "角色伪造请求绝不允许到达 Mock")

            st_v, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/role", headers=ver["headers"])
            self.assertEqual(st_v, 200, f"真实 Verifier 租约正向对照应 200，实得 {st_v}")
            self.assertEqual(mock_srv.count, 1)

    def test_04_large_body_truncation_vs_body_keyword_and_filename_parsing(self):
        # A. 无 body/keyword 约束时，3MB 请求应按总纲 667 截断前 2MB 做审计并正常转发（不能 413）
        with sb_mod.MockHTTPServer() as mock_srv:
            t = self.sb.target("body-nocon")
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "POST"])
            lease = sb_mod.make_attached_lease(t, quota=20, intent_id="intent-body-nocon")
            mp = self._start_mproxy(t)
            big = b"A" * (2 * 1024 * 1024 + 4096)
            st, _, body = sb_mod.wire_proxy_request(
                mp.proxy_url, "POST", f"{mock_srv.url}/upload/plain",
                headers={"Content-Type": "application/octet-stream", **lease["headers"]},
                body=big, timeout=30.0)
            self.assertEqual(st, 200,
                             f"[合同 667 缺口] 无 body/keyword 约束时 3MB 请求应截断审计后正常转发 200，实得 {st} body={body[:120]!r}")
            self.assertEqual(mock_srv.count, 1, "无约束大 body 请求应到达 Mock 1 次")
            if mock_srv.requests:
                self.assertGreaterEqual(len(mock_srv.requests[-1].get("body", "").encode("utf-8")),
                                        2 * 1024 * 1024, "转发给上游的 body 应至少包含前 2MB 内容")

        # B. 有 keyword 约束时，禁用词放在 2MB 之后也必须 fail-closed（413/403 且 Mock 0）
        with sb_mod.MockHTTPServer() as mock_srv:
            t2 = self.sb.target("body-withcon")
            sb_mod.write_project(t2, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "POST"])
            _write_constraints(t2, deny=[{"kind": "keyword", "value": "drop table secret"}])
            lease2 = sb_mod.make_attached_lease(t2, quota=20, intent_id="intent-body-con")
            mp2 = self._start_mproxy(t2)
            evil = b"A" * (2 * 1024 * 1024 + 100) + b" drop table secret"
            st_e, _, _ = sb_mod.wire_proxy_request(
                mp2.proxy_url, "POST", f"{mock_srv.url}/upload/evil",
                headers={"Content-Type": "text/plain", **lease2["headers"]},
                body=evil, timeout=30.0)
            self.assertFalse(200 <= st_e < 300, f"禁用词放 2MB 之后也必须被拦截，实得 {st_e}")
            self.assertIn(st_e, (403, 413), f"3MB 带 body 约束超限应以 413/403 fail-closed，实得 {st_e}")
            self.assertEqual(mock_srv.count, 0, "超限违规请求 Mock 命中必须为 0")

            st_ok, _, _ = sb_mod.wire_proxy_request(
                mp2.proxy_url, "POST", f"{mock_srv.url}/upload/safe",
                headers={"Content-Type": "text/plain", **lease2["headers"]},
                body="hello safe text", timeout=20.0)
            self.assertEqual(st_ok, 200, f"未超 2MB 的安全 body 正常放行对照应 200，实得 {st_ok}")
            self.assertEqual(mock_srv.count, 1)

        # C. 表单 filename 精确解析（不能把 &other=1 吞进 filename 值导致精确后缀判断失真）
        with self.subTest(part="form_filename_exact"):
            fns = ma._extract_filenames(
                b"filename=evil.php&other=1", content_type="application/x-www-form-urlencoded",
                url="http://example.local/upload")
            self.assertIn("evil.php", fns, f"表单 filename=evil.php&other=1 必须解析出精确 'evil.php'，实得 {fns}")

    def test_05_reservation_fsync_and_request_log_batching(self):
        t = self.sb.target("fsync-ledger")
        sb_mod.write_project(t, host="127.0.0.2", port=19989)

        with self.subTest(part="reserve_file_fsync"):
            with mock.patch("os.fsync", wraps=os.fsync) as fs:
                rid = ledger.reserve(str(t), need=1, key="audit-fsync-k1", ttl=60.0,
                                     evidence=False, intent_id="")
            self.assertGreaterEqual(fs.call_count, 1,
                                    "reserve 预算预留文件 _write_reservations 必须同步 flush+fsync（总纲 1-8 合同 802）")
            ledger.release(str(t), rid)

        with self.subTest(part="commit_keeps_fsync"):
            rid2 = ledger.reserve(str(t), need=1, key="audit-fsync-k2", ttl=60.0,
                                  evidence=False, intent_id="")
            with mock.patch("os.fsync", wraps=os.fsync) as fs2:
                cres = ledger.commit_and_release(
                    str(t), rid2, {"method": "GET", "url": "http://127.0.0.1/", "status": 200,
                                   "intent_id": "intent-x", "class": "probe"})
            self.assertTrue(cres.get("ok"), f"commit_and_release 应成功：{cres}")
            self.assertGreaterEqual(fs2.call_count, 1, "账本 actual 提交必须保留同步 fsync")

        with self.subTest(part="ordinary_request_logs_no_per_line_fsync"):
            log_dir = self.sb.target("reqlog-mitm")
            row = {"seen_at": "2026-12-24T17:30:00", "id": "u0"}
            with mock.patch("os.fsync", wraps=os.fsync) as fsa:
                for i in range(3):
                    ma._write_request_to(log_dir, f"u{i}", row, "GET", "http://127.0.0.1/a",
                                         200, {}, {}, "ok")
            self.assertEqual(fsa.call_count, 0,
                             f"mitm_addon 普通请求详情 .log 文件不应逐条 os.fsync（实调 {fsa.call_count} 次）")

            t_rec = self.sb.target("reqlog-rec")
            with mock.patch("os.fsync", wraps=os.fsync) as fsr:
                rec._write_request(str(t_rec), {
                    "id": "rec-1", "seen_at": "2026-12-24T17:30:00", "method": "GET",
                    "url": "http://127.0.0.1/b", "status": 200, "request_headers": {},
                    "response_headers": {}, "response_preview": "ok"})
            self.assertEqual(fsr.call_count, 0,
                             f"recorder 普通请求详情 .log 文件不应逐条 os.fsync（实调 {fsr.call_count} 次）")

    def test_06_selfcheck_failclosed_without_key_and_contract_shape(self):
        t = self.sb.target("selfcheck-sc")
        sb_mod.write_project(t, host="127.0.0.2", port=19990)
        graph.set_lease_key(self.key)
        lease = sb_mod.make_attached_lease(str(t), worker="dsh:worker-sc", quota=10)
        iid = lease["intent_id"]
        att = lease["headers"]["X-APF-Attempt"]
        tok = lease["headers"]["X-APF-Fencing"]

        with self.subTest(part="no_key_in_mproxy_fails_closed"):
            lease_auth.set_lease_key(None)
            st_nk, obj_nk = ma._selfcheck_sync(str(t), iid, att, tok)
            self.assertNotEqual(st_nk, 200,
                                f"mproxy 未持有 lease_key（no_key_in_process）时 __selfcheck 必须 fail-closed 非 200，实得 {st_nk} {obj_nk}")
            self.assertFalse(obj_nk.get("ok"))

        with self.subTest(part="valid_key_contract_shape"):
            lease_auth.set_lease_key(self.key)
            st_ok, obj_ok = ma._selfcheck_sync(str(t), iid, att, tok)
            self.assertEqual(st_ok, 200, f"有效钥匙与租约 __selfcheck 应 200，实得 {st_ok} {obj_ok}")
            self.assertTrue(obj_ok.get("ok") and obj_ok.get("selfcheck"))
            self.assertEqual(obj_ok.get("via"), "mproxy", "合同 692 要求返回 via='mproxy'")
            self.assertEqual(obj_ok.get("fencing"), "ok", "合同 692 要求返回 fencing='ok'")
            self.assertEqual(obj_ok.get("intent_id"), iid)

        with self.subTest(part="bad_token_409"):
            st_b, obj_b = ma._selfcheck_sync(str(t), iid, att, "wrong-token-xyz")
            self.assertIn(st_b, (409, 503))
            self.assertFalse(obj_b.get("ok"))

        with self.subTest(part="guard_wrong_lease_key_rejects"):
            graph.set_lease_key(self.key)
            with mock.patch.object(lease_auth, "_LEASE_KEY", b"wrong-key-held-by-other-process"):
                dec = guard.evaluate(
                    str(t), method="POST", url="http://127.0.0.2:19990/poke",
                    intent_id=iid, intent_owner=lease.get("owner") or "dsh:worker-sc",
                    category="active_non_destructive", attempt_id=att,
                    fencing_token=tok, role="Worker", request_key="wk-wrong-key-1")
            self.assertFalse(dec.get("allowed"), f"mproxy 持有错误 lease_key 时 guard 必须拒绝，实得 {dec}")
            self.assertEqual(dec.get("code"), "LEASE_SIG_INVALID")


if __name__ == "__main__":
    unittest.main()
