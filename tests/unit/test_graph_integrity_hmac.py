# -*- coding: utf-8 -*-
"""任务卡 1-6：graph.jsonl 完整性（GraphIntegrityError / _seq）与租约 HMAC 签名、防回滚高水位测试。

全部隔离沙箱：mproxy 通过 start_mitmdump_direct(..., lease_key=...) 走可选 stdin 握手拿钥匙；
默认不传 lease_key 时夹具保持 stdin=DEVNULL（模拟钥匙未交接）。
"""
import json
import os
import secrets
import subprocess
import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for p in (str(ROOT), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _sandbox as sb_mod  # noqa: E402
import graph  # noqa: E402


def _clear_all_lease_keys():
    try:
        graph.set_lease_key(None)
    except Exception:
        pass
    try:
        import lease_auth
        lease_auth.set_lease_key(None)
    except Exception:
        pass


def _last_index_of_intent(lines, iid):
    idx = -1
    for i, ln in enumerate(lines):
        if not ln.strip():
            continue
        try:
            row = json.loads(ln)
        except Exception:
            continue
        if isinstance(row, dict) and str(row.get("id")) == str(iid):
            idx = i
    return idx


class GraphIntegrityHmacB1Tests(unittest.TestCase):
    def setUp(self):
        _clear_all_lease_keys()
        self.sb = sb_mod.Sandbox(prefix="apf-b1-hmac-")
        self.addCleanup(self.sb.close)
        self.addCleanup(_clear_all_lease_keys)
        self.key = secrets.token_hex(32)

    def _start_mproxy(self, target, lease_key=None, extra_env=None):
        mp = sb_mod.start_mitmdump_direct(
            target, self.sb, port=sb_mod.free_port(),
            lease_key=lease_key, extra_env=extra_env)
        self.addCleanup(mp.stop)
        return mp

    def test_01_r3_truncate_rollback_blocked_by_epoch_high_water(self):
        """R3 攻击 PoC：有效带钥匙请求 200 → close(quarantined) 409 → 截断最后一行 → 仍须 409 且 Mock 不增。"""
        t = self.sb.target("r3-poc")
        with sb_mod.MockHTTPServer() as mock_srv:
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port)
            graph.set_lease_key(self.key)
            lease = sb_mod.make_attached_lease(t, worker="dsh:worker-r3", quota=20)
            iid = lease["intent_id"]
            aid = lease["assignment_id"]

            mp = self._start_mproxy(t, lease_key=self.key)

            # 1) 正常请求经 mproxy 200 且命中 Mock
            st_ok, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/r3", headers=lease["headers"])
            self.assertEqual(st_ok, 200, f"持有效钥匙与租约的正常请求应先 200，实得 {st_ok}")
            self.assertEqual(mock_srv.count, 1)

            # 2) 后端关闭派单（quarantined），持原租约头请求被拒 409
            graph.close_assignment(str(t), iid, mode="quarantined", assignment_id=aid, reason="b1-r3")
            st_closed, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/r3", headers=lease["headers"])
            self.assertFalse(200 <= st_closed < 300, f"quarantined 后原租约请求必须非 2xx，实得 {st_closed}")
            self.assertEqual(mock_srv.count, 1)

            # 3) 攻击者/故障截断 graph.jsonl 最后一行（抹掉 quarantined 快照，回到旧 running 租约快照）
            gp = Path(t) / "graph.jsonl"
            lines = gp.read_text(encoding="utf-8").splitlines()
            idx = _last_index_of_intent(lines, iid)
            self.assertGreaterEqual(idx, 0, "未找到 intent 快照行")
            self.assertEqual(idx, len(lines) - 1, "截断测试要求最后一行就是该 intent 的 quarantined 快照")
            del lines[idx]
            gp.write_text("\n".join(lines) + "\n", encoding="utf-8")

            # 4) 再次用原租约三头发包：必须因 epoch 回退被 409 拒绝，Mock 命中不增加！
            st_replay, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/r3", headers=lease["headers"])
            self.assertFalse(
                200 <= st_replay < 300,
                f"[R3 漏洞复现] 截断 graph.jsonl 最后一行后旧租约竟被放行（实得 {st_replay}）；"
                f"必须被 epoch 高水位回滚检测拒绝",
            )
            self.assertEqual(mock_srv.count, 1,
                             f"[R3 漏洞复现] 截断回滚后请求到达了 Mock（count={mock_srv.count}）")

    def test_02_tamper_state_to_running_without_resign_rejected(self):
        t = self.sb.target("tamper-state")
        with sb_mod.MockHTTPServer() as mock_srv:
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port)
            graph.set_lease_key(self.key)
            lease = sb_mod.make_attached_lease(t, worker="dsh:worker-tamper", quota=20)
            iid = lease["intent_id"]
            mp = self._start_mproxy(t, lease_key=self.key)

            st0, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/s", headers=lease["headers"])
            self.assertEqual(st0, 200, f"篡改前正常请求应 200，实得 {st0}")
            mock_srv.requests.clear()

            # 先合法关闭为 quarantined（重签后 quarantined 请求必须被拒），再仅把文件最后一行 state 改回 running 不重签
            closed = graph.close_assignment(str(t), iid, mode="quarantined",
                                            assignment_id=lease["assignment_id"], reason="b1-tamper")
            assert closed is not False, f"前置隔离关闭失败: {closed!r}"
            st_c, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/s", headers=lease["headers"])
            assert not (st_c and 200 <= st_c < 300), f"quarantined 状态应已被拒，实得 {st_c}"
            self.assertEqual(mock_srv.count, 0, "quarantined 关闭后请求不得到达 Mock")
            mock_srv.requests.clear()

            gp = Path(t) / "graph.jsonl"
            lines = gp.read_text(encoding="utf-8").splitlines()
            idx = _last_index_of_intent(lines, iid)
            row = json.loads(lines[idx])
            row["state"] = "running"
            lines[idx] = json.dumps(row, ensure_ascii=False)
            gp.write_text("\n".join(lines) + "\n", encoding="utf-8")

            st_bad, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/s", headers=lease["headers"])
            self.assertFalse(200 <= st_bad < 300,
                             f"[R3 漏洞复现] 篡改 graph.jsonl state 字段但验签未变，竟被放行（实得 {st_bad}）")
            self.assertEqual(mock_srv.count, 0, "篡改未重签的请求绝不允许到达 Mock")

    def test_03_worker_process_without_key_cannot_modify_signed_lease(self):
        t = self.sb.target("no-key-writer")
        sb_mod.write_project(t, host="127.0.0.2", port=19971)
        graph.set_lease_key(self.key)
        lease = sb_mod.make_attached_lease(t, quota=20)
        iid = lease["intent_id"]
        _clear_all_lease_keys()

        before_raw = (Path(t) / "graph.jsonl").read_bytes()
        code = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import graph\n"
            "try:\n"
            f"    graph.update_node({str(t)!r}, {iid!r}, payload_merge={{'quota_probes': 777}})\n"
            "except Exception as exc:\n"
            "    print('EXC_TYPE=' + type(exc).__name__, flush=True)\n"
            "    if type(exc).__name__ == 'LeaseKeyError':\n"
            "        raise SystemExit(17)\n"
            "    raise\n"
            "print('NO_ERROR', flush=True)\n"
        )
        env = self.sb.env(target=t, extra={"APF_SYSTEM_PAC": "0"})
        r = subprocess.run([sys.executable, "-B", "-c", code, str(ROOT)],
                           cwd=str(ROOT), env=env, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=30)
        after_raw = (Path(t) / "graph.jsonl").read_bytes()
        self.assertEqual(
            r.returncode, 17,
            f"未持有 lease_key 的进程修改已签名租约关键字段必须抛 LeaseKeyError（期望退出码 17），"
            f"实得 rc={r.returncode} stdout={r.stdout[-400:]!r} stderr={r.stderr[-400:]!r}")
        self.assertEqual(after_raw, before_raw, "LeaseKeyError 抛出后磁盘 graph.jsonl 一字节都不应改变")

    def test_04_tamper_payload_quota_probes_99999_rejected(self):
        t = self.sb.target("tamper-quota")
        with sb_mod.MockHTTPServer() as mock_srv:
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port)
            graph.set_lease_key(self.key)
            lease = sb_mod.make_attached_lease(t, quota=20)
            iid = lease["intent_id"]
            mp = self._start_mproxy(t, lease_key=self.key)

            st0, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/q", headers=lease["headers"])
            self.assertEqual(st0, 200)
            mock_srv.requests.clear()

            gp = Path(t) / "graph.jsonl"
            lines = gp.read_text(encoding="utf-8").splitlines()
            idx = _last_index_of_intent(lines, iid)
            row = json.loads(lines[idx])
            row.setdefault("payload", {})["quota_probes"] = 99999
            lines[idx] = json.dumps(row, ensure_ascii=False)
            gp.write_text("\n".join(lines) + "\n", encoding="utf-8")

            st_bad, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/q", headers=lease["headers"])
            self.assertFalse(200 <= st_bad < 300,
                             f"直接篡改 payload.quota_probes=99999 但 lease_sig 未重签，必须拒绝（实得 {st_bad}）")
            self.assertEqual(mock_srv.count, 0)

    def test_05_mproxy_without_lease_key_rejects_signed_lease_zero_mock(self):
        """模拟钥匙交接失败：后端用 key 签了租约，但 mproxy 启动未收到 lease_key → 带签名租约请求必须非 2xx。"""
        t = self.sb.target("mproxy-no-key")
        with sb_mod.MockHTTPServer() as mock_srv:
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port)
            graph.set_lease_key(self.key)
            lease = sb_mod.make_attached_lease(t, worker="dsh:worker-nokey", quota=20)
            _clear_all_lease_keys()

            mp = self._start_mproxy(t, lease_key=None)  # stdin=DEVNULL，无 lease_key
            st, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/nokey", headers=lease["headers"])
            self.assertFalse(200 <= st < 300,
                             f"mproxy 无 lease_key 时遇到带 lease_sig 的签名租约必须 fail-closed 非 2xx（实得 {st}）")
            self.assertEqual(mock_srv.count, 0, "钥匙交接失败的签名租约请求 Mock 命中必须为 0")

    def test_06_read_events_bad_json_and_seq_regression_integrity_error(self):
        # A. 进程内 read_events 遇到非空坏行 / _seq 回退必须抛 GraphIntegrityError
        t_unit = self.sb.target("integrity-unit")
        graph.append_node(str(t_unit), "lead", payload={"title": "seed"}, state="open", node_id="lead-seed-1")
        gp = Path(t_unit) / "graph.jsonl"
        orig = gp.read_text(encoding="utf-8")
        try:
            gp.write_text(orig + "BROKEN_JSON_NONEMPTY_LINE\n", encoding="utf-8")
            err_name = None
            try:
                graph.read_events(str(t_unit))
            except Exception as exc:
                err_name = type(exc).__name__
            self.assertEqual(err_name, "GraphIntegrityError",
                             f"非空坏 JSON 行必须抛 GraphIntegrityError（实得异常类型={err_name}，未抛则不允许）")
        finally:
            gp.write_text(orig, encoding="utf-8")

        # _seq 单调性：人为追加两条 _seq 递减的行
        try:
            extra1 = json.dumps({"id": "lead-seq-a", "kind": "lead", "state": "open", "payload": {}, "_seq": 500})
            extra2 = json.dumps({"id": "lead-seq-b", "kind": "lead", "state": "open", "payload": {}, "_seq": 400})
            gp.write_text(orig + extra1 + "\n" + extra2 + "\n", encoding="utf-8")
            err_name = None
            try:
                graph.read_events(str(t_unit))
            except Exception as exc:
                err_name = type(exc).__name__
            self.assertEqual(err_name, "GraphIntegrityError",
                             f"_seq 回退（500 → 400）必须抛 GraphIntegrityError（实得={err_name}）")
        finally:
            gp.write_text(orig, encoding="utf-8")

        # B. mproxy 侧：graph.jsonl 混入非空坏行时不得静默跳过错行后放行上游
        t_mp = self.sb.target("integrity-mproxy")
        with sb_mod.MockHTTPServer() as mock_srv:
            sb_mod.write_project(t_mp, host=mock_srv.host, port=mock_srv.port)
            lease = sb_mod.make_attached_lease(t_mp, quota=20)
            gmp = Path(t_mp) / "graph.jsonl"
            gmp.write_text(gmp.read_text(encoding="utf-8") + "{corrupted line not json\n", encoding="utf-8")
            mp = self._start_mproxy(t_mp, lease_key=None)
            st, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "GET", f"{mock_srv.url}/api/integrity", headers=lease["headers"])
            self.assertFalse(200 <= st < 300,
                             f"graph.jsonl 含坏 JSON 行时 mproxy 必须 fail-closed 非 2xx（如 503 GRAPH_INTEGRITY），实得 {st}")
            self.assertEqual(mock_srv.count, 0, "graph 损坏时请求绝不允许转发到 Mock")

    def test_07_unsigned_legacy_enforce_new_transition_vs_enforce_all(self):
        """enforce_new（默认）：未签名旧租约告警放行；enforce_all：未签名租约一律拒绝。"""
        # 确保本进程无 lease_key，造出纯 legacy 未签名租约
        _clear_all_lease_keys()
        t = self.sb.target("legacy-transition")
        with sb_mod.MockHTTPServer() as mock_srv:
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port)
            lease = sb_mod.make_attached_lease(t, worker="dsh:worker-legacy", quota=20)

            mp_new = self._start_mproxy(t, lease_key=None,
                                        extra_env={"APF_LEASE_SIG_MODE": "enforce_new"})
            st_new, _, _ = sb_mod.wire_proxy_request(
                mp_new.proxy_url, "GET", f"{mock_srv.url}/api/legacy", headers=lease["headers"])
            self.assertEqual(st_new, 200, f"enforce_new 默认过渡模式下未签名旧租约应告警放行 200，实得 {st_new}")
            mp_new.stop()

            mp_all = self._start_mproxy(t, lease_key=None,
                                        extra_env={"APF_LEASE_SIG_MODE": "enforce_all"})
            st_all, _, _ = sb_mod.wire_proxy_request(
                mp_all.proxy_url, "GET", f"{mock_srv.url}/api/legacy", headers=lease["headers"])
            self.assertFalse(200 <= st_all < 300,
                             f"APF_LEASE_SIG_MODE=enforce_all 时未签名租约必须拒绝（实得 {st_all}）")
            # mp_new 放行 1 次后，enforce_all 这次拒绝不得再增加 Mock 命中
            self.assertEqual(mock_srv.count, 1,
                             f"enforce_all 拒绝了旧租约则 Mock 只应保留 enforce_new 的 1 次命中，实得 {mock_srv.count}")


if __name__ == "__main__":
    unittest.main()
