# -*- coding: utf-8 -*-
"""任务卡 1-8：O(1) 账本/图缓存、FileLock 超时与 BUDGET_BUSY、去 fsync/状态增量、_budget_alert 与 async mproxy 钩子。

全程本地沙箱（临时 target 目录 + 线程内 Mock 或直接 mock guard.evaluate），不触网、不碰注册表。
"""
import asyncio
import inspect
import json
import math
import os
import sys
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for p in (str(ROOT), str(HERE), str(ROOT / "capture")):
    if p not in sys.path:
        sys.path.insert(0, p)

import _sandbox as sb_mod  # noqa: E402
import graph  # noqa: E402
import ledger  # noqa: E402
import target_paths  # noqa: E402
from capture import guard as capture_guard  # noqa: E402
from capture import mitm_addon, recorder, store  # noqa: E402
from core.contracts import Action, Target  # noqa: E402
from core.policy import Policy  # noqa: E402


def _clear_keys():
    for fn_owner in (graph,):
        try:
            fn_owner.set_lease_key(None)
        except Exception:
            pass
    try:
        import lease_auth
        lease_auth.set_lease_key(None)
    except Exception:
        pass


class LedgerPerfB1Tests(unittest.TestCase):
    def setUp(self):
        _clear_keys()
        self.sb = sb_mod.Sandbox(prefix="apf-b1-perf-")
        self.addCleanup(self.sb.close)
        self.addCleanup(_clear_keys)

    def _env(self, target):
        return mock.patch.dict(os.environ, {
            "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
            "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
            "APF_TARGET": str(target), "APF_CAPTURE_ENFORCE": "1",
            "APF_CAPTURE_FENCING": "dsh", "APF_SYSTEM_PAC": "0",
        }, clear=False)

    def test_01_policy_traffic_is_lazy_cached_property(self):
        t = self.sb.target("policy-lazy")
        sb_mod.write_project(t, host="127.0.0.2", port=19961)
        tgt_obj = Target.from_path(str(t))
        with mock.patch.object(ledger, "read", wraps=ledger.read) as m_read:
            p = Policy(tgt_obj, tgt_obj.scope)
            self.assertIsInstance(type(p).__dict__.get("traffic"), property,
                                  f"Policy.traffic 必须是惰性 property（而非 __init__ 里立即赋值的实例字段），实得 {type(p).__dict__.get('traffic')!r}")
            self.assertEqual(m_read.call_count, 0,
                             f"Policy.__init__ 不得立即扫描 ledger.read（应惰性首次访问才算），实得调用 {m_read.call_count} 次")
            v1 = p.traffic
            self.assertIsInstance(v1, int, f"首次访问 p.traffic 应返回整数流量计数，实得 {v1!r}")
            self.assertGreaterEqual(m_read.call_count, 1, "首次访问 p.traffic 应触发一次真实统计")
            cnt_after_first = m_read.call_count
            _ = p.traffic
            self.assertEqual(m_read.call_count, cnt_after_first,
                             "同一次 Policy 实例内第二次访问 p.traffic 不应重复全量读账本")

    def test_02_ledger_agg_cache_incremental_and_half_line_tolerant(self):
        t = self.sb.target("agg-cache")
        sb_mod.write_project(t, host="127.0.0.2", port=19962)
        lease = sb_mod.make_attached_lease(t, quota=100)
        iid = lease["intent_id"]

        for i in range(20):
            ledger.append(str(t), {
                "intent_id": iid, "class": "probe", "usage_kind": "actual",
                "method": "GET", "url": f"http://127.0.0.2:19962/seed/{i}", "status": 200,
            })

        self.assertTrue(hasattr(ledger, "_AGG_CACHE"), "ledger 必须提供按账本文件 offset/索引缓存 _AGG_CACHE")
        ib0 = ledger.intent_budget(str(t), iid)
        self.assertEqual(int(ib0.get("used_actual") or 0), 20, f"初始 20 条 actual 应计 used_actual=20，实得 {ib0}")

        lp = Path(target_paths.ledger_path(str(t)))
        full_line = json.dumps({
            "intent_id": iid, "class": "probe", "usage_kind": "actual",
            "method": "GET", "url": "http://127.0.0.2:19962/partial", "status": 200,
        }, ensure_ascii=False)
        mid = len(full_line) // 2

        with self._env(t), mock.patch.object(ledger, "read", wraps=ledger.read) as m_read:
            # 1) 缓存热身后追加完整行：增量读到 21，不重复计数前 20，也不再全量调 ledger.read
            ledger.append(str(t), {
                "intent_id": iid, "class": "probe", "usage_kind": "actual",
                "method": "GET", "url": "http://127.0.0.2:19962/full21", "status": 200,
            })
            ib1 = ledger.intent_budget(str(t), iid)
            self.assertEqual(int(ib1.get("used_actual") or 0), 21,
                             f"缓存热身后追加 1 行，used_actual 应为 21（不能是 0/20/41），实得 {ib1}")
            reads_after_append = m_read.call_count

            # 2) 写入半行 JSON（无换行符）：忽略半行、不报错、不把已读偏移误推到半行末尾
            with lp.open("a", encoding="utf-8") as fh:
                fh.write(full_line[:mid])
                fh.flush()
            ib_half = ledger.intent_budget(str(t), iid)
            self.assertEqual(int(ib_half.get("used_actual") or 0), 21,
                             f"半行 JSON 不得被计入 actual，used_actual 应仍为 21，实得 {ib_half}")

            # 3) 补全该半行并加换行：必须恰好 +1 变 22（既不丢半行，也不把前面重复累加）
            with lp.open("a", encoding="utf-8") as fh:
                fh.write(full_line[mid:] + "\n")
                fh.flush()
            ib_done = ledger.intent_budget(str(t), iid)
            self.assertEqual(int(ib_done.get("used_actual") or 0), 22,
                             f"半行补全后 used_actual 应恰好 +1 变为 22（不重计前 21 行也不丢补全行），实得 {ib_done}")
            self.assertLessEqual(m_read.call_count - reads_after_append, 1,
                                 f"热缓存增量读不应每次退回全量 ledger.read（增量 3 次读取多调了 {m_read.call_count - reads_after_append} 次全量 read）")

    def test_03_guard_evaluate_perf_with_100k_ledger_rows(self):
        t = self.sb.target("perf-100k")
        sb_mod.write_project(t, host="127.0.0.2", port=19963)
        lease = sb_mod.make_attached_lease(t, quota=1000)
        iid = lease["intent_id"]
        hdrs = lease["headers"]

        # 直接缓冲预写 100,000 行其它 intent 的历史账本噪声行（避免用 ledger.append 预写耗时）
        lp = Path(target_paths.ledger_path(str(t)))
        lp.parent.mkdir(parents=True, exist_ok=True)
        template = json.dumps({
            "intent_id": "bg-noise-intent", "class": "probe", "usage_kind": "actual",
            "method": "GET", "url": "http://127.0.0.2:19963/bg", "status": 200,
            "ts": "2026-12-24T00:00:00",
        }) + "\n"
        with lp.open("w", encoding="utf-8") as fh:
            fh.write(template * 100000)
            fh.flush()

        def _one_eval(i):
            r = capture_guard.evaluate(
                str(t), method="GET", url=f"http://127.0.0.2:19963/api/p-{i}-{time.time_ns()}",
                intent_id=iid, attempt_id=hdrs["X-APF-Attempt"], fencing_token=hdrs["X-APF-Fencing"],
                category="api")
            self.assertTrue(r.get("allowed"), f"quota=1000 充足时应放行，实得 {r}")
            rid = r.get("reservation_id")
            if rid:
                try:
                    ledger.release(str(t), rid)
                except Exception:
                    pass

        with self._env(t):
            # 预热 1 次（构建初始索引）
            _one_eval(-1)
            samples = []
            for i in range(20):
                # 每轮往账本追加 1 行新记录（使账本 size/mtime 变化，检验增量而非整表失效重扫）
                ledger.append(str(t), {
                    "intent_id": "bg-noise-intent", "class": "probe", "usage_kind": "actual",
                    "method": "GET", "url": f"http://127.0.0.2:19963/bg-{i}", "status": 200,
                })
                t0 = time.perf_counter()
                _one_eval(i)
                dt_ms = (time.perf_counter() - t0) * 1000.0
                samples.append(dt_ms)

        mean_ms = sum(samples) / len(samples)
        p99_ms = sorted(samples)[int(math.ceil(0.99 * len(samples))) - 1]
        print(f"APF_B1_PERF_SAMPLES mean_ms={mean_ms:.2f} p99_ms={p99_ms:.2f} max_ms={max(samples):.2f}", flush=True)
        self.assertLess(mean_ms, 25.0,
                        f"10 万行账本下 guard.evaluate 均值必须 <25ms，实得均值 {mean_ms:.2f}ms（samples={[round(s,1) for s in samples]}）")
        self.assertLess(p99_ms, 80.0,
                        f"10 万行账本下 guard.evaluate p99 必须 <80ms，实得 p99 {p99_ms:.2f}ms（max {max(samples):.2f}ms）")

    def test_04_graph_load_cache_copy_and_invalidation(self):
        self.assertTrue(hasattr(graph, "_LOAD_CACHE"), "graph 必须提供进程级 _LOAD_CACHE（按 path/mtime/size 失效）")
        t = self.sb.target("graph-cache")
        graph.append_node(str(t), "lead", payload={"title": "c1"}, state="open", node_id="lead-gc-1")
        d1 = graph.load(str(t))
        self.assertIn("lead-gc-1", d1)
        d1["__polluted_top_key__"] = {"bad": True}

        with mock.patch.object(graph, "read_events", wraps=graph.read_events) as m_re:
            d2 = graph.load(str(t))
            self.assertEqual(m_re.call_count, 0,
                             f"graph._LOAD_CACHE 命中时第二次 load 不应再调 read_events，实得 {m_re.call_count} 次")
            self.assertNotIn("__polluted_top_key__", d2,
                             "返回的 graph.load 字典被调用方污染顶层 key 时，不得污染缓存内部字典")

        graph.update_node(str(t), "lead-gc-1", payload_merge={"note": "fresh-write"})
        d3 = graph.load(str(t))
        self.assertEqual((d3["lead-gc-1"].get("payload") or {}).get("note"), "fresh-write",
                         "graph.update_node 写入后 load 缓存必须立即失效读到最新值")

    def test_05_single_guard_evaluate_loads_graph_at_most_once(self):
        t = self.sb.target("load-once")
        sb_mod.write_project(t, host="127.0.0.2", port=19965)
        lease = sb_mod.make_attached_lease(t, quota=10)
        iid = lease["intent_id"]
        hdrs = lease["headers"]

        with self._env(t), mock.patch.object(graph, "load", wraps=graph.load) as m_load:
            r = capture_guard.evaluate(
                str(t), method="GET", url="http://127.0.0.2:19965/api/once",
                intent_id=iid, attempt_id=hdrs["X-APF-Attempt"],
                fencing_token=hdrs["X-APF-Fencing"], category="api")
        if r.get("reservation_id"):
            try:
                ledger.release(str(t), r["reservation_id"])
            except Exception:
                pass
        self.assertTrue(r.get("allowed"), f"正常请求应放行，实得 {r}")
        self.assertLessEqual(m_load.call_count, 1,
                             f"单次 guard.evaluate 内 graph.load 调用必须 <= 1 次（复用同一 node 快照），实得 {m_load.call_count} 次")

    def test_06_file_lock_timeout_supports_timeout_and_raises_ledger_lock_timeout(self):
        self.assertTrue(hasattr(ledger, "LedgerLockTimeout"), "ledger 必须定义 LedgerLockTimeout 异常类")
        self.assertTrue(issubclass(ledger.LedgerLockTimeout, TimeoutError),
                        "LedgerLockTimeout 必须继承 TimeoutError（兼容既有 except (OSError, TimeoutError)）")
        sig = inspect.signature(ledger._FileLock.__init__)
        self.assertIn("timeout", sig.parameters, "ledger._FileLock.__init__ 必须接受 timeout 参数")
        self.assertEqual(float(sig.parameters["timeout"].default), 2.0,
                         f"_FileLock timeout 默认值必须为 2.0s，实得 {sig.parameters['timeout'].default}")

        lock_file = Path(self.sb.root) / "lock-probe.lock"
        lock_file.write_bytes(b"\x00")
        f1 = open(lock_file, "r+b")
        f2 = open(lock_file, "r+b")
        try:
            with ledger._FileLock(f1, timeout=0.5):
                t0 = time.perf_counter()
                err_name = None
                try:
                    with ledger._FileLock(f2, timeout=0.3):
                        pass
                except Exception as exc:
                    err_name = type(exc).__name__
                dt = time.perf_counter() - t0
                self.assertEqual(err_name, "LedgerLockTimeout",
                                 f"持锁期间另一句柄 _FileLock(timeout=0.3) 必须抛 LedgerLockTimeout（实得 {err_name}，耗时 {dt:.2f}s）")
                self.assertLess(dt, 2.0, f"锁超时应尊重 timeout=0.3 在 ~0.3s 左右快速失败，实得等待 {dt:.2f}s")
        finally:
            f1.close()
            f2.close()

    def test_07_guard_budget_busy_429_with_retry_after(self):
        t = self.sb.target("budget-busy")
        sb_mod.write_project(t, host="127.0.0.2", port=19967)
        lease = sb_mod.make_attached_lease(t, quota=5)
        iid = lease["intent_id"]
        hdrs = lease["headers"]
        lock_exc_cls = getattr(ledger, "LedgerLockTimeout", TimeoutError)

        with self._env(t), mock.patch.object(ledger, "reserve", side_effect=lock_exc_cls("budget lock busy")):
            r = capture_guard.evaluate(
                str(t), method="GET", url="http://127.0.0.2:19967/api/busy",
                intent_id=iid, attempt_id=hdrs["X-APF-Attempt"],
                fencing_token=hdrs["X-APF-Fencing"], category="api")
        self.assertFalse(r.get("allowed"), f"预算锁超时时 guard 必须拒绝，实得 {r}")
        self.assertEqual(r.get("code"), "BUDGET_BUSY",
                         f"预算锁超时代码必须为 BUDGET_BUSY（而非 503 内部错误或照常放行），实得 {r}")
        self.assertEqual(int(r.get("status") or 0), 429,
                         f"预算锁超时 HTTP 状态码必须为 429，实得 {r}")
        self.assertAlmostEqual(float(r.get("retry_after") or 0), 0.2, 2,
                               f"预算锁超时 retry_after 必须为 0.2，实得 {r}")

    def test_08_store_append_jsonl_not_fsync_per_row(self):
        p = Path(self.sb.root) / "append-fsync-probe.jsonl"
        N = 20
        real_fsync = os.fsync
        fsync_cnt = [0]

        def counting_fsync(fd):
            fsync_cnt[0] += 1
            return real_fsync(fd)

        with mock.patch.object(os, "fsync", side_effect=counting_fsync):
            for i in range(N):
                store.append_jsonl(p, {"seq": i, "msg": "hot-path"})
        self.assertLess(fsync_cnt[0], N,
                        f"store.append_jsonl 热路径不得每条都 os.fsync（20 行调用 {fsync_cnt[0]} 次 fsync，必须 < 20）")
        rows = store.read_jsonl(p)
        self.assertEqual(len(rows), N, f"append_jsonl 后 read_jsonl 应立即读到全部 {N} 行（flush 不丢数据），实得 {len(rows)} 行")
        self.assertEqual([r.get("seq") for r in rows], list(range(N)), "append_jsonl 行序必须保持原写入顺序")

    def test_09_recorder_status_o1_incremental_no_full_read_jsonl(self):
        t = self.sb.target("rec-status-o1")
        sb_mod.write_project(t, host="127.0.0.2", port=19969)
        root = Path(t)
        flows_p = root / recorder.FLOWS
        failed_p = root / recorder.FAILED_INDEX
        flows_p.parent.mkdir(parents=True, exist_ok=True)
        N0 = 300
        with flows_p.open("w", encoding="utf-8") as fh:
            for i in range(N0):
                fh.write(json.dumps({"method": "GET", "url": f"http://h.example/u/{i}", "status": 200}) + "\n")
        with failed_p.open("w", encoding="utf-8") as fh:
            for i in range(3):
                fh.write(json.dumps({"method": "GET", "url": f"http://h.example/fail/{i}", "status": 0}) + "\n")

        # 预热一次建立偏移/计数状态
        st0 = recorder.status(str(t))
        self.assertEqual(int(st0.get("flows") or 0), N0)

        with mock.patch.object(recorder, "_read_jsonl",
                               side_effect=AssertionError("recorder.status 不允许用 _read_jsonl 全量解析 flows/failed")):
            with flows_p.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"method": "GET", "url": "http://h.example/last-added", "status": 201}) + "\n")
            st1 = recorder.status(str(t))
            self.assertEqual(int(st1.get("flows") or 0), N0 + 1,
                             f"追加 1 行 flow 后 recorder.status()['flows'] 应精确为 {N0 + 1}，实得 {st1.get('flows')}")
            last_flow = st1.get("last_flow") or {}
            self.assertEqual(last_flow.get("url"), "http://h.example/last-added",
                             f"recorder.status()['last_flow'] 应与最后写入的 flow 一致，实得 {last_flow}")

    def test_10_budget_alert_dedup_marker_written_only_after_event_success(self):
        import events
        t = self.sb.target("budget-alert-dedup")
        sb_mod.write_project(t, host="127.0.0.2", port=19970)
        lease = sb_mod.make_attached_lease(t, quota=10)
        iid = lease["intent_id"]

        first_calls = []
        def fail_append(*a, **kw):
            first_calls.append((a, kw))
            raise RuntimeError("simulated transient event write failure")

        with self._env(t):
            with mock.patch.object(events, "append", side_effect=fail_append):
                capture_guard._budget_alert(str(t), iid, "warn", 10, 8, 0, owner="dsh:worker")
            self.assertEqual(len(first_calls), 1, "第一次调用应尝试写告警事件")

            # 第二次同样 level/quota：若上次事件没写成功，去重标记不能阻止重试写事件！
            with mock.patch.object(events, "append", wraps=events.append) as m_append:
                capture_guard._budget_alert(str(t), iid, "warn", 10, 8, 0, owner="dsh:worker")
                self.assertEqual(m_append.call_count, 1,
                                 "上一次 events.append 失败时，_budget_alert 不得已落去重标记导致第二次跳过事件写入")

            # 第三次已成功后：同样 level/quota 应被正常去重（不再重复写事件）
            with mock.patch.object(events, "append", wraps=events.append) as m_append2:
                capture_guard._budget_alert(str(t), iid, "warn", 10, 8, 0, owner="dsh:worker")
                self.assertEqual(m_append2.call_count, 0,
                                 "事件已成功写入后，同 level/quota 的重复 _budget_alert 必须正常去重（call_count=0）")

    def test_11_async_hooks_offload_guard_to_executor_and_parallelize(self):
        self.assertTrue(asyncio.iscoroutinefunction(mitm_addon.request),
                        "mitm_addon.request 必须是 async def（不阻塞 mitmproxy asyncio 事件循环）")
        self.assertTrue(asyncio.iscoroutinefunction(mitm_addon.http_connect),
                        "mitm_addon.http_connect 必须是 async def")

        from mitmproxy import http as mhttp

        loop_tid = [None]
        eval_tids = []
        seen_flow_objs = []

        def fake_evaluate(target_dir, method="GET", url="", *a, **kw):
            for arg in a:
                seen_flow_objs.append(arg)
            for v in kw.values():
                seen_flow_objs.append(v)
            eval_tids.append(threading.get_ident())
            time.sleep(0.3)  # 故意慢 300ms：若同步阻塞 loop，并发 2 个会串成 600ms 且心跳停跳
            return {"schema": "capture-guard/v1", "allowed": True, "code": "OK",
                    "ledger_class": "probe", "reservation_id": ""}

        def _mk_flow(fid):
            req = types.SimpleNamespace(
                method="GET", url="http://perf-async.local/api/x",
                headers=mhttp.Headers([(b"Host", b"perf-async.local")]),
            )
            return types.SimpleNamespace(id=fid, request=req, response=None)

        f1 = _mk_flow("b1-flow-1")
        f2 = _mk_flow("b1-flow-2")
        mitm_addon._BLOCKED_FLOWS.discard("b1-flow-1")
        mitm_addon._BLOCKED_FLOWS.discard("b1-flow-2")

        async def _driver():
            loop_tid[0] = threading.get_ident()
            ticks = [0]

            async def heartbeat():
                while True:
                    await asyncio.sleep(0.02)
                    ticks[0] += 1

            hb = asyncio.create_task(heartbeat())
            try:
                t0 = time.perf_counter()
                await asyncio.gather(mitm_addon.request(f1), mitm_addon.request(f2))
                dt = time.perf_counter() - t0
            finally:
                hb.cancel()
                try:
                    await hb
                except asyncio.CancelledError:
                    pass
            return dt, ticks[0]

        with mock.patch.dict(os.environ, {"APF_TARGET": str(self.sb.target("async-t")), "APF_CAPTURE_ENFORCE": "1"}, clear=False), \
                mock.patch.object(mitm_addon, "TARGET", Path(self.sb.target("async-t"))), \
                mock.patch.object(mitm_addon, "SCOPED_HOSTS", {"perf-async.local"}), \
                mock.patch.object(mitm_addon, "_intent_for_request", return_value=("", "", "none")), \
                mock.patch.object(mitm_addon._guard, "evaluate", side_effect=fake_evaluate):
            dt, hb_ticks = asyncio.run(_driver())

        self.assertEqual(len(eval_tids), 2,
                         f"两个放行测试请求应恰好触发 2 次 guard.evaluate（不能被早退跳过），实得 {len(eval_tids)} 次")

        self.assertIsNone(f1.response, f"allowed=True 时 request 钩子不应写拒绝响应，实得 {f1.response}")
        self.assertIsNone(f2.response, f"allowed=True 时 request 钩子不应写拒绝响应，实得 {f2.response}")
        self.assertTrue(eval_tids, "guard.evaluate 应被调用")
        self.assertNotIn(loop_tid[0], eval_tids,
                         "guard.evaluate 必须在 run_in_executor 工作线程执行，不能在 mitmproxy 事件循环线程内直接执行")
        for arg in seen_flow_objs:
            self.assertIsNot(arg, f1, "flow 对象绝不能作为参数传进线程池里的 guard.evaluate")
            self.assertIsNot(arg, f2, "flow 对象绝不能作为参数传进线程池里的 guard.evaluate")
        self.assertLess(dt, 0.55,
                        f"2 个各 sleep 0.3s 的并发 guard.evaluate 必须并行执行（总耗时 <0.55s，串行会 >=0.6s），实得 {dt:.3f}s")
        self.assertGreaterEqual(hb_ticks, 5,
                                f"慢 guard.evaluate 执行期间 asyncio 事件循环心跳必须保持跳动（>=5 次），实得 {hb_ticks} 次")

    def test_12_running_intent_rows_uses_local_snapshot_not_state_intent_list(self):
        import state as state_mod
        t = self.sb.target("running-intents-snap")
        sb_mod.write_project(t, host="127.0.0.2", port=19972)
        lease = sb_mod.make_attached_lease(t, worker="dsh:worker-snap", quota=10)
        iid = lease["intent_id"]

        mitm_addon._INTENT_CACHE["ts"] = 0.0
        mitm_addon._INTENT_CACHE["target"] = "__force_miss__"
        with mock.patch.object(mitm_addon, "TARGET", Path(t)), \
                mock.patch.dict(os.environ, {"APF_TARGET": str(t)}, clear=False), \
                mock.patch.object(state_mod, "intent_list", wraps=state_mod.intent_list) as m_il:
            rows = mitm_addon._running_intent_rows()
        self.assertEqual(m_il.call_count, 0,
                         f"_running_intent_rows 应解析本地 graph 快照而非调用 state.intent_list，实得 state.intent_list 调用 {m_il.call_count} 次")
        self.assertTrue(any(str((r or {}).get("id") or (r or {}).get("intent_id") or "") == iid for r in (rows or [])),
                        f"本地快照解析出的 running intent 列表应包含刚 attach 的 {iid}，实得 {rows!r}")


if __name__ == "__main__":
    unittest.main()
