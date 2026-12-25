#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ledger.py —— probe-ledger.jsonl 是请求记录与意图预算的唯一来源。

规则（2026-12-16 预算模型）：
- 只有 mproxy 旁路、runtime_http 与通用 HTTP adapter 记账；不要用 ``>>`` 手工追加；
- **预算只扣 actual 行（mproxy 实际流量）**；DSH 工具估算写
  ``usage_kind=reported``，只作对照和异常提示，不扣配额；
- 追加用 ``flock + 单次 write``，避免两个进程并发粘出 ``}{"method"...``；
- **预算是每个 intent 的配额（quota_probes）**，不是整个渗透测试的总上限；
  未指定 intent 的手工/取证请求不受全局预算限制；
- 整个渗透测试没有总请求数预算，只有用户叫停或达到用户设定的目标才停止；
- tested_urls 只从账本重建，不手工维护。
"""
import argparse
import json
import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path

try:
    import fcntl
except Exception:  # 非 POSIX 环境退化为单进程写
    fcntl = None

try:  # Windows 文件锁；与 fcntl 二选一
    import msvcrt
except Exception:
    msvcrt = None

# 意图级预算默认值。预算只是"这个意图最多发多少次请求"的配额，按预计发包
# 次数分配；单个 intent 起步价 100，常规 100–300，利用链 300+。
DEFAULT_INTENT_BUDGET = 200
MIN_INTENT_BUDGET = 100

# 记账口径（2026-12-21）：
# - actual：mproxy 旁路/真实发包工具记录的实际流量，是唯一扣减 intent 配额的来源；
# - reported：DSH 原生工具事件的估算/人工补记，只作对照与异常提示，不扣配额。
# 旧账本没有 usage_kind 字段，source=dsh 的历史估算行按 reported 兼容识别。
USAGE_KIND_ACTUAL = "actual"
USAGE_KIND_REPORTED = "reported"


def usage_kind(row):
    """返回账本行的记账口径：actual / reported。"""
    if not isinstance(row, dict):
        return USAGE_KIND_ACTUAL
    kind = str(row.get("usage_kind") or "").strip().lower()
    if kind in (USAGE_KIND_ACTUAL, USAGE_KIND_REPORTED):
        return kind
    if str(row.get("source") or "").strip().lower() == "dsh":
        return USAGE_KIND_REPORTED
    return USAGE_KIND_ACTUAL


def is_reported_usage(row):
    return usage_kind(row) == USAGE_KIND_REPORTED


class LedgerLockTimeout(TimeoutError):
    """账本/预算文件锁在 timeout 内未获取到（继承 TimeoutError 兼容既有 except OSError）。"""


class _FileLock:
    """fcntl（POSIX）/ msvcrt（Windows）非阻塞自旋封装；超时抛 LedgerLockTimeout。"""

    def __init__(self, f, timeout=2.0):
        self.f = f
        self.timeout = float(timeout)
        self.kind = "fcntl" if fcntl else ("msvcrt" if msvcrt else "none")

    def __enter__(self):
        deadline = time.monotonic() + max(0.0, self.timeout)
        if self.kind == "fcntl":
            while True:
                try:
                    fcntl.flock(self.f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError as exc:
                    if time.monotonic() >= deadline:
                        raise LedgerLockTimeout(
                            "fcntl 文件锁超时 (%.2fs)" % self.timeout) from exc
                    time.sleep(0.002)
        elif self.kind == "msvcrt":
            while True:
                try:
                    self.f.seek(0)
                    msvcrt.locking(self.f.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as exc:
                    if time.monotonic() >= deadline:
                        raise LedgerLockTimeout(
                            "msvcrt 文件锁超时 (%.2fs)" % self.timeout) from exc
                    time.sleep(0.002)
        return self

    def __exit__(self, *exc):
        try:
            if self.kind == "fcntl":
                fcntl.flock(self.f.fileno(), fcntl.LOCK_UN)
            elif self.kind == "msvcrt":
                self.f.seek(0)
                msvcrt.locking(self.f.fileno(), msvcrt.LK_UNLCK, 1)
        finally:
            return False

import target_paths


_DIR_ENSURED = set()


def _ensure_parent_dir(p):
    """同一父目录在进程内只 mkdir 一次（Windows 上重复 mkdir 即使 exist_ok 也有 syscall 成本）。"""
    d = str(p.parent)
    if d in _DIR_ENSURED:
        return
    p.parent.mkdir(parents=True, exist_ok=True)
    if len(_DIR_ENSURED) > 4096:
        _DIR_ENSURED.clear()
    _DIR_ENSURED.add(d)


@contextmanager
def exclusive(target, name="exchange", timeout=None):
    """target 级跨进程互斥：串行化 read-modify-write（exchange/goals/graph）。

    graph.py / goals.py 也复用它；锁文件放在 target/.locks/，不进证据目录。
    budget 锁默认 2.0s 快速失败（防 mproxy 线程池被死锁拖垮），其它锁默认 30s 保持原语义。
    """
    p = Path(target_paths.target_dir(target)) / ".locks" / ("%s.lock" % name)
    _ensure_parent_dir(p)
    f = p.open("a+b")
    try:
        f.seek(0)
        eff_timeout = timeout
        if eff_timeout is None:
            eff_timeout = 2.0 if str(name) == "budget" else 30.0
        with _FileLock(f, timeout=eff_timeout):
            yield
    finally:
        f.close()


def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _append_unlocked(target, row):
    """在调用方已持有 budget 锁（或确定无并发写）时直写账本并 fsync，不再嵌套文件锁/清预留。"""
    p = target_paths.ledger_path(target)
    _ensure_parent_dir(p)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
        f.flush()
        os.fsync(f.fileno())


def append(target, rec):
    """一条请求一条记录；失败不静默吞掉，由调用方决定是否终止。"""
    p = target_paths.ledger_path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "ts": rec.get("ts") if rec.get("ts") is not None else round(time.time(), 3),
        "ts_iso": rec.get("ts_iso") or time.strftime("%Y-%m-%dT%H:%M:%S"),
        "method": str(rec.get("method") or "GET").upper(),
        "url": rec.get("url") or "",
        "status": rec.get("status"),
        "bytes": int(rec.get("bytes") or 0),
        "via": rec.get("via") or "runtime",
        "source": rec.get("source") or "framework",
        "evidence": rec.get("evidence") or "",
        "note": rec.get("note") or "",
    }
    # v7.7.3 FI-08：intent_id 以前在这里被丢掉，导致"按 intent 数探针"根本
    # 数不出来（只能数全量），配额/用量表全是摆设。可选字段原样保留。
    for _k in ("intent_id", "resp_evidence", "duration_ms", "verdict", "via",
              "role", "agent", "role_source", "attribution", "fork_id", "class",
              "grant_id", "max_body", "env", "body_sha", "dedupe_key",
              "dedupe_of", "role_token_hash", "pii", "pii_hits", "usage_kind",
              "attempt_id", "counts_budget"):
        if rec.get(_k) not in (None, ""):
            row[_k] = rec.get(_k)
    # v8.1.1 P3：任何进账本的请求都要有归属。没 intent 就是 none（人工侦察/
    # 取证须显式 manual），不再静默留空——实测 939/1259 行没有归属。
    if not row.get("attribution"):
        row["attribution"] = ("intent"
                              if str(row.get("intent_id") or "").strip()
                              else "none")
    _append_unlocked(target, row)
    # B2：这条记账已经消耗掉对应预留，尽快释放，避免剩余额度被占死。
    try:
        clear_reservation(target, row["method"], row["url"])
    except Exception:
        pass
    return row


def _parse_line(line):
    line = (line or "").strip()
    if not line:
        return []
    try:
        return [json.loads(line)]
    except Exception:
        # 并发写粘连：按 "}{" 切开再逐条解析，能救的先救，救不回的交给 traffic-repair
        out = []
        for chunk in line.replace("}{", "}\n{").splitlines():
            chunk = chunk.strip()
            if not chunk:
                continue
            try:
                out.append(json.loads(chunk))
            except Exception:
                continue
        return out


_READ_CACHE = {}


def read(target):
    p = target_paths.ledger_path(target)
    if not p.exists():
        return []
    try:
        st = p.stat()
        key = (str(p), st.st_mtime_ns, st.st_size)
        cached = _READ_CACHE.get(key)
        if cached is not None:
            return cached
    except OSError:
        key = None
    rows = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        rows.extend(_parse_line(line))
    if key is not None:
        if len(_READ_CACHE) >= 16:
            _READ_CACHE.clear()
        _READ_CACHE[key] = rows
    return rows


def budget_contract(target):
    """v8.1.1 P2：预算合同（单源 + 分歧可见）。

    权威源 = mission.budget.max_probes；scope.max_probes 只作镜像/兼容字段。
    两处都 >0 且不相等时 diverged=True —— 调用方必须拦（budget_guard），
    不再像 v8.1.0 那样静默取较大者继续跑。

    返回 {"max", "source", "source_text", "scope_max", "mission_max", "diverged"}。
    """
    scope = _read_json(target_paths.scope_path(target), {}) or {}
    scope_max = int(scope.get("max_probes") or 0)
    mission_max, mission_info = 0, {}
    try:
        import mission
        b = mission.budget_limit(target)
        mission_max = int(b.get("max") or 0)
        mission_info = b or {}
    except Exception:
        mission_info = {}
    diverged = bool(scope_max > 0 and mission_max > 0 and scope_max != mission_max)
    if mission_max > 0:
        best, source = mission_max, str(mission_info.get("source") or "mission")
    elif scope_max > 0:
        best, source = scope_max, "scope"
    else:
        best, source = 0, "none"
    return {"max": best, "source": source,
            "source_text": (mission_info or {}).get("source_text") or "",
            "scope_max": scope_max, "mission_max": mission_max,
            "diverged": diverged,
            "ack": (scope.get("budget_ack") or {})}


def _budget_max(target):
    """兼容旧调用：返回 (max, source, info)。分歧信息用 budget_contract。"""
    c = budget_contract(target)
    return c["max"], c["source"], c


def budget_guard(target):
    """DEPRECATED（2026-12-16）：旧版全局预算口径分歧闸。

    现在预算是按 intent 分配的配额，不存在"全渗透 max_probes"，因此
    mission/scope 里的旧 max_probes 冲突不再阻止发包。保留函数仅为兼容旧调用。
    """
    return None


def _intent_quota(target, intent_id, node=None):
    """读取 graph intent 节点的配额与状态；可复用调用方已加载的 node 避免重复 graph.load。"""
    iid = str(intent_id or "").strip()
    if not iid:
        return 0, ""
    try:
        if node is None:
            import graph as graph_mod
            node = graph_mod.load(target).get(iid)
        if not isinstance(node, dict) or node.get("kind") != "intent":
            return 0, ""
        pl = node.get("payload") or {}
        quota = int(pl.get("quota_probes") or pl.get("budget") or 0)
        return max(0, quota), str(node.get("state") or "")
    except Exception:
        return 0, ""


_AGG_CACHE = {}
_AGG_LOCK = threading.Lock()


def _new_agg_bucket():
    return {"used_actual": 0, "used_reported": 0, "used_evidence": 0, "used_evidence_miss": 0}


def _sync_agg(target):
    """按字节偏移增量聚合账本行（容忍末尾半行、检测文件截断；热路径不调用 ledger.read）。"""
    lp = Path(target_paths.ledger_path(target))
    ckey = str(lp.resolve())
    with _AGG_LOCK:
        ent = _AGG_CACHE.get(ckey)
        if ent is None:
            ent = {"offset": 0, "by_intent": {}}
            _AGG_CACHE[ckey] = ent
        try:
            size = lp.stat().st_size if lp.exists() else 0
        except OSError:
            size = 0
        if size < int(ent["offset"]):
            ent["offset"] = 0
            ent["by_intent"] = {}
        if size > int(ent["offset"]):
            try:
                with lp.open("rb") as fh:
                    fh.seek(int(ent["offset"]))
                    chunk = fh.read(size - int(ent["offset"]))
            except OSError:
                chunk = b""
            last_nl = chunk.rfind(b"\n")
            if last_nl >= 0:
                complete = chunk[:last_nl + 1]
                for raw in complete.split(b"\n"):
                    s = raw.decode("utf-8", "replace").strip()
                    if not s:
                        continue
                    parsed = _parse_line(s)
                    for r in parsed:
                        if not isinstance(r, dict):
                            continue
                        iid = str(r.get("intent_id") or "")
                        b = ent["by_intent"].setdefault(iid, _new_agg_bucket())
                        if is_reported_usage(r):
                            if r.get("class") != "evidence_fetch":
                                b["used_reported"] += 1
                        else:
                            if r.get("class") == "evidence_fetch":
                                b["used_evidence"] += 1
                            else:
                                b["used_actual"] += 1
                            if r.get("class") == "evidence_probe":
                                b["used_evidence_miss"] += 1
                ent["offset"] += len(complete)
        return ent


def intent_budget(target, intent_id, rows=None, reservations=None, node=None):
    """单个 intent 的预算视图：quota / used / reserved / remaining。

    配额只扣 mproxy/真实发包的 actual 行：攻击探针 + 失败取证的盲探
    （class 非 evidence_fetch）；只有成功取回 2xx/3xx 的静态资源
    （class=evidence_fetch）不消耗意图配额。

    DSH 原生工具估算/补记行标记为 reported，只放进 used_reported 供对照与
    异常提示，不扣配额、不影响 remaining；used 与 used_actual 保持同口径，
    均只统计 actual 行。quota=0 表示旧数据未设配额（不限）。
    """
    iid = str(intent_id or "").strip()
    if isinstance(node, dict) and node.get("kind") == "intent":
        pl = node.get("payload") or {}
        quota = int(pl.get("quota_probes") or pl.get("budget") or 0)
        quota = max(0, quota)
        state = str(node.get("state") or "")
    else:
        quota, state = _intent_quota(target, iid, node=node)
    if rows is None:
        ent = _sync_agg(target)
        b = ent["by_intent"].get(iid) or _new_agg_bucket()
        used_actual = int(b["used_actual"])
        used_reported = int(b["used_reported"])
        used_evidence = int(b["used_evidence"])
        used_evidence_miss = int(b["used_evidence_miss"])
    else:
        related = [r for r in rows
                   if str(r.get("intent_id") or "") == iid]
        actual = [r for r in related if not is_reported_usage(r)]
        reported = [r for r in related if is_reported_usage(r)]
        used_actual = sum(1 for r in actual
                          if r.get("class") != "evidence_fetch")
        used_reported = sum(1 for r in reported
                            if r.get("class") != "evidence_fetch")
        used_evidence = sum(1 for r in actual
                            if r.get("class") == "evidence_fetch")
        used_evidence_miss = sum(1 for r in actual
                                 if r.get("class") == "evidence_probe")
    if reservations is None:
        reservations = _reservations(target)
    held = sum(int(v.get("need") or 0) for v in reservations.values()
               if not v.get("evidence") and str(v.get("intent_id") or "") == iid)
    remaining = max(0, quota - used_actual - held) if quota > 0 else None
    reconcile_warning = ""
    actual_capture_missing = bool(used_reported > 0 and used_actual == 0)
    if actual_capture_missing:
        reconcile_warning = (
            "仅有 DSH 估算 %d 条、无 mproxy 实际流量；估算不扣配额，"
            "请检查旁路代理与 X-APF-Intent 归因" % used_reported)
    elif used_reported > used_actual:
        reconcile_warning = (
            "DSH 估算 %d 条高于 mproxy 实际 %d 条，可能重复估算或旁路漏记实际流量"
            % (used_reported, used_actual))
    return {"intent_id": iid, "state": state, "quota": quota,
            "used": used_actual, "used_actual": used_actual,
            "used_reported": used_reported,
            "used_evidence": used_evidence,
            "used_evidence_miss": used_evidence_miss,
            "reserved": held, "remaining": remaining,
            "actual_capture_missing": actual_capture_missing,
            "reconcile_warning": reconcile_warning}


def intent_budgets(target):
    """全部 intent 的预算状态列表（供 dashboard / brief 使用）。"""
    rows = read(target)
    reservations = _reservations(target)
    out = []
    try:
        import graph as graph_mod
        nodes = graph_mod.load(target)
    except Exception:
        nodes = {}
    for nid, node in (nodes or {}).items():
        if node.get("kind") != "intent":
            continue
        pl = node.get("payload") or {}
        info = intent_budget(target, nid, rows=rows, reservations=reservations, node=node)
        info["summary"] = str(pl.get("summary") or pl.get("title") or "")[:240]
        info["priority"] = int(node.get("priority") or 0)
        info["owner"] = str(node.get("owner") or "")
        out.append(info)
    order = {"running": 0, "open": 1, "paused": 2, "blocked": 3,
             "exhausted": 4, "stopped": 5, "done": 6, "deleted": 7}
    out.sort(key=lambda x: (order.get(str(x.get("state") or ""), 9),
                            x.get("intent_id") or ""))
    return out


def global_budget(target, factor=1.5, rows=None):
    """全局防失控软顶（WP-1）：只对“当前 running 意图总配额”做异常兜底，不是总硬顶。

    规则（2026-12-21）：
      - running_quota = 所有 state=running 意图的 quota 之和；
      - used_actual = 归属于 running 意图的 actual 攻击行 + 未归因的 actual 攻击行
        （排除 evidence_fetch 与 reported 估算行）；
      - soft_cap = int(running_quota * factor)，默认 1.5 倍；
      - ratio >= 0.8 warn；ratio >= 1.0 exceeded（暂停自动派单/新派发，需用户确认）；
      - 已完成/历史意图的旧花费不计入，避免历史累计把新轮次误判为超限。
    """
    try:
        f = float(factor)
    except Exception:
        f = 1.5
    if f < 1.0:
        f = 1.0
    if rows is None:
        rows = read(target)
    intents = intent_budgets(target)
    running = [i for i in intents if str(i.get("state") or "") == "running"]
    running_ids = {str(i.get("intent_id") or "") for i in running}
    running_quota = sum(int(i.get("quota") or 0) for i in running)
    actual_attack = [r for r in rows
                     if not is_reported_usage(r)
                     and r.get("class") != "evidence_fetch"]
    running_used = sum(1 for r in actual_attack
                       if str(r.get("intent_id") or "") in running_ids)
    unattributed = sum(1 for r in actual_attack
                       if not str(r.get("intent_id") or "").strip())
    used_actual = running_used + unattributed
    soft_cap = int(running_quota * f) if running_quota > 0 else 0
    ratio = round(float(used_actual) / float(soft_cap), 3) if soft_cap > 0 else 0.0
    warn = bool(soft_cap > 0 and ratio >= 0.8)
    exceeded = bool(soft_cap > 0 and used_actual >= soft_cap)
    hint = ""
    if exceeded:
        hint = ("全局实际发包 %d 已达/超过软顶 %d（running 配额 %d × %.2f）：自动派单与新派发暂停，"
                "需用户确认追加预算/暂停意图，或显式 budget_override 后继续"
                % (used_actual, soft_cap, running_quota, f))
    elif warn:
        hint = ("全局实际发包 %d 接近软顶 %d（running 配额 %d × %.2f，%.1f%%）："
                "请检查是否有失控重试或未归因流量" % (used_actual, soft_cap, running_quota, f, ratio * 100))
    return {"factor": f, "running_quota": running_quota,
            "used_actual": used_actual, "running_used": running_used,
            "unattributed": unattributed, "soft_cap": soft_cap,
            "ratio": ratio, "warn": warn, "exceeded": exceeded,
            "running_intents": len(running), "hint": hint}


def budget(target):
    """预算视图（2026-12-16 起：per-intent 配额模型）。

    整个渗透测试没有总请求数上限；旧的 mission/scope max_probes、
    total_probe_ceiling、evidence_fetch_max 不再作为闸门，只在 legacy_* 字段
    里保留给旧报表读。调用方应读取 intents[] 展示每个意图的配额/已用/剩余。
    """
    scope = _read_json(target_paths.scope_path(target), {}) or {}
    contract = budget_contract(target)
    rows = read(target)
    actual_rows = [r for r in rows if not is_reported_usage(r)]
    reported_rows = [r for r in rows if is_reported_usage(r)]
    used_attack = sum(1 for r in actual_rows if r.get("class") != "evidence_fetch")
    used_evidence = sum(1 for r in actual_rows if r.get("class") == "evidence_fetch")
    used = len(actual_rows)
    used_reported = sum(1 for r in reported_rows
                        if r.get("class") != "evidence_fetch")
    held = reserved(target)
    intents = intent_budgets(target)
    allocated = sum(int(i.get("quota") or 0) for i in intents)
    intent_used = sum(int(i.get("used_actual") or i.get("used") or 0) for i in intents)
    intent_reported = sum(int(i.get("used_reported") or 0) for i in intents)
    return {"mode": "per_intent",
            "used": used, "used_actual": used_attack,
            "used_reported": used_reported, "max": 0, "remaining": None,
            "reserved": held, "source": "per_intent",
            "source_text": "预算按 intent 分配；配额只扣 mproxy 实际流量（used_actual），估算只记 used_reported；整个渗透测试没有总请求数上限",
            "used_attack": used_attack, "used_evidence": used_evidence,
            "intents": intents, "intent_allocated": allocated,
            "intent_used": intent_used, "intent_reported": intent_reported,
            "global_soft_cap": global_budget(target, rows=rows),
            # 旧版字段仅作兼容展示，不再参与任何拦截
            "legacy_max": contract.get("max") or 0,
            "legacy_source": contract.get("source") or "none",
            "scope_max": contract.get("scope_max"),
            "mission_max": contract.get("mission_max"),
            "diverged": contract.get("diverged"),
            "evidence_max": 0, "evidence_remaining": None,
            "total_ceiling": 0, "total_remaining": None,
            "legacy_evidence_max": int(scope.get("evidence_fetch_max") or 500),
            "legacy_total_ceiling": int(scope.get("total_probe_ceiling") or 2000),
            "extensions": scope.get("budget_extensions") or []}


def evidence_guard(target):
    """DEPRECATED（2026-12-16）：旧的取证额度/总量硬顶。

    整个渗透测试没有总预算，取证抓取也不做全局硬拦（仍有限速、scope 与
    去重保护）。保留函数仅为兼容旧调用，一律返回 None。
    """
    return None


# ---- v8.1.2：通道健康度与边际收益 ----
CHANNEL_WINDOW = 20


def _row_host(row):
    """从账本行提取规范化 host（不含端口，小写）。"""
    raw = str((row or {}).get("url") or "").strip()
    if raw:
        try:
            from urllib.parse import urlparse
            h = urlparse(raw).hostname or ""
            if h:
                return h.lower().strip(".")
        except Exception:
            pass
    return str((row or {}).get("host") or "").strip().lower().strip(".")


GATEWAY_BAD_STATUS = (502, 503, 504, 520, 521, 522, 523, 524)


def _channel_row_bad(r):
    """v8.4.6：只把“连接层/网关层不可达”算坏；目标自己的 301/401/403/500
    是可达响应，不能触发 PAUSED_CHANNEL，也不能截断 ok_streak。"""
    if str((r or {}).get("class") or "").lower() == "channel":
        return True
    status = (r or {}).get("status")
    if status in (0, None, ""):
        return True
    try:
        return int(status) in GATEWAY_BAD_STATUS
    except Exception:
        return True


def _actual_channel_rows(rows):
    """通道健康只看实际可观测流量；DSH 估算/人工补记（reported）没有真实
    HTTP 状态，不能把 status=0 伪造成不可达，否则会误触发 PAUSED_CHANNEL。"""
    return [r for r in (rows or []) if not is_reported_usage(r)]


def _channel_stats(rows, window=CHANNEL_WINDOW):
    rows = _actual_channel_rows(rows)
    tail = list(rows)[-max(1, int(window or CHANNEL_WINDOW)):]
    n = len(tail)
    bad = sum(1 for r in tail if _channel_row_bad(r))
    streak = 0
    for r in reversed(list(rows)):
        if _channel_row_bad(r):
            break
        try:
            code = int(r.get("status"))
        except Exception:
            break
        if 100 <= code < 600:
            streak += 1
        else:
            break
    ratio = (float(bad) / n) if n else 0.0
    return {"n": n, "unreachable": bad, "ratio": round(ratio, 3),
            "ok_streak": streak, "window": int(window or CHANNEL_WINDOW),
            "paused": bool(n >= 5 and ratio >= 0.6)}


def channel_health(target, window=CHANNEL_WINDOW, host=""):
    """通道健康：默认全局；传 host 时只统计该 host 的窗口。

    返回 n / unreachable / ratio / ok_streak（末尾连续可达响应条数：
    2xx/3xx/4xx/应用 5xx 均算可达；连接失败与网关 5xx 截断）/ paused。
    """
    rows = _actual_channel_rows(read(target))
    host_q = str(host or "").strip().lower().strip(".")
    if host_q:
        rows = [r for r in rows if _row_host(r) == host_q]
    stats = _channel_stats(rows, window=window)
    out = {"schema": "channel-health/v1"}
    if host_q:
        out["host"] = host_q
    out.update(stats)
    return out


def channel_health_by_host(target, window=CHANNEL_WINDOW):
    """按 host 分桶的通道健康统计；避免单个坏 host 拖垮全部目标。"""
    rows = _actual_channel_rows(read(target))
    buckets = {}
    for r in rows:
        h = _row_host(r) or "_unknown"
        buckets.setdefault(h, []).append(r)
    out = {}
    for h, hrows in sorted(buckets.items()):
        stats = _channel_stats(hrows, window=window)
        stats["host"] = h
        out[h] = stats
    return {"schema": "channel-health-by-host/v1", "window": int(window or CHANNEL_WINDOW),
            "hosts": out, "paused_hosts": sorted(h for h, s in out.items() if s.get("paused"))}


def yield_stats(target, threshold=40):
    """边际收益：最近多少条实际探针没有新增 confirmed（finding 数不变）。

    reported 估算行同理不算真实探针，否则 DSH 工具调用会虚增无进展计数。
    """
    rows = _actual_channel_rows(read(target))
    try:
        import state
        conn = state.connect_readonly(target)
        try:
            confirmed = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE status='confirmed'").fetchone()[0]
        finally:
            conn.close()
    except Exception:
        confirmed = -1
    # 找最后一条 note 里带 confirmed 标记的行号；没有就按总数算。
    last_hit = -1
    for i, r in enumerate(rows):
        note = str(r.get("note") or "")
        if "confirmed" in note or r.get("class") == "confirmed":
            last_hit = i
    since = len(rows) - (last_hit + 1)
    return {"schema": "yield/v1", "probes": len(rows), "confirmed": confirmed,
            "since_last_confirmed": since,
            "threshold": int(threshold or 40),
            "low_yield": bool(since >= int(threshold or 40))}


def stats(target):
    """v8.0.6：按 role/agent 统计账本行数，供角色表发包数对账。

    角色表里的“发包数”不得取自述；统一用本函数/CLI 从 probe-ledger.jsonl 派生。
    """
    rows = read(target)
    by_role, by_agent = {}, {}
    by_attribution, by_role_source = {}, {}
    by_fork = {}
    by_usage = {}
    for r in rows:
        role = str(r.get("role") or "unknown")
        agent = str(r.get("agent") or "unknown")
        attr = str(r.get("attribution") or "none")
        src = str(r.get("role_source") or "unknown")
        fork = str(r.get("fork_id") or "").strip() or "root"
        uk = usage_kind(r)
        by_role[role] = by_role.get(role, 0) + 1
        by_agent[agent] = by_agent.get(agent, 0) + 1
        by_attribution[attr] = by_attribution.get(attr, 0) + 1
        by_role_source[src] = by_role_source.get(src, 0) + 1
        by_fork[fork] = by_fork.get(fork, 0) + 1
        by_usage[uk] = by_usage.get(uk, 0) + 1
    return {"schema": "probe-ledger-stats/v1", "total": len(rows),
            "by_role": by_role, "by_agent": by_agent,
            "by_role_source": by_role_source,
            "by_attribution": by_attribution, "by_fork": by_fork,
            "by_usage": by_usage,
            "actual_rows": int(by_usage.get(USAGE_KIND_ACTUAL) or 0),
            "reported_rows": int(by_usage.get(USAGE_KIND_REPORTED) or 0),
            "unattributed": int(by_attribution.get("none") or 0),
            "unknown_role": int(by_role.get("unknown") or 0),
            "unknown_agent": int(by_agent.get("unknown") or 0),
            "warnings": ([{"code": "ROLE_UNKNOWN_HIGH",
                           "ratio": round((by_role.get("unknown") or 0) / len(rows), 4),
                           "hint": "账本里 role=unknown 超过 5%，检查调用方是否传了 --role/--agent"}]
                         if rows and (by_role.get("unknown") or 0) / len(rows) > 0.05
                         else [])}


# ---- v7.3 B2：发送前预算预留（占坑），记账或超时后释放 ----
RESERVATIONS = "budget-reservations.json"


def _res_path(target):
    return Path(target_paths.target_dir(target)) / ".locks" / RESERVATIONS


def _reservations(target, now=None):
    now = time.time() if now is None else now
    p = _res_path(target)
    rkey = str(p)
    data = None
    try:
        st = p.stat()
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        st = None
        sig = None
    if sig is not None:
        ent = _RES_RAW_CACHE.get(rkey)
        if ent is not None and ent[0] == sig:
            data = ent[1]
    if data is None:
        data = _read_json(p, {}) or {}
        if sig is not None and isinstance(data, dict):
            if len(_RES_RAW_CACHE) > 1024:
                _RES_RAW_CACHE.clear()
            _RES_RAW_CACHE[rkey] = (sig, data)
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items()
            if isinstance(v, dict) and float(v.get("until") or 0) > now}


_RES_RAW_CACHE = {}


def _write_reservations(target, data):
    p = _res_path(target)
    _ensure_parent_dir(p)
    tmp = p.with_name("%s.tmp.%d" % (p.name, os.getpid()))
    # 预算预留属于防超打账本，写入 tmp 后必须同步 flush+fsync 再原子替换（总纲 802）
    with tmp.open("w", encoding="utf-8") as f:
        f.write(json.dumps(data, ensure_ascii=False))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)
    try:
        st = p.stat()
        _RES_RAW_CACHE[str(p)] = ((st.st_mtime_ns, st.st_size), dict(data))
    except OSError:
        _RES_RAW_CACHE.pop(str(p), None)


def reserved(target):
    return sum(int(v.get("need") or 0) for v in _reservations(target).values())


def reserve(target, need=1, key="", ttl=180.0, evidence=False, intent_id="", node=None):
    """发送前占坑：只检查该 intent 的配额，不再检查全渗透总预算。

    v8.1.1 P7 的取证额度/总硬顶已在 2026-12-16 退场：整个渗透测试没有请求
    总数预算，只由用户停止或达到目标结束。这里保留占用文件是为了并发占坑，
    防止两个 Worker 同时把同一 intent 的配额打穿。
    """
    need = max(1, int(need or 1))
    iid = str(intent_id or "").strip()
    with exclusive(target, "budget"):
        now = time.time()
        data = _reservations(target, now)
        if not evidence and iid:
            quota, _state = _intent_quota(target, iid, node=node)
            if quota > 0:
                ib = intent_budget(target, iid, node=node)
                used = int(ib.get("used_actual") or 0)
                active = sum(int(v.get("need") or 0) for v in data.values()
                             if not v.get("evidence") and str(v.get("intent_id") or "") == iid)
                if used + active + need > quota:
                    raise ValueError(
                        "INTENT_BUDGET_EXCEEDED: intent %s 配额不足 "
                        "(used=%d reserved=%d need=%d quota=%d)；"
                        "接近突破可由 Planner 追加：body.py intent budget "
                        "--id %s --extend N --reason \"原因\""
                        % (iid, used, active, need, quota, iid))
        rid = key or ("R-%d-%d" % (os.getpid(), time.time_ns()))
        base = rid
        n = 0
        while rid in data:
            n += 1
            rid = "%s-%d" % (base, n)
        data[rid] = {"need": need, "until": now + float(ttl), "ts": now,
                     "key": key, "intent_id": iid, "evidence": bool(evidence)}
        _write_reservations(target, data)
        return rid


def release(target, rid):
    if not rid:
        return
    with exclusive(target, "budget"):
        data = _reservations(target)
        if data.pop(rid, None) is not None:
            _write_reservations(target, data)


def commit_and_release(target, rid, row):
    """原子结算：在 budget 锁内先写 actual 账本行，再精确移除本 rid 预留。

    - 首次成功 → {"ok": True, "rid": rid, ...}
    - rid 不存在/已结算 → {"ok": False, "code": "RESERVATION_NOT_FOUND"}（绝不重复写账本）
    - 写账本抛异常（如磁盘满）→ 原异常向上抛出且 rid 保留在预留表中，绝不丢预算保护。
    """
    rid = str(rid or "").strip()
    if not rid:
        return {"ok": False, "code": "RESERVATION_NOT_FOUND"}
    with exclusive(target, "budget"):
        now = time.time()
        data = _reservations(target, now)
        if rid not in data:
            # 顺便落盘清理其它已过期的孤儿预留
            try:
                raw = _read_json(_res_path(target), {}) or {}
                if isinstance(raw, dict) and len(raw) != len(data):
                    _write_reservations(target, data)
            except Exception:
                pass
            return {"ok": False, "code": "RESERVATION_NOT_FOUND"}
        rec = dict(row or {})
        rec.setdefault("ts", round(now, 3))
        rec.setdefault("ts_iso", time.strftime("%Y-%m-%dT%H:%M:%S"))
        _append_unlocked(target, rec)
        data.pop(rid, None)
        _write_reservations(target, data)
        return {"ok": True, "rid": rid, "committed": True}


def clear_reservation(target, method, url):
    """记账成功后，按 method+url 释放对应预留（无匹配时零锁零写快速返回）。"""
    key = "probe|%s|%s" % (str(method or "GET").upper(), url or "")
    pre = _reservations(target)
    if not any(v.get("key") == key for v in pre.values()):
        return
    with exclusive(target, "budget"):
        data = _reservations(target)
        removed = False
        for rid in [k for k, v in data.items() if v.get("key") == key]:
            data.pop(rid, None)
            removed = True
        if removed:
            _write_reservations(target, data)


def _manual_rows(target):
    root = target_paths._p(target) / "evidence" / "manual"
    if not root.exists():
        return []
    rows = []
    for f in sorted(root.glob("*.json")):
        data = _read_json(f, [])
        items = data if isinstance(data, list) else [data]
        for r in items:
            if isinstance(r, dict):
                rows.append(r)
    return rows


def tested_urls(target):
    out = {}
    for r in read(target):
        url = str(r.get("url") or "").strip()
        if url:
            out[url] = r.get("status")
    for r in _manual_rows(target):
        url = str(r.get("url") or "").strip()
        if url:
            out[url] = r.get("status")
    return out


def rebuild_tested_urls(target, out=None):
    target = target_paths._p(target)
    rows = read(target)
    data = tested_urls(target)
    payload = {
        "schema": "tested-urls/v2",
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "target": str(target),
        "count": len(data),
        "ledger_rows": len(rows),
        "difference_reason": "",
        "urls": data,
    }
    p = Path(out) if out else (target / "tested-urls.json")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


def main():
    ap = argparse.ArgumentParser(description="probe-ledger：预算唯一来源")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("show")
    sub.add_parser("budget")
    sub.add_parser("stats")
    sub.add_parser("rebuild")
    args = ap.parse_args()
    if args.cmd == "show":
        print(json.dumps(read(args.target), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "budget":
        print(json.dumps(budget(args.target), ensure_ascii=False))
        return 0
    if args.cmd == "stats":
        print(json.dumps(stats(args.target), ensure_ascii=False))
        return 0
    if args.cmd == "rebuild":
        data = rebuild_tested_urls(args.target)
        print(json.dumps({k: data[k] for k in ("count", "ledger_rows")}, ensure_ascii=False))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
