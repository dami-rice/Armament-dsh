#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watchdog.py —— 异常停止（P3-5）。

连续 5xx / 429 / 连接失败率阈值 → 写 STOP.md 作为记录并停。
停止后只读 action-trace 与 scope，不发包；是否更换出口/UA 由操作者决定。
"""
import json
import time
from pathlib import Path

import target_paths

HTTP_KINDS = ("http", "http_session")


def _reset_watermark(target):
    """v8.3.0：最后一次 watchdog reset 的时间；没有 reset 返回空串。

    reset 不轮转 action-trace；这里用水位线只统计 reset 之后的样本，
    既保留完整证据链，又让复位立即生效。
    """
    p = Path(target) / "watchdog-reset.jsonl"
    if not p.exists():
        return ""
    watermark = ""
    try:
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                rec = json.loads(line)
            except Exception:
                continue
            ts = str(rec.get("ts") or "")
            if ts > watermark:
                watermark = ts
    except Exception:
        return ""
    return watermark


def _is_local_error(ob):
    if ob.get("local_error") is True:
        return True
    if str(ob.get("gate") or "") == "local":
        return True
    code = str(ob.get("error_code") or "")
    return code.startswith("ARG_") or code.startswith("LOCAL_")


def _recent_obs(target, window=10):
    p = target_paths.trace_path(target)
    if not p.exists():
        return []
    watermark = _reset_watermark(target)
    obs = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if (rec.get("action") or {}).get("kind") in HTTP_KINDS:
            # P2-watchdog：oracle 的 5xx 是“测试信号”，不是目标不可用；
            # 计入连续 5xx 会让 /search 的 SQLi canary 把整轮跑测自停。
            aid = str((rec.get("action") or {}).get("id") or "")
            if aid.startswith("oracle:"):
                continue
            ob = rec.get("observation") or {}
            # v7.9.2 WP7：盲注等计划内 5xx 已在 probe 里标记 expected，
            # 不能把“测试信号”算成目标故障。
            if ob.get("expected") is True:
                continue
            # v8.3.0：本地参数错误不是目标失败，不能推高目标失败率。
            if _is_local_error(ob):
                continue
            if watermark and str(rec.get("ts") or "") < watermark:
                continue
            # P1-20261207：watchdog 必须按 host 归因。旧实现只看“最近 10 条”，
            # A 站 3 个 503 + B 站 1 个 503 会拼成全局 consecutive_5xx，
            # 把整轮 campaign 停掉；实际只是 A 站上游挂了。
            url = str(((rec.get("action") or {}).get("params") or {}).get("url") or "")
            try:
                host = url.split("://", 1)[1].split("/", 1)[0].lower() if "://" in url else ""
            except Exception:
                host = ""
            ob = dict(ob)
            ob["_host"] = host or "unknown"
            obs.append(ob)
    return obs[-window:]


class Watchdog:
    def __init__(self, target, window=10, fail_threshold=0.5, consecutive_5xx=3):
        self.target = Path(target)
        self.window = int(window)
        self.fail_threshold = float(fail_threshold)
        self.consecutive_5xx = int(consecutive_5xx)

    def evaluate(self):
        """返回 (should_stop, reason)。

        P1-20261207：
        - 5xx 只在同一 host 内连续计数；502/503/504 视为网关/上游不可用，
          不再触发全局停机（否则一个站的 envoy 503 会停掉整批）。
        - 连接失败也按 host 聚合；客户端 InvalidURL 不是目标故障。
        """
        obs = _recent_obs(self.target, self.window)
        if not obs:
            return False, ""
        # 连续 5xx：按 host 分组，只认 500/501（应用层故障），不认网关 502/503/504
        runs = {}
        for o in obs:
            host = str(o.get("_host") or "unknown")
            st = o.get("status")
            if isinstance(st, int) and st in (500, 501):
                runs[host] = runs.get(host, 0) + 1
                if runs[host] >= self.consecutive_5xx:
                    return True, "consecutive_5xx" + ("" if host == "unknown" else "@%s" % host)
            else:
                runs[host] = 0
        # 429：按 host 归因；同一 host 出现 429 就停，避免继续压限流
        for o in obs:
            if o.get("status") == 429:
                host = str(o.get("_host") or "unknown")
                return True, "rate_429" + ("" if host == "unknown" else "@%s" % host)
        # 连接失败率：按 host 聚合，单 host 至少 3 条才判定；排除客户端 URL 错误
        buckets = {}
        for o in obs:
            host = str(o.get("_host") or "unknown")
            buckets.setdefault(host, []).append(o)
        for host, rows in buckets.items():
            if len(rows) < 3:
                continue
            fails = 0
            codes = {}
            for o in rows:
                err = str(o.get("error") or "")
                if o.get("status") is None and err and "InvalidURL" not in err \
                        and "unknown url type" not in err:
                    fails += 1
                    code = str(o.get("error_code") or o.get("gate") or "NET")
                    codes[code] = codes.get(code, 0) + 1
            if fails / len(rows) >= self.fail_threshold:
                dist = ",".join("%s×%d" % (k, v)
                                for k, v in sorted(codes.items(),
                                                   key=lambda kv: (-kv[1], kv[0])))
                reason = "connection_failure_rate@%s" % host
                if dist:
                    reason += " [%s]" % dist
                return True, reason
        return False, ""

    def should_stop(self):
        return self.evaluate()[0]

    def write_stop(self, reason):
        p = self.target / "STOP.md"
        if p.exists():
            return p
        p.write_text(
            "# STOP\n\n自动循环已停止。\n\n- reason: %s\n"
            "- 是否更换出口/UA 由操作者决定；恢复前先确认授权。\n" % reason,
            encoding="utf-8")
        return p

    def reset(self, reason, by="", role=""):
        """v7.9.2 WP7：官方清空 STOP / 复位判定窗口的审计入口。

        v8.3.0：不轮转 action-trace，改为写 watchdog-reset 水位线；
        evaluate() 只统计最后一次 reset 之后的样本，证据链保持完整。
        v8.3.2 R2-6（ST-8）：被监控者不能自己清失败计数——
        Worker 调用一律拒绝，且必须能说明是谁（--by 或 --role）。
        """
        reason = str(reason or "").strip()
        by = str(by or "").strip()
        role = str(role or "").strip()
        identity = by or role
        if not identity:
            raise ValueError("watchdog reset 需要 --by（操作者）或 --role")
        try:
            import role_policy as _rp
            bases = {_rp.base_role(role or ""), _rp.base_role(by or "")}
        except Exception:
            bases = {role, by}
        worker_hit = ("Worker" in bases
                      or str(role or "").strip().lower().startswith("worker")
                      or str(by or "").strip().lower().startswith("worker"))
        if worker_hit:
            raise ValueError("WATCHDOG_RESET_DENIED: Worker 不能 reset watchdog"
                             "（被监控者不得清空失败计数；请 Leader/人类操作）")
        if not reason:
            raise ValueError("watchdog reset 需要 --reason")
        now = time.strftime("%Y-%m-%dT%H:%M:%S")
        base = identity
        try:
            import role_policy as _rp2
            base = _rp2.base_role(role) if role and _rp2.base_role(role) in _rp2.ROLES else _rp2.base_role(by)
        except Exception:
            pass
        row = {"schema": "watchdog-reset/v1", "ts": now,
               "reason": reason, "by": by or identity,
               "role": base if base in ("Leader", "Planner", "Worker", "Verifier", "Body") else "",
               "target": str(self.target)}
        with (self.target / "watchdog-reset.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        stop = self.target / "STOP.md"
        if stop.exists():
            stop.unlink()
        return row


def main():
    import argparse
    ap = argparse.ArgumentParser(description="watchdog：检查是否应停止")
    ap.add_argument("--target", required=True)
    ap.add_argument("--write-stop", action="store_true")
    args = ap.parse_args()
    wd = Watchdog(args.target)
    stop, reason = wd.evaluate()
    if stop and args.write_stop:
        wd.write_stop(reason)
    print(json.dumps({"should_stop": stop, "reason": reason}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())