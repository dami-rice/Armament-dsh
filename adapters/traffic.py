#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""adapters.traffic —— 通用 Action 的旁路流量账。

probe.py 自己会写 traffic；通用 http/http_session adapter 也必须写，
否则 Policy 的 max_probes 只看 probe 账，会被通用 Action 绕过。

同一份记录也写进 probe-ledger：预算只认账本，不认 traffic 行数，
这样"重启进程"或"换 adapter"都不能把预算清零。
"""
import json
import time
from pathlib import Path

import ledger


def append(target, action, obs, via=None, note=None, redirect=None,
           role="", agent="", attribution="", rec_class="", grant_id="",
           role_source="", body_sha="", dedupe_key=""):
    rec = {
        "ts": round(time.time(), 3),
        "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "method": str((action.params or {}).get("method") or "GET").upper(),
        "url": (action.params or {}).get("url") or "",
        "status": obs.status,
        "bytes": len((obs.body or "").encode("utf-8", "ignore")),
        "evidence": obs.evidence,
        "via": via or ("action:%s" % action.kind),
        "note": note or "",
    }
    # v8.3.0：账本必须能按角色/agent 聚合；probe 已经把这两个值传进来了。
    if str(role or "").strip():
        rec["role"] = str(role).strip()
    if str(agent or "").strip():
        rec["agent"] = str(agent).strip()
    if str(role_source or "").strip():
        rec["role_source"] = str(role_source).strip()
    # v8.3.2 R2-8：发送前去重键（method+url+body_sha）随账本落盘，供 TTL 内查重与 --reuse。
    if str(body_sha or "").strip():
        rec["body_sha"] = str(body_sha).strip()
    if str(dedupe_key or "").strip():
        rec["dedupe_key"] = str(dedupe_key).strip()
    # v8.1.1 P7：取证抓取单独标记，不占攻击预算。
    if rec_class:
        rec["class"] = str(rec_class)
    # v8.1.2 P1-8：并发破例必须可追溯（谁批的、几路、什么时候到期）。
    if grant_id:
        rec["grant_id"] = str(grant_id)
    # v8.1.1 P8：账本行带 fork_id，审计才分得清是哪个副本发的包。
    fork_id = str((getattr(target, "manifest", None) or {}).get("fork_id") or "").strip()
    if fork_id:
        rec["fork_id"] = fork_id
    intent_id = str((action.params or {}).get("intent_id") or "").strip()
    if intent_id:
        rec["intent_id"] = intent_id
    # v8.1.1 P3：归属强制化。调用方显式传 manual/取证时落 manual，
    # 有 intent 落 intent，其余落 probe（非空，不再留空字段）。
    attr = str(attribution or "").strip().lower()
    if attr not in ("intent", "manual", "none"):
        attr = "intent" if intent_id else "none"
    rec["attribution"] = attr
    session_slot = str((action.params or {}).get("session_slot") or "").strip()
    if session_slot:
        rec["session_slot"] = session_slot
    if redirect:
        # 跨域 302 被 scope 守卫拦下：账本必须留可审计标记。
        rec["redirect"] = list(redirect)
        marker = "redirect_out_of_scope"
        rec["note"] = (rec["note"] + ";" + marker).strip(";")
    # P1-4：先写账本（预算唯一口径），失败即抛；traffic 只是展示副本。
    try:
        import ledger as _ledger
        _ib_before = _ledger.intent_budget(target.root, intent_id) if intent_id else {}
    except Exception:
        _ib_before = {}
    ledger.append(target, rec)
    if intent_id:
        try:
            import ledger as _ledger
            import events as _events
            _ib = _ledger.intent_budget(target.root, intent_id)
            quota = int(_ib.get("quota") or 0)
            used = int(_ib.get("used") or 0) + int(_ib.get("reserved") or 0)
            if quota > 0:
                q0 = int(_ib_before.get("quota") or 0) or quota
                before_ratio = float(int(_ib_before.get("used") or 0)) / float(q0) if q0 else 0.0
                after_ratio = float(used) / float(quota)
                for threshold in (0.7, 0.9):
                    if before_ratio < threshold <= after_ratio:
                        _events.append(target.root, "budget_threshold",
                                       {"intent_id": intent_id, "threshold": threshold,
                                        "ratio": round(after_ratio, 3), "used": used,
                                        "quota": quota, "source": "probe"},
                                       actor=str(agent or role or "Worker"),
                                       ref=intent_id)
        except Exception:
            pass
    p = Path(target.root) / "traffic.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
