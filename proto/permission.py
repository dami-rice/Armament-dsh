# -*- coding: utf-8 -*-
"""P4 权限矩阵采集：只读请求对比 anon / 各会话槽位，产出证据和差异。

边界：
  - 只发 GET，不写、不登录、不碰写授权；
  - 每个 (role,url) 最多一次，失败也落 gap，不重试；
  - 请求必须走 runtime_http（经项目 mproxy），才能进 ledger/evidence，不能用直连 HTTP。
"""
import json
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import inventory, paths
from core.contracts import Target

MATRIX_REL = "evidence/permission-matrix.json"
SCHEMA = "permission-matrix/v1"


def _host(url):
    return urlsplit(str(url)).netloc.lower()


def _owner_role(url):
    path = urlsplit(str(url)).path.lower()
    if "/admin/" in path:
        return "admin"
    if "/merchant/" in path:
        return "merchant"
    if "/user/" in path:
        return "user"
    return ""


def _judge(role, status, length, anon_len=0, owner_len=0, owner_role=""):
    """判定单行：granted/denied/abnormal/invalid。只描述响应，不直接下越权结论。"""
    if status is None:
        return "invalid"
    try:
        status = int(status)
    except Exception:
        return "invalid"
    if status in (401, 403):
        return "denied"
    if not (200 <= status < 300):
        return "abnormal"
    if role == "anon":
        return "granted"
    if owner_role and role != owner_role:
        # 低权槽位拿到了近似归属角色的响应体，才是可疑的“abnormal”；
        # 仅 200 不自动等于越权，避免把公开接口全标红。
        if owner_len and anon_len and abs(length - owner_len) <= max(40, int(owner_len * 0.2)) \
                and abs(length - anon_len) > max(40, int(anon_len * 0.2)):
            return "abnormal"
    return "granted"



def _roles(target, host):
    """从 auth/session.json 的 host#slot 键派生角色；anon 永远存在。"""
    import auth_context
    data = auth_context.load_sessions(target).get("sessions") or {}
    out = [{"role": "anon", "slot": None, "host": host}]
    for key, rec in sorted(data.items()):
        if not isinstance(rec, dict):
            continue
        k = str(key)
        if "#" in k:
            h, slot = k.split("#", 1)
        else:
            h, slot = k, ""
        if h.lower() != host:
            continue
        out.append({"role": slot or "default", "slot": slot,
                    "host": h, "status": rec.get("status") or ""})
    return out


def _default_urls(target):
    entries = inventory.entries(target)
    out = []
    for e in entries:
        if str(e.get("category") or "") in ("page", "api"):
            out.append({"url": e["url"], "url_id": e["url_id"],
                        "category": e.get("category")})
    return out


def build(target, urls=None, roles=None, marker="", max_probes=40, timeout=10.0):
    """采集权限矩阵。urls 为空时取 inventory 的 page/api。"""
    root = paths.target_dir(target)
    tf = Target.from_path(str(root))
    host = (tf.hosts[0] if tf.hosts else "").lower()
    marker = str(marker or "").strip()
    fake_marker = any(x in marker.lower() for x in ("fake", "scratch", "demo", "假"))
    if urls is None:
        urls = _default_urls(target)
    if urls and isinstance(urls[0], dict) and urls[0].get("url"):
        host = _host(urls[0]["url"]) or host
    if roles is None:
        roles = _roles(target, host)
    # 只保留 anon + 有会话的槽位；显式传入的 role dict 也接受。
    norm_roles = []
    for r in roles:
        if isinstance(r, str):
            r = {"role": r, "slot": "" if r == "default" else r}
        if not isinstance(r, dict):
            continue
        role = str(r.get("role") or r.get("slot") or "anon")
        slot = r.get("slot")
        if role == "anon":
            slot = None
        norm_roles.append({"role": role, "slot": slot})
    if not any(r["role"] == "anon" for r in norm_roles):
        norm_roles.insert(0, {"role": "anon", "slot": None})
    entries = []
    gaps = []
    fed = 0
    for u in urls:
        if not isinstance(u, dict):
            u = {"url": str(u)}
        url = str(u.get("url") or "")
        if not url:
            continue
        uid = str(u.get("url_id") or inventory.url_id("GET", url))
        for r in norm_roles:
            role, slot = r["role"], r["slot"]
            if fed >= max_probes:
                gaps.append({"role": role, "url": url, "reason": "max_probes",
                             "verdict": "session_gap"})
                continue
            # 显式会话槽位必须真的存在；否则不冒充实测。
            if slot is not None:
                try:
                    import auth_context
                    if not auth_context.get_session(target, url, slot=slot):
                        entries.append({"url_id": uid, "url": url, "role": role,
                                        "slot": slot, "status": None,
                                        "session_valid": False,
                                        "judgment": "invalid",
                                        "verdict": "session_gap",
                                        "reason": "auth/session.json 缺该槽位"})
                        gaps.append({"role": role, "url": url, "reason": "missing_session"})
                        continue
                except Exception as exc:
                    gaps.append({"role": role, "url": url,
                                 "reason": "session_read: %s" % exc})
                    continue
            fed += 1
            import runtime_http
            try:
                res = runtime_http.do_request(
                    tf, url, "GET", timeout=timeout,
                    via="proto.permission build", role="Worker",
                    session_slot=("" if slot is None else str(slot)),
                    no_auth=(role == "anon"),
                    note="permission matrix %s" % role,
                )
            except Exception as exc:
                entries.append({"url_id": uid, "url": url, "role": role,
                                "slot": slot, "status": None,
                                "session_valid": False, "judgment": "invalid",
                                "verdict": "error", "reason": str(exc)[:200]})
                gaps.append({"role": role, "url": url, "reason": "probe: %s" % exc})
                continue
            status = res.get("status")
            body = str(res.get("body_excerpt") or "")
            body_sha = str(res.get("resp_sha256") or (paths.safe_id(body, "", 16) if body else ""))
            length = int(res.get("bytes") or len(body))
            entries.append({
                "url_id": uid, "url": url, "role": role, "slot": slot,
                "session_valid": True,
                "status": status, "length": length, "body_sha": body_sha,
                "evidence": res.get("evidence") or "",
                "verdict": "observed" if res.get("ok") else "error",
                "reason": "" if res.get("ok") else str(res.get("error") or "")[:200],
            })
            if not res.get("ok"):
                gaps.append({"role": role, "url": url,
                             "reason": res.get("code") or res.get("gate") or "probe_failed"})

    # 同一 url 内做差异判定；只解释“看得见的差异”，不宣称越权。
    by_url = {}
    for e in entries:
        by_url.setdefault(e["url_id"], []).append(e)
    differences = []
    evidence_dir = root / "evidence" / "permission"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    for uid, rows in by_url.items():
        ok = [r for r in rows if r.get("status") is not None]
        url = rows[0]["url"]
        owner = _owner_role(url)
        anon_len = next((int(r.get("length") or 0) for r in ok if r["role"] == "anon"), 0)
        owner_len = next((int(r.get("length") or 0) for r in ok
                          if owner and r["role"] == owner), 0)
        for r in rows:
            if r.get("status") is None:
                continue
            r["judgment"] = _judge(r["role"], r["status"], int(r.get("length") or 0),
                                   anon_len=anon_len, owner_len=owner_len,
                                   owner_role=owner)
        # 单 URL 证据文件：计划要求 evidence/permission/{URLID}.json。
        paths.write_json(evidence_dir / ("%s.json" % uid), {
            "schema": "permission/v1", "url_id": uid, "url": url,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "marker": marker, "source": "unverified" if fake_marker else "verified",
            "rows": [{"slot": r["role"], "session_valid": r.get("session_valid", True),
                      "status": r.get("status"), "bytes": r.get("length"),
                      "sha": r.get("body_sha"), "judgment": r.get("judgment"),
                      "evidence": r.get("evidence") or ""} for r in rows],
        })
        if len(ok) < 2:
            continue
        statuses = {int(r["status"]) for r in ok}
        has_success = any(200 <= int(r["status"]) < 300 for r in ok)
        if len(statuses) > 1 and has_success:
            verdict = "confirmed"
        elif len({r.get("body_sha") for r in ok if r.get("body_sha")}) > 1:
            verdict = "weak"
        else:
            verdict = "none"
        if verdict != "none":
            differences.append({"url_id": uid, "url": url, "verdict": verdict,
                                "owner_role": owner,
                                "roles": [{"role": r["role"], "status": r["status"],
                                           "judgment": r.get("judgment")} for r in ok]})
    source = "verified" if not gaps and any(r["role"] != "anon" for r in norm_roles) else "partial"
    if fake_marker:
        source = "unverified"
    data = {
        "schema": SCHEMA, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "marker": marker, "source": source, "mode": "read_only",
        "host": host,
        "roles": [{"role": r["role"], "slot": r["slot"]} for r in norm_roles],
        "entries": entries, "differences": differences,
        "gaps": gaps, "probes": fed,
        "note": "权限矩阵只说明响应差异；是否越权由 Verifier 结合业务语义复核",
    }
    p = root / MATRIX_REL
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return data
