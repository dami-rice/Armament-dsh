# -*- coding: utf-8 -*-
"""mutate.py —— P1-14：Verifier 变异复核。

同一结论换编码/位置/顺序/账号再打；任何变体成立才 confirm。
每次变体都走 runtime_http（经项目 mproxy），限速、预算、约束、账本不绕过。
"""
import sys
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import runtime_http  # noqa: E402


def _replace_query(url, pairs):
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(pairs, doseq=True), p.fragment))


def variants(url, param="", payload="", account_headers=None):
    """生成 4 类变体；没有 param/payload 时只做顺序变体。"""
    p = urlsplit(url)
    pairs = parse_qsl(p.query, keep_blank_values=True)
    out = [{"kind": "baseline", "url": url, "method": "GET",
            "headers": {}, "note": "原请求作为对照"}]
    if param:
        base = [(k, v) for k, v in pairs if k != param] + [(param, payload)]
        out.append({"kind": "encoding", "url": _replace_query(url, [
            (k, quote(quote(v, safe=""), safe="") if k == param else v)
            for k, v in base]), "method": "GET", "headers": {},
            "note": "参数值双重 URL 编码"})
        # 位置：同名参数换到 POST body（服务端若只读 query 会失败，正好验证位置依赖）
        out.append({"kind": "position", "url": urlunsplit(
            (p.scheme, p.netloc, p.path, "", p.fragment)),
            "method": "POST", "headers": {},
            "body": urlencode(base), "note": "同名参数从 query 移到 form body"})
        # 顺序：把目标参数放最前，再放其余参数
        reordered = [(param, payload)] + [(k, v) for k, v in pairs if k != param]
        out.append({"kind": "order", "url": _replace_query(url, reordered),
                    "method": "GET", "headers": {}, "note": "参数顺序调整"})
    if account_headers:
        out.append({"kind": "account", "url": url, "method": "GET",
                    "headers": dict(account_headers),
                    "note": "换账号/会话头"})
    # 同名 kind 只保留一个
    seen, uniq = set(), []
    for v in out:
        if v["kind"] in seen:
            continue
        seen.add(v["kind"])
        uniq.append(v)
    return uniq


def _body_of(target, rec):
    rel = str(rec.get("resp") or "")
    if not rel:
        return ""
    p = Path(target) / rel
    try:
        raw = p.read_bytes()
        cut = raw.find(b"\r\n\r\n")
        if cut < 0:
            cut = raw.find(b"\n\n")
        if cut >= 0:
            raw = raw[cut + (4 if raw[cut:cut + 4] == b"\r\n\r\n" else 2):]
        return raw.decode("utf-8", "ignore")
    except Exception:
        return ""


def verify(target, url, param="", payload="", marker="", expect_status=200,
           account_headers=None, agent="Verifier", no_auth=False):
    """跑全部变体，任一变体命中 marker 或状态且与对照不同 -> confirmed。"""
    rows = []
    control = None
    for v in variants(url, param=param, payload=payload,
                      account_headers=account_headers):
        rec = runtime_http.do_request(
            target, v["url"], method=v.get("method") or "GET",
            headers=v.get("headers") or {}, body=v.get("body"),
            note="mutate:%s" % v["kind"], role=agent, agent=agent,
            no_auth=bool(no_auth), expect_status=expect_status,
            rec_class="verifier-mutate")
        body = _body_of(target, rec) if rec.get("ok") else ""
        row = {"kind": v["kind"], "url": v["url"], "method": v["method"],
               "ok": bool(rec.get("ok")), "status": rec.get("status"),
               "evidence": rec.get("evidence") or rec.get("resp") or "",
               "marker_hit": bool(marker and marker in body),
               "body_excerpt": body[:300], "error": rec.get("error") or ""}
        if v["kind"] == "baseline":
            control = row
        rows.append(row)
    held = []
    for r in rows:
        if r["kind"] == "baseline" or not r.get("ok"):
            continue
        if marker:
            if r.get("marker_hit"):
                held.append(r)
        elif control and r.get("status") == expect_status and \
                (r.get("body_excerpt") or "") != (control.get("body_excerpt") or ""):
            held.append(r)
    evidence = [r["evidence"] for r in held if r.get("evidence")]
    return {"schema": "mutate-verify/v1", "ok": True,
            "verdict": "confirmed" if held else "not_confirmed",
            "held": held, "variants": rows, "evidence": evidence,
            "covered_kinds": [r["kind"] for r in rows],
            "note": ("任一变体成立即 confirm" if held else
                     "所有变体均未成立；不能据此单独判假，需结合原证据")}