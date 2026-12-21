# -*- coding: utf-8 -*-
"""agent.rotation —— 换攻击面（v5.4）。

静态清单测完后，不能直接 no_gap。这里只基于**已发现的同 scope 端点**生成
低风险只读变体，不猜目录、不扫端口、不换 host：

  参数序 / 双写(HPP) / 二次编码 / 路径尾斜杠 / 扩展名协商 /
  Accept 协商 / HEAD / OPTIONS

每个变体记 `rotation-ledger.jsonl`，同 id 不重复生成。
"""
import hashlib
import json
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_ROOT_HINT = Path(__file__).resolve().parents[1]
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT  # noqa: E402

import read_context  # noqa: E402
import target_paths  # noqa: E402
from recon.model import ReconGraph  # noqa: E402

LIMIT = 12
FAMILIES = ("param-order", "hpp", "double-encode", "trailing-slash",
            "extension", "accept-json", "head", "options")


def _cid(url, method, family):
    raw = "%s|%s|%s" % (url, method, family)
    return "ROT-%s" % hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]


def _ledger(target):
    p = Path(target_paths.target_dir(target)) / "rotation-ledger.jsonl"
    if not p.exists():
        return set()
    out = set()
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            out.add(json.loads(line).get("id"))
        except Exception:
            continue
    return out


def _record(target, cand):
    p = Path(target_paths.target_dir(target)) / "rotation-ledger.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"id": cand["candidate_id"], "url": cand["url"],
                            "method": cand["method"], "family": cand["family"]},
                           ensure_ascii=False) + "\n")


def _variants(url):
    parts = urlsplit(url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    out = []
    if query:
        rev = list(reversed(query))
        out.append(("param-order", urlunsplit(
            (parts.scheme, parts.netloc, parts.path, urlencode(rev), parts.fragment))))
        if len(query) >= 1:
            k, v = query[0]
            out.append(("hpp", urlunsplit(
                (parts.scheme, parts.netloc, parts.path,
                 parts.query + "&" + urlencode([(k, v)]), parts.fragment))))
            enc = urlencode([(k, v)]).replace("%", "%25")
            rest = urlencode(query[1:])
            out.append(("double-encode", urlunsplit(
                (parts.scheme, parts.netloc, parts.path,
                 enc + ("&" + rest if rest else ""), parts.fragment))))
    path = parts.path or "/"
    if not query:
        out.append(("trailing-slash", urlunsplit(
            (parts.scheme, parts.netloc, path.rstrip("/") + "/", "", parts.fragment))))
        if not path.lower().endswith((".json", ".js", ".html", ".htm")):
            out.append(("extension", urlunsplit(
                (parts.scheme, parts.netloc, path.rstrip("/") + ".json", "", parts.fragment))))
            out.append(("accept-json", urlunsplit(
                (parts.scheme, parts.netloc, path, "", parts.fragment))))
        out.append(("head", urlunsplit(
            (parts.scheme, parts.netloc, path, parts.query, parts.fragment))))
    out.append(("options", urlunsplit(
        (parts.scheme, parts.netloc, path, parts.query, parts.fragment))))
    return out


def candidates(target, limit=LIMIT):
    """返回未试过的只读轮换候选（按路线去重；读上下文内按 target 复用）。"""
    want = max(1, int(limit or LIMIT))
    key = ("agent.rotation.candidates", read_context.target_key(target))
    hit = read_context.lookup(key)
    if hit is not read_context._MISSING and int(hit.get("limit") or 0) >= want:
        return [dict(x) for x in (hit.get("items") or [])[:want]]
    target = Path(target_paths.target_dir(target))
    graph = ReconGraph(target)
    seen = _ledger(target)
    out = []
    endpoints = sorted(graph.endpoints.values(),
                       key=lambda e: (len(e.get("url") or ""), e.get("url") or ""))
    for e in endpoints:
        if str(e.get("method") or "GET").upper() not in ("GET", "HEAD", "OPTIONS"):
            continue
        if e.get("status") == 404 or "unreachable" in (e.get("tags") or []):
            continue
        url = e.get("url") or ""
        if urlsplit(url).query and str(e.get("method") or "GET").upper() != "GET":
            continue
        for family, variant in _variants(url):
            method = "OPTIONS" if family == "options" else (
                "HEAD" if family == "head" else "GET")
            cid = _cid(variant, method, family)
            if cid in seen:
                continue
            if not variant or "://" not in variant:
                continue
            headers = {"Accept": "application/json"} if family == "accept-json" else {}
            out.append({
                "candidate_id": cid, "kind": "rotation", "family": family,
                "url": variant, "method": method, "headers": headers,
                "why": "静态面已测完，换攻击面：%s（只读，同 scope）" % family,
                "route": {"entry": url, "class": family},
            })
            if len(out) >= want:
                break
        if len(out) >= want:
            break
    out = out[:want]
    # 只在读上下文内缓存；后续若请求更大 limit，会重新生成并覆盖更大结果。
    read_context.put(key, {"limit": want, "items": [dict(x) for x in out]})
    return out


def _attempts_path(target):
    return Path(target_paths.target_dir(target)) / "rotation-attempts.jsonl"


def record_attempt(target, cand, outcome, reason="", status=None):
    """记录一次轮换尝试；返回该候选累计尝试次数。

    限速拒绝也会记一次，但**不写 rotation-ledger**，因此下一轮仍可取出重试。
    """
    p = _attempts_path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
                            "id": cand.get("candidate_id"),
                            "family": cand.get("family"),
                            "url": cand.get("url"), "outcome": outcome,
                            "status": status, "reason": reason},
                           ensure_ascii=False) + "\n")
    n = 0
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            if json.loads(line).get("id") == cand.get("candidate_id"):
                n += 1
        except Exception:
            continue
    return n


def mark_tried(target, cand):
    _record(target, cand)
