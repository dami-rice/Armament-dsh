# -*- coding: utf-8 -*-
"""recon.ingest —— 离线汇聚既有事实成侦察图；0 请求。

输入：scope.json / baseline.jsonl / frontier-profile.json / traffic.jsonl /
action-trace.jsonl / evidence/action/*.json / api-candidates.json。
规则：只接收 host in scope.hosts；范围外只进 out_of_scope_refs；
没有证据的只进 unknown；404 观察不生成假 endpoint。

v8.3.1 入口修复：
  - 相对 URL 先按 scope/manifest 的 base 解析，再判 scope；
  - traffic 的 evidence 可能是逗号拼接，先拆再校验，避免整条 endpoint 被丢；
  - 从 evidence/action 的请求体补 JSON/form body 参数，不再只解析响应体。
"""
import json
from pathlib import Path
from urllib.parse import urljoin

import target_paths

from . import params as params_mod
from . import parser as parser_mod
from .model import ReconGraph, split_url


def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _read_jsonl(path):
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except Exception:
            continue
    return out


def _base_url(target, scope, hosts, scheme):
    for source in (scope, _read_json(target_paths.manifest_path(target), {}) or {}):
        for key in ("base_url", "url", "start_url"):
            val = str(source.get(key) or "").strip()
            if val.startswith(("http://", "https://")):
                return val.rstrip("/") + "/"
    if hosts:
        return "%s://%s/" % (scheme, sorted(hosts)[0])
    return ""


def _resolve(url, base):
    """把相对/协议相对 URL 解析成绝对 URL；不可解析返回空串。"""
    u = str(url or "").strip()
    if not u or u.startswith("#"):
        return ""
    low = u.lower()
    if low.startswith(("javascript:", "mailto:", "data:", "tel:", "blob:")):
        return ""
    if u.startswith(("http://", "https://")):
        return u
    if u.startswith("//"):
        return ("https:" if str(base).startswith("https://") else "http:") + u
    if not base:
        return u
    return urljoin(base, u)


def _canonical(url, base=""):
    u = _resolve(url, base) if base else str(url or "")
    parts = split_url(u)
    return parts[4] if parts else ""


def _evidence_refs(target, raw):
    """展开 evidence 字段（list / 逗号拼接 / 单值），只保留 target 内存在文件。"""
    items = []
    for item in raw or []:
        if isinstance(item, (list, tuple, set)):
            items.extend(item)
        else:
            items.extend(str(item or "").split(","))
    out = []
    for item in items:
        rel = str(item or "").strip()
        if not rel:
            continue
        try:
            norm = target_paths.safe_rel(target, rel)
        except ValueError:
            continue
        if norm and (target / norm).exists():
            out.append(norm)
    return sorted(set(out))


def _content_type(headers):
    for k, v in (headers or {}).items():
        if str(k).lower() == "content-type":
            return str(v)
    return ""


def ingest(target, graph=None):
    target = Path(target)
    graph = graph if graph is not None else ReconGraph(target)
    scope = _read_json(target_paths.scope_path(target), {}) or {}
    raw_hosts = {str(h).lower() for h in (scope.get("hosts") or [])}
    scheme = scope.get("scheme") or "http"
    # split_url 会把默认端口补成 host:80/443；scope 里只写主机名时也要能匹配。
    hosts = set(raw_hosts)
    for h in list(raw_hosts):
        if ":" not in h:
            hosts.add("%s:%d" % (h, 443 if str(scheme).lower() == "https" else 80))
    base = _base_url(target, scope, raw_hosts, scheme)
    for h in sorted(raw_hosts):
        graph.add_asset(h, [h], source="scope.json", evidence=["scope.json"])

    def in_scope(url):
        parts = split_url(_resolve(url, base))
        return bool(parts and parts[1] in hosts)

    observed_404 = set()

    # 预扫描所有观察源：任何方法看到 404 的 URL，都不生成假 endpoint（保守口径）
    for rec in _read_jsonl(target / "evidence/baseline/baseline.jsonl"):
        if rec.get("status") == 404:
            observed_404.add(_canonical(rec.get("url") or "", base))
    for rec in _read_jsonl(target_paths.traffic_path(target)):
        if rec.get("status") == 404:
            observed_404.add(_canonical(rec.get("url") or "", base))
    for rec in _read_jsonl(target_paths.trace_path(target)):
        obs = rec.get("observation") or {}
        if obs.get("status") == 404:
            observed_404.add(_canonical(
                (rec.get("action") or {}).get("params", {}).get("url") or "", base))
    ev_dir = target_paths.evidence_dir(target, "action")
    if ev_dir.exists():
        for f in sorted(ev_dir.glob("*.json")):
            rec = _read_json(f, {}) or {}
            if (rec.get("response") or {}).get("status") == 404:
                observed_404.add(_canonical((rec.get("request") or {}).get("url") or "", base))
    observed_404.discard("")

    def observe(url, method, status, content_type, source, evidence, tags=None):
        url = _resolve(url, base)
        if not url:
            return None
        if not in_scope(url):
            graph.add_out_of_scope(url, source)
            return None
        if status == 404 or _canonical(url) in observed_404:
            return None
        ev = _evidence_refs(target, evidence)
        if not ev:
            graph.add_unknown("endpoint", url, source, reason="no_evidence")
            return None
        eid = graph.add_endpoint(url, method, status=status, content_type=content_type,
                                 source=source, evidence=ev, tags=tags)
        # 即使没有响应体，URL 上的 query 也是可控入参；旧版只靠 parser 从
        # 响应正文补参数，导致纯 traffic 的端点 params=0。
        if eid:
            params_mod.from_url(graph, eid, url, source, ev[0], body=None)
        return eid

    # 1) baseline：正文已落盘时直接解析 form/input/a/script（v5.3 关键路径）
    bl_rel = "evidence/baseline/baseline.jsonl"
    for rec in _read_jsonl(target / bl_rel):
        url = rec.get("url")
        status = rec.get("status")
        method = rec.get("method") or "GET"
        observe(url, method, status, rec.get("content_type") or "", bl_rel, [bl_rel])
        body_rel = rec.get("body_path") or ""
        body_text = ""
        if body_rel and (target / body_rel).exists():
            body_text = (target / body_rel).read_text(encoding="utf-8", errors="ignore")
        if body_text and url and in_scope(url) and status != 404:
            parser_mod.ingest_facts(
                graph, _resolve(url, base), method, status,
                rec.get("content_type") or "text/html",
                body_text, rec.get("headers") or {}, bl_rel, body_rel or bl_rel, hosts)

    # 2) traffic.jsonl
    for rec in _read_jsonl(target_paths.traffic_path(target)):
        observe(rec.get("url"), rec.get("method") or "GET", rec.get("status"),
                "", "traffic.jsonl", [rec.get("evidence") or ""])

    # 3) action-trace.jsonl
    for rec in _read_jsonl(target_paths.trace_path(target)):
        action = rec.get("action") or {}
        obs = rec.get("observation") or {}
        params = action.get("params") or {}
        if action.get("kind") not in ("http", "http_session"):
            continue
        observe(params.get("url"), params.get("method") or "GET", obs.get("status"),
                "", "action-trace.jsonl", [obs.get("evidence") or ""])

    # 3.5) capture proxy logs（mproxy / HAR）：只作侦察观察，不是正式 finding 证据
    # v8.4.4 R7：宿主 agent 可以用浏览器/curl 自由探索，capture recorder 只管落
    # 脱敏元数据；这里按 scope 合入端点与参数，正文模板缺失的 body 参数保持
    # "已观察未验证"，由 Worker 用 probe/record-exchange 重放补证。
    try:
        from capture import recorder as capture_recorder
        capture_flows = capture_recorder.read_flows(target)
    except Exception:
        capture_flows = []
    flows_rel = "inventory/proxy-logs/flows.jsonl"
    has_flows_file = (target / flows_rel).exists()
    for rec in capture_flows:
        url = rec.get("url") or ""
        if not url:
            continue
        methods = rec.get("methods") or [rec.get("method") or "GET"]
        if isinstance(methods, str):
            methods = [methods]
        method = str(methods[0] if methods else "GET").upper()
        ctypes = rec.get("content_types") or []
        ctype = str(ctypes[0] if ctypes else rec.get("content_type") or "")
        uid = str(rec.get("id") or "")
        p_rel = "inventory/proxy-logs/params/%s.json" % uid if uid else ""
        ev_ids = []
        if has_flows_file:
            ev_ids.append(flows_rel)
        if p_rel and (target / p_rel).exists():
            ev_ids.append(p_rel)
        eid = observe(url, method, rec.get("status"), ctype,
                      "capture/%s" % (rec.get("source") or "proxy"), ev_ids,
                      tags=["capture-observed"])
        if not eid or not p_rel or not (target / p_rel).exists():
            continue
        try:
            prow = capture_recorder.read_params(target, uid)
        except Exception:
            prow = []
        for row in prow:
            name = str(row.get("name") or "").strip()
            if not name:
                continue
            src = str(row.get("source") or "").lower()
            if src == "query":
                location, body_format, ct = "query", "", ""
            elif src == "form":
                location, body_format = "body", "form"
                ct = "application/x-www-form-urlencoded"
            elif src == "json":
                location, body_format = "body", "json"
                ct = "application/json"
            elif src.startswith("multipart"):
                location, body_format = "body", "multipart"
                ct = "multipart/form-data"
            else:
                continue
            graph.add_param(eid, name, location, type_="string",
                            source="capture/proxy", evidence=[p_rel],
                            tags=["capture-observed"],
                            body_format=body_format, content_type=ct)

    # 4) evidence/action/*.json：请求/响应事实 + HTML/JSON 解析
    ev_dir = target_paths.evidence_dir(target, "action")
    if ev_dir.exists():
        for f in sorted(ev_dir.glob("*.json")):
            rec = _read_json(f, {}) or {}
            req = rec.get("request") or {}
            resp = rec.get("response") or {}
            url = _resolve(req.get("url") or "", base)
            status = resp.get("status")
            rel = f.relative_to(target).as_posix()
            if not url:
                continue
            if not in_scope(url):
                graph.add_out_of_scope(url, rel)
                continue
            if status == 404 or _canonical(url) in observed_404:
                continue
            headers = resp.get("headers") or {}
            ct = _content_type(headers)
            eid = parser_mod.ingest_facts(
                graph, url, req.get("method") or "GET", status, ct,
                resp.get("body") or "", headers, rel, rel, hosts)
            # v8.3.1：请求体是 body 参数的真实来源。证据里的 body 已脱敏，
            # 但键名/编码完整，足够建参数面和按原格式重放。
            if eid:
                params_mod.from_request_body(
                    graph, eid, req.get("body") or "",
                    _content_type(req.get("headers") or {}), rel, rel)

    # 5) frontier-profile.json：计划中的 URL（有 profile 证据；404 观察优先）
    prof_rel = "frontier-profile.json"
    prof = _read_json(target_paths.profile_path(target), {}) or {}
    for a in prof.get("actions") or []:
        params = a.get("params") or {}
        url = _resolve(params.get("url"), base)
        if not url:
            continue
        if not in_scope(url):
            graph.add_out_of_scope(url, prof_rel)
            continue
        if _canonical(url) in observed_404:
            continue
        graph.add_endpoint(url, params.get("method") or "GET",
                           source=prof_rel, evidence=[prof_rel], tags=["planned"])

    # 6) chunk_scan 的 api-candidates.json / out-of-scope.json
    cand_rel = "api-candidates.json"
    cand = _read_json(target / cand_rel, None)
    if isinstance(cand, dict) and hosts:
        for it in cand.get("items") or []:
            raw = str(it.get("raw") or "").strip()
            if not raw or raw.startswith(("#", "javascript:", "mailto:", "data:")):
                continue
            # v8.3.1：保留 query，不能先 split("?")[0] 再把参数丢掉；
            # 同时候选也必须过 scope，否则 JS 里的外部 URL 会污染端点图。
            url = _resolve(raw, base)
            if not url:
                continue
            if not in_scope(url):
                graph.add_out_of_scope(url, cand_rel)
                continue
            if _canonical(url) in observed_404:
                continue
            eid = graph.add_endpoint(url, "GET", source=cand_rel, evidence=[cand_rel],
                                     tags=["js-candidate"])
            if eid:
                params_mod.from_url(graph, eid, url, cand_rel, cand_rel)
    oos = _read_json(target / "out-of-scope.json", None)
    if isinstance(oos, dict):
        for it in oos.get("items") or []:
            graph.add_out_of_scope(it.get("raw") or it.get("host") or "", "out-of-scope.json")

    from . import coverage as cov_mod
    from . import extract as extract_mod
    # v5.3：从已抓 body 自动生成登录面 chunk（人工 override 不被覆盖）
    try:
        login = extract_mod.build_login_chunk(target)
    except Exception:
        login = {}
    coverage = cov_mod.compute(target, graph)
    graph.save(coverage)
    return {"ok": True, "assets": len(graph.assets), "endpoints": len(graph.endpoints),
            "params": len(graph.params), "auth_surfaces": len(graph.auth_surfaces),
            "login_forms": len((login.get("scan") or {}).get("forms") or []),
            "out_of_scope_refs": len(graph.out_of_scope_refs),
            "unknown": len(graph.unknown), "network_requests": 0}