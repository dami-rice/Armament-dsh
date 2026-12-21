# -*- coding: utf-8 -*-
"""recon.crawl —— 单 worker 顺序抓取；每个请求过 Policy，走 core.Executor。

硬限制：默认 max_pages=20 / max_depth=2 / max_endpoints=200；只 GET/HEAD；
不跟随跨域 302；预算不足即停；断网写 unreachable 不终止整个 recon。
"""
import json
import time
from datetime import datetime
from pathlib import Path

import html_facts
import ledger
import scope_util
import target_paths
from adapters.http_generic import HttpGenericAdapter
from core.contracts import Action, Target
from core.executor import Executor
from core.policy import Policy

from . import coverage as cov_mod
from . import extract as extract_mod
from . import ingest as ingest_mod
from . import parser as parser_mod
from . import queue as queue_mod
from .model import ReconGraph, split_url

DEFAULT_MAX_PAGES = 20
DEFAULT_MAX_DEPTH = 2
DEFAULT_MAX_ENDPOINTS = 200


def _min_gap(scope):
    rate = scope.get("rate_limit") or {}
    return float(rate.get("min_interval_seconds") or scope.get("min_gap") or 0)


def _last_http_ts(target):
    p = target_paths.trace_path(target)
    if not p.exists():
        return None
    last = None
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            import json
            rec = json.loads(line)
            if (rec.get("action") or {}).get("kind") in ("http", "http_session"):
                last = rec.get("ts")
        except Exception:
            continue
    return last


def _wait_gap(target, scope):
    gap = _min_gap(scope)
    if gap <= 0:
        return
    last = _last_http_ts(target)
    if not last:
        return
    try:
        delta = (datetime.now() - datetime.fromisoformat(last)).total_seconds()
    except Exception:
        return
    if delta < gap:
        time.sleep(gap - delta)


def crawl(target, max_pages=DEFAULT_MAX_PAGES, max_depth=DEFAULT_MAX_DEPTH,
          max_endpoints=DEFAULT_MAX_ENDPOINTS):
    target = Path(target)
    tf = Target.from_path(target)
    scope = tf.scope or {}
    hosts = set(tf.hosts)

    graph = ReconGraph(target)
    ingest_mod.ingest(target, graph)  # 离线汇聚，0 请求
    queue = queue_mod.build_queue(graph, target, max_depth=max_depth, max_pages=max_pages)
    tested = set(ledger.tested_urls(target))
    queued = {item["url"] for item in queue}
    # v5.3：根路径必须入队。没有链接的登录页也要先抓一次，否则永远是
    # requests:0 / no_gap 秒停。
    roots = []
    for h in sorted(hosts):
        roots.append("%s://%s/" % (scope_util.scheme_for(scope, h), h))
    for url in reversed(roots):
        if url not in tested and url not in queued:
            queue.appendleft({"url": url, "depth": 0, "kind": "page"})
            queued.add(url)
    # v5.3：baseline 已经抓过的页面里发现的 <script src> 也要进队列；
    # 否则根页面测过之后，JS 永远不会被验证。
    try:
        bl = target / "evidence" / "baseline" / "baseline.jsonl"
        if bl.exists():
            for line in bl.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.strip():
                    continue
                rec = json.loads(line)
                rel = rec.get("body_path") or ""
                if not rel or not (target / rel).exists():
                    continue
                body = (target / rel).read_text(encoding="utf-8", errors="ignore")
                for script in html_facts.extract(body, rec.get("url") or "").get("script_details") or []:
                    u = script.get("url") or ""
                    if not u or u in tested or u in queued:
                        continue
                    parts = split_url(u)
                    if not parts or parts[1] not in hosts:
                        continue
                    queue.append({"url": u, "depth": 1, "kind": "script"})
                    queued.add(u)
    except Exception:
        pass
    requests = 0
    pages = 0
    stopped = ""
    login_surfaces = 0
    js_endpoints = 0
    counter = {"n": 0}

    def enqueue_factory(depth):
        def enqueue(url, kind):
            parts = split_url(url)
            if not parts or parts[1] not in hosts:
                graph.add_out_of_scope(url, "recon-crawl")
                return
            if url in tested or url in queued:
                return
            nd = depth + 1
            if nd > max_depth:
                graph.add_gap("depth_limit", "提高 max_depth 需用户确认", ref=url)
                return
            if kind == "page" and len(graph.endpoints) >= max_endpoints:
                graph.add_gap("endpoint_limit", "提高 max_endpoints 需用户确认", ref=url)
                return
            queued.add(url)
            queue.append({"url": url, "depth": nd, "kind": kind})
        return enqueue

    while queue and pages < max_pages:
        item = queue.popleft()
        url = item["url"]
        if url in tested:
            continue
        _wait_gap(target, scope)
        policy = Policy(tf, allow_write=False)
        action = Action(id="recon-crawl-%d" % counter["n"], kind="http",
                        params={"url": url, "method": "GET", "test_class": "recon"},
                        budget=1, description="recon 只读抓取")
        decision = policy.check(action)
        if not decision.allowed:
            code = decision.code
            if code == "RATE":
                time.sleep(max(0.1, _min_gap(scope)))
                policy = Policy(tf, allow_write=False)
                decision = policy.check(action)
            if not decision.allowed:
                stopped = decision.code.lower()
                reason = {"BUDGET": "budget_exhausted", "RATE": "rate_limited",
                          "KILL_SWITCH": "kill_switch"}.get(decision.code, "policy_denied")
                graph.add_gap(reason, decision.hint or decision.reason, ref=url)
                queue.appendleft(item)
                break
        counter["n"] += 1
        ex = Executor([HttpGenericAdapter()], policy=policy)
        obs = ex.execute(action, tf)
        tested.add(url)
        if obs.status is None:
            # 断网/连接失败：写事实，不终止
            graph.add_endpoint(url, "GET", status=None, source="recon-crawl",
                               evidence=["action-trace.jsonl"], tags=["unreachable"])
            graph.add_gap("unreachable", "确认服务可达后再试；不自动换 IP/UA",
                          evidence="action-trace.jsonl", ref=url)
            continue
        requests += 1
        pages += 1
        for blocked in (obs.meta or {}).get("redirect_blocked") or []:
            graph.add_out_of_scope(blocked, "recon-crawl", reason="redirect_out_of_scope")
        if obs.status == 404:
            from .model import endpoint_id
            graph.remove_endpoint(endpoint_id(url, "GET"))
            continue
        ct = ""
        for k, v in (obs.headers or {}).items():
            if k.lower() == "content-type":
                ct = v
        parser_mod.ingest_facts(
            graph, url, "GET", obs.status, ct, obs.body or "", obs.headers or {},
            "recon-crawl", obs.evidence, hosts, enqueue=enqueue_factory(item["depth"]))
        # v5.3：把页面事实落盘，gap_engine / 上层调用方直接用，不再重复解析
        body = obs.body or ""
        if not ct or "html" in ct.lower() or body.lstrip().startswith("<"):
            try:
                facts = extract_mod.facts_for(target, url, body, obs.status, ct,
                                              "recon-crawl", obs.evidence)
                if facts.get("forms"):
                    for form in facts["forms"]:
                        types = form.get("field_types") or {}
                        if any(str(t).lower() == "password" for t in types.values()):
                            login_surfaces += 1
                            graph.add_gap("login-surface-unprobed",
                                          "登录表单已识别；基线探测（GET/OPTIONS/错误差分），可按授权扩参数/凭证/写面"
                                          "应继续，写操作需审批卡片",
                                          evidence=obs.evidence, ref=url)
            except Exception:
                pass
        if body and (url.endswith(".js") or "javascript" in ct.lower()):
            js_endpoints += 1
        if pages % 5 == 0:
            graph.save(cov_mod.compute(target, graph))

    if queue and not stopped:
        stopped = "page_limit"
    for item in queue:
        reason = {"budget_exhausted": "budget_exhausted", "page_limit": "page_limit"}.get(
            stopped, stopped or "page_limit")
        graph.add_gap(reason if reason in ("budget_exhausted", "page_limit", "rate_limited",
                                           "kill_switch", "policy_denied")
                      else "page_limit",
                      "带授权来源延预算 / 提高 max_pages 后继续", ref=item["url"])
    coverage = cov_mod.compute(target, graph)
    graph.save(coverage)
    # 登录面计数按「已知」算：baseline 已抓到表单时也算，不能因为没重复抓就报 0
    try:
        known_forms = len(extract_mod.login_surface(target).get("forms") or [])
        login_surfaces = max(login_surfaces, known_forms)
    except Exception:
        pass
    return {"ok": True, "requests": requests, "pages_fetched": pages,
            "endpoints_total": len(graph.endpoints),
            "params_total": len(graph.params),
            "auth_surfaces": len(graph.auth_surfaces),
            "login_surfaces": login_surfaces,
            "js_endpoints": js_endpoints,
            "out_of_scope_refs": len(graph.out_of_scope_refs),
            "gaps": len(coverage["gaps"]), "stopped_reason": stopped,
            "network_requests": requests}