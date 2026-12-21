# -*- coding: utf-8 -*-
"""recon.parser —— 响应事实入图：HTML 用 html_facts，脚本入队列。

只读解析；范围外引用只记录，不生成 endpoint、不入队、不发包。
JSON 响应体不再当请求参数入图：响应键名不是可控入参，误标会让候选层
把只读字段当攻击面。请求体参数由 ingest 从 evidence/action 解析。
"""
import html_facts

from . import auth as auth_mod
from . import js as js_mod
from . import params as params_mod
from .model import split_url


def _in_scope(url, scope_hosts):
    parts = split_url(url)
    return bool(parts and parts[1] in scope_hosts)


def ingest_facts(graph, url, method, status, content_type, body, headers,
                 source, evidence, scope_hosts, enqueue=None):
    """把一个响应的事实写进图；enqueue(url, kind) 由 crawl 提供（可选）。"""
    eid = graph.add_endpoint(url, method, status=status, content_type=content_type,
                             source=source, evidence=[evidence])
    if eid is None:
        return None
    asset_id = graph.endpoints[eid]["asset_id"]
    ct = str(content_type or "").lower()
    body = body or ""

    params_mod.from_url(graph, eid, url, source, evidence, body=body)
    params_mod.from_path(graph, eid, split_url(url)[2], source, evidence)
    auth_mod.from_response(graph, eid, asset_id, status, headers, source, evidence)

    if "html" in ct or (body.lstrip().startswith("<") and "json" not in ct):
        facts = html_facts.extract(body, url)
        for link in facts["link_details"]:
            u = link["url"]
            if _in_scope(u, scope_hosts):
                graph.add_endpoint(u, "GET", source=source, evidence=[evidence],
                                   tags=["discovered"])
                if enqueue:
                    enqueue(u, "page")
            else:
                graph.add_out_of_scope(u, source)
        for form in facts["forms"]:
            action = form.get("action") or url
            if _in_scope(action, scope_hosts):
                f_eid = graph.add_endpoint(action, str(form.get("method") or "get").upper(),
                                           source=source, evidence=[evidence],
                                           tags=["form"])
                params_mod.from_form(graph, f_eid, form, source, evidence)
                auth_mod.from_form(graph, f_eid, graph.endpoints[f_eid]["asset_id"],
                                   form, source, evidence)
            else:
                graph.add_out_of_scope(action, source)
        for script in facts["script_details"]:
            u = script["url"]
            if _in_scope(u, scope_hosts):
                if enqueue:
                    enqueue(u, "script")
            else:
                graph.add_out_of_scope(u, source)
    elif "javascript" in ct or url.endswith(".js"):
        out = js_mod.extract(body, url, scope_hosts)
        for ref in out["out_of_scope"]:
            graph.add_out_of_scope(ref["ref"], source)
        for cand in js_mod.candidates_from_items(out["items"], url, scope_hosts):
            graph.add_endpoint(cand["url"], "GET", source=source,
                               evidence=[evidence], tags=["js-candidate"])
            if enqueue:
                enqueue(cand["url"], "page")
    return eid