# -*- coding: utf-8 -*-
"""recon.params —— 参数提取：query / form / JSON body / path。

reflected 只做字面匹配，不下 XSS 结论；文件输入标 GATE-2；不存 Cookie 值。
"""
import json
import re
from urllib.parse import parse_qs, parse_qsl, urlsplit

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                      r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _type_of(value):
    s = str(value)
    if s.lstrip("-").isdigit():
        return "integer"
    if _UUID_RE.match(s):
        return "uuid"
    if s.lower() in ("true", "false"):
        return "boolean"
    return "string"


def from_url(graph, eid, url, source, evidence, body=None):
    try:
        query = urlsplit(url).query
    except Exception:
        return
    for name, vals in parse_qs(query, keep_blank_values=True).items():
        val = vals[0] if vals else ""
        reflected = bool(body and val and val in body)
        graph.add_param(eid, name, "query", type_=_type_of(val),
                        reflected=reflected, source=source, evidence=[evidence])


def from_form(graph, eid, form, source, evidence):
    method = str(form.get("method") or "get").lower()
    location = "query" if method == "get" else "body"
    types = form.get("input_types") or form.get("field_types") or {}
    required = set(form.get("required_fields") or [])
    for name in form.get("fields") or []:
        t = types.get(name, "string")
        tags = ["GATE-2"] if t == "file" else []
        graph.add_param(eid, name, location, type_=t,
                        required=name in required, source=source,
                        evidence=[evidence], tags=tags,
                        body_format=("form" if location == "body" else ""),
                        content_type=("application/x-www-form-urlencoded"
                                      if location == "body" else ""))


def from_json_body(graph, eid, obj, source, evidence, location="body",
                   body_template="", content_type="", body_format="json"):
    """请求 JSON body 的顶层键入图。

    v8.3.1：旧默认 location="json" 与候选层/判据层的 query/path/body 三分类
    不兼容，导致 JSON 请求体永远进不了候选。现在默认 body，并保留
    content_type/body_template，供 sqli/xss/ssrf 按原编码重放。
    """
    if not isinstance(obj, dict):
        return
    for name, value in obj.items():
        if isinstance(value, dict):
            t = "object"
        elif isinstance(value, list):
            t = "array"
        elif isinstance(value, bool):
            t = "boolean"
        elif isinstance(value, (int, float)):
            t = "integer" if isinstance(value, int) else "number"
        else:
            t = "string"
        graph.add_param(eid, str(name), location, type_=t,
                        source=source, evidence=[evidence],
                        body_format=body_format,
                        body_template=body_template,
                        content_type=content_type or "application/json")


def from_request_body(graph, eid, body, content_type, source, evidence):
    """从真实请求体抽 body 参数；JSON 与 form-urlencoded 都支持。

    证据里的值可能已脱敏，但键名与编码仍保留；body_template 用脱敏后的
    骨架，oracle 只替换目标键，不会把凭据写回请求。
    """
    raw = body.decode("utf-8", "ignore") if isinstance(body, (bytes, bytearray)) else str(body or "")
    if not raw.strip():
        return 0
    ct = str(content_type or "").lower()
    before = len(graph.params)
    if "json" in ct or raw.lstrip().startswith(("{", "[")):
        try:
            obj = json.loads(raw)
        except Exception:
            obj = None
        if isinstance(obj, dict):
            from_json_body(graph, eid, obj, source, evidence,
                           body_template=raw, content_type=ct or "application/json")
    elif "x-www-form-urlencoded" in ct or ("=" in raw and "&" in raw):
        for name, value in parse_qsl(raw, keep_blank_values=True):
            graph.add_param(eid, name, "body", type_=_type_of(value),
                            source=source, evidence=[evidence],
                            body_format="form",
                            body_template=raw,
                            content_type=ct or "application/x-www-form-urlencoded")
    return len(graph.params) - before


def from_path(graph, eid, path, source, evidence):
    for i, seg in enumerate([s for s in str(path).split("/") if s]):
        if seg.lstrip("-").isdigit():
            graph.add_param(eid, "segment_%d" % i, "path", type_="integer",
                            source=source, evidence=[evidence])
        elif _UUID_RE.match(seg):
            graph.add_param(eid, "segment_%d" % i, "path", type_="uuid",
                            source=source, evidence=[evidence])