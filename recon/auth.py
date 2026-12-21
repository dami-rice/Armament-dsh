# -*- coding: utf-8 -*-
"""recon.auth —— 认证面识别：401/403、登录表单、WWW-Authenticate、Cookie 名。

roles 只是占位：anonymous/user/admin 由用户提供，不猜。
只记 Cookie/Token 的名字，绝不存值。
"""


def cookie_names(headers):
    names = []
    for k, v in (headers or {}).items():
        if k.lower() != "set-cookie":
            continue
        first = str(v).split(";", 1)[0]
        if "=" in first:
            name = first.split("=", 1)[0].strip()
            if name and name != "[redacted]" and name not in names:
                names.append(name)
    return names


def from_response(graph, eid, asset_id, status, headers, source, evidence):
    if status in (401, 403):
        graph.add_auth_surface(asset_id, eid, "http_auth", method="GET",
                               fields=[], roles=[], source=source, evidence=[evidence])
        for k, v in (headers or {}).items():
            if k.lower() == "www-authenticate" and v and v != "[redacted]":
                scheme = str(v).split(" ", 1)[0].strip()
                graph.add_auth_surface(asset_id, eid, "www_authenticate",
                                       method="GET", fields=[scheme], roles=[],
                                       source=source, evidence=[evidence])
    names = cookie_names(headers)
    if names:
        graph.add_auth_surface(asset_id, eid, "cookie", method="GET",
                               fields=names, roles=[], source=source, evidence=[evidence])


def from_form(graph, eid, asset_id, form, source, evidence):
    types = form.get("input_types") or form.get("field_types") or {}
    if not any(t == "password" for t in types.values()):
        return
    graph.add_auth_surface(asset_id, eid, "login_form",
                           method=str(form.get("method") or "get").upper(),
                           fields=list(form.get("fields") or []), roles=[],
                           source=source, evidence=[evidence])