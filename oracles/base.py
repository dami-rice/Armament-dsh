# -*- coding: utf-8 -*-
"""oracles.base —— Oracle 接口与共用工具。

prepare 只生成动作，不发包；judge 只依据真实 observations 判三态。
"""
from urllib.parse import parse_qs, urlsplit, urlencode, urlunsplit

from core.contracts import Action


class Oracle:
    test_class = ""

    def applicable(self, endpoint, param, catalog):
        raise NotImplementedError("oracle 必须实现 applicable")

    def requirements(self, ctx):
        """v8.4.1 R4（OR-1/PL-5）：返回前置条件是否满足。

        ok=False 时由 hypothesis/runner 生成 not_applicable，并携带：
        missing（缺哪些配置）、config（缺省配置示例）、fix（怎么配）。
        默认无前置条件。
        """
        return {"ok": True, "missing": [], "config": {}, "fix": ""}

    def prepare(self, ctx):
        raise NotImplementedError("oracle 必须实现 prepare")

    def judge(self, ctx, observations):
        raise NotImplementedError("oracle 必须实现 judge")


def requirement_failed(missing, config=None, fix="", reason=""):
    """统一构造 requirements() 的失败返回。"""
    msg = reason or ("前置条件未满足：缺 %s" % "、".join(missing or []))
    return {"ok": False, "missing": list(missing or []),
            "config": config or {}, "fix": fix or "", "reason": msg}


def param_value(endpoint, param):
    """从 endpoint.url 的 query 或 body_template 里取参数原值。"""
    try:
        q = parse_qs(urlsplit(endpoint["url"]).query, keep_blank_values=True)
    except Exception:
        q = {}
    vals = q.get(param["name"]) or []
    if vals:
        return vals[0]
    raw = str(param.get("body_template") or "")
    if raw:
        try:
            import json
            obj = json.loads(raw)
            if isinstance(obj, dict) and param["name"] in obj:
                return str(obj.get(param["name"]) or "")
        except Exception:
            pass
        try:
            form = parse_qs(raw, keep_blank_values=True)
            vals = form.get(param["name"]) or []
            if vals:
                return vals[0]
        except Exception:
            pass
    return ""


def body_with_param(param, value):
    """按 JSON/form 原编码替换 body 中的一个参数。

    v8.3.1：form 值必须 urlencode。旧版直接拼 ``name=value``，payload 里的
    ``&``/``=``/空格会把表单截断，服务端看到的不是预期参数值，oracle 会把
    “载荷没送达”误判成 ruled_out。
    """
    import json
    from urllib.parse import parse_qsl, urlencode
    raw = str(param.get("body_template") or param.get("body") or "")
    name = str(param.get("name"))
    ct = str(param.get("content_type") or "").lower()
    fmt = str(param.get("body_format") or "").lower()
    if "json" in ct or fmt == "json":
        try:
            obj = json.loads(raw) if raw.strip() else {}
        except Exception:
            obj = {}
        if not isinstance(obj, dict):
            obj = {}
        obj[name] = value
        return json.dumps(obj, ensure_ascii=False)
    if raw.strip():
        try:
            pairs = [(k, v) for k, v in parse_qsl(raw, keep_blank_values=True)
                     if k != name]
        except Exception:
            pairs = []
    else:
        pairs = []
    pairs.append((name, str(value)))
    return urlencode(pairs)


def action_for_param(ctx, param, value, suffix):
    """query 参数进 URL，body 参数按原 method/Content-Type 进 body。"""
    ep = ctx["endpoint"]
    if str(param.get("location") or "") == "body":
        ct = str(param.get("content_type") or "").lower()
        if not ct:
            ct = ("application/json" if str(param.get("body_format") or "").lower() == "json"
                  else "application/x-www-form-urlencoded")
        method = str(ep.get("method") or "POST").upper()
        return http_action(ctx, ep["url"], suffix, method=method,
                           body=body_with_param(param, value),
                           headers={"Content-Type": ct})
    return http_action(ctx, url_with_param(ep, param["name"], value), suffix)


def url_with_param(endpoint, name, value):
    parts = urlsplit(endpoint["url"])
    q = parse_qs(parts.query, keep_blank_values=True)
    q[name] = [str(value)]
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(q, doseq=True), parts.fragment))


def http_action(ctx, url, suffix, headers=None, method="GET", body=None):
    entry = ctx.get("catalog_entry") or {}
    params = {"url": url, "method": method, "headers": dict(headers or {}),
              "test_class": ctx.get("test_class") or "",
              "test_id": entry.get("id") or ctx.get("test_id") or ""}
    if body is not None:
        params["body"] = body
    return Action(
        id="oracle:%s:%s" % (entry.get("id") or ctx.get("test_id") or "t", suffix),
        kind="http",
        params=params,
        budget=1,
        description="oracle benign canary（只读差异判定）")


def bodies(observations):
    return [(o.body or "") for o in observations]


def evidence_of(observations):
    out = []
    for o in observations:
        if o.evidence:
            out.append(o.evidence)
        for k in ("req", "resp"):
            v = (o.meta or {}).get(k)
            if v:
                out.append(v)
    return sorted(set(out))