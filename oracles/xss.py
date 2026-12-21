# -*- coding: utf-8 -*-
"""oracles.xss —— 惰性 marker 反射与上下文判定。

不执行脚本、不弹窗、不注入可执行 payload；只用纯字母数字 marker。
反射且上下文可执行（HTML 文本/脚本内）→ confirmed；
属性内需引号逃逸证据 → open_proof_gap；注释/不可执行 → ruled_out；
无反射 → ruled_out。
"""
import hashlib

from .base import Oracle, action_for_param, evidence_of
from .registry import register
from .types import finding, verdict


def marker_for(ctx):
    seed = "%s:%s:%s" % (ctx["endpoint"]["id"], ctx["param"]["id"], ctx.get("test_id"))
    return "xss" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:10]


def reflection_context(body, marker):
    idx = body.find(marker)
    if idx < 0:
        return "none"
    before = body[:idx]
    if before.rfind("<!--") > before.rfind("-->"):
        return "comment"
    if before.lower().rfind("<script") > before.lower().rfind("</script"):
        return "script"
    if before.rfind("<") > before.rfind(">"):
        return "attribute"
    return "html_text"


def _html_like(obs):
    """响应是否可承载 HTML/XSS 上下文。

    v8.3.1：body 参数打通后，JSON API 也会反射 marker。若不看 Content-Type，
    ``{"echo":"<b>marker</b>"}`` 会被 reflection_context 误判成 html_text，
    从而产出 XSS 假阳性。明确的非 HTML Content-Type 直接拒绝；缺失时才
    看正文像不像 HTML。
    """
    headers = obs.headers or {}
    ct = ""
    for k, v in headers.items():
        if str(k).lower() == "content-type":
            ct = str(v).lower()
            break
    if ct:
        return "html" in ct or "xhtml" in ct
    head = (obs.body or "")[:512].lstrip().lower()
    return head.startswith(("<!doctype html", "<html", "<head", "<body", "<div",
                            "<p", "<span", "<script", "<b", "<input"))


@register
class XssOracle(Oracle):
    test_class = "xss"

    def applicable(self, endpoint, param, catalog):
        method = str(endpoint.get("method", "GET")).upper()
        if method not in ("GET", "HEAD", "POST", "PUT", "PATCH"):
            return False
        return param.get("location") in ("query", "body")

    def prepare(self, ctx):
        ep, p = ctx["endpoint"], ctx["param"]
        marker = marker_for(ctx)
        ctx["marker"] = marker
        return [
            action_for_param(ctx, p, marker, "marker"),
            # 惰性 marker 只证明“原样反射”，不证明可执行；再用一个无脚本的
            # 良性标签验证尖括号是否被编码（<b> 不执行 JS）。
            action_for_param(ctx, p, "<b>%s</b>" % marker, "tag"),
        ]

    def judge(self, ctx, observations):
        ev = evidence_of(observations)
        if len(observations) < 2:
            return verdict("open_proof_gap", "观察不足（marker/tag 两段不齐）",
                           evidence=ev, next_="补齐观察")
        marker = ctx.get("marker") or marker_for(ctx)
        body = observations[0].body or ""
        if marker not in body:
            return verdict("ruled_out", "惰性 marker 未原样反射（被过滤/编码/丢弃）",
                           evidence=ev, next_="记录排除")
        if not _html_like(observations[0]):
            return verdict("open_proof_gap",
                           "marker 反射但响应不是 HTML（JSON/纯文本），不构成 XSS 可执行上下文",
                           evidence=ev, next_="换 HTML 响应端点；或人工确认前端是否把该字段写入 DOM")
        tagged = ("<b>%s</b>" % marker) in (observations[1].body or "")
        if not tagged:
            return verdict("open_proof_gap",
                           "marker 原样反射但尖括号被编码/未进入可执行结构；不自动定 confirmed",
                           evidence=ev, next_="人工复核上下文；需要可执行证据")
        context = reflection_context(body, marker)
        if context in ("html_text", "script"):
            method = str(ctx["endpoint"].get("method") or "GET").upper()
            location = str(ctx["param"].get("location") or "query")
            f = finding(
                "F-xss-%s-%s" % (ctx["endpoint"]["id"][:8], ctx["param"]["id"][:8]),
                "反射型 XSS：marker 原样进入可执行上下文", "xss",
                ctx["endpoint"]["asset_id"], ctx["endpoint"]["id"], ctx["param"]["id"],
                "medium", "CWE-79", ev,
                "%s %s 参数 %s（%s）：惰性 marker 原样反射于 %s 上下文（未编码）"
                % (method, ctx["endpoint"]["path"], ctx["param"]["name"], location, context),
                "按上下文做输出编码（HTML/属性/JS）；CSP；输入校验")
            f["segments"] = {
                "sink": "响应 %s 上下文原样包含 marker" % context,
                "entry": "%s %s（%s 位置）" % (method, ctx["endpoint"]["path"], location),
                "controllability": "marker 原样反射、未编码，上下文可执行",
            }
            return verdict("confirmed", "marker 原样反射于可执行上下文 %s" % context,
                           confidence=0.7, evidence=ev, finding=f)
        if context == "attribute":
            return verdict("open_proof_gap", "marker 反射在属性内，需引号逃逸证据才能定 confirmed",
                           evidence=ev, next_="人工复核属性边界；惰性 marker 不足以证明可执行")
        return verdict("ruled_out", "marker 反射在不可执行上下文（%s）" % context,
                       evidence=ev, next_="记录排除")