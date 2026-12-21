# -*- coding: utf-8 -*-
"""oracles.sqli —— SQLi benign canary 差异判定。

confirmed 条件：错误签名 / 布尔差异 / 时间差异 三类中至少两类可复现，
且 baseline 稳定。本实现做 错误签名 + 布尔差异 两类（时间类默认不做，
避免对目标造成负载）；单参数 canary，不提取数据。
"""
import re

from .base import (Oracle, bodies, body_with_param, evidence_of, http_action,
                   param_value, requirement_failed, url_with_param)
from .registry import register
from .types import finding, not_applicable, verdict

ERROR_SIGNATURES = (
    "sql syntax", "sqlite_error", "unrecognized token", "mysql", "mariadb",
    "postgresql", "pg_query", "ora-", "sqlstate", "odbc", "jdbc",
    "unclosed quotation", "quoted string not properly terminated",
    "database error",
)
_ARITH_RE = re.compile(r"^-?\d+(?:\s*[-+]\s*\d+)*$")


def _signatures(body):
    low = (body or "").lower()
    return {s for s in ERROR_SIGNATURES if s in low}


def _is_post(param):
    return str(param.get("location") or "") == "body"


def _content_type(param):
    """归一成 json/form；旧版返回 application/json，和 "json" 比较永假。"""
    ct = str(param.get("content_type") or "").lower()
    fmt = str(param.get("body_format") or "").lower()
    if "json" in ct or fmt == "json":
        return "json"
    if "form" in ct or "urlencoded" in ct or fmt == "form":
        return "form"
    return ""


def _body_with_param(param, value):
    """兼容旧调用点；编码逻辑统一在 oracles.base.body_with_param。"""
    return body_with_param(param, value)


def _arith_value(expr):
    """只解析 数字 +/- 数字 的良性算术 canary；不做 eval。"""
    if not _ARITH_RE.match(expr or ""):
        return None
    tokens = re.findall(r"[-+]?\d+", expr.replace(" ", ""))
    try:
        return sum(int(t) for t in tokens)
    except Exception:
        return None


@register
class SqliOracle(Oracle):
    test_class = "sqli"

    def applicable(self, endpoint, param, catalog):
        # v8.1.1 P4：POST JSON 是最值得测的一类，旧版只放 GET/HEAD，等于漏掉主力面。
        method = str(endpoint.get("method", "GET")).upper()
        if method not in ("GET", "HEAD", "POST", "PUT", "PATCH"):
            return False
        if param.get("location") not in ("query", "body", "path"):
            return False
        if str(param.get("location")) == "body":
            return _content_type(param) in ("json", "form")
        return True

    def requirements(self, ctx):
        """v8.4.1 R4（OR-2）：body 参数必须有可解析的 body_template。

        旧版模板缺失时 body_with_param 回退成 ``name=value`` 或 ``{}``，
        会发出与真实请求结构不一致的残缺 body，400 后被误判成 ruled_out。
        缺模板就返回 not_applicable，并说明怎么补。
        """
        p = (ctx or {}).get("param") or {}
        if str(p.get("location") or "") != "body":
            return {"ok": True, "missing": [], "config": {}, "fix": ""}
        raw = str(p.get("body_template") or p.get("body") or "").strip()
        fmt = _content_type(p)
        if not raw or fmt not in ("json", "form"):
            return requirement_failed(
                ["param.body_template"],
                {"body_template": "{\"%s\":\"1\"}" % (p.get("name") or "field"),
                 "body_format": "json|form",
                 "content_type": "application/json|application/x-www-form-urlencoded"},
                "重新 recon ingest 提取真实请求体（或人工补齐 param.body_template/"
                "body_format/content_type）；禁止用空模板发残缺 body")
        if fmt == "json":
            import json as _json
            try:
                obj = _json.loads(raw)
            except Exception:
                obj = None
            if not isinstance(obj, dict) or p.get("name") not in obj:
                return requirement_failed(
                    ["param.body_template"],
                    {"body_template": "{\"%s\":\"1\"}" % (p.get("name") or "field"),
                     "body_format": "json"},
                    "body_template 不是合法 JSON 对象或缺少参数 %s；重新 ingest "
                    "真实请求体，不要用残缺模板发探针" % p.get("name"))
        else:
            from urllib.parse import parse_qs
            form = parse_qs(raw, keep_blank_values=True)
            if p.get("name") not in form:
                return requirement_failed(
                    ["param.body_template"],
                    {"body_template": "%s=1" % (p.get("name") or "field"),
                     "body_format": "form"},
                    "body_template 缺少表单字段 %s；重新 ingest 真实请求体后再测"
                    % p.get("name"))
        return {"ok": True, "missing": [], "config": {}, "fix": ""}

    def prepare(self, ctx):
        req = self.requirements(ctx)
        if not req.get("ok"):
            ctx["not_applicable"] = req
            return []
        ep, p = ctx["endpoint"], ctx["param"]
        value = param_value(ep, p)
        if value == "":
            value = "1"
        post = _is_post(p)
        ctype = ("application/json" if _content_type(p) == "json"
                 else "application/x-www-form-urlencoded")

        def act(val, suffix, method="GET"):
            if post:
                return http_action(ctx, ep["url"], suffix, method=str(ep.get("method") or "POST"),
                                   body=_body_with_param(p, val),
                                   headers={"Content-Type": ctype})
            return http_action(ctx, url_with_param(ep, p["name"], val), suffix,
                               method=method)

        actions = [
            act(value, "baseline-1", method="GET" if not post else ""),
            act(value, "baseline-2", method="GET" if not post else ""),
        ]
        # 判别力探针：参数对输出毫无影响时，后面所有布尔/错误差异都无意义。
        noise = "zzq9x7"
        if str(value).lstrip("-").isdigit():
            noise = str(int(value) + 900001)
        actions.append(act(noise, "noise-1", method="GET" if not post else ""))
        # 错误签名 canary：原值 + 单引号（惰性探测，不拖数据）
        actions += [act(value + "'", "error-1", method="GET" if not post else ""),
                    act(value + "'", "error-2", method="GET" if not post else "")]
        # 布尔差异 canary：良性算术等价 / 不等价（仅当原值是整数）
        if str(value).lstrip("-").isdigit():
            v = int(value)
            actions.append(act("%d-1" % (v + 1), "bool-eq", method="GET" if not post else ""))
            actions.append(act("%d-2" % (v + 1), "bool-ne", method="GET" if not post else ""))
        return actions

    def judge(self, ctx, observations):
        if ctx.get("not_applicable"):
            req = ctx["not_applicable"]
            return not_applicable(req.get("reason") or "body_template 缺失",
                                  missing=req.get("missing") or [],
                                  config=req.get("config") or {},
                                  fix=req.get("fix") or "")
        ev = evidence_of(observations)
        bs = bodies(observations)
        if len(bs) < 5:
            return verdict("open_proof_gap", "观察不足（需要 baseline×2 + noise + error×2）",
                           evidence=ev, next_="补齐 baseline 与 canary 观察")
        # baseline 稳定性
        if bs[0] != bs[1]:
            return verdict("open_proof_gap", "baseline 不稳定（两次响应不一致），不能归因",
                           evidence=ev, next_="稳定会话/缓存后重试；不自动下结论")
        # v8.1.1 P4：空 baseline 不能做布尔对照。实测 keyword 参数两次都返回 0 行，
        # 字节相同被当成"稳定"，于是把"参数无感"写成"无注入"（假阴性）。
        if len(bs[0].strip()) < 8:
            return verdict("open_proof_gap",
                           "baseline 响应为空/过短（%d 字节），布尔对照无意义" % len(bs[0]),
                           evidence=ev, next_="换有输出差异的参数/端点，或改用错误签名类证据")
        # v8.1.1 P4：判别力前提。noise 与 baseline 完全一致 = 参数对输出无影响，
        # 此时 error/bool 的任何"无差异"都不能推出 ruled_out。
        if bs[2] == bs[0]:
            return verdict("open_proof_gap",
                           "参数对输出无判别力（noise 与 baseline 响应一致），布尔对照无意义",
                           evidence=ev, next_="换有输出差异的参数/端点，或改用错误签名类证据")
        base_sigs = _signatures(bs[0])
        err_sigs = [_signatures(b) for b in bs[3:5]]
        error_repro = (bool(err_sigs[0]) and err_sigs[0] == err_sigs[1]
                       and not (err_sigs[0] & base_sigs))
        bool_repro = False
        if len(bs) >= 7:
            bool_repro = (bs[5] == bs[0]) and (bs[6] != bs[0])
        cats = sum([error_repro, bool_repro])
        if cats >= 2:
            f = finding(
                "F-sqli-%s-%s" % (ctx["endpoint"]["id"][:8], ctx["param"]["id"][:8]),
                "SQL 注入差异可复现（错误签名+布尔）", "sqli",
                ctx["endpoint"]["asset_id"], ctx["endpoint"]["id"], ctx["param"]["id"],
                "high", "CWE-89", ev,
                "GET %s 参数 %s：单引号 canary 触发稳定错误签名；算术等价/不等价 canary 产生可复现布尔差异"
                % (ctx["endpoint"]["path"], ctx["param"]["name"]),
                "参数化查询/预编译；最小权限数据库账号；关闭详细错误回显")
            f["segments"] = {
                "sink": "响应中出现稳定数据库错误签名与可复现布尔差异",
                "entry": "GET %s?%s=" % (ctx["endpoint"]["path"], ctx["param"]["name"]),
                "controllability": "单参数 canary 两类差异均可复现，baseline 稳定",
            }
            return verdict("confirmed", "错误签名与布尔差异两类均可复现，baseline 稳定",
                           confidence=0.8, evidence=ev, finding=f)
        if cats == 1:
            which = "错误签名" if error_repro else "布尔差异"
            return verdict("open_proof_gap", "仅 %s 一类可复现，缺第二类证据" % which,
                           evidence=ev, next_="补另一类 canary 或人工复核；不单独定 confirmed")
        out = verdict("ruled_out",
                      "无错误签名差异、无布尔差异；baseline 稳定且参数有判别力",
                      evidence=ev, next_="记录排除，保留证据")
        # v8.1.1 P4：排除结论必须自证"参数确实影响输出"，供 audit 复核。
        out["discriminative"] = True
        return out