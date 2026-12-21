# -*- coding: utf-8 -*-
"""oracles.ssrf —— 仅 lab 本地 callback listener 的回连判定。

非 lab 目标不发起任何外连验证；callback 只允许 127.0.0.1。

v8.1.1 P4 两处修正：
  1) 删除 "响应里出现 ignored 就判 ruled_out" 的文案判据 —— 服务端改句文案就能骗过，
     且反例已被实测确认。阴性只能来自闭环差分。
  2) 阴性结论改为闭环对：127.0.0.1:<open> 与 127.0.0.1:<closed> 各发，且各重复 2 次；
     只有两发在 status/bytes/sha/耗时档位 全部一致、且重复稳定，才允许
     ruled_out("服务端未解析该参数")。否则 open_proof_gap。
端口取值：scope.ssrf_loopback.open / .closed，缺省 80 / 1。
"""
from . import oast
from .base import Oracle, action_for_param, evidence_of, requirement_failed
from .registry import register
from .types import finding, not_applicable, verdict


def example_config():
    return oast.example_config()

DEFAULT_OPEN_PORT = 80
DEFAULT_CLOSED_PORT = 1


def _ports(ctx):
    cfg = (ctx.get("scope") or {}).get("ssrf_loopback") or {}
    try:
        o = int(cfg.get("open") or DEFAULT_OPEN_PORT)
    except Exception:
        o = DEFAULT_OPEN_PORT
    try:
        c = int(cfg.get("closed") or DEFAULT_CLOSED_PORT)
    except Exception:
        c = DEFAULT_CLOSED_PORT
    if o == c:
        c = 0 if o else 1
    return o, c


def _shape(obs, t_lo, t_hi):
    """把一次观察压成可比形状：status/bytes/sha/耗时档位。

    耗时缺失时不返回 "unknown" 档：那会让 open/closed 两个 unknown 相等，
    把“没测到耗时”误当闭环差分。缺耗时直接返回 None，交给 judge 判 gap。
    """
    body = obs.body or ""
    band = _band(_elapsed(obs), t_lo, t_hi)
    if band == "unknown":
        return None
    return (obs.status, len(body), _hash(body), band)


def _hash(text):
    import hashlib
    return hashlib.sha256((text or "").encode("utf-8", "ignore")).hexdigest()[:16]


def _elapsed(obs):
    meta = obs.meta or {}
    for k in ("elapsed_ms", "duration_ms", "elapsed", "ms"):
        if k in meta:
            return meta.get(k)
    return 0


def _band(ms, lo, hi):
    try:
        v = float(ms or 0)
    except Exception:
        v = 0.0
    if v <= 0:
        return "unknown"
    if v <= lo:
        return "fast"
    if v >= hi:
        return "slow"
    return "mid"


def _get_oast(ctx):
    """取得/创建 OAST 客户端（ctx.oast 优先，其次 scope.oast_provider）。"""
    client = (ctx or {}).get("oast")
    if client:
        return client
    scope = (ctx or {}).get("scope") or {}
    if oast.configured(scope):
        try:
            client = oast.OastClient(ctx.get("target") or ".", oast.provider_config(scope))
        except Exception:
            client = None
        ctx["oast"] = client
        return client
    return None


@register
class SsrfOracle(Oracle):
    test_class = "ssrf"

    def applicable(self, endpoint, param, catalog):
        method = str(endpoint.get("method", "GET")).upper()
        if method not in ("GET", "HEAD", "POST", "PUT", "PATCH"):
            return False
        return param.get("location") in ("query", "body")

    def requirements(self, ctx):
        """v8.4.1 R4（OR-1/OR-4）：lab 用本地 callback；真实目标必须有 OAST。"""
        if ctx.get("lab"):
            return {"ok": True, "missing": [], "config": {}, "fix": ""}
        scope = (ctx or {}).get("scope") or {}
        if oast.configured(scope):
            return {"ok": True, "missing": [], "config": {}, "fix": ""}
        return requirement_failed(
            ["scope.oast_provider"], example_config(),
            "真实目标 SSRF 必须先授权并配置 scope.oast_provider（interactsh 或 "
            "http_log/log_file 交互日志源；见 docs/R4-CONFIG.md）；无 OAST 时不发探针，"
            "写 not_applicable")

    def prepare(self, ctx):
        req = self.requirements(ctx)
        if not req.get("ok"):
            ctx["not_applicable"] = req
            return []
        ep, p = ctx["endpoint"], ctx["param"]
        if not ctx.get("lab"):
            client = _get_oast(ctx)
            if client is None:
                ctx["not_applicable"] = requirement_failed(
                    ["scope.oast_provider"], example_config(), "配置 OAST 后重试")
                return []
            return [action_for_param(ctx, p, client.url(), "oast")]
        if not ctx.get("callback_url"):
            return []
        open_port, closed_port = _ports(ctx)
        out = [action_for_param(ctx, p, ctx["callback_url"], "callback")]
        # 闭环对：开放端口 / 关闭端口，各两发（判稳定性）
        for tag, port in (("open", open_port), ("closed", closed_port)):
            url = "http://127.0.0.1:%d/" % port
            out.append(action_for_param(ctx, p, url, "%s-1" % tag))
            out.append(action_for_param(ctx, p, url, "%s-2" % tag))
        return out

    def judge(self, ctx, observations):
        ev = evidence_of(observations)
        req = self.requirements(ctx)
        if not req.get("ok"):
            return not_applicable(req.get("reason") or "缺 OAST 配置",
                                  missing=req.get("missing") or [],
                                  config=req.get("config") or {},
                                  fix=req.get("fix") or "")
        # 真实目标 OAST 分支：只认 provider/日志里的 token 交互；无交互 = inconclusive
        if not ctx.get("lab"):
            client = _get_oast(ctx)
            hit = ctx.get("oast_hit")
            interactions = ctx.get("oast_interactions")
            if not hit and client is not None and not interactions:
                try:
                    interactions = client.poll()
                except Exception:
                    interactions = []
            if not hit and interactions:
                hit = {"interactions": interactions,
                       "evidence": ctx.get("oast_log") or ""}
            if hit:
                ev2 = sorted(set(ev + ([hit.get("evidence")] if hit.get("evidence") else [])))
                sub = hit.get("subdomain") or (client.subdomain if client else "")
                method = str(ctx["endpoint"].get("method") or "GET").upper()
                loc = str(ctx["param"].get("location") or "query")
                f = finding(
                    "F-ssrf-%s-%s" % (ctx["endpoint"]["id"][:8], ctx["param"]["id"][:8]),
                    "SSRF：服务端回连 OAST 唯一子域", "ssrf",
                    ctx["endpoint"]["asset_id"], ctx["endpoint"]["id"], ctx["param"]["id"],
                    "high", "CWE-918", ev2,
                    "%s %s 参数 %s 指向唯一 OAST 子域 %s，观察到交互日志"
                    % (method, loc, ctx["param"]["name"], sub),
                    "出站白名单/协议限制；禁止内网与元数据地址；DNS 重绑定防护")
                f["segments"] = {
                    "sink": "OAST provider 交互日志出现带 token 的唯一子域请求",
                    "entry": "%s %s %s 参数 %s" % (
                        method, ctx["endpoint"]["path"], loc, ctx["param"]["name"]),
                    "controllability": "参数可控且服务端发起带外请求（唯一子域可核对）",
                }
                return verdict("confirmed", "OAST 观察到服务端回连（唯一子域 token 匹配）",
                               confidence=0.85, evidence=ev2, finding=f)
            out = verdict(
                "open_proof_gap",
                "OAST 未观察到交互：inconclusive（服务端可能未解析/被拦截/出网受限），"
                "不得 ruled_out",
                evidence=ev, next_="确认 oast_provider 配置与交互日志后复核；不自动下阴性结论")
            out["conclusion"] = "inconclusive"
            out["inconclusive"] = True
            return out
        hit = ctx.get("callback_hit")
        if hit:
            ev = sorted(set(ev + [hit.get("evidence", "")]))
            f = finding(
                "F-ssrf-%s-%s" % (ctx["endpoint"]["id"][:8], ctx["param"]["id"][:8]),
                "SSRF：服务端回连本地 callback", "ssrf",
                ctx["endpoint"]["asset_id"], ctx["endpoint"]["id"], ctx["param"]["id"],
                "high", "CWE-918", ev,
                "GET %s 参数 %s 指向 lab callback，观察到服务端回连（token 匹配）"
                % (ctx["endpoint"]["path"], ctx["param"]["name"]),
                "出站白名单/协议限制；禁止内网与元数据地址；DNS 重绑定防护")
            f["segments"] = {
                "sink": "lab callback listener 收到带 token 的回连",
                "entry": "GET %s?%s=" % (ctx["endpoint"]["path"], ctx["param"]["name"]),
                "controllability": "参数可控且服务端发起请求（回连可复现）",
            }
            return verdict("confirmed", "观察到服务端回连本地 callback（token 匹配）",
                           confidence=0.8, evidence=ev, finding=f)
        if len(observations) < 5:
            return verdict("open_proof_gap",
                           "闭环对观察不足（需要 callback + open×2 + closed×2）",
                           evidence=ev, next_="补齐闭环差分观察")
        # 去掉文案判据后，阴性只能由闭环差分给出。
        o1, o2, c1, c2 = observations[1], observations[2], observations[3], observations[4]
        shapes = [_shape(x, 800, 3000) for x in (o1, o2, c1, c2)]
        if any(s is None for s in shapes):
            return verdict("open_proof_gap",
                           "闭环对缺少可比较耗时（elapsed 缺失/为 0），"
                           "status/bytes/sha 相同不足以排除 SSRF",
                           evidence=ev, next_="补 elapsed_ms 后重发 open/closed 两对；"
                                              "不自动 ruled_out")
        if shapes[0] != shapes[1] or shapes[2] != shapes[3]:
            return verdict("open_proof_gap", "闭环对自身不可复现（重复观察不一致），不能下阴性结论",
                           evidence=ev, next_="稳定会话/缓存后重试；不自动 ruled_out")
        if shapes[0] == shapes[2]:
            out = verdict("ruled_out",
                          "开放端口与关闭端口响应完全一致（status/bytes/sha/耗时档位），服务端未解析该参数",
                          evidence=ev, next_="记录排除，保留闭环证据")
            out["differential"] = True
            return out
        return verdict("open_proof_gap",
                       "闭环差分不一致：开放端口与关闭端口响应不同，参数可能被服务端解析（盲 SSRF 不能排除）",
                       evidence=ev, next_="人工复核差异；不自动定 confirmed")