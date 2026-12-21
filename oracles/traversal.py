# -*- coding: utf-8 -*-
"""oracles.traversal —— lab 内 harmless marker 文件的路径规范化差异判定。

不读系统文件、不写文件；marker 只在 lab 临时目录内。
非 lab 或无 marker → open_proof_gap。

v8.1.1 P4 两处修正：
  1) baseline 有效性：public.txt 取不到（非 200 / 空 body）时结论无意义 → open_proof_gap。
  2) 被拦 ≠ 不存在：边缘 WAF 的 404/403 不能当"路径被规范化拒绝"而落 ruled_out，
     必须先过 fingerprint.classify，blocked 一律 open_proof_gap。
非 lab 目标可用 scope.traversal_canary {marker, baseline, canary} 显式指定
一个已确认可访问的静态文件片段作对照，不必真读系统文件。
"""
import fingerprint

from .base import Oracle, evidence_of, http_action, requirement_failed, url_with_param
from .registry import register
from .types import finding, not_applicable, verdict


def _canary_cfg(ctx):
    entry = ctx.get("catalog_entry") or {}
    sc = ((ctx.get("scope") or {}).get("traversal_canary") or {})
    marker = sc.get("marker") or (entry.get("canary") or {}).get("marker")
    baseline = sc.get("baseline") or "public.txt"
    canary = sc.get("canary") or ("../" + (sc.get("canary_file") or "marker.txt"))
    return marker, baseline, canary, bool(sc.get("marker"))


def example_config():
    return {"traversal_canary": {
        "marker": "<只应出现在越界目标文件中的独特字符串>",
        "baseline": "public.txt",
        "canary": "../marker.txt",
    }}


def _baselines(target):
    try:
        return fingerprint.load_baselines(target)
    except Exception:
        return None


@register
class TraversalOracle(Oracle):
    test_class = "traversal"

    def applicable(self, endpoint, param, catalog):
        return (endpoint.get("method", "GET") in ("GET", "HEAD")
                and param.get("location") in ("query", "path", "body"))

    def requirements(self, ctx):
        """v8.4.1 R4（OR-1）：非 lab 目标必须显式配 scope.traversal_canary。

        lab 里 catalog 自带 harmless marker；真实目标不猜路径，没配置就
        not_applicable，不生成假候选。
        """
        marker, baseline, canary, from_scope = _canary_cfg(ctx)
        if ctx.get("lab") and marker:
            return {"ok": True, "missing": [], "config": {}, "fix": ""}
        missing = []
        if not (ctx.get("lab") and marker):
            if not from_scope:
                missing.append("scope.traversal_canary.marker")
            if not str(baseline or "").strip():
                missing.append("scope.traversal_canary.baseline")
            if not str(canary or "").strip():
                missing.append("scope.traversal_canary.canary")
        if missing:
            return requirement_failed(
                missing, example_config(),
                "真实目标做遍历测试前，在 scope.json 写 scope.traversal_canary "
                "{marker,baseline,canary}（marker 只放在 docroot 外的受控对照文件里，"
                "路径由授权目标确认）；或在授权 lab 用内置 marker 复现；缺配置不发探针")
        return {"ok": True, "missing": [], "config": {}, "fix": ""}

    def prepare(self, ctx):
        req = self.requirements(ctx)
        if not req.get("ok"):
            ctx["not_applicable"] = req
            return []
        marker, baseline, canary, from_scope = _canary_cfg(ctx)
        ep, p = ctx["endpoint"], ctx["param"]
        return [
            http_action(ctx, url_with_param(ep, p["name"], baseline), "baseline"),
            http_action(ctx, url_with_param(ep, p["name"], canary), "canary"),
        ]

    def judge(self, ctx, observations):
        ev = evidence_of(observations)
        req = self.requirements(ctx)
        if not req.get("ok"):
            return not_applicable(req.get("reason") or "无 traversal_canary 配置",
                                  missing=req.get("missing") or [],
                                  config=req.get("config") or {},
                                  fix=req.get("fix") or "")
        marker, _baseline, _canary, from_scope = _canary_cfg(ctx)
        if len(observations) < 2:
            return verdict("open_proof_gap", "观察不足", evidence=ev, next_="补齐观察")
        base_obs, can_obs = observations[0], observations[1]
        # 修正 1：baseline 本身取不到时，canary 的任何状态都不能当"不存在"的证据。
        if base_obs.status != 200 or not (base_obs.body or "").strip():
            return verdict("open_proof_gap",
                           "baseline 不可达（status=%s，%d 字节），本次穿越测试无效"
                           % (base_obs.status, len(base_obs.body or "")),
                           evidence=ev, next_="换一个确实可访问的对照文件，或先确认该参数可达")
        body = can_obs.body or ""
        if marker in body:
            f = finding(
                "F-traversal-%s-%s" % (ctx["endpoint"]["id"][:8], ctx["param"]["id"][:8]),
                "路径遍历：读取 lab marker 文件", "traversal",
                ctx["endpoint"]["asset_id"], ctx["endpoint"]["id"], ctx["param"]["id"],
                "high", "CWE-22", ev,
                "GET %s 参数 %s=../marker.txt 返回 docroot 之外的 lab marker 内容"
                % (ctx["endpoint"]["path"], ctx["param"]["name"]),
                "路径规范化后校验仍在 docroot 内；拒绝 ../；白名单文件名")
            f["segments"] = {
                "sink": "响应包含 docroot 之外的 marker 文件内容",
                "entry": "GET %s?%s=../marker.txt" % (ctx["endpoint"]["path"], ctx["param"]["name"]),
                "controllability": "路径参数可控，越界读取可复现",
            }
            return verdict("confirmed", "越界读取到 lab marker（规范化未拦截）",
                           confidence=0.8, evidence=ev, finding=f)
        # 修正 2：先判"被拦"，再判"被拒"。WAF 的 404 不等于资源不存在。
        fp = fingerprint.classify(can_obs.status, body, _baselines(ctx.get("target")))
        if fp.get("verdict") == "blocked" or fp.get("wall") == "blocked":
            return verdict("open_proof_gap",
                           "响应为边缘拦截页（blocked，%d 字节，sha %s），未到达应用层"
                           % (fp.get("len") or 0, fp.get("sha") or "?"),
                           evidence=ev, next_="确认是否 WAF 拦截；换路径/编码变体，或登记该拦截页后重测")
        if can_obs.status in (400, 403, 404):
            return verdict("ruled_out", "越界路径被规范化/拒绝（%s），未读到 marker"
                           % can_obs.status, evidence=ev, next_="记录排除")
        return verdict("open_proof_gap", "未读到 marker 但响应非明确拒绝",
                       evidence=ev, next_="人工复核响应；不自动定 confirmed")