# -*- coding: utf-8 -*-
"""oracles.idor —— 双授权角色 / 双对象 ID 的响应差异判定。

角色与对象 ID 必须由用户提供（extras 或 target/idor-roles.json），不枚举、不遍历。
缺角色/对象 → not_applicable（缺什么 + 怎么配），不放探针。

v8.4.1 R4（OR-1/OR-3/OR-8）：
  - 统一读取 target/idor-roles.json（兼容旧格式 {"roles":{...},"object_a","object_b"}
    与平铺 {"role_a":{...},"role_b":{...},"object_a","object_b"}）；
  - privateish 关键词补中文（私有/邮箱/手机号/账号/姓名/余额/订单/身份证 等）；
  - requirements() 显式前置，runner/hypothesis 对齐 not_applicable。
格式化模板生成：oracles.py idor-template --target <T> --write
"""
from pathlib import Path

from .base import Oracle, evidence_of, http_action, requirement_failed, url_with_param
from .registry import register
from .types import finding, not_applicable, verdict

PRIVATEISH_WORDS = (
    # 英文
    "owner", "private", "email", "token", "account", "user_id", "role",
    "phone", "mobile", "address", "balance", "order", "id_card", "realname",
    # 中文
    "私有", "私密", "个人", "邮箱", "手机号", "电话", "账号", "账户",
    "余额", "订单", "身份证", "姓名", "住址", "地址", "角色", "权限",
)


def _read_json(path, default=None):
    try:
        import json
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _target_root(target):
    """Target 对象取 .root；Path/str 直接用（Windows 下 Path.root 是 '\\'，不能用 getattr）。"""
    if target is None:
        return None
    if not isinstance(target, (str, Path)):
        root = getattr(target, "root", None)
        if root is not None:
            return Path(root)
    return Path(target)


def resolve_inputs(ctx):
    """合并 extras 与 target/idor-roles.json，返回 (roles, object_a, object_b)。"""
    ctx = ctx or {}
    file_data = {}
    target = ctx.get("target")
    if target:
        try:
            troot = _target_root(target)
            file_data = _read_json(troot / "idor-roles.json", {}) or {}
        except Exception:
            file_data = {}
    merged = dict(file_data if isinstance(file_data, dict) else {})
    extras = ctx.get("extras") or {}
    if isinstance(extras, dict):
        merged.update(extras)
    roles = merged.get("roles")
    if not isinstance(roles, dict) or not roles:
        roles = {"role_a": merged.get("role_a"), "role_b": merged.get("role_b")}
    else:
        roles = dict(roles)
    for rk in ("role_a", "role_b"):
        if not roles.get(rk) and isinstance(merged.get(rk), dict):
            roles[rk] = merged.get(rk)
    role_a = roles.get("role_a") if isinstance(roles.get("role_a"), dict) else {}
    role_b = roles.get("role_b") if isinstance(roles.get("role_b"), dict) else {}
    obj_a = (merged.get("object_a") or role_a.get("object_id")
             or (role_a.get("object_ids") or [None])[0])
    obj_b = (merged.get("object_b") or role_b.get("object_id")
             or (role_b.get("object_ids") or [None])[0])
    return roles, obj_a, obj_b


def _headers_ok(role):
    return (isinstance(role, dict) and isinstance(role.get("headers"), dict)
            and bool(role.get("headers")))


def example_roles():
    return {
        "schema": "idor-roles/v1",
        "roles": {
            "role_a": {"headers": {"Cookie": "<role-a-session>"}},
            "role_b": {"headers": {"Cookie": "<role-b-session>"}},
        },
        "object_a": "<role-a-own-object-id>",
        "object_b": "<role-b-own-object-id>",
    }


@register
class IdorOracle(Oracle):
    test_class = "idor"

    def applicable(self, endpoint, param, catalog):
        return (endpoint.get("method", "GET") in ("GET", "HEAD")
                and param.get("location") in ("query", "path", "body"))

    def requirements(self, ctx):
        roles, obj_a, obj_b = resolve_inputs(ctx)
        missing = []
        if not _headers_ok(roles.get("role_a")):
            missing.append("idor.role_a.headers")
        if not _headers_ok(roles.get("role_b")):
            missing.append("idor.role_b.headers")
        if not obj_a:
            missing.append("idor.object_a")
        if not obj_b:
            missing.append("idor.object_b")
        if missing:
            return requirement_failed(
                missing, example_roles(),
                "按 docs/R4-CONFIG.md 准备 target/idor-roles.json（双账号 headers + "
                "两个对象 ID），可先运行 `oracles.py idor-template --target <T> --write` "
                "生成模板再填真实值；缺材料时不发探针")
        return {"ok": True, "missing": [], "config": {}, "fix": ""}

    def prepare(self, ctx):
        req = self.requirements(ctx)
        if not req.get("ok"):
            ctx["not_applicable"] = req
            return []
        roles, obj_a, obj_b = resolve_inputs(ctx)
        ep, p = ctx["endpoint"], ctx["param"]
        ha = (roles["role_a"] or {}).get("headers") or {}
        hb = (roles["role_b"] or {}).get("headers") or {}
        return [
            http_action(ctx, url_with_param(ep, p["name"], obj_a), "own-a", headers=ha),
            http_action(ctx, url_with_param(ep, p["name"], obj_b), "ref-b", headers=hb),
            http_action(ctx, url_with_param(ep, p["name"], obj_b), "cross-a-b", headers=ha),
        ]

    def judge(self, ctx, observations):
        ev = evidence_of(observations)
        req = self.requirements(ctx)
        if not req.get("ok"):
            return not_applicable(req.get("reason") or "缺两个授权角色或对象 ID",
                                  missing=req.get("missing") or [],
                                  config=req.get("config") or {},
                                  fix=req.get("fix") or "")
        roles, obj_a, obj_b = resolve_inputs(ctx)
        if len(observations) < 3:
            return verdict("open_proof_gap", "观察不足", evidence=ev, next_="补齐三组观察")
        own, ref, cross = observations[0], observations[1], observations[2]
        if cross.status in (401, 403):
            return verdict("ruled_out", "跨角色访问被拒（401/403），访问控制生效",
                           evidence=ev, next_="记录排除")
        # 只认“对象私有数据”的响应；公开列表/搜索结果换 ID 也会变化，
        # 不能算越权（否则 /search、/greet 这类公开面全是假阳）。
        blob = ((cross.body or "") + " " + (ref.body or "")).lower()
        privateish = any(k in blob for k in PRIVATEISH_WORDS)
        if (cross.status == 200 and ref.status == 200
                and (cross.body or "") == (ref.body or "")
                and (cross.body or "") != (own.body or "")
                and privateish):
            method = str(ctx["endpoint"].get("method") or "GET").upper()
            f = finding(
                "F-idor-%s-%s" % (ctx["endpoint"]["id"][:8], ctx["param"]["id"][:8]),
                "IDOR：跨角色读取他人对象", "idor",
                ctx["endpoint"]["asset_id"], ctx["endpoint"]["id"], ctx["param"]["id"],
                "high", "CWE-639", ev,
                "role_a 访问 object_b 返回与 role_b 授权响应一致的私有内容（区别于自身对象）",
                "对象级权限校验（owner/ACL）；不可猜测 ID；服务端鉴权")
            f["segments"] = {
                "sink": "role_a 收到 object_b 的私有响应内容",
                "entry": "%s %s?%s=%s" % (method, ctx["endpoint"]["path"],
                                         ctx["param"]["name"], obj_b),
                "controllability": "换对象 ID 即可跨角色读取，响应与授权参考一致",
            }
            return verdict("confirmed", "跨角色响应与授权参考一致且区别于自身对象",
                           confidence=0.8, evidence=ev, finding=f)
        return verdict("open_proof_gap", "跨角色响应差异不足以证明越权",
                       evidence=ev, next_="人工复核响应内容归属；不自动定 confirmed")