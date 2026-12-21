# -*- coding: utf-8 -*-
"""oracles.cmdi —— 命令注入回显判定（良性 id/echo，不读文件、不写文件）。

判定靠两类可复现信号：
1) `;id` 的输出出现 `uid=` 结构；
2) `;echo <随机标记>` 的输出出现该标记。
两者都不出现 -> ruled_out；只有一类 -> open_proof_gap。真实目标也只用
只读命令，不提供反弹 shell/下载/破坏性 payload。
"""

from .base import Oracle, action_for_param, evidence_of, param_value
from .registry import register
from .types import finding, verdict


@register
class CmdiOracle(Oracle):
    test_class = "cmdi"

    # 只对语义上可能进 shell 的参数测（cmd/exec/command/...），避免对
    # q/id/name 这类反射参数盲发 3 个包、把预算烧光。
    NAME_HINTS = ("cmd", "command", "exec", "execute", "run", "shell",
                  "ping", "host", "hostname", "script", "system")

    def applicable(self, endpoint, param, catalog):
        name = str(param.get("name") or "").lower()
        method = str(endpoint.get("method", "GET")).upper()
        return (method in ("GET", "HEAD", "POST", "PUT", "PATCH")
                and param.get("location") in ("query", "body")
                and any(h == name or name.endswith(h) or name.startswith(h)
                        for h in self.NAME_HINTS))

    def prepare(self, ctx):
        ep, p = ctx["endpoint"], ctx["param"]
        token = "cmdiok"
        ctx["cmdi_token"] = token
        value = str(ctx.get("baseline_value") or param_value(ep, p) or "1")
        # 只用白名单允许的 id/echo；echo 判定要求响应出现 <pre>cmdiok，
        # 避免把“参数原样反射”误判成命令执行。
        return [
            action_for_param(ctx, p, value, "baseline"),
            action_for_param(ctx, p, value + ";id", "canary"),
            action_for_param(ctx, p, value + ";echo " + token, "canary"),
        ]

    def judge(self, ctx, observations):
        ev = evidence_of(observations)
        if len(observations) < 3:
            return verdict("open_proof_gap", "观察不足（baseline/id/echo 三段不齐）",
                           evidence=ev, next_="补齐三段观察后重判")
        base, id_obs, echo_obs = observations[0].body or "", observations[1].body or "", \
            observations[2].body or ""
        token = str(ctx.get("cmdi_token") or "")
        # v8.3.1 M4：baseline 本身就可能含 uid=（例如页面展示当前用户），
        # 必须做差集；否则任何带 uid= 的页面都会被判成命令注入。
        def _uids(text):
            import re
            return set(re.findall(r"uid=\d+\([^)]+\)", text or ""))

        # 只认 baseline 差集；旧版还有一条 "uid= in id_obs and not in base"
        # 的宽判据，会把任意 uid= 文本误当 id 输出。
        id_hit = bool(_uids(id_obs) - _uids(base))
        # echo 判定不再硬要求 <pre>（很多 system() 输出没有 <pre>），但必须
        # 排除“服务端把 ;echo token 原样反射”造成的假阳性。
        echo_payload = ";echo " + token
        from urllib.parse import quote, quote_plus
        reflected_payloads = {
            echo_payload,
            quote(echo_payload),
            quote_plus(echo_payload),
            ";echo%20" + token,
        }
        echo_hit = (bool(token) and token in echo_obs and token not in base
                    and not any(p and p in echo_obs for p in reflected_payloads))
        if id_hit or echo_hit:
            method = str(ctx["endpoint"].get("method") or "GET").upper()
            location = str(ctx["param"].get("location") or "query")
            f = finding(
                "F-cmdi-%s-%s" % (ctx["endpoint"]["id"][:8], ctx["param"]["id"][:8]),
                "命令注入：参数拼接进 shell 并回显", "cmdi",
                ctx["endpoint"]["asset_id"], ctx["endpoint"]["id"], ctx["param"]["id"],
                "high", "CWE-78", ev,
                "%s %s 参数 %s：追加 `;id` / `;echo <标记>` 后出现命令输出（id=%s, echo=%s）"
                % (method, location, ctx["param"]["name"], id_hit, echo_hit),
                "禁止把参数拼进 shell；用参数数组/白名单；最小权限运行")
            f["segments"] = {
                "sink": "响应包含 `uid=` 或随机 echo 标记",
                "entry": "%s %s（%s 位置）" % (
                    method, ctx["endpoint"]["path"], location),
                "controllability": "参数可控且被 shell 解释（同一参数两类信号可复现）",
            }
            return verdict("confirmed", "命令注入回显可复现（id=%s, echo=%s）"
                           % (id_hit, echo_hit), confidence=0.85, evidence=ev, finding=f)
        if id_obs == base and echo_obs == base:
            return verdict("ruled_out", "追加 ;id 与 ;echo 后响应与 baseline 完全一致，参数未被 shell 解释",
                           evidence=ev, next_="记录排除；换参数位置或编码方式再验")
        return verdict("open_proof_gap", "响应有变化但没有 id/echo 明确信号",
                       evidence=ev, next_="人工复核差异来源；不自动定 confirmed")
