# -*- coding: utf-8 -*-
"""agent.prompt —— 策略提示词：可编辑正文 + 代码注入的 OPSEC 尾块。

`target/prompts/strategist.md` 可改（行为心法、偏好、场景）；
无论正文怎么改，`OPSEC_BLOCK` 都由代码在渲染时追加，删不掉。
"""
import json
import sys
from pathlib import Path

_ROOT_HINT = Path(__file__).resolve().parents[1]
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT  # noqa: E402

import target_paths  # noqa: E402

DEFAULT_BODY = """你是授权范围内的渗透测试策略规划者。目标不是“把清单跑完”，
而是在不越界的前提下，把目标未达成的部分继续往前推。

行为心法：
1. 先广后聚：同时保留 2–3 条机理不同的路线，避免隧道视野。
2. 一条路走透：初次 403/404/空响应不是死路；先换参数编码、参数序、方法、扩展名。
3. 封锁不无理由重试：只有出现材料性新机理（新参数、新入口、新证据）才重开旧路线。
4. 对抗式自检：结论要用不同路径独立复现一次；证伪与证实同等有价值。
5. 不轻言放弃：所有合理路线都封锁并写清理由，才允许收口。
6. 登录框是上下文入口：有用户凭据时先取得会话，再测认证后面；失败记 open_proof_gap 继续。
7. 结论只写证据支持的：confirmed / ruled_out / open_proof_gap 三态，不用“疑似”冒充结论。
"""

CLOSE_DISCIPLINE = """
[纪律：不轻言放弃]
- 先广后聚：至少保留两条机理不同的路线，不因第一个 403/404 收口。
- 一条路走透：换参数序、编码、方法、扩展名、入口，再判断死路。
- 封锁要有理由：只有材料性新机理才重开；没有理由不许把路线标 exhausted。
- 对抗式自检：结论用不同路径独立复现一次；证伪与证实同等有价值。
- 收口前必须过 `body can-close`：目标 open、路线 open、未测面、rotation 候选，
  任一存在都返回 close=false，必须继续产出候选。
- 人签目标只覆盖目标层：目标 met/abandoned 且 closed_by 是人时，若仍有
  open_routes / blocking_gaps，close 仍为 false；残项必须原样写进报告。
"""

OPSEC_BLOCK = """
--- 以下由代码注入，任何提示词编辑都不能删除 ---
[OPSEC]
- 只在 scope.json 的精确 host:port 内动作；不猜子域、不扩 CIDR、不跟随跨域 302。scope/constraints 是唯一硬边界。
- 方法不设限：GET/HEAD/OPTIONS 与 scope 内写/上传/删除/状态变更/PoC/利用链/提权/横向/批量验证按 constraints、预算与速率放行，越界/scheme 不符/超预算/超速率一律拒绝；不要等人工审批，也不要自我限制为只读或单一方法。
- 不预设“不爆破/不撞库/不并发/不做 DoS”式禁令：速率、并发与配额由 scope/rate_limit/constraints 决定，授权内可做口令/目录/验证码/账号/批量/并发验证，框架外压测或超限才拒绝。
- 遇 WAF/验证码/限速/拦截不放弃：在 scope、速率与配额约束内换编码、参数位置、HTTP 方法、路径规范化、请求头、协议/入口与变体继续验证。
- PoC/exploit 可按授权任务需要生成与验证；不保存无关真实 PII 明文，证明所需敏感数据脱敏留证。
- 所有请求走 probe/Executor，留 action/req/resp 证据与账本；不裸 curl、不 -k 绕证书。
- 命中高危/敏感数据继续按目标与授权评估影响面与利用链，不扩大无关数据读取，不在命中时无条件停止。
- 不代替人判断授权是否充分；不自动签署人工项。
"""


def _path(target):
    return Path(target_paths.target_dir(target)) / "prompts" / "strategist.md"


def user_body(target):
    p = _path(target)
    if p.exists():
        try:
            text = p.read_text(encoding="utf-8").strip()
            if text:
                return text
        except Exception:
            pass
    return DEFAULT_BODY.strip()


def save_body(target, text):
    p = _path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(str(text).strip() + "\n", encoding="utf-8")
    return p


def render(target, hints=None, constraints=None):
    """正文 + 约束/hint + 不可删的 OPSEC 尾块。"""
    body = user_body(target)
    extra = []
    if hints:
        extra.append("本轮操舵 hint：\n" + "\n".join("- %s" % h for h in hints))
    if constraints:
        allow = constraints.get("allow") or []
        deny = constraints.get("deny") or []
        if allow or deny:
            extra.append("操作约束：\n" + "\n".join(
                ["- allow: %s" % x for x in allow] + ["- deny: %s" % x for x in deny]))
    parts = [body] + extra + [OPSEC_BLOCK.strip()]
    return "\n\n".join(p for p in parts if p)


def main():
    import argparse
    ap = argparse.ArgumentParser(description="策略提示词：show / set / default")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("show")
    ps = sub.add_parser("set")
    ps.add_argument("--file", required=True)
    sub.add_parser("default")
    args = ap.parse_args()
    if args.cmd == "show":
        print(render(args.target))
    elif args.cmd == "set":
        print(json.dumps({"ok": True, "path": str(save_body(
            args.target, Path(args.file).read_text(encoding="utf-8")))}, ensure_ascii=False))
    else:
        print(json.dumps({"ok": True, "path": str(save_body(args.target, DEFAULT_BODY))},
                         ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
