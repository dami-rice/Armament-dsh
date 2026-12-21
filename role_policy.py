#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""role_policy.py —— v7.0 五角色 CLI 白名单（代码侧单一来源）。

agents/*.md 是人读的边界说明；本模块是机器可校验的白名单。
原则：最小权限。白名单之外的 body 子命令一律拒绝（由 role check / 宿主约束执行）。
"""
import json
import re
import sys

ROLES = ("Leader", "Planner", "Worker", "Verifier", "Body")


def base_role(role):
    """v7.8.0：Worker 池。Worker-1/Worker-2 与 Worker 共用同一套权限。

    角色槽位只影响"谁执行/谁持有 token"，不新增权限面；未知角色仍原样返回，
    由 check() 报"未知角色"。
    """
    text = str(role or "").strip()
    low = text.lower()
    # sidecar 的 agent id 形如 planner-g1 / worker-1-g1 / verifier-g1；
    # 启动卡还会出现 planner-782 / worker-1-782。先归一成角色槽位。
    low = re.sub(r"[-_]g\d+$", "", low)
    low = re.sub(r"^(planner|verifier)[-_].*$", r"\1", low)
    low = re.sub(r"^(worker(?:[-_]?\d+)?)[-_].*$", r"\1", low)
    if low == "worker" or re.fullmatch(r"worker[-_]?\d+", low):
        return "Worker"
    for r in ROLES:
        if r.lower() == low:
            return r
    return text

# v7.5.0：控制面命令只能由 Leader 执行。此前 Body 是 ["*"]，任何本地调用方
# 不传 --role 就能 mission spawn-plan 重置三角色令牌、close-goal 空关目标。
CONTROL_PLANE = ("init", "mission init", "mission spawn-plan",
                 "close-goal", "report", "goal close", "mission bootstrap",
                 "mission legacy-migrate")

# Body 的显式白名单：除控制面外的全部 CLI 命令。不再使用 "*"，
# 新增子命令必须显式登记，避免又一次“默认全放行”。
BODY_COMMANDS = [
    "host next", "campaign resume", "campaign stop", "campaign pause", "steer", "state", "status", "candidates", "next", "gate", "record",
    "record-exchange", "close-gap", "graph show", "graph neighbors",
    "intent dispatch", "intent claim", "intent claim-next", "intent wait", "intent heartbeat", "intent release",
    "intent reap", "intent finish", "intent list", "intent show", "intent pause", "intent resume",
    "intent budget", "intent hold", "intent dag", "trace add", "trace search", "expand list",
    "expand dispatch", "lead add", "lead list", "lead consume", "lead drop",
    "chain add", "chain list", "chain step", "hint add", "verify",
    "skill list", "skill route", "skill add", "skill show", "skill log",
    "skill disable", "skill summary", "skill check", "skill matrix", "brief",
    "mission show", "mission check", "mission parse",
    "delta", "graph compress", "graph digest",
    "idle bump", "idle reset", "idle show",
    "watch-event",
    "role list", "role show", "role check", "role hello", "role heartbeat",
    "role refresh", "role release", "role status", "role rotate", "role checkpoint",
    "scope-check", "can-close", "inject-auth", "goals",
    "scope add", "scope compile", "watchdog reset", "watchdog status",
    "constraint add", "constraint list", "constraint rm", "constraint eval",
    "fixture list", "fixture init", "fixture apply", "fixture verify", "fixture rollback",
               "fixture",
    "goal add", "goal edit", "goal list", "goal show", "tools", "repair",
    # v7.8.0：消息总线；Body 也能收发（测试/调试用）
    "msg send", "msg inbox", "msg ack", "msg mark-read",
    "recon show", "recon coverage", "recon suggest", "recon ingest",
    # v8.2.0：8.1.5/8.1.6 的诊断与流水线命令（crawl 仍只给 Planner/Worker）
    "baseline capture", "baseline diff", "baseline status",
    "chain export", "chain converge", "scope policy",
    "finding lifecycle", "finding retest", "resume",
    "coverage", "doctor", "cost", "timebox", "digest", "payload list", "payload recommend", "audit pii",
    "evidence gc", "audit pii",
]

WHITELIST = {
    "Leader": ["init", "init --auto", "steer", "state", "status", "graph show",
               "mission init", "mission show", "mission check", "mission parse", "mission spawn-plan",
               "mission bootstrap", "mission legacy-migrate", "mission budget",
               "delta", "graph compress", "graph digest",
               "role show", "role status", "role heartbeat", "role refresh", "role checkpoint", "role release",
               "role rotate", "role list",
               "hint add", "goal add", "goal edit", "goal close", "close-goal", "report",
               "constraint add", "constraint list", "constraint rm", "constraint eval",
    "fixture list", "fixture init", "fixture apply", "fixture verify", "fixture rollback",
               "fixture",
               "goal list", "goal show", "lead list", "chain add", "chain list",
               # v8.1.3：并发授权由 Leader 面向人申请/代录；AI 不能自批
               "grant",
               # v7.7.3 FI-02：Leader 也要能读目标和候选，否则"下一步打哪"只能问别人
               "goals", "candidates",
               "chain step", "next", "host next", "campaign resume", "campaign stop", "campaign pause", "expand list", "brief",
               "intent release", "intent reap", "intent list", "intent show", "intent hold", "watch-event",
               # v8.4.1 P1-1：Planner 缺失/过期/心跳失联时的显式应急派单入口；
               # 普通 intent dispatch 仍只属于 Planner，且 body.py 会再次校验 Planner 存活。
               "intent dispatch --source leader",
               # v7.7.1 P2-2：can-close 是只读判定，没有副作用，Leader 必须能问
               # "现在能不能收口"。此前不在白名单，Leader 只能反过来求别的角色。
               "can-close",
               # v7.9.2 WP4/WP7：scope 扩展与 watchdog 复位是 Leader 控制面。
               "scope add", "scope compile", "watchdog reset", "watchdog status",
               # v7.9.6：孤儿 intent 回收是 Leader 的机械自愈动作。
               "repair",
               "skill add", "skill list", "skill route", "skill show", "skill summary", "skill matrix",
               "trace add", "trace search", "msg send", "msg inbox", "msg ack", "msg mark-read",
               # v8.2.0：收口/流水线诊断
               "baseline capture", "baseline diff", "baseline status",
               "chain export", "chain converge", "scope policy",
               "finding lifecycle", "finding retest", "coverage", "coverage profile", "doctor",
               "cost", "timebox", "digest", "payload list", "payload recommend", "audit pii",
               "evidence gc", "audit pii",
               "budget",
               "recon show", "recon coverage", "recon suggest"],
    "Planner": ["graph show", "graph neighbors", "candidates", "intent dispatch",
                "intent list", "intent show", "intent hold", "intent release", "watch-event", "watchdog status",
                "role status", "role heartbeat", "role refresh", "role checkpoint",
                "goals", "status", "state", "role show", "skill route", "skill list", "skill show", "skill matrix", "brief",
                "goal list", "goal show", "lead list", "lead consume", "lead drop",
                "chain list", "chain step", "chain add", "next", "expand list", "expand dispatch",
                "constraint list", "constraint eval", "delta", "graph digest",
                "grant request", "grant status",
                "recon crawl", "recon ingest", "recon show", "recon coverage", "recon suggest",
                "coverage", "doctor", "cost", "timebox", "digest",
                "payload list", "payload recommend", "audit pii",
                "trace add", "trace search", "msg send", "msg inbox", "msg ack", "msg mark-read"],
    "Worker": ["gate", "scope-check", "record", "record-exchange", "candidates",
               "intent claim", "intent claim-next", "intent finish", "intent heartbeat", "intent release", "intent list", "intent show",
               "watch-event",
               "role status", "role heartbeat", "role refresh", "role checkpoint",
               # v7.7.3 FI-W01/W10/W22：Worker 必须能看图和待领意图，否则只能
               # 旁路直读 graph.jsonl，角色闸门在编排层被绕过。
               "graph show", "graph neighbors", "state", "next",
               "status", "role show", "skill route", "skill list", "skill show", "skill log", "skill matrix", "brief",
               "lead add", "lead list", "chain list", "expand list",
               "constraint list", "constraint eval",
               "fixture list", "fixture init", "fixture apply", "fixture verify", "fixture rollback",
               "fixture",
               "trace add", "trace search", "msg send", "msg inbox", "msg ack", "msg mark-read", "intent wait",
               "resume", "baseline capture", "baseline diff", "baseline status",
               "coverage", "doctor", "cost", "payload list", "payload recommend", "audit pii",
               "recon crawl", "recon ingest", "recon show", "recon coverage", "recon suggest"],
    "Verifier": ["graph show", "graph neighbors", "verify", "close-gap",
                 # v7.7.3 FI-V02：复核完看不了收口状态，等于让人闭眼签字
                 "can-close",
                 "intent list", "intent show", "watch-event",
                 "role status", "role heartbeat", "role refresh", "role checkpoint",
                 "record-exchange",
                 "finding-traffic", "finding_traffic", "status", "role show",
                 "skill route", "skill show", "skill matrix", "brief",
                 "lead add", "lead list", "chain list", "expand list",
                 "constraint list", "constraint eval",
                 "finding lifecycle", "finding retest", "baseline diff", "baseline status",
                 "coverage", "doctor", "payload list", "payload recommend", "audit pii",
                 "trace add", "trace search", "msg send", "msg inbox", "msg mark-read"],
    "Body": BODY_COMMANDS,
}

PROHIBITED = {
    "Leader": ["gate", "record", "record-exchange",
               "intent dispatch（普通；仅 Planner 缺失/过期/失联时可用 --source leader 应急兜底）",
               "verify", "任何发包/写状态动作"],
    "Planner": ["record", "record-exchange", "gate", "verify",
                "任何发包动作（只派意图）"],
    "Worker": ["intent dispatch", "verify", "close-goal", "写别人的 intent"],
    "Verifier": ["record", "gate", "intent dispatch", "修改 finding 原始 evidence"],
    "Body": ["决策/裁决/签发"],
}

PURPOSE = {
    "Leader": "对话官：只对话、授权、看摘要，不发包",
    "Planner": "指挥官：读图→判目标→派意图，硬底线，不发包",
    "Worker": "干事：领一条意图→用工具发包→写回成果→即停",
    "Verifier": "验证官：独立复现/证伪，证伪即撤回，不共用 Worker 证据路径",
    "Body": "躯体：无决策，只提供 CLI API",
}


def normalize(cmd):
    text = re.sub(r"\s+", " ", str(cmd or "").strip().lower())
    return text


def check(role, cmd):
    role = str(role or "").strip()
    for r in ROLES:
        if r.lower() == role.lower():
            role = r
            break
    base = base_role(role)
    if base in WHITELIST:
        role = base
    if role not in WHITELIST:
        return {"schema": "role-check/v1", "ok": False, "allowed": False,
                "reason": "未知角色: %s" % role, "roles": list(ROLES)}
    cmd_n = normalize(cmd)
    # v7.5.0：控制面二次兜底。即使 BODY_COMMANDS 维护时漏项，
    # Body 也不能执行 init / mission init / mission spawn-plan / close-goal / report / goal close。
    if role == "Body":
        for c in CONTROL_PLANE:
            if cmd_n == c or cmd_n.startswith(c + " "):
                return {"schema": "role-check/v1", "ok": False, "role": role,
                        "cmd": cmd_n, "allowed": False, "whitelist": WHITELIST[role],
                        "reason": "控制面命令需要 --role Leader，Body 不得执行 %s" % cmd_n}
    wl = WHITELIST[role]
    allowed = any(cmd_n == w or cmd_n.startswith(w + " ") for w in wl)
    return {
        "schema": "role-check/v1", "ok": True, "role": role, "base_role": role,
        "cmd": cmd_n, "allowed": allowed, "whitelist": wl,
        "reason": "在白名单内" if allowed else "越权：%s 不得调用 %s" % (role, cmd_n),
        "hint": "" if allowed else _hint_for(role, cmd_n),
    }


def _hint_for(role, cmd):
    """v8.0.6：越权报错带一条可执行的修复指引。

    旧版只说「X 不得调用 Y」，现场要翻使用说明才知道该换哪个角色。
    """
    head = str(cmd or "").split(" ", 1)[0]
    if head in ("record", "record-exchange"):
        return "写回是 Worker 的职责：改用 --role Worker-X 并带对应 --role-token；Leader 只派单和读图"
    if head == "verify":
        return "复核是 Verifier 的职责：改用 --role Verifier 并带 --role-token"
    if head == "intent":
        return "派单是 Planner 的职责：改用 --role Planner 并带 --role-token"
    if head in ("goal", "goals", "close-goal"):
        return "目标管理是 Planner 的职责；Leader 看目标用 goal list"
    return "看 role_policy.py show --role %s 的白名单，或换具备该命令的角色" % role


def describe(role):
    role = str(role or "").strip()
    for r in ROLES:
        if r.lower() == role.lower():
            role = r
            break
    if role not in WHITELIST:
        raise KeyError("未知角色: %s" % role)
    return {"schema": "role/v1", "role": role, "purpose": PURPOSE[role],
            "whitelist": WHITELIST[role], "prohibited": PROHIBITED[role],
            "doc": "agents/%s.md" % role}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="五角色 CLI 白名单")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    ps = sub.add_parser("show")
    ps.add_argument("--role", required=True)
    pc = sub.add_parser("check")
    pc.add_argument("--role", required=True)
    pc.add_argument("--cmd", required=True)
    args = ap.parse_args()
    if args.cmd == "list":
        print(json.dumps({"roles": [describe(r) for r in ROLES]},
                         ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "show":
        print(json.dumps(describe(args.role), ensure_ascii=False, indent=2))
        return 0
    res = check(args.role, args.cmd)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("allowed") else 2


if __name__ == "__main__":
    sys.exit(main())
