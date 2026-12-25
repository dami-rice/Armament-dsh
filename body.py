#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""body.py —— 躯体 CLI：任何外部 agent 用 Shell 即可驱动（v6.0）。

  body init --target T --scope host:port [--auto]
  body mission init --target T --file T/MISSION.md --confirm
  body mission show / check --target T
  body state --target T
  body candidates --target T
  body gate --target T --action '{"kind":"http","params":{"url":"...","method":"POST"}}'
  body record --target T --kind finding --json '{...}'
  body scope-check --target T --url https://host/path
  body can-close --target T
  body report --target T
  body inject-auth --target T --cookie 'sid=...'
  body tools --target T

退出码：can-close=false 为 3；gate 的 deny 为 2；其余成功 0。
"""
import os
import sys

# D2：顶层 --help 快速路径。body.py 有 60+ 子解析器，完整构建 argparse 约 200ms；
# 预生成的纯文本帮助在启动最初打印，避免导入 runtime_env/argparse 与构建解析器。
# 设置 APF_BODY_FULL_HELP=1 可强制走完整 argparse（用于校验帮助文本是否漂移）。
if __name__ == "__main__" and len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help") \
        and os.environ.get("APF_BODY_FULL_HELP") != "1":
    _help_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "body_help.txt")
    _help_text = None
    try:
        with open(_help_file, "r", encoding="utf-8") as _fh:
            _help_text = _fh.read()
    except OSError:
        _help_text = None
    if _help_text is not None:
        for _stream in (sys.stdout, sys.stderr):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
        sys.stdout.write(_help_text)
        raise SystemExit(0)

import argparse
import importlib
import json
import subprocess
from pathlib import Path
from runtime_env import PYTHON, ROOT
import runtime_env

sys.path.insert(0, str(ROOT))


class _LazyModule:
    """CLI 启动时只登记模块名，首次访问属性才真正 import（--help 零重模块导入）。"""
    __slots__ = ("_name", "_module")

    def __init__(self, name):
        object.__setattr__(self, "_name", str(name))
        object.__setattr__(self, "_module", None)

    def _load(self):
        mod = object.__getattribute__(self, "_module")
        if mod is None:
            name = object.__getattribute__(self, "_name")
            mod = importlib.import_module(name)
            object.__setattr__(self, "_module", mod)
            g = globals()
            if g.get(name) is self:
                g[name] = mod
        return mod

    def __getattr__(self, attr):
        return getattr(self._load(), attr)

    def __setattr__(self, attr, value):
        setattr(self._load(), attr, value)

    def __dir__(self):
        return dir(self._load())

    def __repr__(self):
        return "<lazy module %s>" % object.__getattribute__(self, "_name")


_BODY_LAZY_MODULES = (
    "body_api", "brief", "campaign", "constraints", "fingerprint", "fixture",
    "resource_baseline", "goals", "grants", "graph", "mission", "msg",
    "role_policy", "roles_runtime", "skill_registry", "target_paths",
    "skill_broker", "watchdog",
)
for _lazy_name in _BODY_LAZY_MODULES:
    globals()[_lazy_name] = _LazyModule(_lazy_name)


def _verified_goal_finding(target, goal_id):
    """P0-20261207：met 必须有绑到该 goal 的独立复核 confirmed finding。

    旧 close-goal 只要求 --reason/--evidence，Leader 可以在 0 confirmed 时
    把 6 个 goal 全关掉；campaign 的 can_close 也只看 goal 是否 open。
    这里把“结论”条件补回命令行入口；没有 campaign 的纯单元测试不受影响。
    """
    try:
        g_all = goals.load(target).get("goals") or []
        g_row = {}
        if goal_id:
            g_row = next((g for g in g_all if str(g.get("id") or "") == goal_id), {})
            if not g_row:
                return False
        for n in graph.load(target).values():
            if n.get("kind") not in ("find", "finding") or n.get("state") != "confirmed":
                continue
            payload = n.get("payload") or {}
            gids = set(payload.get("goal_ids") or [])
            if payload.get("goal_id"):
                gids.add(payload["goal_id"])
            if goal_id and goal_id not in gids:
                continue
            v = n.get("verification") or {}
            if str(v.get("result") or "") in ("confirm", "confirmed") \
                    and v.get("independent") is True:
                # v8.4：还需要 finding 的 vulnclass/阳性证据与 goal 相符，
                # 防止 401 基线/静态无泄露/JSONP 水洞把漏洞目标标成 met。
                ok, _why = goals.finding_supports_goal(n, g_row)
                if ok:
                    return True
    except Exception:
        return False
    return False


def _leader_fallback_allowed(target):
    """P1-1：Leader 应急派单只在 Planner 确实不可用时放行。

    返回 {"allowed": bool, "reason": str}。Planner 在线且心跳新鲜时，
    派单仍是 Planner 的职责，Leader 普通意图不能接管。
    """
    try:
        st = roles_runtime.status(target)
    except Exception as exc:
        return {"allowed": True, "reason": "status_error:%s" % exc}
    receipts = st.get("receipts") or {}
    planner_active = bool(st.get("can_dispatch")) and bool(receipts.get("Planner"))
    reasons = []
    if not planner_active:
        reasons.append("planner_missing")
    if "Planner" in (st.get("stale_roles") or []):
        reasons.append("planner_stale")
    if "Planner" in (st.get("prompt_stale") or []):
        reasons.append("planner_prompt_stale")
    if "Planner" in (st.get("expired") or []):
        reasons.append("planner_expired")
    if reasons:
        return {"allowed": True, "reason": ",".join(reasons)}
    return {
        "allowed": False,
        "reason": "planner_alive",
        "hint": "Planner 在线且存活；派单仍由 Planner 执行（--role Planner ...）。"
                "只有 Planner 缺失、过期、提示词过期或心跳失联时，Leader 才可用 "
                "`intent dispatch --source leader` 应急兜底。",
    }


def _load_json_arg(raw, file_path):
    if file_path:
        return json.loads(Path(file_path).read_text(encoding="utf-8"))
    if raw:
        return json.loads(raw)
    raise SystemExit("需要 --json 或 --file")


def _print(obj, code=0):
    print(json.dumps(obj, ensure_ascii=False, indent=2))
    return code


def _error(exc, code=2):
    print(json.dumps({"schema": "body-error/v1", "ok": False,
                      "error": str(exc)}, ensure_ascii=False, indent=2))
    return code


def cmd_graph_show(a):
    data = graph.summary(a.target)
    nodes = sorted(graph.load(a.target).values(),
                   key=lambda n: (n.get("created_at") or "", n.get("id") or ""))
    if a.kind:
        nodes = [n for n in nodes if n.get("kind") == a.kind]
    data["nodes"] = [graph.public_node(n) for n in nodes[-a.limit:]]
    # v8.4.2 R6 CL-9：把侦察图摘要并入 graph show，统一两套 show 的视图口径。
    try:
        from recon.model import ReconGraph
        rg = ReconGraph(a.target)
        data["recon"] = {
            "assets": len(rg.assets), "endpoints": len(rg.endpoints),
            "params": len(rg.params), "auth_surfaces": len(rg.auth_surfaces),
            "out_of_scope_refs": len(rg.out_of_scope_refs),
        }
    except Exception:
        data["recon"] = {"assets": 0, "endpoints": 0, "params": 0}
    data["unified"] = True
    data["source_of"] = {"exploration": "graph.jsonl", "recon": "recon/graph.json"}
    return _print(data)


def cmd_skill(a):
    try:
        if a.skill_cmd == "list":
            # 兼容 v7.3：不带新参数时仍返回 packages 列表。
            if getattr(a, "scope", "") or getattr(a, "role", "") or getattr(a, "format", ""):
                return _print({"schema": "body-skill-list/v1",
                               "packages": skill_broker.list_entries(
                                   a.target, scope=a.scope or "all",
                                   role=a.role or "", fmt=a.format or "")})
            return _print({"schema": "body-skill-list/v1",
                           "packages": skill_registry.list_packages()})
        if a.skill_cmd == "route":
            # 有 registry 时默认走新 broker；没有 registry 的旧 target 保持 v7.3 行为。
            has_registry = skill_broker.registry_path(a.target).exists()
            if getattr(a, "broker", False) or getattr(a, "role", "") or has_registry:
                return _print(skill_broker.route(a.target, a.scenario,
                                                 role=a.role or "planner",
                                                 top=a.top or 3))
            return _print(skill_registry.route(a.scenario))
        if a.skill_cmd == "add":
            return _print(skill_broker.add(
                a.target, source=a.source or "", text=a.text or "",
                name=a.name or "", fmt=a.format or "", trust=a.trust or "user",
                roles=a.roles or "", confirm=a.confirm, replace=a.replace))
        if a.skill_cmd == "show":
            return _print(skill_broker.show(
                a.target, a.id, level=a.level, max_lines=a.max_lines,
                heading=a.heading or ""))
        if a.skill_cmd == "log":
            return _print(skill_broker.log_usage(
                a.target, intent=a.intent or "", skill_id=a.skill or "",
                version=a.version or "", level=a.level or "card",
                agent=a.agent or ""))
        if a.skill_cmd == "disable":
            return _print(skill_broker.disable(a.target, a.id))
        if a.skill_cmd == "summary":
            return _print(skill_broker.summary(a.target))
        if a.skill_cmd == "matrix":
            return _print(skill_broker.capability_matrix())
        return _print(skill_registry.check(a.target, a.package))
    except (ValueError, KeyError) as exc:
        return _error(exc)


def cmd_init(a):
    cmd = [PYTHON, str(ROOT / "target.py"), "init", "--target", a.target]
    for h in a.scope:
        cmd += ["--host", h]
    if a.lab:
        cmd.append("--lab")
    if a.auto:
        cmd.append("--auto")
    if a.min_gap is not None:
        cmd += ["--min-gap", str(a.min_gap)]
    if a.max_probes is not None:
        cmd += ["--max-probes", str(a.max_probes)]
    if a.scheme:
        cmd += ["--scheme", a.scheme]
    if getattr(a, "allow_write", False):
        cmd.append("--allow-write")
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr)
        return r.returncode
    docs, raw, i = [], r.stdout or "", 0
    dec = json.JSONDecoder()
    while i < len(raw):
        while i < len(raw) and raw[i].isspace():
            i += 1
        if i >= len(raw):
            break
        try:
            obj, i = dec.raw_decode(raw, i)
        except ValueError:
            sys.stdout.write(raw)
            sys.stderr.write(r.stderr)
            return r.returncode
        docs.append(obj)
    if not docs:
        sys.stdout.write(raw)
        return r.returncode
    out = {"schema": "body-init/v1", "ok": all(bool(d.get("ok", True)) for d in docs)}
    out.update(docs[0] if isinstance(docs[0], dict) else {"init": docs[0]})
    if len(docs) > 1:
        second = docs[1]
        if isinstance(second, dict) and isinstance(second.get("one_shot"), dict):
            out["one_shot"] = second["one_shot"]
        else:
            out["one_shot"] = second
    print(json.dumps(out, ensure_ascii=False, indent=2))
    sys.stderr.write(r.stderr)
    return r.returncode


def cmd_report(a):
    cmd = [PYTHON, str(ROOT / "report.py"), "--target", a.target]
    if a.format:
        cmd += ["--format", a.format]
    if a.out:
        cmd += ["--out", a.out]
    if getattr(a, "with_residual", False):
        cmd += ["--with-residual"]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr)
        return r.returncode
    docs, raw, i = [], r.stdout or "", 0
    dec = json.JSONDecoder()
    while i < len(raw):
        while i < len(raw) and raw[i].isspace():
            i += 1
        if i >= len(raw):
            break
        try:
            obj, i = dec.raw_decode(raw, i)
        except ValueError:
            sys.stdout.write(raw)
            sys.stderr.write(r.stderr)
            return r.returncode
        docs.append(obj)
    if not docs:
        sys.stdout.write(raw)
        return r.returncode
    out = {"schema": "body-init/v1", "ok": all(bool(d.get("ok", True)) for d in docs)}
    out.update(docs[0] if isinstance(docs[0], dict) else {"init": docs[0]})
    if len(docs) > 1:
        second = docs[1]
        if isinstance(second, dict) and isinstance(second.get("one_shot"), dict):
            out["one_shot"] = second["one_shot"]
        else:
            out["one_shot"] = second
    print(json.dumps(out, ensure_ascii=False, indent=2))
    sys.stderr.write(r.stderr)
    return r.returncode


def _role_command(args):
    """把 argparse 结果还原成 role_policy 的白名单命令串。

    v7.4.2：不能只枚举 graph/intent/hint/skill；trace/goal/lead/chain/expand/role
    也必须带上子命令，否则白名单里的 "trace add" 永远匹配不到 "trace"。
    """
    cmd = str(getattr(args, "cmd", "") or "")
    sub = ""
    for dest in ("graph_cmd", "intent_cmd", "trace_cmd", "expand_cmd",
                 "lead_cmd", "chain_cmd", "hint_cmd", "skill_cmd",
                 "role_cmd", "goal_cmd", "goals_cmd", "mission_cmd", "constraint_cmd",
                 "idle_cmd", "msg_cmd", "scope_cmd", "watchdog_cmd",
                 "host_cmd", "campaign_cmd", "recon_cmd", "payload_cmd", "finding_cmd", "baseline_cmd",
                 "coverage_cmd"):
        value = getattr(args, dest, None)
        if value:
            sub = str(value)
            break
    text = ("%s %s" % (cmd, sub)).strip() if sub else cmd
    # P1-1：把 --source leader 纳入动作串，供白名单/角色门禁识别应急派单。
    if (cmd == "intent" and str(getattr(args, "intent_cmd", "") or "") == "dispatch"
            and str(getattr(args, "source", "") or "").strip().lower() == "leader"):
        text = text + " --source leader"
    return text


class JsonArgumentParser(argparse.ArgumentParser):
    """v7.7.1 P1-4：参数错误也走 body-error/v1。

    原生 argparse 在参数写错时输出 usage 文本 + exit 2，与框架其他所有出口
    （统一 JSON）不一致。模型/agent 每写错一次参数就要多一轮往返去解析 usage 文本。
    子 parser 通过 add_subparsers 默认继承本类，无需逐个改。
    """

    def error(self, message):
        payload = {"schema": "body-error/v1", "ok": False,
                   "error": "ARGPARSE: " + str(message),
                   "cmd": self.prog,
                   "hint": self.format_usage().strip()}
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        raise SystemExit(2)


def _first_command(tokens):
    """返回第一个真正的子命令（跳过全局选项及其值）。"""
    takes_value = ("--target", "--project", "--role", "--role-token", "--agent")
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in takes_value and i + 1 < len(tokens):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return ""


def _normalize_global_options(tokens):
    """v7.9.6：--role/--role-token 允许写在子命令之后。

    只移动这两个选项；--agent 不动（很多子命令自己 required=True，
    提前挪走反而会让 argparse 报 missing）。`role` / `skill` / `brief`
    自己就有 --role，保持原样。

    重复时保留最后一个值：先按原顺序取每个 key 的最后一次出现，
    再统一放到 argv 最前面，避免 argparse 的"先出现者被后出现覆盖"。
    """
    keys = ("--target", "--project", "--role", "--role-token")
    cmd = _first_command(tokens)
    if cmd in ("role", "skill", "brief"):
        keys = ("--target", "--project", "--role-token")
    last = {}
    rest = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        matched = next((k for k in keys if tok == k or tok.startswith(k + "=")), "")
        if matched:
            if "=" in tok:
                last[matched] = tok
                i += 1
            elif i + 1 < len(tokens):
                last[matched] = [tok, tokens[i + 1]]
                i += 2
            else:
                rest.append(tok)
                i += 1
            continue
        rest.append(tok)
        i += 1
    front = []
    for k in keys:
        if k in last:
            val = last[k]
            front.extend(val if isinstance(val, list) else [val])
    return front + rest


def _maybe_autostart_capture(target):
    """技能进入真实目标（共享库内）时自动拉起 mproxy 旁路；失败静默不影响主流程。"""
    try:
        if str(os.environ.get("APF_NO_CAPTURE_AUTOSTART") or "").strip().lower() in ("1", "true", "yes", "on"):
            return {"ok": False, "skipped": "APF_NO_CAPTURE_AUTOSTART"}
        t = Path(target).resolve()
        if not (t / "target.json").exists():
            return {"ok": False, "skipped": "TARGET_NOT_READY"}
        try:
            t.relative_to(Path(runtime_env.library_root()).resolve())
        except Exception:
            return {"ok": False, "skipped": "OUTSIDE_LIBRARY"}
        from capture import autostart
        out = autostart.ensure(t, install_system=False)
        return out if isinstance(out, dict) else {"ok": True}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def main():
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = JsonArgumentParser(description="躯体 CLI：给任意 agent 调用的状态/证据/闸门 API")
    ap.add_argument("--target", default=os.environ.get("APF_TARGET") or "",
                    help="目标目录或共享库项目 slug；也可用环境变量 APF_TARGET 指定")
    ap.add_argument("--project", default=os.environ.get("APF_PROJECT") or "",
                    help="共享项目库项目 slug（解析到共享库下）；也可用 APF_PROJECT")
    # v7.1 P0-5：全局角色门禁。默认 Body 保持旧调用兼容；生产编排器
    # 用 --role Worker 或 BODY_ROLE 注入，越权命令在派发前被拒。
    # v7.8.0：允许 Worker-1..N；具体合法性由 role_policy/roles_runtime 校验，
    # argparse 不再用固定枚举把池化角色挡在门外。
    ap.add_argument("--role", dest="body_role",
                    default=os.environ.get("BODY_ROLE", "Body"),
                    help="Leader/Planner/Worker/Worker-N/Verifier/Body")
    # v7.4.5：运行时候选人。--role 是 CLI 权限角色，--role-token 是 target 角色收据。
    ap.add_argument("--role-token", dest="role_token",
                    default=os.environ.get("BODY_ROLE_TOKEN", ""))
    ap.add_argument("--agent", default=os.environ.get("BODY_AGENT", ""),
                    help="子代理稳定标识；role hello 必填")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("init")
    pi.add_argument("--scope", action="append", required=True, help="精确 host:port，可重复")
    pi.add_argument("--lab", action="store_true")
    pi.add_argument("--auto", action="store_true")
    pi.add_argument("--min-gap", type=float, default=None)
    pi.add_argument("--max-probes", type=int, default=None)
    pi.add_argument("--scheme", default=None)
    pi.add_argument("--allow-write", action="store_true",
                    help="显式允许写方法 POST/PUT/PATCH/DELETE；默认只读")

    pst = sub.add_parser("state")
    pst.add_argument("--rebuild-views", action="store_true",
                     help="P6：从 state.db 重建 state.md / primitives.json / methods.json")
    sub.add_parser("status")
    pc = sub.add_parser("candidates")
    pc.add_argument("--limit", type=int, default=50)
    # v7.7.1 P0-1：默认只给真实候选。轮换候选（ROT-*）是"没东西可打时的兜底"，
    # 混在默认列表里会导致 intent dispatch --candidate-id 查不到（两者取的集合不同）。
    pc.add_argument("--rotation", action="store_true",
                    help="并入轮换候选（ROT-*，无真实候选时的兜底）")
    pc.add_argument("--no-rotation", dest="no_rotation", action="store_true",
                    help="（废弃，等价于默认行为）保留以兼容老脚本")
    pn = sub.add_parser("next")
    pn.add_argument("--limit", type=int, default=3)
    pn.add_argument("--json", action="store_true")

    ph = sub.add_parser("host", help="host 模式：宿主驱动编排的下一步")
    hsub = ph.add_subparsers(dest="host_cmd", required=True)
    phn = hsub.add_parser("next")
    phn.add_argument("--no-tick", dest="no_tick", action="store_true",
                     help="只读，不推进 campaign.tick（调试用）")
    phn.add_argument("--json", action="store_true",
                     help="兼容旧调用；body.py 始终输出 JSON")
    phn.add_argument("--brief", action="store_true",
                     help="精简输出：保留 next_action/campaign/role_status 与收口摘要，裁剪长字段")

    pcamp = sub.add_parser("campaign", help="campaign 控制（Leader 续跑/延长时窗）")
    csub = pcamp.add_subparsers(dest="campaign_cmd", required=True)
    pcres = csub.add_parser("resume", help="恢复 RUNNING 并重置/延长时窗（Leader/user 权限）")
    pcres.add_argument("--extend-minutes", type=int, default=0)
    pcres.add_argument("--by", default="Leader")
    pcstop = csub.add_parser("stop", help="停止 campaign（STOPPED；resume 可恢复）")
    pcstop.add_argument("--by", default="user")
    pcpause = csub.add_parser("pause", help="暂停 campaign（同 stop，保留可恢复语义）")
    pcpause.add_argument("--by", default="user")

    pg = sub.add_parser("gate")
    pg.add_argument("--action", default=None)
    pg.add_argument("--file", default=None)

    pr = sub.add_parser("record")
    pr.add_argument("--kind", choices=["find", "fact", "finding", "evidence"], required=True)
    pr.add_argument("--json", default=None)
    pr.add_argument("--file", default=None)
    pr.add_argument("--intent", default="", help="归属 intent；Worker 只能写自己 claim 的")
    pr.add_argument("--related-intent-id", default="",
                    help="归因来源意图 id（只读继承 goal/写来源链，不做 owner 校验）")
    pr.add_argument("--goal-id", dest="goal_id", default="",
                    help="显式关联目标；confirmed finding 只闭合这个 goal，不再按 vulnclass 全量闭合")
    pr.add_argument("--fixture", default="",
                    help="v8.1.3：绑定已 apply 的状态夹具（报告写清前置条件）")
    # SUPPRESS：子命令不能用自己的默认值盖掉全局 --agent，否则
    # `--agent w1 record ...` 里的 w1 会在解析 record 时被清成空串。
    pr.add_argument("--agent", default=argparse.SUPPRESS,
                    help="写回者；用于 intent 归属校验")
    pr.add_argument("--id", dest="finding_id", default="",
                    help="R6：要补证据的 finding id（配合 --append-evidence）")
    pr.add_argument("--append-evidence", action="append", default=[],
                    help="R6：补证据/三段证据；可传证据相对路径，或 sink=/entry=/controllability=文本，可重复")
    pr.add_argument("--segment", action="append", default=[],
                    help="R6：三段证据补充，格式 sink=... / entry=... / controllability=...")

    pe = sub.add_parser("record-exchange")
    pe.add_argument("--method", default="")
    pe.add_argument("--url", default="")
    pe.add_argument("--status", type=int, default=None)
    pe.add_argument("--import", dest="import_file", default="",
                    help="导入 curl/HAR/raw 流量文件")
    pe.add_argument("--format", default="auto", choices=["auto", "curl", "har", "raw"])
    pe.add_argument("--response", default="", help="raw 格式的响应对应文件")
    pe.add_argument("--dry-run", action="store_true")
    pe.add_argument("--bytes", type=int, default=None)
    pe.add_argument("--body", default=None, help="响应体；@file 从文件读")
    pe.add_argument("--evidence", action="append", default=[])
    pe.add_argument("--note", default="")
    pe.add_argument("--via", default="external")
    pe.add_argument("--intent", default="")
    pe.add_argument("--agent", default="")
    pe.add_argument("--role", dest="rec_role", default="",
                    help="v8.3.2：补账归属角色（Leader/Planner/Worker/Verifier/Body）；"
                         "不传则按 --agent 前缀推导，再缺省为 Body 并标 role_source")
    pe.add_argument("--finding", default="", help="D3：把复现包挂到 finding 上")
    pe.add_argument("--verification", action="store_true",
                    help="D3：Verifier 复现包（via=body.verify-exchange）")

    pcg = sub.add_parser("close-gap")
    pcg.add_argument("--type", dest="gap_type", required=True)
    pcg.add_argument("--evidence", action="append", required=True)
    pcg.add_argument("--by", required=True)
    pcg.add_argument("--url", default="")
    pcg.add_argument("--note", default="")

    pgraph = sub.add_parser("graph")
    gsub = pgraph.add_subparsers(dest="graph_cmd", required=True)
    pgs = gsub.add_parser("show")
    pgs.add_argument("--kind", default="")
    pgs.add_argument("--limit", type=int, default=200)
    pgn = gsub.add_parser("neighbors")
    pgn.add_argument("--node", required=True)
    pgc2 = gsub.add_parser("compress")
    pgc2.add_argument("--level", choices=["light", "heavy"], default="")
    pgc2.add_argument("--keep-last", type=int, default=graph.KEEP_LAST)
    pgc2.add_argument("--force", action="store_true")
    pgd = gsub.add_parser("digest")
    pgd.add_argument("--limit", type=int, default=30)

    pdl = sub.add_parser("delta")
    pdl.add_argument("--since-line", type=int, default=0)

    pwe = sub.add_parser("watch-event",
                         help="v8.4：阻塞等待平台内事件（新意图/完成/发现/预算/角色变更）")
    pwe.add_argument("--after", type=int, default=0,
                     help="只返回 seq > after 的事件；把上次返回的 latest_seq 传回来即可续等")
    pwe.add_argument("--timeout", type=int, default=240,
                     help="最长等待秒数（默认 240，低于平台 300s 工具上限；到点无事件返回 events=[] 且 ok=true）")
    pwe.add_argument("--poll", type=float, default=0.3,
                     help="轮询间隔秒")
    pwe.add_argument("--types", default="wake",
                     help="事件类型逗号分隔；wake=默认高价值唤醒集合，all=全部")

    pint = sub.add_parser("intent")
    isub = pint.add_subparsers(dest="intent_cmd", required=True)
    pid = isub.add_parser("dispatch")
    pid.add_argument("--summary", default="")
    # v7.7.3 FI-P04：摘要里含 $()/反引号会被本地 shell 先展开，写进图就是空串。
    # 用 --summary-file 或 --summary-stdin 绕开 shell。
    pid.add_argument("--summary-file", default="", help="从文件读摘要（避免 shell 展开）")
    pid.add_argument("--summary-stdin", action="store_true", help="从 stdin 读摘要")
    # 2026-12-16：详细意图结构（Planner 给 Worker 的完整指令）
    pid.add_argument("--details", default="",
                     help="详细意图说明：目标、具体端点、执行步骤、停止/追加条件（可中文）")
    pid.add_argument("--details-file", dest="details_file", default="",
                     help="从文件读详细意图说明（推荐长文本用这个）")
    pid.add_argument("--directions", nargs="*", default=[],
                     help="多个测试方向（可传多个词条）")
    pid.add_argument("--acceptance", default="",
                     help="验收标准/产出证据要求")
    # 意图级预算配额；未给默认 200；硬性下限 100（按预计发包次数估算，尽量给足）。
    pid.add_argument("--budget", type=int, default=0,
                     help="本 intent 的探针配额（按预计发包次数估算，默认 200，下限 100）；不是全渗透总预算")
    pid.add_argument("--depends-on", nargs="*", default=[],
                     help="P1-17：依赖的 intent id 或产物键")
    pid.add_argument("--produces", nargs="*", default=[],
                     help="P1-17：本 intent 产出的依赖键")
    pid.add_argument("--candidate-id", default="")
    pid.add_argument("--parent-ids", nargs="*", default=[])
    pid.add_argument("--asset-ids", nargs="*", default=[])
    pid.add_argument("--priority", type=int, default=0)
    pid.add_argument("--test-class", default="")
    pid.add_argument("--skill-ref", dest="skill_ref", action="append", default=[])
    pid.add_argument("--by", default="planner")
    # v7.8.1：Leader 想法经 directive 转 intent；dedupe_key 防重复派单。
    pid.add_argument("--source", default="planner",
                     choices=["planner", "leader", "self", "gap", "worker"])
    pid.add_argument("--directive", dest="origin_directive", default="")
    pid.add_argument("--dedupe-key", dest="dedupe_key", default="")
    pid.add_argument("--goal", dest="goal_id", default="",
                     help="绑定目标；finding 复核后可由账本自动闭合该 goal")
    # v8.0.2：方向字段，Worker brief 直接读；falsify 缺省由 catalog 派生。
    pid.add_argument("--why", default="",
                     help="为什么现在做这条；缺省继承 candidate lead 的 why")
    pid.add_argument("--falsify", default="",
                     help="什么算证伪；缺省按 --test-class 从 test_catalog 派生")
    # v7.7.1 P0-2：冷启动豁免。全新 target 还没有 find，方向闸会堵死第一条意图。
    pid.add_argument("--cold-start", action="store_true",
                     help="冷启动：允许在没有任何 find/finding/lead 时派第一条意图（audit 会标记）")
    pic = isub.add_parser("claim")
    pic.add_argument("--id", required=True)
    pic.add_argument("--agent", required=True)
    pic.add_argument("--ttl", type=int, default=300,
                     help="租约秒数，默认 300；0 表示显式不自动过期")
    picn = isub.add_parser("claim-next")
    picn.add_argument("--agent", required=True)
    picn.add_argument("--ttl", type=int, default=300,
                      help="租约秒数，默认 300；0 表示显式不自动过期")
    picn.add_argument("--test-class", default="")
    picn.add_argument("--timeout", type=int, default=0,
                      help="没有可领 intent 时最多等几秒；0=只扫一遍")
    picn.add_argument("--poll", type=float, default=0.5)
    piw = isub.add_parser("wait")
    piw.add_argument("--timeout", type=int, default=60)
    piw.add_argument("--poll", type=float, default=1.0)
    piw.add_argument("--test-class", default="")
    pih = isub.add_parser("heartbeat")
    pih.add_argument("--id", required=True)
    pih.add_argument("--agent", required=True)
    pih.add_argument("--ttl", type=int, default=None,
                     help="续租秒数，默认 300；0 表示显式不续租（会立即成为孤儿）")
    pir = isub.add_parser("release")
    pir.add_argument("--id", required=True)
    pir.add_argument("--agent", required=True)
    pir.add_argument("--force", action="store_true",
                     help="修僵尸用：Leader 强制放回，必须配 --reason")
    pir.add_argument("--reason", default="")
    pirp = isub.add_parser("reap",
                           help="Leader 回收僵尸 running intent（默认仅租约过期/无租约）")
    pirp.add_argument("--id", default="", help="只回收指定 intent；不传则扫描全部")
    pirp.add_argument("--max-attempts", type=int, default=3)
    pirp.add_argument("--force", action="store_true",
                      help="Leader 强制回收未过期租约（必须配 --reason）")
    pirp.add_argument("--reason", default="")
    pirp.add_argument("--by", default="Leader")
    pif = isub.add_parser("finish")
    pif.add_argument("--id", required=True)
    pif.add_argument("--state", choices=["done", "exhausted", "blocked", "stopped"],
                     required=True)
    pif.add_argument("--reason", default="")
    pif.add_argument("--verdict", default="")
    pif.add_argument("--evidence", action="append", default=[])
    pif.add_argument("--tried", action="append", default=[])
    pif.add_argument("--remaining", default="")
    pif.add_argument("--blocked-by", dest="blocked_by", default="")
    pif.add_argument("--summary", default="",
                     help="结构化收尾摘要；省略时服务端按证据/图节点生成自动摘要")
    pif.add_argument("--coverage-ref", dest="coverage_refs", action="append", default=[],
                     help="覆盖引用（A2 落地前仅登记请求值，返回 coverage_unavailable）")
    pif.add_argument("--agent", required=True)
    pip = isub.add_parser("pause", help="暂停一个意图（低收益/遥遥无期时先暂停）")
    pip.add_argument("--id", required=True)
    pip.add_argument("--reason", default="")
    pip.add_argument("--by", default="Planner")
    pir2 = isub.add_parser("resume", help="恢复 paused 意图；可同时追加预算")
    pir2.add_argument("--id", required=True)
    pir2.add_argument("--reason", default="")
    pir2.add_argument("--by", default="Planner")
    pir2.add_argument("--extend", type=int, default=0,
                      help="恢复时顺便追加配额（接近突破时用）")
    pib = isub.add_parser("budget", help="调整单个 intent 的预算配额（--set/--extend）")
    pib.add_argument("--id", required=True)
    pib.add_argument("--set", dest="budget_set", type=int, default=None)
    pib.add_argument("--extend", type=int, default=None)
    pib.add_argument("--reason", default="")
    pib.add_argument("--by", default="Planner")
    pib.add_argument("--resume", action="store_true",
                     help="调整后把 paused 恢复为 open")
    pihold = isub.add_parser("hold", help="结构化持守/禁止领取硬闸（--release 解除）")
    pihold.add_argument("--id", required=True)
    pihold.add_argument("--reason", default="")
    pihold.add_argument("--by", default="Planner")
    pihold.add_argument("--ref", default="")
    pihold.add_argument("--release", action="store_true")
    pidg = isub.add_parser("dag")
    pidg.add_argument("--id", required=True)
    pish = isub.add_parser("show", help="只读查看单条 intent 详情与配额用量")
    pish.add_argument("--id", required=True)
    pil = isub.add_parser("list", help="只读列出 intent（id/state/owner/summary/预算）")
    pil.add_argument("--state", default="",
                     choices=["", "open", "running", "paused", "blocked", "done",
                              "exhausted", "stopped"])
    pil.add_argument("--goal", default="")
    pil.add_argument("--owner", default="")
    pil.add_argument("--json", action="store_true")

    ptr = sub.add_parser("trace")
    tsub = ptr.add_subparsers(dest="trace_cmd", required=True)
    pta = tsub.add_parser("add")
    pta.add_argument("--intent", default="")
    pta.add_argument("--kind", choices=["observation", "dead_end", "next_idea"],
                     default="observation")
    pta.add_argument("--text", required=True)
    pta.add_argument("--evidence", default="")
    pta.add_argument("--agent", default="worker")
    pts = tsub.add_parser("search")
    pts.add_argument("--query", default="")
    pts.add_argument("--limit", type=int, default=10)

    pex = sub.add_parser("expand")
    xsub = pex.add_subparsers(dest="expand_cmd", required=True)
    pxl = xsub.add_parser("list")
    pxl.add_argument("--finding", default="")
    pxd = xsub.add_parser("dispatch")
    pxd.add_argument("--id", required=True)
    pxd.add_argument("--agent", default="worker")

    plead = sub.add_parser("lead")
    lsub = plead.add_subparsers(dest="lead_cmd", required=True)
    pla = lsub.add_parser("add")
    pla.add_argument("--text", required=True)
    pla.add_argument("--source", choices=["evidence", "fact", "finding", "action"],
                     default="evidence")
    pla.add_argument("--parent", action="append", default=[])
    pla.add_argument("--asset", action="append", default=[])
    pla.add_argument("--priority", type=int, default=0)
    pla.add_argument("--note", default="")
    pla.add_argument("--by", default="worker")
    pll = lsub.add_parser("list")
    pll.add_argument("--state", default="open")
    pll.add_argument("--limit", type=int, default=200)
    plc = lsub.add_parser("consume")
    plc.add_argument("--id", required=True)
    plc.add_argument("--intent", default="")
    pld = lsub.add_parser("drop")
    pld.add_argument("--id", required=True)
    pld.add_argument("--reason", required=True)

    pchain = sub.add_parser("chain")
    csub = pchain.add_subparsers(dest="chain_cmd", required=True)
    pca = csub.add_parser("add")
    pca.add_argument("--title", required=True)
    pca.add_argument("--goal", default="")
    pca.add_argument("--steps", required=True, help="a|b|c")
    pca.add_argument("--by", default="planner")
    pcl = csub.add_parser("list")
    pcl.add_argument("--state", default="")
    pcs = csub.add_parser("step")
    pcs.add_argument("--id", required=True)
    pcs.add_argument("--done", action="store_true")
    pcs.add_argument("--index", type=int, default=None)
    pce = csub.add_parser("export", help="P1-15：导出链为 Markdown（depth>=3 才算完整链）")
    pce.add_argument("--id", required=True)
    pce.add_argument("--out", default="")
    pcc = csub.add_parser("converge", help="P1-16：关闭已完成链、列出停滞链")
    pcc.add_argument("--stale-hours", dest="stale_hours", type=float, default=24.0)

    ph = sub.add_parser("hint")
    hsub = ph.add_subparsers(dest="hint_cmd", required=True)
    pha = hsub.add_parser("add")
    pha.add_argument("--text", required=True)
    pha.add_argument("--by", default="leader")

    pst = sub.add_parser("steer")
    pst.add_argument("--text", required=True)
    pst.add_argument("--by", default="human")

    pv = sub.add_parser("verify")
    pv.add_argument("--finding", required=True)
    pv.add_argument("--by", required=True)
    pv.add_argument("--result", choices=["confirm", "dismiss", "inconclusive"],
                    default="",
                    help="confirm=证实；dismiss=证伪（必须给 --note）；inconclusive=证据不足，落 open_proof_gap")
    pv.add_argument("--mode", choices=["normal", "mutate"], default="normal")
    pv.add_argument("--url", default="")
    pv.add_argument("--param", default="")
    pv.add_argument("--payload", default="")
    pv.add_argument("--marker", default="")
    pv.add_argument("--expect-status", type=int, default=200)
    pv.add_argument("--evidence", action="append", default=[],
                    help="normal 模式必填；mutate 模式由变体自动生成证据")
    pv.add_argument("--note", default="")
    pv.add_argument("--severity", default="",
                    choices=["", "critical", "high", "medium", "low", "info"],
                    help="Verifier 复核定级（写入 severity_reviewed，与初报/自动规则的差异会留审计）")
    pv.add_argument("--related-intent-id", default="",
                    help="可选来源意图 id（纯归因写入 verification，不做 owner 校验）")

    psk = sub.add_parser("skill")
    ssub = psk.add_subparsers(dest="skill_cmd", required=True)
    psl = ssub.add_parser("list")
    psl.add_argument("--scope", choices=["all", "builtin", "target", "cards"], default="")
    psl.add_argument("--role", default="")
    psl.add_argument("--format", choices=["card", "package", "reference"], default="")
    psr = ssub.add_parser("route")
    psr.add_argument("--scenario", required=True)
    psr.add_argument("--role", default="")
    psr.add_argument("--top", type=int, default=3)
    psr.add_argument("--broker", action="store_true")
    psa = ssub.add_parser("add")
    src = psa.add_mutually_exclusive_group(required=True)
    src.add_argument("--source", default="")
    src.add_argument("--text", default="")
    psa.add_argument("--name", default="")
    psa.add_argument("--format", choices=["card", "package", "reference"], default="")
    psa.add_argument("--trust", choices=["user", "external", "builtin"], default="user")
    psa.add_argument("--roles", default="planner,worker")
    psa.add_argument("--confirm", action="store_true")
    psa.add_argument("--replace", action="store_true")
    psh = ssub.add_parser("show")
    psh.add_argument("--id", required=True)
    psh.add_argument("--level", choices=["card", "section", "full"], default="card")
    psh.add_argument("--max-lines", dest="max_lines", type=int, default=120)
    psh.add_argument("--heading", default="")
    pslg = ssub.add_parser("log")
    pslg.add_argument("--intent", default="")
    pslg.add_argument("--skill", default="")
    pslg.add_argument("--version", default="")
    pslg.add_argument("--level", default="card")
    pslg.add_argument("--agent", default="")
    psd = ssub.add_parser("disable")
    psd.add_argument("--id", required=True)
    ssub.add_parser("summary")
    ssub.add_parser("matrix", help="v8.3.3 R3：能力矩阵 test_class × (oracle/catalog/card)")
    psc = ssub.add_parser("check")
    psc.add_argument("--package", required=True)

    pbr = sub.add_parser("brief")
    pbr.add_argument("--role", choices=["leader", "planner", "worker", "verifier"], required=True)
    pbr.add_argument("--intent", default="")
    pbr.add_argument("--finding", default="")
    pbr.add_argument("--scenario", default="")
    pbr.add_argument("--top", type=int, default=3)

    psc = sub.add_parser("sidecar", help="sidecar 进程管理（start/status/stop/logs）")
    ssub = psc.add_subparsers(dest="sidecar_cmd", required=True)
    pss = ssub.add_parser("start")
    pss.add_argument("--workers", type=int, default=3)
    pss.add_argument("--backend", choices=["auto", "openai", "fake"], default="auto")
    pss.add_argument("--interval", type=float, default=1.0)
    pss.add_argument("--model", default="")
    pss.add_argument("--base-url", default="")
    pss.add_argument("--allow-fake", action="store_true",
                     help="没有模型后端时也启动 FakeLLM（只验证角色，不发真实请求）")
    ssub.add_parser("status")
    pst = ssub.add_parser("stop")
    pst.add_argument("--yes", action="store_true")
    psl = ssub.add_parser("logs")
    psl.add_argument("--lines", type=int, default=40)

    pm = sub.add_parser("mission")
    msub = pm.add_subparsers(dest="mission_cmd", required=True)
    pmi = msub.add_parser("init")
    pmi.add_argument("--file", required=True)
    pmi.add_argument("--confirm", action="store_true")
    pmi.add_argument("--replace", action="store_true")
    pmi.add_argument("--workers", type=int, default=1,
                     help="Worker 池大小；默认 1，bootstrap 用 3")
    msub.add_parser("show")
    pmb = msub.add_parser("bootstrap")
    pmb.add_argument("--file", default="",
                     help="MISSION.md 路径；省略时复用 <target>/MISSION.md，没有则按 scope 自动生成最小任务单")
    pmb.add_argument("--objective", default="",
                     help="轻启动自动生成 MISSION.md 时的目标说明（可选）")
    pmb.add_argument("--scope", action="append", default=[],
                     help="首次启动可直接建 target：精确 host:port（可重复）；已有 scope.json 时忽略")
    pmb.add_argument("--lab", action="store_true",
                     help="配合 --scope：本地靶场标记（仅回环地址可用）")
    pmb.add_argument("--min-gap", type=float, default=None,
                     help="配合 --scope：最小请求间隔（秒）")
    pmb.add_argument("--scheme", default="",
                     help="配合 --scope：默认协议 http/https（可选）")
    pmb.add_argument("--allow-write", action="store_true",
                     help="配合 --scope：显式允许写方法（默认只读 GET/HEAD/OPTIONS）")
    pmb.add_argument("--brief", action="store_true",
                     help="精简输出：省略子角色 prompt 重复正文（保留 prompt_file/must_run/neutral_prompt）")
    pmb.add_argument("--workers", type=int, default=2)
    pmb.add_argument("--ttl", type=int, default=roles_runtime.DEFAULT_TTL)
    pmb.add_argument("--session", default="")
    pmb.add_argument("--force", action="store_true")
    pmb.add_argument("--replace", action="store_true")
    pmb.add_argument("--no-campaign", dest="no_campaign", action="store_true",
                     help="只出角色卡，不启动持续编排状态机（调试用）")
    pmb.add_argument("--sidecar", dest="sidecar", action="store_true", default=None,
                     help="显式启用 sidecar 自动驾驶（需要模型后端）；默认 host 模式")
    pmb.add_argument("--host", dest="sidecar", action="store_false",
                     help="宿主驱动（默认）；不需要 sidecar/模型 key")
    pmb.add_argument("--no-sidecar", dest="sidecar", action="store_false",
                     help="兼容别名，等同于 --host")
    pmb.add_argument("--sidecar-backend", dest="sidecar_backend",
                     choices=["auto", "openai", "fake"], default="auto")
    pmb.add_argument("--sidecar-workers", dest="sidecar_workers", type=int, default=0,
                     help="0=用 --workers")
    pmb.add_argument("--sidecar-allow-fake", dest="sidecar_allow_fake",
                     action="store_true",
                     help="显式允许 FakeLLM sidecar（只验证角色，不发真实请求）")
    pml = msub.add_parser("legacy-migrate")
    pml.add_argument("--by", required=True, help="预登记的人类签名")
    pml.add_argument("--reason", required=True, help="为什么允许旧任务继续")
    pmsp = msub.add_parser("spawn-plan")
    pmsp.add_argument("--ttl", type=int, default=roles_runtime.DEFAULT_TTL)
    pmsp.add_argument("--session", default="")
    pmsp.add_argument("--force", action="store_true",
                      help="已有有效 receipt 时强制全量重置（旧 token 全部失效）")
    pmsp.add_argument("--workers", type=int, default=0,
                      help="Worker 池大小；0=用 mission.worker_pool 或 1，最大 8")
    pmsp.add_argument("--verifiers", type=int, default=0,
                      help="Verifier 池大小；0=1，最大 2（双人复核）")
    pmsp.add_argument("--short", action="store_true",
                      help="v8.2.1 C-1：短任务减并发（Planner+Worker-1+Verifier），不减复核")
    pmc = msub.add_parser("check")
    pmc.add_argument("--allow-draft", action="store_true")
    pmc.add_argument("--runtime", action="store_true")
    pmbv = msub.add_parser("budget-view", help="v8.2.1 C-4：Planner 预算可见性")
    pmbv.add_argument("--value", choices=list(mission.BUDGET_VIEWS), default="")
    pmbv.add_argument("--by", default="")
    pmbud = msub.add_parser("budget")
    pmbud.add_argument("--set", dest="budget_set", type=int, default=0)
    pmbud.add_argument("--by", dest="budget_by", default="")
    pmbud.add_argument("--source", default="")
    pmbud.add_argument("--reason", default="", help="--source 的别名，便于修复提示直接复用")
    # v7.7.0 B2：解析草稿，不落盘；给 Leader 展示成可编辑列表用
    pmp = msub.add_parser("parse")
    pmp.add_argument("--file", required=True)

    # v8.1.1 P2：预算单源与总账（mission 权威；fork 树汇总）
    pbud = sub.add_parser("budget", help="预算：set（mission 权威双写）/ total（fork 树总账）")
    bsub = pbud.add_subparsers(dest="budget_cmd", required=True)
    pbs = bsub.add_parser("set")
    pbs.add_argument("--value", type=int, required=True)
    pbs.add_argument("--by", default="")
    pbs.add_argument("--source", default="")
    pbs.add_argument("--reason", default="", help="--source 的别名，便于修复提示直接复用")
    pbt = bsub.add_parser("total")
    pbt.add_argument("--json", action="store_true")

    # v8.1.1 P2：按攻击向量 fork 独立副本（独立预算 / 独立角色计划）
    pfk = sub.add_parser("fork", help="按向量 fork 一份干净副本")
    pfk.add_argument("--vector", required=True)
    pfk.add_argument("--budget", type=int, default=0)
    pfk.add_argument("--by", default="")
    pfk.add_argument("--source", default="")
    pfk.add_argument("--workers", type=int, default=1)

    pm = sub.add_parser("msg")
    msub = pm.add_subparsers(dest="msg_cmd", required=True)
    pms = msub.add_parser("send")
    pms.add_argument("--to", required=True,
                     help="Planner / Worker / Leader / Verifier / all")
    pms.add_argument("--kind", default="note",
                     choices=list(msg.KINDS))
    pms.add_argument("--text", default="")
    pms.add_argument("--text-file", default="",
                     help="从 UTF-8 文件读正文，避免 shell 引号/中文转义")
    pms.add_argument("--ref", default="")
    pms.add_argument("--hold", action="store_true",
                     help="kind=directive 时同时把 --intent-ids 落成结构化持守硬闸（禁止领取）")
    pms.add_argument("--intent-ids", nargs="*", default=[])
    pmi = msub.add_parser("inbox")
    pmi.add_argument("--agent", default="")
    pmi.add_argument("--since", type=int, default=None)
    pmi.add_argument("--limit", type=int, default=50)
    pmi.add_argument("--peek", action="store_true",
                     help="不推进游标，只看一眼")
    pma = msub.add_parser("ack")
    pma.add_argument("--id", required=True, help="directive id")
    pma.add_argument("--intent-ids", nargs="*", default=[])
    pma.add_argument("--text", default="")
    pmm = msub.add_parser("mark-read",
                          help="显式确认已读并推进游标（--seq 或 --ref）")
    pmm.add_argument("--agent", default="")
    pmm.add_argument("--seq", type=int, default=0)
    pmm.add_argument("--ref", default="")
    pmm.add_argument("--note", default="")

    prole = sub.add_parser("role")
    rsub = prole.add_subparsers(dest="role_cmd", required=True)
    rsub.add_parser("list")
    prs = rsub.add_parser("show")
    prs.add_argument("--role", required=True)
    prc = rsub.add_parser("check")
    prc.add_argument("--role", required=True)
    prc.add_argument("--cmd", dest="role_command", required=True)
    prh = rsub.add_parser("hello")
    prh.add_argument("--role", dest="role_name", required=True,
                     help="Planner / Worker（单池）/ Worker-N / Verifier")
    prh.add_argument("--agent", required=True)
    # v7.7.1 P0-5：--resume 时不需要 nonce，改为运行时校验。
    prh.add_argument("--nonce", default="",
                     help="启动卡上的 nonce；用 --resume 时可省略")
    prh.add_argument("--session", default="")
    prh.add_argument("--ttl", type=int, default=0)
    prh.add_argument("--resume", action="store_true",
                     help="收据未过期时用同一 agent/session 重新取回 token（旧 token 作废）")
    prh.add_argument("--pid", type=int, default=0,
                     help="角色进程 PID；由 sidecar.role_main 传入，手工 shell 留空")
    prh.add_argument("--show-token", action="store_true",
                     help="显式返回明文 token（默认只回 token_fingerprint，不落终端日志）")
    prhb = rsub.add_parser("heartbeat")
    prhb.add_argument("--token", default="")
    prhb.add_argument("--ttl", type=int, default=0)
    prfr = rsub.add_parser("refresh", help="v8.1.1 P8：原地续签 token（不换 token，只延有效期）")
    prfr.add_argument("--token", default="")
    prfr.add_argument("--ttl", type=int, default=0)
    prr = rsub.add_parser("release")
    prr.add_argument("--token", default="")
    prt = rsub.add_parser("rotate")
    prt.add_argument("--role", dest="rotate_role", required=True,
                     help="Planner / Worker（单池）/ Worker-N / Verifier")
    prt.add_argument("--agent", default="")
    prt.add_argument("--session", default="")
    prt.add_argument("--ttl", type=int, default=0)
    prl = rsub.add_parser("add-lane",
                          help="v8.1.2 P0-2：增量扩容 Worker lane，不动旧 token")
    prl.add_argument("--n", type=int, default=1)
    prl.add_argument("--ttl", type=int, default=0)
    prl.add_argument("--session", default="")
    rsub.add_parser("status")
    prcp = rsub.add_parser("checkpoint", help="v8.4：写角色上下文检查点（planner-summary / worker-summary）")
    prcp.add_argument("--kind", default="summary")
    prcp.add_argument("--text", required=True)
    prcp.add_argument("--count", type=int, default=0)

    ps = sub.add_parser("scope-check")
    ps.add_argument("--url", required=True)
    ps.add_argument("--method", default="GET")
    ps.add_argument("--role", default="")

    # v7.9.2 WP4：scope 扩展必须走带授权引用的显式入口。
    psc = sub.add_parser("scope")
    ssc = psc.add_subparsers(dest="scope_cmd", required=True)
    psa = ssc.add_parser("add")
    psa.add_argument("--host", required=True, help="精确 host:port")
    psp = ssc.add_parser("policy", help="P0-6r：每 host 的路径/方法/角色策略")
    psp.add_argument("action", choices=["set", "list", "compile", "explain"])
    psp.add_argument("--host", default="")
    psp.add_argument("--url", default="", help="explain 用：完整 URL")
    psp.add_argument("--method", default="GET", help="explain 用：HTTP 方法")
    psp.add_argument("--policy-role", default="", help="explain 用：调用角色")
    psp.add_argument("--include-paths", nargs="*", default=None)
    psp.add_argument("--exclude-paths", nargs="*", default=None)
    psp.add_argument("--methods", nargs="*", default=None)
    psp.add_argument("--roles", nargs="*", default=None)
    pscp = ssc.add_parser("compile", help="v8.1.3：MISSION → constraints 预演/落盘")
    pscp.add_argument("--file", default=None, help="MISSION 文件；缺省用 target 下的")
    pscp.add_argument("--dry-run", dest="dry_run", action="store_true",
                      help="只演算，不写 constraints.json（默认行为）")
    pscp.add_argument("--apply", action="store_true", help="确认后写入 constraints.json")

    # v7.9.2 WP7：trace 轮转/清空必须留审计事件，禁止手工删移。
    pwd = sub.add_parser("watchdog")
    wsub = pwd.add_subparsers(dest="watchdog_cmd", required=True)
    pwr = wsub.add_parser("reset")
    pwr.add_argument("--reason", required=True)
    pwr.add_argument("--by", dest="reset_by", default="")
    wsub.add_parser("status")

    pcc = sub.add_parser("can-close")
    pcc.add_argument("--goal", default="")
    pcc.add_argument("--require-clean", dest="require_clean", action="store_true",
                     help="v8.1.1 P6：close=false 时附前 5 条硬阻塞与修复命令（退出码 3）")

    prp = sub.add_parser("report")
    prp.add_argument("--format", default=None)
    prp.add_argument("--out", default=None)
    prp.add_argument("--with-residual", action="store_true",
                     help="P6：未达可交付时仍生成报告，并在正文最前插入 RESIDUAL BLOCKERS 段")

    pia = sub.add_parser("inject-auth")
    pia.add_argument("--cookie", action="append", default=[])
    pia.add_argument("--header", action="append", default=[])
    pia.add_argument("--host", default="")
    pia.add_argument("--slot", default="", help="P4：写入 host#slot，例如 admin/merchant1")

    pg = sub.add_parser("goals")
    gsub2 = pg.add_subparsers(dest="goals_cmd")
    pg2list = gsub2.add_parser("list", help="列出全部目标")
    pg2list.add_argument("--json", action="store_true")
    pg2show = gsub2.add_parser("show", help="查看单个目标")
    pg2show.add_argument("--id", required=True)
    pg = sub.add_parser("goal")
    gsub = pg.add_subparsers(dest="goal_cmd", required=True)
    pga = gsub.add_parser("add")
    pga.add_argument("--text", required=True)
    pga.add_argument("--metric", default="")
    pga.add_argument("--vulnclass", default="",
                     help="漏洞类枚举，取值见 mission.VULN_CLASSES")
    pga.add_argument("--condition", default="",
                     help="可判定条件；没有条件的目标永远关不掉")
    pge = gsub.add_parser("edit")
    pge.add_argument("--id", required=True)
    pge.add_argument("--text", default=None)
    pge.add_argument("--metric", default=None)
    pgcl = gsub.add_parser("close")
    pgcl.add_argument("--id", required=True)
    pgcl.add_argument("--status", choices=["met", "abandoned"], default="met")
    pgcl.add_argument("--reason", default="")
    pgcl.add_argument("--evidence", action="append", default=[])
    pgcl.add_argument("--by", default="")
    pglist = gsub.add_parser("list")
    pglist.add_argument("--json", action="store_true")
    pgsh = gsub.add_parser("show")
    pgsh.add_argument("--id", required=True)
    pid = sub.add_parser("idle")
    isub = pid.add_subparsers(dest="idle_cmd", required=True)
    pib = isub.add_parser("bump")
    pib.add_argument("--who-role", dest="who_role", default="Worker")
    pib.add_argument("--who-agent", dest="who_agent", default="")
    pib.add_argument("--note", default="")
    pir = isub.add_parser("reset")
    pir.add_argument("--who-role", dest="who_role", default="Worker")
    pir.add_argument("--who-agent", dest="who_agent", default="")
    pir.add_argument("--reason", default="")
    isub.add_parser("show")

    pgc = sub.add_parser("close-goal")
    pgc.add_argument("--id", required=True)
    pgc.add_argument("--by", default="")
    pgc.add_argument("--status", choices=["met", "abandoned"], default="met")
    pgc.add_argument("--reason", default="")
    pgc.add_argument("--evidence", action="append", default=[])

    sub.add_parser("tools")
    pcov = sub.add_parser("coverage", help="P1-5：端点×类×角色覆盖矩阵；可管理覆盖口径 profile")
    pcov.add_argument("--json", action="store_true")
    # v8.4.0 P2-2：覆盖口径 profile（web/static），静态站/单表单不按 REST 参数面硬卡收口。
    pcov_sub = pcov.add_subparsers(dest="coverage_cmd", required=False)
    pcov_sub.add_parser("show", help="显示当前覆盖矩阵")
    ppcp = pcov_sub.add_parser("profile", help="查看或设置 coverage_profile(web/static)")
    ppcp.add_argument("--set", dest="profile_mode", default="", help="static 或 web")
    ppcp.add_argument("--reason", default="", help="设置 static 时必须说明原因（写入 target.json 审计）")
    ppcp.add_argument("--by", default="", help="操作者标识，默认 user")
    sub.add_parser("cost", help="P1-19：按 intent 归因探针/字节/时延")
    sub.add_parser("timebox", help="P1-7r：铺面/补证阶段")
    pdig = sub.add_parser("digest", help="P1-18：跨轮次 digest")
    pdig.add_argument("--write", action="store_true")
    ppay = sub.add_parser("payload", help="P2-23：按测试类推荐 payload 变体")
    ppsub = ppay.add_subparsers(dest="payload_cmd", required=True)
    ppsub.add_parser("list")
    ppr = ppsub.add_parser("recommend")
    ppr.add_argument("--class", dest="test_class", required=True)
    ppr.add_argument("--limit", type=int, default=3)
    sub.add_parser("doctor", help="P2-16：gate/campaign/role/network 分层自检")
    prec = sub.add_parser("recon", help="P2-13：内置侦察入口（crawl/ingest/show/coverage/suggest）")
    rsub = prec.add_subparsers(dest="recon_cmd", required=True)
    for _name in ("crawl", "ingest", "show", "coverage", "suggest"):
        _p = rsub.add_parser(_name)
        _p.add_argument("--max-pages", type=int, default=0)
        _p.add_argument("--max-depth", type=int, default=0)
        _p.add_argument("--max-endpoints", type=int, default=0)
        _p.add_argument("--write", action="store_true")
    pres = sub.add_parser("resume", help="P1-9：复用原 token 断点续跑（不重 hello）")
    pres.add_argument("--role", required=True)
    pres.add_argument("--token", default="")
    pres.add_argument("--agent", default="")
    pfl = sub.add_parser("finding", help="P1-15：生命周期与复测")
    fsub = pfl.add_subparsers(dest="finding_cmd", required=True)
    pfls = fsub.add_parser("lifecycle")
    pfls.add_argument("--id", required=True)
    pfls.add_argument("--to", choices=["open", "confirmed", "reported", "fixed", "retested"])
    pfls.add_argument("--by", default="Leader")
    pfls.add_argument("--note", default="")
    pflt = fsub.add_parser("retest")
    pflt.add_argument("--id", required=True)
    pflt.add_argument("--by", default="Verifier")
    pflt.add_argument("--url", default="")
    pflt.add_argument("--marker", default="")
    pflt.add_argument("--expect-status", type=int, default=200)
    prep = sub.add_parser("repair")
    prep.add_argument("--orphans", action="store_true",
                      help="回收租约过期的 running intent（僵尸回收）")
    penv = sub.add_parser("env", help="只读运行时上下文：解释器/根目录/目标/shell")
    penv.add_argument("--json", action="store_true", help="兼容宿主统一加 --json")

    pc = sub.add_parser("constraint")
    csub = pc.add_subparsers(dest="constraint_cmd", required=True)
    pca = csub.add_parser("add")
    pca.add_argument("--kind", required=True, choices=list(constraints.KINDS))
    pca.add_argument("--value", required=True)
    pca.add_argument("--side", choices=["allow", "deny"], default="deny")
    pca.add_argument("--why", default="")
    pca.add_argument("--source", default="human")
    pca.add_argument("--exception", action="store_true",
                     help="v8.0.6：allow 侧例外放行——只在 deny 命中时覆盖一次，不收窄范围"
                          "（v8.1.1：allow 的 path/host/filename 默认即 exception）")
    pca.add_argument("--scope-allow", action="store_true",
                     help="v8.1.1：显式声明这是范围收窄规则（不是例外）——会拒绝不匹配的请求")
    pca.add_argument("--write-auth", action="store_true",
                     help="v8.3.0：标记为写授权声明；写方法必须落在授权集合内")
    csub.add_parser("lint", help="v8.1.1：体检 allow 侧是否误写成收窄")
    pcauth = csub.add_parser(
        "authorize-scope",
        help="v8.4：人工确认后，把 scope host_policy 允许的 method+path 落为可审计 deny 例外")
    pcauth.add_argument("--host", required=True)
    pcauth.add_argument("--method", default="POST")
    pcauth.add_argument("--path", required=True)
    pcauth.add_argument("--by", required=True)
    pcauth.add_argument("--quote", required=True)
    pcauth.add_argument("--note", default="")
    csub.add_parser("list")
    pcr = csub.add_parser("rm")
    pcr.add_argument("--kind", default=None)
    pcr.add_argument("--value", default=None)
    pcr.add_argument("--index", type=int, default=None)
    pce = csub.add_parser("eval")
    pce.add_argument("--act-kind", default="http")
    pce.add_argument("--method", default="GET")
    pce.add_argument("--url", default="")
    pce.add_argument("--path", default="")
    pce.add_argument("--filename", default="")
    pce.add_argument("--body", default="",
                     help="v8.3.3 R3：待评估请求体（JSON/form 字符串）")
    csub.add_parser("pending", help="P2-21：列出待人工裁决的 allow/deny 冲突")
    pcres = csub.add_parser("resolve", help="P2-21：人工裁决冲突（必须给 --by/--quote）")
    pcres.add_argument("--id", required=True)
    pcres.add_argument("--action", required=True,
                       choices=["keep", "drop-allow", "drop-deny"])
    pcres.add_argument("--by", required=True)
    pcres.add_argument("--quote", required=True)
    pcres.add_argument("--note", default="")

    # v8.1.3：并发授权的人工审批流（AI 只能申请，不能自批）
    pg = sub.add_parser("grant", help="并发授权：request 申请 / approve 人批 / add 人已口头批")
    gsub = pg.add_subparsers(dest="grant_cmd", required=True)
    gq = gsub.add_parser("request", help="AI 发起申请（不生效，等人批）")
    gq.add_argument("--lanes", type=int, default=3)
    gq.add_argument("--ttl", type=int, default=600)
    gq.add_argument("--purpose", required=True)
    gq.add_argument("--requested-by", default="AI")
    gq.add_argument("--note", default="")
    ga = gsub.add_parser("approve", help="人批准一条 pending 申请（必须给原话）")
    ga.add_argument("--id", required=True)
    ga.add_argument("--by", required=True)
    ga.add_argument("--quote", required=True)
    gd = gsub.add_parser("add", help="人已说'新增 N 路'时，代录其原话")
    gd.add_argument("--lanes", type=int, required=True)
    gd.add_argument("--ttl", type=int, default=600)
    gd.add_argument("--by", required=True)
    gd.add_argument("--quote", required=True)
    gd.add_argument("--purpose", default="人工口头批准")
    gd.add_argument("--note", default="")
    gr = gsub.add_parser("revoke", help="人撤销授权")
    gr.add_argument("--id", required=True)
    gr.add_argument("--by", required=True)
    gr.add_argument("--quote", required=True)
    gsub.add_parser("status")

    # v8.1.3 P0-4：可控前置状态夹具
    pf = sub.add_parser("fixture", help="状态夹具：init/apply/verify/rollback/list")
    fsub = pf.add_subparsers(dest="fixture_cmd", required=True)
    fsub.add_parser("list")
    fi = fsub.add_parser("init")
    fi.add_argument("--name", required=True)
    fi.add_argument("--force", action="store_true")
    fa = fsub.add_parser("apply")
    fa.add_argument("--name", required=True)
    fa.add_argument("--force", action="store_true", help="已有 state 时先 rollback 再重放")
    fa.add_argument("--dry-run", dest="dry_run", action="store_true")
    fa.add_argument("--base-url", dest="base_url", default="")
    fv = fsub.add_parser("verify")
    fv.add_argument("--name", required=True)
    fr = fsub.add_parser("rollback")
    fr.add_argument("--name", required=True)
    fsub.add_parser("residue", help="v8.4.2 P2-01：收尾残留核对（夹具/spawn 卡/残留）")

    # v8.1.3 P1-13：资源基线快照 + 事后 diff
    pbl = sub.add_parser("baseline", help="资源基线：capture/diff（读 baseline.yaml）")
    blsub = pbl.add_subparsers(dest="baseline_cmd", required=True)
    blc = blsub.add_parser("capture")
    blc.add_argument("--resources", default="", help="逗号分隔的资源名；空=全部")
    blc.add_argument("--base-url", dest="base_url", default="")
    blc.add_argument("--out", default="")
    bld = blsub.add_parser("diff")
    bld.add_argument("--resources", default="")
    bld.add_argument("--base-url", dest="base_url", default="")
    blsub.add_parser("status")

    # v8.1.1 P4：把"这是墙"从启发式升级为人工确认的 baseline（不发包）
    pfp = sub.add_parser("fingerprint", help="响应指纹基线：learn 登记拦截页/登录墙/SPA 回退")
    fpsub = pfp.add_subparsers(dest="fingerprint_cmd", required=True)
    pfpl = fpsub.add_parser("learn")
    pfpl.add_argument("--kind", required=True, choices=list(fingerprint.WALL_KINDS))
    pfpl.add_argument("--evidence", required=True,
                      help="证据文件（target 内相对路径或绝对路径）")
    pfpl.add_argument("--url", default="")
    pfpl.add_argument("--note", default="")
    fpsub.add_parser("list")

    # v8.3.3 R5：证据运维（GC / PII 审计）
    pev = sub.add_parser("evidence", help="证据运维：gc")
    evsub = pev.add_subparsers(dest="evidence_cmd", required=True)
    pevgc = evsub.add_parser("gc", help="清理过期证据，删除前保留 sha256 清单")
    pevgc.add_argument("--older-than", default="30d",
                       help="过期阈值：30d / 12h / 60s / 10m / 2w")
    pevgc.add_argument("--keep-hash", action="store_true",
                       help="删除前把 sha256 写入 evidence-gc-log.jsonl")
    pevgc.add_argument("--dry-run", action="store_true")
    pevgc.add_argument("--clean-temp", action="store_true",
                       help="同时清理 target 内陈旧的 *.tmp* 临时文件（SO-5）")
    paud = sub.add_parser("audit", help="审计：pii")
    asub = paud.add_subparsers(dest="audit_cmd", required=True)
    asub.add_parser("pii", help="列出 evidence/ 中 PII 正则命中的文件")

    args = ap.parse_args(_normalize_global_options(sys.argv[1:]))

    raw_target = str(args.target or "").strip()
    raw_project = str(getattr(args, "project", "") or "").strip()
    if raw_target or raw_project:
        resolved = runtime_env.resolve_target_arg(
            target=raw_target or None,
            project=raw_project or None,
        )
        args.target = str(resolved) if resolved else ""
    else:
        args.target = ""

    if args.cmd == "env":
        import tempfile
        tgt = (str(Path(target_paths.target_dir(args.target)).resolve())
               if str(args.target or "").strip() else "")
        shell = ("powershell" if sys.platform == "win32" else "posix")
        ws_root = str(runtime_env.library_root())
        payload = {
            "schema": "body-env/v1", "ok": True,
            "python": PYTHON,
            "root": str(ROOT),
            "app_home": str(runtime_env.app_home()),
            "workspace": ws_root,
            "config_path": str(runtime_env.config_path()),
            "target": tgt,
            "project": Path(tgt).name if tgt else raw_project,
            "platform": sys.platform,
            "shell": shell,
            "sep": os.sep,
            "tempdir": tempfile.gettempdir(),
            "body_argv": [PYTHON, str(ROOT / "body.py")],
            "target_argv": ["--target", tgt] if tgt else [],
            "env": {"APF_HOME": str(ROOT),
                    "APF_WORKSPACE": ws_root,
                    "APF_TARGET": tgt,
                    "APF_PROJECT": Path(tgt).name if tgt else raw_project,
                    "APF_PYTHON": PYTHON},
        }
        return _print(payload)

    if not str(args.target or "").strip():
        return _error(ValueError(
            "缺少 --target 或 --project（共享库：%s；可设置 APF_TARGET / APF_PROJECT）"
            % runtime_env.library_root()))

    _maybe_autostart_capture(args.target)

    if args.cmd == "evidence":
        try:
            import evidence_ops
            if args.evidence_cmd == "gc":
                return _print(evidence_ops.gc(
                    args.target, older_than=args.older_than,
                    keep_hash=bool(args.keep_hash),
                    dry_run=bool(getattr(args, "dry_run", False)),
                    clean_temp=bool(getattr(args, "clean_temp", False))))
            return _error(ValueError("未知 evidence 子命令"))
        except ValueError as exc:
            return _error(exc)

    if args.cmd == "audit":
        try:
            import audit as audit_mod
            if args.audit_cmd == "pii":
                return _print(audit_mod.audit_pii(args.target))
            return _error(ValueError("未知 audit 子命令"))
        except ValueError as exc:
            return _error(exc)

    if args.cmd == "fingerprint":
        root = Path(target_paths.target_dir(args.target))
        if args.fingerprint_cmd == "list":
            bl = fingerprint.load_baselines(root)
            return _print({"schema": "fingerprint-list/v1", "ok": True,
                           "baselines": {k: sorted((v or {}).keys())
                                         for k, v in (bl or {}).items()}})
        evp = Path(args.evidence)
        if not evp.is_absolute():
            evp = root / evp
        if not evp.exists():
            return _error(ValueError("证据文件不存在: %s" % evp))
        fp = fingerprint.classify_evidence(evp.read_text(encoding="utf-8", errors="ignore"),
                                           fingerprint.load_baselines(root))
        fingerprint.register(root, args.kind, fp, url=args.url, note=args.note)
        return _print({"schema": "fingerprint-learn/v1", "ok": True, "kind": args.kind,
                       "sha": fp["sha"], "status": fp["status"], "len": fp["len"],
                       "title": fp.get("title"), "heur": fp.get("wall"),
                       "evidence": str(evp)})

    if args.cmd == "sidecar":
        try:
            from sidecar import launcher
            if args.sidecar_cmd == "status":
                return _print(launcher.status(args.target))
            if args.sidecar_cmd == "logs":
                return _print({"schema": "sidecar-logs/v1", "ok": True,
                               "target": str(Path(args.target).resolve()),
                               "text": launcher.tail(args.target, args.lines)})
            if args.sidecar_cmd == "stop":
                return _print(launcher.stop(args.target))
            if args.sidecar_cmd == "start":
                return _print(launcher.start(
                    args.target, workers=args.workers, backend=args.backend,
                    interval=args.interval, model=args.model,
                    base_url=args.base_url, allow_fake=bool(args.allow_fake),
                    force_roles=True))
            return _error(ValueError("未知 sidecar 子命令: %s" % args.sidecar_cmd))
        except Exception as exc:
            return _error(exc)

    # v8.4.3 轻启动：init / mission init / bootstrap 是冷启动入口。还没有任何角色
    # 收据时允许不写 --role Leader，内部按 Leader 记账；已有收据仍必须显式指定角色。
    if (args.cmd == "init"
            or (args.cmd == "mission" and getattr(args, "mission_cmd", "") in ("bootstrap", "init"))
            or (args.cmd == "goal" and getattr(args, "goal_cmd", "") == "add")):
        if str(getattr(args, "body_role", "Body")) == "Body":
            try:
                if not (roles_runtime.status(args.target).get("receipts") or {}):
                    args.body_role = "Leader"
            except Exception:
                pass
    action = _role_command(args)
    if args.cmd == "init" and getattr(args, "auto", False):
        action = "init --auto"
    if args.cmd != "role":
        gate = role_policy.check(args.body_role, action)
        if not gate.get("allowed"):
            return _print({"schema": "body-role-gate/v1", "ok": False,
                           "role": args.body_role, "cmd": action,
                           "reason": gate.get("reason"),
                           "hint": gate.get("hint") or ""}, 2)
        # P1-1：Leader 应急派单只在 Planner 不可用时放行；Planner 活着时拒绝接管。
        if (str(args.body_role or "") == "Leader"
                and action == "intent dispatch --source leader"):
            _fb = _leader_fallback_allowed(args.target)
            if not _fb.get("allowed"):
                return _print({"schema": "body-role-gate/v1", "ok": False,
                               "role": "Leader", "cmd": action,
                               "code": "LEADER_FALLBACK_NOT_NEEDED",
                               "reason": "Planner 在线且存活，派单仍由 Planner 执行",
                               "hint": _fb.get("hint") or ""}, 2)
        runtime_gate = roles_runtime.require(
            args.target, action, role=args.body_role,
            token=args.role_token, agent=args.agent)
        if not runtime_gate.get("ok"):
            return _print(runtime_gate, 3)
    if args.cmd == "init":
        return cmd_init(args)
    if args.cmd == "msg":
        try:
            if args.msg_cmd == "send":
                sender = args.agent or args.body_role
                text = args.text
                if getattr(args, "text_file", ""):
                    text = Path(args.text_file).read_text(encoding="utf-8")
                _data = {}
                _ids = [str(x) for x in (getattr(args, "intent_ids", []) or []) if str(x).strip()]
                if _ids:
                    _data["intent_ids"] = _ids
                if bool(getattr(args, "hold", False)):
                    if not _ids:
                        raise ValueError("msg send --hold 需要 --intent-ids")
                    _data["hold"] = True
                out = msg.send(args.target, args.kind, sender, args.to,
                               text, ref=args.ref, data=_data)
                if _data.get("hold"):
                    try:
                        holds = []
                        for iid in _ids:
                            holds.append(body_api.intent_hold(
                                args.target, iid, reason=text, by=sender,
                                ref=out.get("message", {}).get("ref") or "", release=False))
                        out["holds"] = holds
                    except Exception as exc:
                        out["hold_error"] = str(exc)
                return _print(out)
            if args.msg_cmd == "ack":
                sender = args.agent or args.body_role
                return _print(msg.ack(args.target, sender, args.id,
                                      intent_ids=args.intent_ids,
                                      text=args.text))
            if args.msg_cmd == "mark-read":
                return _print(msg.mark_read(
                    args.target, args.agent or args.body_role,
                    seq=args.seq or None, ref=args.ref, note=args.note))
            return _print(msg.read(args.target, args.agent or args.body_role,
                                   since=args.since, limit=args.limit,
                                   peek=args.peek))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "report":
        return cmd_report(args)
    if args.cmd in ("state", "status"):
        return _print(body_api.state(args.target,
                                     rebuild_views=bool(getattr(args, "rebuild_views", False))))
    if args.cmd == "watch-event":
        try:
            import events
            out = events.wait(args.target, after=args.after, timeout=args.timeout,
                              poll=args.poll, types=args.types)
            # v8.4：命中/超时都附带紧凑态势快照（§2.3），模型无需再翻大图。
            try:
                out.update(events.situation(
                    args.target,
                    consumer=getattr(args, "role", "") or "Planner"))
            except Exception:
                pass
            return _print(out)
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "candidates":
        # v7.7.1 P0-1：默认 rotate=False，与 _candidate_by_id 的取集一致。
        rotate = bool(getattr(args, "rotation", False)) and not bool(getattr(args, "no_rotation", False))
        rows = body_api.public_candidates(args.target, limit=args.limit, rotate=rotate)
        return _print({"schema": "body-candidates/v1", "count": len(rows),
                       "rotation": rotate, "candidates": rows})
    if args.cmd == "next":
        res = body_api.next_actions(args.target, limit=args.limit)
        if args.json:
            return _print(res)
        for i, item in enumerate(res.get("items") or [], 1):
            print("%d. [%s] %s" % (i, item.get("source"), item.get("why")))
            print("   trigger: %s" % item.get("trigger"))
            print("   cmd: %s" % item.get("suggested_command"))
        print("must_dispatch=%s open_goals=%d open_leads=%d open_expands=%d blockers=%s"
              % (res.get("must_dispatch"), res.get("open_goals"),
                 res.get("open_leads"), res.get("open_expands"),
                 ",".join(res.get("blockers") or []) or "-"))
        return 0
    if args.cmd == "host":
        if args.host_cmd == "next":
            try:
                import host_mode
                res = host_mode.next_action(args.target,
                                            tick=not bool(getattr(args, "no_tick", False)),
                                            brief=bool(getattr(args, "brief", False)))
                return _print(res, 0 if res.get("ok") else 3)
            except Exception as exc:
                return _error(exc)
        return _error(ValueError("未知 host 子命令: %s" % args.host_cmd))
    if args.cmd == "campaign":
        import campaign
        try:
            if args.campaign_cmd == "resume":
                out = campaign.resume(args.target, by=getattr(args, "by", "Leader") or "Leader",
                                      extend_minutes=int(getattr(args, "extend_minutes", 0) or 0))
                try:
                    import events
                    events.append(args.target, "mission_updated",
                                  {"action": "campaign_resume", "by": getattr(args, "by", "Leader"),
                                   "extend_minutes": int(getattr(args, "extend_minutes", 0) or 0)},
                                  actor=str(getattr(args, "by", "Leader") or "Leader"))
                except Exception:
                    pass
                return _print(out)
            if args.campaign_cmd in ("stop", "pause"):
                by = getattr(args, "by", "user") or "user"
                out = campaign.stop(args.target, by=by)
                try:
                    import events
                    events.append(args.target, "mission_updated",
                                  {"action": "campaign_%s" % args.campaign_cmd,
                                   "by": by, "status": (out or {}).get("status") or "STOPPED"},
                                  actor=str(by))
                except Exception:
                    pass
                return _print(out)
            return _error(ValueError("未知 campaign 子命令: %s" % args.campaign_cmd))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "gate":
        res = body_api.gate(args.target, _load_json_arg(args.action, args.file))
        return _print(res, 0 if res.get("decision") == "allow" else 2)
    if args.cmd == "record":
        # v7.7.0 B5：Worker 写回必须绑 intent，否则成果进不了血缘图，
        # Planner 看不到"这条 find 是哪次尝试换来的"，只能看到一堆孤立结论。
        if str(getattr(args, "body_role", "") or "") == "Worker" and not str(args.intent or "").strip():
            return _error(ValueError(
                "Worker 的 record 必须带 --intent <id>：先 intent claim 领意图，"
                "再带着意图写回 find；无归属的成果不进图"))
        try:
            if getattr(args, "append_evidence", None) or getattr(args, "segment", None):
                if not str(getattr(args, "finding_id", "") or "").strip():
                    return _error(ValueError("record --append-evidence 需要 --id <finding_id>"))
                try:
                    res = body_api.append_finding_evidence(
                        args.target, args.finding_id, args.append_evidence,
                        segments=getattr(args, "segment", []),
                        agent=args.agent)
                    return _print(res, 0 if res.get("ok") else 2)
                except ValueError as exc:
                    return _error(exc)
            payload = _load_json_arg(args.json, args.file)
            if getattr(args, "finding_id", "") and isinstance(payload, dict):
                payload = dict(payload)
                payload.setdefault("id", args.finding_id)
            if getattr(args, "goal_id", "") and isinstance(payload, dict):
                payload = dict(payload)
                payload["goal_id"] = args.goal_id
            if getattr(args, "fixture", "") and isinstance(payload, dict):
                name = str(args.fixture).strip()
                sp = Path(args.target) / "fixtures" / ("%s.state.json" % name)
                if not sp.exists():
                    raise ValueError("夹具未 apply：%s；先 fixture apply --name %s"
                                     % (sp.name, name))
                st = json.loads(sp.read_text(encoding="utf-8"))
                safe = {}
                for k, v in (st.get("vars") or {}).items():
                    safe[k] = "****" if any(x in str(k).lower()
                                            for x in ("token", "secret", "password")) else v
                payload = dict(payload)
                payload["fixture"] = {"name": name,
                                      "applied_at": st.get("applied_at") or "",
                                      "vars": safe}
            return _print(body_api.record(args.target, args.kind, payload,
                                          intent_id=args.intent, agent=args.agent,
                                          goal_id=getattr(args, "goal_id", ""),
                                          related_intent_id=getattr(args, "related_intent_id", "")))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "record-exchange":
        if getattr(args, "import_file", ""):
            try:
                return _print(body_api.import_exchanges(
                    args.target, args.import_file, fmt=args.format,
                    response_path=args.response, dry_run=bool(args.dry_run),
                    intent_id=args.intent, agent=args.agent))
            except ValueError as exc:
                return _error(exc)
        if not args.method or not args.url or args.status is None:
            return _print({"ok": False, "error": "需要 --method/--url/--status，或用 --import"},
                          2)
        body = args.body
        if body and body.startswith("@"):
            body = Path(body[1:]).read_text(encoding="utf-8", errors="ignore")
        try:
            res = body_api.record_exchange(
                args.target, args.method, args.url, args.status,
                bytes_=args.bytes, body=body, evidence=args.evidence,
                note=args.note, via=args.via, intent_id=args.intent,
                agent=args.agent, finding=getattr(args, "finding", ""),
                verification=bool(getattr(args, "verification", False)),
                role=(str(getattr(args, "rec_role", "") or "").strip()
                      or str(getattr(args, "body_role", "") or "").strip()),
                role_source=("arg" if str(getattr(args, "rec_role", "") or "").strip() else ""))
            return _print(res, 0 if res.get("ok") else 2)
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "close-gap":
        try:
            return _print(body_api.close_gap(args.target, args.gap_type,
                                             args.evidence, by=args.by,
                                             url=args.url, note=args.note))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "delta":
        return _print(graph.delta(args.target, args.since_line))
    if args.cmd == "graph":
        if args.graph_cmd == "show":
            return cmd_graph_show(args)
        if args.graph_cmd == "compress":
            return _print(graph.compress(args.target, level=args.level,
                                         keep_last=args.keep_last, force=args.force))
        if args.graph_cmd == "digest":
            return _print(graph.digest(args.target, limit=args.limit))
        return _print(graph.neighbors(args.target, args.node))
    if args.cmd == "intent":
        try:
            if args.intent_cmd == "dispatch":
                summary = args.summary
                if getattr(args, "summary_file", ""):
                    summary = Path(args.summary_file).read_text(encoding="utf-8").strip()
                elif getattr(args, "summary_stdin", False):
                    summary = sys.stdin.read().strip()
                details = str(getattr(args, "details", "") or "")
                if getattr(args, "details_file", ""):
                    details = Path(args.details_file).read_text(encoding="utf-8").strip()
                _src_mode = str(getattr(args, "source", "planner") or "planner")
                _origin = "leader" if _src_mode == "leader" else args.by
                return _print(body_api.intent_dispatch(
                    args.target, summary, parent_ids=args.parent_ids,
                    asset_ids=args.asset_ids, priority=args.priority,
                    test_class=args.test_class, origin=_origin,
                    skill_refs=args.skill_ref,
                    candidate_id=getattr(args, "candidate_id", ""),
                    cold_start=bool(getattr(args, "cold_start", False)),
                    budget=int(getattr(args, "budget", 0) or 0),
                    source=getattr(args, "source", "planner"),
                    origin_directive=getattr(args, "origin_directive", ""),
                    dedupe_key=getattr(args, "dedupe_key", ""),
                    goal_id=getattr(args, "goal_id", ""),
                    why=getattr(args, "why", ""),
                    falsify=getattr(args, "falsify", ""),
                    depends_on=getattr(args, "depends_on", []),
                    produces=getattr(args, "produces", []),
                    details=details,
                    directions=getattr(args, "directions", []),
                    acceptance=str(getattr(args, "acceptance", "") or "")))
            if args.intent_cmd == "wait":
                _poll_touch = (lambda: roles_runtime.touch_token(args.target, args.role_token))
                return _print(body_api.intent_wait(
                    args.target, timeout=args.timeout, poll=args.poll,
                    test_class=getattr(args, "test_class", ""), on_poll=_poll_touch))
            if args.intent_cmd == "claim":
                return _print(body_api.intent_claim(args.target, args.id, args.agent,
                                                   ttl=args.ttl))
            if args.intent_cmd == "claim-next":
                _poll_touch = (lambda: roles_runtime.touch_token(args.target, args.role_token))
                return _print(body_api.intent_claim_next(
                    args.target, args.agent, ttl=args.ttl,
                    test_class=args.test_class, timeout=args.timeout,
                    poll=args.poll, on_poll=_poll_touch))
            if args.intent_cmd == "heartbeat":
                return _print(body_api.intent_heartbeat(args.target, args.id, args.agent,
                                                       ttl=args.ttl))
            if args.intent_cmd == "release":
                return _print(body_api.intent_release(
                    args.target, args.id, args.agent,
                    force=bool(getattr(args, "force", False)),
                    reason=getattr(args, "reason", ""),
                    role=getattr(args, "body_role", "")))
            if args.intent_cmd == "reap":
                return _print(body_api.intent_reap(
                    args.target, intent_id=getattr(args, "id", ""),
                    max_attempts=getattr(args, "max_attempts", 3),
                    force=bool(getattr(args, "force", False)),
                    reason=getattr(args, "reason", ""),
                    by=getattr(args, "by", "Leader"),
                    role=getattr(args, "body_role", "Leader")))
            if args.intent_cmd == "pause":
                return _print(body_api.intent_pause(
                    args.target, args.id, reason=getattr(args, "reason", ""),
                    by=getattr(args, "by", "Planner")))
            if args.intent_cmd == "resume":
                return _print(body_api.intent_resume(
                    args.target, args.id, reason=getattr(args, "reason", ""),
                    by=getattr(args, "by", "Planner"),
                    extend=int(getattr(args, "extend", 0) or 0)))
            if args.intent_cmd == "budget":
                return _print(body_api.intent_budget_adjust(
                    args.target, args.id,
                    set_value=getattr(args, "budget_set", None),
                    extend=getattr(args, "extend", None),
                    reason=getattr(args, "reason", ""),
                    by=getattr(args, "by", "Planner"),
                    resume=bool(getattr(args, "resume", False))))
            if args.intent_cmd == "hold":
                return _print(body_api.intent_hold(
                    args.target, args.id,
                    reason=getattr(args, "reason", ""),
                    by=getattr(args, "by", "Planner") or "Planner",
                    ref=getattr(args, "ref", ""),
                    release=bool(getattr(args, "release", False))))
            if args.intent_cmd == "dag":
                import intent_dag
                return _print(intent_dag.status(args.target, args.id))
            if args.intent_cmd == "show":
                return _print(body_api.intent_show(args.target, args.id))
            if args.intent_cmd == "list":
                return _print(body_api.intent_list(
                    args.target, state=getattr(args, "state", ""),
                    goal=getattr(args, "goal", ""),
                    owner=getattr(args, "owner", "")))
            return _print(body_api.intent_finish(args.target, args.id, args.state,
                                                 reason=args.reason, agent=args.agent,
                                                 verdict=args.verdict,
                                                 evidence=args.evidence,
                                                 tried=args.tried,
                                                 remaining=args.remaining,
                                                 blocked_by=args.blocked_by,
                                                 summary=getattr(args, "summary", ""),
                                                 coverage_refs=getattr(args, "coverage_refs", [])))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "trace":
        try:
            if args.trace_cmd == "add":
                return _print(body_api.trace_add(
                    args.target, intent_id=args.intent, kind=args.kind,
                    text=args.text, evidence=args.evidence, agent=args.agent))
            return _print(body_api.trace_search(args.target, query=args.query,
                                                limit=args.limit))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "expand":
        try:
            if args.expand_cmd == "list":
                return _print(body_api.expand_list(args.target, finding=args.finding))
            return _print(body_api.expand_dispatch(args.target, args.id, agent=args.agent))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "lead":
        try:
            if args.lead_cmd == "add":
                return _print(body_api.lead_add(
                    args.target, args.text, source=args.source,
                    parent_ids=args.parent, asset_ids=args.asset,
                    priority=args.priority, origin=args.by, note=args.note))
            if args.lead_cmd == "list":
                return _print(body_api.lead_list(args.target, state=args.state,
                                                limit=args.limit))
            if args.lead_cmd == "consume":
                return _print(body_api.lead_consume(args.target, args.id,
                                                    intent_id=args.intent))
            return _print(body_api.lead_drop(args.target, args.id, reason=args.reason))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "chain":
        try:
            if args.chain_cmd == "add":
                return _print(body_api.chain_add(args.target, args.title,
                                                goal_id=args.goal,
                                                steps=args.steps.split("|"),
                                                origin=args.by))
            if args.chain_cmd == "list":
                return _print(body_api.chain_list(args.target, state=args.state))
            if args.chain_cmd == "converge":
                return _print(body_api.chain_converge(args.target,
                                                      stale_hours=args.stale_hours))
            if args.chain_cmd == "export":
                return _print(body_api.chain_export(args.target, args.id, out=args.out))
            return _print(body_api.chain_step(args.target, args.id, done=args.done,
                                              index=args.index))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "hint":
        try:
            return _print(body_api.hint_add(args.target, args.text, by=args.by))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "steer":
        import steer
        try:
            ev = steer.add_hint(args.target, args.text)
            node = body_api.hint_add(args.target, args.text, by=args.by)
            try:
                msg.append(args.target, "goal", "Leader", "Planner",
                           "Leader steer: %s" % args.text[:300])
            except Exception:
                pass
            return _print({"schema": "body-steer/v1", "ok": True,
                           "steer": ev, "graph_id": node["node"]["id"]})
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "verify":
        try:
            vg = roles_runtime.require(
                args.target, "verify", role=args.body_role,
                token=args.role_token, agent=args.agent)
            verifier_agent = str(vg.get("agent") or args.agent or "")
            _raw_role_pid = str(os.environ.get("BODY_ROLE_PID") or "").strip()
            if _raw_role_pid.lower() == "self":
                verifier_pid = os.getpid()
            else:
                try:
                    verifier_pid = int(_raw_role_pid or 0)
                except Exception:
                    verifier_pid = 0
            if args.mode == "mutate":
                import mutate
                if not args.url:
                    raise ValueError("verify --mode mutate 需要 --url")
                mv = mutate.verify(args.target, args.url, param=args.param,
                                   payload=args.payload, marker=args.marker,
                                   expect_status=args.expect_status,
                                   agent=verifier_agent or args.by)
                if mv["verdict"] != "confirmed":
                    return _print(mv, 0)
                out = body_api.verify_finding(
                    args.target, args.finding, args.by, "confirm",
                    mv["evidence"], note=args.note or "mutate:any-variant-held",
                    verifier_agent=verifier_agent, verifier_pid=verifier_pid,
                    severity=getattr(args, "severity", ""),
                    related_intent_id=getattr(args, "related_intent_id", ""))
                out["mutate"] = mv
                return _print(out)
            if not args.evidence:
                raise ValueError("verify normal 模式需要 --evidence；mutate 模式可省略")
            return _print(body_api.verify_finding(
                args.target, args.finding, args.by, args.result,
                args.evidence, note=args.note,
                verifier_agent=verifier_agent,
                verifier_pid=verifier_pid,
                severity=getattr(args, "severity", ""),
                related_intent_id=getattr(args, "related_intent_id", "")))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "mission":
        try:
            if args.mission_cmd == "init":
                return _print(mission.init(args.target, args.file,
                                           confirm=args.confirm,
                                           replace=args.replace))
            if args.mission_cmd == "show":
                return _print(mission.show(args.target))
            if args.mission_cmd == "parse":
                return _print(mission.parse_draft(args.file))
            if args.mission_cmd == "bootstrap":
                # v8.4.5 轻启动二步法：--scope 给出且 target 尚无 scope.json 时先建 target。
                _scope_file = Path(args.target) / "scope.json"
                if getattr(args, "scope", None) and not _scope_file.is_file():
                    _cmd = [PYTHON, str(ROOT / "target.py"), "init", "--target", args.target]
                    for _h in args.scope:
                        _cmd += ["--host", _h]
                    if getattr(args, "lab", False):
                        _cmd.append("--lab")
                    if getattr(args, "min_gap", None) is not None:
                        _cmd += ["--min-gap", str(args.min_gap)]
                    if getattr(args, "scheme", ""):
                        _cmd += ["--scheme", args.scheme]
                    if getattr(args, "allow_write", False):
                        _cmd.append("--allow-write")
                    _r = subprocess.run(_cmd, capture_output=True, text=True,
                                        encoding="utf-8", errors="replace")
                    if _r.returncode != 0:
                        sys.stdout.write(_r.stdout or "")
                        sys.stderr.write(_r.stderr or "")
                        return _r.returncode
                res = mission.bootstrap(
                    args.target, args.file,
                    workers=args.workers, ttl=args.ttl, session=args.session,
                    force=args.force, replace=args.replace,
                    campaign_run=not bool(getattr(args, "no_campaign", False)),
                    sidecar=getattr(args, "sidecar", None),
                    sidecar_backend=str(getattr(args, "sidecar_backend", "auto") or "auto"),
                    sidecar_workers=int(getattr(args, "sidecar_workers", 0) or 0),
                    sidecar_allow_fake=bool(getattr(args, "sidecar_allow_fake", False)),
                    objective=str(getattr(args, "objective", "") or ""),
                    brief=bool(getattr(args, "brief", False)))
                # bootstrap 可能刚刚写入 target.json/scope.json；入口处的自动拉起早于
                # target 就绪会直接跳过，因此成功后必须再触发一次，确保新项目立即有
                # mproxy 与 inventory/proxy-logs/proxy-env.ps1。
                if isinstance(res, dict) and res.get("ok"):
                    _cap = _maybe_autostart_capture(args.target)
                    res["capture_autostart"] = _cap or {}
                return _print(res, 0 if res.get("ok") else 3)
            if args.mission_cmd == "budget":
                if int(getattr(args, "budget_set", 0) or 0) > 0:
                    _src = (getattr(args, "source", "") or
                            getattr(args, "reason", "") or "").strip()
                    _by = str(getattr(args, "budget_by", "") or "").strip()
                    if not _by or not _src:
                        raise ValueError("mission budget 变更必须给 --by 和 --source/--reason")
                    return _print(mission.set_budget(
                        args.target, args.budget_set,
                        by=_by, source=_src))
                return _print({"schema": "mission-budget/v1", "ok": True,
                               **mission.budget_limit(args.target),
                               "budget": (mission.load(args.target) or {}).get("budget") or {}})
            if args.mission_cmd == "budget-view":
                if getattr(args, "value", ""):
                    return _print(mission.set_budget_view(
                        args.target, args.value, by=getattr(args, "by", "")))
                return _print(mission.budget_view(args.target))
            if args.mission_cmd == "spawn-plan":
                return _print(mission.spawn_plan(args.target, ttl=args.ttl,
                                                 session=args.session,
                                                 force=bool(getattr(args, "force", False)),
                                                 workers=int(getattr(args, "workers", 0) or 0),
                                                 verifiers=int(getattr(args, "verifiers", 0) or 0),
                                                 short=bool(getattr(args, "short", False))))
            if args.mission_cmd == "legacy-migrate":
                return _print(mission.legacy_migrate(
                    args.target, args.by, args.reason))
            res = mission.check(args.target,
                                require_confirmed=not args.allow_draft,
                                runtime=bool(getattr(args, "runtime", False)))
            return _print(res, 0 if res.get("ok") else 3)
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "budget":
        try:
            if args.budget_cmd == "set":
                _src = (getattr(args, "source", "") or
                        getattr(args, "reason", "") or "").strip()
                _by = str(getattr(args, "by", "") or "").strip()
                if not _by or not _src:
                    raise ValueError("budget set 必须给 --by 和 --source/--reason")
                return _print(mission.set_budget(args.target, args.value,
                                                 by=_by, source=_src))
            total = __import__("forking").budget_total(args.target)
            if getattr(args, "json", False):
                return _print(total)
            print("预算总账：%d/%d（used/max），fork %d 个"
                  % (total["total_used"], total["total_max"], total["forks"]))
            for row in total["tree"]:
                print("  [%s] %s  %d/%d%s" % (
                    row["role"], row["path"], row["used"], row["max"],
                    "  (分歧)" if row.get("diverged") else ""))
            return 0
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "fork":
        try:
            import forking
            return _print(forking.fork(args.target, args.vector,
                                       budget=args.budget, by=args.by,
                                       source=args.source, workers=args.workers))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "brief":
        try:
            return _print(brief.build(args.target, args.role, intent=args.intent,
                                      finding=args.finding, scenario=args.scenario,
                                      top=args.top))
        except (ValueError, KeyError) as exc:
            return _error(exc)
    if args.cmd == "skill":
        return cmd_skill(args)
    if args.cmd == "role":
        try:
            if args.role_cmd == "list":
                return _print({"schema": "body-role-list/v1",
                               "roles": [role_policy.describe(r)
                                         for r in role_policy.ROLES]})
            if args.role_cmd == "status":
                return _print(roles_runtime.status(args.target))
            if args.role_cmd == "checkpoint":
                return _print(roles_runtime.checkpoint(
                    args.target, role=getattr(args, "role", "") or "",
                    agent=getattr(args, "agent", "") or "",
                    kind=args.kind, text=args.text, count=args.count,
                    token=getattr(args, "role_token", "") or ""))
            if args.role_cmd == "hello":
                return _print(roles_runtime.hello(
                    args.target, args.role_name, args.agent, args.nonce,
                    session=args.session, ttl=args.ttl or None,
                    resume=bool(getattr(args, "resume", False)),
                    pid=int(getattr(args, "pid", 0) or 0),
                    show_token=bool(getattr(args, "show_token", False))))
            if args.role_cmd == "heartbeat":
                token = args.token or args.role_token
                if not token:
                    raise ValueError("需要 --token 或 BODY_ROLE_TOKEN")
                return _print(roles_runtime.heartbeat(args.target, token,
                                                      ttl=args.ttl or None))
            if args.role_cmd == "refresh":
                token = args.token or args.role_token
                if not token:
                    raise ValueError("需要 --token 或 BODY_ROLE_TOKEN")
                return _print(roles_runtime.refresh(args.target, token,
                                                    ttl=args.ttl or None))
            if args.role_cmd == "release":
                token = args.token or args.role_token
                if not token:
                    raise ValueError("需要 --token 或 BODY_ROLE_TOKEN")
                return _print(roles_runtime.release(args.target, token))
            if args.role_cmd == "add-lane":
                return _print(roles_runtime.add_workers(
                    args.target, n=int(getattr(args, "n", 1) or 1),
                    ttl=int(getattr(args, "ttl", 0) or 0),
                    session=str(getattr(args, "session", "") or "")))
            if args.role_cmd == "rotate":
                return _print(roles_runtime.rotate(
                    args.target, args.rotate_role, agent=args.agent,
                    session=args.session, ttl=args.ttl or None))
            if args.role_cmd == "show":
                return _print(role_policy.describe(args.role))
            if args.role_cmd == "check":
                res = role_policy.check(args.role, args.role_command)
                return _print(res, 0 if res.get("allowed") else 2)
        except (KeyError, ValueError) as exc:
            return _error(exc)
    if args.cmd == "scope-check":
        res = body_api.scope_check(args.target, args.url, method=args.method,
                                   role=args.role)
        return _print(res, 0 if res["allowed"] else 2)
    if args.cmd == "scope":
        if args.scope_cmd == "add":
            cmd = [PYTHON, str(ROOT / "target.py"), "scope-add",
                   "--target", args.target, "--host", args.host]
            r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
            sys.stdout.write(r.stdout)
            sys.stderr.write(r.stderr)
            return r.returncode
        if args.scope_cmd == "policy":
            import host_policy
            if args.action == "set":
                if not args.host:
                    raise SystemExit("scope policy set 需要 --host")
                return _print(host_policy.set_policy(
                    args.target, args.host, include_paths=args.include_paths,
                    exclude_paths=args.exclude_paths, methods=args.methods,
                    roles=args.roles))
            if args.action == "explain":
                if not args.url:
                    raise SystemExit("scope policy explain 需要 --url")
                res = body_api.scope_policy_explain(
                    args.target, args.url, method=args.method,
                    role=getattr(args, "policy_role", "") or "")
                return _print(res, 0 if res.get("allowed") else 2)
            scope = body_api._scope(args.target)
            if args.action == "compile":
                return _print(host_policy.compile_plan(scope))
            return _print({"schema": "host-policy-list/v1", "ok": True,
                           "hosts": host_policy.policies(scope)})
        if args.scope_cmd == "compile":
            try:
                out = mission.compile_scope(args.target, args.file,
                                            apply=bool(args.apply and not args.dry_run))
                return _print(out, 0 if out.get("ok") else 3)
            except ValueError as exc:
                return _error(exc)
    if args.cmd == "watchdog":
        try:
            if args.watchdog_cmd == "reset":
                return _print(watchdog.Watchdog(args.target).reset(
                    args.reason, getattr(args, "reset_by", ""),
                    role=getattr(args, "body_role", "")))
            if args.watchdog_cmd == "status":
                stop, reason = watchdog.Watchdog(args.target).evaluate()
                return _print({"schema": "watchdog-status/v1",
                               "should_stop": stop, "reason": reason})
        except (KeyError, ValueError) as exc:
            return _error(exc)
    if args.cmd == "can-close":
        res = body_api.can_close(args.target, goal_text=args.goal)
        if getattr(args, "require_clean", False) and not res["close"]:
            # v8.1.1 P6：不只要一个布尔，要前 5 条硬阻塞和可执行修复命令。
            import delivery
            g = delivery.gate(args.target)
            res = dict(res)
            res["delivery"] = {"deliverable": bool(g.get("deliverable")),
                               "blocker_count": int(g.get("blocker_count") or 0),
                               "top": delivery.top_blockers(g, 5)}
        return _print(res, 0 if res["close"] else 3)
    if args.cmd == "inject-auth":
        hdrs = {}
        for h in args.header:
            if ":" in h:
                k, v = h.split(":", 1)
                hdrs[k.strip()] = v.strip()
        return _print(body_api.inject_auth(args.target, cookies=args.cookie,
                                           headers=hdrs, host=args.host,
                                           slot=getattr(args, "slot", "")))
    if args.cmd == "goals":
        try:
            if getattr(args, "goals_cmd", "") == "show":
                return _print({"schema": "body-goal/v1", "ok": True,
                               "goal": goals.show(args.target, args.id)})
            return _print({"schema": "body-goals/v1", **goals.summary(args.target)})
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "goal":
        try:
            if args.goal_cmd == "add":
                data = goals.add(args.target, args.text, metric=args.metric,
                                 vulnclass=getattr(args, "vulnclass", ""),
                                 condition=getattr(args, "condition", ""))
                graph.sync_goals(args.target)
                try:
                    msg.append(args.target, "goal", "Leader", "Planner",
                               "新增目标: %s" % args.text[:300],
                               data={"metric": getattr(args, "metric", "")})
                except Exception:
                    pass
                return _print({"schema": "body-goal/v1", "ok": True, "goals": data["goals"]})
            if args.goal_cmd == "edit":
                data = goals.edit(args.target, args.id, text=args.text,
                                  metric=args.metric)
                graph.sync_goals(args.target)
                try:
                    msg.append(args.target, "goal", "Leader", "Planner",
                               "目标变更: %s" % args.id,
                               ref=args.id, data={"text": args.text or "",
                                                  "metric": args.metric or ""})
                except Exception:
                    pass
                return _print({"schema": "body-goal/v1", "ok": True, "goal": goals.show(args.target, args.id)})
            if args.goal_cmd == "close":
                goals.close(args.target, args.id, status=args.status,
                            evidence=args.evidence, by=args.by, reason=args.reason)
                graph.sync_goals(args.target)
                return _print({"schema": "body-goal/v1", "ok": True,
                               "goal": goals.show(args.target, args.id)})
            if args.goal_cmd == "show":
                return _print({"schema": "body-goal/v1", "ok": True,
                               "goal": goals.show(args.target, args.id)})
            data = goals.summary(args.target)
            if args.json:
                return _print({"schema": "body-goals/v1", **data})
            for g in data.get("goals") or []:
                print("%-10s %-9s %s" % (g.get("id"), g.get("status"),
                                         g.get("text") or ""))
            return 0
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "fixture":
        try:
            if args.fixture_cmd == "list":
                return _print(fixture.list_fixtures(args.target))
            if args.fixture_cmd == "init":
                return _print(fixture.init(args.target, args.name, args.force))
            if args.fixture_cmd == "apply":
                out = fixture.apply(args.target, args.name, force=args.force,
                                    dry_run=args.dry_run,
                                    base_url=args.base_url)
                return _print(out, 0 if out.get("ok") else 3)
            if args.fixture_cmd == "verify":
                out = fixture.verify(args.target, args.name)
            elif args.fixture_cmd == "residue":
                out = fixture.residue(args.target)
            else:
                out = {"ok": False, "error": "未知 fixture 子命令"}
                return _print(out, 0 if out.get("ok") else 3)
            out = fixture.rollback(args.target, args.name)
            return _print(out, 0 if out.get("ok") else 3)
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "baseline":
        try:
            names = []
            if args.baseline_cmd in ("capture", "diff"):
                names = [x.strip() for x in
                         str(getattr(args, "resources", "") or "").split(",")
                         if x.strip()]
            if args.baseline_cmd == "capture":
                out = resource_baseline.capture(args.target, names=names,
                                                base_url=args.base_url, out=args.out)
                return _print(out, 0 if out.get("ok") else 3)
            if args.baseline_cmd == "diff":
                out = resource_baseline.diff(args.target, names=names,
                                             base_url=args.base_url)
                return _print(out, 0 if out.get("clean") else 4)
            # status
            p = resource_baseline.out_path(args.target)
            if not p.exists():
                return _print({"schema": "baseline-status/v1", "ok": True,
                               "captured": False, "path": str(p)})
            return _print({"schema": "baseline-status/v1", "ok": True,
                           "captured": True, "path": str(p),
                           "data": json.loads(p.read_text(encoding="utf-8"))})
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "grant":
        try:
            if args.grant_cmd == "request":
                return _print(grants.request(args.target, args.lanes, args.ttl,
                                             args.purpose, args.requested_by,
                                             args.note))
            if args.grant_cmd == "approve":
                return _print(grants.approve(args.target, args.id, args.by,
                                             args.quote))
            if args.grant_cmd == "add":
                return _print(grants.add(args.target, args.lanes, args.ttl,
                                         args.by, args.quote, args.purpose,
                                         args.note))
            if args.grant_cmd == "revoke":
                return _print(grants.revoke(args.target, args.id, args.by,
                                            args.quote))
            return _print(grants.status(args.target))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "constraint":
        try:
            if args.constraint_cmd == "add":
                constraints.add(args.target, args.kind, args.value,
                                side=args.side, why=args.why, source=args.source,
                                write_auth=bool(getattr(args, "write_auth", False)),
                                exception=(True if getattr(args, "exception", False)
                                           else None),
                                scope_allow=bool(getattr(args, "scope_allow", False)))
                try:
                    msg.append(args.target, "constraint", "Leader", "Planner",
                               "约束变更: %s %s=%s" % (args.side, args.kind, args.value))
                except Exception:
                    pass
                return _print({"schema": "body-constraint/v1", "ok": True,
                               **constraints.summary(args.target)})
            if args.constraint_cmd == "pending":
                return _print(dict(constraints.pending(args.target), ok=True))
            if args.constraint_cmd == "resolve":
                out = constraints.resolve(args.target, args.id, args.action,
                                          args.by, args.quote, args.note)
                return _print(out)
            if args.constraint_cmd == "lint":
                out = constraints.lint(args.target)
                return _print(dict(out, ok=bool(out.get("ok"))))
            if args.constraint_cmd == "authorize-scope":
                out = constraints.authorize_scope_method(
                    args.target, args.host, args.method, args.path,
                    by=args.by, quote=args.quote, note=args.note)
                try:
                    msg.append(args.target, "constraint", "Leader", "Planner",
                               "约束授权同步: %s %s %s（by=%s）"
                               % (args.host, args.method, args.path, args.by))
                except Exception:
                    pass
                return _print(out)
            if args.constraint_cmd == "rm":
                data = constraints.remove(args.target, index=args.index,
                                          kind=args.kind, value=args.value)
                return _print({"schema": "body-constraint/v1", "ok": True, **data})
            if args.constraint_cmd == "eval":
                act = {"kind": args.act_kind,
                       "params": {"method": args.method, "url": args.url,
                                  "path": args.path, "filename": args.filename,
                                  "body": getattr(args, "body", "")}}
                out = constraints.evaluate(args.target, act)
                out["reverse"] = constraints.reverse_explain(out.get("rule"))
                return _print({"schema": "body-constraint-eval/v1", **out})
            return _print({"schema": "body-constraint/v1",
                           **constraints.summary(args.target)})
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "idle":
        if args.idle_cmd == "bump":
            return _print(roles_runtime.bump_idle(args.target, args.who_role,
                                                  args.who_agent, args.note))
        if args.idle_cmd == "reset":
            return _print(roles_runtime.reset_idle(args.target, args.who_role,
                                                   args.who_agent, args.reason))
        return _print(roles_runtime.idle_status(args.target))
    if args.cmd == "close-goal":
        gate = campaign.goal_close_guard(
            args.target, status=args.status,
            goal_id=getattr(args, "id", ""))
        if not gate.get("allowed"):
            print(json.dumps({"schema": "body-goal-close/v1", "ok": False,
                              "code": gate.get("code") or "GOAL_LOCKED",
                              "reason": gate.get("reason") or "",
                              "can_close": gate.get("can_close")},
                             ensure_ascii=False, indent=2))
            return 4
        # P0-20261207：有 campaign 的目标，met 不是“写个理由”就能关。
        # 必须有一条绑定该 goal、Verifier 独立 result=confirm 的 confirmed finding。
        if args.status == "met" and (Path(args.target) / "campaign.json").exists() \
                and not _verified_goal_finding(args.target, args.id):
            print(json.dumps({
                "schema": "body-goal-close/v1", "ok": False,
                "code": "NO_VERIFIED_FINDING",
                "reason": "status=met 需要绑定该 goal 的 confirmed finding，且 verification.result=confirm / independent=true；"
                          "没有就保留 open，记 open_proof_gap 或用 status=abandoned 走 close-negative。",
                "goal_id": args.id,
            }, ensure_ascii=False, indent=2))
            return 4
        try:
            goals.close(args.target, args.id, status=args.status,
                        evidence=args.evidence, by=args.by, reason=args.reason,
                        )
        except ValueError as exc:
            return _error(exc)
        graph.sync_goals(args.target)
        return _print({"ok": True, "id": args.id, "status": args.status, "by": args.by})
    if args.cmd == "cost":
        import cost
        return _print(cost.build(args.target))
    if args.cmd == "timebox":
        import timebox
        return _print(timebox.allocate(args.target))
    if args.cmd == "digest":
        import digest
        return _print(digest.write(args.target) if args.write else digest.build(args.target))
    if args.cmd == "payload":
        import payload_registry
        if args.payload_cmd == "list":
            return _print({"schema": "payload-registry/v1", "ok": True,
                           "classes": payload_registry.list_classes(),
                           "items": payload_registry.REGISTRY})
        return _print(payload_registry.recommend(args.test_class, args.limit))
    if args.cmd == "recon":
        cmd = [PYTHON, str(ROOT / "recon.py"), args.recon_cmd,
               "--target", args.target]
        if getattr(args, "max_pages", 0):
            cmd += ["--max-pages", str(args.max_pages)]
        if getattr(args, "max_depth", 0):
            cmd += ["--max-depth", str(args.max_depth)]
        if getattr(args, "max_endpoints", 0):
            cmd += ["--max-endpoints", str(args.max_endpoints)]
        if getattr(args, "write", False):
            cmd += ["--write"]
        if getattr(args, "role", ""):
            cmd += ["--role", args.role]
        if getattr(args, "role_token", ""):
            cmd += ["--role-token", args.role_token]
        if getattr(args, "agent", ""):
            cmd += ["--agent", args.agent]
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr)
        return r.returncode
    if args.cmd == "doctor":
        import doctor
        res = doctor.run(args.target)
        return _print(res, 0 if res.get("ok") else 2)
    if args.cmd == "coverage":
        if getattr(args, "coverage_cmd", "") == "profile":
            from recon import coverage as _coverage_mod
            if getattr(args, "profile_mode", ""):
                res = _coverage_mod.set_profile(
                    args.target, args.profile_mode,
                    reason=getattr(args, "reason", "") or "",
                    by=getattr(args, "by", "") or "user")
            else:
                res = _coverage_mod.get_profile(args.target)
            return _print(res, 0 if res.get("ok", True) else 2)
        import coverage_matrix
        return _print(coverage_matrix.build(args.target))
    if args.cmd == "finding":
        try:
            import lifecycle
            if args.finding_cmd == "retest":
                return _print(lifecycle.retest(
                    args.target, args.id, by=args.by, url=args.url,
                    marker=args.marker, expect_status=args.expect_status))
            if args.to:
                return _print(lifecycle.transition(args.target, args.id, args.to,
                                                   by=args.by, note=args.note))
            return _print(lifecycle.status(args.target, args.id))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "resume":
        try:
            import resume as resume_mod
            return _print(resume_mod.resume(args.target, args.role, args.token,
                                            args.agent))
        except ValueError as exc:
            return _error(exc)
    if args.cmd == "tools":
        return _print(body_api.tools(args.target))
    if args.cmd == "repair":
        res = body_api.repair(args.target, orphans=bool(getattr(args, "orphans", False)))
        return _print(res, 0 if res.get("ok") else 2)
    return 2


if __name__ == "__main__":
    runtime_env.maybe_redirect(__file__)
    sys.exit(main())
