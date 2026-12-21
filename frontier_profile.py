#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""frontier_profile.py —— frontier-profile 的 schema 校验与只读渲染。

profile 只描述"节点 -> 下一跳"的映射，不能变成任意命令执行面：
- type 白名单；
- probe-verify 的 command 必须以 probe.py 为首个可执行 token；
- 不允许 ; | & > < ` $() 等 shell 连接符；
- http 动作的 URL 必须落在 scope.hosts；
- plan_file 必须在 target 目录内。
"""
import argparse
import json
import shlex
import sys
from pathlib import Path
from runtime_env import PYTHON, ROOT
from urllib.parse import urlsplit

sys.path.insert(0, str(ROOT))

import target_paths  # noqa: E402

TYPES = ("http", "http_session", "probe-verify", "source-review", "gate", "local")
SHELL_META = set(";|&><`$(){}[]\n\r")
PROBE_ENTRY = "probe.py"


class ProfileError(Exception):
    pass


def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _scope(target):
    return _read_json(target_paths.scope_path(target), {}) or {}


def _inside(target, rel):
    root = Path(target).resolve()
    p = (root / str(rel)).resolve()
    if p != root and root not in p.parents:
        raise ProfileError("路径越出 target: %s" % rel)
    return p


def _parse_command(raw):
    if isinstance(raw, list):
        tokens = [str(x) for x in raw]
    elif isinstance(raw, str):
        if any(ch in raw for ch in SHELL_META):
            raise ProfileError("command 含 shell 连接符: %r" % raw)
        tokens = shlex.split(raw)
    else:
        raise ProfileError("command 必须是字符串或数组")
    return tokens


def _command_tokens(raw, target):
    tokens = _parse_command(raw)
    if not tokens:
        raise ProfileError("command 为空")
    if tokens[0] in ("python3", "python", "py"):
        tokens = tokens[1:]
    if not tokens or Path(tokens[0]).name != PROBE_ENTRY:
        raise ProfileError("probe-verify 只允许 probe.py 作为入口: %r" % tokens[:1])
    # 不允许 --target 之外的绝对脚本；target 由渲染时统一注入
    return tokens


def load(target):
    target = Path(target)
    path = target_paths.profile_path(target)
    warnings = []
    if not path.exists():
        return {"schema": "frontier-profile/v1", "actions": [], "warnings": ["无 frontier-profile.json"]}
    data = _read_json(path, None)
    if not isinstance(data, dict):
        raise ProfileError("frontier-profile.json 不是 JSON 对象")
    actions = data.get("actions") or []
    if not isinstance(actions, list):
        raise ProfileError("actions 必须是数组")
    scope = _scope(target)
    hosts = [str(h).lower() for h in (scope.get("hosts") or [])]
    methods = [str(m).upper() for m in (scope.get("allowed_methods") or [])]

    out, seen = [], set()
    for i, a in enumerate(actions):
        if not isinstance(a, dict):
            raise ProfileError("actions[%d] 不是对象" % i)
        aid = str(a.get("id") or "").strip()
        if not aid:
            raise ProfileError("actions[%d] 缺 id" % i)
        if aid in seen:
            raise ProfileError("action id 重复: %s" % aid)
        seen.add(aid)
        node = str(a.get("node") or "").strip()
        if not node:
            raise ProfileError("%s 缺 node" % aid)
        atype = str(a.get("type") or "").strip()
        if atype not in TYPES:
            raise ProfileError("%s 的 type 非法: %r" % (aid, atype))
        budget = int(a.get("budget") or 0)
        if budget < 0:
            raise ProfileError("%s 的 budget 不能为负" % aid)
        params = a.get("params") or {}
        if not isinstance(params, dict):
            raise ProfileError("%s 的 params 必须是对象" % aid)

        if atype in ("http", "http_session"):
            url = str(params.get("url") or "")
            if not url:
                raise ProfileError("%s 缺 params.url" % aid)
            host = urlsplit(url).netloc.lower()
            if hosts and host not in hosts:
                raise ProfileError("%s 的 host 不在 scope: %s" % (aid, host))
            method = str(params.get("method") or "GET").upper()
            if methods and method not in methods:
                raise ProfileError("%s 的 method 不在 scope: %s" % (aid, method))
            if budget <= 0:
                warnings.append("%s: http 动作没有预算，会被 frontier 视为不可执行" % aid)

        if atype == "probe-verify":
            if not a.get("command"):
                raise ProfileError("%s 是 probe-verify 但没有 command" % aid)
            tokens = _command_tokens(a["command"], target)
            plan = params.get("plan_file")
            if plan:
                p = _inside(target, plan)
                if not p.exists():
                    raise ProfileError("%s 的 plan_file 不存在: %s" % (aid, plan))
            if budget <= 0:
                warnings.append("%s: probe-verify 没有正预算，frontier 会 blocked" % aid)
            if "--allow-probe" not in tokens and "--allow-write" not in tokens:
                warnings.append("%s: probe 动作未写授权旗标，执行时仍需宿主显式放行" % aid)

        out.append({
            "id": aid,
            "node": node,
            "type": atype,
            "when_status": a.get("when_status") or ["open_proof_gap"],
            "hypothesis": a.get("hypothesis") or "",
            "preconditions": a.get("preconditions") or [],
            "expected_signal": a.get("expected_signal") or "",
            "stop_if": a.get("stop_if") or "",
            "priority": int(a.get("priority") or 5),
            "budget": budget,
            "command": a.get("command"),
            "local_action": a.get("local_action"),
            "params": params,
            "evidence": a.get("evidence") or [],
            "why_not_others": a.get("why_not_others") or "",
            "owner": a.get("owner") or "host-agent",
        })
    return {"schema": data.get("schema") or "frontier-profile/v1",
            "actions": out, "warnings": warnings}


def _fmt(template, target, scope):
    host = str((scope.get("hosts") or [""])[0] or "")
    scheme = str(scope.get("scheme") or "http")
    return str(template).format(target=str(Path(target).resolve()), host=host,
                                url="%s://%s/" % (scheme, host))


def command_for(action, target, scope=None):
    """渲染成可读命令；只用于展示与审计，执行仍走 subprocess 参数数组。"""
    scope = scope or _scope(target)
    raw = action.get("command")
    tokens = _parse_command(raw)
    tokens = [_fmt(t, target, scope) for t in tokens]
    if tokens and Path(tokens[0]).name in ("python3", "python", "py"):
        tokens = tokens[1:]
    return " ".join(shlex.quote(t) for t in
                    [PYTHON, str(ROOT / "probe.py"),
                     "--target", str(Path(target).resolve())] +
                    [t for t in tokens if t not in ("probe.py",)])


def action_for(action, target, scope=None):
    """把 profile 动作展开成 Action JSON。

    - http/http_session：params 直接透传；
    - probe-verify：command 只能以 probe.py 为入口，去掉 python/probe.py/--target
      后作为 argv，交给 ProbeLegacyAdapter；仍是 probe.py 唯一出口。
    """
    atype = action.get("type")
    if atype == "probe-verify":
        tokens = _parse_command(action.get("command") or [])
        if tokens and Path(tokens[0]).name in ("python3", "python", "py"):
            tokens = tokens[1:]
        if tokens and Path(tokens[0]).name == PROBE_ENTRY:
            tokens = tokens[1:]
        while "--target" in tokens:
            i = tokens.index("--target")
            del tokens[i:i + 2]
        if not tokens:
            raise ProfileError("%s 的 command 没有 probe.py 子命令" % action.get("id"))
        return {
            "id": action["id"],
            "kind": "probe",
            "params": {"argv": tokens},
            "budget": int(action.get("budget") or 1),
            "description": action.get("hypothesis") or "",
            "judge": "probe",
        }
    if atype not in ("http", "http_session"):
        return None
    params = dict(action.get("params") or {})
    params.setdefault("method", "GET")
    return {
        "id": action["id"],
        "kind": atype,
        "params": params,
        "budget": int(action.get("budget") or 1),
        "description": action.get("hypothesis") or "",
        "judge": params.pop("judge", None) or "http",
    }


def plan_for(action, target):
    plan = (action.get("params") or {}).get("plan_file")
    if not plan:
        return None
    p = _inside(target, plan)
    return p if p.exists() else None


def main():
    ap = argparse.ArgumentParser(description="frontier-profile schema 校验（只读）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    try:
        data = load(args.target)
    except ProfileError as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False))
        return 2
    print(json.dumps({"ok": True, "schema": data["schema"],
                      "actions": len(data["actions"]),
                      "warnings": data["warnings"]}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
