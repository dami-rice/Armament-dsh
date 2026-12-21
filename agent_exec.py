#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent_exec.py —— 宿主 agent 执行单个 Action 的入口。

设计目的：AI 不在框架内，宿主 agent（豆包/Claude Code/自研 agent）自己读
`agent_plan.py` 的上下文和 proposal，选一个 Action，再交给本入口执行。
`--planner llm` 只是可选适配器，不要求 API key。

用法：
  python3 agent_plan.py --target T --json > proposal.json
  python3 agent_exec.py --target T --proposal-file proposal.json
  python3 agent_exec.py --target T --action-file action.json
  python3 agent_exec.py --target T --action-json '{"kind":"http",...}'

安全：
  - 仍然过 core.Policy：scope、预算、写方法、授权、速率窗、kill switch；
  - 不绕过 probe.py 唯一出口；
  - 不把 Agent 的文本拼成 shell 命令，只接受结构化 Action。
"""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

_ROOT_HINT = Path(__file__).resolve().parent
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT, PYTHON  # noqa: E402

from agent.planner import validate_action  # noqa: E402
from adapters.http_generic import HttpGenericAdapter  # noqa: E402
from adapters.http_session import HttpSessionAdapter  # noqa: E402
from adapters.probe_legacy import ProbeLegacyAdapter  # noqa: E402
from core.contracts import Action, Target  # noqa: E402
from core.executor import Executor  # noqa: E402
import role_policy  # noqa: E402
import roles_runtime  # noqa: E402
import campaign  # noqa: E402
import legacy_gate  # noqa: E402


def _load_action(args):
    if args.action_json:
        return json.loads(args.action_json)
    raw = None
    if args.action_file:
        raw = json.loads(Path(args.action_file).read_text(encoding="utf-8"))
    elif args.proposal_file:
        raw = json.loads(Path(args.proposal_file).read_text(encoding="utf-8"))
    elif args.stdin:
        raw = json.loads(sys.stdin.read())
    if raw is None:
        raise SystemExit("需要 --action-json / --action-file / --proposal-file / --stdin")
    # proposal 文件可能是 {proposal:{action:...}} 或 {action:...}
    if isinstance(raw, dict) and isinstance(raw.get("proposal"), dict):
        raw = raw["proposal"]
    if isinstance(raw, dict) and raw.get("action") is not None:
        raw = raw["action"]
    return raw


def main():
    ap = argparse.ArgumentParser(description="宿主 agent 执行单个结构化 Action")
    ap.add_argument("--target", required=True)
    ap.add_argument("--role", dest="body_role",
                    default=os.environ.get("BODY_ROLE", "Worker"),
                    choices=list(role_policy.ROLES))
    ap.add_argument("--role-token", dest="role_token",
                    default=os.environ.get("BODY_ROLE_TOKEN", ""))
    ap.add_argument("--agent", default=os.environ.get("BODY_AGENT", ""))
    ap.add_argument("--action-json")
    ap.add_argument("--action-file")
    ap.add_argument("--proposal-file")
    ap.add_argument("--stdin", action="store_true")
    ap.add_argument("--allow-write", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--sync-state", action="store_true",
                    help="执行后把 traffic/evidence 同步回 primitives/state.db")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    campaign_gate = campaign.guard(args.target)
    if not campaign_gate.get("ok"):
        print(json.dumps(campaign_gate, ensure_ascii=False, indent=2))
        return 3
    legacy_problem = legacy_gate.problem(args.target, action="agent-exec")
    if legacy_problem:
        print(json.dumps(legacy_problem, ensure_ascii=False, indent=2))
        return 3
    gate = roles_runtime.require(args.target, "agent-exec",
                                 role=args.body_role, token=args.role_token,
                                 agent=args.agent)
    if not gate.get("ok"):
        print(json.dumps(gate, ensure_ascii=False, indent=2))
        return 3
    raw = _load_action(args)
    if isinstance(raw, dict) and isinstance(raw.get("action"), dict):
        raw = raw["action"]
    if not isinstance(raw, dict):
        raise SystemExit("Action 必须是 JSON 对象")
    normalized = validate_action(raw)
    action = Action(
        id=str(raw.get("id") or "host-action"),
        kind=normalized["kind"],
        params=normalized["params"],
        budget=normalized["budget"],
        description=normalized.get("description") or "",
    )
    target = Target.from_path(args.target)
    adapters = [HttpGenericAdapter(), HttpSessionAdapter(), ProbeLegacyAdapter()]
    ex = Executor(adapters)
    obs = ex.execute(action, target, allow_write=args.allow_write,
                     dry_run=args.dry_run)
    sync = {}
    if args.sync_state and not args.dry_run:
        for label, argv in (
            ("primitives", ["primitives.py", "--target", str(target.root), "sync", "--apply"]),
            ("state", ["state.py", "--target", str(target.root), "import"]),
        ):
            r = subprocess.run([PYTHON, str(ROOT / argv[0]), *argv[1:]],
                               capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
            sync[label] = {"returncode": r.returncode,
                           "stdout": (r.stdout or "").strip()[:800],
                           "stderr": (r.stderr or "").strip()[:400]}
    out = {
        "target": str(target.root),
        "action": action.to_dict(),
        "judge": normalized.get("judge"),
        "observation": obs.to_dict(),
        "state_sync": sync,
    }
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    if not obs.ok and (obs.meta or {}).get("policy", {}).get("code") == "ENGAGEMENT":
        return 2
    return 0 if obs.ok else 1


if __name__ == "__main__":
    sys.exit(main())
