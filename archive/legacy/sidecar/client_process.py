# -*- coding: utf-8 -*-
"""带 role token 的 body/probe/agent_exec 子进程客户端。

Phase 2 的 BodyClient 直接 import body_api，适合 FakeLLM 跑协议；
Phase 3 换成这里：每次动作都起一个短命子进程，走 body.py / probe.py /
agent_exec.py 的正式入口，并带 --role / --role-token / --agent。

约束：
- 不在 sidecar 内直接发 HTTP；
- 不把 token 写进 registry / events / 日志；
- body.py 的 JSON 输出是唯一结果来源。
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .client import BodyClient

_ROOT_HINT = next((p for p in Path(__file__).resolve().parents if (p / "runtime_env.py").exists()), Path(__file__).resolve().parents[1])
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT, PYTHON  # noqa: E402


class BodyCommandError(RuntimeError):
    def __init__(self, argv: List[str], returncode: int, data: Any, stderr: str = ""):
        self.argv = list(argv or [])
        self.returncode = int(returncode or 0)
        self.data = data
        self.stderr = str(stderr or "")
        detail = ""
        if isinstance(data, dict):
            detail = str(data.get("error") or data.get("reason") or data.get("hint") or "")
        if not detail:
            detail = self.stderr.strip()
        super().__init__("body 子进程失败 rc=%s: %s" % (self.returncode, detail))
        self.code = (data or {}).get("code") if isinstance(data, dict) else ""


def _parse_json(text: str) -> Any:
    text = str(text or "").strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except Exception:
        pass
    # body.py 正常只打印一个 JSON；这里兼容前后有警告行的情况。
    lines = [ln for ln in text.splitlines() if ln.strip().startswith("{")]
    for ln in reversed(lines):
        try:
            return json.loads(ln)
        except Exception:
            continue
    raise ValueError("无法解析子进程 JSON 输出: %s" % text[:500])


def _add(cmd: List[str], flag: str, value: Any) -> None:
    if value is None or value == "" or value is False:
        return
    if isinstance(value, (list, tuple)):
        vals = [str(v) for v in value if str(v) != ""]
        if vals:
            cmd.append(flag)
            cmd.extend(vals)
        return
    cmd.extend([flag, str(value)])


def _add_repeat(cmd: List[str], flag: str, value: Any) -> None:
    if value is None or value == "" or value is False:
        return
    if isinstance(value, (list, tuple)):
        for v in value:
            if str(v) != "":
                cmd.extend([flag, str(v)])
        return
    cmd.extend([flag, str(value)])


def _add_flag(cmd: List[str], flag: str, value: Any) -> None:
    if value:
        cmd.append(flag)


class BodyProcessClient(BodyClient):
    """每次 execute 都起独立 body/probe/agent_exec 子进程。"""

    def __init__(self, target: str, role: str = "", agent: str = "",
                 token: str = "", python: str = "", timeout: int = 180):
        super().__init__(target)
        self.role = str(role or "")
        self.agent = str(agent or "")
        self.token = str(token or "")
        self.python = str(python or PYTHON)
        self.timeout = max(5, int(timeout or 180))

    def _argv(self, script: str, args: List[str]) -> List[str]:
        cmd = [self.python, str(ROOT / script), "--target", self.target]
        if self.role:
            cmd.extend(["--role", self.role])
        if self.token:
            cmd.extend(["--role-token", self.token])
        if self.agent:
            cmd.extend(["--agent", self.agent])
        cmd.extend([str(x) for x in args])
        return cmd

    def _run(self, script: str, args: List[str], timeout: Optional[int] = None):
        argv = self._argv(script, args)
        proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=int(timeout or self.timeout))
        try:
            data = _parse_json(proc.stdout)
        except Exception:
            data = {"ok": False, "error": proc.stdout.strip() or "空输出",
                    "stderr": proc.stderr.strip()}
        if proc.returncode != 0 or (isinstance(data, dict) and data.get("ok") is False):
            raise BodyCommandError(argv, proc.returncode, data, proc.stderr)
        return data

    def _body(self, args: List[str], timeout: Optional[int] = None):
        return self._run("body.py", args, timeout=timeout)

    def _probe(self, args: List[str], timeout: Optional[int] = None):
        return self._run("probe.py", args, timeout=timeout)

    def execute(self, role: str, agent: str, action: Dict[str, Any]) -> Dict[str, Any]:
        tool = str((action or {}).get("tool") or "").strip()
        args = dict((action or {}).get("args") or {})
        if not tool:
            raise ValueError("action 缺少 tool")
        if tool == "wait":
            return {"ok": True, "tool": tool, "waited": True}
        if tool == "stop":
            return {"ok": True, "tool": tool, "stopped": True}
        try:
            result = self._dispatch(tool, args)
        except BodyCommandError as exc:
            # 三个 Worker 抢同一条 intent，输家不是故障，是正常 CAS 竞争。
            if tool == "intent_claim" and "已被" in str(exc):
                return {"ok": False, "tool": tool, "soft": True,
                        "result": exc.data, "error": str(exc)}
            raise
        return {"ok": True, "tool": tool, "result": result}

    def _dispatch(self, tool: str, args: Dict[str, Any]) -> Any:
        if tool == "intent_dispatch":
            cmd = ["intent", "dispatch"]
            _add(cmd, "--summary", args.get("summary"))
            _add(cmd, "--summary-file", args.get("summary_file"))
            _add_flag(cmd, "--summary-stdin", args.get("summary_stdin"))
            _add(cmd, "--budget", args.get("budget"))
            _add(cmd, "--candidate-id", args.get("candidate_id"))
            _add(cmd, "--parent-ids", args.get("parent_ids"))
            _add(cmd, "--asset-ids", args.get("asset_ids"))
            _add(cmd, "--priority", args.get("priority"))
            _add(cmd, "--test-class", args.get("test_class"))
            _add_repeat(cmd, "--skill-ref", args.get("skill_ref"))
            _add(cmd, "--by", args.get("by") or self.agent or "planner")
            _add(cmd, "--source", args.get("source") or "planner")
            _add(cmd, "--directive", args.get("directive") or args.get("origin_directive"))
            _add(cmd, "--dedupe-key", args.get("dedupe_key"))
            _add_flag(cmd, "--cold-start", args.get("cold_start"))
            return self._body(cmd)

        if tool == "intent_claim":
            cmd = ["intent", "claim", "--id", str(args.get("id") or args.get("intent_id") or ""),
                   "--agent", self.agent or str(args.get("agent") or "")]
            _add(cmd, "--ttl", args.get("ttl"))
            return self._body(cmd)

        if tool == "intent_heartbeat":
            cmd = ["intent", "heartbeat", "--id", str(args.get("id") or args.get("intent_id") or ""),
                   "--agent", self.agent or str(args.get("agent") or "")]
            _add(cmd, "--ttl", args.get("ttl"))
            return self._body(cmd)

        if tool == "intent_release":
            cmd = ["intent", "release", "--id", str(args.get("id") or args.get("intent_id") or ""),
                   "--agent", self.agent or str(args.get("agent") or "")]
            return self._body(cmd)

        if tool == "intent_finish":
            cmd = ["intent", "finish", "--id", str(args.get("id") or args.get("intent_id") or ""),
                   "--state", str(args.get("state") or ""),
                   "--agent", self.agent or str(args.get("agent") or "")]
            _add(cmd, "--reason", args.get("reason"))
            _add(cmd, "--verdict", args.get("verdict"))
            _add_repeat(cmd, "--evidence", args.get("evidence"))
            _add_repeat(cmd, "--tried", args.get("tried"))
            _add(cmd, "--remaining", args.get("remaining"))
            _add(cmd, "--blocked-by", args.get("blocked_by"))
            return self._body(cmd)

        if tool == "intent_wait":
            cmd = ["intent", "wait"]
            _add(cmd, "--timeout", args.get("timeout"))
            _add(cmd, "--poll", args.get("poll"))
            _add(cmd, "--test-class", args.get("test_class"))
            return self._body(cmd, timeout=int(args.get("timeout") or 90) + 15)

        if tool == "verify":
            cmd = ["verify", "--finding", str(args.get("finding") or ""),
                   "--by", str(args.get("by") or self.agent or ""),
                   "--result", str(args.get("result") or "")]
            _add_repeat(cmd, "--evidence", args.get("evidence"))
            _add(cmd, "--note", args.get("note"))
            return self._body(cmd)

        if tool == "close_gap":
            cmd = ["close-gap", "--type", str(args.get("type") or args.get("gap_type") or ""),
                   "--by", str(args.get("by") or self.agent or "")]
            _add_repeat(cmd, "--evidence", args.get("evidence"))
            _add(cmd, "--url", args.get("url"))
            _add(cmd, "--note", args.get("note"))
            return self._body(cmd)

        if tool == "msg_send":
            cmd = ["msg", "send", "--to", str(args.get("to") or ""),
                   "--text", str(args.get("text") or "")]
            _add(cmd, "--kind", args.get("kind") or "note")
            _add(cmd, "--ref", args.get("ref"))
            return self._body(cmd)

        if tool == "msg_inbox":
            cmd = ["msg", "inbox"]
            _add(cmd, "--agent", args.get("agent") or self.agent)
            _add(cmd, "--since", args.get("since"))
            _add(cmd, "--limit", args.get("limit"))
            _add_flag(cmd, "--peek", args.get("peek", True))
            return self._body(cmd)

        if tool == "msg_ack":
            cmd = ["msg", "ack", "--id", str(args.get("id") or "")]
            _add(cmd, "--intent-ids", args.get("intent_ids"))
            _add(cmd, "--text", args.get("text"))
            return self._body(cmd)

        if tool == "msg_directive":
            # Leader 的想法统一走 directive 消息，不直接派 intent。
            cmd = ["msg", "send", "--to", "Planner", "--kind", "directive",
                   "--text", str(args.get("text") or args.get("directive") or "")]
            _add(cmd, "--ref", args.get("ref"))
            return self._body(cmd)

        if tool == "brief":
            base = str(args.get("role") or self.role).lower()
            # role 可能是 Planner/Worker-1/Verifier；brief 只吃 base role。
            base = "worker" if base.startswith("worker") else base
            cmd = ["brief", "--role", base]
            _add(cmd, "--intent", args.get("intent"))
            _add(cmd, "--finding", args.get("finding"))
            _add(cmd, "--scenario", args.get("scenario"))
            _add(cmd, "--top", args.get("top"))
            return self._body(cmd)

        if tool == "graph_show":
            cmd = ["graph", "show"]
            _add(cmd, "--kind", args.get("kind"))
            _add(cmd, "--limit", args.get("limit"))
            return self._body(cmd)

        if tool == "graph_neighbors":
            return self._body(["graph", "neighbors", "--node", str(args.get("node") or "")])

        if tool == "candidates":
            cmd = ["candidates"]
            _add(cmd, "--limit", args.get("limit"))
            _add_flag(cmd, "--rotation", args.get("rotation"))
            return self._body(cmd)

        if tool == "goals":
            return self._body(["goals"])

        if tool == "can_close":
            cmd = ["can-close"]
            _add(cmd, "--goal", args.get("goal"))
            return self._body(cmd)

        if tool == "constraint_list":
            return self._body(["constraint", "list"])

        if tool == "status":
            return self._body(["status"])

        if tool == "report":
            cmd = ["report"]
            _add(cmd, "--format", args.get("format"))
            return self._body(cmd)

        if tool == "role_status":
            return self._body(["role", "status"])

        if tool == "gate":
            action = args.get("action") if "action" in args else args
            return self._body(["gate", "--action", json.dumps(action, ensure_ascii=False)])

        if tool == "scope_check":
            return self._body(["scope-check", "--url", str(args.get("url") or "")])

        if tool == "record":
            cmd = ["record", "--kind", str(args.get("kind") or "find"),
                   "--agent", self.agent]
            payload = args.get("json")
            if payload is not None:
                cmd.extend(["--json", json.dumps(payload, ensure_ascii=False)
                            if not isinstance(payload, str) else payload])
            _add(cmd, "--file", args.get("file"))
            _add(cmd, "--intent", args.get("intent"))
            return self._body(cmd)

        if tool == "record_exchange":
            cmd = ["record-exchange"]
            _add(cmd, "--method", args.get("method"))
            _add(cmd, "--url", args.get("url"))
            _add(cmd, "--status", args.get("status"))
            _add(cmd, "--import", args.get("import_file") or args.get("import"))
            _add(cmd, "--format", args.get("format"))
            _add(cmd, "--response", args.get("response"))
            _add(cmd, "--bytes", args.get("bytes"))
            _add(cmd, "--body", args.get("body"))
            _add_repeat(cmd, "--evidence", args.get("evidence"))
            _add(cmd, "--note", args.get("note"))
            _add(cmd, "--via", args.get("via"))
            _add(cmd, "--intent", args.get("intent"))
            _add(cmd, "--agent", args.get("agent") or self.agent)
            _add(cmd, "--finding", args.get("finding"))
            _add_flag(cmd, "--verification", args.get("verification"))
            _add_flag(cmd, "--dry-run", args.get("dry_run"))
            return self._body(cmd)

        if tool == "probe":
            cmd = ["send", "--url", str(args.get("url") or "")]
            _add(cmd, "--method", args.get("method") or "GET")
            headers = args.get("headers") or args.get("header") or {}
            if isinstance(headers, dict):
                for k, v in headers.items():
                    cmd.extend(["--header", "%s: %s" % (k, v)])
            elif isinstance(headers, (list, tuple)):
                for h in headers:
                    cmd.extend(["--header", str(h)])
            _add(cmd, "--body", args.get("body"))
            _add(cmd, "--body-file", args.get("body_file"))
            _add(cmd, "--note", args.get("note"))
            _add(cmd, "--intent", args.get("intent"))
            _add(cmd, "--timeout", args.get("timeout"))
            _add_flag(cmd, "--allow-write", args.get("allow_write"))
            _add_flag(cmd, "--allow-poc", args.get("allow_poc"))
            _add(cmd, "--extend-budget", args.get("extend_budget"))
            _add(cmd, "--extend-by", args.get("extend_by"))
            _add_flag(cmd, "--force", args.get("force"))
            return self._probe(cmd, timeout=int(args.get("timeout") or 120) + 15)

        if tool == "agent_exec":
            action = args.get("action") if "action" in args else args
            cmd = ["--action-json", json.dumps(action, ensure_ascii=False)]
            _add_flag(cmd, "--allow-write", args.get("allow_write"))
            _add_flag(cmd, "--dry-run", args.get("dry_run"))
            _add_flag(cmd, "--sync-state", args.get("sync_state"))
            return self._run("agent_exec.py", cmd)

        raise ValueError("角色 %s 没有实现工具: %s" % (self.role, tool))
