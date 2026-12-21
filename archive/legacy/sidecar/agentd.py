# -*- coding: utf-8 -*-
"""sidecar 总控 CLI（Phase 2）。

用法：
  python3 -m sidecar.agentd --target T --start --workers 3 --steps 30
  python3 -m sidecar.agentd --target T --once --json

默认使用 FakeBackend + 每角色独立进程（process host），不产生真实网络请求。
接真实模型：
  OPENAI_API_KEY=... OPENAI_MODEL=... \
  python3 -m sidecar.agentd --target T --backend openai --start --workers 3
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

_ROOT_HINT = next((p for p in Path(__file__).resolve().parents if (p / "runtime_env.py").exists()), Path(__file__).resolve().parents[1])
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT, PYTHON  # noqa: E402

import campaign  # noqa: E402

from .bridge import FileLeaderBridge, LeaderRelay  # noqa: E402
from .client_process import BodyProcessClient  # noqa: E402
from .host import LocalProcessHost, ThreadHostAdapter  # noqa: E402
from .identity import RoleTokenBroker  # noqa: E402
from .llm import FakeBackend, OpenAICompatBackend  # noqa: E402
from .role_runner import RoleRunner  # noqa: E402
from .supervisor import SidecarSupervisor  # noqa: E402


def _backend(name: str, model: str = "", api_key: str = "", base_url: str = ""):
    name = str(name or "fake").strip().lower()
    if name == "fake":
        return FakeBackend()
    if name in ("openai", "openai-compatible", "compat"):
        return OpenAICompatBackend(model=model or None,
                                   api_key=api_key or None,
                                   base_url=base_url or None)
    raise ValueError("未知 backend: %s（fake/openai）" % name)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="sidecar 运行时总控（Phase 3）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--steps", type=int, default=0,
                    help="0=一直跑；--once 等价于 --steps 1")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--ttl", type=int, default=60)
    ap.add_argument("--backend", default="fake", choices=["fake", "openai"])
    ap.add_argument("--host", default="process", choices=["process", "thread"],
                    help="process=每个角色独立进程（唯一受支持）；thread=已禁用")
    ap.add_argument("--model", default="")
    ap.add_argument("--api-key", default="")
    ap.add_argument("--base-url", default="")
    ap.add_argument("--start", action="store_true", help="启动前先 campaign start")
    ap.add_argument("--stop-campaign", action="store_true", help="退出时 campaign stop")
    ap.add_argument("--no-role-tokens", action="store_true",
                    help="不自动 mission.spawn-plan / 不换 role token（兼容旧 target）")
    ap.add_argument("--no-leader-bridge", action="store_true",
                    help="不启文件版 Leader 桥（默认启，路径 target/.sidecar/leader-*.jsonl）")
    ap.add_argument("--force-role-tokens", action="store_true",
                    help="强制重签 role plan；会让现有 role token 失效")
    ap.add_argument("--keep-agents", action="store_true", help="退出时不 stop 角色线程")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    # v7.9.3：thread host 没有独立 PID，过不了 roles_runtime 的进程门禁。
    # 与其留下“能启动但所有角色都 ROLE_PROCESS_UNBOUND”的坑，不如显式拒绝。
    if args.host == "thread":
        out = {"ok": False, "code": "THREAD_HOST_UNSUPPORTED",
               "reason": ("thread host 在同一进程内跑角色，无法提供独立 BODY_ROLE_PID；"
                          "请用 --host process（默认）。ThreadHostAdapter 仅保留给单元测试。")}
        print(json.dumps(out, ensure_ascii=False, indent=2) if args.json else
              "THREAD_HOST_UNSUPPORTED: " + out["reason"])
        return 3

    target = str(Path(args.target).resolve())
    steps = 1 if args.once else max(0, int(args.steps or 0))
    interval = max(0.2, float(args.interval or 1.0))
    backend = _backend(args.backend, args.model, args.api_key, args.base_url)

    broker = RoleTokenBroker(target, workers=args.workers, ttl=args.ttl,
                             enabled=not args.no_role_tokens)
    if args.start and broker.enabled:
        broker.bootstrap(force=args.force_role_tokens)
        if broker.error and not args.json:
            print("role tokens skipped: %s" % broker.error, file=sys.stderr)

    if args.start:
        try:
            old = campaign.load(target)
            if not old or old.get("status") in campaign.TERMINAL:
                campaign.start(target, workers=args.workers,
                               tick=max(1, int(interval)),
                               max_minutes=240, force=False)
        except Exception as exc:
            if not args.json:
                print("campaign start skipped: %s" % exc, file=sys.stderr)

    def factory(spec):
        token = str((spec.metadata or {}).get("role_token") or "")
        client = BodyProcessClient(target, spec.role, spec.agent_id, token=token)
        return RoleRunner(target, spec.role, spec.agent_id, backend=backend,
                          client=client, ttl=args.ttl, interval=interval)

    if args.host == "process":
        def command_builder(spec):
            return [PYTHON, "-m", "sidecar.role_main",
                    "--target", target, "--role", spec.role,
                    "--agent", spec.agent_id, "--ttl", str(args.ttl),
                    "--interval", str(interval), "--backend", args.backend]

        def env_builder(spec):
            env = dict(os.environ)
            env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
            token = str((spec.metadata or {}).get("role_token") or "")
            if token:
                env["BODY_SIDECAR_ROLE_TOKEN"] = token
            env["BODY_SIDECAR_BACKEND"] = args.backend
            if args.model:
                env["OPENAI_MODEL"] = args.model
            if args.base_url:
                env["OPENAI_BASE_URL"] = args.base_url
            if args.api_key:
                env["OPENAI_API_KEY"] = args.api_key
            return env

        host = LocalProcessHost(command_builder, cwd=str(ROOT), env_builder=env_builder)
    else:
        host = ThreadHostAdapter(factory, interval=interval)
    bridge = None if args.no_leader_bridge else FileLeaderBridge(target)
    leader_client = BodyProcessClient(target, "Leader", "leader")
    relay = LeaderRelay(target, bridge, leader_client) if bridge else None
    sup = SidecarSupervisor(target, host=host,
                            tick_fn=lambda: campaign.tick(target),
                            workers=args.workers, ttl=args.ttl,
                            token_for=lambda spec: broker.token_for(spec.role, spec.agent_id),
                            report_fn=bridge.report if bridge else None)
    # 角色门禁要求 Planner+Worker 同时就位才允许 dispatch；先把池拉起来，
    # 否则 Planner 第一条 intent 会被 ROLE_NOT_READY 拒绝，形成启动死锁。
    if args.start:
        # 先起 Worker 池，再起 Planner；否则 Planner 第一条 dispatch 会撞上
        # "probe 阶段还缺 Worker"的角色门禁。
        sup.ensure_workers()
        sup.ensure("Planner")
    count = 0
    last = {}
    try:
        while True:
            last = sup.step()
            if relay is not None:
                try:
                    last["leader"] = relay.poll()
                except Exception as exc:
                    last["leader"] = {"ok": False, "error": str(exc)}
            count += 1
            if args.json:
                print(json.dumps(last, ensure_ascii=False))
            else:
                print("[sidecar] step=%d status=%s alive=%d actions=%d"
                      % (count, last.get("tick_status") or "-",
                         (last.get("agents") or {}).get("alive", 0),
                         len(last.get("actions") or [])))
            if steps and count >= steps:
                break
            time.sleep(interval)
    except KeyboardInterrupt:
        if not args.json:
            print("[sidecar] interrupted", file=sys.stderr)
    finally:
        if not args.keep_agents:
            sup.stop_all("cli_exit")
        if args.stop_campaign:
            try:
                campaign.stop(target, by="sidecar")
            except Exception:
                pass
    if args.json:
        print(json.dumps({"ok": True, "steps": count, "last": last,
                          "identity": broker.status(),
                          "leader_bridge": {"enabled": bool(bridge),
                                            "inbox": str(bridge.inbox) if bridge else "",
                                            "outbox": str(bridge.outbox) if bridge else ""}},
                         ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
