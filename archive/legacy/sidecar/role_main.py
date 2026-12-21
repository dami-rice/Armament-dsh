# -*- coding: utf-8 -*-
"""独立角色进程入口（Phase 3）。

由 sidecar.host.LocalProcessHost 启动：
  python -m sidecar.role_main --target T --role Worker-1 --agent worker-1-g1

token 从环境变量 BODY_SIDECAR_ROLE_TOKEN 读，不放在 argv 里。
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

_ROOT_HINT = next((p for p in Path(__file__).resolve().parents if (p / "runtime_env.py").exists()), Path(__file__).resolve().parents[1])
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT, PYTHON  # noqa: E402

from .client_process import BodyProcessClient  # noqa: E402
import roles_runtime  # noqa: E402
from .llm import FakeBackend, OpenAICompatBackend  # noqa: E402
from .role_runner import RoleRunner  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="sidecar 独立角色进程")
    ap.add_argument("--target", required=True)
    ap.add_argument("--role", required=True)
    ap.add_argument("--agent", required=True)
    ap.add_argument("--ttl", type=int, default=60)
    ap.add_argument("--interval", type=float, default=0.5)
    ap.add_argument("--backend", default=os.environ.get("BODY_SIDECAR_BACKEND", "fake"))
    ap.add_argument("--model", default=os.environ.get("OPENAI_MODEL", ""))
    ap.add_argument("--base-url", default=os.environ.get("OPENAI_BASE_URL", ""))
    args = ap.parse_args(argv)

    token = os.environ.get("BODY_SIDECAR_ROLE_TOKEN", "")
    # v7.9.2 WP1：角色进程自己声明 PID，receipt 和子进程都继承这个值。
    # 这样宿主 shell 即使拿到 token，也没有 BODY_ROLE_PID，发不了包。
    os.environ["BODY_ROLE_PID"] = str(os.getpid())
    try:
        roles_runtime.bind_process(args.target, args.role, args.agent,
                                   os.getpid(), token=token)
    except Exception:
        # 没有 receipt 的旧 target/测试兼容；sidecar 模式会在 require 时硬拒。
        pass
    backend_name = str(args.backend or "fake").lower()
    if backend_name == "fake":
        backend = FakeBackend()
    else:
        backend = OpenAICompatBackend(model=args.model or None,
                                     api_key=os.environ.get("OPENAI_API_KEY", ""),
                                     base_url=args.base_url or None)
    client = BodyProcessClient(args.target, args.role, args.agent, token=token)
    runner = RoleRunner(args.target, args.role, args.agent, backend=backend,
                        client=client, ttl=args.ttl, interval=args.interval)
    runner.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
