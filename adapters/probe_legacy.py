#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""adapters.probe_legacy —— 兼容现有 probe.py 的 Action adapter。

它把旧 CLI 包成 Executor 可调用的动作，不改变 probe.py 的证据格式。
新协议应优先写自己的 adapter；这里只是迁移期的桥。
"""
import json
import subprocess
import sys
from pathlib import Path

from core.contracts import Observation
from .base import Adapter

_ROOT_HINT = Path(__file__).resolve().parents[1]
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT, PYTHON  # noqa: E402


class ProbeLegacyAdapter(Adapter):
    name = "probe_legacy"

    def supports(self, action):
        return action.kind == "probe"

    def execute(self, action, target, decision, policy):
        argv = list((action.params or {}).get("argv") or [])
        if not argv:
            return Observation(ok=False, kind="probe", error="probe action 缺少 argv")
        # 不允许 adapter 解释任意 shell；只允许 probe.py 子命令。
        cmd = [PYTHON, str(ROOT / "probe.py"), "--target", str(target.root), *argv]
        # cwd 落在 target：profile 里的 --plan 是相对 target 的路径，
        # 在框架根目录执行会把 plan 解析到错误位置。
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300,
                           cwd=str(target.root))
        out = (r.stdout or "").strip()
        try:
            data = json.loads(out)
        except Exception:
            return Observation(ok=False, kind="probe", body=out[:4000],
                               error=(r.stderr or "")[:400],
                               meta={"argv": argv, "returncode": r.returncode})
        return Observation(ok=bool(data.get("ok", r.returncode == 0)), kind="probe",
                           status=data.get("status"),
                           body=json.dumps(data, ensure_ascii=False)[:4000],
                           evidence=data.get("evidence", ""),
                           meta={"data": data, "argv": argv,
                                 "returncode": r.returncode})
