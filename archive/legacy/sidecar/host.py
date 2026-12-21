# -*- coding: utf-8 -*-
"""宿主适配层。

sidecar 不假设宿主平台一定能创建子 agent。统一接口只有三个动作：
spawn(spec) / stop(agent_id) / list()。

- FakeHostAdapter：测试用，只记录，不启动进程；
- LocalProcessHost：本地起独立进程（Phase 2 接 role_runner）；
- HostAgentAdapter：平台适配器的抽象，WorkBuddy/豆包后续实现。
"""
from __future__ import annotations

import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

_P = Path(__file__).resolve()
_ROOT_HINT = _P.parent.parent
if not (_ROOT_HINT / "runtime_env.py").exists():
    for _cand in _P.parents:
        if (_cand / "runtime_env.py").exists():
            _ROOT_HINT = _cand
            break
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
import process_guard  # noqa: E402

from .contracts import AgentSpec


class HostAdapter:
    name = "base"

    def spawn(self, spec: AgentSpec) -> Dict[str, Any]:
        raise NotImplementedError

    def stop(self, agent_id: str) -> Dict[str, Any]:
        raise NotImplementedError

    def list(self) -> List[Dict[str, Any]]:
        return []


class FakeHostAdapter(HostAdapter):
    """只记录 spawn/stop，用于单测和 dry-run。"""

    name = "fake"

    def __init__(self):
        self.spawned: List[Dict[str, Any]] = []
        self.stopped: List[str] = []
        self._next_pid = 41000

    def spawn(self, spec: AgentSpec) -> Dict[str, Any]:
        self._next_pid += 1
        rec = {
            "ok": True,
            "adapter": self.name,
            "agent_id": spec.agent_id,
            "role": spec.role,
            "slot": spec.slot,
            "session": spec.session,
            "generation": spec.generation,
            "pid": self._next_pid,
        }
        self.spawned.append(dict(rec))
        return rec

    def stop(self, agent_id: str) -> Dict[str, Any]:
        self.stopped.append(str(agent_id or ""))
        return {"ok": True, "adapter": self.name, "agent_id": agent_id}

    def list(self) -> List[Dict[str, Any]]:
        return list(self.spawned)


class ThreadHostAdapter(HostAdapter):
    """在同一个 sidecar 进程里用独立线程运行角色循环。

    Phase 2 用线程验证协议；Phase 3 可无痛换成本地进程或平台子 agent。
    factory(spec) 必须返回带 run(stop_event=..., interval=...) 的对象。
    """

    name = "thread"

    def __init__(self, factory: Callable[[AgentSpec], Any],
                 interval: float = 0.2):
        if not callable(factory):
            raise ValueError("ThreadHostAdapter 需要 factory(spec)")
        self.factory = factory
        self.interval = max(0.05, float(interval or 0.2))
        self._threads: Dict[str, threading.Thread] = {}
        self._stops: Dict[str, threading.Event] = {}
        self._runners: Dict[str, Any] = {}

    def spawn(self, spec: AgentSpec) -> Dict[str, Any]:
        runner = self.factory(spec)
        stop = threading.Event()

        def _target():
            try:
                runner.run(stop_event=stop, interval=self.interval)
            except Exception:
                # runner.run 内部已经写 ROLE_ERROR；这里只保证线程不炸主进程。
                return

        thread = threading.Thread(target=_target, name="sidecar-%s" % spec.agent_id,
                                  daemon=True)
        self._runners[spec.agent_id] = runner
        self._stops[spec.agent_id] = stop
        self._threads[spec.agent_id] = thread
        thread.start()
        return {
            "ok": True,
            "adapter": self.name,
            "agent_id": spec.agent_id,
            "role": spec.role,
            "slot": spec.slot,
            "session": spec.session,
            "generation": spec.generation,
            "pid": 0,
        }

    def stop(self, agent_id: str) -> Dict[str, Any]:
        agent_id = str(agent_id or "")
        stop = self._stops.pop(agent_id, None)
        thread = self._threads.pop(agent_id, None)
        self._runners.pop(agent_id, None)
        if stop is not None:
            stop.set()
        if thread is not None:
            thread.join(timeout=2.0)
        return {"ok": True, "adapter": self.name, "agent_id": agent_id}

    def list(self) -> List[Dict[str, Any]]:
        out = []
        for agent_id, thread in list(self._threads.items()):
            out.append({
                "agent_id": agent_id,
                "status": "running" if thread.is_alive() else "exited",
            })
        return out


class LocalProcessHost(HostAdapter):
    """本地进程宿主；command_builder 负责把 AgentSpec 变成 argv。"""

    name = "local-process"

    def __init__(self, command_builder: Callable[[AgentSpec], List[str]],
                 cwd: Optional[str] = None,
                 env_builder: Optional[Callable[[AgentSpec], Dict[str, str]]] = None):
        if not callable(command_builder):
            raise ValueError("LocalProcessHost 需要 command_builder(spec)->argv")
        self.command_builder = command_builder
        self.cwd = cwd
        self.env_builder = env_builder
        self._procs: Dict[str, subprocess.Popen] = {}

    def spawn(self, spec: AgentSpec) -> Dict[str, Any]:
        argv = [str(x) for x in (self.command_builder(spec) or [])]
        if not argv:
            raise ValueError("command_builder 返回空 argv")
        # v8.3.3 R5 SO-2：只允许 Python + framework 内脚本/模块，禁止任意命令执行面。
        argv = process_guard.validate_argv(argv)
        env = None
        if self.env_builder is not None:
            env = self.env_builder(spec)
        proc = subprocess.Popen(argv, cwd=self.cwd, env=env)
        self._procs[spec.agent_id] = proc
        return {
            "ok": True,
            "adapter": self.name,
            "agent_id": spec.agent_id,
            "role": spec.role,
            "slot": spec.slot,
            "session": spec.session,
            "generation": spec.generation,
            "pid": proc.pid,
        }

    def stop(self, agent_id: str) -> Dict[str, Any]:
        proc = self._procs.pop(str(agent_id or ""), None)
        if proc is None:
            return {"ok": True, "adapter": self.name, "agent_id": agent_id,
                    "already_gone": True}
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        return {"ok": True, "adapter": self.name, "agent_id": agent_id,
                "returncode": proc.returncode}

    def list(self) -> List[Dict[str, Any]]:
        out = []
        for agent_id, proc in list(self._procs.items()):
            out.append({
                "agent_id": agent_id,
                "pid": proc.pid,
                "status": "running" if proc.poll() is None else "exited",
                "returncode": proc.returncode,
            })
        return out


class HostAgentAdapter(HostAdapter):
    """平台子 agent 适配器抽象。

    子类实现 spawn/stop；sidecar 只依赖这个接口，不依赖具体平台。
    """

    name = "host-agent"

    def spawn(self, spec: AgentSpec) -> Dict[str, Any]:
        raise NotImplementedError("由具体平台适配器实现")

    def stop(self, agent_id: str) -> Dict[str, Any]:
        raise NotImplementedError("由具体平台适配器实现")
