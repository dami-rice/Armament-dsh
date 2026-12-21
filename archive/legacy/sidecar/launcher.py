# -*- coding: utf-8 -*-
"""sidecar 启动器（v7.9.1）。

解决的问题：`mission bootstrap` 只返回角色卡，不会自己起 sidecar；
宿主于是自己领完四张卡、一个人轮扮 Planner/Worker，再口头说“已交给子代理”。

本模块只做三件事：
- start：把 `sidecar.agentd` 作为独立进程拉起，写 pid/log；
- status：读 pid，判断进程是否还活着；
- stop：终止 sidecar 进程。

边界：
- 没有模型后端时**不启动**，返回 SIDECAR_BACKEND_REQUIRED；
  只有显式 `allow_fake=True` 才允许 FakeLLM（只验证角色循环，不发真实请求）。
- token 仍由 agentd 的 RoleTokenBroker 懒签发，本模块不碰 token。
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

_P = Path(__file__).resolve()
_ROOT_HINT = _P.parent.parent
if not (_ROOT_HINT / "runtime_env.py").exists():
    for _cand in _P.parents:
        if (_cand / "runtime_env.py").exists():
            _ROOT_HINT = _cand
            break
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT, PYTHON  # noqa: E402
import process_guard  # noqa: E402


def _state_dir(target: str) -> Path:
    return Path(target).resolve() / ".sidecar"


def _pid_path(target: str) -> Path:
    return _state_dir(target) / "agentd.pid"


def _meta_path(target: str) -> Path:
    return _state_dir(target) / "agentd.json"


def _log_path(target: str) -> Path:
    return _state_dir(target) / "agentd.log"


def _alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = ctypes.windll.kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return False
            code = ctypes.c_ulong()
            ok = ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            ctypes.windll.kernel32.CloseHandle(handle)
            return bool(ok) and int(code.value) == 259  # STILL_ACTIVE
        except Exception:
            return False
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


def resolve_backend(backend: str) -> str:
    """auto -> openai（有 key）或 missing；显式 fake/openai 原样返回。"""
    name = str(backend or "auto").strip().lower()
    if name in ("openai", "openai-compatible", "compat"):
        return "openai"
    if name == "fake":
        return "fake"
    if name == "auto":
        return "openai" if (os.environ.get("OPENAI_API_KEY")
                            or os.environ.get("BODY_SIDECAR_API_KEY")
                            or os.environ.get("BODY_SIDECAR_API_KEY_FILE")) else "missing"
    return "missing"


def _api_key() -> str:
    key = os.environ.get("BODY_SIDECAR_API_KEY") or os.environ.get("OPENAI_API_KEY") or ""
    path = os.environ.get("BODY_SIDECAR_API_KEY_FILE") or ""
    if not key and path:
        try:
            key = Path(path).read_text(encoding="utf-8").strip()
        except Exception:
            key = ""
    return key


def build_command(target: str, workers: int = 3, backend: str = "auto",
                  interval: float = 1.0, model: str = "", base_url: str = "",
                  force_roles: bool = True) -> List[str]:
    """构造 agentd 命令；不判断 key，方便 dry-run/测试。"""
    name = resolve_backend(backend)
    if name == "missing":
        # 不能把“缺 key”悄悄降级成 FakeLLM；命令本身保持 openai，让 agentd 明确失败。
        name = "openai"
    argv = [PYTHON, "-m", "sidecar.agentd",
            "--target", str(Path(target).resolve()),
            "--start", "--workers", str(max(1, int(workers or 3))),
            "--steps", "0", "--backend", "openai" if name == "openai" else "fake",
            "--interval", str(max(0.2, float(interval or 1.0)))]
    if force_roles:
        argv.append("--force-role-tokens")
    if model:
        argv.extend(["--model", str(model)])
    if base_url:
        argv.extend(["--base-url", str(base_url)])
    # v8.3.3 R5 SO-2：启动前过 argv 白名单（Python + framework 内模块）。
    return process_guard.validate_argv(argv)


def status(target: str) -> Dict[str, Any]:
    target = str(Path(target).resolve())
    pid_file = _pid_path(target)
    meta = {}
    try:
        meta = json.loads(_meta_path(target).read_text(encoding="utf-8"))
    except Exception:
        meta = {}
    pid = 0
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip() or 0)
    except Exception:
        pid = int(meta.get("pid") or 0)
    running = _alive(pid)
    return {
        "schema": "sidecar-status/v1",
        "ok": True,
        "target": target,
        "running": bool(running),
        "pid": pid if running else 0,
        "backend": meta.get("backend") or "",
        "log": str(_log_path(target)),
        "pid_file": str(pid_file),
        "started_at": meta.get("started_at") or "",
    }


def start(target: str, workers: int = 3, backend: str = "auto",
          interval: float = 1.0, model: str = "", base_url: str = "",
          allow_fake: bool = False, force_roles: bool = True) -> Dict[str, Any]:
    """拉起 agentd；已有存活进程时直接返回 already_running。"""
    target = str(Path(target).resolve())
    current = status(target)
    if current.get("running"):
        current["already_running"] = True
        return current

    name = resolve_backend(backend)
    if name == "missing":
        if not allow_fake:
            return {
                "schema": "sidecar-status/v1",
                "ok": False,
                "code": "SIDECAR_BACKEND_REQUIRED",
                "error": "sidecar 需要模型后端：设置 OPENAI_API_KEY / BODY_SIDECAR_API_KEY，"
                         "或显式 --sidecar-backend fake（只验证角色，不发真实请求）",
                "running": False,
                "backend": "missing",
                "log": str(_log_path(target)),
            }
        name = "fake"
    if name == "openai" and not _api_key():
        return {
            "schema": "sidecar-status/v1",
            "ok": False,
            "code": "SIDECAR_BACKEND_REQUIRED",
            "error": "backend=openai 但没有 OPENAI_API_KEY / BODY_SIDECAR_API_KEY",
            "running": False,
            "backend": "openai",
            "log": str(_log_path(target)),
        }

    state = _state_dir(target)
    state.mkdir(parents=True, exist_ok=True)
    log_path = _log_path(target)
    argv = build_command(target, workers=workers, backend=name, interval=interval,
                         model=model, base_url=base_url, force_roles=force_roles)
    argv = process_guard.validate_argv(argv)
    env = dict(os.environ)
    if name == "openai":
        env["OPENAI_API_KEY"] = _api_key()
        if model:
            env["OPENAI_MODEL"] = str(model)
        if base_url:
            env["OPENAI_BASE_URL"] = str(base_url)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    kwargs: Dict[str, Any] = {
        "cwd": str(ROOT), "env": env,
        "stdout": open(log_path, "a", encoding="utf-8"),
        "stderr": subprocess.STDOUT,
    }
    if os.name == "nt":
        flags = 0
        flags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        flags |= getattr(subprocess, "DETACHED_PROCESS", 0)
        if flags:
            kwargs["creationflags"] = flags
    else:
        kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(argv, **kwargs)
    except Exception as exc:
        return {
            "schema": "sidecar-status/v1", "ok": False,
            "code": "SIDECAR_START_FAILED", "error": str(exc),
            "running": False, "backend": name, "log": str(log_path),
        }

    _pid_path(target).write_text(str(proc.pid), encoding="utf-8")
    _meta_path(target).write_text(json.dumps({
        "pid": proc.pid, "backend": name, "workers": max(1, int(workers or 3)),
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "argv": argv,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # 给 agentd 一点启动时间；若立刻退出，把日志尾部带回去。
    deadline = time.time() + 1.5
    while time.time() < deadline:
        if not _alive(proc.pid):
            break
        time.sleep(0.1)
    current = status(target)
    if not current.get("running"):
        tail = ""
        try:
            lines = log_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            tail = "\n".join(lines[-20:])
        except Exception:
            pass
        return {
            "schema": "sidecar-status/v1", "ok": False,
            "code": "SIDECAR_START_FAILED", "error": "agentd 启动后立即退出",
            "running": False, "backend": name, "log": str(log_path),
            "tail": tail,
        }
    current.update({"ok": True, "started": True, "backend": name,
                    "workers": max(1, int(workers or 3))})
    return current


def stop(target: str) -> Dict[str, Any]:
    target = str(Path(target).resolve())
    current = status(target)
    pid = int(current.get("pid") or 0)
    if not current.get("running") or not pid:
        return {"schema": "sidecar-stop/v1", "ok": True, "stopped": False,
                "reason": "not_running", "target": target}
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        else:
            # agentd 启动时使用了 start_new_session=True；杀整个进程组，
            # 否则 role_main 子进程会变成孤儿继续跑。
            os.killpg(os.getpgid(pid), signal.SIGTERM)
    except Exception as exc:
        return {"schema": "sidecar-stop/v1", "ok": False,
                "stopped": False, "error": str(exc), "pid": pid}
    for _ in range(30):
        if not _alive(pid):
            break
        time.sleep(0.1)
    if os.name != "nt" and _alive(pid):
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except Exception:
            pass
    return {"schema": "sidecar-stop/v1", "ok": True, "stopped": not _alive(pid),
            "pid": pid, "target": target}


def tail(target: str, limit: int = 40) -> str:
    try:
        lines = _log_path(target).read_text(encoding="utf-8", errors="ignore").splitlines()
        return "\n".join(lines[-max(1, int(limit or 40)):])
    except Exception:
        return ""
