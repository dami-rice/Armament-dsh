# -*- coding: utf-8 -*-
"""capture.autostart —— 技能启动时自动拉起 mproxy 并透明接入宿主工具。

- ensure(target)：幂等；recorder 未运行则挑可用端口启动，随后写 env 文件并
  安装 curl / Python / Windows 浏览器代理钩子。body.py 等入口每次会调用，
  已运行时只做极轻检查（不重复安装钩子）。
- stop(target)：停 recorder 并清理钩子。
- run(target, argv)：给不被钩子覆盖的命令做兜底，注入代理环境变量后执行。
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

from . import proxy_hooks, recorder


def _truthy(name):
    return str(os.environ.get(name) or "").strip().lower() in ("1", "true", "yes", "on")


def _target_ready(root):
    return (root / "target.json").exists() or (root / "scope.json").exists()


def _pick_port(host, preferred):
    for port in range(int(preferred), int(preferred) + 12):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.25)
                if s.connect_ex((host, port)) != 0:
                    return port
        except Exception:
            continue
    return 0


def _wait_ca(state, timeout=4.0):
    paths = [Path(state.get("ca_cert") or ""), Path(state.get("ca_cer") or "")]
    deadline = time.time() + timeout
    while time.time() < deadline:
        if any(str(p) and p.exists() for p in paths):
            return True
        time.sleep(0.2)
    return False


def _hook_summary(hooks):
    if not isinstance(hooks, dict):
        return {}
    py = hooks.get("python") or {}
    cu = hooks.get("curl") or {}
    sys_h = hooks.get("system") or {}
    return {
        "ok": bool(hooks.get("ok")),
        "env_files": hooks.get("env_files"),
        "python": {"ok": bool(py.get("ok")), "hook": py.get("hook"),
                   "files": [f.get("path") for f in (py.get("files") or []) if f.get("ok")]},
        "curl": {"ok": bool(cu.get("ok")), "path": cu.get("path"),
                 "shim": (cu.get("shim") or {}).get("exe")},
        "system": {k: sys_h.get(k) for k in ("ok", "skipped", "ca_installed", "ca_add_rc",
                                              "pac_uri", "error") if k in sys_h},
    }


def ensure(target, host="127.0.0.1", port=recorder.DEFAULT_PORT,
           enable_hooks=True, force_hooks=False, install_system=True):
    root = Path(target).resolve()
    if _truthy("APF_NO_CAPTURE_AUTOSTART"):
        return {"ok": False, "skipped": "APF_NO_CAPTURE_AUTOSTART", "target": str(root)}
    if not root.exists() or not _target_ready(root):
        return {"ok": False, "skipped": "TARGET_NOT_READY", "target": str(root)}
    try:
        st = recorder.status(root)
        if st.get("running"):
            state = st.get("state") or {}
            active = proxy_hooks.active_state_for(root)
            need_hooks = bool(force_hooks or (enable_hooks and (
                not active or str(active.get("target") or "") != str(root) or
                int(active.get("port") or 0) != int(state.get("port") or 0) or
                str(active.get("pac_url") or "") != str(state.get("pac_url") or ""))))
            hooks = None
            if enable_hooks and need_hooks:
                hooks = proxy_hooks.activate(root, state, state.get("hosts") or [], install_system=install_system)
            return {"ok": True, "already_running": True, "pid": st.get("pid"),
                    "listen": st.get("listen"), "hosts": st.get("hosts") or recorder.scope_hosts(root),
                    "flows": st.get("flows"), "blobs": st.get("blobs"),
                    "hooks": _hook_summary(hooks) if hooks is not None else {"skipped": "already_active"},
                    "target": str(root)}
        chosen = _pick_port(host, port)
        if not chosen:
            return {"ok": False, "error": "PORT_BUSY", "target": str(root),
                    "port_range": [int(port), int(port) + 11]}
        hosts = recorder.scope_hosts(root)
        state = recorder.start(root, host=host, port=chosen, allow_hosts=hosts)
        _wait_ca(state)
        hooks = proxy_hooks.activate(root, state, hosts, install_system=install_system) if enable_hooks else None
        return {"ok": True, "started": True, "pid": state.get("pid"),
                "listen": state.get("listen"), "hosts": hosts,
                "hooks": _hook_summary(hooks) if hooks is not None else {"skipped": "disabled"},
                "ca_cert": state.get("ca_cert"), "target": str(root),
                "note": "直接使用 curl/python/浏览器等任意工具即可；流量自动落 inventory/proxy-logs/"}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "target": str(root)}


def doctor(target):
    """v8.4.2 P0-05：旁路取证自检。不访问目标，只核查"所有工具是否被代理覆盖"。

    返回 checks + errors/warnings + risk：direct_bypass_risk 为 true 表示仍有
    工具/进程可能绕过 mproxy（例如未安装系统 PAC/CA，或代理端口已死）。
    """
    root = Path(target).resolve()
    checks = []
    errors, warnings = [], []

    def _add(name, ok, detail, severity="error"):
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail or "")})
        if not ok:
            (errors if severity == "error" else warnings).append("%s: %s" % (name, detail))

    try:
        st = recorder.status(root)
    except Exception as exc:
        st = {"running": False, "error": str(exc)}
    _add("recorder_running", bool(st.get("running")),
         "mproxy pid=%s listen=%s flows=%s" % (st.get("pid"), st.get("listen"), st.get("flows")),
         "error")
    active = proxy_hooks.active_state_for(root) or {}
    same_target = bool(active and str(Path(active.get("target") or "").resolve()) == str(root))
    _add("active_proxy_matches_target", same_target,
         "active=%s target=%s" % (active.get("proxy_url") or "-", active.get("target") or "-"))
    port = int(active.get("port") or 0)
    port_open = False
    if port:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.5)
                port_open = s.connect_ex((active.get("host") or "127.0.0.1", port)) == 0
        except Exception:
            port_open = False
    _add("proxy_port_reachable", port_open, "127.0.0.1:%s" % port)
    hs = {}
    try:
        hs = proxy_hooks.hook_status(root)
    except Exception as exc:
        hs = {"error": str(exc)}
    _add("python_sitecustomize_hook", bool(hs.get("sitecustomize_managed")),
         "managed=%s" % (hs.get("sitecustomize_managed") or []), "warning")
    _add("curl_project_rc", bool(hs.get("curl_project_rc_exists")),
         "project_curlrc=%s global_managed=%s" % (
             hs.get("curl_project_rc") or "-", hs.get("curl_managed")), "warning")
    if sys.platform == "win32":
        pac_ok = bool(hs.get("pac_exists"))
        _add("windows_pac", pac_ok, "pac_exists=%s backup=%s" % (pac_ok, hs.get("backup_exists")),
             "warning")
    env_file = root / "inventory" / "proxy-logs" / "proxy-env.ps1"
    _add("env_file_generated", env_file.exists(), str(env_file), "warning")
    # 当前进程环境是否带代理（只说明本进程；子 agent 需自己加载 proxy-env）。
    cur_proxy = str(os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy") or "")
    _add("current_shell_proxy_env", bool(cur_proxy),
         "HTTP_PROXY=%s（每个新 shell/子代理需先加载 proxy-env.ps1 或 proxy.env）" % (cur_proxy or "-"),
         "warning")
    # 捕获活性：flows 存在但最近一条时间太久 → 可能工具绕过了代理。
    flows_n = 0
    last_ts = ""
    try:
        flows_n = int(st.get("flows") or 0)
        p = root / "inventory" / "proxy-logs" / "flows.jsonl"
        if p.exists():
            lines = [x for x in p.read_text(encoding="utf-8", errors="ignore").splitlines() if x.strip()]
            if lines:
                import json as _json
                try:
                    last_ts = str((_json.loads(lines[-1]).get("seen_at") or ""))[:19]
                except Exception:
                    last_ts = ""
    except Exception:
        pass
    _add("captured_flows_present", flows_n > 0,
         "flows=%d last=%s" % (flows_n, last_ts or "-"), "warning")
    risk = bool(errors)
    return {
        "schema": "capture-doctor/v1", "ok": not errors,
        "target": str(root), "direct_bypass_risk": risk,
        "checks": checks, "errors": errors, "warnings": warnings,
        "strict_rule": "所有 HTTP 工具必须走 mproxy（先加载 inventory/proxy-logs/proxy-env.ps1|proxy.env，"
                       "或 capture.py run -- <cmd>）；禁止 --noproxy '*'、unset HTTP_PROXY、NO_PROXY=*。"
                       "直连发包不进入 flows/ledger，不算合规测试流量，也不能作为验收证据。",
        "hint": ("直接运行 `python capture.py --target T ensure --force-hooks`，"
                 "再让 Worker 执行 `source inventory/proxy-logs/proxy.env`（PowerShell: `. .\\proxy-env.ps1`）。"),
    }


def stop(target):
    return recorder.stop(target)


def run_command(target, argv):
    if not argv:
        return {"ok": False, "error": "NO_COMMAND"}
    res = ensure(target)
    if not res.get("ok"):
        return {"ok": False, "error": "AUTOSTART_FAILED", "detail": res}
    active = proxy_hooks.active_state_for(target) or proxy_hooks.active_state()
    env = dict(os.environ)
    env.update(proxy_hooks.proxy_env_map(active))
    try:
        rc = subprocess.call(list(argv), env=env)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": rc == 0, "exit_code": rc}