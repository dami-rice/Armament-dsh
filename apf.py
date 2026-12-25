#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""apf.py —— Armament 统一入口：配置、共享项目库与全局仪表盘。

用法：
    python apf.py setup [--workspace DIR] [--app-home DIR] [--port 8799]
    python apf.py status [--json]
    python apf.py projects [--json]
    python apf.py where [--project SLUG | --target TARGET] [--json]
    python apf.py env [--project SLUG | --target TARGET]
    python apf.py dashboard [--project SLUG | --target TARGET]
                           [--port 8799] [--no-open] [--background]
    python apf.py register PATH [--name SLUG]
    python apf.py host list|current|show|set|import-probe ...

设计目标：
- 全用户共享一套项目库（默认 ~/.apf/workspace，可用 ~/.apf/config.json 或
  APF_WORKSPACE 覆盖）；所有 agent 用同一个仪表盘看同一批项目；
- 所有路径来自 Path.home()/环境变量/配置，不写死盘符与用户名，跨机器复制
  skill 后直接可用；
- 仪表盘单实例：同一端口已有同 workspace 的 apf-dashboard 就复用，不重复启动。
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import host_adapters  # noqa: E402
import runtime_env  # noqa: E402

RUN_SCHEMA = "apf-dashboard-run/v1"


def _json_print(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _norm(path):
    try:
        return str(Path(path).expanduser().resolve())
    except Exception:
        return str(path or "")


def _same_path(a, b):
    if not a or not b:
        return False
    return os.path.normcase(_norm(a)) == os.path.normcase(_norm(b))


def _ui_token_file():
    try:
        return Path(runtime_env.config_dir()) / "control" / "ui-token"
    except Exception:
        cfg_dir = os.environ.get("APF_CONFIG_DIR") or str(Path.home() / ".apf")
        return Path(cfg_dir) / "control" / "ui-token"


def _local_ui_token():
    try:
        p = _ui_token_file()
        if p.is_file():
            return p.read_text(encoding="utf-8").strip()
    except Exception:
        pass
    return ""


def _health(port, timeout=1.0):
    url = "http://127.0.0.1:%d/api/health" % int(port)
    try:
        # 延迟导入：apf where/status 等本地命令无需加载 urllib.request 的整套依赖
        import urllib.request
        hdrs = {}
        tok = _local_ui_token()
        if tok:
            hdrs["X-APF-Dashboard-Token"] = tok
        req = urllib.request.Request(url, headers=hdrs)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
        data = json.loads(raw)
    except Exception:
        return None
    if isinstance(data, dict) and data.get("service") == "apf-dashboard":
        return data
    return None


def _select_target(args, ws):
    """按 命令行 > 配置 default_project > 最近活跃项目 选择 target。"""
    target_arg = str(getattr(args, "target", "") or "").strip()
    project_arg = str(getattr(args, "project", "") or "").strip()
    if target_arg:
        return runtime_env.resolve_target_arg(target=target_arg), project_arg
    if project_arg:
        return runtime_env.resolve_target_arg(project=project_arg), project_arg
    env_target = str(os.environ.get("APF_TARGET") or "").strip()
    if env_target:
        return runtime_env.resolve_target_arg(target=env_target), ""
    dp = runtime_env.default_project()
    if dp:
        p = runtime_env.resolve_target_arg(project=dp, workspace=ws)
        if p is not None and (p / "target.json").is_file():
            return p, dp
    projects = runtime_env.list_projects(ws)
    if projects:
        first = projects[0]
        return Path(first["path"]).resolve(), str(first.get("name") or "")
    return None, ""


def cmd_setup(args):
    cfg = runtime_env.ensure_config(
        workspace=args.workspace or None,
        app_home_path=args.app_home or None,
        dashboard_port_value=args.port,
        default_project_name=args.default_project if args.default_project is not None else None,
        adopt_legacy=True,
    )
    ws = Path(cfg["workspace"])
    # 把共享库里已有项目登记进 projects.json（幂等）
    for item in runtime_env.list_projects(ws):
        try:
            runtime_env.register_project(item["path"], name=item.get("name") or None,
                                         workspace=ws)
        except Exception:
            pass
    result = {
        "ok": True,
        "config_path": str(runtime_env.config_path()),
        "workspace": str(ws),
        "app_home": str(cfg.get("app_home") or runtime_env.app_home()),
        "dashboard_port": int(cfg.get("dashboard_port") or runtime_env.dashboard_port()),
        "projects": runtime_env.list_projects(ws),
    }
    if args.json:
        _json_print(result)
    else:
        print("APF 统一配置已就绪")
        print("  配置文件 : %s" % result["config_path"])
        print("  共享项目库: %s" % result["workspace"])
        print("  框架目录 : %s" % result["app_home"])
        print("  仪表盘端口: %s" % result["dashboard_port"])
        print("  已有项目 : %d 个" % len(result["projects"]))
    return 0


def _dashboard_status(port):
    health = _health(port)
    run = runtime_env.read_dashboard_run()
    return {
        "running": bool(health),
        "port": int(port),
        "health": health or {},
        "run_file": run or {},
    }


def cmd_status(args):
    cfg = runtime_env.load_config()
    ws = runtime_env.library_root()
    port = runtime_env.dashboard_port()
    result = {
        "ok": True,
        "config_path": str(runtime_env.config_path()),
        "config_exists": runtime_env.config_path().is_file(),
        "config": cfg,
        "workspace": str(ws),
        "workspace_exists": ws.is_dir(),
        "app_home": str(runtime_env.app_home()),
        "framework_now": str(ROOT),
        "dashboard_port": port,
        "legacy_workspaces": [str(p) for p in runtime_env.legacy_workspaces()],
        "projects": runtime_env.list_projects(ws),
        "dashboard": _dashboard_status(port),
        "host_adapter": host_adapters.compact_adapter(host_adapters.active_adapter()),
    }
    if args.json:
        _json_print(result)
    else:
        print("APF 状态")
        print("  配置文件 : %s%s" % (result["config_path"],
                                  "" if result["config_exists"] else "（尚未创建，使用默认/legacy）"))
        print("  共享项目库: %s" % result["workspace"])
        print("  框架目录 : %s" % result["app_home"])
        print("  仪表盘   : 端口 %s · %s" % (
            port, "运行中" if result["dashboard"]["running"] else "未运行"))
        print("  项目数量 : %d" % len(result["projects"]))
        for item in result["projects"]:
            print("    - %s  %s" % (item.get("name"), item.get("path")))
        ha = result["host_adapter"]
        print("  宿主适配 : %s（%s，来源 %s）" % (
            ha.get("label"), ha.get("id"), ha.get("resolved_from") or "-"))
        print("  推荐宿主 : %s" % " / ".join(ha.get("recommended_hosts") or []))
    return 0


def cmd_projects(args):
    ws = runtime_env.library_root()
    runtime_env.ensure_library(ws)
    items = runtime_env.list_projects(ws)
    if args.json:
        _json_print({"ok": True, "workspace": str(ws), "projects": items})
    else:
        print("共享项目库：%s" % ws)
        if not items:
            print("  （暂无已初始化项目）")
        for item in items:
            print("  - %s\t%s" % (item.get("name"), item.get("path")))
    return 0


def cmd_where(args):
    ws = runtime_env.library_root()
    target, project = _select_target(args, ws)
    if target is None:
        print(json.dumps({"ok": False, "error": "没有可用项目；请给 --project 或 --target"},
                         ensure_ascii=False))
        return 2
    payload = {
        "ok": True,
        "workspace": str(ws),
        "project": project or target.name,
        "target": str(target),
        "exists": target.is_dir(),
        "initialized": (target / "target.json").is_file(),
    }
    if getattr(args, "json", False):
        _json_print(payload)
    else:
        print(str(target))
    return 0 if payload["exists"] else 1


def cmd_register(args):
    ws = runtime_env.library_root()
    runtime_env.ensure_library(ws)
    p = Path(args.path).expanduser().resolve()
    if not p.is_dir():
        print(json.dumps({"ok": False, "error": "目录不存在：%s" % p}, ensure_ascii=False))
        return 2
    name = args.name or p.name
    manifest = runtime_env.register_project(p, name=name, workspace=ws)
    payload = {"ok": True, "workspace": str(ws), "name": name, "path": str(p),
               "manifest": str(runtime_env.projects_manifest_path(ws)),
               "roots": len(manifest.get("roots") or [])}
    if args.json:
        _json_print(payload)
    else:
        print("已登记 %s -> %s" % (name, p))
    return 0


def cmd_env(args):
    ws = runtime_env.library_root()
    target, project = _select_target(args, ws)
    home = runtime_env.app_home()
    payload = {
        "APF_HOME": str(home),
        "APF_WORKSPACE": str(ws),
        "APF_TARGET": str(target) if target else "",
        "APF_PROJECT": project or (target.name if target else ""),
        "APF_DASHBOARD_PORT": str(runtime_env.dashboard_port()),
        "APF_PYTHON": runtime_env.PYTHON,
        "APF_CONFIG": str(runtime_env.config_path()),
    }
    active_host = host_adapters.active_adapter()
    payload["APF_HOST"] = str(os.environ.get("APF_HOST") or (
        active_host.get("id") if active_host.get("id") != "generic" else ""))
    if getattr(args, "shell", "") == "posix":
        for k, v in payload.items():
            print("export %s='%s'" % (k, str(v).replace("'", "'\"'\"'")))
    elif getattr(args, "shell", "") == "powershell":
        for k, v in payload.items():
            print("$env:%s='%s'" % (k, str(v).replace("'", "''")))
    else:
        _json_print({"ok": True, "env": payload})
    return 0


def _log_tail(path, limit=800):
    try:
        raw = Path(path).read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""
    return raw[-limit:]


def cmd_dashboard(args):
    ws = runtime_env.ensure_library()
    port = int(args.port or runtime_env.dashboard_port())
    target, project = _select_target(args, ws)
    if target is None:
        msg = ("共享库 %s 下没有可用项目；先初始化项目：\n"
               "  python target.py init --project <slug> --host <host:port> --lab\n"
               "或指定 --project/--target" % ws)
        print(msg, file=sys.stderr)
        return 2
    if not target.is_dir():
        print("target 目录不存在：%s" % target, file=sys.stderr)
        return 2
    if not (target / "target.json").is_file():
        print("target 未初始化（缺 target.json）：%s" % target, file=sys.stderr)
        return 2

    url = "http://127.0.0.1:%d/" % port
    health = _health(port)
    if health:
        hws = str(health.get("workspace") or "").strip()
        if hws and not _same_path(hws, ws):
            print(json.dumps({
                "ok": False,
                "code": "DASHBOARD_WORKSPACE_CONFLICT",
                "message": "端口 %d 已被另一个 workspace 的 APF 仪表盘占用，请换端口或先停止旧实例" % port,
                "running_workspace": _norm(hws),
                "expected_workspace": _norm(ws),
                "url": url,
            }, ensure_ascii=False, indent=2))
            return 3
        runtime_env.write_dashboard_run({
            "schema": RUN_SCHEMA,
            "pid": health.get("pid") or runtime_env.read_dashboard_run().get("pid") or 0,
            "port": port,
            "workspace": str(ws),
            "target": str(target),
            "url": url,
            "app_home": str(runtime_env.app_home()),
            "status": "running",
            "reused": True,
        })
        print("APF Dashboard 已在运行：%s（workspace=%s）" % (url, ws))
        print("令牌文件位置：%s" % _ui_token_file())
        if not args.no_open:
            try:
                import webbrowser
                _tok = _local_ui_token()
                webbrowser.open(url + ("#token=" + _tok if _tok else ""))
            except Exception:
                pass
        return 0

    home = runtime_env.app_home()
    cmd = [runtime_env.PYTHON, "-m", "dashboard.server",
           "--target", str(target), "--workspace", str(ws), "--port", str(port)]
    if args.trash_dir:
        cmd += ["--trash-dir", str(Path(args.trash_dir).expanduser().resolve())]
    if not args.no_open:
        cmd.append("--open")
    env = os.environ.copy()
    env["APF_HOME"] = str(home)
    env["APF_WORKSPACE"] = str(ws)
    env["APF_TARGET"] = str(target)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    if args.background:
        log_dir = runtime_env.run_dir()
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "dashboard.log"
        log_fh = open(log_path, "a", encoding="utf-8")
        kwargs = {"cwd": str(home), "env": env, "stdout": log_fh, "stderr": log_fh}
        if os.name == "nt":
            kwargs["creationflags"] = (getattr(subprocess, "DETACHED_PROCESS", 0)
                                       | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        else:
            kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **kwargs)
        runtime_env.write_dashboard_run({
            "schema": RUN_SCHEMA,
            "pid": proc.pid,
            "port": port,
            "workspace": str(ws),
            "target": str(target),
            "url": url,
            "app_home": str(home),
            "log": str(log_path),
            "status": "starting",
            "reused": False,
        })
        deadline = time.time() + 8.0
        health = None
        while time.time() < deadline:
            health = _health(port, timeout=0.5)
            if health:
                break
            if proc.poll() is not None:
                break
            time.sleep(0.2)
        if health:
            runtime_env.write_dashboard_run({
                "schema": RUN_SCHEMA,
                "pid": health.get("pid") or proc.pid,
                "port": port,
                "workspace": str(ws),
                "target": str(target),
                "url": url,
                "app_home": str(home),
                "log": str(log_path),
                "status": "running",
                "reused": False,
            })
            print("APF Dashboard 已启动（后台）：%s（target=%s）" % (url, target))
            return 0
        print(json.dumps({
            "ok": False,
            "code": "DASHBOARD_START_FAILED",
            "message": "后台启动未通过健康检查",
            "log": str(log_path),
            "log_tail": _log_tail(log_path),
        }, ensure_ascii=False, indent=2))
        return 1

    runtime_env.write_dashboard_run({
        "schema": RUN_SCHEMA,
        "pid": os.getpid(),
        "port": port,
        "workspace": str(ws),
        "target": str(target),
        "url": url,
        "app_home": str(home),
        "status": "starting",
        "reused": False,
    })
    try:
        rc = subprocess.call(cmd, cwd=str(home), env=env)
    finally:
        run = runtime_env.read_dashboard_run()
        if run.get("port") == port and run.get("pid") == os.getpid():
            run["status"] = "stopped"
            run["stopped_at"] = _now()
            runtime_env.write_dashboard_run(run)
    return int(rc or 0)


def cmd_host(args):
    sub = getattr(args, "host_cmd", "")
    if sub == "list":
        items = host_adapters.list_hosts()
        if getattr(args, "json", False):
            _json_print({"ok": True, "recommended": host_adapters.RECOMMENDED_HOSTS,
                         "profiles_dir": str(host_adapters.profiles_dir()),
                         "hosts": items})
        else:
            print("宿主适配器（推荐一级：%s）" % " / ".join(host_adapters.RECOMMENDED_HOSTS))
            print("能力档案目录：%s" % host_adapters.profiles_dir())
            for h in items:
                mark = "*" if h.get("recommended") else " "
                print(" %s %-12s %-14s %s | %s" % (
                    mark, h.get("id"), h.get("tier_label") or h.get("tier"),
                    h.get("mode") or "-", h.get("label") or ""))
        return 0
    if sub == "current":
        adapter = host_adapters.active_adapter(host=getattr(args, "host", "") or None)
        if getattr(args, "json", False):
            _json_print({"ok": True, "adapter": host_adapters.compact_adapter(adapter)})
        else:
            print(host_adapters.render_text(adapter))
        return 0
    if sub == "show":
        hid = getattr(args, "id", "") or "generic"
        adapter = host_adapters.get_adapter(hid)
        if getattr(args, "json", False):
            _json_print({"ok": True, "adapter": host_adapters.compact_adapter(adapter)})
        else:
            print(host_adapters.render_text(adapter))
        return 0
    if sub == "set":
        hid = host_adapters.normalize_host(getattr(args, "id", ""))
        known = hid in host_adapters._BUILTIN or bool(host_adapters.load_saved_profile(hid))
        if not known:
            msg = "未知宿主 %s；可选内置宿主或先 `python apf.py host import-probe <report.json>`" % hid
            if getattr(args, "json", False):
                _json_print({"ok": False, "error": msg})
            else:
                print(msg)
            return 2
        cfg = runtime_env.load_config()
        cfg["host"] = hid
        runtime_env.save_config(cfg)
        adapter = host_adapters.get_adapter(hid)
        if getattr(args, "json", False):
            _json_print({"ok": True, "config_path": str(runtime_env.config_path()),
                         "host": hid, "adapter": host_adapters.compact_adapter(adapter)})
        else:
            print("已设置默认宿主适配：%s（%s）；APF_HOST 环境变量仍优先。" % (
                adapter.get("label"), hid))
        return 0
    if sub == "import-probe":
        report = getattr(args, "report", "")
        if not report:
            msg = "缺少探测报告路径；用法：python apf.py host import-probe <report.json>"
            if getattr(args, "json", False):
                _json_print({"ok": False, "error": msg})
            else:
                print(msg)
            return 2
        try:
            saved = host_adapters.import_probe_report(
                report, host_id=getattr(args, "host", "") or "")
        except Exception as exc:
            if getattr(args, "json", False):
                _json_print({"ok": False, "error": str(exc)})
            else:
                print("导入失败：%s" % exc)
            return 2
        hid = saved.get("id")
        if getattr(args, "json", False):
            _json_print({"ok": True, "host": hid, "profile_path": str(host_adapters.profile_path(hid)),
                         "profile": saved})
        else:
            print("已导入 %s 能力档案 -> %s" % (hid, host_adapters.profile_path(hid)))
            print("  %s" % saved.get("probe_summary", ""))
        return 0
    print("未知 host 子命令：%s" % sub)
    return 2


def build_parser():
    ap = argparse.ArgumentParser(prog="apf.py", description="Armament 统一配置与共享项目库入口")
    sub = ap.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("setup", help="初始化/更新 ~/.apf/config.json 与共享项目库")
    ps.add_argument("--workspace", default="", help="共享项目库根目录（默认保留已有/legacy/~/.apf/workspace）")
    ps.add_argument("--app-home", default="", help="共享框架代码目录（默认当前副本）")
    ps.add_argument("--port", type=int, default=None, help="仪表盘默认端口（默认 8799）")
    ps.add_argument("--default-project", default=None, help="默认项目 slug")
    ps.add_argument("--json", action="store_true")
    ps.set_defaults(func=cmd_setup)

    pst = sub.add_parser("status", help="查看统一配置、共享库与仪表盘状态")
    pst.add_argument("--json", action="store_true")
    pst.set_defaults(func=cmd_status)

    pp = sub.add_parser("projects", help="列出共享项目库中的项目")
    pp.add_argument("--json", action="store_true")
    pp.set_defaults(func=cmd_projects)

    pw = sub.add_parser("where", help="解析项目 slug/target 的实际目录")
    pw.add_argument("--target", default="")
    pw.add_argument("--project", default="")
    pw.add_argument("--json", action="store_true")
    pw.set_defaults(func=cmd_where)

    pr = sub.add_parser("register", help="把外部目录登记进共享项目库 projects.json")
    pr.add_argument("path")
    pr.add_argument("--name", default="")
    pr.add_argument("--json", action="store_true")
    pr.set_defaults(func=cmd_register)

    pe = sub.add_parser("env", help="输出统一环境变量（JSON/Posix/PowerShell）")
    pe.add_argument("--target", default="")
    pe.add_argument("--project", default="")
    pe.add_argument("--shell", choices=["", "posix", "powershell"], default="")
    pe.set_defaults(func=cmd_env)

    pd = sub.add_parser("dashboard", help="启动或复用全局共享仪表盘")
    pd.add_argument("--target", default="")
    pd.add_argument("--project", default="")
    pd.add_argument("--port", type=int, default=None)
    pd.add_argument("--trash-dir", default="")
    pd.add_argument("--no-open", action="store_true")
    pd.add_argument("--background", action="store_true")
    pd.set_defaults(func=cmd_dashboard)

    ph = sub.add_parser("host", help="查看/设置宿主 Agent 平台适配器与导入探测档案")
    hsub = ph.add_subparsers(dest="host_cmd", required=True)
    phl = hsub.add_parser("list", help="列出内置宿主与已导入的能力档案")
    phl.add_argument("--json", action="store_true")
    phl.set_defaults(func=cmd_host)
    phc = hsub.add_parser("current", help="显示当前解析到的宿主适配器")
    phc.add_argument("--host", default="", help="临时指定宿主 id 查看")
    phc.add_argument("--json", action="store_true")
    phc.set_defaults(func=cmd_host)
    phs = hsub.add_parser("show", help="查看某个宿主适配器详情")
    phs.add_argument("id")
    phs.add_argument("--json", action="store_true")
    phs.set_defaults(func=cmd_host)
    pht = hsub.add_parser("set", help="设置 ~/.apf/config.json 的默认宿主适配（APF_HOST 仍优先）")
    pht.add_argument("id")
    pht.add_argument("--json", action="store_true")
    pht.set_defaults(func=cmd_host)
    phi = hsub.add_parser("import-probe", help="导入 apf-agent-probe 的 report.json 为宿主能力档案")
    phi.add_argument("report")
    phi.add_argument("--host", default="", help="覆盖宿主 id（默认按报告 label 归一化）")
    phi.add_argument("--json", action="store_true")
    phi.set_defaults(func=cmd_host)
    return ap


def main(argv=None):
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = build_parser()
    args = ap.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    runtime_env.maybe_redirect(__file__)
    sys.exit(main())