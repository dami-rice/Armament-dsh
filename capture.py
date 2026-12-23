#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""capture.py —— 宿主工具旁路流量入口（mproxy / HAR）。

常用：
  python capture.py --target T ensure          # 自动启动 mproxy + 透明接入（技能入口自动调用）
  python capture.py --target T status
  python capture.py --target T stop            # 停 mproxy 并清理代理钩子
  python capture.py --target T search --host example.com --body-contains token
  python capture.py --target T get --flow F-...
  python capture.py --target T blob --sha <sha256> --offset 0 --limit 4000
  python capture.py --target T bind --flows F-1 F-2 --ref finding-xxx --note "复现流量"
  python capture.py --target T run -- curl -s https://example.com/   # 兜底：注入代理 env 后执行
  python capture.py --target T ingest --har flow.har

采集到的 flows/blobs 只作观察面；`ingest --har` 会把观察合入侦察图。
录制流量不是正式 finding 证据，正式证据仍用 body.py record-exchange / verify。
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from capture import autostart, proxy_hooks, recorder, store  # noqa: E402


def _print(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def main():
    ap = argparse.ArgumentParser(description="宿主工具旁路流量采集（mproxy / HAR）")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)

    pe = sub.add_parser("ensure", help="自动启动 mproxy 并安装透明代理钩子（幂等）")
    pe.add_argument("--host", default="127.0.0.1")
    pe.add_argument("--port", type=int, default=recorder.DEFAULT_PORT)
    pe.add_argument("--force-hooks", action="store_true")
    pe.add_argument("--no-system-hooks", action="store_true",
                    help="只安装 curl/python 钩子，不改 Windows 系统 PAC/CA")
    sub.add_parser("auto", help="ensure 的别名")

    ps = sub.add_parser("start")
    ps.add_argument("--host", default="127.0.0.1")
    ps.add_argument("--port", type=int, default=recorder.DEFAULT_PORT)
    ps.add_argument("--no-hooks", action="store_true")
    sub.add_parser("stop")
    sub.add_parser("status")

    pi = sub.add_parser("ingest")
    pi.add_argument("--har", required=True)
    pi.add_argument("--no-recon", action="store_true",
                    help="只导入 capture 日志，不立刻跑 recon ingest")

    pq = sub.add_parser("search", help="检索已捕获流量（轻量索引，可按正文搜索）")
    pq.add_argument("--host", default="", help="限定主机（建议传，如 example.com）")
    pq.add_argument("--body-contains", default="", help="在请求/响应正文中搜索（至少 2 字符）")
    pq.add_argument("--method", default="")
    pq.add_argument("--status", type=int, default=None)
    pq.add_argument("--limit", type=int, default=5)
    pq.add_argument("--offset", type=int, default=0)

    pg = sub.add_parser("get", help="按 flow_id 取一次交互的元数据与正文")
    pg.add_argument("--flow", required=True)
    pg.add_argument("--max-chars", type=int, default=4000)
    pg.add_argument("--offset", type=int, default=0)
    pg.add_argument("--no-request", action="store_true")

    pb = sub.add_parser("blob", help="按 sha256 读取正文 blob 分段")
    pb.add_argument("--sha", required=True)
    pb.add_argument("--offset", type=int, default=0)
    pb.add_argument("--limit", type=int, default=4000)

    pbind = sub.add_parser("bind", help="把 flow 绑定到 finding/意图（可选记录）")
    pbind.add_argument("--flows", nargs="+", required=True)
    pbind.add_argument("--ref", default="")
    pbind.add_argument("--note", default="")
    pbind.add_argument("--actor", default="")

    penv = sub.add_parser("env", help="输出代理环境文件位置与变量")
    sub.add_parser("hooks", help="查看透明钩子状态").add_argument(
        "action", nargs="?", default="status", choices=["status", "uninstall"])

    pr = sub.add_parser("run", help="注入代理 env 后执行命令（兜底）")
    pr.add_argument("argv", nargs=argparse.REMAINDER)
    sub.add_parser("doctor", help="旁路取证自检：代理/钩子/端口/捕获活性与直连绕过风险")

    args = ap.parse_args()
    if args.cmd in ("ensure", "auto"):
        out = autostart.ensure(args.target, host=args.host, port=args.port,
                               force_hooks=bool(getattr(args, "force_hooks", False)),
                               install_system=not bool(getattr(args, "no_system_hooks", False)))
    elif args.cmd == "start":
        out = recorder.start(args.target, host=args.host, port=args.port)
        if not args.no_hooks:
            out = {"recorder": out,
                   "hooks": autostart.ensure(args.target, host=args.host, port=args.port,
                                             force_hooks=True)}
    elif args.cmd == "stop":
        out = autostart.stop(args.target)
    elif args.cmd == "status":
        out = recorder.status(args.target)
    elif args.cmd == "search":
        out = store.search_flows(args.target, host=args.host, body_contains=args.body_contains,
                                 method=args.method, status=args.status,
                                 limit=args.limit, offset=args.offset)
    elif args.cmd == "get":
        out = store.get_flow(args.target, args.flow, max_chars=args.max_chars,
                             offset=args.offset, include_request=not args.no_request)
    elif args.cmd == "blob":
        out = store.read_blob(args.target, sha=args.sha, offset=args.offset, limit=args.limit)
    elif args.cmd == "bind":
        out = store.append_binding(args.target, args.flows, ref=args.ref, note=args.note, actor=args.actor)
    elif args.cmd == "env":
        active = proxy_hooks.active_state_for(args.target) or {}
        out = {"proxy": active.get("proxy_url"), "env": proxy_hooks.proxy_env_map(active),
               "files": {"env": str(Path(args.target).resolve() / "inventory/proxy-logs/proxy.env"),
                         "ps1": str(Path(args.target).resolve() / "inventory/proxy-logs/proxy-env.ps1"),
                         "cmd": str(Path(args.target).resolve() / "inventory/proxy-logs/proxy-env.cmd")}}
    elif args.cmd == "hooks":
        if args.action == "uninstall":
            out = proxy_hooks.deactivate_all()
        else:
            out = proxy_hooks.hook_status()
    elif args.cmd == "run":
        argv = list(args.argv or [])
        if argv and argv[0] == "--":
            argv = argv[1:]
        out = autostart.run_command(args.target, argv)
        if not out.get("ok") and out.get("error") != "AUTOSTART_FAILED":
            sys.exit(out.get("exit_code") or 1)
    elif args.cmd == "doctor":
        out = autostart.doctor(args.target)
    else:
        out = recorder.ingest_har(args.target, args.har)
        if not args.no_recon:
            try:
                from recon import ingest as recon_ingest
                out["recon"] = recon_ingest.ingest(args.target)
            except Exception as exc:
                out["recon_error"] = str(exc)
    _print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())