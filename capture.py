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
    ap.add_argument("--stdio-keys", action="store_true",
                    help="从 stdin 首行 JSON 读取 {\"lease_key\": hex} 到本进程 lease_auth（钥匙不进 argv/env）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pe = sub.add_parser("ensure", help="自动启动 mproxy 并安装透明代理钩子（幂等）")
    pe.add_argument("--host", default="127.0.0.1")
    pe.add_argument("--port", type=int, default=recorder.DEFAULT_PORT)
    pe.add_argument("--force-hooks", action="store_true")
    pe.add_argument("--no-system-hooks", action="store_true",
                    help="兼容旧参数：只启动 mproxy，不安装任何系统钩子（当前默认行为）")
    pe.add_argument("--install-system", action="store_true",
                    help="显式授权安装系统 PAC/CA/curl/sitecustomize 钩子（默认不安装）")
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
    _bridge_key_stdin = ""
    if args.stdio_keys:
        import threading as _th_ks
        import lease_auth as lease_auth
        _buf_ks = {}
        _obj_ks = {}

        def _read_key_line_ks():
            try:
                _buf_ks["line"] = sys.stdin.readline()
            except Exception:
                _buf_ks["line"] = ""

        _t_ks = _th_ks.Thread(target=_read_key_line_ks, daemon=True)
        _t_ks.start()
        _t_ks.join(timeout=0.6)
        _line_ks = _buf_ks.get("line") or ""
        try:
            _obj_ks = json.loads(_line_ks) if _line_ks.strip() else {}
            if isinstance(_obj_ks, dict) and str(_obj_ks.get("lease_key") or "").strip():
                lease_auth.set_lease_key(str(_obj_ks["lease_key"]).strip())
            if isinstance(_obj_ks, dict) and str(_obj_ks.get("bridge_key") or "").strip():
                _bridge_key_stdin = str(_obj_ks["bridge_key"]).strip()
        except Exception:
            pass

    if args.cmd in ("ensure", "auto", "start"):
        # 在拉起 mproxy 之前，对磁盘上尚未签名的 v4 scope.json 补签 scope_mac（仅当本进程持有 lease_key）；
        # 已有 _integrity.scope_mac 字段但值不匹配的绝不自动重签（防把篡改内容洗白成有效签名）。
        try:
            import lease_auth as _la_ks2
            if _la_ks2.has_lease_key():
                import scope_schema as _ss_ks
                _sc_p = Path(str(args.target)).resolve() / "scope.json"
                if _sc_p.is_file():
                    _raw_sc = _sc_p.read_text(encoding="utf-8-sig").strip()
                    _doc_sc = json.loads(_raw_sc) if _raw_sc else None
                    if isinstance(_doc_sc, dict) and str(_doc_sc.get("schema_version") or "") == "scope/v4":
                        if not str((_doc_sc.get("_integrity") or {}).get("scope_mac") or "").strip():
                            _ss_ks.sign_and_write_scope(
                                str(_sc_p.parent), _doc_sc, lease_key=_la_ks2.get_lease_key_hex())
        except Exception:
            pass

    if args.cmd in ("ensure", "auto"):
        out = autostart.ensure(args.target, host=args.host, port=args.port,
                               force_hooks=bool(getattr(args, "force_hooks", False)),
                               install_system=bool(getattr(args, "install_system", False)
                                                   and not bool(getattr(args, "no_system_hooks", False))),
                               bridge_key=_bridge_key_stdin)
    elif args.cmd == "start":
        out = recorder.start(args.target, host=args.host, port=args.port,
                             bridge_key=_bridge_key_stdin)
        if not args.no_hooks:
            out = {"recorder": out,
                   "hooks": autostart.ensure(args.target, host=args.host, port=args.port,
                                             force_hooks=True, bridge_key=_bridge_key_stdin)}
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