# -*- coding: utf-8 -*-
"""v9-proto CLI：proto inventory|queue|role|gate|bypass|mission|report。"""
import argparse
import json
import sys

from . import bypass, gates, inventory, mission_ext, paths, permission, queue, recorder, report, roles


def _emit(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))
    return 0


def build_parser():
    ap = argparse.ArgumentParser(prog="proto", description="APF v8.1.0 旁路能力")
    ap.add_argument("--target", required=True)
    sp = ap.add_subparsers(dest="group", required=True)

    inv = sp.add_parser("inventory")
    inv.add_argument("cmd", nargs="?", default="build", choices=["build", "show"])

    q = sp.add_parser("queue")
    q.add_argument("cmd", nargs="?", default="show", choices=["build", "show", "next", "summary"])
    q.add_argument("--limit", type=int, default=1)

    r = sp.add_parser("role")
    r.add_argument("cmd", choices=["ensure", "status", "health", "issue", "respawn", "heartbeat"])
    r.add_argument("--slot", default="Worker")
    r.add_argument("--agent", default="")
    r.add_argument("--token", default="")

    g = sp.add_parser("gate")
    g.add_argument("cmd", choices=["check", "status", "ack", "sign"])
    g.add_argument("--gate", default="breadth", choices=list(gates.GATE_NAMES) + ["close"])
    g.add_argument("--actor", default="Body")
    g.add_argument("--code", default="")
    g.add_argument("--match", default="")
    g.add_argument("--reason-code", default="precondition_unmet")
    g.add_argument("--note", default="")

    b = sp.add_parser("bypass")
    b.add_argument("cmd", nargs="?", default="show", choices=["build", "show", "next", "status"])
    b.add_argument("--limit", type=int, default=1)

    m = sp.add_parser("mission")
    m.add_argument("cmd", choices=["init", "show", "phase", "advance", "resume", "brief"])
    m.add_argument("--text", default="")
    m.add_argument("--security-level", default="")
    m.add_argument("--force", action="store_true")
    m.add_argument("--next", default="")
    m.add_argument("--role", default="Worker")

    rp = sp.add_parser("report")
    rp.add_argument("cmd", nargs="?", default="build", choices=["build"])

    rec = sp.add_parser("recorder")
    rec.add_argument("cmd", choices=["start", "stop", "status", "ingest"])
    rec.add_argument("--host", default="127.0.0.1")
    rec.add_argument("--port", type=int, default=18080)
    rec.add_argument("--har", default="")

    perm = sp.add_parser("permission")
    perm.add_argument("cmd", nargs="?", default="build", choices=["build", "show"])
    perm.add_argument("--marker", default="")
    perm.add_argument("--max-probes", type=int, default=40)
    perm.add_argument("--urls", default="", help="JSON 数组；空=inventory 的 page/api")

    allp = sp.add_parser("bootstrap")
    allp.add_argument("--workers", type=int, default=3)
    return ap


def main(argv=None):
    try:
        return _main(argv)
    except Exception as exc:
        print(json.dumps({"schema": "proto-error/v1", "ok": False,
                          "error": "%s: %s" % (type(exc).__name__, exc),
                          "hint": "检查 target/state 文件或命令参数"}, ensure_ascii=False))
        return 2


def _main(argv=None):
    args = build_parser().parse_args(argv)
    target = args.target
    if args.group == "inventory":
        return _emit(inventory.load(target) if args.cmd == "show" else inventory.build(target))
    if args.group == "queue":
        if args.cmd == "build":
            return _emit(queue.build(target))
        if args.cmd == "next":
            return _emit(queue.next_batches(target, args.limit))
        if args.cmd == "summary":
            return _emit(queue.summary(target))
        return _emit(queue.load(target))
    if args.group == "role":
        if args.cmd == "ensure":
            return _emit(roles.ensure(target))
        if args.cmd == "status":
            return _emit(roles.status(target))
        if args.cmd == "health":
            return _emit(roles.health(target))
        if args.cmd == "issue":
            return _emit(roles.issue(target, args.slot, agent=args.agent))
        if args.cmd == "heartbeat":
            return _emit(roles.heartbeat(target, args.token))
        return _emit(roles.respawn(target, args.slot, agent=args.agent))
    if args.group == "gate":
        if args.cmd == "check":
            return _emit(gates.check(target, args.gate, actor=args.actor))
        if args.cmd == "status":
            return _emit(gates.status(target))
        if args.cmd == "ack":
            return _emit(gates.ack(target, args.gate, args.code, match=args.match,
                                   reason_code=args.reason_code, note=args.note, actor=args.actor))
        return _emit(gates.sign(target, actor=args.actor))
    if args.group == "bypass":
        if args.cmd == "build":
            return _emit(bypass.build(target))
        if args.cmd == "next":
            return _emit(bypass.next_batches(target, args.limit))
        if args.cmd == "status":
            return _emit(bypass.status(target))
        return _emit(bypass.load(target))
    if args.group == "mission":
        if args.cmd == "init":
            return _emit(mission_ext.init(target, text=args.text,
                                          security_level=args.security_level,
                                          force=args.force))
        if args.cmd == "phase":
            return _emit({"phase": mission_ext.phase(target)})
        if args.cmd == "advance":
            return _emit(mission_ext.advance(target, args.next))
        if args.cmd == "resume":
            return _emit(mission_ext.resume(target))
        if args.cmd == "brief":
            return _emit(mission_ext.brief(target, role=args.role))
        return _emit(mission_ext.load(target))
    if args.group == "recorder":
        if args.cmd == "start":
            return _emit(recorder.start(target, host=args.host, port=args.port))
        if args.cmd == "stop":
            return _emit(recorder.stop(target))
        if args.cmd == "ingest":
            return _emit(recorder.ingest_har(target, args.har))
        return _emit(recorder.status(target))
    if args.group == "report":
        return _emit(report.build(target))
    if args.group == "permission":
        if args.cmd == "show":
            return _emit(paths.read_json(paths.target_dir(target) / "evidence" / "permission-matrix.json", {}))
        urls = None
        if args.urls:
            import json as _json
            urls = _json.loads(args.urls)
        return _emit(permission.build(target, urls=urls, marker=args.marker,
                                      max_probes=args.max_probes))
    if args.group == "bootstrap":
        out = {
            "roles": roles.ensure(target, workers=args.workers),
            "inventory": inventory.build(target),
            "queue": queue.build(target),
            "mission": mission_ext.init(target),
        }
        return _emit(out)
    return 1


if __name__ == "__main__":
    sys.exit(main())
