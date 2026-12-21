#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""oracles.py —— 5 类 Oracle 入口（v5.2 / P2）。

  python3 oracles.py run --target T --endpoint ep:<id> --param p:<id> --test sqli.error
  python3 oracles.py list [--class sqli]

run 可加 --extras-json（IDOR 双角色双对象等，由用户提供）。
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from oracles import registry  # noqa: E402
from oracles import runner  # noqa: E402


def _strip(prefix, value):
    return value[len(prefix):] if value.startswith(prefix) else value


def cmd_run(args):
    extras = {}
    if args.extras_json:
        try:
            extras = json.loads(args.extras_json)
        except Exception as e:  # noqa: BLE001
            print(json.dumps({"ok": False, "error": "extras-json 非法: %s" % e},
                             ensure_ascii=False))
            return 2
    try:
        res = runner.run_test(args.target, _strip("ep:", args.endpoint),
                              _strip("p:", args.param), args.test, extras=extras)
    except ValueError as e:
        print(json.dumps({"ok": False, "error": str(e), "code": "ENGAGEMENT"},
                         ensure_ascii=False))
        return 2
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def cmd_list(args):
    data = registry.load_catalog()
    tests = data["tests"]
    if args.cls:
        tests = [t for t in tests if t["test_class"] == args.cls]
    print(json.dumps({"schema": data["schema"], "count": len(tests), "tests": tests},
                     ensure_ascii=False, indent=2))
    return 0


def cmd_idor_template(args):
    """v8.4.1 R4（OR-1/OR-8）：生成 idor-roles.json 模板（不含真实会话）。

    只写占位符；真实 headers/object id 由用户填。已存在且未加 --force 时不覆盖。
    """
    from oracles import idor as idor_mod
    tpl = idor_mod.example_roles()
    target = Path(args.target)
    out = target / "idor-roles.json"
    if not args.write:
        print(json.dumps({"schema": "idor-roles-template/v1", "ok": True,
                          "path": str(out), "template": tpl,
                          "next": "填真实双账号 headers 与对象 ID 后 --write，或把内容写入该文件"},
                         ensure_ascii=False, indent=2))
        return 0
    if out.exists() and not args.force:
        print(json.dumps({"schema": "idor-roles-template/v1", "ok": False,
                          "code": "IDOR_ROLES_EXISTS", "path": str(out),
                          "error": "idor-roles.json 已存在；确认后再加 --force 覆盖"},
                         ensure_ascii=False, indent=2))
        return 2
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(tpl, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"schema": "idor-roles-template/v1", "ok": True,
                      "written": str(out), "template": tpl,
                      "next": "把占位符替换为双账号 headers 与两个对象 ID；见 docs/R4-CONFIG.md"},
                     ensure_ascii=False, indent=2))
    return 0


def main():
    ap = argparse.ArgumentParser(description="Oracle：run / list / idor-template")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pr = sub.add_parser("run")
    pr.add_argument("--target", required=True)
    pr.add_argument("--endpoint", required=True, help="ep:<id> 或裸 id")
    pr.add_argument("--param", required=True, help="p:<id> 或裸 id")
    pr.add_argument("--test", required=True)
    pr.add_argument("--extras-json", default=None)
    pl = sub.add_parser("list")
    pl.add_argument("--class", dest="cls", default=None)
    pt = sub.add_parser("idor-template",
                        help="v8.4.1 R4：生成 target/idor-roles.json 模板")
    pt.add_argument("--target", required=True)
    pt.add_argument("--write", action="store_true", help="写入 target/idor-roles.json")
    pt.add_argument("--force", action="store_true", help="已存在时覆盖")
    args = ap.parse_args()
    if args.cmd == "run":
        return cmd_run(args)
    if args.cmd == "idor-template":
        return cmd_idor_template(args)
    return cmd_list(args)


if __name__ == "__main__":
    sys.exit(main())