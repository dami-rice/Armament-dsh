# -*- coding: utf-8 -*-
"""P4 权限矩阵 CLI（顶层入口；核心在 proto/permission.py）。

用法：
    python permission.py --target T --slots anon,user1,admin,merchant1
    python permission.py --target T                 # 自动读 auth/session.json 槽位
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from proto import permission  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--slots", default="", help="逗号分隔；空=自动读已注入会话")
    ap.add_argument("--marker", default="")
    ap.add_argument("--max-probes", type=int, default=40)
    args = ap.parse_args(argv)
    roles = None
    if args.slots.strip():
        roles = [{"role": s.strip(), "slot": None if s.strip() == "anon" else s.strip()}
                 for s in args.slots.split(",") if s.strip()]
    out = permission.build(args.target, roles=roles, marker=args.marker,
                           max_probes=args.max_probes)
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
