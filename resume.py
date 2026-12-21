# -*- coding: utf-8 -*-
"""resume.py —— P1-9：stop 后复用原 token 续跑，不重新 hello。

resume 不签发新 token、不改 nonce；只校验现有 token 是否仍有效，然后恢复
checkpoint / campaign / 自己名下 intent 的视图。
"""
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import body_api  # noqa: E402
import campaign  # noqa: E402
import checkpoint  # noqa: E402
import graph  # noqa: E402
import roles_runtime  # noqa: E402


def resume(target, role, token="", agent=""):
    role = str(role or "").strip()
    token = str(token or os.environ.get("BODY_ROLE_TOKEN") or "").strip()
    agent = str(agent or os.environ.get("BODY_AGENT") or "").strip()
    if not token:
        raise ValueError("resume 需要 --token（或 BODY_ROLE_TOKEN）；本命令不签发新 token")
    v = roles_runtime.verify_token(target, role, token)
    if not isinstance(v, dict):
        raise ValueError("TOKEN_INVALID: token 无效或已过期；只能在宽限内 role hello --resume")
    cp = checkpoint.show(target)
    try:
        cg = campaign.load(target)
    except Exception:
        cg = {}
    owned = [n for n in graph.load(target).values()
             if n.get("kind") == "intent" and n.get("state") == "running"
             and str(n.get("owner") or "") == agent]
    try:
        nxt = body_api.next_actions(target, limit=3)
    except Exception as exc:
        nxt = {"error": str(exc)}
    return {"schema": "body-resume/v1", "ok": True, "reused_token": True,
            "role": role, "agent": agent,
            "token_fingerprint": str(v.get("token_fingerprint") or "")[:12],
            "checkpoint": cp,
            "campaign": {"state": cg.get("status"), "stop": cg.get("stop")},
            "owned_running": [{"id": n.get("id"),
                               "summary": (n.get("payload") or {}).get("summary")}
                              for n in owned],
            "next": nxt,
            "note": "未调用 role hello；token 已复用。若 token 失效，走 role hello --resume"}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="断点续跑（复用 token）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--role", required=True)
    ap.add_argument("--token", default="")
    ap.add_argument("--agent", default="")
    args = ap.parse_args()
    print(json.dumps(resume(args.target, args.role, args.token, args.agent),
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())