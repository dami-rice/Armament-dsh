#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""intelligence.py —— 情报层（v5.4）。

三类，发现即写回，不等用户追问：

  credential     {label, username, password, token, cookie, endpoint, protocol,
                  status(unverified|verified|invalid), source, provenance}
  lead           {text, url, why, source, status}
  sensitive_data {kind, masked, evidence, confidence}   # 不落原文

硬规则：
1. credential 的每个敏感字段，若 `source` 不是 `user`，则其值必须**在 source_text
   原文里真实存在**（防 LLM 幻觉）；不满足直接拒绝。
2. 所有列表/导出默认脱敏；`credentials_for_auth()` 才能取明文，仅供请求注入。
3. 文件权限 0600（POSIX）。
"""
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import target_paths  # noqa: E402

SCHEMA = "intelligence/v1"
KINDS = ("credential", "lead", "sensitive_data")
SECRET_FIELDS = ("username", "password", "token", "cookie")
STATUSES = ("unverified", "verified", "invalid")


def _dir(target):
    return Path(target_paths.target_dir(target)) / "intelligence"


def _path(target):
    return _dir(target) / "intelligence.json"


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _read(target):
    p = _path(target)
    if not p.exists():
        return {"schema": SCHEMA, "items": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {"schema": SCHEMA, "items": []}
    data.setdefault("items", [])
    return data


def _write(target, data):
    _dir(target).mkdir(parents=True, exist_ok=True)
    p = _path(target)
    from core.secure_file import restrict, make_writable
    tmp = p.with_suffix(".json.tmp")
    make_writable(p)
    make_writable(tmp)
    if p.exists():
        restrict(p)
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        restrict(tmp)
    except Exception:
        pass
    os.replace(tmp, p)
    return data


def _id(kind, item):
    raw = json.dumps([kind, item], ensure_ascii=False, sort_keys=True)
    return "%s-%s" % (kind[:3].upper(), hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10])


def _default_mask(value):
    s = str(value or "")
    if len(s) <= 2:
        return "*" * len(s)
    return s[:1] + "*" * max(3, len(s) - 2) + s[-1:]


def mask_item(item):
    out = dict(item)
    for k in SECRET_FIELDS:
        if out.get(k):
            out[k] = _default_mask(out[k])
    return out


def add(target, kind, item, source="user", source_text="", require_provenance=True):
    if kind not in KINDS:
        raise ValueError("kind 只能是 %s" % (KINDS,))
    item = dict(item or {})
    if kind == "credential":
        for k in SECRET_FIELDS:
            v = item.get(k)
            if v in (None, ""):
                continue
            v = str(v)
            if require_provenance and source != "user":
                if not source_text:
                    raise ValueError("credential 字段 %s 来自 %s，但没有 source_text 可核对，拒绝写入"
                                     % (k, source))
                if v not in source_text:
                    raise ValueError("credential 字段 %s 的值不在 source_text 原文里，拒绝写入（防幻觉）" % k)
        item.setdefault("status", "unverified")
        if item["status"] not in STATUSES:
            raise ValueError("credential.status 只能是 %s" % (STATUSES,))
        item.setdefault("label", item.get("username") or item.get("endpoint") or "credential")
    item["id"] = item.get("id") or _id(kind, item)
    item["kind"] = kind
    item["source"] = source
    item["created_at"] = item.get("created_at") or _now()
    data = _read(target)
    if any(x.get("id") == item["id"] for x in data["items"]):
        return next(x for x in data["items"] if x.get("id") == item["id"])
    data["items"].append(item)
    _write(target, data)
    return item


def list_items(target, kind=None, redact=True):
    items = _read(target)["items"]
    if kind:
        items = [x for x in items if x.get("kind") == kind]
    return [mask_item(x) for x in items] if redact else items


def credentials_for_auth(target, status=("unverified", "verified")):
    return [x for x in _read(target)["items"]
            if x.get("kind") == "credential" and x.get("status") in status]


def mark(target, item_id, status):
    if status not in STATUSES:
        raise ValueError("status 只能是 %s" % (STATUSES,))
    data = _read(target)
    for x in data["items"]:
        if x.get("id") == item_id:
            x["status"] = status
            x["updated_at"] = _now()
            _write(target, data)
            return mask_item(x)
    raise ValueError("intelligence 不存在: %s" % item_id)


def leads(target):
    return list_items(target, kind="lead")


def record_lead(target, text, url="", why="", source="recon"):
    text = str(text or "").strip()
    if not text:
        return None
    return add(target, "lead", {"text": text, "url": url, "why": why,
                                "status": "open"}, source=source)


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
ID_RE = re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")


def scan_sensitive(target, text, evidence=""):
    """只记类型+掩码+证据，不落原文。"""
    found = []
    for kind, rx in (("email", EMAIL_RE), ("phone", PHONE_RE), ("id_card", ID_RE)):
        for m in rx.finditer(text or ""):
            found.append(add(target, "sensitive_data", {
                "kind": kind, "masked": _default_mask(m.group(0)),
                "evidence": evidence, "confidence": "pattern"}, source="scan"))
    return found


def summary(target):
    items = _read(target)["items"]
    return {"total": len(items),
            "credential": sum(1 for x in items if x.get("kind") == "credential"),
            "lead": sum(1 for x in items if x.get("kind") == "lead"),
            "sensitive_data": sum(1 for x in items if x.get("kind") == "sensitive_data"),
            "verified_credentials": sum(1 for x in items
                                        if x.get("kind") == "credential"
                                        and x.get("status") == "verified")}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="情报层：list / add-credential / lead / summary")
    ap.add_argument("--target", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    pl = sub.add_parser("list")
    pl.add_argument("--kind", choices=KINDS, default=None)
    sub.add_parser("summary")
    pc = sub.add_parser("add-credential")
    pc.add_argument("--label", default="")
    pc.add_argument("--username", default="")
    pc.add_argument("--password", default="")
    pc.add_argument("--cookie", default="")
    pc.add_argument("--endpoint", default="")
    pc.add_argument("--protocol", default="form")
    pl2 = sub.add_parser("lead")
    pl2.add_argument("--text", required=True)
    pl2.add_argument("--url", default="")
    args = ap.parse_args()
    if args.cmd == "summary":
        print(json.dumps(summary(args.target), ensure_ascii=False, indent=2))
    elif args.cmd == "list":
        print(json.dumps(list_items(args.target, args.kind), ensure_ascii=False, indent=2))
    elif args.cmd == "add-credential":
        item = add(args.target, "credential", {
            "label": args.label, "username": args.username, "password": args.password,
            "cookie": args.cookie, "endpoint": args.endpoint,
            "protocol": args.protocol}, source="user")
        print(json.dumps(mask_item(item), ensure_ascii=False, indent=2))
    else:
        print(json.dumps(record_lead(args.target, args.text, args.url, source="user"),
                         ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
