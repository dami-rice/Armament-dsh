#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""skill_registry.py —— skills/ 能力层到 body CLI 的路由与检查（v7.0）。

只读 skills/ 目录：不执行脚本、不发包。
- list_packages(): 4 个包 + 场景 + 脚本
- route(scenario): 按场景关键词返回该加载的包与 SKILL.md 路径
- check(target, package): 解析 SKILL.md 完成定义 checklist，按目标产物标状态
- tool_entries(): 把 skill 脚本登记为 body tools 的可用工具
"""
import functools
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import target_paths  # noqa: E402

SKILLS_DIR = ROOT / "skills"

DEFAULT_ROUTE = "recon-web"

# B7：skill 包合同。缺任一字段即拒绝加载，避免"能列出来但没法执行"的假包。
REQUIRED_MANIFEST = ("name", "description", "trigger", "preconditions",
                     "steps", "evidence", "expand", "stop", "verify")
LIST_FIELDS = ("trigger", "preconditions", "steps", "evidence", "expand")

KEYWORDS = {
    "recon-web": ("recon", "侦察", "攻击面", "新目标", "摸清", "spa", "前端", "路由",
                  "harvest", "信息收集", "静态", "爬", "端点发现", "js"),
    "auth-bypass": ("登录", "登录墙", "401", "403", "认证", "鉴权", "token", "cookie",
                    "stub", "未授权", "会话", "login", "auth", "权限树"),
    "api-semantics": ("api", "接口", "语义", "兄弟方法", "content negotiation",
                      "认证边界", "端点", "参数", "openapi", "swagger", "方法"),
    "vuln-verify": ("验证", "复现", "证伪", "finding", "漏洞确认", "poc", "证据",
                    "严重性", "撤回", "verify"),
    "sqli-impact": ("sql", "注入", "库表", "schema_enum", "表名", "数据库指纹",
                    "db_fingerprint", "sqli"),
    "traversal-file-read": ("穿越", "路径", "文件读取", "traversal", "任意文件",
                            "read_passwd", "目录"),
}

ARTIFACT_HINTS = ("api_static.txt", "routes.txt", "param_samples.json",
                  "params_merged.json", "login-chunk.json", "login-logic.json",
                  "permission", "js/")


def _read(path, default=""):
    try:
        return Path(path).read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return default


def _split_list(value):
    parts = re.split(r"[,;；，]", str(value or ""))
    return [p.strip() for p in parts if p.strip()]


def load_manifest(name):
    """B7：读 SKILL.md frontmatter 并校验合同；缺字段抛 MISSING_FIELD。"""
    d = _pkg_dir(name)
    skill = d / "SKILL.md"
    if not skill.exists():
        raise KeyError("skill 包不存在: %s" % name)
    raw = _frontmatter(_read(skill))
    missing = [k for k in REQUIRED_MANIFEST if not str(raw.get(k) or "").strip()]
    if missing:
        raise ValueError("MISSING_FIELD: %s（包 %s）" % (",".join(missing), name))
    out = {}
    for k in REQUIRED_MANIFEST:
        v = str(raw.get(k) or "").strip()
        out[k] = _split_list(v) if k in LIST_FIELDS else v
    out["path"] = str(skill.relative_to(ROOT)).replace("\\", "/")
    out["abs_path"] = str(skill)
    return out


def _frontmatter(text):
    out = {}
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) >= 3:
            for line in parts[1].splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    out[k.strip().lower()] = v.strip()
    return out


def _index_rows():
    """解析 skills/INDEX.md 的路由表：包 -> 场景/能力。"""
    rows = {}
    text = _read(SKILLS_DIR / "INDEX.md")
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 3:
            continue
        m = re.search(r"`([a-z0-9-]+)`", cells[1])
        if not m:
            continue
        pkg = m.group(1)
        rows.setdefault(pkg, []).append({"scenario": cells[0], "capability": cells[2]})
    return rows


def _pkg_dir(name):
    return SKILLS_DIR / str(name)


@functools.lru_cache(maxsize=64)
def package(name, strict=True):
    name = str(name or "").strip()
    d = _pkg_dir(name)
    skill = d / "SKILL.md"
    if not skill.exists():
        raise KeyError("skill 包不存在: %s" % name)
    meta = _frontmatter(_read(skill))
    manifest = load_manifest(name) if strict else None
    rows = _index_rows().get(name) or []
    scripts = []
    sd = d / "scripts"
    if sd.exists():
        scripts = sorted(p.name for p in sd.iterdir()
                         if p.is_file() and p.suffix.lower() in (".py", ".js", ".sh", ".ps1"))
    return {
        "name": name,
        "description": meta.get("description") or (rows[0]["capability"] if rows else ""),
        "manifest": manifest,
        "path": str(skill.relative_to(ROOT)).replace("\\", "/"),
        "abs_path": str(skill),
        "reference": ("skills/%s/reference.md" % name) if (d / "reference.md").exists() else "",
        "scenarios": rows,
        "scripts": scripts,
    }


def list_packages():
    """列出所有包；坏包不拖垮整张表，标 valid=false + error。"""
    names = []
    if SKILLS_DIR.exists():
        for d in sorted(SKILLS_DIR.iterdir()):
            if d.is_dir() and (d / "SKILL.md").exists():
                names.append(d.name)
    out = []
    for n in names:
        try:
            out.append(package(n))
        except Exception as exc:
            out.append({"name": n, "valid": False, "error": str(exc),
                        "path": "skills/%s/SKILL.md" % n})
    return out


def route(scenario):
    """按场景返回包；无命中时返回 recon-web 并标 matched=false。"""
    text = str(scenario or "").strip().lower()
    scores = {}
    for pkg, words in KEYWORDS.items():
        scores[pkg] = sum(1 for w in words if w.lower() in text)
    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
    if ranked and ranked[0][1] > 0:
        name, score = ranked[0]
        matched = True
    else:
        name, score, matched = DEFAULT_ROUTE, 0, False
    info = package(name)
    info = dict(info)
    info.update({"schema": "skill-route/v1", "scenario": scenario, "matched": matched,
                 "score": score,
                 "why": "命中场景关键词" if matched else "无明确命中，默认先做攻击面侦察"})
    info["alternatives"] = [{"package": n, "score": s} for n, s in ranked if s > 0 and n != name]
    info["contract"] = info.get("manifest") or {}
    return info


def _iter_artifacts(target, name):
    root = Path(target_paths.target_dir(target))
    for base in (root / "out", root, root / "evidence"):
        if not base.exists():
            continue
        try:
            for p in base.rglob(name):
                if p.is_file():
                    return p
        except Exception:
            continue
    return None


def _checklist(text):
    items = []
    for line in text.splitlines():
        m = re.match(r"^\s*-\s*\[( |x|X)\]\s*(.+)$", line)
        if m:
            items.append({"done": m.group(1).lower() == "x", "text": m.group(2).strip()})
    return items


def _progress(target, pkg):
    p = Path(target_paths.target_dir(target)) / "skill-checklist.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        node = (data.get("packages") or {}).get(pkg) or data.get(pkg) or {}
        return node.get("items") or {}
    except Exception:
        return {}


def check(target, pkg):
    info = package(pkg)
    text = _read(Path(info["abs_path"]))
    items = _checklist(text)
    override = _progress(target, pkg)
    rows = []
    for i, item in enumerate(items):
        text_i = item["text"]
        found = []
        for hint in ARTIFACT_HINTS:
            if hint.rstrip("/") in text_i:
                got = _iter_artifacts(target, hint.rstrip("/"))
                if got:
                    found.append(got.relative_to(Path(target_paths.target_dir(target))).as_posix())
        if str(i) in override:
            status = "pass" if override[str(i)] else "pending"
        elif item["done"]:
            status = "pass"
        elif found:
            status = "pass"
        elif any(h.rstrip("/") in text_i for h in ARTIFACT_HINTS):
            status = "pending"
        else:
            status = "unknown"
        rows.append({"index": i, "text": text_i, "status": status,
                     "evidence": found})
    passed = sum(1 for r in rows if r["status"] == "pass")
    pending = sum(1 for r in rows if r["status"] == "pending")
    return {
        "schema": "skill-check/v1",
        "package": pkg,
        "path": info["path"],
        "checklist": rows,
        "total": len(rows),
        "passed": passed,
        "pending": pending,
        "complete": bool(rows) and passed == len(rows),
        "note": "unknown 表示该条是方法论动作，需 agent 自评；不许把 unknown 当 pass",
    }


def tool_entries():
    out = []
    for pkg in list_packages():
        for script in pkg["scripts"]:
            out.append({
                "name": "skill:%s/%s" % (pkg["name"], script),
                "kind": "skill-script",
                "purpose": "%s（%s）" % (script, pkg["description"]),
                "boundary": "复制到 OUTDIR 按目标改；读/写/PoC/exploit/绕过方法按授权选择（不设只读与单一方法限制），写/PoC 经 body gate（scope 内直接放行，不等人工审批）",
                "skill": pkg["name"],
                "path": "skills/%s/scripts/%s" % (pkg["name"], script),
            })
    return out


def main():
    import argparse
    ap = argparse.ArgumentParser(description="skills 路由/检查（只读）")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    pr = sub.add_parser("route")
    pr.add_argument("--scenario", required=True)
    pc = sub.add_parser("check")
    pc.add_argument("--package", required=True)
    pc.add_argument("--target", default=".")
    args = ap.parse_args()
    if args.cmd == "list":
        print(json.dumps({"packages": list_packages()}, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "route":
        print(json.dumps(route(args.scenario), ensure_ascii=False, indent=2))
        return 0
    print(json.dumps(check(args.target, args.package), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
