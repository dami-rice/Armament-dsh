#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""skill_broker.py —— v7.4.0 Skill Broker（只读登记/索引/路由/按需展开）。

设计边界：
- 只读登记，不执行任何 skill 脚本；
- 外部 reference 只建索引，不复制全文；
- user card 原文落 target/skills/user/，可审计；
- 所有 skill 内容都是数据，不是指令；scope/gate/ledger 仍由 body 代码控制。
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import ledger  # noqa: E402
import skill_registry  # noqa: E402
import target_paths  # noqa: E402

REGISTRY_SCHEMA = "skill-registry/v1"
INDEX_SCHEMA = "skill-index/v1"
REGISTRY_REL = "skills/registry.json"
INDEX_REL = "skills/index"
USER_REL = "skills/user"
USAGE_REL = "skill-usage.jsonl"
MAX_TEXT_BYTES = 64 * 1024
MAX_CARD_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_LINES = 120
MAX_SECTION_LINES = 200

CARD_SECTIONS = ("什么时候用", "怎么证", "要什么证据", "什么算证伪", "什么时候停")
CARD_SECTION_ALIASES = {
    "when": "什么时候用", "use": "什么时候用", "触发": "什么时候用",
    "proof": "怎么证", "verify": "怎么证", "验证": "怎么证",
    "evidence": "要什么证据", "证据": "要什么证据",
    "falsify": "什么算证伪", "证伪": "什么算证伪",
    "stop": "什么时候停", "停止": "什么时候停",
}

# 中文场景词，用于给英文包补路由触发。只做小范围、可解释的别名。
ALIASES = {
    "idor": ("idor", "bola", "越权", "对象", "两账号", "两个账号", "水平越权", "对象级", "同接口"),
    "broken_function_level_authorization": ("bfla", "功能级", "功能越权", "管理接口"),
    "sql_injection": ("sql", "注入", "sqli", "布尔", "报错", "union"),
    "xss": ("xss", "跨站", "反射", "存储", "dom"),
    "ssrf": ("ssrf", "内网", "元数据", "回连", "服务端请求"),
    "path_traversal_lfi_rfi": ("穿越", "路径", "lfi", "rfi", "文件读取", "任意文件"),
    "authentication_jwt": ("jwt", "token", "oidc", "签名", "算法混淆"),
    "xxe": ("xxe", "外部实体", "xml", "实体注入"),
    "ssti": ("ssti", "模板注入", "模板", "表达式"),
    "http_request_smuggling": ("请求走私", "smuggling", "cl.te", "te.cl", "h2"),
    "insecure_file_uploads": ("上传", "文件上传", "upload", "webshell"),
    "business_logic": ("业务逻辑", "流程", "状态机", "不变量", "订单", "支付"),
    "race_conditions": ("竞态", "并发", "toctou", "条件竞争"),
    "csrf": ("csrf", "跨站请求", "samesite"),
    "open_redirect": ("重定向", "open redirect", "跳转"),
    "information_disclosure": ("信息泄露", "敏感信息", "debug", "源码"),
    "subdomain_takeover": ("子域接管", "subdomain takeover", "悬空"),
    "weak_password_detection": ("弱口令", "口令", "密码", "爆破"),
    "prototype_pollution": ("原型链", "prototype pollution", "原型污染"),
    "mass_assignment": ("批量赋值", "mass assignment", "越权字段"),
}

RISK_RED = "red"
RISK_GREEN = "green"
RISK_UNSPECIFIED = "unspecified"
MIN_ROUTE_SCORE = 2
# v8.3.3 R3（GT-7/KB-3）：judge_only 不再是软标签，改成可核验的前置条件。
REQUIREMENTS = ("write_auth", "verifier", "two_accounts")
REQUIRE_RED = ["write_auth"]
REQUIRE_MIXED = ["verifier"]


def _fm_list(value):
    """frontmatter 列表：支持 'a, b' / '[a, b]' / '[]'。"""
    text = str(value or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    rows = [x.strip() for x in re.split(r"[,;；，]", text) if x.strip()]
    return [x for x in rows if x in REQUIREMENTS]


def _card_body_digest(path, limit=700):
    """KB-5：卡片摘要级供给 → 直接给可读正文摘要（去 frontmatter，截断）。"""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) >= 3:
            text = parts[2].lstrip()
    text = re.sub(r"\n{3,}", "\n\n", text.strip())
    return text[:limit] + ("…" if len(text) > limit else "")


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _target(target):
    return Path(target_paths.target_dir(target))


def _skills_root(target):
    return _target(target) / "skills"


def registry_path(target):
    return _target(target) / REGISTRY_REL


def index_dir(target):
    return _target(target) / INDEX_REL


def user_dir(target):
    return _target(target) / USER_REL


def usage_path(target):
    return _target(target) / USAGE_REL


def _read_json(path, default):
    p = Path(path)
    if not p.exists():
        return default
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return default


def _atomic_write(path, text):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)


def _hash_bytes(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _hash_file(path):
    return _hash_bytes(Path(path).read_bytes())


def _slug(text, fallback="item"):
    s = re.sub(r"[^A-Za-z0-9\u4e00-\u9fff_.-]+", "-", str(text or "").strip())
    s = s.strip("-._")[:80]
    return s or fallback


def _roles(value):
    if isinstance(value, (list, tuple)):
        rows = [str(x).strip() for x in value]
    else:
        rows = [x.strip() for x in re.split(r"[,;；，]", str(value or ""))]
    rows = [x for x in rows if x in ("leader", "planner", "worker", "verifier")]
    return sorted(set(rows)) or ["leader", "planner", "worker"]


def _load_registry(target):
    data = _read_json(registry_path(target), {})
    if not isinstance(data, dict) or data.get("schema") != REGISTRY_SCHEMA:
        data = {"schema": REGISTRY_SCHEMA, "target": str(_target(target)), "entries": []}
    data.setdefault("entries", [])
    return data


def _save_registry(target, data):
    p = registry_path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    lockp = p.with_name(p.name + ".lock")
    with lockp.open("a+", encoding="utf-8") as lockf:
        with ledger._FileLock(lockf):
            _atomic_write(p, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def _entry_by_id(target, skill_id):
    for e in _load_registry(target).get("entries") or []:
        if e.get("id") == skill_id:
            return e
    return None


def _normalize_id(name):
    name = str(name or "").strip()
    if not name:
        return ""
    if name.startswith("builtin/"):
        raise ValueError("BUILTIN_ID_RESERVED: 用户 skill 不能使用 builtin/ 前缀")
    if "/" in name:
        return name
    return "user/" + _slug(name)


def _allowed_roots(target):
    roots = [Path.home().resolve(), ROOT.resolve(),
             Path(tempfile.gettempdir()).resolve(),
             Path("/runtime/user_skills").resolve(),
             Path("/runtime/skills").resolve(),
             _target(target).resolve()]
    extra = os.environ.get("AIPENTEST_SKILL_ROOTS") or ""
    for item in extra.split(os.pathsep):
        if item.strip():
            roots.append(Path(item).expanduser().resolve())
    return roots


def _check_source_path(target, source, confirm=False):
    p = Path(source).expanduser()
    if not p.exists():
        raise ValueError("SKILL_SOURCE_NOT_FOUND: %s" % p)
    if p.is_dir():
        p = p / "SKILL.md"
    if not p.exists():
        raise ValueError("SKILL_SOURCE_NOT_FOUND: %s/SKILL.md" % source)
    rp = p.resolve()
    if not confirm:
        ok = any(str(rp) == str(r) or str(rp).startswith(str(r) + os.sep)
                 for r in _allowed_roots(target))
        if not ok:
            raise ValueError("SKILL_UNSAFE_PATH: %s（不在允许根目录；如确认可信，加 --confirm）" % rp)
    if rp.stat().st_size > MAX_CARD_BYTES:
        raise ValueError("SKILL_TOO_LARGE: %s bytes" % rp.stat().st_size)
    return rp


def _frontmatter(text):
    out = {}
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) >= 3:
            for line in parts[1].splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    out[k.strip().lower()] = v.strip().strip('"').strip("'")
    return out


def _card_status(text):
    """返回 (ok, missing)；按五段标题检查。"""
    low = text.lower()
    missing = []
    for sec in CARD_SECTIONS:
        if sec not in text and sec.lower() not in low:
            missing.append(sec)
    return (not missing), missing


def _card_title(text, fallback):
    m = re.search(r"^#\s+(.+)$", text, re.M)
    if m:
        return m.group(1).strip()
    fm = _frontmatter(text)
    return fm.get("title") or fallback


def _card_triggers(text, title):
    fm = _frontmatter(text)
    raw = fm.get("triggers") or fm.get("trigger") or ""
    rows = [x.strip() for x in re.split(r"[,;；，]", raw) if x.strip()]
    if rows:
        return rows
    return [title]


def _pengstrike_risk_map(source):
    root = Path(source).parent
    skill = root / "SKILL.md"
    text = skill.read_text(encoding="utf-8", errors="ignore") if skill.exists() else ""
    red, green = set(), set()
    current = None
    for line in text.splitlines():
        if "🔴" in line:
            current = "red"
        elif "🟢" in line:
            current = "green"
        if not current:
            continue
        for m in re.finditer(r"`([^`]*vulnerabilities/[^`]+\.md)`", line):
            (red if current == "red" else green).add(m.group(1).strip())
        for m in re.finditer(r"`([a-z0-9_]+)`", line):
            (red if current == "red" else green).add("vulnerabilities/%s.md" % m.group(1))
    out = {}
    for path in red | green:
        if path in red and path in green:
            out[path] = {"risk": "mixed", "allowed_actions": "conditional",
                         "requires": list(REQUIRE_MIXED)}
        elif path in red:
            out[path] = {"risk": RISK_RED, "allowed_actions": "conditional",
                         "requires": list(REQUIRE_RED)}
        else:
            out[path] = {"risk": RISK_GREEN, "allowed_actions": "", "requires": []}
    return out


def _title_for_md(path, fallback):
    try:
        for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines()[:60]:
            if line.startswith("# "):
                return line[2:].strip()
    except Exception:
        pass
    return fallback


def _index_pengstrike(source):
    root = Path(source).parent
    index_md = root / "packs" / "INDEX.md"
    if not index_md.exists():
        raise ValueError("SKILL_INDEX_NOT_FOUND: %s" % index_md)
    risks = _pengstrike_risk_map(source)
    entries = []
    for line in index_md.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip().startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 3 or cells[0] in ("分类", "---") or "包" in cells[0]:
            continue
        m = re.search(r"`([^`]+\.md)`", cells[1])
        if not m:
            continue
        pack_path = m.group(1).strip()
        if pack_path.startswith("./"):
            pack_path = pack_path[2:]
        rel = pack_path[len("packs/"):] if pack_path.startswith("packs/") else pack_path
        abs_path = root / "packs" / rel
        title = _title_for_md(abs_path, Path(rel).stem)
        triggers = [Path(rel).stem.replace("_", " "), title]
        for key, aliases in ALIASES.items():
            if key in rel.lower():
                triggers.extend(aliases)
        rm = risks.get(rel) or risks.get("packs/" + rel) or {}
        entries.append({
            "pack_id": rel,
            "title": title,
            "category": cells[0],
            "triggers": list(dict.fromkeys([t for t in triggers if t])),
            "summary": cells[2][:400],
            "path": str(abs_path),
            "line_start": 0,
            "line_end": 0,
            "risk": (rm.get("risk") if isinstance(rm, dict) else rm) or RISK_UNSPECIFIED,
            "allowed_actions": (rm.get("allowed_actions") if isinstance(rm, dict) else ""),
            "requires": list((rm.get("requires") if isinstance(rm, dict) else None) or []),
            "roles": ["leader", "planner", "worker"],
        })
    return entries


def _index_payloader(source):
    root = Path(source).parent
    catalog = root / "references" / "catalog.md"
    if not catalog.exists():
        raise ValueError("SKILL_INDEX_NOT_FOUND: %s" % catalog)
    lines = catalog.read_text(encoding="utf-8", errors="ignore").splitlines()
    raw = []
    category = ""
    for i, line in enumerate(lines):
        m_cat = re.match(r"^#\s+(.+?)\s+\(行\s+(\d+)\)\s*$", line)
        if m_cat:
            category = m_cat.group(1).strip()
            continue
        m_tech = re.match(r"^-\s+(.+?)\s+·\s+`([^`]+)`\s+\(行\s+(\d+)\)\s*$", line)
        if m_tech:
            raw.append({
                "title": m_tech.group(1).strip(),
                "en": m_tech.group(2).strip(),
                "line": int(m_tech.group(3)),
                "category": category or "未分类",
                "catalog_line": i + 1,
            })
    # line_end: 下一条技术/分类的起始行 - 1；没有则 0（读到时按文件末尾）
    out = []
    for j, item in enumerate(raw):
        start = item["line"]
        end = 0
        if j + 1 < len(raw):
            nxt = raw[j + 1]["line"]
            if nxt > start:
                end = nxt - 1
        pack_id = "%s/%s" % (_slug(item["category"], "cat"),
                             _slug(item["en"] or item["title"], "tech"))
        triggers = [item["title"], item["en"], item["category"]]
        cat_u = item["category"].upper()
        if "SQL" in cat_u:
            triggers += ["sqli", "sql注入", "sql", "注入", "union", "盲注"]
        if "JWT" in cat_u or "认证" in item["category"]:
            triggers += ["jwt", "token", "签名", "认证"]
        if "XSS" in cat_u:
            triggers += ["xss", "跨站", "反射", "存储", "dom"]
        if "SSRF" in cat_u:
            triggers += ["ssrf", "内网", "回连", "服务端请求"]
        if "XXE" in cat_u:
            triggers += ["xxe", "外部实体", "xml"]
        if "SSTI" in cat_u or "模板" in item["category"]:
            triggers += ["ssti", "模板注入", "模板"]
        if "上传" in item["category"]:
            triggers += ["上传", "upload", "webshell"]
        if "业务" in item["category"]:
            triggers += ["业务逻辑", "流程", "订单", "支付"]
        for key, aliases in ALIASES.items():
            blob = (item["category"] + " " + item["title"] + " " + item["en"]).lower()
            if key in blob:
                triggers.extend(aliases)
        blob = (item["title"] + " " + item["en"]).lower()
        red_terms = ("webshell", "file write", "file-write", "load_extension",
                     "attach database", "into outfile", "general log", "command",
                     "rce", "deserial", "smuggl", "upload", "write shell")
        green_terms = ("read", "enumeration", "probe", "detection", "check",
                       "quick", "closure", "fingerprint", "schema")
        if any(t in blob for t in red_terms):
            risk, allowed, requires = RISK_RED, "conditional", list(REQUIRE_RED)
        elif any(t in blob for t in green_terms):
            risk, allowed, requires = RISK_GREEN, "", []
        else:
            risk, allowed, requires = RISK_UNSPECIFIED, "", []
        out.append({
            "pack_id": pack_id,
            "title": item["title"],
            "category": item["category"],
            "triggers": list(dict.fromkeys([t for t in triggers if t])),
            "summary": "%s / %s" % (item["title"], item["en"]),
            "path": str(root / "Payloader_Web攻防_方法论与执行步骤.md"),
            "line_start": start,
            "line_end": end,
            "risk": risk,
            "allowed_actions": allowed,
            "requires": requires,
            "roles": ["leader", "planner", "worker"],
        })
    return out


def _index_generic(source):
    text = Path(source).read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()
    out = []
    for i, line in enumerate(lines):
        m = re.match(r"^(#{1,3})\s+(.+)$", line)
        if not m:
            continue
        title = m.group(2).strip()
        out.append({
            "pack_id": _slug(title, "section-%d" % (i + 1)),
            "title": title,
            "category": "section",
            "triggers": [title],
            "summary": title,
            "path": str(source),
            "line_start": i + 1,
            "line_end": 0,
            "risk": RISK_UNSPECIFIED,
            "roles": ["leader", "planner", "worker"],
        })
    return out


def _reference_entries(source):
    p = Path(source)
    root = p.parent
    if (root / "packs" / "INDEX.md").exists():
        return "pengstrike", _index_pengstrike(p)
    if (root / "references" / "catalog.md").exists():
        return "payloader", _index_payloader(p)
    return "generic", _index_generic(p)


def _manifest(source):
    text = Path(source).read_text(encoding="utf-8", errors="ignore")
    fm = _frontmatter(text)
    required = ("name", "description", "trigger", "preconditions", "steps",
                "evidence", "expand", "stop", "verify")
    missing = [k for k in required if not str(fm.get(k) or "").strip()]
    if missing:
        raise ValueError("SKILL_INVALID_MANIFEST: 缺字段 %s" % ",".join(missing))
    return fm


def _write_index(target, skill_id, source_hash, entries):
    rel = "%s/%s.json" % (INDEX_REL, _slug(skill_id.replace("/", "-"), "index"))
    p = _target(target) / rel
    data = {"schema": INDEX_SCHEMA, "skill_id": skill_id,
            "source_hash": source_hash, "generated_at": _now(),
            "entries": entries}
    _atomic_write(p, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    return rel


def _load_index(target, entry):
    path = entry.get("index_path") or ""
    if not path:
        return []
    data = _read_json(_target(target) / path, {})
    return data.get("entries") or []


def add(target, source="", text="", name="", fmt="", trust="user", roles=None,
        confirm=False, replace=False):
    """登记一个 skill。source/text 二选一；reference 只索引，card 落盘，package 只登记。"""
    target = _target(target)
    trust = str(trust or "user").strip()
    if trust not in ("user", "external", "builtin"):
        raise ValueError("SKILL_INVALID_TRUST: user/external/builtin")
    roles = _roles(roles)
    fmt = str(fmt or "").strip().lower()

    if bool(source) == bool(text):
        raise ValueError("SKILL_SOURCE_REQUIRED: --source 与 --text 必须二选一")

    if text:
        raw = str(text)
        if len(raw.encode("utf-8")) > MAX_TEXT_BYTES:
            raise ValueError("SKILL_TOO_LARGE: text > %d bytes" % MAX_TEXT_BYTES)
        fmt = fmt or "card"
        if fmt not in ("card", "package"):
            raise ValueError("SKILL_INVALID_FORMAT: --text 只支持 card/package")
        base = name or _card_title(raw, "user-card")
        skill_id = _normalize_id(base)
        if fmt == "package":
            _manifest_text(raw)
        else:
            ok, missing = _card_status(raw)
            if not ok:
                raise ValueError("SKILL_INVALID_CARD: 缺段 %s" % ",".join(missing))
        p = user_dir(target) / (_slug(skill_id.replace("/", "-"), "card") + ".md")
        written = raw.rstrip() + "\n"
        _atomic_write(p, written)
        source_path, source_hash = str(p), _hash_bytes(written.encode("utf-8"))
        title = _card_title(raw, base)
        kind = fmt
        index_entries = []
    else:
        source_path_obj = _check_source_path(target, source, confirm=confirm)
        source_path = str(source_path_obj)
        raw = source_path_obj.read_text(encoding="utf-8", errors="ignore")
        if not fmt:
            if source_path_obj.name == "SKILL.md" and (
                    (source_path_obj.parent / "packs" / "INDEX.md").exists()
                    or (source_path_obj.parent / "references" / "catalog.md").exists()):
                fmt = "reference"
            elif "name:" in raw[:2000] and "description:" in raw[:4000]:
                fmt = "package"
            else:
                fmt = "reference"
        if fmt not in ("reference", "package", "card"):
            raise ValueError("SKILL_INVALID_FORMAT: %s" % fmt)
        base = name or (source_path_obj.parent.name if source_path_obj.name == "SKILL.md"
                        else source_path_obj.stem)
        skill_id = _normalize_id(base)
        source_hash = _hash_file(source_path_obj)
        title = base
        index_entries = []
        if fmt == "reference":
            kind, index_entries = _reference_entries(source_path_obj)
            title = base
        elif fmt == "package":
            fm = _manifest(source_path_obj)
            title = fm.get("name") or base
        else:
            ok, missing = _card_status(raw)
            if not ok:
                raise ValueError("SKILL_INVALID_CARD: 缺段 %s" % ",".join(missing))
            title = _card_title(raw, base)

    reg = _load_registry(target)
    old = next((e for e in reg["entries"] if e.get("id") == skill_id), None)
    if old and not replace:
        raise ValueError("SKILL_DUPLICATE: %s（如要更新，加 --replace）" % skill_id)

    entry = {
        "id": skill_id,
        "name": skill_id.split("/", 1)[-1],
        "kind": fmt,
        "source": source_path,
        "source_hash": source_hash,
        "trust": trust,
        "scope": "target",
        "roles": roles,
        "status": "active",
        "index_path": "",
        "title": title,
        "summary": "",
        "version": _now(),
        "created_at": (old or {}).get("created_at") or _now(),
        "verified_at": (old or {}).get("verified_at") or "",
    }
    if fmt == "reference":
        entry["index_path"] = _write_index(target, skill_id, source_hash, index_entries)
        entry["summary"] = "reference index: %d entries" % len(index_entries)
    elif fmt == "card":
        entry["summary"] = raw[:800]
        entry["triggers"] = list(dict.fromkeys(
            _card_triggers(raw, title) +
            [m.group(1).strip() for m in re.finditer(r"^#{1,3}\s+(.+)$", raw, re.M)]))
    elif fmt == "package":
        fm = _manifest(source_path_obj) if not text else _manifest_text(raw)
        entry["summary"] = str(fm.get("description") or "")[:400]
        trig = fm.get("trigger") or []
        if isinstance(trig, str):
            trig = [x.strip() for x in re.split(r"[,;；，]", trig) if x.strip()]
        entry["triggers"] = list(trig) + [title]
        entry["manifest"] = fm
    reg["entries"] = [e for e in reg["entries"] if e.get("id") != skill_id]
    reg["entries"].append(entry)
    _save_registry(target, reg)
    return {
        "schema": "body-skill-add/v1", "ok": True, "id": skill_id,
        "kind": fmt, "indexed": len(index_entries),
        "risk": _risk_counts(index_entries),
        "source_hash": source_hash, "title": title,
    }


def _manifest_text(text):
    fm = _frontmatter(text)
    required = ("name", "description", "trigger", "preconditions", "steps",
                "evidence", "expand", "stop", "verify")
    missing = [k for k in required if not str(fm.get(k) or "").strip()]
    if missing:
        raise ValueError("SKILL_INVALID_MANIFEST: 缺字段 %s" % ",".join(missing))
    return fm


def _risk_counts(entries):
    out = {RISK_RED: 0, RISK_GREEN: 0, RISK_UNSPECIFIED: 0}
    for e in entries:
        out[e.get("risk") or RISK_UNSPECIFIED] = out.get(e.get("risk") or RISK_UNSPECIFIED, 0) + 1
    return out


def list_entries(target, scope="all", role="", fmt=""):
    role = str(role or "").strip().lower()
    rows = []
    if scope in ("all", "builtin"):
        for pkg in skill_registry.list_packages():
            rows.append({
                "id": "builtin/%s" % pkg.get("name"),
                "name": pkg.get("name"),
                "kind": "package",
                "trust": "builtin",
                "scope": "builtin",
                "roles": ["leader", "planner", "worker", "verifier"],
                "status": "active" if pkg.get("valid") is not False else "invalid",
                "title": pkg.get("name"),
                "summary": pkg.get("description") or "",
                "source": pkg.get("path") or "",
                "source_hash": "",
                "index_path": "",
            })
    if scope in ("all", "cards"):
        for card in builtin_cards():
            rows.append({
                "id": card["id"], "name": card["id"].split("/", 1)[-1],
                "kind": "card", "trust": "builtin", "scope": "builtin",
                "roles": card.get("roles") or [],
                "status": "active", "title": card["title"],
                "summary": card["summary"][:300], "source": card["path"],
                "source_hash": "", "index_path": "",
            })
    if scope in ("all", "target"):
        for e in _load_registry(target).get("entries") or []:
            row = dict(e)
            row["scope"] = "target"
            rows.append(row)
    if role and role != "leader":
        rows = [r for r in rows if role in (r.get("roles") or [])]
    if fmt:
        rows = [r for r in rows if r.get("kind") == fmt]
    return rows


def _score_text(text, entry):
    text_l = str(text or "").lower()
    title = str(entry.get("title") or entry.get("name") or "").lower()
    summary = str(entry.get("summary") or "").lower()
    triggers = [str(t) for t in (entry.get("triggers") or []) if str(t).strip()]
    score = 0
    matched = []
    # v8.3.3 R3（KB-4）：test_class 精确命中权重最高，不只靠词面子串。
    for tc in (entry.get("test_classes") or []):
        if str(tc).lower() in text_l:
            score += 6
            matched.append(str(tc))
    for t in triggers:
        tl = t.lower()
        if tl and (tl in text_l or (len(tl) >= 2 and text_l in tl)):
            score += 2
            matched.append(t)
    for token in re.findall(r"[a-zA-Z0-9_\-]{2,}", text_l):
        if token in title or token in summary:
            score += 1
            matched.append(token)
    # 中文/混合场景按空白和标点切词；避免 "MySQL 联合查询" 只命中 MySQL。
    for token in re.split(r"[\s,，;；、/|]+", text_l):
        if len(token) < 2:
            continue
        if token in title or token in summary or any(token in str(t).lower() for t in triggers):
            score += 2
            matched.append(token)
    for key, aliases in ALIASES.items():
        if key in title.replace("/", "_").replace(" ", "_") or key in summary:
            for a in aliases:
                if a.lower() in text_l:
                    score += 2
                    matched.append(a)
    return score, list(dict.fromkeys(matched))


def _entry_triggers(entry, index_row=None):
    if index_row:
        return index_row.get("triggers") or [index_row.get("title") or ""]
    if entry.get("kind") == "package":
        # builtin package: manifest.trigger might be list or str
        manifest = entry.get("manifest") or {}
        trig = manifest.get("trigger") or []
        if isinstance(trig, str):
            trig = [x.strip() for x in re.split(r"[,;；，]", trig) if x.strip()]
        return list(trig) + [entry.get("name") or ""]
    return [entry.get("title") or entry.get("name") or ""]


def _source_bias(scenario, item):
    text = str(scenario or "").lower()
    sid = str(item.get("parent_id") or item.get("id") or "").lower()
    for name in ("pengstrike", "payloader"):
        if name in text and name in sid:
            return 4
    return 0


def route(target, scenario, role="planner", top=3):
    """返回 top 1-N；未命中时只返回 matched=false，不默认任何包（决策 3 待定）。"""
    scenario = str(scenario or "").strip()
    role = str(role or "").strip().lower()
    top = max(1, min(5, int(top or 3)))
    candidates = []
    # builtin packages
    for pkg in skill_registry.list_packages():
        if pkg.get("valid") is False:
            continue
        manifest = pkg.get("manifest") or {}
        trig = manifest.get("trigger") or []
        if isinstance(trig, str):
            trig = [x.strip() for x in re.split(r"[,;；，]", trig) if x.strip()]
        entry = {
            "id": "builtin/%s" % pkg["name"], "name": pkg["name"], "kind": "package",
            "title": pkg["name"], "summary": pkg.get("description") or "",
            "triggers": list(trig) + [pkg["name"]],
            "risk": RISK_GREEN, "roles": ["leader", "planner", "worker", "verifier"],
            "source": pkg.get("path") or "", "index_path": "",
        }
        s, matched = _score_text(scenario, entry)
        if s >= MIN_ROUTE_SCORE:
            candidates.append((s, entry, matched))
    # builtin knowledge cards
    for card in builtin_cards():
        if role == "leader":
            if not any(r in (card.get("roles") or []) for r in ("leader", "planner", "worker")):
                continue
        elif role and role not in (card.get("roles") or []):
            continue
        entry = dict(card)
        s, matched = _score_text(scenario, entry)
        if s >= MIN_ROUTE_SCORE:
            candidates.append((s, entry, matched))
    # target registry
    for e in _load_registry(target).get("entries") or []:
        if e.get("status") != "active":
            continue
        if role == "leader":
            if not any(r in (e.get("roles") or []) for r in ("leader", "planner", "worker")):
                continue
        elif role and role not in (e.get("roles") or []):
            continue
        if e.get("kind") == "reference":
            for row in _load_index(target, e):
                item = dict(row)
                item["id"] = "%s/%s" % (e["id"], row.get("pack_id"))
                item["parent_id"] = e["id"]
                item["trust"] = e.get("trust") or "user"
                item["kind"] = "reference-entry"
                s, matched = _score_text(scenario, item)
                if s >= MIN_ROUTE_SCORE:
                    s += _source_bias(scenario, item)
                    candidates.append((s, item, matched))
        else:
            item = dict(e)
            item["id"] = e["id"]
            item["title"] = e.get("title") or e.get("name")
            item["triggers"] = e.get("triggers") or [item["title"]]
            s, matched = _score_text(scenario, item)
            if s >= MIN_ROUTE_SCORE:
                s += _source_bias(scenario, item)
                candidates.append((s, item, matched))
    # v8.3.3 R3（KB-4）：不再把红卡排到最后——红卡带 requires 条件，越相关越
    # 要尽早让角色看到条件（而不是永远看不到）。
    risk_order = {RISK_RED: 0, "mixed": 1, RISK_UNSPECIFIED: 2, RISK_GREEN: 3}
    candidates.sort(key=lambda x: (-x[0], risk_order.get(x[1].get("risk"), 2),
                                  str(x[1].get("id"))))
    # dedupe by id
    seen, picked = set(), []
    for s, item, matched in candidates:
        if item.get("id") in seen:
            continue
        seen.add(item.get("id"))
        picked.append((s, item, matched))
    items = []
    max_score = picked[0][0] if picked else 0
    for s, item, matched in picked[:top]:
        items.append({
            "id": item.get("id"),
            "title": item.get("title") or item.get("name"),
            "kind": item.get("kind"),
            "score": round(s / max_score, 3) if max_score else 0.0,
            "why": "命中: " + "、".join(matched[:5]) if matched else "场景相关",
            "risk": item.get("risk") or RISK_UNSPECIFIED,
            "allowed_actions": item.get("allowed_actions") or "",
            "requires": list(item.get("requires") or []),
            "test_classes": list(item.get("test_classes") or []),
            "digest": item.get("digest") or str(item.get("summary") or "")[:700],
            "roles": item.get("roles") or [],
            "missing_preconditions": [],
            "conflicts": [],
            "recommended_level": "card",
            "source_ref": item.get("path") or item.get("source") or "",
        })
    # conflict: same title from different sources
    titles = {}
    for it in items:
        titles.setdefault(it["title"], []).append(it["id"])
    for it in items:
        if len(titles.get(it["title"]) or []) > 1:
            it["conflicts"] = [x for x in titles[it["title"]] if x != it["id"]]
    return {
        "schema": "body-skill-route/v1", "scenario": scenario,
        "role": role, "matched": bool(items),
        "items": items, "count": len(items),
        "fallback": "pending",
        "note": "决策 3 未定：未命中时仅返回 matched=false，不默认任何包",
    }


def _read_lines(path, start=0, end=0, max_lines=DEFAULT_MAX_LINES):
    p = Path(path)
    if not p.exists():
        raise ValueError("SKILL_SOURCE_NOT_FOUND: %s" % p)
    lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
    s = max(0, int(start or 0) - 1) if start else 0
    e = int(end or 0) if end else len(lines)
    chunk = lines[s:e]
    truncated = len(chunk) > max_lines
    return "\n".join(chunk[:max_lines]), truncated, len(lines)


def _section_bounds(path, heading):
    p = Path(path)
    if not p.exists():
        raise ValueError("SKILL_SOURCE_NOT_FOUND: %s" % p)
    lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
    h = str(heading or "").strip().lower()
    if not h:
        return 0, 0
    start = None
    for i, line in enumerate(lines):
        if line.strip().lower().startswith("#") and h in line.lower():
            start = i
            break
    if start is None:
        return 0, 0
    end = len(lines)
    for j in range(start + 1, len(lines)):
        if re.match(r"^#{1,3}\s+", lines[j]):
            end = j
            break
    return start + 1, end


def _package_card(pkg):
    m = pkg.get("manifest") or {}
    def _v(k):
        x = m.get(k)
        return "、".join(x) if isinstance(x, list) else str(x or "")
    return "\n".join([
        "# %s" % pkg.get("name"),
        "",
        "## 什么时候用", _v("trigger") or _v("description"),
        "", "## 怎么证", _v("steps"),
        "", "## 要什么证据", _v("evidence"),
        "", "## 什么算证伪", "包内步骤走完仍无可复算证据 → open_proof_gap；不把‘没成功’写成 ruled_out。",
        "", "## 什么时候停", _v("stop"),
        "", "## 参考", pkg.get("path") or "",
    ])


def builtin_cards():
    """knowledge/cards/*.md 作为内置知识卡；只读，不执行。

    v8.3.3 R3（KB-2/KB-3/GT-7）：frontmatter 必带 test_classes / requires；
    requires 是 judge_only 的条件化替代（write_auth / verifier / two_accounts）。
    """
    root = ROOT / "knowledge" / "cards"
    out = []
    if not root.exists():
        return out
    for path in sorted(root.glob("*.md")):
        if path.name.lower() in ("readme.md", "index.md"):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        ok, _ = _card_status(text)
        if not ok:
            continue
        fm = _frontmatter(text)
        title = _card_title(text, path.stem)
        slug = fm.get("id") or path.stem
        tc_raw = fm.get("test_classes")
        if tc_raw is None:
            tc_raw = fm.get("test_class") or ("" if slug == "counterevidence" else slug)
        tcs = [x.strip() for x in re.split(r"[,;；，]", str(tc_raw).strip().strip("[]"))
               if x.strip()]
        requires = _fm_list(fm.get("requires"))
        manual_only = str(fm.get("manual_only") or "").strip().lower() in (
            "1", "true", "yes", "on")
        out.append({
            "id": "builtin-card/%s" % slug,
            "kind": "card",
            "title": title,
            "path": str(path),
            "risk": fm.get("risk") or RISK_GREEN,
            "allowed_actions": ("conditional" if requires
                                else (fm.get("allowed_actions") or "")),
            "requires": requires,
            "manual_only": manual_only,
            "test_classes": tcs,
            "roles": _roles(fm.get("roles") or "leader,planner,worker"),
            "triggers": list(dict.fromkeys(_card_triggers(text, title) + [title, path.stem])),
            "summary": text[:800],
            "digest": _card_body_digest(path, limit=700),
        })
    return out


def capability_matrix():
    """v8.3.3 R3（KB-2/KB-6）：test_class × (oracle/catalog/card/manual-only)。

    三套 id（knowledge 卡 / catalog 条目 / oracle 注册）统一按 test_class 对齐。
    有 oracle 且有 catalog 的类 = mode: oracle；只有卡、无 oracle = manual-only。
    """
    cards = {c["test_classes"][0]: c
             for c in builtin_cards() if c.get("test_classes")}
    catalog_rows = []
    try:
        import oracles.registry as oracle_registry
        catalog_rows = oracle_registry.load_catalog().get("tests") or []
        oracle_classes = set(oracle_registry.classes())
    except Exception:
        oracle_classes = set()
    classes = sorted(set(cards) | oracle_classes |
                     {str(t.get("test_class")) for t in catalog_rows})
    rows = []
    for cls in classes:
        card = cards.get(cls)
        entries = [t for t in catalog_rows if t.get("test_class") == cls]
        has_oracle = cls in oracle_classes
        mode = "oracle" if has_oracle else "manual-only"
        reqs = list((card or {}).get("requires") or [])
        rows.append({
            "test_class": cls,
            "mode": mode,
            "oracle": has_oracle,
            "manual_only": bool((card or {}).get("manual_only")) or not has_oracle,
            "catalog_count": len(entries),
            "catalog_ids": [t.get("id") for t in entries],
            "card": (card or {}).get("id") or "",
            "card_path": (card or {}).get("path") or "",
            "card_test_classes": (card or {}).get("test_classes") or [],
            "catalog_cards": sorted({str(t.get("card") or "") for t in entries}),
            "requires": reqs,
            "judge_only_condition": reqs,
        })
    return {
        "schema": "capability-matrix/v1",
        "classes": rows,
        "counts": {
            "total": len(rows),
            "oracle": sum(1 for r in rows if r["mode"] == "oracle"),
            "manual_only": sum(1 for r in rows if r["mode"] == "manual-only"),
        },
        "oracle_classes": sorted(r["test_class"] for r in rows if r["mode"] == "oracle"),
        "manual_only_classes": sorted(r["test_class"] for r in rows
                                      if r["mode"] == "manual-only"),
        "note": "manual-only 类没有 oracle：只出判据卡，证据需 Verifier/人工独立复核；"
                "requires 是 judge_only 的条件化前置（write_auth/verifier/two_accounts）",
    }


def requirements_for(test_class):
    """按 test_class 查 requires；未知类返回空列表（老目标兼容）。"""
    tc = str(test_class or "").strip().lower()
    if not tc:
        return []
    for card in builtin_cards():
        tcs = [str(x).lower() for x in (card.get("test_classes") or [])]
        if tc in tcs:
            return list(card.get("requires") or [])
    return []


def check_requirements(target, test_class, method="GET", url="", role="",
                       two_accounts=None, baseline=False):
    """v8.3.3 R3（GT-7）：judge_only 条件化后的运行期执行闸。

    requires 里任一条不满足 → 拒绝并给 fix：
      write_auth   : 写方法需要 constraints 的 write_auth 授权（GET/HEAD 豁免）；
      verifier     : 需要 Verifier 角色执行/复核（role 含 verifier）；
      two_accounts : 需要双账号材料（target/idor-roles.json 或显式 two_accounts）；
                     P1-5：GET/HEAD 只读基线（--baseline）不要求双账号，避免把
                     “先用单账号/匿名做只读对照”也硬拦死；确认型 IDOR 验证仍需双账号。
    """
    reqs = requirements_for(test_class)
    if not reqs:
        return {"ok": True, "test_class": test_class, "requires": [], "missing": []}
    method = str(method or "GET").upper()
    missing = []
    if "write_auth" in reqs and method in ("POST", "PUT", "PATCH", "DELETE"):
        ok = False
        try:
            import constraints as _constraints
            ok = bool(_constraints.write_authorized(target, url, method))
        except Exception:
            ok = False
        if not ok:
            missing.append("write_auth")
    if "verifier" in reqs and "verifier" not in str(role or "").lower():
        missing.append("verifier")
    try:
        if not isinstance(target, (str, Path)):
            target = getattr(target, "root", target)
        troot = Path(target)
    except Exception:
        troot = Path(str(target))
    if "two_accounts" in reqs:
        baseline_exempt = bool(baseline and method in ("GET", "HEAD"))
        ok = bool(baseline_exempt or two_accounts)
        if not ok:
            p = troot / "idor-roles.json"
            if p.exists():
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    ok = bool(data) and (isinstance(data, dict) and len(data) >= 2
                                         or isinstance(data, list) and len(data) >= 2)
                except Exception:
                    ok = False
        if not ok:
            missing.append("two_accounts")
    fixes = []
    if "write_auth" in missing:
        fixes.append("由人给该请求加写授权：body.py --target %s constraint add --side allow "
                     "--kind http --value '%s %s' --write-auth"
                     % (target, method, url))
    if "verifier" in missing:
        fixes.append("改用 Verifier 角色执行（probe.py --role Verifier ...）或先由 Verifier 复核")
    if "two_accounts" in missing:
        fixes.append("准备双账号材料写 %s/idor-roles.json（两个可区分账号/对象）；"
                     "若只是 GET/HEAD 只读基线，可加 --baseline 暂免 two_accounts"
                     % troot)
    return {"ok": not missing, "test_class": test_class, "requires": reqs,
            "missing": missing, "fix": "；".join(fixes),
            "baseline": bool(baseline)}


def resolve(target, skill_id):
    sid = str(skill_id or "").strip()
    if not sid:
        raise ValueError("SKILL_ID_REQUIRED")
    if sid.startswith("builtin-card/"):
        for card in builtin_cards():
            if card["id"] == sid:
                return {"kind": "builtin-card", "id": sid, "card": card,
                        "title": card["title"], "risk": card["risk"],
                        "allowed_actions": card.get("allowed_actions") or "",
                        "requires": card.get("requires") or [],
                        "test_classes": card.get("test_classes") or []}
        raise ValueError("SKILL_NOT_FOUND: %s" % sid)
    if sid.startswith("builtin/"):
        name = sid.split("/", 1)[1]
        for pkg in skill_registry.list_packages():
            if pkg.get("name") == name:
                return {"kind": "package", "id": sid, "package": pkg,
                        "title": name, "risk": RISK_GREEN}
        raise ValueError("SKILL_NOT_FOUND: %s" % sid)
    reg = _load_registry(target)
    for e in reg.get("entries") or []:
        if e.get("id") == sid:
            return {"kind": e.get("kind"), "id": sid, "entry": e,
                    "title": e.get("title") or e.get("name"),
                    "risk": RISK_UNSPECIFIED}
        if sid.startswith(e.get("id", "") + "/"):
            pack_id = sid[len(e.get("id", "")) + 1:]
            for row in _load_index(target, e):
                if row.get("pack_id") == pack_id or row.get("pack_id") == "%s.md" % pack_id:
                    return {"kind": "reference-entry", "id": sid, "entry": e,
                            "index_row": row, "title": row.get("title"),
                            "risk": row.get("risk") or RISK_UNSPECIFIED,
                            "allowed_actions": row.get("allowed_actions") or ""}
            raise ValueError("SKILL_NOT_FOUND: %s" % sid)
    raise ValueError("SKILL_NOT_FOUND: %s" % sid)


def _companion_card(skill_id, title=""):
    stem = str(skill_id or "").split("/")[-1].replace(".md", "").lower()
    title_l = str(title or "").strip().lower()
    aliases = {
        "sql_injection": "sqli", "authentication_jwt": "jwt",
        "path_traversal_lfi_rfi": "traversal", "insecure_file_uploads": "file-upload",
        "request_smuggling": "request-smuggling", "business_logic": "business-logic",
    }
    want = aliases.get(stem)
    for card in builtin_cards():
        cid = card["id"].split("/", 1)[-1].lower()
        if cid == stem or (want and cid == want) or (
                title_l and card["title"].strip().lower() == title_l):
            return card
    return None


def show(target, skill_id, level="card", max_lines=DEFAULT_MAX_LINES, heading=""):
    level = str(level or "card").lower()
    max_lines = max(1, min(MAX_SECTION_LINES, int(max_lines or DEFAULT_MAX_LINES)))
    info = resolve(target, skill_id)
    if info["kind"] == "builtin-card":
        card = info["card"]
        path = Path(card["path"])
        content = path.read_text(encoding="utf-8", errors="ignore")
        return {"schema": "body-skill-show/v1", "id": skill_id, "level": level,
                "title": info["title"], "risk": info["risk"],
                "allowed_actions": info.get("allowed_actions") or "",
                "requires": info.get("requires") or [],
                "test_classes": info.get("test_classes") or [],
                "content": content, "truncated": False, "total_lines": len(content.splitlines()),
                "source_ref": str(path)}
    if info["kind"] == "package" and "package" in info:
        pkg = info["package"]
        path = Path(pkg["abs_path"])
        if level == "card":
            return {"schema": "body-skill-show/v1", "id": skill_id, "level": "card",
                    "title": info["title"], "risk": info["risk"],
                    "allowed_actions": info.get("allowed_actions") or "",
                    "content": _package_card(pkg), "truncated": False,
                    "source_ref": pkg.get("path") or ""}
        if level == "full":
            content, trunc, total = _read_lines(path, 0, 0, max_lines=min(max_lines, 400))
            return {"schema": "body-skill-show/v1", "id": skill_id, "level": "full",
                    "title": info["title"], "risk": info["risk"],
                    "allowed_actions": info.get("allowed_actions") or "",
                    "content": content, "truncated": trunc, "total_lines": total,
                    "source_ref": pkg.get("path") or ""}
        start, end = _section_bounds(path, heading)
        content, trunc, total = _read_lines(path, start, end, max_lines=max_lines)
        return {"schema": "body-skill-show/v1", "id": skill_id, "level": "section",
                "title": info["title"], "risk": info["risk"],
                "allowed_actions": info.get("allowed_actions") or "",
                "content": content, "truncated": trunc, "total_lines": total,
                "source_ref": pkg.get("path") or "", "heading": heading}

    if info["kind"] in ("card", "package"):
        e = info["entry"]
        path = Path(e.get("source") or "")
        if not path.exists():
            raise ValueError("SKILL_SOURCE_NOT_FOUND: %s" % path)
        if level == "card":
            return {"schema": "body-skill-show/v1", "id": skill_id, "level": "card",
                    "title": info["title"], "risk": info["risk"],
                    "allowed_actions": info.get("allowed_actions") or "",
                    "content": path.read_text(encoding="utf-8", errors="ignore"),
                    "truncated": False, "source_ref": str(path)}
        if level == "full":
            content, trunc, total = _read_lines(path, 0, 0, max_lines=max_lines)
            return {"schema": "body-skill-show/v1", "id": skill_id, "level": "full",
                    "title": info["title"], "risk": info["risk"],
                    "allowed_actions": info.get("allowed_actions") or "",
                    "content": content, "truncated": trunc, "total_lines": total,
                    "source_ref": str(path)}
        start, end = _section_bounds(path, heading)
        content, trunc, total = _read_lines(path, start, end, max_lines=max_lines)
        return {"schema": "body-skill-show/v1", "id": skill_id, "level": "section",
                "title": info["title"], "risk": info["risk"],
                "allowed_actions": info.get("allowed_actions") or "",
                "content": content, "truncated": trunc, "total_lines": total,
                "source_ref": str(path), "heading": heading}

    # 顶层 reference（如 user/pengstrike）只有 entry，没有 index_row。
    # section 读该 reference 的 SKILL.md；没有 heading 时读开头，仍受 max_lines 限制。
    if info["kind"] == "reference":
        e = info["entry"]
        path = Path(e.get("source") or "")
        if not path.exists():
            raise ValueError("SKILL_SOURCE_NOT_FOUND: %s" % path)
        if level == "full":
            raise ValueError("SKILL_FULL_FORBIDDEN: reference 只允许 card/section，不允许 full")
        if level == "card":
            content, trunc, total = _read_lines(path, 0, 0, max_lines=max_lines)
            return {"schema": "body-skill-show/v1", "id": skill_id, "level": "card",
                    "title": info["title"], "risk": info["risk"],
                    "allowed_actions": info.get("allowed_actions") or "",
                    "content": content, "truncated": trunc, "total_lines": total,
                    "source_ref": e.get("source") or ""}
        start, end = _section_bounds(path, heading)
        content, trunc, total = _read_lines(path, start, end, max_lines=max_lines)
        return {"schema": "body-skill-show/v1", "id": skill_id, "level": "section",
                "title": info["title"], "risk": info["risk"],
                "allowed_actions": info.get("allowed_actions") or "",
                "content": content, "truncated": trunc, "total_lines": total,
                "source_ref": e.get("source") or "", "heading": heading}

    # reference-entry
    e = info["entry"]
    row = info["index_row"]
    if level == "card":
        companion = _companion_card(skill_id, row.get("title") or "")
        if companion:
            return {"schema": "body-skill-show/v1", "id": skill_id, "level": "card",
                    "title": info["title"], "risk": info["risk"],
                    "allowed_actions": info.get("allowed_actions") or "",
                    "content": Path(companion["path"]).read_text(encoding="utf-8", errors="ignore"),
                    "truncated": False, "source_ref": row.get("path") or "",
                    "card_ref": companion["id"]}
        content = "\n".join([
            "# %s" % (row.get("title") or skill_id),
            "",
            "## 什么时候用", row.get("summary") or row.get("title") or "",
            "", "## 怎么证", "先读原文该节，按包内步骤做最小验证；方法按任务授权与 constraints 选择，不要只打读方法，遇 WAF 换不同方法继续验证。",
            "", "## 要什么证据", "本次真实请求/响应或命令输出；版本/指纹不算。",
            "", "## 什么算证伪", "按原文的排除条件；无法排除则 open_proof_gap。",
            "", "## 什么时候停", "按任务目标验收与影响面证明收口；首次命中后可继续扩大影响链/写面/批量/横向验证（授权内），不被单一证据截停；WAF 多法变体继续。",
            "", "## 参考", "%s 行 %s-%s" % (row.get("path") or "", row.get("line_start") or 0,
                                            row.get("line_end") or "?"),
        ])
        return {"schema": "body-skill-show/v1", "id": skill_id, "level": "card",
                "title": info["title"], "risk": info["risk"],
                "allowed_actions": info.get("allowed_actions") or "",
                "content": content, "truncated": False, "source_ref": row.get("path") or ""}
    if level == "full":
        raise ValueError("SKILL_FULL_FORBIDDEN: reference 只允许 card/section，不允许 full")
    start = row.get("line_start") or 0
    end = row.get("line_end") or 0
    if heading:
        start, end = _section_bounds(row.get("path") or "", heading)
    content, trunc, total = _read_lines(row.get("path") or "", start, end, max_lines=max_lines)
    return {"schema": "body-skill-show/v1", "id": skill_id, "level": "section",
            "title": info["title"], "risk": info["risk"],
            "allowed_actions": info.get("allowed_actions") or "",
            "content": content, "truncated": trunc, "total_lines": total,
            "source_ref": row.get("path") or "", "heading": heading}


def log_usage(target, intent="", skill_id="", version="", level="card", agent=""):
    row = {"ts": _now(), "intent": intent, "skill_id": skill_id,
           "version": version, "level": level, "agent": agent}
    p = usage_path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        with ledger._FileLock(f):
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return {"schema": "body-skill-log/v1", "ok": True, "row": row}


def disable(target, skill_id):
    reg = _load_registry(target)
    found = False
    for e in reg.get("entries") or []:
        if e.get("id") == skill_id:
            e["status"] = "disabled"
            found = True
    if not found:
        raise ValueError("SKILL_NOT_FOUND: %s" % skill_id)
    _save_registry(target, reg)
    return {"schema": "body-skill-disable/v1", "ok": True, "id": skill_id,
            "status": "disabled"}


def brief_skills(target, scenario="", role="planner", top=3):
    if not scenario:
        return {"schema": "body-skill-brief/v1", "items": [], "matched": False,
                "fallback": "pending"}
    return route(target, scenario, role=role, top=top)


def summary(target):
    reg = _load_registry(target)
    pkgs = skill_registry.list_packages()
    cards = builtin_cards()
    target_rows = reg.get("entries") or []
    return {"schema": "skill-registry-summary/v1",
            "target": str(_target(target)),
            "entries": len(target_rows),
            "builtin": len(pkgs),
            "cards": len(cards),
            "target_entries": len(target_rows),
            "active": (sum(1 for p in pkgs if p.get("valid") is not False)
                       + len(cards)
                       + sum(1 for e in target_rows if e.get("status") == "active"))}
