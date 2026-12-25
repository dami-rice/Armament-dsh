#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mission.py —— v7.4.5 任务启动层 + 角色门禁入口。

一个任务一个 target 目录；MISSION.md 是用户原文，mission.json 是确认后的
机器可读任务单。运行时事实仍只写 state.db / graph.jsonl，避免双写。

用法：
  python3 mission.py init --target T --file MISSION.md [--confirm]
  python3 mission.py show --target T
  python3 mission.py check --target T [--runtime]
  python3 mission.py spawn-plan --target T [--ttl 600]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from runtime_env import PYTHON, ROOT

sys.path.insert(0, str(ROOT))

import target_paths  # noqa: E402
import legacy_gate  # noqa: E402
import roles_runtime  # noqa: E402

SCHEMA = "mission/v1"
DEFAULT_REQUIRED = ["Planner", "Worker", "Verifier"]
MISSION_ROLES = {
    "leader": "Leader",
    "subagents": ["Planner", "Worker", "Verifier"],
    "body": "Body",
}

_SECTION_RE = re.compile(r"^#{2,3}\s+(.+?)\s*$")
_BULLET_RE = re.compile(r"^(\s*)[-*]\s+(.+?)\s*$")
_KV_RE = re.compile(r"^([^：:]{1,24})[：:]\s*(.*)$")
_GOAL_RE = re.compile(r"^目标(?:\s*[0-9一二三四五六七八九十]+)?\s*[：:]\s*(.+)$")

_DESC_KEYS = {
    "scope": ("资产范围", "范围", "目标范围", "scope", "assets", "asset"),
    "forbidden": ("禁止行为", "禁止", "红线", "forbidden", "prohibited", "deny"),
    "cautions": ("注意事项", "注意", "cautions", "caution", "notes", "note"),
    "budget": ("预算", "时间窗", "时间窗口", "限制", "budget", "timebox"),
}

_OBJ_KEYS = {
    "success": ("成功判据", "验收标准", "成功标准", "success", "acceptance"),
    "evidence": ("证据要求", "证据", "evidence", "proof"),
    "stop": ("停止条件", "停止", "边界", "stop", "stop_condition"),
    "notes": ("备注", "说明", "notes", "note"),
}

# v7.7.0 B2：目标必须落成 vulnclass + condition 两段。
# 顺序有讲究：file-upload 必须排在 rce 前面，否则
# 「文件上传（需实现覆盖或 RCE）」会被误判成 rce。
VULN_KEYWORDS = (
    ("sql-injection", ("sql注入", "sql 注入", "sql injection")),
    ("xss", ("xss", "跨站脚本", "跨站")),
    ("ssrf", ("ssrf", "服务端请求伪造")),
    ("file-upload", ("文件上传", "上传漏洞")),
    ("file-read", ("任意文件读取", "文件读取")),
    ("file-download", ("任意文件下载", "文件下载")),
    ("info-disclosure", ("敏感信息泄露", "信息泄露")),
    ("unauth-access", ("未授权访问", "未授权")),
    ("weak-credential", ("弱口令", "弱密码", "默认口令")),
    ("logic-flaw", ("逻辑缺陷", "逻辑漏洞", "越权", "账户接管", "任意账户")),
    ("rce", ("rce", "远程命令执行", "代码执行", "命令执行")),
)

VULN_CLASSES = tuple(c for c, _ in VULN_KEYWORDS)

# 目标必须是终态：命中这些动作词说明写的是步骤，不是结果。
STEP_WORDS = ("爬取", "爬虫", "枚举", "扫描", "收集", "遍历", "探测", "搜集", "梳理")

_COND_RE = re.compile(r"^(.*?)[（(]\s*(.+?)\s*[）)]\s*$")


def split_condition(text):
    """把「主体（条件）」拆成 (主体, 条件)；没有括号时条件为空。"""
    raw = str(text or "").strip()
    m = _COND_RE.match(raw)
    if m and m.group(1).strip():
        return m.group(1).strip(), m.group(2).strip()
    return raw, ""


def guess_vulnclass(text):
    """按关键词猜漏洞类；猜不出返回空串，绝不硬塞。"""
    low = str(text or "").lower()
    for cls, words in VULN_KEYWORDS:
        for w in words:
            if w in low:
                return cls
    return ""


def is_step_like(text):
    """目标是动作就返回命中的词，否则空串。"""
    raw = str(text or "")
    for w in STEP_WORDS:
        if w in raw:
            return w
    return ""


def _norm_heading(text):
    return re.sub(r"[\s:：]+", "", str(text or "")).strip().lower()


def _short(value, limit=300):
    text = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    return text[:limit] + ("…" if len(text) > limit else "")


def _sha256(text):
    return hashlib.sha256(str(text or "").encode("utf-8")).hexdigest()


def _sections(text):
    """按二级/三级标题切块；同名标题合并；忽略围栏代码块里的标题。"""
    out = {}
    current = ""
    in_fence = False
    for line in str(text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = _SECTION_RE.match(stripped)
        if m:
            current = _norm_heading(m.group(1))
            out.setdefault(current, [])
            continue
        if current:
            out[current].append(line)
    return out


def _pick_section(sections, names):
    for name in names:
        key = _norm_heading(name)
        if key in sections:
            return sections[key]
    return []


def _parse_bullets(lines):
    """返回 [(indent, text)]；保留缩进用于判断目标子项。"""
    out = []
    for line in lines or []:
        m = _BULLET_RE.match(str(line))
        if m:
            out.append((len(m.group(1).replace("\t", "  ")), m.group(2).strip()))
        elif out and str(line).strip() and str(line).startswith((" ", "\t")):
            # 续行并入上一条，避免多行说明被丢掉。
            indent, prev = out[-1]
            out[-1] = (indent, (prev + " " + str(line).strip()).strip())
    return out


def _append(mapping, key, value):
    value = str(value or "").strip()
    if value:
        mapping.setdefault(key, []).append(value)


def _key_for(raw, table):
    text = str(raw or "").strip().lower()
    parts = [x.strip() for x in re.split(r"[/|、，,;；]", text) if x.strip()]
    for key, names in table.items():
        for name in names:
            n = str(name).lower()
            if text == n or n in parts:
                return key
    return ""


def _parse_description(lines):
    desc = {"scope": [], "forbidden": [], "cautions": [], "budget": [], "other": []}
    for _, text in _parse_bullets(lines):
        m = _KV_RE.match(text)
        if m:
            key = _key_for(m.group(1), _DESC_KEYS)
            if key:
                _append(desc, key, m.group(2))
                continue
        # 没有 key 的条目归 other，不硬塞进范围。
        _append(desc, "other", text)
    return desc


def _parse_objectives(lines):
    objectives = []
    current = None
    for indent, text in _parse_bullets(lines):
        m = _GOAL_RE.match(text)
        if m and indent <= 2:
            current = {
                "id": "G-M%d" % (len(objectives) + 1),
                "text": m.group(1).strip(),
                "success": [], "evidence": [], "stop": [], "notes": [],
            }
            objectives.append(current)
            continue
        if current is None:
            km0 = _KV_RE.match(text)
            if km0 and _key_for(km0.group(1), _OBJ_KEYS):
                continue
            if indent <= 2 and not text.startswith("目标"):
                current = {
                    "id": "G-M%d" % (len(objectives) + 1),
                    "text": text,
                    "success": [], "evidence": [], "stop": [], "notes": [],
                }
                objectives.append(current)
            continue
        km = _KV_RE.match(text)
        if km:
            key = _key_for(km.group(1), _OBJ_KEYS)
            if key:
                _append(current, key, km.group(2))
                continue
        _append(current, "notes", text)
    # 字符串化，方便直接 goal add；空字段保留空串。
    # v7.7.0 B2：text 拆成「主体 + 条件」，并补 vulnclass。
    out = []
    for obj in objectives:
        body_text, cond = split_condition(obj["text"])
        out.append({
            "id": obj["id"],
            "text": body_text,
            "condition": cond or (obj["success"][0] if obj["success"] else ""),
            "vulnclass": guess_vulnclass(body_text or obj["text"]),
            "success": obj["success"][0] if obj["success"] else "",
            "evidence": obj["evidence"][0] if obj["evidence"] else "",
            "stop": obj["stop"][0] if obj["stop"] else "",
            "notes": " ".join(obj["notes"]),
        })
    return out


# v7.7.1 P1-3：自然语言 -> 结构化规则。
# 「不增删改」这类明确语义必须生成 method deny；塞成 keyword 等于没写——
# keyword 匹配的是 URL/body 文本，HTTP 动作的 method 是 DELETE，永远匹配不到。
WRITE_METHODS = ["POST", "PUT", "PATCH", "DELETE"]
# v7.7.2 P1-3：「允许无害化写测试」授权的写方法集合（DELETE 不在内，删除必须单独授权）
WRITE_AUTH_METHODS = ["POST", "PUT", "PATCH"]
ALLOW_KINDS_LOCAL = ("method", "host", "path", "filename")
HTTP_METHOD_WORDS = {"get", "head", "post", "put", "delete", "patch",
                     "options", "trace", "connect"}


def _push_rule(bucket, rule):
    for r in bucket:
        if r.get("kind") == rule.get("kind") and r.get("value") == rule.get("value"):
            return
    bucket.append(rule)


def _semantic_rule(text, allow_side=False):
    """把一句自然语言映射成结构化规则；映射不出来返回 None。

    v8.1.2 P0-6：allow 侧和 deny 侧的"写语义"方向相反。
    「只读」放在禁止行为里 = deny [POST,PUT,PATCH,DELETE]；
    但同一句放在"允许行为"里若也生成写方法列表，就变成"只准写"，
    GET 全被拦死（现场事故：允许行为写「只允许 GET/HEAD 只读探测」，
    init 后所有 GET 返回 CONSTRAINT_NOT_IN_ALLOW）。
    """
    t = str(text or "").strip()
    low = t.lower()
    # v8.0.6 修复：先处理最窄的「不删除」——它只禁 DELETE，不等于禁所有写方法。
    # 旧版把「不删除业务数据」并进 WRITE_METHODS，POST/PUT/PATCH 被一并封死，
    # 结果连登录、下单、上传这类无害化最小证明都发不出去。
    if re.search(r"(不删除|禁止删除|不得删除|不可删除)", t):
        if allow_side:
            return None          # "不删除"是限制，不是允许范围
        return {"kind": "method", "value": ["DELETE"],
                "why": "mission:" + t, "source": "mission"}
    if re.search(r"(不增删改|不修改|不改动|不写入|禁止写|只读)", t):
        if allow_side:
            # 允许侧唯一正确的映射：只读 = allow read_only（而不是 allow 写方法列表）
            if re.search(r"(只读|get|head)", low):
                return {"kind": "method", "value": "read_only",
                        "why": "mission:" + t, "source": "mission"}
            return None          # 其余否定语义不属于 allow 范围
        return {"kind": "method", "value": list(WRITE_METHODS),
                "why": "mission:" + t, "source": "mission"}
    # v8.1.3 P0-6r：显式路径排除。旧版只认「只允许 /api」，把
    # 「禁止访问 /vuln」降级成 keyword，URL 里根本匹配不到，等于没写。
    if not allow_side:
        pm = re.search(
            r"(?:禁止|不得|不允许|不要|勿|不访问|不碰|不测|不扫|不挖|排除)"
            r"[^，。;；\n]{0,12}?(/[\w\-./]{1,80})", t)
        if pm:
            path = pm.group(1).rstrip("*").rstrip("/") or "/"
            if path.strip("/").lower() not in HTTP_METHOD_WORDS:
                return {"kind": "path", "value": path,
                        "why": "mission:" + t, "source": "mission"}
    if re.search(r"(只允许|仅允许|只测|仅测|限定|范围)", t):
        pm = re.search(r"(/[\w\-./]{1,80})", t)
        # 「只允许 GET/HEAD」里的 /HEAD 不是路径，是 HTTP 方法，不能被当成 path 规则
        if pm and pm.group(1).strip("/").lower() not in HTTP_METHOD_WORDS:
            return {"kind": "path", "value": pm.group(1).rstrip("*").rstrip("/") or "/",
                    "why": "mission:" + t, "source": "mission"}
        if re.search(r"(get|head)", low):
            return {"kind": "method", "value": "read_only",
                    "why": "mission:" + t, "source": "mission"}
    if re.search(r"(不爆破|不猜解|暴力破解|字典|弱口令)", t):
        return {"kind": "keyword", "value": "brute",
                "why": "mission:" + t, "source": "mission"}
    if re.search(r"(不压测|不并发|拒绝服务|洪水)", t):
        return {"kind": "keyword", "value": "flood",
                "why": "mission:" + t, "source": "mission"}
    return None


def _is_write_authorization(text):
    """「允许无害化写测试」是授权语气，不是范围；不能变成 allow 规则。"""
    return bool(re.search(r"(无害化.{0,6}写|写测试|允许.{0,8}(增|改|删)|可回滚)", text))


def _parse_constraints(desc_lines):
    """v7.7.1：从任务描述里抽 allow / deny 条目，能结构化的就结构化。

    v7.7.0 的版本把「允许行为：」整行按标点切成短语，全部当 keyword 塞进 allow。
    结果是"动作必须同时包含『上传』『可回滚』"——永远不可能满足，所有请求被拦死。

    现在的规则：
      1. 写语义（不增删改/不修改/不改动/只读）-> deny method [POST,PUT,PATCH,DELETE]
         但「不删除」单独处理 -> deny method [DELETE]（v8.0.6 修复，避免误封 POST/PUT/PATCH）
      2. 只读语义（只允许 GET/HEAD）-> allow method read_only
      3. 路径范围（只测 /api/*）-> allow path /api
      4. 「允许无害化写测试」= 授权语气，不是范围 -> 不生成 allow，记 allowed_writes
      5. 其余散文只进 deny 的 keyword（keyword 在 deny 侧仍能扫 URL/body）
      6. 绝不把 keyword 放进 allow —— 那会把该端点的所有请求拦死
    """
    allow, deny, warnings = [], [], []
    allowed_writes = False
    for raw in desc_lines or []:
        line = str(raw).strip().lstrip("-*").strip()
        m = re.match(r"^(禁止行为|禁止|不允许|deny)\s*[:：]\s*(.+)$", line, re.I)
        if m:
            for part in re.split(r"[、,;；]", m.group(2)):
                v = part.strip().strip("。.")
                if not v:
                    continue
                rule = _semantic_rule(v)
                if rule:
                    _push_rule(deny, rule)
                else:
                    _push_rule(deny, {"kind": "keyword", "value": v,
                                      "why": "mission 描述解析", "source": "mission"})
                    warnings.append("散文约束未能结构化，已按 keyword 放在 deny：" + v)
            continue
        m = re.match(r"^(允许行为|允许|allow)\s*[:：]\s*(.+)$", line, re.I)
        if m:
            for part in re.split(r"[、,;；]", m.group(2)):
                v = part.strip().strip("。.")
                if not v:
                    continue
                if _is_write_authorization(v):
                    # v7.7.2 P1-3：以前只记一个布尔值，全仓零消费方 —— 等于写了句废话。
                    # 现在真的落一条 allow method 规则，并打 write_auth 标记：
                    #   · constraints.evaluate() 不收窄范围（否则"允许写"会变成"只准写"，
                    #     GET 全被拦死），但它会回答"这个写方法是否被 MISSION 授权"；
                    #   · probe 的 --allow-write 闸拿它做第二判据，不再要求人肉带旗标。
                    # DELETE 不在授权集合里：删除类必须单独、显式授权。
                    _push_rule(allow, {"kind": "method", "value": list(WRITE_AUTH_METHODS),
                                       "why": "mission:" + v, "source": "mission",
                                       "write_auth": True})
                    allowed_writes = True       # 只作审计字段，不再参与裁决
                    continue
                rule = _semantic_rule(v, allow_side=True)
                if rule and rule.get("kind") in ALLOW_KINDS_LOCAL:
                    _push_rule(allow, rule)
                elif rule:
                    warnings.append("allow 侧忽略非范围规则（allow 只表达范围）：" + v)
                else:
                    warnings.append("allow 侧无法结构化，已忽略（散文请写进禁止行为）：" + v)
    return {"allow": allow, "deny": deny, "warnings": warnings,
            "allowed_writes": allowed_writes}

def parse_markdown(text):
    sections = _sections(text)
    desc_lines = _pick_section(sections, ("任务描述", "描述", "task description"))
    goal_lines = _pick_section(sections, ("目标", "任务目标", "objectives", "goals"))
    return {
        "schema": SCHEMA,
        "description": _parse_description(desc_lines),
        "objectives": _parse_objectives(goal_lines),
        "constraints": _parse_constraints(desc_lines),
        "roles": dict(MISSION_ROLES),
    }


def _read_text(path):
    return Path(path).read_text(encoding="utf-8", errors="ignore")


def parse_draft(file_path):
    """v7.7.0 B2：只解析、不落盘，输出可编辑草稿供 Leader 展示给人确认。

    不写任何文件，也不改 mission.json；人改完再走 mission init --confirm。
    """
    source = Path(file_path)
    if not source.is_file():
        raise ValueError("MISSION 文件不存在: %s" % source)
    parsed = parse_markdown(_read_text(source))
    objectives = []
    warnings = []
    for i, obj in enumerate(parsed.get("objectives") or [], 1):
        text = str(obj.get("text") or "")
        step_hit = is_step_like(text)
        item = {
            "index": i,
            "text": text,
            "vulnclass": str(obj.get("vulnclass") or ""),
            "condition": str(obj.get("condition") or ""),
            "success": str(obj.get("success") or ""),
            "evidence": str(obj.get("evidence") or ""),
            "stop": str(obj.get("stop") or ""),
        }
        objectives.append(item)
        if not item["vulnclass"]:
            warnings.append({"code": "NO_VULNCLASS", "index": i,
                             "message": "目标没匹配到漏洞类，确认是否需要手工指定"})
        if not item["condition"]:
            warnings.append({"code": "NO_CONDITION", "index": i,
                             "message": "目标没有可判定条件，无法判断何时算完成"})
        if step_hit:
            warnings.append({"code": "GOAL_IS_STEP", "index": i,
                             "message": "目标像动作（命中「%s」），不是终态" % step_hit})
    if not objectives:
        warnings.append({"code": "GOAL_EMPTY", "index": 0,
                         "message": "没解析出任何目标；检查是否用了「- 目标 N：」格式"})
    return {
        "schema": "mission-draft/v1",
        "source": str(source),
        "count": len(objectives),
        "objectives": objectives,
        "constraints": parsed.get("constraints") or {"allow": [], "deny": []},
        "warnings": warnings,
        "next": "确认/修改后执行 mission init --file <同文件> --confirm",
    }


def _load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


def load(target):
    """读 mission.json；没有就返回 None。"""
    return _load_json(target_paths.mission_json_path(target))


def budget_limit(target):
    """v7.9.2 WP3：返回预算合同。

    优先 mission.json.budget.max_probes；没有写预算的旧任务回退 scope.max_probes，
    并显式标记 source=scope，供 audit/report 暴露“旧口径”。
    """
    data = load(target) or {}
    budget = data.get("budget") if isinstance(data.get("budget"), dict) else {}
    mission_max = int((budget or {}).get("max_probes") or 0)
    if mission_max > 0:
        return {"max": mission_max, "source": "mission",
                "source_text": (budget or {}).get("source_text") or ""}
    # v7.9.2 WP3：v7.9.0 及以前的 mission.json 没有 budget 字段，只有
    # description.budget 文本。旧任务不能因为字段缺失就回退到 scope 的大数字，
    # 否则“预算多口径”会原样保留。能从任务描述解析出预算，就仍以 mission 为准。
    desc_max, desc_text = parse_budget_limit(data.get("description") or {})
    if desc_max > 0:
        return {"max": desc_max, "source": "mission_description",
                "source_text": desc_text}
    try:
        scope = json.loads(target_paths.scope_path(target).read_text(encoding="utf-8"))
    except Exception:
        scope = {}
    scope_max = int((scope or {}).get("max_probes") or 0)
    return {"max": scope_max, "source": "scope" if scope_max else "none",
            "source_text": ""}


def set_budget(target, max_probes, by="", source=""):
    """原子更新 mission + scope 的预算；by/source 仅作审计记录。"""
    max_probes = int(max_probes or 0)
    if max_probes <= 0:
        raise ValueError("max_probes 必须 > 0")
    by = str(by or "").strip()
    source = str(source or "").strip()
    import ledger
    with ledger.exclusive(target, "budget"):
        data = load(target) or {}
        old = data.get("budget") if isinstance(data.get("budget"), dict) else {}
        data["budget"] = {
            "max_probes": max_probes,
            "source_text": old.get("source_text") or "",
            "source": "mission",
            "updated_by": by,
            "updated_source": source,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        target_paths.mission_json_path(target).write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        sp = target_paths.scope_path(target)
        try:
            scope = json.loads(sp.read_text(encoding="utf-8"))
        except Exception:
            scope = None
        if isinstance(scope, dict):
            scope["max_probes"] = max_probes
            # v8.1.1 P2：人显式确认过的预算数落 ack，budget_guard 只有认到
            # 同一个数才放行分歧口径。
            scope["budget_ack"] = {
                "value": max_probes,
                "by": by,
                "source": source,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            }
            ext = scope.setdefault("budget_extensions", [])
            ext.append({"ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
                        "by": by, "source": source,
                        "max_probes": max_probes})
            sp.write_text(json.dumps(scope, ensure_ascii=False, indent=2) + "\n",
                          encoding="utf-8")
    return {"schema": "mission-budget/v1", "ok": True, "max_probes": max_probes,
            "by": by, "source": source,
            "mission": str(target_paths.mission_json_path(target))}


BUDGET_VIEWS = ("full", "used_max", "none")


def budget_view(target):
    """v8.2.1 C-4：Planner 能看到多少预算信息。

    full     = used/max/remaining（默认，保持现网行为）
    used_max = 只给 used/max，隐藏 remaining
    none     = 不给预算字段
    """
    data = load(target) or {}
    planner = data.get("planner") if isinstance(data.get("planner"), dict) else {}
    value = str(planner.get("budget_view") or data.get("budget_view") or "full").lower()
    if value not in BUDGET_VIEWS:
        value = "full"
    return {"schema": "mission-budget-view/v1", "ok": True,
            "value": value, "choices": list(BUDGET_VIEWS),
            "source": "mission.planner.budget_view"}


def set_budget_view(target, value, by=""):
    value = str(value or "").strip().lower()
    if value not in BUDGET_VIEWS:
        raise ValueError("budget_view 只能是 %s" % "|".join(BUDGET_VIEWS))
    import ledger
    with ledger.exclusive(target, "budget-view"):
        data = load(target) or {}
        planner = data.get("planner") if isinstance(data.get("planner"), dict) else {}
        planner["budget_view"] = value
        planner["budget_view_updated_by"] = str(by or "")
        planner["budget_view_updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        data["planner"] = planner
        target_paths.mission_json_path(target).write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"schema": "mission-budget-view/v1", "ok": True, "value": value,
            "by": str(by or ""), "choices": list(BUDGET_VIEWS)}


def _stale(target, data):
    source = target_paths.mission_path(target)
    if not source.exists() or not isinstance(data, dict):
        return False
    return data.get("source_sha256") != _sha256(_read_text(source))


_BUDGET_LINE_RE = re.compile(r"(?:发包|请求|probe|max_probes|预算|budget)", re.I)
_BUDGET_NUM_RE = re.compile(r"(\d{1,7})")


def parse_budget_limit(desc):
    """从任务描述 budget 段落解析“最多多少次发包”。

    只认明确带“发包/请求/probe/预算”的行，避免把“2 小时”当成 2 次。
    返回 (max_probes, source_text)；解析不出返回 (0, "")。
    """
    lines = []
    if isinstance(desc, dict):
        lines = [str(x) for x in (desc.get("budget") or [])]
    elif isinstance(desc, (list, tuple)):
        lines = [str(x) for x in desc]
    for line in lines:
        if not _BUDGET_LINE_RE.search(line):
            continue
        nums = [int(x) for x in _BUDGET_NUM_RE.findall(line)]
        # 明确“发包 N 次”/“N 次发包”优先；否则取预算行里第一个数。
        if nums:
            return max(1, nums[0]), line.strip()
    return 0, ""


def validate(data, require_confirmed=True):
    errors, warnings = [], []
    if not isinstance(data, dict):
        return {"schema": "mission-check/v1", "ok": False,
                "errors": ["mission.json 不存在或不是对象"], "warnings": []}
    desc = data.get("description") or {}
    if not (desc.get("scope") or []):
        errors.append("缺少资产范围（description.scope）")
    if not (data.get("objectives") or []):
        errors.append("缺少任务目标（objectives）")
    for obj in data.get("objectives") or []:
        if not str(obj.get("text") or "").strip():
            errors.append("%s 的目标文本为空" % obj.get("id"))
        if not str(obj.get("success") or "").strip() and not str(obj.get("evidence") or "").strip():
            warnings.append("%s 没有成功判据/证据要求，Verifier 可能无法验收" % obj.get("id"))
    if not (desc.get("forbidden") or []):
        warnings.append("没有写禁止行为；可写清范围边界（越界/未授权动作禁止），无需预设爆破/DoS 禁令")
    if not (desc.get("cautions") or []):
        warnings.append("没有写注意事项；建议写登录锁定、业务时段、速率")
    roles = data.get("roles") or {}
    if roles.get("leader") != "Leader" or roles.get("subagents") != ["Planner", "Worker", "Verifier"]:
        errors.append("角色模型必须是 Leader 主 agent + Planner/Worker/Verifier 三个子代理")
    enforcement = data.get("role_enforcement")
    if enforcement not in (None, "strict", "off"):
        errors.append("role_enforcement 只能是 strict/off")
    if enforcement == "strict":
        required = data.get("required_subagents")
        if required not in (None, list(DEFAULT_REQUIRED)):
            errors.append("required_subagents 必须是 Planner/Worker/Verifier 三个角色")
    if require_confirmed and not data.get("confirmed"):
        errors.append("任务单尚未确认（confirmed=false）")
    if data.get("stale"):
        errors.append("MISSION.md 已变更，mission.json 过期；重新 init --replace")
    return {
        "schema": "mission-check/v1",
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "confirmed": bool(data.get("confirmed")),
        "roles": roles,
    }


def compile_scope(target, file_path=None, apply=False):
    """v8.1.3 P0-6r：把 MISSION 的允许/禁止编译成 scope 规则，先演算再落盘。

    `--dry-run` 只返回 planned/diff/examples，绝不改 constraints.json；
    `--apply` 才把缺失规则写进去，并立刻跑 lint。
    """
    target = Path(target)
    source = Path(file_path) if file_path else target_paths.mission_path(target)
    if not source.is_file():
        raise ValueError("MISSION 文件不存在：%s" % source)
    parsed = parse_markdown(_read_text(source))
    cons = parsed.get("constraints") or {}
    planned = {"allow": list(cons.get("allow") or []),
               "deny": list(cons.get("deny") or [])}
    import constraints as cons_mod
    try:
        existing = cons_mod.load(target) or {}
    except Exception:
        existing = {}

    def key(side, item):
        if isinstance(item, str):
            return (side, "keyword", item)
        val = item.get("value")
        if isinstance(val, (list, tuple)):
            val = tuple(sorted(str(x).lower() for x in val))
        return (side, str(item.get("kind") or ""), val)

    have = set()
    for side in ("allow", "deny"):
        for item in existing.get(side) or []:
            have.add(key(side, item))
    diff = {"allow": [], "deny": []}
    for side in ("allow", "deny"):
        for item in planned[side]:
            if key(side, item) not in have:
                diff[side].append(item)

    examples = []
    for item in planned["deny"]:
        if not isinstance(item, dict):
            continue
        kind, val = item.get("kind"), item.get("value")
        if kind == "path":
            for suffix in ("", "/", "/anything"):
                examples.append({"side": "deny", "method": "GET",
                                 "path": str(val) + suffix, "would_block": True,
                                 "rule": "path:%s" % val})
        elif kind == "method":
            methods = val if isinstance(val, (list, tuple)) else [val]
            for m in methods:
                if str(m).lower() in ("post", "put", "patch", "delete"):
                    examples.append({"side": "deny", "method": str(m).upper(),
                                     "path": "/", "would_block": True,
                                     "rule": "method:%s" % m})
    for item in planned["allow"]:
        if isinstance(item, dict) and item.get("kind") == "method" \
                and str(item.get("value")) == "read_only":
            examples.append({"side": "allow", "method": "GET", "path": "/",
                             "would_block": False, "rule": "method:read_only"})
            examples.append({"side": "allow", "method": "POST", "path": "/",
                             "would_block": True, "rule": "method:read_only"})

    out = {"schema": "scope-compile/v1", "ok": True, "target": str(target),
           "source": str(source), "dry_run": not bool(apply),
           "planned": planned, "diff": diff,
           "existing_counts": {s: len(existing.get(s) or [])
                               for s in ("allow", "deny")},
           "examples": examples,
           "changed": bool(diff["allow"] or diff["deny"])}
    if not apply:
        out["next"] = "确认 examples 符合预期后加 --apply 才写 constraints.json"
        return out
    added = {"allow": 0, "deny": 0}
    for side in ("allow", "deny"):
        for item in diff[side]:
            try:
                if isinstance(item, dict):
                    cons_mod.add(target, item.get("kind"), item.get("value"),
                                 side=side, why=item.get("why") or "scope compile",
                                 source=item.get("source") or "mission",
                                 write_auth=bool(item.get("write_auth")))
                elif side == "deny":
                    cons_mod.add(target, "keyword", item, side=side,
                                 why="scope compile", source="mission")
                added[side] += 1
            except ValueError as exc:
                out.setdefault("skipped", []).append({"side": side,
                                                      "item": item,
                                                      "reason": str(exc)})
    out["added"] = added
    try:
        out["lint"] = cons_mod.lint(target)
    except Exception as exc:                    # noqa: BLE001
        out["lint"] = {"ok": False, "errors": [{"code": "LINT_ERROR",
                                                "message": str(exc)}]}
    return out


def ensure_quick_mission(target, objective=""):
    """v8.4.3 轻启动：没有 MISSION.md 时，按 scope.json 生成最小可确认任务单。

    只补齐任务启动所需的四个描述段与一个目标；有特殊禁测项/目标时请直接写
    <target>/MISSION.md 或 --file 传入，不会被这里覆盖。
    """
    target = Path(target)
    target.mkdir(parents=True, exist_ok=True)
    dest = target_paths.mission_path(target)
    if dest.is_file():
        return dest
    hosts = []
    for p in (target_paths.scope_path(target), target_paths.manifest_path(target)):
        try:
            data = _load_json(p) or {}
        except Exception:
            data = {}
        for h in data.get("hosts") or []:
            if isinstance(h, dict):
                h = h.get("host") or h.get("host_port") or ""
            text = str(h or "").strip()
            if text and text not in hosts:
                hosts.append(text)
        if not hosts and isinstance(data.get("endpoints"), list):
            # B2 兼容 scope/v4 规范落盘文件（顶层只有 endpoints 没有 legacy hosts）
            try:
                import scope_schema as _ss_qm
                _derived = (_ss_qm.legacy_view_for_target_scope(data) or {}).get("hosts") or []
            except Exception:
                _derived = []
            for _k in _derived:
                _t = str(_k or "").strip()
                if _t and _t not in hosts:
                    hosts.append(_t)
        if hosts:
            break
    if not hosts:
        raise ValueError("没有 scope.json/hosts；先执行 body.py --target <T> init --scope <host:port>")
    obj = str(objective or "").strip() or "在 scope 内走透可发现入口，形成可复算的漏洞结论"
    text = """# 任务启动单（MISSION）

## 任务描述

- 资产范围：%s
- 允许行为：默认只读方法（GET/HEAD/OPTIONS）按 scope 与 constraints 执行；写/上传/删除与扩大 hosts 需 Scope Grant 授权（获批后在 scope.allowed_methods 或对应 Grant 中显式放行）
- 禁止行为：不跨 scope、不访问未授权 host、不执行未授权的破坏性操作
- 注意事项：按 scope、constraints 与速率限制执行；遇拦截换编码/参数/方法/入口继续验证
- 预算 / 时间窗：每个 intent 100 起步（默认配额 200，按需追加/暂停），min_gap 1.0，2 小时

## 目标

- 目标 1：%s
  - 成功判据：获得可复现的证据并完成独立复核
  - 证据要求：完整 request/response + 独立复核
  - 停止条件：完成目标验收与影响面证明后收口
""" % ("、".join(hosts), obj)
    dest.write_text(text, encoding="utf-8")
    return dest


def init(target, file_path, confirm=False, replace=False, workers=0, **kwargs):
    target = Path(target)
    target.mkdir(parents=True, exist_ok=True)
    source = Path(file_path)
    if not source.is_file():
        raise ValueError("MISSION 文件不存在: %s" % source)
    text = _read_text(source)
    parsed = parse_markdown(text)
    data = dict(parsed)
    _budget_max, _budget_src = parse_budget_limit(parsed.get("description") or {})
    data.update({
        "source": target_paths.MISSION,
        "source_sha256": _sha256(text),
        "confirmed": bool(confirm),
        "confirmed_at": time.strftime("%Y-%m-%dT%H:%M:%S") if confirm else "",
        # v7.4.5：默认 strict；确认后进入 roles_pending，三张 role receipt 齐了才 running。
        "role_enforcement": "strict",
        "required_subagents": list(DEFAULT_REQUIRED),
        "phase": "roles_pending" if confirm else "draft",
        "role_plan_id": "",
        "roles_ready": False,
        # v7.9.2：legacy 只用于旧 mission.init 兼容；bootstrap 会改成 sidecar/solo。
        "orchestration_mode": "legacy",
        "sidecar": {},
        # v7.8.0：Worker 池大小；0/1 表示单 Worker（兼容旧行为）
        "worker_pool": max(1, min(int(workers or 1), 8)),
        # v7.9.2 WP3：mission 是预算唯一合同；0 表示未写，由 scope 兼容回退。
        "budget": {"max_probes": int(_budget_max or 0),
                   "source_text": _budget_src,
                   "source": "mission" if _budget_max else "unspecified"},
    })
    old = load(target)
    if old and old.get("confirmed") and not replace:
        raise ValueError("已存在已确认的 mission.json；如要替换，加 --replace")
    if confirm:
        check = validate(data, require_confirmed=True)
        if not check["ok"]:
            raise ValueError("任务单不完整，不能确认: %s" % "; ".join(check["errors"]))
    target_paths.mission_path(target).write_text(text, encoding="utf-8")
    target_paths.mission_json_path(target).write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # v7.7.0 B2：确认后把 objectives 直接落成 goals。
    # 以前只写 mission.json，goals.json 靠 ensure_default() 塞一条兜底目标，
    # 结果"人写了三个目标，系统里还是一条默认的"。
    goals_synced = 0
    if confirm:
        import goals as goals_mod
        for obj in data.get("objectives") or []:
            text = str(obj.get("text") or "").strip()
            if not text:
                continue
            goals_mod.add(target, text,
                          metric=str(obj.get("success") or ""),
                          vulnclass=str(obj.get("vulnclass") or ""),
                          condition=str(obj.get("condition") or ""))
            goals_synced += 1

    # v7.7.1 P1-3：确认后把「禁止/允许」落成 constraints.json。
    # 解析器已产出结构化规则（method 可能带列表）；纯字符串只允许进 deny。
    constraints_synced = {"allow": 0, "deny": 0}
    constraints_lint = None
    if confirm:
        import constraints as cons_mod
        parsed_cons = data.get("constraints") or {}
        for side in ("allow", "deny"):
            for item in parsed_cons.get(side) or []:
                try:
                    if isinstance(item, dict):
                        cons_mod.add(target, item.get("kind"), item.get("value"),
                                     side=side,
                                     why=item.get("why") or "mission 描述解析",
                                     source=item.get("source") or "mission",
                                     write_auth=bool(item.get("write_auth")))
                        constraints_synced[side] += 1
                    elif side == "deny":
                        cons_mod.add(target, "keyword", item, side=side,
                                     why="mission 描述解析", source="mission")
                        constraints_synced[side] += 1
                except ValueError:
                    pass
        # v8.1.2：mission 解析出的 allow 写回 constraints.json 后立刻体检。
        # 现场踩过的坑：解析器把散文/路径收窄写进 allow，init 之后所有 GET 被拒。
        # 这里把 lint 结论直接带在返回值里，有 error 时 next_steps 第一条就是修法。
        try:
            constraints_lint = cons_mod.lint(target)
        except Exception as exc:                      # 只读体检，失败不阻塞 init
            constraints_lint = {"schema": "constraints-lint/v1", "ok": False,
                                "errors": [{"code": "LINT_ERROR",
                                            "message": str(exc)}],
                                "warnings": []}
    return {
        "schema": "mission-init/v1",
        "ok": True,
        "target": str(target.resolve()),
        "mission": str(target_paths.mission_json_path(target)),
        "confirmed": bool(confirm),
        "objectives": len(data.get("objectives") or []),
        "goals_synced": goals_synced,
        "constraints_synced": constraints_synced,
        "constraints_lint": constraints_lint,
        "roles": data.get("roles"),
        "check": validate(data, require_confirmed=bool(confirm)),
        # v7.8.0：不再让宿主猜下一步；init 完直接给出 spawn-plan 命令。
        "next_steps": ([
            {"code": "SPAWN_PLAN", "command":
             "body.py --target %s --role Leader mission spawn-plan --workers %s"
             % (target.resolve(), int(data.get("worker_pool") or 1)),
             "reason": "生成 Planner + Worker 池 + Verifier 启动卡"},
            {"code": "ORCHESTRATE", "command":
             "把 role-spawn.json 的 cards 分别创建为独立子代理；Worker 池用 --workers 3"},
        ] if confirm else [{
            "code": "CONFIRM", "command":
            "body.py --target %s --role Leader mission init --file %s --confirm"
            % (target.resolve(), source),
            "reason": "未确认的任务单不能开始",
        }]),
    }


def show(target):
    data = load(target)
    if not data:
        return {
            "schema": "mission-show/v1",
            "ok": False,
            "present": False,
            "mission": str(target_paths.mission_json_path(target)),
            "reason": "mission.json 不存在；先 mission init",
        }
    out = dict(data)
    out.update({
        "schema": "mission-show/v1",
        "ok": True,
        "present": True,
        "mission": str(target_paths.mission_json_path(target)),
        "stale": _stale(target, data),
        "runtime": roles_runtime.status(target),
        "legacy_gate": legacy_gate.problem(target, action="show"),
    })
    return out


def next_action(target):
    """v7.8.0：告诉宿主"下一步该跑什么"，不要再让 agent 猜。

    只读；不创建 agent、不改状态。返回 code + 可直接执行的 command。
    """
    target = Path(target)
    data = load(target)
    if not data:
        return {
            "code": "MISSION_MISSING", "role": "Leader",
            "command": "body.py --target %s --role Leader mission bootstrap "
                       "--file MISSION.md --workers 3" % target,
            "reason": "还没有任务单；先解析描述/目标并生成三张启动卡。",
        }
    if not data.get("confirmed"):
        return {
            "code": "MISSION_UNCONFIRMED", "role": "Leader",
            "command": "body.py --target %s --role Leader mission init "
                       "--file %s --confirm" % (
                           target, data.get("source") or "MISSION.md"),
            "reason": "任务单未确认，不能开始。",
        }
    lg = legacy_gate.problem(target, action="next")
    if lg:
        return {"code": lg.get("code") or "LEGACY_NO_PROOF", "role": "Leader",
                "command": ("body.py --target %s --role Leader mission legacy-migrate "
                            "--by <人名> --reason <原因>" % target),
                "reason": lg.get("reason") or "旧任务/ solo 缺少编排证明。"}
    rt = roles_runtime.status(target)
    plan = roles_runtime.load_plan(target)
    if not plan:
        return {
            "code": "SPAWN_PLAN_MISSING", "role": "Leader",
            "command": "body.py --target %s --role Leader mission spawn-plan "
                       "--workers %s" % (target, data.get("worker_pool") or 3),
            "reason": "还没有角色启动卡。",
        }
    if not rt.get("self_ready", {}).get("Planner"):
        return {
            "code": "NEED_PLANNER", "role": "Leader",
            "command": "从 role-spawn.json 里取 Planner 卡，创建 Planner 子代理并执行卡里的 must_run",
            "reason": "Planner 还没 hello。",
        }
    if not rt.get("workers_active"):
        return {
            "code": "NEED_WORKERS", "role": "Leader",
            "command": "从 role-spawn.json 里取 Worker 卡，创建 Worker 池并执行各自的 must_run",
            "reason": "还没有任何 Worker 就位。",
        }
    pending_find = False
    try:
        import graph
        for n in graph.load(target).values():
            if n.get("kind") == "find" and n.get("state") in ("pending", "confirmed"):
                pending_find = True
                break
    except Exception:
        pending_find = False
    if pending_find and not rt.get("self_ready", {}).get("Verifier"):
        return {
            "code": "NEED_VERIFIER", "role": "Leader",
            "command": "body.py --target %s --role Leader role rotate --role Verifier" % target,
            "reason": "已有 find 需要独立复核，按需拉起 Verifier（不动其他角色）。",
        }
    if rt.get("can_probe"):
        return {
            "code": "READY", "role": "Planner",
            "command": "body.py --target %s --role Planner candidates" % target,
            "reason": "Planner + Worker 已就位，可以派单/领单。",
        }
    return {"code": "WAIT", "role": "Leader", "command": "",
            "reason": "角色还没齐，按 role status 的 missing 补齐。"}


def check(target, require_confirmed=True, runtime=False):
    data = load(target)
    if not data:
        return {
            "schema": "mission-check/v1",
            "ok": False,
            "errors": ["mission.json 不存在；先 mission init"],
            "warnings": [],
        }
    data = dict(data)
    data["stale"] = _stale(target, data)
    out = validate(data, require_confirmed=require_confirmed)
    # v8.1.1 P2：预算口径分歧是硬错误（旧版静默取较大者，实测 1600 vs 500 跑穿）
    try:
        import ledger
        dg = ledger.budget_guard(target)
    except Exception:
        dg = None
    if dg:
        out["ok"] = False
        out["budget_diverged"] = dg
        out["errors"] = list(out.get("errors") or []) + [dg.get("error") or "预算口径分歧"]
        out.setdefault("warnings", []).append(dg.get("hint") or "")
    if runtime:
        rt = roles_runtime.status(target)
        out["runtime"] = rt
        out["phase"] = rt.get("phase") or ""
        out["roles_ready"] = bool(rt.get("can_probe"))
        # v8：mission.check 只给“角色就绪建议”，不再冒充 host 状态机。
        # 真正的下一步统一看 `body.py ... host next --json` 的 next_action。
        out["readiness"] = next_action(target)
        if data.get("role_enforcement") == "strict" and not rt.get("can_probe"):
            # v7.8.0：开工只看 Planner + Worker；Verifier 按需拉起，缺它不算 mission 失败。
            need = [r for r in (rt.get("missing") or []) if r != "Verifier"]
            out["ok"] = False
            out["errors"] = list(out.get("errors") or []) + [
                "运行时开工角色未齐：缺 %s" % ", ".join(need or ["Planner/Worker"])
            ]
    return out


def spawn_plan(target, ttl=None, session="", force=False, workers=0, verifiers=0,
               short=False):
    """v7.5.0：生成角色启动卡；已有有效 receipt 时必须 --force 才全量重置。

    v7.8.0：workers=N 生成 Worker 池（Worker-1..N）。
    """
    return roles_runtime.spawn_plan(target, ttl=ttl, session=session, force=force,
                                    workers=workers, verifiers=verifiers,
                                    short=short)


def _set_orchestration(target, mode, sidecar_state=None):
    """把 bootstrap 的真实运行方式写回 mission.json，供角色门禁读取。

    模式只记 sidecar / host / single；不再记录授权标记。
    """
    data = load(target)
    if not isinstance(data, dict):
        return
    data["orchestration_mode"] = str(mode or "legacy")
    if sidecar_state is not None:
        data["sidecar"] = dict(sidecar_state or {})
    data["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    try:
        target_paths.mission_json_path(target).write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass


def legacy_migrate(target, by, reason, **kwargs):
    """v7.9.3：旧任务显式迁移，允许在无进程证明的情况下继续。

    这不是自动放行：必须由预登记的人类签名并写原因；迁移事件留在 mission.json
    里，audit/report 都能看到这是 LEGACY_MIGRATED，而不是 sidecar 证明。
    """
    target = Path(target)
    data = load(target)
    if not isinstance(data, dict):
        raise ValueError("mission.json 不存在；没有可迁移的旧任务")
    if not data.get("confirmed"):
        raise ValueError("mission 尚未确认，不能迁移")
    mode = str(data.get("orchestration_mode") or "").strip().lower()
    if mode not in ("", "legacy"):
        raise ValueError("只有 legacy 任务需要迁移；当前 mode=%s" % (mode or "legacy"))
    by = str(by or "").strip()
    reason = str(reason or "").strip()
    if not by:
        by = "user"
    if not reason:
        raise ValueError("legacy-migrate 必须给 --reason，写清为什么允许旧任务继续")
    data["legacy_migrated"] = True
    data["legacy_migrated_by"] = by
    data["legacy_migrated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    data["legacy_migration_reason"] = reason
    data["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    target_paths.mission_json_path(target).write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "schema": "mission-legacy-migrate/v1", "ok": True,
        "target": str(target.resolve()), "mode": "legacy",
        "legacy_migrated": True, "legacy_migrated_by": by,
        "reason": reason,
        "warning": "LEGACY_MIGRATED：没有 sidecar/PID 证明；报告必须写明这是人工迁移",
    }


def _version():
    try:
        return (ROOT / "VERSION").read_text(encoding="utf-8").strip() or "0.0.0"
    except Exception:
        return "0.0.0"


def _leader_card(target, role_plan_id="", workers=3, session="", plan_cards=None):
    """v7.9.5：给宿主/OrganizerAgent 的 Leader 卡。

    这张卡不签发 token；它只告诉 Leader 怎么用框架：
    `body host next` 取下一步，再把本卡里的 planner_card / worker_cards 分发给平台子代理。
    """
    target = str(Path(target).resolve())
    cards = list(plan_cards or [])
    planner_card = next((c for c in cards if c.get("base_role") == "Planner"), None)
    worker_cards = [c for c in cards if c.get("base_role") == "Worker"]
    verifier_card = next((c for c in cards if c.get("base_role") == "Verifier"), None)
    cmd = ("%s %s --target %s --role Leader host next --json"
           % (PYTHON, str(ROOT / "body.py"), target))
    prompt = (
        "你是 v%s 任务 `%s` 的 Leader（主编排），不是 Worker。\n"
        "你的大脑就是宿主模型；框架是盔甲，不替你思考。\n"
        "MISSION 是用户合同：goals/scope/预算/禁止行为只能来自用户原文或用户确认过的文件；"
        "你可以起草，但必须先让用户看到草案并明确确认，不得自己写一份 MISSION 就 bootstrap。"
        "发现 MISSION 与用户原话冲突时，停下来问用户，不要静默改写。\n"
        "第一步先执行：`%s`，按返回的 `next_action` 动作推进。"
        "每一轮必须先 `host next`；没有它返回的 intent 不得直接 probe/record。\n"
        "组织树：每个用户请求只允许 1 个 Organizer 根，你就是这个根；"
        "不得为子任务/Worker/并行分支再建 Organizer。Worker 池由你用 `worker_cards` 创建，"
        "Planner 只派 intent、不创建 agent；Planner 发来 [spawn_request] 时，"
        "按 host next 返回的 CREATE_WORKERS/spawning 处理，没有卡就如实报平台配额，不伪造 worker。\n"
        "创建子代理时使用本卡里的 `planner_card`、`worker_cards`；"
        "每个子代理必须先用卡里的 `must_run` 换 role token，再把卡里的 `prompt` 原样交给它。"
        "不要手写 hello 命令或 /home/user、/opt/python、C:/... 绝对路径；必须用卡里的 must_run，"
        "换机器/换目录才可移植。\n"
        "如果平台无法创建独立子代理：不得自己扮 Worker 发包、不得声称“多 agent 已运行”；"
        "立即返回 DEGRADED_NO_SUBAGENT 并让用户选择 solo 模式；solo 必须写进 MISSION，"
        "且报告里明确写“单进程角色模拟，无独立 Verifier”。\n"
        "循环纪律：每轮只做 `host next` 指定的一件事；子代理完成/回报后立刻再跑一次 `host next`；"
        "直到 `DONE`、`STOPPED` 或 `REPORT_TO_USER`。不要跑一轮就自己结束。"
        "`WAITING_PLANNER` / `WAKE_PLANNER` 不是收工：立即唤醒 Planner；队列水位目标 "
        "running+claimable >= 在线 Worker 数 + 2，但水位是并发目标不是凑数指标。"
        "正常情况下有 Worker 空闲时让 Planner 补高价值方向；若 host next 标记 `low_yield=true`"
        "（最近连续 ≥4 条 intent 均 ruled_out/blocked/exhausted），禁止催 Planner 用同类匿名 401/"
        "基线单凑数，改为要求它换全新假设或发 `[blocked_request]` 阻塞清单（缺账号/验证码/授权/范围），"
        "允许本轮不新增 intent；有 open intent 时仍优先唤醒空闲 Worker 认领。\n"
        "如果 `role_status.prompt_stale` 非空或 `prompt_warning` 出现：说明角色启动卡落后于当前代码，"
        "旧 Planner/Worker 仍拿着旧提示词；必须执行 `role rotate` 并重启/重建对应角色代理（原样给新卡 prompt），"
        "不能继续用旧提示跑；同一 role-plan 不会自动刷新旧代理脑子里的提示词。\n"
        "Verifier 只能按需拉起：只有 `host next` 返回 `CREATE_VERIFIER` 时，"
        "才使用本卡的 `verifier_card`（或执行 `role rotate` 拿新卡）。\n"
        "禁止：自己 probe/record/verify、绕过 body/probe、把 Planner 和 Worker 塞进同一个上下文、"
        "没有 role token 就发包、用 `--no-sidecar` 当成“没有子代理”。\n"
        "只有你或用户能发全局 `stop`；Worker 的 `kind=stop` 只是本 intent/预算告警，"
        "不得当成全局停机，更不得把 Worker 的告警转写成 `campaign stop`。\n"
        "role_plan_id=%s；Worker 池=%s；session=%s。\n"
    ) % (_version(), Path(target).name, cmd, role_plan_id or "-", int(workers or 1),
         session or "-")
    return {
        "schema": "mission-leader-card/v1",
        "role": "Leader",
        "base_role": "Leader",
        "target": target,
        "role_plan_id": role_plan_id,
        "workers": int(workers or 1),
        "session": session,
        "prompt": prompt,
        "next_command": cmd,
        "planner_card": planner_card,
        "worker_cards": worker_cards,
        "verifier_card": verifier_card,
        "warning": ("Leader 只做编排/审批；所有发包、写证据、复核都必须由带 role token 的"
                    " Planner/Worker/Verifier 执行。"),
    }


def bootstrap(target, file_path, workers=2, ttl=None,
              session="", force=False, replace=False, campaign_run=True,
              sidecar=None, sidecar_backend="auto", sidecar_workers=0,
              sidecar_allow_fake=False, objective="", brief=False, **kwargs):
    """v7.8.0：一条命令完成 任务单 -> 校验 -> 启动卡 -> 编排说明。

    v7.8.1：默认同时启动 campaign 状态机。宿主不再自己判断“要不要继续”；
    它只需要在每次醒来时跑 `body.py host next`，按 next_action 派活。
    v7.9.5：默认 host-first；只有显式 sidecar=True 才要求模型后端。
    """
    target = Path(target)
    # 保留调用者意图：None=默认 host，True=必须起 sidecar，False=显式 host。
    sidecar_requested = sidecar
    if sidecar is None:
        # v7.9.5：默认 host-first。sidecar 是可选自动驾驶，不再因为环境里
        # 有 key 就抢走宿主的主路径；要 sidecar 必须显式 --sidecar。
        sidecar = False
    existing = load(target)
    did_init = False
    if replace or not existing or not existing.get("confirmed"):
        # v8.4.3 轻启动：--file 省略时优先复用 <target>/MISSION.md；没有则按 scope
        # 自动生成最小任务单，避免每次启动先手写模板/parse/check 才能 bootstrap。
        if not file_path:
            if target_paths.mission_path(target).is_file():
                file_path = str(target_paths.mission_path(target))
            else:
                file_path = str(ensure_quick_mission(target, objective=objective))
        init(target, file_path, confirm=True,
             replace=replace, workers=workers)
        did_init = True
    check_res = check(target, require_confirmed=True)
    if not check_res.get("ok"):
        raise ValueError("mission check 失败: %s" % "; ".join(check_res.get("errors") or []))
    plan = roles_runtime.spawn_plan(target, ttl=ttl, session=session,
                                    force=force or did_init, workers=workers)
    campaign_state = None
    campaign_error = ""
    if campaign_run:
        try:
            import campaign as campaign_mod
            old = campaign_mod.load(target)
            if old and old.get("status") not in campaign_mod.TERMINAL and not force and not replace:
                campaign_state = old
            else:
                campaign_state = campaign_mod.start(
                    target, workers=workers, force=bool(force or replace))
        except Exception as exc:
            campaign_error = str(exc)
    worker_cards = [c for c in plan["cards"] if c.get("base_role") == "Worker"]
    other_cards = [c for c in plan["cards"] if c.get("base_role") != "Worker"]

    # v7.9.1：把 sidecar 启动变成 bootstrap 的一部分，并明确“没启动就不能装”。
    sidecar_state = {
        "requested": bool(sidecar),
        "running": False,
        "backend": "",
        "pid": 0,
        "log": "",
        "error": "",
    }
    sidecar_command = ""
    # v8：host 主路径不 import sidecar；只有显式 --sidecar 才加载可选运行时。
    if sidecar_requested:
        try:
            import shlex
            from sidecar import launcher
            sidecar_command = " ".join(shlex.quote(x) for x in launcher.build_command(
                str(target.resolve()), workers=int(sidecar_workers or workers),
                backend=sidecar_backend, force_roles=True))
            sidecar_state = launcher.start(
                str(target.resolve()), workers=int(sidecar_workers or workers),
                backend=sidecar_backend, allow_fake=bool(sidecar_allow_fake),
                force_roles=True)
            sidecar_state["requested"] = True
        except Exception as exc:
            sidecar_state["error"] = str(exc)

    # v7.9.5：默认 host-first；只有显式 --sidecar 才要求模型后端。
    explicit_sidecar = sidecar_requested is True
    running = bool(sidecar_state.get("running"))
    mode = "sidecar" if (running or explicit_sidecar) else "host"
    _set_orchestration(target, mode, sidecar_state)

    orchestration_ok = bool(running or not explicit_sidecar)
    orchestration_code = "" if orchestration_ok else (
        sidecar_state.get("code") or "SIDECAR_REQUIRED")
    if running:
        prefix = (
            "SIDECAR_RUNNING（pid=%s，backend=%s）：角色循环由 sidecar 进程接管；"
            "Leader 不要自己领 Worker 卡、不要自己发包。"
            % (sidecar_state.get("pid"), sidecar_state.get("backend"))
        )
    elif explicit_sidecar:
        prefix = (
            "SIDECAR_REQUIRED：显式请求了 --sidecar，但 sidecar 未启动。"
            "先执行 `%s`；或去掉 --sidecar 改走宿主 host 模式。"
            % (sidecar_command or "python -m sidecar.agentd --target <target> --start")
        )
        if sidecar_state.get("error"):
            prefix += " 启动错误：%s" % sidecar_state["error"]
    else:
        prefix = (
            "HOST_MODE（宿主驱动）：宿主 agent 是大脑，框架只做账本/门禁/状态机；"
            "不需要 sidecar，也不需要模型 key。"
        )

    if running:
        orchestration = prefix + "\n" + (
            "你是 Leader（主 agent）。按下面顺序推进，不许一个 agent 轮扮多个角色：\n"
            "1) 不要创建卡；用 `body msg inbox --agent leader --role Leader` 看 Planner/Worker 消息，"
            "用 `body.py --target <T> --role Leader host next --json` 看下一步。\n"
            "2) Verifier 仍按需：只有 host next 返回 CREATE_VERIFIER 时才拉起。\n"
            "3) 禁止绕过 body.py 直接 curl、把 Verifier 当 Worker 用。"
        )
    elif not orchestration_ok:
        orchestration = prefix + "\n" + (
            "sidecar 起不来时不要假装已创建子代理；去掉 --sidecar 重新 bootstrap，"
            "或显式 `--host`/`--no-sidecar` 走宿主驱动。"
        )
    else:
        orchestration = prefix + "\n" + (
            "你是 Leader（主 agent）。按下面顺序推进，不许一个 agent 轮扮多个角色：\n"
            "1) 先创建一个 OrganizerAgent 当 Leader（如果 MainAgent 不能直接拉多个子代理，"
            "这一步是必须的）；把 `leader_card.prompt` 原样交给它。\n"
            "2) Leader 执行 `body.py --target <T> --role Leader host next --json`，"
            "严格按返回的 `next_action` 做事。\n"
            "3) 创建子代理时用 `planner_card`、`worker_cards`；每个子代理必须先执行卡里的 "
            "`must_run` 换 role token，再把卡里的 `prompt` 交给它。\n"
            "4) Verifier 仍按需：第一轮不要创建 Verifier；只有 host next 返回 "
            "CREATE_VERIFIER 时才拉起。\n"
            "5) 每轮只做 host next 指定的一件事；子代理完成/回报后再跑 host next；"
            "直到 DONE、STOPPED 或 REPORT_TO_USER。\n"
            "禁止：没有 role token 就发包、绕过 mproxy 直接 curl、把 Planner 和 Worker "
            "塞进同一个上下文、用“没有 sidecar”当借口不创建子代理。"
        )
    result = {
        "schema": "mission-bootstrap/v1",
        "ok": orchestration_ok,
        "code": orchestration_code,
        "target": str(target.resolve()),
        "orchestration_mode": mode,
        "role_plan_id": plan.get("role_plan_id"),
        "worker_pool": plan.get("workers"),
        "worker_pool_size": plan.get("worker_pool_size"),
        "cards": plan.get("cards"),
        "leader_card": _leader_card(
            target, role_plan_id=plan.get("role_plan_id"),
            workers=plan.get("worker_pool_size") or workers,
            session=session, plan_cards=plan.get("cards") or []),
        "planner_card": next((c for c in other_cards if c.get("base_role") == "Planner"), None),
        "worker_cards": worker_cards,
        "verifier_card": next((c for c in other_cards if c.get("base_role") == "Verifier"), None),
        "orchestration": orchestration,
        "sidecar": sidecar_state,
        "sidecar_command": sidecar_command,
        "host_next_command": (
            "%s %s --target %s --role Leader host next --json"
            % (PYTHON, str(ROOT / "body.py"), target.resolve())),
        "campaign": campaign_state,
        "campaign_error": campaign_error,
        "next_actions": (
            ([
                {"code": "SIDECAR_RUNNING", "role": "Leader",
                 "note": "sidecar 已接管；用 sidecar status + msg inbox 推进"},
                {"code": "CAMPAIGN_TICK", "role": "Leader",
                 "note": "每次醒来跑 campaign tick 或 body sidecar status 看进展"},
            ] if running else [
                {"code": "FIX_SIDECAR", "role": "Leader",
                 "note": "显式 --sidecar 启动失败；修好后重试，或去掉 --sidecar 走 host 模式"},
            ] if not orchestration_ok else [
                {"code": "HOST_NEXT", "role": "Leader",
                 "note": "执行 host_next_command，按返回的 next_action 推进"},
                {"code": "CREATE_LEADER", "role": "MainAgent",
                 "note": "只创建一个 OrganizerAgent，把 leader_card.prompt 原样交给它"},
                {"code": "CREATE_PLANNER", "role": "Leader",
                 "note": "用 planner_card 创建独立 Planner；先 must_run 换 token"},
                {"code": "CREATE_WORKERS", "role": "Leader",
                 "note": "用 worker_cards 分别创建 %d 个独立 Worker" % len(worker_cards)},
                {"code": "WAIT_FIND", "role": "Leader",
                 "note": "先不建 Verifier；host next 返回 CREATE_VERIFIER 时再拉"},
            ])
        ),
        "readiness": next_action(target),
        "check": check_res,
    }
    if sidecar and not sidecar_state.get("ok", False):
        result["ok"] = False
        result["code"] = sidecar_state.get("code") or "SIDECAR_START_FAILED"
        result["error"] = ("sidecar 未启动: %s"
                           % (sidecar_state.get("error") or "未知错误"))
    if brief:
        # v8.4.4 精简输出：每张子角色卡的 prompt 已在 prompt_file 落盘，且顶层
        # cards 与 planner/worker/verifier 字段重复。--brief 去掉重复 prompt 正文，
        # 保留 must_run/neutral_prompt/prompt_file/agent_slot；Leader 卡不带动
        # prompt_file，原样保留，方便直接交给 OrganizerAgent。
        def _slim_card(card):
            if not isinstance(card, dict):
                return card
            slim = {k: v for k, v in card.items() if k != "prompt"}
            if card.get("prompt_file"):
                slim["prompt_hint"] = "prompt 正文见 prompt_file（路径以 neutral_prompt 为准）"
            return slim

        result.pop("cards", None)  # 与下方 planner/worker/verifier 字段重复
        for _key in ("planner_card", "verifier_card"):
            result[_key] = _slim_card(result.get(_key))
        result["worker_cards"] = [_slim_card(c) for c in (result.get("worker_cards") or [])]
        _lc = result.get("leader_card")
        if isinstance(_lc, dict):
            _lc = dict(_lc)
            _lc["planner_card"] = _slim_card(_lc.get("planner_card"))
            _lc["verifier_card"] = _slim_card(_lc.get("verifier_card"))
            _lc["worker_cards"] = [_slim_card(c) for c in (_lc.get("worker_cards") or [])]
            result["leader_card"] = _lc
        result["brief"] = True
        result["brief_note"] = ("已省略子角色 prompt 重复正文；按每张卡的 prompt_file 读取角色说明，"
                                "must_run 与 neutral_prompt 可直接使用。去掉 --brief 可看完整卡。")
    return result


def brief(target):
    """给 body brief 的裁剪版；没有 mission 不报错，旧 target 继续可用。"""
    data = load(target)
    runtime = roles_runtime.status(target)
    base = {
        "present": False,
        "confirmed": False,
        "stale": False,
        "roles": dict(MISSION_ROLES),
        "role_runtime": runtime,
        "instructions": [
            "任务边界以 MISSION.md / mission.json 为准；没有任务单时先让 Leader 收任务。",
            "禁止行为是额外约束，不会因为 scope 内写动作放行而失效。",
        ],
    }
    if not data:
        return base
    desc = data.get("description") or {}
    objectives = []
    for obj in (data.get("objectives") or [])[:8]:
        objectives.append({
            "id": obj.get("id"),
            "text": _short(obj.get("text"), 160),
            "success": _short(obj.get("success"), 200),
            "evidence": _short(obj.get("evidence"), 200),
            "stop": _short(obj.get("stop"), 160),
        })
    return {
        "present": True,
        "confirmed": bool(data.get("confirmed")),
        "stale": _stale(target, data),
        "roles": data.get("roles") or dict(MISSION_ROLES),
        "role_runtime": runtime,
        "enforcement": data.get("role_enforcement") or "off",
        "phase": data.get("phase") or "",
        "scope": [_short(x, 200) for x in (desc.get("scope") or [])[:8]],
        "forbidden": [_short(x, 200) for x in (desc.get("forbidden") or [])[:8]],
        "cautions": [_short(x, 200) for x in (desc.get("cautions") or [])[:8]],
        "budget": [_short(x, 160) for x in (desc.get("budget") or [])[:4]],
        "objectives": objectives,
        "instructions": [
            "任务边界以 MISSION.md / mission.json 为准；不要只读 scope。",
            "禁止行为是额外约束，不会因为 scope 内写动作放行而失效。",
            "目标必须按 success/evidence 验收；没有证据只写 open_proof_gap。",
        ],
    }


def main():
    ap = argparse.ArgumentParser(description="任务启动单：MISSION.md -> mission.json")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("init")
    pi.add_argument("--target", required=True)
    pi.add_argument("--file", required=True)
    pi.add_argument("--confirm", action="store_true")
    pi.add_argument("--replace", action="store_true")
    ps = sub.add_parser("show")
    ps.add_argument("--target", required=True)
    psp = sub.add_parser("spawn-plan")
    psp.add_argument("--target", required=True)
    psp.add_argument("--ttl", type=int, default=roles_runtime.DEFAULT_TTL)
    psp.add_argument("--session", default="")
    pc = sub.add_parser("check")
    pc.add_argument("--target", required=True)
    pc.add_argument("--allow-draft", action="store_true")
    pc.add_argument("--runtime", action="store_true")
    args = ap.parse_args()
    try:
        if args.cmd == "init":
            out, code = init(args.target, args.file, confirm=args.confirm,
                             replace=args.replace), 0
        elif args.cmd == "show":
            out, code = show(args.target), 0
        elif args.cmd == "spawn-plan":
            out, code = spawn_plan(args.target, ttl=args.ttl,
                                   session=args.session), 0
        else:
            out = check(args.target, require_confirmed=not args.allow_draft,
                        runtime=bool(args.runtime))
            code = 0 if out.get("ok") else 3
    except ValueError as exc:
        out, code = {"schema": "mission-error/v1", "ok": False,
                     "error": str(exc)}, 2
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
