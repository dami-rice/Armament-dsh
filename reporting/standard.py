#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""reporting/standard.py —— Armament DSH 默认漏洞标准与用户自定义标准。

与 reporting/edusrc.py 的分工：
- standard.py：平台无关的默认认定/定级/可报告闸门（DSH 默认）；
- edusrc.py：EDUSRC 平台的专用口径，只在显式使用 edusrc 插件/报告时生效。

标准来源优先级（目标级）：
  1) <target>/vuln-standard.json  （用户自定义；可由 DSH 工具或 CLI 写入）
  2) 内置 reporting/standards/dsh.json（默认 DSH 通用标准 v1.0）

自定义文件是“覆盖层”：未写的字段继承内置 DSH 标准；写入时会展开为完整标准。
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import state  # noqa: E402
import target_paths  # noqa: E402

SCHEMA = "vuln-standard/v1"
STANDARD_FILENAME = "vuln-standard.json"
BUILTIN_FILE = Path(__file__).resolve().parent / "standards" / "dsh.json"

# 内部等级键固定，保证 state.db / 报告 / 仪表盘兼容；自定义标准可以改中文标签与定级规则。
SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}
# 三段证据键固定，兼容旧数据、oracle 与仪表盘；自定义标准可要求其中任意子集。
SEGMENTS = ("entry", "controllability", "sink")
DEFAULT_SEGMENT_LABELS = {
    "entry": "入口与可控输入",
    "controllability": "可控性与复现差分",
    "sink": "影响汇聚与后果证明",
}
ALLOWED_TOP_KEYS = {
    "schema", "id", "name", "version", "description", "based_on",
    "required_segments", "segment_labels", "levels", "grading",
    "reportable", "guidance",
}
ALLOWED_GRADING_KEYS = {
    "default_level", "auth_required_downgrade", "conditional_downgrade",
    "pii_bulk_upgrade", "category_defaults",
}
ALLOWED_REPORTABLE_KEYS = {
    "min_severity", "require_evidence", "require_segments", "exclude_keywords",
}
ALLOWED_LEVEL_KEYS = {"rank", "label"}


class StandardError(ValueError):
    """标准文件非法或不能应用。"""


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _builtin_raw():
    raw = json.loads(BUILTIN_FILE.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise StandardError("内置漏洞标准不是 JSON 对象：%s" % BUILTIN_FILE)
    return raw


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _category_defaults_errors(mapping, where="grading.category_defaults"):
    errors = []
    if not isinstance(mapping, dict):
        return ["%s 必须是对象（分类 → 等级）" % where]
    for key, val in mapping.items():
        k = str(key or "").strip().lower()
        if not k:
            errors.append("%s 不允许空分类名" % where)
            continue
        if len(k) > 80:
            errors.append("%s 分类名过长：%s" % (where, k[:30]))
        if str(val or "").strip().lower() not in SEVERITIES:
            errors.append("%s[%s] 非法等级 %r（允许：%s）"
                          % (where, k, val, "/".join(SEVERITIES)))
    return errors


def _overlay_errors(doc):
    """校验用户提供的“覆盖层”字段（允许只写部分字段）。"""
    if not isinstance(doc, dict):
        return ["漏洞标准必须是 JSON 对象"]
    errors = []
    unknown = sorted(set(doc) - ALLOWED_TOP_KEYS)
    if unknown:
        errors.append("未知字段：%s（允许字段：%s）"
                      % (", ".join(unknown), ", ".join(sorted(ALLOWED_TOP_KEYS))))
    if str(doc.get("schema") or "").strip() != SCHEMA:
        errors.append("schema 必须是 %s（当前：%r）" % (SCHEMA, doc.get("schema")))
    if "id" in doc:
        sid = str(doc.get("id") or "").strip()
        if not re.match(r"^[a-z0-9][a-z0-9._-]{0,63}$", sid):
            errors.append("id 只允许 1-64 位小写字母/数字/._-")
    if "name" in doc:
        nm = str(doc.get("name") or "").strip()
        if not nm or len(nm) > 120:
            errors.append("name 必须为 1-120 个字符")
    if "version" in doc:
        ve = str(doc.get("version") or "").strip()
        if not ve or len(ve) > 40:
            errors.append("version 必须为 1-40 个字符")
    if "description" in doc and len(str(doc.get("description") or "")) > 4000:
        errors.append("description 超过 4000 字符")
    if "guidance" in doc and len(str(doc.get("guidance") or "")) > 4000:
        errors.append("guidance 超过 4000 字符")
    if "based_on" in doc and len(str(doc.get("based_on") or "")) > 80:
        errors.append("based_on 超过 80 字符")
    if "required_segments" in doc:
        segs = doc.get("required_segments")
        if not isinstance(segs, list):
            errors.append("required_segments 必须是字符串数组")
        else:
            seen = set()
            for item in segs:
                s = str(item or "").strip().lower()
                if s not in SEGMENTS:
                    errors.append("required_segments 含未知段 %r（允许：%s）"
                                  % (item, "/".join(SEGMENTS)))
                elif s in seen:
                    errors.append("required_segments 重复：%s" % s)
                seen.add(s)
    if "segment_labels" in doc:
        labels = doc.get("segment_labels")
        if not isinstance(labels, dict):
            errors.append("segment_labels 必须是对象")
        else:
            for k, v in labels.items():
                if str(k or "").strip().lower() not in SEGMENTS:
                    errors.append("segment_labels 含未知段：%s" % k)
                if not str(v or "").strip() or len(str(v)) > 40:
                    errors.append("segment_labels[%s] 必须为 1-40 个字符" % k)
    if "levels" in doc:
        levels = doc.get("levels")
        if not isinstance(levels, dict):
            errors.append("levels 必须是对象")
        else:
            for k, v in levels.items():
                lk = str(k or "").strip().lower()
                if lk not in SEVERITIES:
                    errors.append("levels 含未知等级 %r（允许：%s）"
                                  % (k, "/".join(SEVERITIES)))
                    continue
                if not isinstance(v, dict):
                    errors.append("levels[%s] 必须是对象" % lk)
                    continue
                extra = sorted(set(v) - ALLOWED_LEVEL_KEYS)
                if extra:
                    errors.append("levels[%s] 未知字段：%s" % (lk, ", ".join(extra)))
                if "label" in v:
                    lab = str(v.get("label") or "").strip()
                    if not lab or len(lab) > 20:
                        errors.append("levels[%s].label 必须为 1-20 个字符" % lk)
                if "rank" in v and not _is_int(v.get("rank")):
                    errors.append("levels[%s].rank 必须是整数" % lk)
    if "grading" in doc:
        grading = doc.get("grading")
        if not isinstance(grading, dict):
            errors.append("grading 必须是对象")
        else:
            extra = sorted(set(grading) - ALLOWED_GRADING_KEYS)
            if extra:
                errors.append("grading 未知字段：%s" % ", ".join(extra))
            if "default_level" in grading:
                if str(grading.get("default_level") or "").strip().lower() not in SEVERITIES:
                    errors.append("grading.default_level 非法（允许：%s）"
                                  % "/".join(SEVERITIES))
            for key in ("auth_required_downgrade", "conditional_downgrade",
                        "pii_bulk_upgrade"):
                if key in grading:
                    val = grading.get(key)
                    if not _is_int(val) or val < 0 or val > 4:
                        errors.append("grading.%s 必须是 0..4 的整数" % key)
            if "category_defaults" in grading:
                errors.extend(_category_defaults_errors(grading.get("category_defaults")))
    if "reportable" in doc:
        rep = doc.get("reportable")
        if not isinstance(rep, dict):
            errors.append("reportable 必须是对象")
        else:
            extra = sorted(set(rep) - ALLOWED_REPORTABLE_KEYS)
            if extra:
                errors.append("reportable 未知字段：%s" % ", ".join(extra))
            if "min_severity" in rep:
                if str(rep.get("min_severity") or "").strip().lower() not in SEVERITIES:
                    errors.append("reportable.min_severity 非法（允许：%s）"
                                  % "/".join(SEVERITIES))
            for key in ("require_evidence", "require_segments"):
                if key in rep and not isinstance(rep.get(key), bool):
                    errors.append("reportable.%s 必须是布尔值" % key)
            if "exclude_keywords" in rep:
                kws = rep.get("exclude_keywords")
                if not isinstance(kws, list):
                    errors.append("reportable.exclude_keywords 必须是字符串数组")
                else:
                    if len(kws) > 200:
                        errors.append("reportable.exclude_keywords 最多 200 项")
                    for kw in kws:
                        s = str(kw or "").strip()
                        if not s or len(s) > 80:
                            errors.append("reportable.exclude_keywords 每项需为 1-80 个字符")
    return errors


def normalize_document(doc):
    """把用户覆盖层合并到内置 DSH 标准上，返回 (完整标准, 错误列表)。"""
    errors = _overlay_errors(doc)
    if errors:
        return None, errors
    base = _builtin_raw()
    out = copy.deepcopy(base)
    for key in ("id", "name", "version", "description", "guidance"):
        if key in doc:
            out[key] = str(doc.get(key) or "").strip()
    if "required_segments" in doc:
        out["required_segments"] = [str(x).strip().lower() for x in doc["required_segments"]]
    else:
        out["required_segments"] = list(base.get("required_segments") or SEGMENTS)
    labels = dict(DEFAULT_SEGMENT_LABELS)
    labels.update(base.get("segment_labels") or {})
    if "segment_labels" in doc:
        for k, v in doc["segment_labels"].items():
            labels[str(k).strip().lower()] = str(v).strip()
    out["segment_labels"] = {k: labels.get(k, DEFAULT_SEGMENT_LABELS[k]) for k in SEGMENTS}
    levels = copy.deepcopy(base.get("levels") or {})
    for sev in SEVERITIES:
        levels.setdefault(sev, {"rank": SEVERITY_RANK[sev], "label": sev})
    if "levels" in doc:
        for k, v in doc["levels"].items():
            lk = str(k).strip().lower()
            levels[lk] = dict(levels.get(lk) or {})
            if "label" in v:
                levels[lk]["label"] = str(v["label"]).strip()
            if "rank" in v:
                levels[lk]["rank"] = int(v["rank"])
    out["levels"] = levels
    grading = copy.deepcopy(base.get("grading") or {})
    grading.setdefault("default_level", "medium")
    grading.setdefault("category_defaults", {})
    grading.setdefault("auth_required_downgrade", 1)
    grading.setdefault("conditional_downgrade", 1)
    grading.setdefault("pii_bulk_upgrade", 1)
    if "grading" in doc:
        g_in = doc["grading"]
        for key in ("default_level",):
            if key in g_in:
                grading[key] = str(g_in[key]).strip().lower()
        for key in ("auth_required_downgrade", "conditional_downgrade",
                    "pii_bulk_upgrade"):
            if key in g_in:
                grading[key] = int(g_in[key])
        if "category_defaults" in g_in:
            cats = {str(k).strip().lower(): str(v).strip().lower()
                    for k, v in (grading.get("category_defaults") or {}).items()}
            for k, v in g_in["category_defaults"].items():
                cats[str(k).strip().lower()] = str(v).strip().lower()
            grading["category_defaults"] = cats
    out["grading"] = grading
    reportable = {
        "min_severity": "low",
        "require_evidence": True,
        "require_segments": True,
        "exclude_keywords": [],
    }
    reportable.update(base.get("reportable") or {})
    if "reportable" in doc:
        r_in = doc["reportable"]
        for key in ("min_severity", "require_evidence", "require_segments"):
            if key in r_in:
                reportable[key] = (str(r_in[key]).strip().lower()
                                   if key == "min_severity" else bool(r_in[key]))
        if "exclude_keywords" in r_in:
            seen = []
            for kw in r_in["exclude_keywords"]:
                s = str(kw or "").strip()
                if s and s not in seen:
                    seen.append(s)
            reportable["exclude_keywords"] = seen
    out["reportable"] = reportable
    out["schema"] = SCHEMA
    out["based_on"] = str(doc.get("based_on") or "dsh@%s" % (base.get("version") or "1.0"))
    errors2 = []
    if reportable.get("require_segments") and not out.get("required_segments"):
        errors2.append("reportable.require_segments=true 时 required_segments 不能为空")
    if str(out.get("id") or "") == "dsh" and str(out.get("version") or "") == str(base.get("version") or ""):
        # 允许用户写不修改 id 的覆盖层（自定义阈值），不强制改 id；只做提示性约束之外不报错。
        pass
    if errors2:
        return None, errors2
    return out, []


def builtin():
    """返回内置 DSH 标准（完整、深拷贝）。"""
    raw = _builtin_raw()
    norm, errors = normalize_document(raw)
    if errors:
        raise StandardError("内置漏洞标准非法：%s" % "; ".join(errors))
    return norm


def standard_path(target):
    return Path(target) / STANDARD_FILENAME


def resolve(target):
    """读取目标当前生效标准；自定义文件非法时回退内置并返回 error。"""
    path = standard_path(target)
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            norm, errors = normalize_document(raw)
            if errors:
                raise StandardError("; ".join(errors))
            return {"standard": norm, "source": "custom", "path": str(path), "error": ""}
        except Exception as exc:  # noqa: BLE001
            return {"standard": builtin(), "source": "builtin-fallback",
                    "path": str(path), "error": "自定义漏洞标准无效，已回退内置 DSH 标准：%s" % exc}
    return {"standard": builtin(), "source": "builtin", "path": "", "error": ""}


def summary(target, info=None):
    info = info or resolve(target)
    std = info["standard"]
    return {
        "schema": std.get("schema") or SCHEMA,
        "id": str(std.get("id") or ""),
        "name": str(std.get("name") or ""),
        "version": str(std.get("version") or ""),
        "description": str(std.get("description") or ""),
        "guidance": str(std.get("guidance") or ""),
        "source": info.get("source") or "builtin",
        "path": info.get("path") or "",
        "error": info.get("error") or "",
        "is_custom": info.get("source") == "custom",
        "required_segments": list(std.get("required_segments") or []),
        "segment_labels": dict(std.get("segment_labels") or {}),
        "levels": {k: dict((std.get("levels") or {}).get(k) or {}) for k in SEVERITIES},
        "grading": copy.deepcopy(std.get("grading") or {}),
        "reportable": copy.deepcopy(std.get("reportable") or {}),
    }


def _atomic_write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp.%d" % os.getpid())
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _audit(target, action, by, info):
    try:
        ops = Path(target) / "ops"
        ops.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts": _now(), "action": action, "by": str(by or "user"),
            "standard": {
                "id": info.get("id") or "",
                "name": info.get("name") or "",
                "version": info.get("version") or "",
                "source": info.get("source") or "",
                "sha256": info.get("sha256") or "",
            },
        }
        with open(ops / "standard-audit.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _reload_views(target):
    try:
        state.export(target)
        return True
    except Exception:
        return False


def set_custom(target, standard, by="user", reexport=True):
    """校验并写入目标级自定义标准（完整展开后保存）。"""
    target = Path(target)
    if not target.is_dir():
        raise StandardError("目标目录不存在：%s" % target)
    if isinstance(standard, str):
        try:
            standard = json.loads(standard)
        except Exception as exc:  # noqa: BLE001
            raise StandardError("标准 JSON 无法解析：%s" % exc)
    norm, errors = normalize_document(standard)
    if errors:
        raise StandardError("INVALID_STANDARD: " + "; ".join(errors))
    path = standard_path(target)
    _atomic_write_json(path, norm)
    raw_bytes = path.read_bytes()
    info = summary(target)
    info["sha256"] = hashlib.sha256(raw_bytes).hexdigest()
    _audit(target, "set", by, info)
    if reexport:
        _reload_views(target)
    out = summary(target)
    out["sha256"] = info["sha256"]
    return {"ok": True, "action": "set", "standard": out}


def reset_custom(target, by="user", reexport=True):
    target = Path(target)
    if not target.is_dir():
        raise StandardError("目标目录不存在：%s" % target)
    path = standard_path(target)
    removed = False
    if path.exists():
        path.unlink()
        removed = True
    info = summary(target)
    _audit(target, "reset", by, info)
    if reexport:
        _reload_views(target)
    return {"ok": True, "action": "reset", "removed": removed, "standard": info}


def validate_input(standard):
    """供 DSH 工具/CLI validate 使用：只校验不写盘。"""
    if isinstance(standard, str):
        try:
            standard = json.loads(standard)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "valid": False, "errors": ["标准 JSON 无法解析：%s" % exc]}
    norm, errors = normalize_document(standard)
    if errors:
        return {"ok": False, "valid": False, "errors": errors}
    return {"ok": True, "valid": True, "errors": [], "standard": norm}


# ---------------------------------------------------------------------------
# Gate evaluation (parallel to reporting.edusrc.evaluate, but standard-driven)
# ---------------------------------------------------------------------------
def _ev_list(f):
    ev = f.get("evidence")
    if ev is None:
        ev = f.get("evidence_json") or "[]"
    if isinstance(ev, str):
        try:
            ev = json.loads(ev)
        except Exception:
            ev = [ev] if ev.strip() else []
    if not isinstance(ev, list):
        ev = [ev] if ev else []
    return [str(x).strip() for x in ev if str(x).strip()]


def _evidence_ok(target, f):
    ev = _ev_list(f)
    if not ev:
        return False, ["evidence_json 为空：没有可复现快照"]
    missing = []
    escaped = []
    for item in ev:
        for rel in str(item or "").split(","):
            rel = rel.strip()
            if not rel:
                continue
            try:
                norm = target_paths.safe_rel(target, rel)
            except ValueError:
                escaped.append(str(rel))
                continue
            if not norm or not (Path(target) / norm).exists():
                missing.append(str(rel))
    if escaped:
        return False, ["证据路径越出 target 根目录：%s" % ", ".join(escaped)]
    if missing:
        return False, ["证据路径不存在：%s" % ", ".join(missing)]
    return True, []


def _gate_dict(f):
    gate = f.get("gate")
    if isinstance(gate, dict) and gate:
        return gate
    raw = f.get("gate_json")
    if isinstance(raw, dict):
        return raw
    try:
        gate = json.loads(raw or "{}")
    except Exception:
        gate = {}
    return gate if isinstance(gate, dict) else {}


def _segments(f, required=None):
    gate = _gate_dict(f)
    seg = gate.get("segments") or {}
    if not isinstance(seg, dict):
        seg = {}
    note = str(f.get("note") or "")
    out = {}
    keys = required if required is not None else SEGMENTS
    for k in keys:
        if k not in SEGMENTS:
            continue
        out[k] = str(seg.get(k) or "").strip()
        if not out[k]:
            m = re.search(r"(?i)\b%s\s*[:=]\s*([^;；,，\n]+)" % re.escape(k), note)
            if m and m.group(1).strip():
                out[k] = "note:%s" % m.group(1).strip()
    return out


def _pii_level(f):
    gate = _gate_dict(f)
    if gate.get("pii_level"):
        return str(gate["pii_level"]).strip().lower()
    note = str(f.get("note") or "")
    if "批量" in note or "bulk" in note.lower():
        return "bulk"
    if "pii" in note.lower():
        return "single"
    return "none"


def _category_lookup(category, defaults):
    cat = str(category or "").strip().lower()
    if not cat:
        return None
    cands = [cat, cat.replace("_", "-"), cat.replace("-", "_"),
             cat.replace(" ", "-"), cat.replace(" ", "_")]
    if "." in cat:
        cands.append(cat.split(".", 1)[0])
    if "/" in cat:
        cands.append(cat.split("/", 1)[0])
    for c in list(cands):
        if c in defaults:
            return str(defaults[c]).strip().lower()
    return None


def _shift_level(level, delta):
    idx = SEVERITY_RANK.get(str(level or "").strip().lower(), SEVERITY_RANK["medium"])
    idx = max(0, min(len(SEVERITIES) - 1, idx + int(delta)))
    return SEVERITIES[idx]


def _auto_severity(f, std):
    grading = std.get("grading") or {}
    category = str(f.get("category") or f.get("vulnclass") or f.get("test_class") or "").lower()
    defaults = grading.get("category_defaults") or {}
    base = _category_lookup(category, defaults) or str(grading.get("default_level") or "medium").lower()
    if base not in SEVERITY_RANK:
        base = "medium"
    idx = SEVERITY_RANK[base]
    if bool(f.get("auth_required")):
        idx -= int(grading.get("auth_required_downgrade") or 0)
    if bool(f.get("conditional")):
        idx -= int(grading.get("conditional_downgrade") or 0)
    pii = _pii_level(f)
    if pii == "bulk":
        idx += int(grading.get("pii_bulk_upgrade") or 0)
    idx = max(0, min(len(SEVERITIES) - 1, idx))
    return SEVERITIES[idx], base, pii


def conclusion_for(status, evidence_ok=True):
    st = str(status or "").strip().lower()
    if st == "ruled_out":
        return "ruled_out"
    if st == "confirmed":
        return "vuln" if evidence_ok else "inconclusive"
    return "inconclusive"


def evaluate(target, f, info=None):
    """按目标当前生效标准计算 finding 的 reportable / severity / conclusion。"""
    info = info or resolve(target)
    std = info["standard"]
    f = dict(f or {})
    reasons = []
    warnings = []
    if info.get("error"):
        warnings.append(info["error"])
    status = str(f.get("status") or "")
    if status != "confirmed":
        reasons.append("status=%s：未 confirmed，不产生可报告结论" % status)
    ok_ev, ev_reasons = _evidence_ok(target, f)
    reportable_cfg = std.get("reportable") or {}
    require_ev = bool(reportable_cfg.get("require_evidence", True))
    require_seg = bool(reportable_cfg.get("require_segments", True))
    if require_ev:
        reasons.extend(ev_reasons)

    required_segs = list(std.get("required_segments") or [])
    seg = _segments(f, required=SEGMENTS)
    missing = [k for k in required_segs if not seg.get(k)] if require_seg else []
    if missing:
        labels = std.get("segment_labels") or {}
        reasons.append(
            "三段证据不齐：%s（缺段只能是 open_proof_gap，不能写可利用；用 "
            "body record --kind finding --id <id> --append-evidence %s 补齐）"
            % (", ".join("%s=%s" % (k, labels.get(k, k)) for k in missing),
               " --append-evidence ".join("%s=<证据/说明>" % k for k in missing))
        )

    category = str(f.get("category") or f.get("vulnclass") or "other").lower()
    title_note = ("%s %s %s" % (f.get("title") or "", f.get("note") or "",
                                f.get("summary") or "")).lower()
    excluded = ""
    for kw in reportable_cfg.get("exclude_keywords") or []:
        w = str(kw or "").strip()
        if w and w.lower() in title_note:
            excluded = w
            reasons.append("命中自定义标准排除词：%s（按当前标准不收录，先补真实影响或调整标准）" % w)
            break

    severity_auto, base_level, pii = _auto_severity(f, std)
    if bool(f.get("auth_required")):
        reasons.append("定级调整：需要认证，按标准下调 %s 档" % (std.get("grading") or {}).get("auth_required_downgrade", 0))
    if bool(f.get("conditional")):
        reasons.append("定级调整：利用条件受限，按标准下调 %s 档" % (std.get("grading") or {}).get("conditional_downgrade", 0))
    if pii == "bulk" and int((std.get("grading") or {}).get("pii_bulk_upgrade") or 0):
        reasons.append("定级调整：批量敏感数据（pii_level=bulk），按标准上调 %s 档"
                       % (std.get("grading") or {}).get("pii_bulk_upgrade", 0))

    min_sev = str(reportable_cfg.get("min_severity") or "low").strip().lower()
    if min_sev not in SEVERITY_RANK:
        min_sev = "low"
    if SEVERITY_RANK[severity_auto] < SEVERITY_RANK[min_sev]:
        reasons.append("等级 %s 低于可报告最低等级 %s（按当前标准不进入可报告清单）"
                       % (severity_auto, min_sev))

    reportable = bool(
        status == "confirmed"
        and (ok_ev or not require_ev)
        and (not missing)
        and not excluded
        and SEVERITY_RANK[severity_auto] >= SEVERITY_RANK[min_sev]
    )
    if not reportable and not reasons:
        reasons.append("不满足可报告条件")

    old_sev = str(f.get("severity") or "").strip()
    declared = str(f.get("severity_declared") or "").strip()
    if not declared:
        declared = old_sev or severity_auto
    reviewed = str(f.get("severity_reviewed") or "").strip()
    locked = bool(f.get("severity_locked"))
    if declared not in SEVERITY_RANK:
        declared = severity_auto
    if reviewed and reviewed not in SEVERITY_RANK:
        reviewed = ""
    levels = std.get("levels") or {}
    if locked and old_sev in SEVERITY_RANK:
        severity_final = old_sev
        reason = "locked: 人工/Leader 已锁定定级=%s，标准自动规则(%s)不覆盖" % (old_sev, severity_auto)
    elif reportable:
        severity_final = severity_auto
        reason = "auto: reportable=true，按标准 %s@%s 分类基级=%s 计算为 %s" % (
            std.get("id") or "dsh", std.get("version") or "1.0", base_level, severity_auto)
    else:
        severity_final = old_sev or severity_auto
        reason = "keep: reportable=false，保留原 severity=%s（无原值回退 auto=%s）" % (old_sev or "-", severity_auto)
    if severity_final not in SEVERITY_RANK:
        severity_final = severity_auto
    diffs = []
    if declared and declared != severity_auto:
        diffs.append({"stage": "declared->auto", "from": declared, "to": severity_auto})
    if reviewed and reviewed != severity_final:
        diffs.append({"stage": "reviewed->final", "from": reviewed, "to": severity_final})
    if old_sev and old_sev != severity_final:
        diffs.append({"stage": "previous->final", "from": old_sev, "to": severity_final})
    try:
        _old_audit = json.loads(f.get("severity_audit_json") or "{}")
    except Exception:
        _old_audit = {}
    audit = {
        "declared": declared,
        "reviewed": reviewed or declared,
        "auto": severity_auto,
        "final": severity_final,
        "locked": locked,
        "changed": bool(declared != severity_final),
        "reason": reason,
        "rule_source": "reporting.standard:%s@%s(%s)" % (
            std.get("id") or "dsh", std.get("version") or "1.0",
            info.get("source") or "builtin"),
        "differences": diffs,
        "computed_at": _now(),
    }
    if isinstance(_old_audit, dict) and _old_audit.get("lock_history"):
        audit["lock_history"] = list(_old_audit.get("lock_history") or [])[-20:]
    conclusion = conclusion_for(status, ok_ev if require_ev else True)
    grade_label = str((levels.get(severity_final) or {}).get("label") or severity_final)
    missing_fix = ""
    if missing:
        missing_fix = ("python body.py --target %s --role Body record --kind finding "
                       "--id %s %s"
                       % (target, f.get("id") or "<finding_id>",
                          " ".join("--append-evidence %s=<证据/说明>" % k for k in missing)))
    return {
        "ok": True,
        "finding_id": str(f.get("id") or ""),
        "status": status,
        "conclusion": conclusion,
        "reportable": reportable,
        "severity": severity_final,
        "severity_auto": severity_auto,
        "severity_final": severity_final,
        "severity_declared": declared,
        "severity_reviewed": reviewed or declared,
        "severity_locked": locked,
        "severity_reason": reason,
        "severity_diff": diffs,
        "severity_audit": audit,
        "grade": grade_label,
        "category": category,
        "pii_level": pii,
        "segments": seg,
        "required_segments": required_segs,
        "missing_segments": missing,
        "missing_fix": missing_fix,
        "reasons": reasons,
        "warnings": warnings,
        "standard": {
            "id": std.get("id") or "dsh",
            "name": std.get("name") or "",
            "version": std.get("version") or "1.0",
            "source": info.get("source") or "builtin",
            "path": info.get("path") or "",
        },
        "target": str(target),
    }


def enrich_findings(target, rows, info=None):
    """把实时标准判定合并进 findings 行（供 state.export / reporting.collect / dashboard 共用）。"""
    info = info or resolve(target)
    out = []
    for row in rows or []:
        f = dict(row or {})
        res = evaluate(target, f, info=info)
        f["reportable"] = bool(res["reportable"])
        f["severity_auto"] = res["severity_auto"]
        f["severity_final"] = res["severity_final"]
        f["severity"] = res["severity_final"]
        f["severity_declared"] = res.get("severity_declared") or ""
        f["severity_reviewed"] = res.get("severity_reviewed") or ""
        f["severity_locked"] = bool(res.get("severity_locked"))
        f["severity_reason"] = res.get("severity_reason") or ""
        f["severity_diff"] = list(res.get("severity_diff") or [])
        f["severity_audit"] = res.get("severity_audit") or {}
        f["conclusion"] = res["conclusion"]
        f["grade"] = res["grade"]
        f["missing_segments"] = list(res["missing_segments"])
        f["reportable_reasons"] = list(res["reasons"])
        f["missing_fix"] = res["missing_fix"]
        f["gate"] = res
        f["gate_json"] = json.dumps(res, ensure_ascii=False)
        out.append(f)
    return out


def _finding(target, finding_id):
    conn = state.connect(target)
    try:
        row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def gate(target, finding_id, write_state=True):
    f = _finding(target, finding_id)
    if not f:
        return {"ok": False, "error": "finding 不存在：%s" % finding_id,
                "finding_id": finding_id, "reportable": False}
    result = evaluate(target, f)
    if write_state:
        conn = state.connect(target)
        try:
            conn.execute(
                "UPDATE findings SET severity=?, severity_auto=?, severity_final=?, "
                "severity_declared=?, severity_reviewed=?, severity_locked=?, "
                "severity_audit_json=?, conclusion=?, reportable=?, gate_json=?, "
                "missing_segments_json=?, updated_at=? WHERE id=?",
                (result["severity_final"], result["severity_auto"],
                 result["severity_final"],
                 result.get("severity_declared") or "",
                 result.get("severity_reviewed") or "",
                 1 if result.get("severity_locked") else 0,
                 json.dumps(result.get("severity_audit") or {}, ensure_ascii=False),
                 result["conclusion"],
                 1 if result["reportable"] else 0,
                 json.dumps(result, ensure_ascii=False),
                 json.dumps(result["missing_segments"], ensure_ascii=False),
                 state.now(), finding_id))
            conn.commit()
        finally:
            conn.close()
        state.export(target)
        result["state_written"] = True
    else:
        result["state_written"] = False
    return result


def set_severity_lock(target, finding_id, severity="", locked=True, by="Leader"):
    f = _finding(target, finding_id)
    if not f:
        return {"ok": False, "error": "finding 不存在：%s" % finding_id}
    sev = str(severity or "").strip().lower()
    if locked and sev and sev not in SEVERITY_RANK:
        return {"ok": False, "error": "非法 severity: %r" % severity,
                "allowed": list(SEVERITIES)}
    conn = state.connect(target)
    try:
        cur = conn.execute("SELECT severity_final, severity, severity_audit_json FROM findings WHERE id=?",
                           (finding_id,)).fetchone()
        base = sev or str((cur["severity_final"] if cur else "") or (cur["severity"] if cur else "") or "")
        old = {}
        try:
            old = json.loads((cur["severity_audit_json"] if cur else "") or "{}")
        except Exception:
            old = {}
        hist = list(old.get("lock_history") or [])
        hist.append({"at": _now(), "by": str(by or ""), "locked": bool(locked), "severity": base})
        old["lock_history"] = hist[-20:]
        old["locked"] = bool(locked)
        old["locked_by"] = str(by or "") if locked else ""
        conn.execute(
            "UPDATE findings SET severity=?, severity_final=?, severity_locked=?, "
            "severity_audit_json=?, updated_at=? WHERE id=?",
            (base, base, 1 if locked else 0, json.dumps(old, ensure_ascii=False),
             state.now(), finding_id))
        conn.commit()
    finally:
        conn.close()
    res = gate(target, finding_id)
    res["lock_set"] = {"locked": bool(locked), "severity": base, "by": str(by or "")}
    return res


def main():
    ap = argparse.ArgumentParser(description="Armament DSH 漏洞标准：查看/校验/设置/重置（目标级 vuln-standard.json）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--by", default="user")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("show", help="显示当前生效标准")
    sub.add_parser("summary", help="显示精简状态（供脚本/界面使用）")
    pv = sub.add_parser("validate", help="校验标准 JSON 文件或 --json")
    pv.add_argument("--file", default="")
    pv.add_argument("--json", default="")
    ps = sub.add_parser("set", help="设置目标级自定义标准（文件或 --json；覆盖层会自动继承 DSH 默认值）")
    ps.add_argument("--file", default="")
    ps.add_argument("--json", default="")
    sub.add_parser("reset", help="删除目标级自定义标准，恢复内置 DSH 默认")
    pe = sub.add_parser("eval", help="仅计算某个 finding 的判定，不写库")
    pe.add_argument("--finding-id", required=True)
    pl = sub.add_parser("lock", help="显式锁定/解除 finding 定级")
    pl.add_argument("--finding-id", required=True)
    pl.add_argument("--severity", default="", choices=["", *SEVERITIES])
    pl.add_argument("--unlock", action="store_true")
    args = ap.parse_args()
    target = Path(args.target)
    if args.cmd == "show":
        out = summary(target)
        out["effective"] = resolve(target)["standard"]
    elif args.cmd == "summary":
        out = summary(target)
    elif args.cmd == "validate":
        if args.file:
            try:
                payload = json.loads(Path(args.file).read_text(encoding="utf-8"))
            except Exception as exc:  # noqa: BLE001
                out = {"ok": False, "valid": False, "errors": ["读取/解析失败：%s" % exc]}
            else:
                out = validate_input(payload)
        else:
            out = validate_input(args.json or "{}")
    elif args.cmd == "set":
        if args.file:
            payload = json.loads(Path(args.file).read_text(encoding="utf-8"))
        else:
            payload = args.json or ""
        try:
            out = set_custom(target, payload, by=args.by)
        except StandardError as exc:
            out = {"ok": False, "error": str(exc)}
    elif args.cmd == "reset":
        out = reset_custom(target, by=args.by)
    elif args.cmd == "eval":
        f = _finding(target, args.finding_id)
        if not f:
            out = {"ok": False, "error": "finding 不存在：%s" % args.finding_id}
        else:
            out = evaluate(target, f)
    elif args.cmd == "lock":
        out = set_severity_lock(target, args.finding_id, severity=args.severity,
                                locked=not args.unlock, by=args.by)
    else:
        out = {"ok": False, "error": "未知子命令"}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out.get("ok", True) else 1


if __name__ == "__main__":
    sys.exit(main())