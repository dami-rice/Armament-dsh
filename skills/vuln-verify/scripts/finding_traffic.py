#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""finding 证据绑定检查器（合法授权安全测试框架组件）。

纯本地核对：读 finding 的 evidence / evidence_json / traffic_refs，
到 target_dir 的 traffic.jsonl 与 evidence/{action,req,resp}/ 里核对
引用是否真实存在，并核对证据三件套完整性，输出核对报告（JSON）。

硬约束：
  1. 纯本地文件操作，不 import urllib / socket / requests，不发任何网络请求。
  2. 拒绝越界引用：finding 指向的文件必须位于 target_dir 之内。
  3. "仅有摘要无 req/resp 原文" 明确标注为不完整证据，不混同于完整证据。

用法：
  python3 finding_traffic.py <finding.json> <target_dir>
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path


# 证据三件套：action(JSON) / req(TXT) / resp(TXT)
TRIPLE_KEYS = ("action", "req", "resp")

# 可能承载证据引用的字段名
REF_FIELD_KEYS = {
    "traffic_refs", "evidence_refs", "refs", "artifacts", "evidence",
    "evidence_json", "cards", "snapshots", "raw", "request_ref", "response_ref",
}

# 可能单独给出 hash 的字段名（框架里证据文件名就是 12 位 sha256 前缀）
HASH_FIELD_KEYS = {"sha", "hash", "evidence_id", "action_id", "digest"}

# 摘要型证据串的显著特征：只有 status / bytes 这类数字，没有原文
SUMMARY_PATTERN = re.compile(
    r"(?i)\b(?:status|status_code|http_status|bytes|byte_count|length|size)\s*[:=]"
)


# ---------------------------------------------------------------- 通用工具

def _log(msg):
    """报告写 stdout，进度与告警写 stderr。"""
    sys.stderr.write("[finding_traffic] %s\n" % msg)


def _load_json(path):
    """读取 JSON 文件，失败时抛出带上下文的异常。"""
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _hash_value(value):
    """若字符串是 8~64 位十六进制 hash（可带 sha256: 前缀），返回该 hash。"""
    text = str(value).strip()
    if text.lower().startswith("sha256:"):
        text = text.split(":", 1)[1]
    return text if re.fullmatch(r"[0-9a-fA-F]{8,64}", text) else None


def _looks_like_summary(value):
    """判断一个证据串是否只是摘要而无原文。"""
    return bool(SUMMARY_PATTERN.search(str(value)))


def _stringify_brief(value, limit=160):
    """把任意证据值压成短字符串，仅用于报告展示。"""
    if isinstance(value, (dict, list)):
        try:
            text = json.dumps(value, ensure_ascii=False)
        except Exception:
            text = str(value)
    else:
        text = str(value)
    return text[:limit]


def _split_refs(value):
    """把一个字段值拆成引用字符串列表（兼容 JSON 字符串 / 列表）。"""
    if isinstance(value, (list, tuple)):
        result = []
        for item in value:
            result.extend(_split_refs(item))
        return result
    if not isinstance(value, str):
        return []
    text = value.strip()
    if not text:
        return []
    if text.startswith(("[", "{")):
        try:
            parsed = json.loads(text)
        except Exception:
            return [text]
        if isinstance(parsed, (list, tuple)):
            return [str(item) for item in parsed if isinstance(item, str)]
        if isinstance(parsed, dict):
            result = []
            for key in REF_FIELD_KEYS:
                item = parsed.get(key)
                if isinstance(item, str):
                    result.append(item)
                elif isinstance(item, (list, tuple)):
                    result.extend(str(x) for x in item if isinstance(x, str))
            return result
    return [text]


# ---------------------------------------------------------------- 引用抽取

def _append_ref(refs, value, source):
    """按字符串形态归类并登记一条引用。"""
    if _looks_like_summary(value):
        refs.append({"type": "summary", "value": value, "source": source})
    elif _hash_value(value):
        refs.append({"type": "hash", "value": value, "source": source})
    else:
        refs.append({"type": "ref", "value": value, "source": source})


def _walk_refs(obj, refs, depth=0, source="root"):
    """递归遍历 finding，抽取所有引用与三件套声明。"""
    if depth > 8 or obj is None:
        return

    if isinstance(obj, dict):
        # 结构化三件套声明：{"action": "...", "req": "...", "resp": "..."}
        triple = {}
        for key in TRIPLE_KEYS:
            value = obj.get(key)
            if isinstance(value, str) and value.strip():
                triple[key] = value.strip()
        if triple:
            refs.append({"type": "triple", "value": triple, "source": source})

        for key, value in obj.items():
            low = str(key).lower()
            if low in REF_FIELD_KEYS:
                for item in _split_refs(value):
                    _append_ref(refs, item, str(key))
            elif low in HASH_FIELD_KEYS and isinstance(value, str):
                if _hash_value(value):
                    refs.append({"type": "hash", "value": value, "source": str(key)})
            elif isinstance(value, (dict, list)):
                _walk_refs(value, refs, depth + 1, "%s.%s" % (source, key))
        return

    if isinstance(obj, (list, tuple)):
        for item in obj:
            _walk_refs(item, refs, depth + 1, source)
        return

    if isinstance(obj, str):
        _append_ref(refs, obj.strip(), source)


# ---------------------------------------------------------------- 本地文件索引

def _safe_path(target, rel):
    """解析相对路径，拒绝逃出 target_dir 的越界引用。"""
    text = str(rel).strip().replace("\\", "/")
    text = re.sub(r"^\./", "", text)
    if not text:
        return None
    candidate = Path(text)
    if not candidate.is_absolute():
        candidate = target / candidate
    try:
        resolved = candidate.resolve()
        root = target.resolve()
        if os.path.commonpath([str(root), str(resolved)]) != str(root):
            _log("拒绝越界引用：%s" % rel)
            return None
        return resolved
    except (ValueError, OSError):
        return None


def _build_index(target):
    """扫描 target_dir，建立文件 / stem / traffic 行索引。"""
    index = {
        "files": {},
        "stems": {},
        "traffic_lines": {},
        "traffic_by_evidence": {},
        "action_docs": {},
        "warnings": [],
    }
    if not target.is_dir():
        index["warnings"].append("target_dir 不存在或不是目录：%s" % target)
        return index

    traffic = target / "traffic.jsonl"
    if traffic.is_file():
        try:
            for lineno, line in enumerate(
                traffic.read_text(encoding="utf-8", errors="replace").splitlines(), 1
            ):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except Exception:
                    index["warnings"].append("traffic.jsonl 第 %d 行不是合法 JSON" % lineno)
                    continue
                index["traffic_lines"]["traffic.jsonl:%d" % lineno] = record
                evidence = record.get("evidence")
                if isinstance(evidence, str) and evidence:
                    index["traffic_by_evidence"].setdefault(evidence, []).append(
                        (lineno, record)
                    )
        except Exception as exc:
            index["warnings"].append("读取 traffic.jsonl 失败：%s" % exc)

    patterns = (
        "evidence/action/*.json", "evidence/req/*.txt", "evidence/resp/*.txt",
        "evidence/action/**/*.json", "evidence/req/**/*.txt", "evidence/resp/**/*.txt",
    )
    seen = set()
    for pattern in patterns:
        for path in target.glob(pattern):
            if not path.is_file():
                continue
            try:
                rel = path.relative_to(target).as_posix()
            except Exception:
                continue
            if rel in seen:
                continue
            seen.add(rel)
            index["files"][rel] = path
            index["stems"].setdefault(path.stem, []).append(rel)
            if "/action/" in rel and path.suffix.lower() == ".json":
                try:
                    index["action_docs"][rel] = json.loads(
                        path.read_text(encoding="utf-8")
                    )
                except Exception as exc:
                    index["warnings"].append("动作证据不是合法 JSON：%s (%s)" % (rel, exc))
    return index


def _candidates(value, target, index):
    """把一条引用解析成 target_dir 内可能对应的相对路径列表。"""
    if not isinstance(value, str) or not value.strip():
        return []
    text = value.strip().replace("\\", "/")
    text = re.sub(r"^\./", "", text)
    result = []

    direct = _safe_path(target, text)
    if direct is not None and direct.is_file():
        try:
            result.append(direct.relative_to(target.resolve()).as_posix())
        except Exception:
            pass

    digest = _hash_value(text)
    if digest:
        for folder, ext in (("action", ".json"), ("req", ".txt"), ("resp", ".txt")):
            rel = "evidence/%s/%s%s" % (folder, digest, ext)
            if _safe_path(target, rel) is not None and (target / rel).is_file():
                result.append(rel)
        for rel in index["stems"].get(digest, []):
            if rel not in result:
                result.append(rel)

    stem = Path(text).stem
    if stem:
        for rel in index["stems"].get(stem, []):
            if rel not in result:
                result.append(rel)

    return result


def _pick_by_folder(rels, folder):
    """从候选里挑出位于指定证据子目录的那一条。"""
    return next((rel for rel in rels if "/%s/" % folder in rel), None)


# ---------------------------------------------------------------- 单条引用核对

def _check_one(ref, target, index):
    """核对单条引用，返回含 exists / complete / reason 的明细。"""
    detail = {
        "ref": ref.get("value"),
        "source": ref.get("source"),
        "kind": ref.get("type"),
        "exists": False,
        "complete": False,
        "reason": "",
        "files": {"action": None, "req": None, "resp": None},
        "traffic_line": None,
    }
    kind = ref.get("type")

    if kind == "summary":
        detail["reason"] = "仅有摘要无 req/resp 原文（不完整证据）"
        return detail

    if kind == "triple":
        values = ref.get("value") or {}
        missing = []
        for key in TRIPLE_KEYS:
            value = values.get(key)
            rels = _candidates(value, target, index) if value else []
            matched = _pick_by_folder(rels, key) or (rels[0] if rels else None)
            detail["files"][key] = matched
            if not matched:
                missing.append(key)
        detail["exists"] = any(detail["files"].values())
        detail["complete"] = not missing and detail["exists"]
        if not detail["exists"]:
            detail["reason"] = "三件套引用均未在 target_dir 找到"
        elif detail["files"].get("action") and not detail["files"].get("req") \
                and not detail["files"].get("resp"):
            detail["reason"] = "仅有摘要无 req/resp 原文（不完整证据）"
        elif missing:
            detail["reason"] = "证据三件套不齐，缺：%s" % ", ".join(missing)
        else:
            detail["reason"] = "三件套齐全"
        return detail

    value = ref.get("value")

    # traffic.jsonl:N 行号引用
    line_match = re.fullmatch(r"traffic\.jsonl:(\d+)", str(value).strip(), re.I)
    if line_match:
        key = "traffic.jsonl:%s" % line_match.group(1)
        record = index["traffic_lines"].get(key)
        if record is None:
            detail["reason"] = "traffic.jsonl 中不存在该行号"
            return detail
        detail["exists"] = True
        detail["traffic_line"] = key
        evidence = record.get("evidence")
        rels = _candidates(evidence, target, index) if isinstance(evidence, str) else []
        action_rel = _pick_by_folder(rels, "action")
        detail["files"]["action"] = action_rel
        if action_rel:
            stem = Path(action_rel).stem
            detail["files"]["req"] = _pick_by_folder(
                index["stems"].get(stem, []), "req"
            )
            detail["files"]["resp"] = _pick_by_folder(
                index["stems"].get(stem, []), "resp"
            )
        detail["complete"] = all(detail["files"].values())
        detail["reason"] = (
            "traffic 行与证据三件套均已找到" if detail["complete"]
            else "仅有摘要无 req/resp 原文（不完整证据）：traffic 行存在但缺证据三件套"
        )
        return detail

    cands = _candidates(value, target, index)

    # 引用本身是 traffic 记录里的 evidence 值
    if not cands and str(value) in index["traffic_by_evidence"]:
        first_line = index["traffic_by_evidence"][str(value)][0][0]
        detail["exists"] = True
        detail["traffic_line"] = "traffic.jsonl:%d" % first_line
        detail["reason"] = "引用命中 traffic.jsonl 摘要，但无 req/resp 原文（不完整证据）"
        return detail

    if not cands:
        detail["reason"] = "未找到对应文件（相对路径 / hash / 文件名均不匹配）"
        return detail

    detail["exists"] = True
    action_rel = _pick_by_folder(cands, "action")
    anchor = action_rel or cands[0]
    stem = Path(anchor).stem
    detail["files"]["action"] = action_rel or _pick_by_folder(
        index["stems"].get(stem, []), "action"
    )
    detail["files"]["req"] = _pick_by_folder(index["stems"].get(stem, []), "req")
    detail["files"]["resp"] = _pick_by_folder(index["stems"].get(stem, []), "resp")

    detail["complete"] = all(detail["files"].values())
    if detail["complete"]:
        detail["reason"] = "引用存在，证据三件套齐全"
    else:
        missing = [k for k, v in detail["files"].items() if not v]
        detail["reason"] = "仅有摘要无 req/resp 原文（不完整证据）：缺 %s" % ", ".join(missing)
    return detail


# ---------------------------------------------------------------- 主流程

def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="核对 finding 的证据引用是否真实存在（纯本地，不发网络请求）。",
    )
    parser.add_argument("finding", help="finding JSON 文件路径")
    parser.add_argument("target_dir", help="待核对的目标证据目录（含 traffic.jsonl / evidence/）")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)

    try:
        data = _load_json(args.finding)
    except Exception as exc:
        print(json.dumps({
            "schema": "finding-traffic-check/v1",
            "error": "读取 finding 失败：%s" % exc,
            "network_requests": 0,
        }, ensure_ascii=False, indent=2))
        return 2

    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        data = data["findings"][0] if data["findings"] else {}
    if not isinstance(data, dict):
        print(json.dumps({
            "schema": "finding-traffic-check/v1",
            "error": "finding JSON 顶层必须是对象",
            "network_requests": 0,
        }, ensure_ascii=False, indent=2))
        return 2

    target = Path(args.target_dir)
    index = _build_index(target)

    refs = []
    _walk_refs(data, refs)
    if not refs:
        # finding 有证据内容却没有任何可核对的原文引用 -> 摘要型不完整证据
        evidence = data.get("evidence", data.get("evidence_json"))
        if evidence not in (None, "", [], {}, "[]", "{}"):
            refs.append({
                "type": "summary",
                "value": _stringify_brief(evidence),
                "source": "evidence",
            })

    details = [_check_one(ref, target, index) for ref in refs]

    total = len(details)
    valid = sum(1 for item in details if item["exists"])
    missing = total - valid
    summary_only = sum(
        1 for item in details if "仅有摘要无 req/resp 原文" in item["reason"]
    )
    complete = sum(1 for item in details if item["complete"])
    incomplete = total - complete

    report = {
        "schema": "finding-traffic-check/v1",
        "finding_id": data.get("id") or "unknown",
        "target_dir": str(target),
        "network_requests": 0,
        "counts": {
            "total_refs": total,
            "valid_refs": valid,
            "missing_refs": missing,
            "summary_only_refs": summary_only,
            "complete_triples": complete,
            "incomplete_triples": incomplete,
        },
        "evidence_complete": bool(
            total > 0 and missing == 0 and incomplete == 0 and summary_only == 0
        ),
        "details": details,
        "warnings": index["warnings"],
    }

    _log("引用 %d 条：有效 %d / 缺失 %d / 三件套齐全 %d"
         % (total, valid, missing, complete))
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
