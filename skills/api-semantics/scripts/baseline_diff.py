#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""响应差分比较器（合法授权安全测试框架组件）。

比较两个 api_probe.py 生成的 JSON，找出以下维度的差异：
  status / bytes / content-type / Allow 与 WWW-Authenticate 响应头 / 响应体摘要
并给出「是否可能泄露版本或格式信息」的启发式研判。

本脚本只读取本地文件，不发任何网络请求，也不修改输入文件。

用法：
  python3 baseline_diff.py <a.json> <b.json>
"""

import argparse
import hashlib
import json
import re
import sys


# 参与比较的维度及其中文名称
DIMENSIONS = [
    ("status", "状态码"),
    ("bytes", "响应字节数"),
    ("content_type", "Content-Type"),
    ("allow", "Allow 响应头"),
    ("www_authenticate", "WWW-Authenticate 响应头"),
    ("body_digest", "响应体摘要"),
]

# 版本样式（如 1.2.3、v2.0）与技术栈标识，用于泄露研判
VERSION_PATTERN = re.compile(r"(?:\d+\.){1,3}\d+|\bv\d+(?:\.\d+)+\b", re.IGNORECASE)
TECH_PATTERN = re.compile(
    r"apache|nginx|php|asp\.net|express|django|spring|rails|tomcat|jetty|"
    r"node\.js|x-powered-by|framework|python|java",
    re.IGNORECASE,
)


def body_digest(body_head):
    """对响应体前 200 字节计算短摘要，便于稳定比较与展示。"""
    data = (body_head or "").encode("utf-8", errors="replace")
    return hashlib.sha256(data).hexdigest()[:12]


def field_view(record):
    """把一条探测记录规整为可比较的字典。"""
    return {
        "status": record.get("status"),
        "bytes": record.get("bytes"),
        "content_type": record.get("content_type", "") or "",
        "allow": record.get("allow", "") or "",
        "www_authenticate": record.get("www_authenticate", "") or "",
        "body_digest": body_digest(record.get("body_head", "")),
    }


def show(value):
    """把空值渲染为可读占位符。"""
    if value is None:
        return "(无)"
    if value == "":
        return "(空)"
    return str(value)


def load_probe(path):
    """读取并校验 api_probe JSON 文件。"""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except FileNotFoundError:
        raise ValueError("文件不存在：{}".format(path))
    except json.JSONDecodeError as exc:
        raise ValueError("JSON 解析失败（{}）：{}".format(path, exc))
    except OSError as exc:
        raise ValueError("读取文件失败（{}）：{}".format(path, exc))

    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ValueError("不是有效的 api_probe 输出（缺少 results 数组）：{}".format(path))
    return payload


def index_results(payload):
    """按 (method, accept) 建立索引，便于跨文件配对。"""
    index = {}
    for record in payload["results"]:
        if not isinstance(record, dict):
            continue
        key = (record.get("method", ""), record.get("accept", ""))
        index[key] = record
    return index


def compare_pair(base, other):
    """返回差异列表，元素为 (维度键, 基线值, 对照片)。"""
    diffs = []
    for key, _ in DIMENSIONS:
        old_value = base.get(key)
        new_value = other.get(key)
        if old_value != new_value:
            diffs.append((key, old_value, new_value))
    return diffs


def collect_pattern_hits(record):
    """扫描响应体片段中的版本号与技术栈标识。"""
    text = record.get("body_head", "") or ""
    hits = []
    for pattern, label in ((VERSION_PATTERN, "版本号样式"), (TECH_PATTERN, "技术栈标识")):
        matched = pattern.search(text)
        if matched:
            hits.append("{}：{}".format(label, matched.group(0)))
    return hits


def assess_leak(diff_map, hits):
    """根据差异与技术特征研判版本/格式信息泄露可能性。"""
    reasons = list(hits)
    changed_dims = set()

    for key, old_value, new_value in diff_map:
        changed_dims.add(key)
        if key == "content_type":
            reasons.append("Content-Type 发生变化，可能暴露内容格式协商差异")
        elif key == "status":
            reasons.append("状态码发生变化，可能暴露不同版本的接口行为")
        elif key == "bytes":
            reasons.append("响应字节数发生变化，可能对应不同版本实现")
        elif key == "allow":
            reasons.append("Allow 响应头变化，暴露方法支持差异")
        elif key == "www_authenticate":
            reasons.append("WWW-Authenticate 响应头变化，暴露认证方案信息")
        elif key == "body_digest":
            reasons.append("响应体摘要变化，可能包含不同版本的错误描述或格式")

    if hits or len(changed_dims) >= 3:
        level = "高"
    elif changed_dims:
        level = "中"
    else:
        level = "无"

    if not reasons:
        reasons.append("所有比较维度一致，未观察到版本或格式差异")
    return level, reasons


def print_report(base_path, other_path, base_index, other_index):
    """输出人可读的差分报告。"""
    all_keys = sorted(set(base_index) | set(other_index), key=lambda item: (item[0], item[1]))
    changed_pairs = []
    all_hits = []

    print("=" * 68)
    print("API 响应差分报告")
    print("=" * 68)
    print("基线文件: {}".format(base_path))
    print("对照文件: {}".format(other_path))
    print("比较条目: {} 个".format(len(all_keys)))
    print()

    for method, accept in all_keys:
        key = (method, accept)
        label = "{} | {}".format(method, accept)
        if key not in base_index:
            print("[{}] 仅在对照片中出现（基线缺失）".format(label))
            changed_pairs.append(key)
            continue
        if key not in other_index:
            print("[{}] 仅在基线中出现（对照缺失）".format(label))
            changed_pairs.append(key)
            continue

        base_fields = field_view(base_index[key])
        other_fields = field_view(other_index[key])
        diffs = compare_pair(base_fields, other_fields)
        hits = collect_pattern_hits(other_index[key]) + collect_pattern_hits(base_index[key])

        print("[{}] {}".format(label, "存在差异" if diffs else "无差异"))
        if diffs:
            changed_pairs.append(key)
            for dim, old_value, new_value in diffs:
                dim_name = dict(DIMENSIONS)[dim]
                print("    - {:<24} {}  ->  {}".format(
                    dim_name, show(old_value), show(new_value)
                ))
            print("    基线片段: {}".format(
                show(base_index[key].get("body_head", ""))[:160] or "(空)"
            ))
            print("    对照片段: {}".format(
                show(other_index[key].get("body_head", ""))[:160] or "(空)"
            ))
        if hits:
            print("    特征命中: {}".format("；".join(hits)))
            all_hits.extend(hits)
        print()

    print("-" * 68)
    print("差异汇总: {} / {} 个条目发生变化".format(len(changed_pairs), len(all_keys)))

    # 汇总所有发生变化条目的维度，给出总体研判
    diff_dimensions = []
    for key in changed_pairs:
        if key in base_index and key in other_index:
            diff_dimensions.extend(
                compare_pair(field_view(base_index[key]), field_view(other_index[key]))
            )
    level, reasons = assess_leak(diff_dimensions, sorted(set(all_hits)))
    print("版本/格式信息泄露研判: {}".format(level))
    for reason in reasons:
        print("    - {}".format(reason))
    print("-" * 68)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="比较两个 api_probe 输出 JSON，输出响应差分报告（纯本地比较，不发网络请求）。",
    )
    parser.add_argument("a", metavar="a.json", help="基线 api_probe JSON 文件")
    parser.add_argument("b", metavar="b.json", help="对照 api_probe JSON 文件")
    args = parser.parse_args(argv)

    try:
        base_payload = load_probe(args.a)
        other_payload = load_probe(args.b)
    except ValueError as exc:
        print("[ERROR] {}".format(exc), file=sys.stderr)
        return 2

    print_report(args.a, args.b, index_results(base_payload), index_results(other_payload))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[INFO] 用户中断。", file=sys.stderr)
        sys.exit(130)
