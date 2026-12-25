#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""API 语义探测模板（合法授权安全测试框架组件）。

设计边界：
  1. 默认方法为 GET / HEAD / OPTIONS；可按任务显式传 --methods 扩展 POST/PUT/PATCH/DELETE 等，
     所有请求仍经 probe_gate → 项目 mproxy 按 scope/constraints/速率/配额裁决。
  2. 不内置凭证；需要认证差分时由调用方用授权测试账号/Token 经 probe/浏览器携带。
  3. 请求串行发送并遵守 --min-gap，可按配额调整；所有进度与告警写入 stderr，stdout 仅输出 JSON。

用法：
  python3 api_probe.py <url> [--methods GET HEAD OPTIONS POST]
                        [--accepts application/json text/html */*]
                        [--min-gap 1.0] [--out DIR]
"""

import argparse
import datetime
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[2] / "_shared"))
import probe_gate  # noqa: E402  唯一出网通道（项目 mproxy 旁路）


# 默认探测方法；写方法可显式传入，由 probe_gate/constraints 裁决
DEFAULT_METHODS = ["GET", "HEAD", "OPTIONS"]
DEFAULT_ACCEPTS = ["application/json", "text/html", "*/*"]

# 写方法：显式传入时照常发送（scope/constraints 由 probe_gate 把关）
WRITE_METHODS = {"POST", "PUT", "DELETE", "PATCH"}

USER_AGENT = "Mozilla/5.0 (compatible; api-probe/1.0; authorized-security-test)"
BODY_HEAD_BYTES = 200          # 仅保留响应体前 200 字节作为摘要
MAX_BODY_BYTES = 2 * 1024 * 1024  # 防御性上限：避免异常大响应耗尽内存
TIMEOUT_SECONDS = 10.0         # 单次请求超时


def build_opener():
    """出网一律经 probe_gate（项目 mproxy 旁路），脚本不再自己发包。"""
    return probe_gate.build_opener()


def read_body_limited(resp):
    """读取响应体，最多 MAX_BODY_BYTES 字节，并标记是否被截断。"""
    data = resp.read(MAX_BODY_BYTES + 1)
    truncated = len(data) > MAX_BODY_BYTES
    return data[:MAX_BODY_BYTES], truncated


def make_record(method, accept, status, headers, body, truncated, error=None, skipped=False):
    """把一次探测结果整理为可 JSON 序列化的字典。"""
    content_type = ""
    allow = ""
    www_authenticate = ""

    if headers is not None:
        content_type = headers.get("Content-Type", "") or ""
        allow = headers.get("Allow", "") or ""
        www_authenticate = headers.get("WWW-Authenticate", "") or ""

    # 响应体前 200 字节按 UTF-8 宽松解码，保证 JSON 可序列化
    body_head = body[:BODY_HEAD_BYTES].decode("utf-8", errors="replace")

    record = {
        "method": method,
        "accept": accept,
        "status": status,
        "content_type": content_type,
        "bytes": len(body) if body is not None else None,
        "body_truncated": truncated,
        "body_head": body_head,
        "allow": allow,
        "www_authenticate": www_authenticate,
        "error": error,
    }
    if skipped:
        record["skipped"] = True
    return record


def probe_one(url, method, accept, opener):
    """对单个 (method, Accept) 组合执行一次探测。"""
    request = urllib.request.Request(
        url,
        method=method,
        headers={"User-Agent": USER_AGENT, "Accept": accept},
    )

    try:
        response = opener.open(request, timeout=TIMEOUT_SECONDS)
    except urllib.error.HTTPError as exc:
        # HTTP 错误响应同样携带状态码与头信息，属于有价值的语义信息
        body, truncated = read_body_limited(exc)
        return make_record(method, accept, exc.code, exc.headers, body, truncated)
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", exc)
        return make_record(
            method, accept, None, None, b"", False,
            error="网络错误：{}".format(reason),
        )
    except Exception as exc:  # 兜底：保证单个组合失败不影响整体
        return make_record(
            method, accept, None, None, b"", False,
            error="{}: {}".format(type(exc).__name__, exc),
        )

    with response:
        body, truncated = read_body_limited(response)
        return make_record(
            method, accept, response.status, response.headers, body, truncated
        )


def dedupe(values):
    """去重并保持原始顺序。"""
    seen = set()
    result = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="API 语义探测模板：按 method × Accept 组合探测目标语义，支持授权内写方法（经 probe_gate/constraints）。",
    )
    parser.add_argument("url", help="待探测的目标 URL（需为 http/https）")
    parser.add_argument("--target", default="",
                        help="框架 target 目录（也可用环境变量 APF_TARGET）")
    parser.add_argument(
        "--methods", nargs="+", default=DEFAULT_METHODS, metavar="METHOD",
        help="要探测的 HTTP 方法，默认：GET HEAD OPTIONS",
    )
    parser.add_argument(
        "--accepts", nargs="+", default=DEFAULT_ACCEPTS, metavar="MIME",
        help="要尝试的 Accept 头，默认：application/json text/html */*",
    )
    parser.add_argument(
        "--min-gap", type=float, default=1.0, metavar="SECONDS",
        help="相邻两次请求的最小间隔秒数，默认 1.0",
    )
    parser.add_argument(
        "--out", metavar="DIR",
        help="可选输出目录，结果将写入 <DIR>/api_probe.json",
    )
    args = parser.parse_args(argv)

    parsed = urllib.parse.urlparse(args.url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        parser.error("url 必须是合法的 http/https 地址")

    # 方法统一大写；写方法显式给出时照常发送，由 probe_gate 与 constraints 放行或拒绝
    args.methods = dedupe([m.upper() for m in args.methods])
    args.accepts = dedupe(args.accepts)

    if args.min_gap < 0:
        parser.error("--min-gap 不能为负数")

    return args


def main(argv=None):
    args = parse_args(argv)
    probe_gate.configure(args.target)
    try:
        opener = build_opener()
    except probe_gate.ProbeGateError as exc:
        print("[ERROR] %s" % exc, file=sys.stderr)
        return 2

    results = []
    sent = 0

    for method in args.methods:
        for accept in args.accepts:
            # 串行限速：除首个请求外，每次请求前等待 min_gap
            if sent > 0 and args.min_gap > 0:
                time.sleep(args.min_gap)

            print(
                "[INFO] 探测 {} {} (Accept: {})".format(method, args.url, accept),
                file=sys.stderr,
            )
            results.append(probe_one(args.url, method, accept, opener))
            sent += 1

    payload = {
        "schema": "api_probe/v1",
        "target": args.url,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "config": {
            "methods": args.methods,
            "accepts": args.accepts,
            "min_gap": args.min_gap,
        },
        "results": results,
    }
    text = json.dumps(payload, ensure_ascii=False, indent=2)

    if args.out:
        try:
            os.makedirs(args.out, exist_ok=True)
            output_path = os.path.join(args.out, "api_probe.json")
            with open(output_path, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.write("\n")
            print("[INFO] 已写入 {}".format(output_path), file=sys.stderr)
        except OSError as exc:
            print("[ERROR] 写入结果文件失败：{}".format(exc), file=sys.stderr)
            return 2

    print(text)
    if results and all(r.get("status") is None and r.get("error") for r in results):
        print("[ERROR] 全部探测均未获得 HTTP 响应（mproxy/网络通道失败），按通道故障非零退出，不把通道故障当作目标语义结论。",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[INFO] 用户中断，已停止探测。", file=sys.stderr)
        sys.exit(130)
