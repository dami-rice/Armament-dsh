#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Verifier 独立复现工具（合法授权安全测试框架组件）。

职责：拿 Worker 交出的 finding，用 Verifier 自己的请求、自己的 OUTDIR
独立重放（replay）或换表达通道复现（alternate），比对首次 evidence 的
status / bytes / 特征串，输出三态 verdict 建议。

工作边界（授权内方法不设限）：
  1. 读/写/PoC 方法都可复现（GET/HEAD/OPTIONS/POST/PUT/PATCH/DELETE 等），
     最终由 probe_gate → 项目 mproxy 按 scope/constraints/速率/配额统一放行，越界才拒绝。
  2. 参数里的凭证字段默认不落盘；需要带身份验证时由 Verifier 通过 mproxy 代理请求 / 浏览器等
     授权通道直接携带测试凭证（不把敏感值写入报告）。
  3. 变体数量固定有上限，串行发送并遵守 --min-gap；可按授权调整变体/扩展影响链。
  4. 不跟随 3xx 跳转，避免意外越出授权 host；响应只留有限摘要，敏感字段脱敏。
  5. verdict 只是建议，最终裁决仍由 Verifier 独立确认。

用法：
  python3 verify_poc.py --finding F.json --mode replay    --min-gap 1.0 [--out DIR]
  python3 verify_poc.py --finding F.json --mode alternate --min-gap 1.0 [--out DIR]
"""

import argparse
import datetime
import hashlib
import json
import re
import ssl
from pathlib import Path
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / '_shared'))
import probe_gate  # noqa: E402  唯一出网通道（项目 mproxy 旁路）


# ---------------------------------------------------------------- 常量配置

USER_AGENT = "Mozilla/5.0 (compatible; verify-poc/1.0; authorized-security-test)"
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
METHOD_SWAP = {"GET": "HEAD", "HEAD": "GET", "OPTIONS": "GET"}

# 凭证类字段：出现在 params 里也一律剔除，避免提交真实凭证
CREDENTIAL_KEYS = {
    "cookie", "set-cookie", "authorization", "auth", "token",
    "access_token", "refresh_token", "id_token", "api_key", "apikey",
    "password", "passwd", "pwd", "secret", "client_secret", "session",
    "sessionid", "jsessionid", "phpsessid", "xsrf", "csrf", "csrftoken",
}

ACCEPTS = ["application/json", "text/html", "*/*"]
TIMEOUT_SECONDS = 10.0
MAX_BODY_BYTES = 4 * 1024 * 1024       # 防御性上限，避免异常大响应耗尽内存
BODY_HEAD_BYTES = 256                   # 仅保留响应体前 256 字节作摘要
MAX_VARIANTS = 24                       # 变体硬上限，杜绝爆破式枚举
MAX_SIGNALS = 8                         # 特征串数量上限

STATUS_KEYS = ("status", "status_code", "http_status", "http_status_code")
BYTES_KEYS = ("bytes", "byte_count", "body_bytes", "content_length", "length", "size")
SIGNAL_KEYS = (
    "signature", "signals", "features", "indicators", "marker", "markers",
    "expected_signal", "signal", "body_head", "body", "text", "snippet", "pattern",
)


# ---------------------------------------------------------------- 通用工具

def _now_iso():
    """返回带秒精度的 ISO 时间串。"""
    return datetime.datetime.now().isoformat(timespec="seconds")


def _log(msg):
    """进度与告警写 stderr，stdout 只留给 JSON。"""
    sys.stderr.write("[verify_poc] %s\n" % msg)


def _load_json(path):
    """读取 JSON 文件，失败时抛出带上下文的异常。"""
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _as_int(value):
    """把数字或形如 'bytes=1234' 的字符串安全转成 int。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        match = re.search(r"\d+", value)
        return int(match.group()) if match else None
    return None


def _norm_text(value):
    """折叠空白，用于特征串比对。"""
    return " ".join(str(value).split())


def _lower_hex(value):
    """把 %AB 形式的百分号编码转成小写十六进制，构造 URL 编码变体。"""
    return re.sub(r"%([0-9A-F]{2})", lambda m: "%" + m.group(1).lower(), value)


def _safe_name(value):
    """把 finding id 清洗成可作文件名的安全串，防目录穿越。"""
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", str(value or "finding"))
    return cleaned[:80] or "finding"


# ---------------------------------------------------------------- 首次证据解析

def _collect_baseline(obj, baseline, depth=0):
    """递归扫描 evidence / evidence_json，抽取 status、bytes、特征串。"""
    if depth > 6 or obj is None:
        return

    if isinstance(obj, dict):
        for key, value in obj.items():
            low = str(key).lower()
            if low in STATUS_KEYS and baseline["status"] is None:
                baseline["status"] = _as_int(value)
            elif low in BYTES_KEYS and baseline["bytes"] is None:
                baseline["bytes"] = _as_int(value)
            elif low in SIGNAL_KEYS:
                _add_signals(value, baseline)
            else:
                _collect_baseline(value, baseline, depth + 1)
        return

    if isinstance(obj, list):
        for item in obj:
            _collect_baseline(item, baseline, depth + 1)
        return

    if isinstance(obj, str):
        text = obj.strip()
        if not text:
            return
        # evidence 字段常是 JSON 字符串，解开再扫
        if text.startswith(("{", "[")):
            try:
                _collect_baseline(json.loads(text), baseline, depth + 1)
                return
            except Exception:
                pass
        # 纯文本摘要：status=200 bytes=1234 signal=xxx
        for pattern, target in (
            (r"(?i)\b(?:status|status_code|http_status)\s*[:=]\s*(\d{3})", "status"),
            (r"(?i)\b(?:bytes|byte_count|length|size)\s*[:=]\s*(\d+)", "bytes"),
        ):
            match = re.search(pattern, text)
            if match and baseline[target] is None:
                baseline[target] = int(match.group(1))
        for match in re.finditer(
            r"(?i)\b(?:signal|signature|feature|marker)\s*[:=]\s*([^\s,;]+)", text
        ):
            _add_signal(match.group(1), baseline)


def _add_signals(value, baseline):
    """把特征串字段的值加入基线（字符串或列表）。"""
    if isinstance(value, (list, tuple)):
        for item in value:
            _add_signals(item, baseline)
    elif isinstance(value, dict):
        for item in value.values():
            _add_signals(item, baseline)
    elif isinstance(value, str) and value.strip():
        _add_signal(value, baseline)


def _add_signal(value, baseline):
    """单条特征串：截断、去重、限量。"""
    text = _norm_text(value)[:120]
    if not text or text in baseline["signals"]:
        return
    if len(baseline["signals"]) >= MAX_SIGNALS:
        return
    baseline["signals"].append(text)


def _extract_baseline(finding):
    """汇总 finding 里所有可能承载首次证据的字段。"""
    baseline = {"status": None, "bytes": None, "signals": [], "sources": []}
    for key in (
        "evidence", "evidence_json", "baseline", "original_evidence",
        "expected", "expected_signal", "signals", "signature",
    ):
        if key in finding and finding[key] not in (None, "", [], {}):
            before = (baseline["status"], baseline["bytes"], len(baseline["signals"]))
            _collect_baseline(finding[key], baseline)
            after = (baseline["status"], baseline["bytes"], len(baseline["signals"]))
            if before != after:
                baseline["sources"].append(key)
    return baseline


# ---------------------------------------------------------------- 参数与 URL

def _clean_params(params):
    """剔除凭证字段，返回 (清洗后的参数, 被剔除的字段名列表)。

    支持 dict 与 [{name,value}] 两种形态；不做任何赋值或猜测，只做减法。
    """
    dropped = []
    cleaned = {}
    if params is None:
        return cleaned, dropped

    if isinstance(params, str):
        try:
            params = json.loads(params)
        except Exception:
            return cleaned, dropped

    if isinstance(params, dict):
        items = params.items()
    elif isinstance(params, list):
        items = []
        for item in params:
            if isinstance(item, dict) and ("name" in item or "key" in item):
                items.append((item.get("name", item.get("key")), item.get("value")))
    else:
        return cleaned, dropped

    for key, value in items:
        name = str(key).strip() if key is not None else ""
        low = name.lower()
        if not name or low in CREDENTIAL_KEYS or "cookie" in low or "authorization" in low:
            if name:
                dropped.append(name)
            continue
        cleaned[name] = "" if value is None else str(value)
    return cleaned, dropped


def _request_spec(finding):
    """从 finding 解析出 (url, method, params)，兼容常见的嵌套写法。"""
    url = str(finding.get("url") or finding.get("request_url") or "")
    method = str(finding.get("method") or finding.get("http_method") or "GET").upper()
    params = finding.get("params")

    if isinstance(params, dict):
        params = dict(params)
        url = url or str(params.pop("url", "") or "")
        method = str(params.pop("method", "") or method).upper()
    elif isinstance(params, str):
        try:
            parsed = json.loads(params)
            if isinstance(parsed, dict):
                parsed = dict(parsed)
                url = url or str(parsed.pop("url", "") or "")
                method = str(parsed.pop("method", "") or method).upper()
                params = parsed
            else:
                params = None
        except Exception:
            params = None

    if not url:
        base = str(finding.get("base_url") or finding.get("target_url") or "")
        endpoint = str(finding.get("endpoint") or finding.get("path") or "")
        if base and endpoint:
            url = base.rstrip("/") + "/" + endpoint.lstrip("/")

    return url, method, params


def _quote_component(value, variant):
    """按指定变体对查询串组件做百分号编码，不改变解码后的语义。"""
    quoted = urllib.parse.quote(str(value), safe="~-._")
    return _lower_hex(quoted) if variant == "lower" else quoted


def _build_url(base, params, variant):
    """构造请求 URL。variant: raw / upper / lower（仅改表达，不改取值）。"""
    parts = urllib.parse.urlsplit(base)
    pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    pairs.extend((str(k), str(v)) for k, v in (params or {}).items())

    if variant == "raw":
        query = urllib.parse.urlencode(pairs) if pairs else parts.query
    else:
        if pairs:
            query = "&".join(
                "%s=%s" % (_quote_component(k, variant), _quote_component(v, variant))
                for k, v in pairs
            )
        else:
            # 没有参数时也有可观察差异：只翻转已有百分号编码的大小写
            query = _lower_hex(parts.query) if variant == "lower" else parts.query

    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, query, parts.fragment)
    )


# ---------------------------------------------------------------- HTTP 发送

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁止跟随 3xx，避免跳出授权范围。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _log("拦截 3xx 跳转，不跟随（防越界）：%s -> %s" % (code, newurl))
        return None


def _build_opener():
    """出网一律经 probe_gate（项目 mproxy 旁路），且不跟随跳转（保留原始 3xx）。"""
    return probe_gate.build_opener(no_follow=True)


def _send_once(url, method, accept, opener, label, channel, baseline, body=None):
    """发送单个变体请求，返回可 JSON 序列化的观测记录。"""
    headers = {"User-Agent": USER_AGENT}
    if accept:
        headers["Accept"] = accept
    payload = body.encode("utf-8") if isinstance(body, str) and body else None
    if payload is not None and method in WRITE_METHODS and "Content-Type" not in headers:
        headers["Content-Type"] = "application/x-www-form-urlencoded"

    record = {
        "ts": _now_iso(),
        "label": label,
        "channel": channel,
        "method": method,
        "accept": accept,
        "url": url,
        "status": None,
        "bytes": 0,
        "body_truncated": False,
        "body_head": "",
        "signals_matched": [],
        "error": None,
    }

    try:
        request = urllib.request.Request(url, data=payload, method=method, headers=headers)
        try:
            response = opener.open(request, timeout=TIMEOUT_SECONDS)
            with response:
                data = response.read(MAX_BODY_BYTES + 1)
                record["status"] = response.status
        except urllib.error.HTTPError as exc:
            # HTTP 4xx/5xx/3xx 也是语义信息，按错误响应处理
            data = exc.read(MAX_BODY_BYTES + 1)
            record["status"] = exc.code
    except urllib.error.URLError as exc:
        record["error"] = "网络错误：%s" % getattr(exc, "reason", exc)
        data = b""
    except Exception as exc:  # 兜底：单个变体失败不影响整体
        record["error"] = "%s: %s" % (type(exc).__name__, exc)
        data = b""

    record["body_truncated"] = len(data) > MAX_BODY_BYTES
    body = data[:MAX_BODY_BYTES]
    record["bytes"] = len(body)
    record["body_head"] = _norm_text(body[:BODY_HEAD_BYTES].decode("utf-8", "replace"))

    if baseline["signals"] and not record["error"]:
        body_text = body.decode("utf-8", "replace").lower()
        record["signals_matched"] = [
            signal for signal in baseline["signals"] if signal.lower() in body_text
        ]

    canonical = json.dumps(record, ensure_ascii=False, sort_keys=True, default=str)
    sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    record["sha"] = sha
    record["evidence"] = "evidence/action/%s.json" % sha
    return record


# ---------------------------------------------------------------- 比对与裁决

def _compare(baseline, observation):
    """比对单次观测与首次证据，返回命中判定与可用比较维度。"""
    status_ok = baseline["status"] is not None and observation["status"] == baseline["status"]
    bytes_ok = baseline["bytes"] is not None and observation["bytes"] == baseline["bytes"]
    signals_ok = bool(baseline["signals"]) and len(observation["signals_matched"]) == len(baseline["signals"])

    has_status = baseline["status"] is not None
    has_bytes = baseline["bytes"] is not None
    has_signals = bool(baseline["signals"])

    if has_status and has_bytes and has_signals:
        hit = status_ok and (bytes_ok or signals_ok)
    elif has_status and has_bytes:
        hit = status_ok and bytes_ok
    elif has_status and has_signals:
        hit = status_ok and signals_ok
    elif has_bytes and has_signals:
        hit = bytes_ok and signals_ok
    else:
        hit = False  # 基线信息不足，不能判命中

    return {
        "hit": bool(hit),
        "status_match": status_ok,
        "bytes_match": bytes_ok,
        "signals_match": signals_ok,
        "available_dimensions": [k for k, v in (
            ("status", has_status), ("bytes", has_bytes), ("signals", has_signals)
        ) if v],
    }


def _decide(baseline, observations, comparisons, mode, skipped_write):
    """三态 verdict 建议：confirmed / ruled_out / open_proof_gap。"""
    reasons = []
    verdict = "open_proof_gap"

    if skipped_write:
        reasons.append("写方法未能发送（需检查 scope/constraints 或 probe 出口）；scope 内写方法可直接由 probe/body gate 放行验证")
        return verdict, reasons, []

    if baseline["status"] is None and baseline["bytes"] is None and not baseline["signals"]:
        reasons.append("首次 evidence 未给出可比的 status / bytes / 特征串，缺少比对基线，无法判定")
        return verdict, reasons, []

    hits = [i for i, cmp in enumerate(comparisons) if cmp["hit"]]
    clean = [
        i for i, obs in enumerate(observations)
        if obs["status"] is not None and not obs["error"]
    ]

    if mode == "replay":
        if hits:
            verdict = "confirmed"
            reasons.append("原样重放命中首次证据（status/bytes/特征串至少两项一致），拿到本次独立观测")
            reasons.append("注意：仅一条路径，建议再用 alternate 模式换表达通道复核以提升独立性")
        elif not clean:
            reasons.append("所有重放请求均失败（网络错误或超时），本次未取得可用观测")
        elif baseline["status"] is not None and all(
            observations[i]["status"] != baseline["status"] for i in clean
        ):
            verdict = "ruled_out"
            reasons.append("本次重放 status 与首次证据不一致，且未命中任何特征串；建议按假阳性模式核查后 dismiss")
        else:
            reasons.append("重放结果与基线部分一致但不足以判定，需补正常基线对照或换路径取证")
        return verdict, reasons, hits

    # alternate：要求"换路径仍成立"，即至少两个不同表达通道命中
    hit_channels = {observations[i]["channel"] for i in hits}
    if len(hits) >= 2 and len(hit_channels) >= 2:
        verdict = "confirmed"
        reasons.append(
            "换路径复现稳定：%d 个变体、%d 个不同表达通道均命中首次证据"
            % (len(hits), len(hit_channels))
        )
    elif len(hits) == 1:
        reasons.append("仅 1 个变体命中首次证据，现象可能依赖特定表达/环境，稳定性不足；标 gap 补对照")
    elif not clean:
        reasons.append("所有变体请求均失败，本次未取得可用观测")
    elif baseline["status"] is not None and all(
        observations[i]["status"] != baseline["status"] and not observations[i]["signals_matched"]
        for i in clean
    ) and len(clean) >= 2:
        verdict = "ruled_out"
        reasons.append("多个独立表达通道均无法触发基线 status/特征串；建议核查 Worker 看错原因后 dismiss")
    else:
        reasons.append("换路径后判别力不足，无法 confirm 也无充分反向证据，保持 open_proof_gap")
    return verdict, reasons, hits


# ---------------------------------------------------------------- 落盘证据

def _write_outputs(out_dir, finding, result, observations):
    """按框架约定写结果 JSON + 证据三件套 + traffic.jsonl。"""
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = _safe_name(finding.get("id")) + "-" + _safe_name(result["mode"])

    result_path = out_dir / ("verify-poc-%s.json" % stem)
    result_path.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    evidence_root = out_dir / "evidence"
    for sub in ("action", "req", "resp"):
        (evidence_root / sub).mkdir(parents=True, exist_ok=True)

    for obs in observations:
        sha = obs["sha"]
        action_doc = {
            "schema": "verify-poc-action/v1",
            "kind": "verify_poc",
            "ts": obs["ts"],
            "sha": sha,
            "label": obs["label"],
            "channel": obs["channel"],
            "request": {
                "method": obs["method"], "url": obs["url"],
                "headers": {"User-Agent": USER_AGENT, "Accept": obs["accept"] or ""},
                "body": obs.get("body_sent", ""),
            },
            "response": {
                "status": obs["status"], "bytes": obs["bytes"],
                "body_head": obs["body_head"], "body_truncated": obs["body_truncated"],
            },
            "signals_matched": obs["signals_matched"],
            "note": "仅保留响应摘要，敏感字段不落盘；未附带任何凭证",
        }
        (evidence_root / "action" / (sha + ".json")).write_text(
            json.dumps(action_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        (evidence_root / "req" / (sha + ".txt")).write_text(
            "%s %s HTTP/1.1\nUser-Agent: %s\nAccept: %s\n\n"
            % (obs["method"], obs["url"], USER_AGENT, obs["accept"] or ""),
            encoding="utf-8",
        )
        (evidence_root / "resp" / (sha + ".txt")).write_text(
            "HTTP %s\n\n%s\n" % (obs["status"], obs["body_head"]), encoding="utf-8"
        )

    with (out_dir / "traffic.jsonl").open("a", encoding="utf-8") as handle:
        for obs in observations:
            line = {
                "ts": obs["ts"], "method": obs["method"], "url": obs["url"],
                "status": obs["status"], "bytes": obs["bytes"],
                "evidence": obs["evidence"], "via": "verify_poc:%s" % obs["channel"],
                "note": obs["error"] or "",
            }
            handle.write(json.dumps(line, ensure_ascii=False) + "\n")

    return str(result_path)


# ---------------------------------------------------------------- 主流程

def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Verifier 独立复现工具：只读重放/换路径复现 finding，输出三态 verdict 建议。",
    )
    parser.add_argument("--finding", required=True, help="finding JSON 文件路径")
    parser.add_argument(
        "--mode", required=True, choices=("replay", "alternate"),
        help="replay=原样重放；alternate=换方法/Accept/URL编码表达复现",
    )
    parser.add_argument(
        "--min-gap", type=float, default=1.0,
        help="串行请求之间的最小间隔秒数（默认 1.0），防止对目标造成负载",
    )
    parser.add_argument("--out", default=None, help="可选输出目录，落盘结果 JSON 与证据三件套")
    parser.add_argument("--target", default="",
                        help="框架 target 目录（也可用环境变量 APF_TARGET）")
    args = parser.parse_args(argv)
    probe_gate.configure(args.target)
    try:
        probe_gate.current_target()
    except probe_gate.ProbeGateError as exc:
        parser.error(str(exc))

    if args.min_gap < 0:
        parser.error("--min-gap 不能为负数")
    return args


def main(argv=None):
    args = parse_args(argv)

    try:
        data = _load_json(args.finding)
    except Exception as exc:
        _log("读取 finding 失败：%s" % exc)
        print(json.dumps({"verdict": "open_proof_gap", "error": "读取 finding 失败：%s" % exc},
                         ensure_ascii=False))
        return 2

    # 兼容 {"findings":[...]} 包装格式，只处理第一条并明确提示
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        if len(data["findings"]) != 1:
            _log("finding 文件含 %d 条，脚本只处理第 1 条" % len(data["findings"]))
        data = data["findings"][0] if data["findings"] else {}
    if not isinstance(data, dict):
        _log("finding JSON 顶层必须是对象")
        return 2

    finding_id = data.get("id") or "unknown"
    url, method, raw_params = _request_spec(data)
    params, dropped = _clean_params(raw_params)

    result = {
        "schema": "verify-poc-result/v1",
        "finding_id": finding_id,
        "mode": args.mode,
        "min_gap": args.min_gap,
        "ts": _now_iso(),
        "target": {"url": url, "method": method, "params": params},
        "dropped_credential_fields": dropped,
        "baseline": {
            "status": data.get("evidence", {}).get("status") if isinstance(data.get("evidence"), dict) else None,
            "bytes": data.get("evidence", {}).get("bytes") if isinstance(data.get("evidence"), dict) else None,
        },
        "observations": [],
        "verdict": "open_proof_gap",
        "reasons": [],
        "safety": {
            "write_methods_sent": 0,
            "credentials_submitted": False,
            "redirects_followed": False,
            "network_requests": 0,
            "max_variants": MAX_VARIANTS,
        },
        "saved_to": None,
    }

    # URL 合法性校验：只接受 http/https，且必须有 host
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        reason = "finding 未给出合法 http/https URL（当前：%r），拒绝发请求" % url
        _log(reason)
        result["reasons"].append(reason)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 2

    baseline = _extract_baseline(data)
    result["baseline"] = baseline

    raw_body = data.get("body")
    if raw_body is None:
        raw_body = data.get("data") or data.get("request_body") or ""
    if isinstance(raw_body, (dict, list)):
        raw_body = json.dumps(raw_body, ensure_ascii=False, separators=(",", ":"))
    raw_body = "" if raw_body is None else str(raw_body)
    result["target"]["body"] = raw_body

    # 不再按方法自我设限：所有方法都走 probe_gate，由 scope/constraints 裁决
    if not method or not method.isalpha():
        reason = "finding 未给出合法 HTTP 方法（当前：%r），拒绝发送" % method
        _log(reason)
        result["reasons"].append(reason)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    # 生成固定变体计划（不枚举、不 fuzz）
    variants = []
    if args.mode == "replay":
        variants.append(("baseline", "baseline_replay", method, None, "raw"))
    else:
        variants.append(("baseline", "baseline_replay", method, None, "raw"))
        variants.append(("method", "method_swap", METHOD_SWAP.get(method, "GET"), None, "raw"))
        for accept in ACCEPTS:
            slug = accept.replace("/", "_").replace("*", "any")
            variants.append(("accept", "accept_%s" % slug, method, accept, "raw"))
        has_query = bool(parts.query) or bool(params)
        if has_query:
            variants.append(("encoding", "encoding_upper", method, None, "upper"))
            variants.append(("encoding", "encoding_lower", method, None, "lower"))
        else:
            result["reasons"].append("无查询串，URL 编码变体无判别力，已跳过该通道")

    if len(variants) > MAX_VARIANTS:
        variants = variants[:MAX_VARIANTS]
        result["reasons"].append("变体数量超过上限，已截断至 %d" % MAX_VARIANTS)

    opener = _build_opener()
    observations = []
    for index, (channel, label, req_method, accept, encoding) in enumerate(variants):
        if index > 0 and args.min_gap > 0:
            time.sleep(args.min_gap)
        req_url = _build_url(url, params, encoding)
        req_body = raw_body if req_method in WRITE_METHODS else ""
        obs = _send_once(req_url, req_method, accept, opener, label, channel, baseline, body=req_body)
        obs["body_sent"] = req_body
        observations.append(obs)
        result["safety"]["network_requests"] += 1
        _log("%s %s -> status=%s bytes=%s%s" % (
            req_method, req_url, obs["status"], obs["bytes"],
            " error=%s" % obs["error"] if obs["error"] else "",
        ))

    comparisons = [_compare(baseline, obs) for obs in observations]
    for obs, cmp in zip(observations, comparisons):
        obs["match"] = cmp

    verdict, reasons, hits = _decide(baseline, observations, comparisons, args.mode, False)
    result["observations"] = observations
    result["verdict"] = verdict
    result["reasons"] = reasons + result["reasons"]
    result["safety"]["write_methods_sent"] = sum(
        1 for o in observations if str(o.get("method") or "").upper() in WRITE_METHODS
    )
    result["summary"] = {
        "observations": len(observations),
        "hits": len(hits),
        "channels_hit": sorted({observations[i]["channel"] for i in hits}),
    }

    if args.out:
        try:
            result["saved_to"] = _write_outputs(
                Path(args.out), data, result, observations
            )
        except Exception as exc:
            result["reasons"].append("落盘失败：%s" % exc)
            _log("落盘失败：%s" % exc)

    if observations and all(o.get("status") is None for o in observations):
        _log("全部请求均未拿到 HTTP 状态码（mproxy/代理通道失败），非零退出，不生成基于空观测的判定")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
