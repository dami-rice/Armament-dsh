#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
probe_auth.py —— 认证面基线判别模板

适用场景：
    合法授权安全测试框架 / auth-bypass 包的 Phase 3-4 模板（token 边界判别 + 端点存在性判别）。

功能：
    - 对给定路径串行发送 GET / HEAD / OPTIONS 基线请求（可按目标改造成写方法/表单/验证码/凭证测试）；
    - 记录每条响应的 status / bytes / 响应体前 150 字节 / 关键响应头；
    - 识别错误响应词并标注含义，用于判断是"登录失败态"还是"端点确实存在"；
    - 逐路径给出"存在 / 不存在 / 需进一步判别"的结论，JSON 输出到 stdout，可选落盘。

模板默认边界（可按授权复制扩展）：
    - 默认只跑 GET / HEAD / OPTIONS 三种无副作用基线方法（ALLOWED_METHODS）；
    - 不内置表单提交/凭证/口令列表；授权测试可用 probe/浏览器/改写脚本提交测试账号、验证码、口令与写方法；
    - 每个基线方法先发一次；需要批量/并发/枚举时按 scope/constraints 用框架通道扩展；
    - Set-Cookie 等敏感头值在输出中一律掩码，不落盘真实会话。

用法：
    python3 probe_auth.py <base_url> [--paths /Register.aspx,/ForgotPassword.aspx,/api/token] \
                        [--min-gap 1.0] [--out DIR]
"""

import argparse
import datetime
import json
import os
import re
import ssl
import sys
import time
from urllib import error, parse, request

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[2] / "_shared"))
import probe_gate  # noqa: E402  唯一出网通道（项目 mproxy 旁路）

# 白名单：绝不在代码里加入 POST / PUT / DELETE 等写方法
ALLOWED_METHODS = ("GET", "HEAD", "OPTIONS")

DEFAULT_PATHS = ["/Register.aspx", "/ForgotPassword.aspx", "/api/token"]
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " \
             "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
MAX_BODY_BYTES = 1024 * 1024  # 单响应最多读 1MB，防止超大响应占内存
BODY_HEAD_BYTES = 150         # 按需求记录响应体前 150 字节
KEY_HEADERS = (
    "content-type", "server", "location", "content-length",
    "set-cookie", "www-authenticate", "x-powered-by", "cache-control",
)

# 错误响应词 → 含义（纯文本匹配，不提交任何数据）
ERROR_WORDS = [
    ("unauthorized_client", "OAuth：客户端未被授权 → 该 token 端点存在"),
    ("unsupported_grant_type", "OAuth：grant_type 不受支持 → 该 token 端点存在"),
    ("invalid_client", "OAuth：客户端凭据无效 → 该 token 端点存在"),
    ("invalid_grant", "OAuth：授权信息无效 → 该 token 端点存在"),
    ("authentication failed", "认证失败（英文）"),
    ("bad credentials", "凭据错误（英文）"),
    ("login failed", "登录失败（英文）"),
    ("用户名或密码", "中文：用户名或密码错误，登录失败态"),
    ("账号或密码", "中文：账号或密码错误，登录失败态"),
    ("登录已过期", "中文：会话过期，仍卡在登录门"),
    ("请先登录", "中文：未登录拦截，仍卡在登录门"),
    ("认证失败", "中文：认证失败"),
    ("登录失败", "中文：登录失败"),
    ("incorrect", "凭据不正确（英文通用词）"),
    ("invalid", "无效/校验失败（英文通用词）"),
    ("unauthorized", "未授权，端点存在但需凭据"),
    ("failed", "失败（英文通用词）"),
    ("错误", "中文：通用错误提示"),
    ("失败", "中文：通用失败提示"),
]

EXISTS = "存在"
NOT_EXISTS = "不存在"
NEEDS_REVIEW = "需进一步判别"


def normalize_base_url(base):
    """补全 scheme 并去掉尾部斜杠。"""
    base = (base or "").strip()
    if not base:
        raise ValueError("base_url 不能为空")
    parsed = parse.urlparse(base)
    if parsed.scheme not in ("http", "https"):
        base = "http://" + base
        parsed = parse.urlparse(base)
    if not parsed.netloc:
        raise ValueError("base_url 缺少主机名: %s" % base)
    return base.rstrip("/")


def normalize_paths(raw_paths):
    """把逗号分隔的路径列表规整为以 / 开头的路径。"""
    paths = []
    for item in raw_paths.split(","):
        path = item.strip()
        if not path:
            continue
        # Git Bash/MSYS 会把 /Register.aspx 转成 D:/xxx/Register.aspx —— 还原为 URL 路径
        msys = re.match(r"^[A-Za-z]:/(.*)", path)
        if msys:
            tail = msys.group(1)
            # 取 Git Bash 安装根之后的真实路径段；找不到就取最后一段
            for marker in ("/PortableGit/", "/bin/", "/usr/"):
                if marker in tail:
                    path = "/" + tail.split(marker, 1)[1]
                    break
            else:
                path = "/" + tail.rsplit("/", 1)[-1]
        if not path.startswith("/") and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", path):
            path = "/" + path
        if path not in paths:
            paths.append(path)
    if not paths:
        raise ValueError("至少需要一个 --paths 路径")
    return paths


def build_headers():
    """构造请求头：伪装浏览器、禁压缩、请求立即关闭。"""
    return {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }


def make_opener():
    """出网一律经 probe_gate（项目 mproxy 旁路），脚本不再自己发包。"""
    return probe_gate.build_opener()


def mask_sensitive_header(name, value):
    """Set-Cookie 只保留 cookie 名，值一律掩码，避免输出真实会话。"""
    if name.lower() == "set-cookie":
        cookie_name = str(value).split("=", 1)[0].strip()
        return (cookie_name or "cookie") + "=<MASKED>"
    return str(value)


def extract_key_headers(headers):
    """抽取关键响应头，敏感值掩码。"""
    result = {}
    if headers is None:
        return result
    for key in KEY_HEADERS:
        value = headers.get(key)
        if value is None:
            continue
        result[key] = mask_sensitive_header(key, value)
    return result


def scan_error_words(text):
    """在文本中匹配错误词，返回 [{word, meaning}]（去重、大小写不敏感）。"""
    if not text:
        return []
    lower = text.lower()
    found = []
    seen = set()
    for word, meaning in ERROR_WORDS:
        if word.lower() in lower and word not in seen:
            seen.add(word)
            found.append({"word": word, "meaning": meaning})
    return found


def http_probe(opener, url, method, timeout):
    """发一次只读请求；返回统一结构，不抛异常到上层。"""
    out = {
        "method": method,
        "url": url,
        "status": None,
        "bytes": 0,
        "content_length_header": None,
        "body_head": "",
        "body_truncated": False,
        "key_headers": {},
        "error_words": [],
        "error": None,
    }
    if method not in ALLOWED_METHODS:
        out["error"] = "方法不在只读白名单内，已拒绝: %s" % method
        return out

    req = request.Request(url, method=method, headers=build_headers())
    resp = None
    try:
        try:
            resp = opener.open(req, timeout=timeout)
        except error.HTTPError as exc:
            # 4xx/5xx 也是有效证据：保留状态码/头/响应体
            out["status"] = exc.code
            out["key_headers"] = extract_key_headers(exc.headers)
            out["content_length_header"] = exc.headers.get("content-length")
            try:
                raw = exc.read(MAX_BODY_BYTES + 1)
            except OSError:
                raw = b""
            out["bytes"] = len(raw)
            out["body_truncated"] = len(raw) > MAX_BODY_BYTES
            text = raw[:MAX_BODY_BYTES].decode("utf-8", errors="replace")
            out["body_head"] = text[:BODY_HEAD_BYTES]
            out["error_words"] = scan_error_words(text)
            return out

        out["status"] = getattr(resp, "status", None)
        out["key_headers"] = extract_key_headers(resp.headers)
        out["content_length_header"] = resp.headers.get("content-length")
        raw = resp.read(MAX_BODY_BYTES + 1)
        out["bytes"] = len(raw)
        out["body_truncated"] = len(raw) > MAX_BODY_BYTES
        text = raw[:MAX_BODY_BYTES].decode("utf-8", errors="replace")
        out["body_head"] = text[:BODY_HEAD_BYTES]
        location = resp.headers.get("location") or ""
        out["error_words"] = scan_error_words(text + " " + location)
        return out

    except error.URLError as exc:
        out["error"] = "网络不可达: %s" % exc.reason
    except TimeoutError:
        out["error"] = "请求超时（%.1fs）" % timeout
    except OSError as exc:
        out["error"] = "读取响应失败: %s" % exc
    finally:
        if resp is not None:
            try:
                resp.close()
            except OSError:
                pass
    return out


def verdict_for_responses(responses):
    """聚合 GET/HEAD/OPTIONS 的证据，给出单一结论与理由。"""
    statuses = [item.get("status") for item in responses if isinstance(item.get("status"), int)]
    error_words = []
    for item in responses:
        for entry in item.get("error_words", []):
            if entry not in error_words:
                error_words.append(entry)

    # 端点明确消失：所有成功拿到的状态码都是 404/410，且无失败态词
    if statuses and all(code in (404, 410) for code in statuses) and not error_words:
        return NOT_EXISTS, "所有方法均返回 404/410，判定端点不存在", error_words

    # 命中失败态词：接口确实在响应（登录失败/OAuth 参数错误），端点存在
    if error_words:
        meanings = "; ".join(e["word"] + "→" + e["meaning"] for e in error_words[:3])
        return EXISTS, "响应命中错误词，说明鉴权面有响应：" + meanings, error_words

    if any(code in (200, 201, 202, 204, 206) for code in statuses):
        return EXISTS, "至少一种只读方法返回 2xx，端点存在", error_words

    if any(code in (301, 302, 303, 307, 308) for code in statuses):
        return EXISTS, "返回重定向（需确认 Location 是否回登录页），端点存在", error_words

    if any(code in (400, 401, 403, 405, 406, 422, 429) for code in statuses):
        return NEEDS_REVIEW, "返回 4xx 鉴权/方法相关状态，端点可能存在但需人工确认", error_words

    if any(code >= 500 for code in statuses):
        return NEEDS_REVIEW, "服务端 5xx，无法据此判定，需进一步判别", error_words

    if statuses:
        return NEEDS_REVIEW, "状态码不足以判定（%s），需进一步判别" % statuses, error_words

    return NEEDS_REVIEW, "所有请求均未拿到状态码（网络层失败），需进一步判别", error_words


def run_probe(base_url, paths, min_gap, timeout):
    """串行探测所有路径，返回完整结果字典。"""
    opener = make_opener()
    results = []
    total_requests = len(paths) * len(ALLOWED_METHODS)
    request_index = 0

    for path in paths:
        url = parse.urljoin(base_url + "/", path.lstrip("/")) if path.startswith("/") else path
        responses = []
        for method in ALLOWED_METHODS:
            if request_index > 0 and min_gap > 0:
                time.sleep(min_gap)
            request_index += 1
            print("[探测 %d/%d] %s %s" % (request_index, total_requests, method, url), file=sys.stderr)
            responses.append(http_probe(opener, url, method, timeout))

        verdict, reason, error_words = verdict_for_responses(responses)
        results.append({
            "path": path,
            "url": url,
            "verdict": verdict,
            "reason": reason,
            "error_words": error_words,
            "responses": responses,
        })

    counts = {EXISTS: 0, NOT_EXISTS: 0, NEEDS_REVIEW: 0}
    for item in results:
        counts[item["verdict"]] = counts.get(item["verdict"], 0) + 1

    return {
        "_meta": {
            "generator": "probe_auth.py",
            "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "notice": "默认仅 GET/HEAD/OPTIONS 基线探测；授权内可改用 probe/改写本模板做表单、测试凭证、口令/验证码与写方法验证。",
            "methods": list(ALLOWED_METHODS),
            "min_gap_seconds": min_gap,
            "timeout_seconds": timeout,
            "ssl_verify": False,
            "user_agent": USER_AGENT,
            "saved_to": None,
        },
        "target": {"base_url": base_url, "paths": paths},
        "summary": {
            "total_paths": len(results),
            "exists": counts[EXISTS],
            "not_exists": counts[NOT_EXISTS],
            "needs_review": counts[NEEDS_REVIEW],
        },
        "results": results,
        "_boundary": "禁止 POST / 表单提交 / 真实凭证 / 爆破；敏感响应头值已掩码。",
    }


def report_path(out_dir):
    """根据 out_dir 生成带时间戳的报告路径；未指定则返回 None。"""
    if not out_dir:
        return None
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(out_dir, "probe_auth_%s.json" % timestamp)


def save_report(report, filename):
    """把报告写入指定路径；失败只告警，不影响 stdout 输出。"""
    if not filename:
        return False
    try:
        if not os.path.isdir(os.path.dirname(os.path.abspath(filename))):
            os.makedirs(os.path.dirname(os.path.abspath(filename)), exist_ok=True)
        with open(filename, "w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        return True
    except OSError as exc:
        print("[警告] 报告落盘失败: %s" % exc, file=sys.stderr)
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="认证面基线判别模板：默认发 GET/HEAD/OPTIONS 端点探测，授权内可扩展到表单/凭证/口令/验证码/写方法验证",
        epilog=(
            "示例: python3 probe_auth.py https://target.example "
            "--paths /Register.aspx,/ForgotPassword.aspx,/api/token --min-gap 1.0 --out ./out"
        ),
    )
    parser.add_argument("base_url", help="目标根 URL（如 https://target.example）")
    parser.add_argument("--target", default="",
                        help="框架 target 目录（也可用环境变量 APF_TARGET）")
    parser.add_argument(
        "--paths", default=",".join(DEFAULT_PATHS),
        help="逗号分隔的待判别路径（默认: %s）" % ",".join(DEFAULT_PATHS),
    )
    parser.add_argument(
        "--min-gap", type=float, default=1.0,
        help="相邻请求最小间隔秒数，串行限速（默认 1.0）",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="单次请求超时秒数（默认 10.0）")
    parser.add_argument("--out", default="", help="可选：报告落盘目录（不传则只输出 JSON 到 stdout）")
    args = parser.parse_args(argv)
    probe_gate.configure(args.target)
    try:
        probe_gate.current_target()
    except probe_gate.ProbeGateError as exc:
        parser.error(str(exc))

    if args.min_gap < 0:
        parser.error("--min-gap 不能为负数")
    if args.timeout <= 0:
        parser.error("--timeout 必须大于 0")
    try:
        base_url = normalize_base_url(args.base_url)
        paths = normalize_paths(args.paths)
    except ValueError as exc:
        print("[错误] 参数不合法: %s" % exc, file=sys.stderr)
        return 2

    try:
        report = run_probe(base_url, paths, args.min_gap, args.timeout)
    except probe_gate.ProbeGateError as exc:
        print("[ERROR] mproxy 通道拒绝或不可达：%s" % exc, file=sys.stderr)
        return 2
    filename = report_path(args.out)
    if filename:
        report["_meta"]["saved_to"] = filename
        save_report(report, filename)

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
