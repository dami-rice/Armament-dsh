#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
stub_config.py —— 登录态 stub 配置生成器

适用场景：
    合法授权安全测试框架 / auth-bypass 包的 Phase 2。
    读取 recon 阶段落盘的"表单信息"（action / 字段 / 隐藏字段 / JS 校验），
    生成供 preload.js 使用的 stub 配置 config.json。

功能：
    1. 自动识别登录相关字段名（用户名 / 口令 / token / csrf / 验证码 / 记住我）；
    2. 生成"结构正确 + 业务码成功 + 数据可空"的 mock 响应规则（不写真实业务数据）；
    3. 所有需要按目标定制的地方一律标注 PLACEHOLDER 并给出修改指引；
    4. 生成"进壳判定"正则建议（哪些响应说明已渲染登录后页面 / 仍卡在登录门）。

边界（红线，本脚本强制执行）：
    - 纯本地文件读写，不发起任何网络请求（代码中不 import urllib / socket / requests）；
    - 不生成真实凭证，不读取任何账号口令，不提交表单，不参与爆破；
    - 生成的 mock 值全部为占位符，必须由使用者在授权范围内按目标自行调整。

用法：
    python3 stub_config.py --form form_info.json --out config.json [--success-code 0]
"""

import argparse
import datetime
import json
import os
import re
import sys


# ---------------------------------------------------------------------------
# 常量：占位符与字段识别词表
# ---------------------------------------------------------------------------

PLACEHOLDER_TOKEN = "PLACEHOLDER_MOCK_TOKEN"
PLACEHOLDER_USER = "PLACEHOLDER_MOCK_USER"
PLACEHOLDER_SESSION = "PLACEHOLDER_MOCK_SESSION"
PLACEHOLDER_URL = "PLACEHOLDER_按目标修改"

# 字段分类按"由特化到泛化"顺序匹配，避免 login_token 被当成用户名字段
USERNAME_HINTS = ("user", "uname", "account", "login", "email", "usr", "j_name")
PASSWORD_HINTS = ("pass", "pwd", "passwd")
TOKEN_HINTS = (
    "token", "csrf", "xsrf", "nonce", "authenticity",
    "requestverification", "viewstate", "eventvalidation", "state",
)
CAPTCHA_HINTS = ("captcha", "verifycode", "vcode", "checkcode", "randcode")
REMEMBER_HINTS = ("remember", "autologin", "keep_login")

# recon 表单信息里可能承载 action 的键名（按优先级）
ACTION_KEYS = ("action", "login_action", "url", "endpoint", "submit_url")
METHOD_KEYS = ("method", "http_method")
JS_KEYS = ("js_validation", "js", "validation", "client_script")
LOGIN_URL_KEYS = ("login_url", "login_page", "redirect", "login_path")
API_PREFIX_KEYS = ("api_prefix", "base_api")


def parse_success_code(raw):
    """把 --success-code 的命令行字符串转成合适的 JSON 类型。

    常见业务成功码写法：0 / 200 / true / "ok"。转换失败时保留原字符串。
    """
    text = (raw or "").strip()
    if not text:
        return 0
    if text.lower() in ("true", "false"):
        return text.lower() == "true"
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def parse_field_list(form):
    """统一不同 recon 落盘格式，返回 [(字段名, 类型, 原始值)]。"""
    raw_fields = form.get("fields") or form.get("inputs") or []
    fields = []

    if isinstance(raw_fields, dict):
        # {"username": {"type": "text"}, "password": {...}}
        for name, spec in raw_fields.items():
            if isinstance(spec, dict):
                fields.append((str(name), str(spec.get("type", "")), spec.get("value")))
            else:
                fields.append((str(name), "", spec))
    elif isinstance(raw_fields, list):
        for item in raw_fields:
            if isinstance(item, dict):
                name = item.get("name") or item.get("id") or ""
                if not name:
                    continue
                fields.append((str(name), str(item.get("type", "")), item.get("value")))
            elif isinstance(item, str):
                fields.append((item, "", None))

    # 兼容单独的 hidden_fields 字典 / 列表
    hidden = form.get("hidden_fields") or form.get("hidden") or []
    if isinstance(hidden, dict):
        for name, value in hidden.items():
            fields.append((str(name), "hidden", value))
    elif isinstance(hidden, list):
        for item in hidden:
            if isinstance(item, dict):
                name = item.get("name") or item.get("id") or ""
                if name:
                    fields.append((str(name), "hidden", item.get("value")))
            elif isinstance(item, str):
                fields.append((item, "hidden", None))

    return fields


def classify_field(name):
    """按字段名做启发式分类，返回 (类别, 命中依据)。"""
    lower = str(name).lower()
    for hints, category in (
        (PASSWORD_HINTS, "password"),
        (TOKEN_HINTS, "token"),
        (CAPTCHA_HINTS, "captcha"),
        (REMEMBER_HINTS, "remember"),
        (USERNAME_HINTS, "username"),
    ):
        for hint in hints:
            if hint in lower:
                return category, hint
    return "other", ""


def first_present(form, keys, default=""):
    """按 keys 顺序取第一个存在的非空值。"""
    for key in keys:
        value = form.get(key)
        if value not in (None, "", [], {}):
            return value
    return default


def infer_api_prefix(action):
    """从登录 action 推断 API 前缀，推断不出来就返回占位符。"""
    if not action or not isinstance(action, str):
        return PLACEHOLDER_URL + "（例如 /api）"
    path = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]+", "", action)
    path = path.split("?", 1)[0].split("#", 1)[0]
    if "/" not in path.strip("/"):
        return PLACEHOLDER_URL + "（例如 /api）"
    parent = path.rsplit("/", 1)[0]
    return parent or "/"


def action_to_regex(action):
    """把登录 action 变成可直接用于 URL 匹配的正则（按目标可再放宽）。"""
    if not action or not isinstance(action, str):
        return PLACEHOLDER_URL + "（登录接口 URL 正则）"
    path = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]+", "", action)
    path = path.split("?", 1)[0].split("#", 1)[0] or "/"
    escaped = re.escape(path)
    # 同时容忍带 origin 的完整 URL 与纯路径
    return r"(?:https?://[^/]+)?" + escaped + r"(?:\?|$)"


def build_mock_body(shape, success_code):
    """生成结构正确、业务码成功、数据可空的 mock body。"""
    common = {
        "code": success_code,
        "msg": "ok",
        "message": "success",
        "success": True,
        "status": "ok",
    }
    if shape == "webforms":
        # WebForms：靠 302 + 占位 Cookie 撑开，不构造 VIEWSTATE
        return {
            "status": 302,
            "headers": {
                "Location": PLACEHOLDER_URL + "（业务首页，如 /Default.aspx）",
                "Set-Cookie": PLACEHOLDER_SESSION + "=" + PLACEHOLDER_SESSION + "; Path=/",
            },
            "body": "",
        }
    if shape == "oauth":
        return {
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "json": {
                "access_token": PLACEHOLDER_TOKEN,
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": "",
            },
        }
    # 默认 SPA / JSON API：数据可空，凭据字段用占位符
    return {
        "status": 200,
        "headers": {"Content-Type": "application/json"},
        "json": dict(common, **{
            "data": None,
            "token": PLACEHOLDER_TOKEN,
            "access_token": PLACEHOLDER_TOKEN,
            "userId": PLACEHOLDER_USER,
            "roles": [],
        }),
    }


def build_shell_entry_regex(login_url, login_action, failed_markers):
    """生成进壳判定正则建议：URL / DOM / 业务 API / 失败态。"""
    login_target = login_url if isinstance(login_url, str) and login_url else (login_action or "/login")
    escaped_login = re.escape(login_target.split("?", 1)[0])

    return {
        "_note": (
            "同时满足：URL 非登录页 + DOM 出现登录后元素 + 录到至少一条业务 API；"
            "仅跳到空壳首页不算进壳。hash 路由要单独看 #/login 是否消失。"
        ),
        "url_still_login_regex": (
            r"(?i)(?:" + escaped_login + r"|/(?:login|signin|sign-in)(?:[/?#]|$)|#/(?:login|signin))"
        ),
        "url_business_shell_regex": r"^(?!.*(?:login|signin|sign-in)(?:[/?#]|$)).+$",
        "dom_logged_in_markers_regex": [
            r"(?i)(logout|sign\s*out|退出登录|注销)",
            r"(欢迎回来|个人中心|我的账户|用户中心)",
        ],
        "business_api_regex": PLACEHOLDER_URL + "（如 /api/order/list，按进壳后录到的真实请求改）",
        "still_at_gate_markers_regex": failed_markers,
    }


def build_placeholders(login_action, api_prefix, login_url):
    """集中列出所有需要按目标修改的 PLACEHOLDER，附修改指引。"""
    return [
        {
            "path": "target.login_action",
            "current": login_action or PLACEHOLDER_URL,
            "why": "recon 没提取到 action，或需要放宽为正则",
            "how": "填真实登录接口 URL，或把 stub_rules[].match.url_regex 改成能匹配实际请求的正则",
        },
        {
            "path": "target.login_page_url",
            "current": login_url or PLACEHOLDER_URL,
            "why": "进壳判定需要知道登录页路径（含 hash 路由）",
            "how": "填 /login、/signin 或 #/login 等真实路径",
        },
        {
            "path": "target.api_prefix",
            "current": api_prefix,
            "why": "bootstrap / 菜单 / 权限接口前缀需按目标确定",
            "how": "填 /api、/admin/api 等真实前缀",
        },
        {
            "path": "stub_rules[].response.json.code / success / status",
            "current": "由 --success-code 生成",
            "why": "各系统业务成功码约定不同（0 / 200 / true / 'ok'）",
            "how": "重跑时传 --success-code 200 等，或直接编辑本文件",
        },
        {
            "path": "stub_rules[].response.json.token / access_token / userId",
            "current": PLACEHOLDER_TOKEN + " / " + PLACEHOLDER_USER,
            "why": "mock 凭据必须占位，不得使用真实 token",
            "how": "保持占位即可；若前端强校验格式，按目标填无意义的合法形状占位串",
        },
        {
            "path": "login_state.cookies / local_storage / headers",
            "current": PLACEHOLDER_SESSION + " / " + PLACEHOLDER_TOKEN,
            "why": "键名需从登录页 Set-Cookie / Phase 1 抓到的 localStorage 键确定",
            "how": "填真实键名，值继续用占位符；不要写真实会话",
        },
        {
            "path": "shell_entry.business_api_regex",
            "current": PLACEHOLDER_URL,
            "why": "业务 API 路径只能在进壳后通过录 outbound 得到",
            "how": "进壳后把录到的 module 级 API 路径填进来",
        },
        {
            "path": "bootstrap_mocks[].match.url_regex",
            "current": PLACEHOLDER_URL,
            "why": "菜单 / 权限 / 用户信息接口路径因目标而异",
            "how": "按目标实际 bootstrap 接口改，返回结构保持正确、数组可空",
        },
    ]


def build_config(form, success_code):
    """根据 recon 表单信息构造完整 stub 配置。"""
    if not isinstance(form, dict):
        raise ValueError("表单信息 JSON 顶层必须是对象（dict）")

    action = str(first_present(form, ACTION_KEYS, ""))
    method = str(first_present(form, METHOD_KEYS, "POST")).upper()
    js_validation = str(first_present(form, JS_KEYS, ""))
    login_url = str(first_present(form, LOGIN_URL_KEYS, ""))
    api_prefix = str(first_present(form, API_PREFIX_KEYS, infer_api_prefix(action)))

    fields = parse_field_list(form)
    mapped = {"username": [], "password": [], "token": [], "captcha": [], "remember": [], "other": []}
    hidden_names = []
    for name, ftype, _value in fields:
        category, hint = classify_field(name)
        mapped[category].append({"name": name, "type": ftype, "matched_hint": hint})
        if str(ftype).lower() == "hidden":
            hidden_names.append(name)

    # 判定登录形态：含 OAuth/token 路径或 grant_type → oauth；
    # 含 VIEWSTATE/EVENTVALIDATION → webforms；否则默认 SPA/JSON
    lower_action = action.lower()
    all_names = " ".join(n.lower() for n, _t, _v in fields)
    if "grant_type" in all_names or lower_action.endswith("/token") or "oauth" in lower_action:
        shape = "oauth"
    elif "viewstate" in all_names or "eventvalidation" in all_names:
        shape = "webforms"
    else:
        shape = "spa_json"

    login_mock = build_mock_body(shape, success_code)
    login_regex = action_to_regex(action)

    # 失败态识别词：用于判断 stub 后是否仍卡在登录门（纯文本匹配）
    failed_markers = [
        r"(?i)(invalid|incorrect|failed|unauthorized|bad\s+credentials|login\s+failed)",
        r"(用户名或密码|账号或密码|密码错误|登录已过期|请先登录|认证失败|登录失败)",
        r"(unauthorized_client|unsupported_grant_type|invalid_client|invalid_grant)",
    ]

    config = {
        "_meta": {
            "generator": "stub_config.py",
            "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "notice": (
                "合法授权测试用途：无真实凭证的 mock success，仅撑开客户端渲染。"
                "禁止提交真实凭证、禁止爆破、禁止访问门后真实业务数据。"
            ),
            "review_required": True,
            "shape_detected": shape,
        },
        "target": {
            "login_action": action or PLACEHOLDER_URL,
            "login_method": method,
            "login_page_url": login_url or PLACEHOLDER_URL,
            "api_prefix": api_prefix,
        },
        "login_fields": {
            "username": mapped["username"],
            "password": mapped["password"],
            "token_like": mapped["token"],
            "captcha": mapped["captcha"],
            "remember": mapped["remember"],
            "other": mapped["other"],
            "hidden": hidden_names,
            "js_validation": js_validation,
        },
        "stub_rules": [
            {
                "id": "login-mock-success",
                "match": {"url_regex": login_regex, "method": method},
                "response": login_mock,
                "note": "拦截登录接口，返回结构正确/业务码成功/数据可空的 mock，不提交任何表单。",
            },
            {
                "id": "bootstrap-mock-empty",
                "match": {
                    "url_regex": PLACEHOLDER_URL + "（如 " + re.escape(api_prefix) + r"/(user/info|menu|permissions)）",
                    "method": "GET",
                },
                "response": {
                    "status": 200,
                    "headers": {"Content-Type": "application/json"},
                    "json": {"code": success_code, "msg": "ok", "data": []},
                },
                "note": "bootstrap/菜单/权限返回结构正确、数组为空的 mock；空白 UI 属预期。",
            },
            {
                "id": "token-endpoint-mock",
                "match": {
                    "url_regex": PLACEHOLDER_URL + "（如 /oauth/token 或 /api/token）",
                    "method": "POST",
                },
                "response": {
                    "status": 200,
                    "headers": {"Content-Type": "application/json"},
                    "json": {
                        "access_token": PLACEHOLDER_TOKEN,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    },
                },
                "note": "仅前端渲染层 mock，不构造或重放真实 token。",
            },
            {
                "id": "options-cors-allow",
                "match": {"url_regex": r"(?:https?://[^/]+)?" + re.escape(api_prefix) + r"/.*", "method": "OPTIONS"},
                "response": {
                    "status": 204,
                    "headers": {
                        "Access-Control-Allow-Origin": "*",
                        "Access-Control-Allow-Headers": "Authorization, Content-Type",
                        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                    },
                    "body": "",
                },
                "note": "放行预检，避免浏览器拦掉 stub；不写入任何数据。",
            },
        ],
        "login_state": {
            "cookies": [{"name": PLACEHOLDER_URL + "（如 sessionid）", "value": PLACEHOLDER_SESSION}],
            "local_storage": [
                {"key": PLACEHOLDER_URL + "（如 token/access_token/Authorization）", "value": PLACEHOLDER_TOKEN}
            ],
            "headers": [{"name": "Authorization", "value": "Bearer " + PLACEHOLDER_TOKEN}],
        },
        "shell_entry": build_shell_entry_regex(login_url, action, failed_markers),
        "bootstrap_mocks": [
            {
                "url_regex": PLACEHOLDER_URL + "（如 /api/user/info）",
                "empty_value": {"data": None, "list": [], "total": 0},
            },
            {
                "url_regex": PLACEHOLDER_URL + "（如 /api/menu）",
                "empty_value": {"data": []},
            },
            {
                "url_regex": PLACEHOLDER_URL + "（如 /api/permissions）",
                "empty_value": {"data": [], "permissions": []},
            },
        ],
        "placeholders": build_placeholders(action, api_prefix, login_url),
        "prohibited": [
            "不得索要、猜测或使用真实账号口令",
            "不得提交真实登录表单",
            "不得爆破、撞库、密码 spraying",
            "不得拦截并篡改门后业务数据（写操作需另行审批）",
        ],
    }
    return config, mapped


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="登录态 stub 配置生成器（纯本地文件操作，不发网络请求）",
        epilog="示例: python3 stub_config.py --form form_info.json --out config.json --success-code 0",
    )
    parser.add_argument("--form", required=True, help="recon 提取的表单信息 JSON 文件路径")
    parser.add_argument("--out", required=True, help="输出 config.json 路径")
    parser.add_argument(
        "--success-code", default="0",
        help="业务成功码（默认 0；可传 200 / true / ok，按目标改）",
    )
    args = parser.parse_args(argv)

    try:
        with open(args.form, "r", encoding="utf-8") as handle:
            form = json.load(handle)
    except FileNotFoundError:
        print("[错误] 表单信息文件不存在: %s" % args.form, file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print("[错误] 表单信息不是合法 JSON: %s" % exc, file=sys.stderr)
        return 2
    except OSError as exc:
        print("[错误] 读取表单信息失败: %s" % exc, file=sys.stderr)
        return 2

    try:
        config, mapped = build_config(form, parse_success_code(args.success_code))
    except (ValueError, TypeError) as exc:
        print("[错误] 生成配置失败: %s" % exc, file=sys.stderr)
        return 2

    out_dir = os.path.dirname(os.path.abspath(args.out))
    try:
        if out_dir and not os.path.isdir(out_dir):
            os.makedirs(out_dir, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(config, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
    except OSError as exc:
        print("[错误] 写入配置失败: %s" % exc, file=sys.stderr)
        return 2

    hits = sum(len(items) for items in mapped.values())
    print("已生成 stub 配置: %s" % args.out)
    print("识别登录字段 %d 个（用户名 %d / 口令 %d / token %d / 验证码 %d / 记住我 %d）" % (
        hits, len(mapped["username"]), len(mapped["password"]), len(mapped["token"]),
        len(mapped["captcha"]), len(mapped["remember"]),
    ))
    print("stub 规则 %d 条，PLACEHOLDER 待改项 %d 处；请按目标修改后再给 preload.js 使用。" % (
        len(config["stub_rules"]), len(config["placeholders"]),
    ))
    return 0


if __name__ == "__main__":
    sys.exit(main())
