# -*- coding: utf-8 -*-
"""host_policy.py —— P0-6r / P1-16：每 host 的路径、方法、角色表达力。

scope.json 兼容三种写法，不需要重建 target：
  1. 旧 hosts 列表：["a:443", "b:443"]
  2. hosts 对象：  [{"host": "a:443", "include_paths": ["/api"], ...}]
  3. host_policies：{"a:443": {"include_paths": [...], ...}}

规则只有收窄语义，不扩大任何已有 scope：
  include_paths  非空时，path 必须命中其一（前缀）
  exclude_paths  命中即拒
  methods        非空时，method 必须在内
  roles          非空时，调用角色必须在内（未报角色视为控制面，不按此条拦）
"""
import fnmatch
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import scope_util  # noqa: E402
import target_paths  # noqa: E402

FIELDS = ("include_paths", "exclude_paths", "methods", "roles")


def _endpoint(url):
    return scope_util.endpoint_of(url)[1] if hasattr(scope_util, "endpoint_of") else ""


def _host_of(url):
    try:
        u = urlsplit(str(url or ""))
    except Exception:
        return ""
    host = (u.hostname or "").lower()
    if not host:
        return ""
    port = u.port or (443 if u.scheme == "https" else 80)
    return ("[%s]:%d" % (host, port)) if ":" in host else ("%s:%d" % (host, port))


def _matches(path, pattern):
    pattern = str(pattern or "")
    if not pattern:
        return False
    if any(ch in pattern for ch in "?["):
        pv = scope_util.normalize_path_views(path)
        if not pv.get("ok"):
            return False
        return fnmatch.fnmatch(pv.get("canonical") or "/", pattern)
    return scope_util.path_prefix_matches(path, pattern)


def policies(scope):
    """归一成 {endpoint: policy}；hosts 对象与 host_policies 合并，后者优先。"""
    out = {}
    scope = scope if isinstance(scope, dict) else {}
    h_list = scope.get("hosts")
    for entry in (h_list if isinstance(h_list, list) else []):
        if not isinstance(entry, dict):
            continue
        host = str(entry.get("host") or entry.get("hostname") or "").strip().lower()
        if not host:
            continue
        # P1-16：hosts 对象按精确 endpoint 归一，默认端口与 URL 侧一致。
        if ":" not in host:
            scheme = str(entry.get("scheme") or "http").lower()
            host = "%s:%s" % (host, 443 if scheme == "https" else 80)
        out[host] = {k: entry.get(k) for k in FIELDS
                     if isinstance(entry.get(k), list) and entry.get(k)}
    hp_raw = scope.get("host_policies")
    if hp_raw is not None and not isinstance(hp_raw, dict):
        raise ValueError("scope.host_policies 必须是 JSON 对象")
    for host, pol in (hp_raw or {}).items():
        if not isinstance(pol, dict):
            continue
        key = str(host or "").strip().lower()
        cur = out.setdefault(key, {})
        for k in FIELDS:
            if isinstance(pol.get(k), list) and pol.get(k):
                cur[k] = pol.get(k)
    return out


def check(scope, url, method="GET", role=""):
    endpoint = _host_of(url)
    path = urlsplit(str(url or "")).path or "/"
    pviews = scope_util.normalize_path_views(path)
    if not pviews.get("ok"):
        return {"allowed": False, "code": "PATH_INVALID", "host": endpoint,
                "policy": {}, "rule": {},
                "reason": "路径包含控制字符/NUL/非法 UTF-8 编码",
                "fix": "修正请求路径，去除控制字符/非法百分号编码"}
    pol = policies(scope).get(endpoint) or {}
    if not pol:
        return {"allowed": True, "code": "OK", "host": endpoint, "policy": {},
                "reason": "host 无额外策略"}
    method = str(method or "GET").upper()
    role_s = str(role or "").strip()

    allow = [str(x) for x in (pol.get("include_paths") or []) if str(x).strip()]
    deny = [str(x) for x in (pol.get("exclude_paths") or []) if str(x).strip()]
    if pviews.get("suspicious") and (allow or deny):
        return {"allowed": False, "code": "PATH_TRAVERSAL_DENIED", "host": endpoint,
                "policy": pol, "rule": {"suspicious_path": True},
                "reason": "路径存在编码分隔符/遍历混淆且配置了路径规则，保守拒绝",
                "fix": "改用不含编码分隔符/点段遍历的规范路径"}
    match_path = pviews.get("canonical") or path
    if allow and not any(_matches(match_path, p) for p in allow):
        return {"allowed": False, "code": "HOST_PATH_NOT_INCLUDED", "host": endpoint,
                "policy": pol, "rule": {"include_paths": allow},
                "reason": "路径 %s 不在 %s 的 include_paths（%s）" %
                          (path, endpoint, ", ".join(allow)),
                "fix": "在 scope.host_policies['%s'].include_paths 加入该路径前缀，"
                       "或换 include_paths 内的路径" % endpoint}
    for p in deny:
        if _matches(match_path, p):
            return {"allowed": False, "code": "HOST_PATH_EXCLUDED", "host": endpoint,
                    "policy": pol, "rule": {"exclude_paths": [p]},
                    "reason": "路径 %s 命中 %s 的 exclude_paths（%s）" %
                              (path, endpoint, p),
                    "fix": "该路径在 scope.host_policies['%s'].exclude_paths 中被排除；"
                           "换未被排除的路径，或由人从 exclude_paths 移除 %s"
                           % (endpoint, p)}
    methods = [str(x).upper() for x in (pol.get("methods") or []) if str(x).strip()]
    if methods and method not in methods:
        return {"allowed": False, "code": "HOST_METHOD_DENIED", "host": endpoint,
                "policy": pol, "rule": {"methods": methods},
                "reason": "方法 %s 不在 %s 的 methods（%s）" %
                          (method, endpoint, "/".join(methods)),
                "fix": "改用 %s 之一；若确需 %s，由人更新 scope.host_policies['%s']"
                       ".methods" % ("/".join(methods), method, endpoint)}
    roles = [str(x).lower() for x in (pol.get("roles") or []) if str(x).strip()]
    if roles and role_s and role_s.lower() not in roles:
        return {"allowed": False, "code": "HOST_ROLE_DENIED", "host": endpoint,
                "policy": pol, "rule": {"roles": roles},
                "reason": "角色 %s 不在 %s 的 roles（%s）" %
                          (role_s, endpoint, "/".join(roles)),
                "fix": "换 %s 之一执行，或更新 scope.host_policies['%s'].roles"
                       % ("/".join(roles), endpoint)}
    return {"allowed": True, "code": "OK", "host": endpoint, "policy": pol,
            "reason": "命中 %s 的 host 策略" % endpoint}


def adjudicate(scope, url, method="GET", role=""):
    """v8.2.1 C-2：运行期 host 策略三态裁决。

    allow   = 命中配置且放行
    deny    = 命中配置且拒绝（附规则）
    unknown = 该 host 没有配置 host 策略，交给 constraints 继续判
    """
    endpoint = _host_of(url)
    pviews = scope_util.normalize_path_views(urlsplit(str(url or "")).path or "/")
    if not pviews.get("ok"):
        return {"decision": "deny", "allowed": False, "code": "PATH_INVALID",
                "host": endpoint, "policy": {}, "rule": {},
                "reason": "路径包含控制字符/NUL/非法 UTF-8 编码",
                "fix": "修正请求路径"}
    pol = policies(scope).get(endpoint) or {}
    if not pol:
        return {"decision": "unknown", "allowed": True, "code": "NO_HOST_POLICY",
                "host": endpoint, "policy": {}, "rule": {},
                "reason": "host %s 未配置 host 策略，回退 constraints" % endpoint}
    res = check(scope, url, method=method, role=role)
    out = dict(res)
    out["decision"] = "allow" if res.get("allowed") else "deny"
    out["rule"] = res.get("rule") or {}
    return out


def set_policy(target, host, include_paths=None, exclude_paths=None,
               methods=None, roles=None):
    host = str(host or "").strip().lower()
    if not host:
        raise ValueError("host 不能为空")
    p = target_paths.scope_path(target)
    scope = json.loads(Path(p).read_text(encoding="utf-8"))
    cur = dict((scope.get("host_policies") or {}).get(host) or {})
    for key, val in (("include_paths", include_paths), ("exclude_paths", exclude_paths),
                     ("methods", methods), ("roles", roles)):
        if val is not None:
            vals = [str(x).strip() for x in val if str(x).strip()]
            if key == "methods":
                vals = [x.upper() for x in vals]
            cur[key] = vals
    scope.setdefault("host_policies", {})[host] = cur
    Path(p).write_text(json.dumps(scope, ensure_ascii=False, indent=2) + "\n",
                       encoding="utf-8")
    return {"schema": "host-policy/v1", "ok": True, "host": host, "policy": cur}


def compile_plan(scope):
    """dry-run：把每 host 的最终规则摊开，附会拦掉的示例请求。"""
    pols = policies(scope)
    rows = []
    for host, pol in sorted(pols.items()):
        examples = []
        for p in pol.get("exclude_paths") or []:
            examples.append({"method": "GET", "url": "http://%s%s" % (host, p),
                             "why": "exclude_paths"})
        for p in pol.get("include_paths") or []:
            examples.append({"method": "GET", "url": "http://%s%s/outside" % (host, p),
                             "why": "不在 include_paths 的示例"})
        rows.append({"host": host, "policy": pol,
                     "denied_examples": examples,
                     "path_rule_count": len(pol.get("include_paths") or []) +
                                        len(pol.get("exclude_paths") or [])})
    return {"schema": "host-policy-compile/v1", "ok": True,
            "hosts": rows, "count": len(rows),
            "note": "dry-run 只读；写盘用 scope policy set"}