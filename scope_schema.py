#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scope_schema —— scope/v4 规范化、匹配、子集裁决与防回滚完整性校验（纯标准库，不依赖 graph）。

设计要点（与 scope_v4.js 逐函数同构，共享 schemas/scope_v4_vectors.json）：
  - endpoint 精确 scheme + host + port + include/exclude 段前缀；禁止 * 通配主机名；
    127.0.0.1 / localhost / 0.0.0.0 互不别名。
  - URL path 只做一次百分号解码后规范化；拒绝反斜杠/控制字符/残留 %（双重编码）/`.` 与 `..` 段。
    Python 侧额外在 urlsplit 阶段提取原始 path，避免解析器差异。
  - is_subset 使用前缀树有限见证 BFS（数学上完备的前缀包含/排除判定），不靠字符串 startsWith。
  - 防回滚：scope_mac = HMAC-SHA256(lease_key, canonical_json(v4 不含 _integrity))，叠加进程内版本
    单调水位（max_version）与同版本内容哈希比对；已见签名目标禁止删除 _integrity 降级。
"""
from collections import deque
import copy
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import threading
import time
import urllib.parse

SCHEMA_VERSION = "scope/v4"
DEFAULT_METHODS = ["GET", "HEAD", "OPTIONS"]
ALLOWED_METHODS_VOCAB = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
_VOCAB_SET = frozenset(ALLOWED_METHODS_VOCAB)
_FORBIDDEN_METHODS = frozenset(("TRACE", "TRACK", "CONNECT"))

_PCT_BAD_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_SCHEME_RE = re.compile(r"^https?://", re.I)

_STATE_LOCK = threading.Lock()
_SCOPE_STATE = {}  # realpath(target_dir) -> {"max_version": int, "had_mac": bool, "canon_hash_at_max": str}


class ScopeSchemaError(ValueError):
    """scope 结构/字段非法。"""


class ScopeSubsetError(ValueError):
    """intent_scope 不是 project_scope 的子集。"""

    code = "INTENT_SCOPE_NOT_SUBSET"

    def __init__(self, message, offending=None):
        super().__init__(message)
        self.offending = list(offending or [])


def _err(msg):
    raise ScopeSchemaError(msg)


def _has_bad_url_chars(s):
    for ch in s:
        o = ord(ch)
        if o < 32 or o == 127 or ch == "\\":
            return True
    return False


def _clean_host(raw_host):
    if not isinstance(raw_host, str):
        _err("endpoint.host 必须是字符串")
    h = raw_host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h.endswith("."):
        h = h[:-1]
    if not h or "*" in h:
        _err("endpoint.host 为空或含通配符 *")
    if h.startswith(".") or ".." in h:
        _err("endpoint.host 含空标签")
    for ch in h:
        if ord(ch) < 33 or ord(ch) == 127 or ch in "/\\@?#":
            _err("endpoint.host 含非法字符：%r" % ch)
    return h


def _is_ip_literal(host):
    try:
        ipaddress.ip_address(host)
        return True
    except Exception:
        return False


def normalize_path_prefix(raw):
    """规范化路径前缀：单次百分号解码 + 严格 fail-closed 校验；根保留为 '/'，其余去尾斜杠。"""
    if not isinstance(raw, str) or not raw:
        _err("路径前缀必须是非空字符串")
    if not raw.startswith("/"):
        _err("路径前缀必须以 / 开头：%r" % raw)
    if _has_bad_url_chars(raw):
        _err("路径前缀含反斜杠或控制字符：%r" % raw)
    if _PCT_BAD_RE.search(raw):
        _err("路径前缀含非法百分号编码：%r" % raw)
    raw_segs = raw.split("/")
    for seg in raw_segs:
        if seg in (".", ".."):
            _err("路径前缀含 . 或 .. 段：%r" % raw)
    try:
        decoded_bytes = urllib.parse.unquote_to_bytes(raw)
        decoded = decoded_bytes.decode("utf-8", errors="strict")
    except Exception as exc:
        _err("路径前缀百分号解码后非合法 UTF-8：%s" % exc)
    if _has_bad_url_chars(decoded) or "%" in decoded:
        _err("路径前缀解码后含反斜杠/控制字符/二次编码 %：%r" % raw)
    segs_out = []
    for seg in decoded.split("/"):
        if seg == "":
            continue
        if seg in (".", ".."):
            _err("路径前缀解码后含 . 或 .. 段：%r" % raw)
        segs_out.append(seg)
    return ("/" + "/".join(segs_out)) if segs_out else "/"


def _canon_url_path(raw_path):
    p = raw_path if raw_path else "/"
    try:
        return normalize_path_prefix(p)
    except ScopeSchemaError:
        return None


def _url_parts(url):
    """提取 URL 的 (scheme, host, port, canonical_path)；非法一律返回 None（供匹配 fail-closed）。"""
    if not isinstance(url, str) or not url:
        return None
    if _has_bad_url_chars(url):
        return None
    try:
        u = urllib.parse.urlsplit(url)
        scheme = (u.scheme or "").lower()
        if scheme not in ("http", "https"):
            return None
        host = (u.hostname or "").strip("[]").lower()
        if host.endswith("."):
            host = host[:-1]
        if not host or "*" in host or host.startswith(".") or ".." in host:
            return None
        try:
            p = u.port
        except Exception:
            return None
        if p is None:
            p = 443 if scheme == "https" else 80
        if not isinstance(p, int) or p < 1 or p > 65535:
            return None
        cpath = _canon_url_path(u.path or "/")
        if cpath is None:
            return None
        return (scheme, host, p, cpath)
    except Exception:
        return None


def _norm_methods(raw, default=None):
    if raw is None or raw == []:
        return list(default if default is not None else DEFAULT_METHODS)
    if not isinstance(raw, list):
        _err("allowed_methods 必须是数组")
    out = []
    for item in raw:
        if not isinstance(item, str):
            _err("allowed_methods 元素必须是字符串")
        m = item.strip().upper()
        if m not in _VOCAB_SET or m in _FORBIDDEN_METHODS:
            _err("不允许或未知的 HTTP 方法：%r" % item)
        if m not in out:
            out.append(m)
    return out if out else list(default if default is not None else DEFAULT_METHODS)


def _norm_path_list(raw, is_include):
    if raw is None or (isinstance(raw, list) and len(raw) == 0):
        return ["/"] if is_include else []
    if not isinstance(raw, list):
        _err("include_paths/exclude_paths 必须是数组")
    out = []
    for item in raw:
        p = normalize_path_prefix(item)
        if p not in out:
            out.append(p)
    out.sort()
    if is_include and not out:
        return ["/"]
    return out


def _norm_endpoint(ep, global_methods, scope_scheme=None):
    if not isinstance(ep, dict):
        _err("endpoint 必须是对象")
    scheme = ep.get("scheme") or scope_scheme or "http"
    if not isinstance(scheme, str):
        _err("endpoint.scheme 必须是字符串")
    scheme = scheme.strip().lower()
    if scheme not in ("http", "https"):
        _err("非法 endpoint.scheme：%r" % scheme)
    host = _clean_host(ep.get("host"))
    default_port = 443 if scheme == "https" else 80
    port = ep["port"] if "port" in ep and ep["port"] is not None else default_port
    if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
        _err("非法 endpoint.port：%r" % port)
    subdomains = ep.get("subdomains", False)
    if not isinstance(subdomains, bool):
        _err("endpoint.subdomains 必须是布尔值")
    if subdomains and _is_ip_literal(host):
        _err("IP 字面地址不能开启 subdomains：%r" % host)
    all_ports = ep.get("all_ports", False)
    if not isinstance(all_ports, bool):
        _err("endpoint.all_ports 必须是布尔值")
    inc = _norm_path_list(ep.get("include_paths"), True)
    exc = _norm_path_list(ep.get("exclude_paths"), False)
    if ep.get("allowed_methods") is None or ep.get("allowed_methods") == []:
        emethods = list(global_methods)
    else:
        emethods = _norm_methods(ep.get("allowed_methods"), global_methods)
    if not set(emethods).issubset(set(global_methods)):
        _err("endpoint.allowed_methods 超出全局 allowed_methods：%r" % emethods)
    out = {
        "scheme": scheme,
        "host": host,
        "port": port,
        "subdomains": subdomains,
        "include_paths": inc,
        "exclude_paths": exc,
        "allowed_methods": emethods,
    }
    # 只为兼容旧签名：all_ports=false 时不写键，避免改变历史 scope_mac 的 canonical JSON。
    if all_ports:
        out["all_ports"] = True
    return out


def normalize_scope(raw):
    """严格规范化 scope/v4 文档；非 scope/v4 或非法字段一律抛 ScopeSchemaError(ValueError)。"""
    if not isinstance(raw, dict):
        _err("scope 必须是 JSON 对象")
    if raw.get("schema_version") != SCHEMA_VERSION:
        _err("normalize_scope 只接受 schema_version='scope/v4'，实得 %r" % raw.get("schema_version"))
    ver_raw = raw.get("version", 1)
    if ver_raw is None:
        ver_raw = 1
    if isinstance(ver_raw, bool) or not isinstance(ver_raw, int) or ver_raw < 1:
        _err("version 必须是 >=1 的整数")
    gm = _norm_methods(raw.get("allowed_methods"), DEFAULT_METHODS)
    eps_raw = raw.get("endpoints")
    if eps_raw is None:
        eps_raw = []
    if not isinstance(eps_raw, list):
        _err("endpoints 必须是数组")
    eps = []
    seen = set()
    for e in eps_raw:
        ne = _norm_endpoint(e, gm, raw.get("scheme"))
        k = json.dumps(ne, sort_keys=True, ensure_ascii=False)
        if k not in seen:
            seen.add(k)
            eps.append(ne)
    eps.sort(key=lambda x: (x["scheme"], x["host"], x["port"], bool(x.get("all_ports")),
                            x["include_paths"], x["exclude_paths"], x["allowed_methods"]))
    ks = raw.get("kill_switch", False)
    if not isinstance(ks, bool):
        ks = bool(ks)
    out = {
        "schema_version": SCHEMA_VERSION,
        "version": int(ver_raw),
        "endpoints": eps,
        "allowed_methods": gm,
        "kill_switch": ks,
    }
    if isinstance(raw.get("rate_limit"), dict) and raw.get("rate_limit"):
        out["rate_limit"] = copy.deepcopy(raw["rate_limit"])
    if "intent_budget" in raw and raw.get("intent_budget") is not None:
        try:
            out["intent_budget"] = int(raw["intent_budget"])
        except Exception:
            _err("intent_budget 必须是整数")
    if raw.get("constraints"):
        out["constraints"] = copy.deepcopy(raw["constraints"])
    return out


def _under(p, q):
    if q == "/" or p == q:
        return True
    return p.startswith(q + "/")


def _in_path_set(path, inc, exc):
    for x in exc or []:
        if _under(path, x):
            return False
    for a in inc or []:
        if _under(path, a):
            return True
    return False


def _path_included_only(p, inc):
    for a in inc or []:
        if _under(p, a):
            return True
    return False


def path_set_subset(a_inc, a_exc, b_inc, b_exc):
    """精确判定 A ⊆ B（基于前缀路径集合）。

    只需检查长度 <= D_max（所有前缀最大段数）的前缀段序列：任何路径 p 截断到前 D_max 段后，
    对任意 |q|<=D_max 的前缀 q 是否满足 p.startswith(q) 完全不变。BFS 在每层只分支到该前缀在
    组合字典树中的字面量后继段 + 一个特殊哨兵段（代表所有其它非字面量段），完备且有限。
    """
    a_inc = list(a_inc or ["/"])
    a_exc = list(a_exc or [])
    b_inc = list(b_inc or ["/"])
    b_exc = list(b_exc or [])
    all_prefixes = list(a_inc) + list(a_exc) + list(b_inc) + list(b_exc)
    split_prefixes = [[s for s in str(p).split("/") if s != ""] for p in all_prefixes]
    d_max = max([len(segs) for segs in split_prefixes] + [1])
    trie = {}
    for segs in split_prefixes:
        node = trie
        for s in segs:
            node = node.setdefault(s, {})

    queue = deque([()])
    while queue:
        u = queue.popleft()
        path_str = ("/" + "/".join(u)) if u else "/"
        in_a = _in_path_set(path_str, a_inc, a_exc)
        if in_a and not _in_path_set(path_str, b_inc, b_exc):
            return False
        if len(u) >= d_max:
            continue
        node = trie
        for s in u:
            node = node.get(s, {}) if isinstance(node, dict) else {}
        branches = list(node.keys()) if isinstance(node, dict) else []
        branches.append("__apf_sentinel_seg__")
        for b in branches:
            queue.append(u + (b,))
    return True


def _host_covered_by(child_ep, parent_ep):
    ch = child_ep["host"]
    ph = parent_ep["host"]
    if not parent_ep["subdomains"]:
        return (not child_ep["subdomains"]) and ch == ph
    if child_ep["subdomains"]:
        return ch == ph or ch.endswith("." + ph)
    return ch == ph or ch.endswith("." + ph)


def _subset_violations_for(c_norm, p_norm):
    out = []
    c_gm = set(c_norm["allowed_methods"])
    p_gm = set(p_norm["allowed_methods"])
    if not c_gm.issubset(p_gm):
        out.append({
            "code": "INTENT_SCOPE_NOT_SUBSET",
            "endpoint": "*",
            "field": "allowed_methods",
            "offending_methods": sorted(c_gm - p_gm),
            "reason": "子集 allowed_methods 超出父 scope：%s" % sorted(c_gm - p_gm),
        })
    p_eps = p_norm["endpoints"]
    for ce in c_norm["endpoints"]:
        label = "%s://%s:%d" % (ce["scheme"], ce["host"] if ":" not in ce["host"] else "[%s]" % ce["host"], ce["port"])
        matched = False
        why = ""
        for pe in p_eps:
            if pe["scheme"] != ce["scheme"]:
                continue
            if pe.get("all_ports"):
                pass
            elif ce.get("all_ports") or pe["port"] != ce["port"]:
                continue
            if not _host_covered_by(ce, pe):
                continue
            if not path_set_subset(ce["include_paths"], ce["exclude_paths"],
                                   pe["include_paths"], pe["exclude_paths"]):
                why = "路径 include/exclude 集合超出父端点"
                continue
            if not set(ce["allowed_methods"]).issubset(set(pe["allowed_methods"])):
                why = "端点 allowed_methods 超出父端点"
                continue
            matched = True
            break
        if not matched:
            if not why:
                why = "父 scope 中无匹配的 scheme/host/port/subdomains 授权端点"
            ep_copy = copy.deepcopy(ce)
            out.append({
                "code": "INTENT_SCOPE_NOT_SUBSET",
                "endpoint": ep_copy,
                "host": ce["host"],
                "reason": why,
            })
    return out


def is_subset(child, parent):
    c_norm = as_canonical_scope(child)
    p_norm = as_canonical_scope(parent)
    return not _subset_violations_for(c_norm, p_norm)


def subset_violations(child, parent):
    c_norm = as_canonical_scope(child)
    p_norm = as_canonical_scope(parent)
    return _subset_violations_for(c_norm, p_norm)


def _endpoint_from_string(s, default_scheme="http", default_methods=None):
    s = str(s or "").strip()
    if not s:
        _err("空 endpoint 字符串")
    if _SCHEME_RE.match(s):
        u = urllib.parse.urlsplit(s)
        scheme = (u.scheme or default_scheme).lower()
        host = (u.hostname or "").strip("[]")
        port = u.port or (443 if scheme == "https" else 80)
        try:
            inc = [normalize_path_prefix(u.path or "/")]
        except Exception:
            inc = ["/"]
        return {"scheme": scheme, "host": host, "port": port, "include_paths": inc}
    port = None
    host = s
    if s.startswith("["):
        if "]:" in s:
            host, ps = s[1:].split("]:", 1)
            try:
                port = int(ps)
            except Exception:
                port = ps
        else:
            host = s[1:-1]
    elif s.count(":") == 1:
        host, ps = s.split(":", 1)
        try:
            port = int(ps)
        except Exception:
            port = ps
    e = {"host": host}
    if port is not None:
        e["port"] = port
    return e


def normalize_intent_scope_spec(spec, project_scope):
    """把 intent_scope 输入（v4 dict 或 {endpoints, allowed_methods}，支持字符串端点）规范化为 v4。"""
    p_norm = as_canonical_scope(project_scope)
    if isinstance(spec, str):
        spec = {"endpoints": [spec]}
    if not isinstance(spec, dict):
        _err("intent_scope 必须是对象或字符串")
    default_scheme = str(spec.get("scheme") or (p_norm["endpoints"][0]["scheme"] if p_norm["endpoints"] else "http"))
    eps_in = spec.get("endpoints") or []
    if not isinstance(eps_in, list) or not eps_in:
        _err("intent_scope.endpoints 必须是非空数组")
    conv_eps = []
    any_explicit_ep_methods = False
    union_methods = []
    for e in eps_in:
        if isinstance(e, str):
            e2 = _endpoint_from_string(e, default_scheme)
        elif isinstance(e, dict):
            e2 = copy.deepcopy(e)
        else:
            _err("intent_scope endpoint 必须是对象或字符串")
        if e2.get("scheme") is None or not e2.get("scheme"):
            e2["scheme"] = default_scheme
        if isinstance(e2.get("allowed_methods"), list) and e2.get("allowed_methods"):
            any_explicit_ep_methods = True
            for m in e2["allowed_methods"]:
                mu = str(m).upper()
                if mu not in union_methods:
                    union_methods.append(mu)
        conv_eps.append(e2)
    top_methods = spec.get("allowed_methods")
    if top_methods is None or top_methods == []:
        if any_explicit_ep_methods:
            top_methods = union_methods
        else:
            top_methods = list(p_norm["allowed_methods"])
    doc = {
        "schema_version": SCHEMA_VERSION,
        "version": spec.get("version") or 1,
        "endpoints": conv_eps,
        "allowed_methods": top_methods,
        "kill_switch": False,
    }
    return normalize_scope(doc)


def migrate_scope_to_v4(old_doc):
    """把 legacy apf-scope/v1 / v3 scope 显式迁移为规范 scope/v4（不改写原 dict）。"""
    if not isinstance(old_doc, dict):
        _err("legacy scope 必须是对象")
    if old_doc.get("schema_version") == SCHEMA_VERSION:
        return normalize_scope(old_doc)
    try:
        import scope_util
        gm = scope_util.effective_allowed_methods(old_doc)
        for m in list(gm):
            if m in _FORBIDDEN_METHODS:
                gm.remove(m)
        if not gm:
            gm = list(DEFAULT_METHODS)
    except Exception:
        raw_gm = old_doc.get("allowed_methods")
        gm = [str(m).upper() for m in raw_gm if str(m).upper() in _VOCAB_SET] if isinstance(raw_gm, list) else []
        gm = gm or list(DEFAULT_METHODS)

    default_scheme = str(old_doc.get("scheme") or "http").lower()
    scheme_by_host = {}
    for k, v in (old_doc.get("scheme_by_host") or {}).items():
        scheme_by_host[str(k).strip().lower()] = str(v or default_scheme).lower()

    host_policies = old_doc.get("host_policies") or {}
    if not isinstance(host_policies, dict):
        host_policies = {}

    raw_endpoints = []
    if isinstance(old_doc.get("endpoints"), list) and old_doc.get("endpoints"):
        raw_endpoints = list(old_doc["endpoints"])
    else:
        for h in (old_doc.get("hosts") or []):
            if isinstance(h, dict):
                hh = dict(h)
                hh.setdefault("scheme", default_scheme)
                raw_endpoints.append(hh)
            else:
                raw_endpoints.append(_endpoint_from_string(str(h), default_scheme))

    eps = []
    for e in raw_endpoints:
        if not isinstance(e, dict):
            continue
        e2 = copy.deepcopy(e)
        h_key = str(e2.get("host") or "").strip("[]").lower()
        port = e2.get("port") or (443 if (e2.get("scheme") or scheme_by_host.get("%s:%s" % (h_key, "")) or default_scheme) == "https" else 80)
        try:
            port = int(port)
        except Exception:
            port = 443 if default_scheme == "https" else 80
        ep_key = ("[%s]:%s" % (h_key, port)) if ":" in h_key else ("%s:%s" % (h_key, port))
        scheme = e2.get("scheme") or scheme_by_host.get(ep_key) or scheme_by_host.get(h_key) or default_scheme
        if scheme not in ("http", "https"):
            scheme = default_scheme if default_scheme in ("http", "https") else "http"
        e2["scheme"] = scheme
        e2["port"] = port
        hp = host_policies.get(ep_key) or host_policies.get(h_key) or {}
        if isinstance(hp, dict):
            if e2.get("include_paths") is None and hp.get("include_paths"):
                e2["include_paths"] = hp["include_paths"]
            if e2.get("exclude_paths") is None and hp.get("exclude_paths"):
                e2["exclude_paths"] = hp["exclude_paths"]
            ep_m = e2.get("allowed_methods") or hp.get("methods") or hp.get("allowed_methods")
            if isinstance(ep_m, list) and ep_m:
                em_clean = [str(m).upper() for m in ep_m
                            if str(m).upper() in _VOCAB_SET and str(m).upper() in gm]
                if em_clean:
                    e2["allowed_methods"] = em_clean
        e2.setdefault("include_paths", ["/"])
        e2.setdefault("exclude_paths", [])
        eps.append(e2)

    ver = old_doc.get("version") or 1
    try:
        ver = max(1, int(ver))
    except Exception:
        ver = 1
    doc = {
        "schema_version": SCHEMA_VERSION,
        "version": ver,
        "endpoints": eps,
        "allowed_methods": gm,
        "kill_switch": bool(old_doc.get("kill_switch", False)),
    }
    if isinstance(old_doc.get("rate_limit"), dict) and old_doc.get("rate_limit"):
        doc["rate_limit"] = copy.deepcopy(old_doc["rate_limit"])
    if "intent_budget" in old_doc and old_doc.get("intent_budget") is not None:
        doc["intent_budget"] = old_doc["intent_budget"]
    if old_doc.get("constraints"):
        doc["constraints"] = copy.deepcopy(old_doc["constraints"])
    return normalize_scope(doc)


def as_canonical_scope(doc):
    if isinstance(doc, dict) and doc.get("schema_version") == SCHEMA_VERSION:
        return normalize_scope(doc)
    return migrate_scope_to_v4(doc or {})


def _ep_key(ep):
    h = ep["host"]
    host_part = ("[%s]" % h) if ":" in h else h
    if ep.get("subdomains"):
        host_part = "*." + host_part
    port_part = "*" if ep.get("all_ports") else str(ep["port"])
    return "%s:%s" % (host_part, port_part)


def legacy_view_for_target_scope(canonical):
    """从规范 v4 派生 Target/Policy/host_policy 可直接消费的 legacy 字段视图。"""
    c = normalize_scope(canonical)
    hosts = []
    scheme_by_host = {}
    hp_groups = {}
    for ep in c["endpoints"]:
        k = _ep_key(ep)
        if k not in hosts:
            hosts.append(k)
        if k not in scheme_by_host:
            scheme_by_host[k] = ep["scheme"]
        hp_groups.setdefault(k, []).append(ep)
    host_policies = {}
    for k, eps in hp_groups.items():
        inc = []
        for e in eps:
            for p in e["include_paths"]:
                if p not in inc:
                    inc.append(p)
        exc = list(eps[0]["exclude_paths"])
        for e in eps[1:]:
            exc = [x for x in exc if x in e["exclude_paths"]]
        ms = []
        for e in eps:
            for m in e["allowed_methods"]:
                if m not in ms:
                    ms.append(m)
        host_policies[k] = {"include_paths": sorted(inc), "exclude_paths": sorted(exc), "methods": ms}
    view = {
        "hosts": hosts,
        "scheme_by_host": scheme_by_host,
        "scheme": c["endpoints"][0]["scheme"] if c["endpoints"] else "http",
        "host_policies": host_policies,
        "endpoints": copy.deepcopy(c["endpoints"]),
        "schema_version": SCHEMA_VERSION,
        "allowed_methods": list(c["allowed_methods"]),
        "kill_switch": bool(c["kill_switch"]),
    }
    return view


def _host_matches_ep(ep, url_host):
    eh = ep["host"]
    if url_host == eh:
        return True
    if ep.get("subdomains") and url_host.endswith("." + eh):
        prefix = url_host[: -(len(eh) + 1)]
        if prefix and not prefix.startswith(".") and not prefix.endswith("."):
            return True
    return False


def _url_matches_ep_path(ep, canon_p):
    for x in ep.get("exclude_paths") or []:
        if _under(canon_p, x):
            return False
    for inc in ep.get("include_paths") or ["/"]:
        if _under(canon_p, inc):
            return True
    return False


def endpoint_matches_url(ep, url, method=None):
    parts = _url_parts(url)
    if parts is None:
        return False
    scheme, host, port, cpath = parts
    escheme = str(ep.get("scheme") or "http").lower()
    eport = ep.get("port") or (443 if escheme == "https" else 80)
    ehost = str(ep.get("host") or "").strip("[]").lower()
    if ehost.endswith("."):
        ehost = ehost[:-1]
    if scheme != escheme or (not ep.get("all_ports") and port != eport):
        return False
    # 临时对象复用统一规则
    tmp_ep = {"host": ehost, "subdomains": bool(ep.get("subdomains", False)),
              "include_paths": ep.get("include_paths") or ["/"],
              "exclude_paths": ep.get("exclude_paths") or []}
    if not _host_matches_ep(tmp_ep, host):
        return False
    if not _url_matches_ep_path(tmp_ep, cpath):
        return False
    if method is not None and str(method).strip() != "":
        m = str(method).strip().upper()
        em = ep.get("allowed_methods") or list(DEFAULT_METHODS)
        if m not in em:
            return False
    return True


def _matched_endpoints(norm_scope, url):
    parts = _url_parts(url)
    if parts is None:
        return None
    scheme, host, port, cpath = parts
    matched = []
    for ep in norm_scope["endpoints"]:
        if ep["scheme"] != scheme or (not ep.get("all_ports") and ep["port"] != port):
            continue
        if not _host_matches_ep(ep, host):
            continue
        if not _url_matches_ep_path(ep, cpath):
            continue
        matched.append(ep)
    return matched


def check_method_scope(url, method, scope_doc):
    """在 URL 匹配任一 endpoint 的前提下判定 HTTP 方法是否被全局与至少一个匹配端点允许。"""
    try:
        norm = as_canonical_scope(scope_doc)
    except Exception as exc:
        return {"allowed": False, "code": "SCOPE_INVALID", "reason": "scope 结构非法：%s" % exc}
    m = str(method or "GET").upper()
    matched = _matched_endpoints(norm, url)
    if not matched:
        return {"allowed": False, "code": "SCOPE", "reason": "URL 不在授权 endpoint 范围内"}
    if m not in norm["allowed_methods"]:
        return {"allowed": False, "code": "METHOD", "reason": "全局 allowed_methods 不允许方法 %s" % m}
    if any(m in ep["allowed_methods"] for ep in matched):
        return {"allowed": True, "code": "ALLOW", "reason": "方法与端点范围匹配"}
    return {"allowed": False, "code": "METHOD", "reason": "endpoint 授权 allowed_methods 不含方法 %s" % m}


def check_endpoint_scope(url, scope_doc):
    """只判定 scheme/host/port/path 是否落在任一授权 endpoint（不查 method，供 guard 第 5 步）。"""
    try:
        norm = as_canonical_scope(scope_doc)
    except Exception as exc:
        return {"allowed": False, "code": "SCOPE", "reason": "scope 结构非法：%s" % exc}
    matched = _matched_endpoints(norm, url)
    if not matched:
        return {"allowed": False, "code": "SCOPE", "reason": "URL 不在 scope/v4 任何授权 endpoint 范围内：%s" % str(url)[:160]}
    return {"allowed": True, "code": "ALLOW", "reason": "endpoint 范围匹配"}


def check_scope(url, scope_doc, method="GET"):
    """先查 endpoint 范围（SCOPE），再查全局与命中 endpoint 的 allowed_methods（METHOD）。"""
    try:
        norm = as_canonical_scope(scope_doc)
    except Exception as exc:
        return {"allowed": False, "code": "SCOPE", "reason": "scope 结构非法：%s" % exc}
    matched = _matched_endpoints(norm, url)
    if not matched:
        return {"allowed": False, "code": "SCOPE", "reason": "URL 不在 scope/v4 授权范围内：%s" % str(url)[:160]}
    m = str(method or "GET").strip().upper()
    if m not in _VOCAB_SET or m in _FORBIDDEN_METHODS:
        return {"allowed": False, "code": "METHOD", "reason": "禁止或未知的 HTTP 方法：%s" % m}
    if m not in norm["allowed_methods"]:
        return {"allowed": False, "code": "METHOD", "reason": "方法 %s 不在 scope 全局 allowed_methods 内" % m}
    if not any(m in ep["allowed_methods"] for ep in matched):
        return {"allowed": False, "code": "METHOD", "reason": "方法 %s 不在匹配 endpoint 的 allowed_methods 内" % m}
    return {"allowed": True, "code": "ALLOW", "reason": "scope 与方法均允许"}


def url_in_scope(url, scope_doc, method="GET"):
    return bool(check_scope(url, scope_doc, method)["allowed"])


# ---------------- 防回滚 / HMAC 完整性 ----------------

def _key_bytes(key):
    if key is None:
        return None
    if isinstance(key, (bytes, bytearray)):
        b = bytes(key)
        # 若传入的是 ASCII hex 字符串的 bytes 形式，转成原始字节（与 lease_auth 保持一致）
        try:
            s = b.decode("ascii").strip()
            if len(s) >= 32 and len(s) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in s):
                return bytes.fromhex(s)
        except Exception:
            pass
        return b
    s = str(key).strip()
    if not s:
        return None
    if len(s) >= 32 and len(s) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in s):
        try:
            return bytes.fromhex(s)
        except Exception:
            pass
    return s.encode("utf-8")


def _resolve_key(key=None):
    kb = _key_bytes(key)
    if kb:
        return kb
    try:
        import lease_auth
        kh = lease_auth.get_lease_key_hex() if hasattr(lease_auth, "get_lease_key_hex") else None
        if kh:
            return _key_bytes(kh)
        kg = lease_auth.get_lease_key() if hasattr(lease_auth, "get_lease_key") else None
        if kg:
            return _key_bytes(kg)
    except Exception:
        pass
    return None


def _canon_bytes(doc_without_integrity):
    norm = normalize_scope(doc_without_integrity)
    return json.dumps(norm, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_scope_mac(doc, key):
    kb = _key_bytes(key)
    if not kb:
        raise ValueError("compute_scope_mac 需要非空 lease_key")
    clean = {k: v for k, v in dict(doc).items() if k != "_integrity"}
    return hmac.new(kb, _canon_bytes(clean), hashlib.sha256).hexdigest()


def stamp_scope_mac(doc, lease_key=None):
    kb = _resolve_key(lease_key)
    if not kb:
        raise ValueError("stamp_scope_mac 找不到 lease_key")
    clean = {k: v for k, v in dict(doc).items() if k != "_integrity"}
    norm = normalize_scope(clean)
    out = copy.deepcopy(norm)
    out["_integrity"] = {"scope_mac": hmac.new(kb, _canon_bytes(norm), hashlib.sha256).hexdigest()}
    return out


def _state_key(target_dir):
    return os.path.realpath(str(Path(target_dir).resolve()))


def _read_scope_disk(target_dir):
    sp = Path(target_dir) / "scope.json"
    if not sp.exists():
        return None
    try:
        d = json.loads(sp.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def sign_and_write_scope(target_dir, doc, lease_key=None):
    """规范化 v4、自动递增/采用显式 version、打 scope_mac 并原子写入 <target>/scope.json。"""
    t = Path(target_dir).resolve()
    t.mkdir(parents=True, exist_ok=True)
    tk = _state_key(t)
    old_disk = _read_scope_disk(t) or {}
    with _STATE_LOCK:
        prev_state = _SCOPE_STATE.get(tk, {})
        prev_max = int(prev_state.get("max_version") or 0)
    disk_ver = 0
    try:
        disk_ver = int(old_disk.get("version") or 0)
    except Exception:
        disk_ver = 0
    if "version" in doc and doc.get("version") is not None:
        new_ver = int(doc["version"])
    else:
        new_ver = max(prev_max, disk_ver, 0) + 1
    if new_ver < 1:
        _err("version 必须 >= 1")
    d = {k: copy.deepcopy(v) for k, v in dict(doc).items() if k != "_integrity"}
    d["version"] = new_ver
    norm = normalize_scope(d)

    kb = _resolve_key(lease_key)
    out = copy.deepcopy(norm)
    if kb:
        out["_integrity"] = {"scope_mac": hmac.new(kb, _canon_bytes(norm), hashlib.sha256).hexdigest()}
    elif old_disk.get("_integrity") and int(old_disk.get("version") or 0) == new_ver:
        out["_integrity"] = copy.deepcopy(old_disk["_integrity"])

    can_hash = hashlib.sha256(_canon_bytes(norm)).hexdigest()
    with _STATE_LOCK:
        st = _SCOPE_STATE.setdefault(tk, {"max_version": 0, "had_mac": False, "canon_hash_at_max": ""})
        st["max_version"] = max(int(st.get("max_version") or 0), new_ver)
        if kb:
            st["had_mac"] = True
        if new_ver >= int(st.get("max_version") or 0):
            st["max_version"] = new_ver
            st["canon_hash_at_max"] = can_hash

    sp = t / "scope.json"
    tmp = t / ("scope.json.tmp.%d.%d" % (os.getpid(), int(time.time() * 1000)))
    payload = json.dumps(out, ensure_ascii=False, indent=2).encode("utf-8")
    with open(tmp, "wb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    os.replace(str(tmp), str(sp))
    return out



def _collect_url_strings_from_scope(old_doc):
    found = []
    if not isinstance(old_doc, dict):
        return found
    for key in ("hosts", "endpoints"):
        items = old_doc.get(key)
        if isinstance(items, list):
            for it in items:
                if isinstance(it, str) and "://" in it:
                    found.append(it.strip())
    for item in (old_doc.get("url"), old_doc.get("target_url")):
        if isinstance(item, str) and "://" in item:
            found.append(item.strip())
    return found


def migrate_scope_with_warnings(old_doc):
    """显式迁移纯函数：返回 (v4_doc, warnings)，不读写磁盘。

    - URL 字符串路径会被收敛进 endpoints[].include_paths，并在 warnings 中给出中文提示；
    - exclude_paths 覆盖全部 include_paths 时也追加 warnings 提示。
    """
    v4_doc = migrate_scope_to_v4(old_doc)
    warnings = []
    seen_urls = []
    for u in _collect_url_strings_from_scope(old_doc):
        if u in seen_urls:
            continue
        seen_urls.append(u)
        try:
            pth = normalize_path_prefix(urllib.parse.urlsplit(u).path or "/")
        except Exception:
            pth = "/"
        if pth != "/":
            warnings.append(
                "已从输入 URL 推导 include_paths=" + json.dumps([pth], ensure_ascii=False)
                + "（仅放行该路径前缀，如需整站授权请显式改为 [\"/\"]）：源 " + u)
    for idx, ep in enumerate(v4_doc.get("endpoints") or []):
        inc = list(ep.get("include_paths") or ["/"])
        exc = list(ep.get("exclude_paths") or [])
        covers_all = False
        try:
            covers_all = bool(exc) and path_set_subset(inc, [], exc, [])
        except Exception:
            covers_all = (inc == ["/"] and "/" in exc)
        if covers_all:
            warnings.append(
                "第 %d 个端点 %s 的 exclude_paths 覆盖了全部 include_paths，迁移后该端点不会放行任何路径"
                % (idx + 1, str(ep.get("host") or "")))
    return (v4_doc, warnings)


def migrate_scope_file(target_dir, lease_key=None):
    """显式落盘迁移（绝不由 read_scope / 验签等读取路径自动调用）：

    1. 读取 <target>/scope.json，先在内存完成 migrate_scope_with_warnings（失败则不落盘、不备份覆盖）；
    2. 写盘前把原 scope.json 原子备份为 <target>/scope.v3.bak.json（保留原字节）；
    3. 用 sign_and_write_scope 写入带 scope_mac 且 version 递增的 v4 scope.json；
    4. 返回 {ok, scope, warnings, backup}。
    """
    t = Path(target_dir).resolve()
    t.mkdir(parents=True, exist_ok=True)
    sp = t / "scope.json"
    if not sp.is_file():
        _err("目标不存在 scope.json，无法迁移：" + str(sp))
    raw_bytes = sp.read_bytes()
    text_raw = raw_bytes.decode("utf-8-sig").strip()
    old_doc = json.loads(text_raw) if text_raw else {}
    if not isinstance(old_doc, dict):
        _err("原 scope.json 顶层不是对象，无法迁移")
    v4_doc, warnings = migrate_scope_with_warnings(old_doc)
    v4_for_sign = {k: v for k, v in v4_doc.items() if k != "version"}

    bak_path = t / "scope.v3.bak.json"
    bak_tmp = t / ("scope.v3.bak.json.tmp.%d.%d" % (os.getpid(), int(time.time() * 1000)))
    with open(bak_tmp, "wb") as f:
        f.write(raw_bytes)
        f.flush()
        os.fsync(f.fileno())
    os.replace(str(bak_tmp), str(bak_path))

    written = sign_and_write_scope(str(t), v4_for_sign, lease_key=lease_key)
    return {"ok": True, "scope": written, "warnings": warnings, "backup": str(bak_path)}


def verify_scope_integrity(target_dir, scope_doc, key=None):
    """返回 (ok, code)：code 为 'ok' / 'unsigned_legacy' 或 'SCOPE_ROLLBACK' / 'SCOPE_INVALID'。"""
    tk = _state_key(target_dir)
    if not isinstance(scope_doc, dict):
        return (False, "SCOPE_ROLLBACK")
    is_v4 = scope_doc.get("schema_version") == SCHEMA_VERSION
    with _STATE_LOCK:
        st = dict(_SCOPE_STATE.get(tk) or {"max_version": 0, "had_mac": False, "canon_hash_at_max": ""})
    if not is_v4:
        if st.get("had_mac"):
            return (False, "SCOPE_ROLLBACK")
        return (True, "unsigned_legacy")
    try:
        norm = normalize_scope({k: v for k, v in scope_doc.items() if k != "_integrity"})
    except Exception:
        return (False, "SCOPE_INVALID")

    integ = scope_doc.get("_integrity") if isinstance(scope_doc.get("_integrity"), dict) else {}
    mac_val = str(integ.get("scope_mac") or "").strip().lower()
    doc_ver = int(norm["version"])
    can_hash = hashlib.sha256(_canon_bytes(norm)).hexdigest()

    if not mac_val:
        if st.get("had_mac"):
            return (False, "SCOPE_ROLLBACK")
        if doc_ver < int(st.get("max_version") or 0):
            return (False, "SCOPE_ROLLBACK")
        with _STATE_LOCK:
            cur = _SCOPE_STATE.setdefault(tk, {"max_version": 0, "had_mac": False, "canon_hash_at_max": ""})
            if doc_ver >= int(cur.get("max_version") or 0):
                cur["max_version"] = doc_ver
                cur["canon_hash_at_max"] = can_hash
        return (True, "unsigned_legacy")

    kb = _resolve_key(key)
    if kb:
        exp_mac = hmac.new(kb, _canon_bytes(norm), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac_val, exp_mac):
            return (False, "SCOPE_ROLLBACK")
    if doc_ver < int(st.get("max_version") or 0):
        return (False, "SCOPE_ROLLBACK")
    if doc_ver == int(st.get("max_version") or 0) and st.get("canon_hash_at_max") and can_hash != st.get("canon_hash_at_max"):
        return (False, "SCOPE_ROLLBACK")

    with _STATE_LOCK:
        cur = _SCOPE_STATE.setdefault(tk, {"max_version": 0, "had_mac": False, "canon_hash_at_max": ""})
        cur["had_mac"] = True
        if doc_ver >= int(cur.get("max_version") or 0):
            cur["max_version"] = doc_ver
            cur["canon_hash_at_max"] = can_hash
    return (True, "ok")
