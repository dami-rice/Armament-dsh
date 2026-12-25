# -*- coding: utf-8 -*-
"""v7.7.0 B3：结构化约束（allow / deny）。

约束不是提示词，是硬闸门。每条规则是 {kind, value, why, source}，kind 决定怎么匹配：

  method:read_only   动作方法必须只读（GET/HEAD/OPTIONS）—— 只在 allow 侧有意义
  filename:<substr>  allow：动作的文件名必须含 <substr>；deny：含则拒
  host:<glob>        主机通配（*.x.edu.cn / 精确域名）
  path:<prefix>      URL path 前缀
  http:<METHOD PATH>  method+path 联合放行（v8.3.0）：value 如 "POST /login"；
                      默认精确匹配，尾部 * 按前缀；它是一条独立的 allow 分支
  keyword:<text>     自由文本词，兜底，等价于 v7.0 的老格式（v8.3.3 R3：
                      ASCII 词按词边界匹配，不再命中 /getUpdateLog 里的 update；
                      同时扫描请求体/表单/JSON 头；命中路径词且已被显式授权的方法/
                      http allow 放行时不再误杀，命中 query/body 时仍 deny）

老格式兼容：constraints.json 里 allow/deny 若是纯字符串数组，按 keyword 处理，
所以 v7.5.0 及以前的目标目录不需要迁移。
"""
import fnmatch
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

_ROOT_DIR = Path(__file__).resolve().parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

import scope_util  # noqa: E402

SCHEMA = "constraints/v2"
SIDES = ("allow", "deny")
KINDS = ("method", "filename", "host", "path", "keyword", "http", "role")
READ_ONLY_METHODS = ("GET", "HEAD", "OPTIONS")
# v7.7.2 P1-3：写方法集合。有 write_auth 声明时，写方法必须落在授权集合内。
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
# v7.7.1 P0-3：allow 侧只接受能判定"动作在不在范围内"的结构化 kind。
# keyword 是自然语言散文片段（"上传""可回滚"），放进 allow 会要求一个 HTTP 动作
# 同时包含所有这些词——永远不可能满足，等于把所有请求拦死。散文约束只能放 deny。
ALLOW_KINDS = ("method", "host", "path", "filename", "http")
# v8.1.1 P5.3：allow 侧这些 kind 天生是"范围收窄"，也是误写成"开例外"的高危项。
# 默认按 exception 处理，要收窄必须显式 --scope-allow。
NARROW_KINDS = ("path", "host", "filename")


def path_of(target):
    return Path(target) / "constraints.json"


def pending_path(target):
    return Path(target) / "constraints.pending.json"


def _load_pending(target):
    p = pending_path(target)
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return []
    return data if isinstance(data, list) else []


def _save_pending(target, rows):
    p = pending_path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(p)
    return rows


def _conflict_id(allow, deny):
    import hashlib
    key = "%s|%s|%s|%s" % (allow.get("kind"), allow.get("value"),
                           deny.get("kind"), deny.get("value"))
    return "cp_" + hashlib.sha1(key.encode("utf-8")).hexdigest()[:10]


def pending(target):
    return {"schema": "constraints-pending/v1", "pending": _load_pending(target)}


def record_conflict(target, rule, side):
    """P2-21：新增规则与对侧同 kind/value 冲突时，只登记 pending，不自动删任何一侧。"""
    data = load(target)
    other = "deny" if side == "allow" else "allow"
    for r in data.get(other) or []:
        if r.get("kind") != rule.get("kind") or r.get("value") != rule.get("value"):
            continue
        if side == "allow" and r.get("exception"):
            return None                  # 明确例外，不是冲突
        allow = rule if side == "allow" else r
        deny = rule if side == "deny" else r
        cid = _conflict_id(allow, deny)
        rows = _load_pending(target)
        if any(x.get("id") == cid for x in rows):
            return cid
        rows.append({
            "id": cid, "status": "pending",
            "created_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
            "source": rule.get("source") or "human",
            "why": rule.get("why") or "",
            "allow": allow, "deny": deny,
            "reason": "allow/deny 同 kind/value 冲突；不自动删，等控制面 resolve",
        })
        _save_pending(target, rows)
        return cid
    return None


def resolve(target, conflict_id, action, by="", quote="", note=""):
    """控制面人工裁决一条 pending 冲突；必须给裁决人和原话。"""
    action = str(action or "").strip().lower()
    if action not in ("keep", "drop-allow", "drop-deny"):
        raise ValueError("action 必须是 keep / drop-allow / drop-deny")
    if not str(by or "").strip() or not str(quote or "").strip():
        raise ValueError("resolve 必须给 --by 和 --quote（人工确认）")
    rows = _load_pending(target)
    hit = None
    for i, r in enumerate(rows):
        if r.get("id") == conflict_id:
            hit = rows.pop(i)
            break
    if hit is None:
        raise ValueError("pending 冲突不存在: %s" % conflict_id)
    if action in ("drop-allow", "drop-deny"):
        side = "allow" if action == "drop-allow" else "deny"
        rule = hit.get(side) or {}
        data = load(target)
        data[side] = [r for r in (data.get(side) or [])
                      if not (r.get("kind") == rule.get("kind")
                              and r.get("value") == rule.get("value"))]
        save(target, data)
    _save_pending(target, rows)
    with (Path(target) / "constraints.resolved.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"id": conflict_id, "action": action, "by": by,
                             "quote": quote, "note": note,
                             "resolved_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
                             "conflict": hit}, ensure_ascii=False) + "\n")
    return {"schema": "constraints-resolve/v1", "ok": True, "id": conflict_id,
            "action": action, "remaining": len(rows)}


def _norm_rule(rule, side):
    """把任意历史形状的规则归一成 {kind, value, why, source}。"""
    if isinstance(rule, dict):
        kind = str(rule.get("kind") or "keyword").strip().lower()
        raw = rule.get("value") if "value" in rule else rule.get("pattern")
        # v7.7.1 P1-3：method 允许是列表（一个"不增删改"语义同时禁 POST/PUT/PATCH/DELETE）。
        if kind == "method" and isinstance(raw, (list, tuple)):
            value = [str(x).strip().upper() for x in raw if str(x).strip()]
        else:
            value = str(raw or "").strip()
        out = {"kind": kind if kind in KINDS else "keyword",
               "value": value,
               "why": str(rule.get("why") or ""),
               "source": str(rule.get("source") or "legacy")}
        # v7.7.2 P1-3：write_auth 标记必须活过归一化，否则"允许写测试"又变成死字段
        if rule.get("write_auth"):
            out["write_auth"] = True
        # v8.0.6：exception 标记——allow 侧的「例外放行」，与 write_auth 同理不能丢
        if rule.get("exception"):
            out["exception"] = True
        return out
    text = str(rule or "").strip()
    # "method:read_only" / "filename:src test please ignore" 这种字符串写法
    m = re.match(r"^([a-z_]+)\s*[:=]\s*(.+)$", text, re.I)
    if m and m.group(1).lower() in KINDS:
        return {"kind": m.group(1).lower(), "value": m.group(2).strip(),
                "why": "", "source": "legacy"}
    return {"kind": "keyword", "value": text, "why": "", "source": "legacy"}


def load(target):
    p = path_of(target)
    if not p.exists():
        return {"schema": SCHEMA, "allow": [], "deny": [], "warnings": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {"schema": SCHEMA, "allow": [], "deny": [], "warnings": [], "broken": True}
    if not isinstance(data, dict):
        return {"schema": SCHEMA, "allow": [], "deny": [], "warnings": []}
    out = {"schema": SCHEMA, "warnings": []}
    for side in SIDES:
        raw = data.get(side) or []
        if isinstance(raw, str):
            raw = [raw]
        rules = [_norm_rule(r, side) for r in raw if str(r).strip()
                 or isinstance(r, dict)]
        if side == "allow":
            # v7.7.1 P0-3：历史数据里 allow 侧可能残留 keyword（由旧版 mission parse
            # 把散文切短语塞进来的）。它们永远不可能被满足，读到就当告警丢掉，
            # 不参与裁决——否则整个框架会被锁死成"全拦"。
            keep = []
            for r in rules:
                if r["kind"] not in ALLOW_KINDS:
                    out["warnings"].append({
                        "code": "ALLOW_KIND_IGNORED", "kind": r["kind"],
                        "value": r["value"], "source": r["source"],
                        "reason": "allow 侧不支持 kind=%s（散文约束请放 deny），已忽略" % r["kind"]})
                    continue
                keep.append(r)
            rules = keep
        out[side] = rules
    return out


def save(target, data):
    p = path_of(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    body = {"schema": SCHEMA}
    for side in SIDES:
        rows = []
        for r in (data.get(side) or []):
            if not str(r.get("value") or "").strip():
                continue
            row = {k: r.get(k, "") for k in ("kind", "value", "why", "source")}
            if r.get("write_auth"):
                row["write_auth"] = True
            if r.get("exception"):
                row["exception"] = True
            rows.append(row)
        body[side] = rows
    p.write_text(json.dumps(body, ensure_ascii=False, indent=1), encoding="utf-8")
    return body


def add(target, kind, value, side="deny", why="", source="human", write_auth=False,
        exception=None, scope_allow=False):
    """新增一条约束。

    v8.0.6：exception=True 时，该规则只作为「deny 的例外」存在——它不参与 allow
    的收窄分组（不会把 GET 一起锁死），只在 deny 命中时提供一次放行。

    v8.1.1 P5.3：allow 侧的 path/host/filename 默认就是 exception（开例外），
    不再默认收窄。实测故障：想给 /upload/ 开个例外，写成普通 allow path，
    结果其它路径的请求全被 CONSTRAINT_NOT_IN_ALLOW 拒，还被误读成 WAF 拦截。
    要真正的范围收窄必须显式 scope_allow=True（CLI：--scope-allow）。
    """
    kind = str(kind or "keyword").strip().lower()
    if kind not in KINDS:
        raise ValueError("kind 必须是 %s 之一" % "/".join(KINDS))
    side = str(side or "deny").strip().lower()
    if side not in SIDES:
        raise ValueError("side 必须是 allow / deny")
    # v7.7.1 P0-3：allow 侧禁止 keyword。散文片段（"上传""可回滚"）放进 allow，
    # 会被当成"动作必须同时包含这些词"，等于把该端点的所有请求全部拦死。
    if side == "allow" and kind not in ALLOW_KINDS:
        raise ValueError("allow 侧不支持 kind=%s；自然语言约束请放 deny"
                         "（allow 只接受 %s）" % (kind, "/".join(ALLOW_KINDS)))
    if exception is None:
        exception = bool(side == "allow" and kind in NARROW_KINDS and not scope_allow)
    if scope_allow:
        exception = False
    if isinstance(value, (list, tuple)):
        value = [str(x).strip().upper() for x in value if str(x).strip()]
        if not value:
            raise ValueError("value 不能为空")
    else:
        value = str(value or "").strip()
        if not value:
            raise ValueError("value 不能为空")
    data = load(target)
    data.setdefault(side, [])
    for r in data[side]:
        if r["kind"] == kind and r["value"] == value:
            return save(target, data)          # 幂等
    rule = {"kind": kind, "value": value, "why": why, "source": source}
    if write_auth:
        rule["write_auth"] = True
    if exception:
        rule["exception"] = True
    data[side].append(rule)
    result = save(target, data)
    record_conflict(target, rule, side)
    return result


def remove(target, index=None, kind=None, value=None):
    data = load(target)
    removed = []
    for side in SIDES:
        keep = []
        for i, r in enumerate(data.get(side) or []):
            hit = False
            if index is not None and i == index and kind is None:
                hit = True
            elif kind and value and r["kind"] == kind and r["value"] == value:
                hit = True
            if hit:
                removed.append(dict(r, side=side))
            else:
                keep.append(r)
        data[side] = keep
    save(target, data)
    return {"schema": "constraints-remove/v1", "removed": removed,
            "allow": len(data.get("allow") or []), "deny": len(data.get("deny") or [])}


def _payload_text(action, params):
    """v8.3.3 R3（GT-3）：把请求体/表单/JSON 头摊平成可匹配文本。

    旧版 _action_fields 完全不看 body，POST {"action":"delete"} 可以绕过
    keyword deny。这里只做只读序列化，不执行、不落盘。
    """
    parts = []
    for key in ("body", "data", "json", "form", "payload", "post_data",
                "body_template", "params_body"):
        val = params.get(key)
        if val in (None, ""):
            continue
        if isinstance(val, (dict, list, tuple)):
            try:
                parts.append(json.dumps(val, ensure_ascii=False, sort_keys=True))
            except Exception:
                parts.append(str(val))
        elif isinstance(val, bytes):
            parts.append(val.decode("utf-8", "ignore"))
        else:
            parts.append(str(val))
    for key in ("headers", "header", "json_headers"):
        val = params.get(key)
        if isinstance(val, dict):
            for hk, hv in val.items():
                parts.append("%s: %s" % (hk, hv))
        elif val not in (None, ""):
            parts.append(str(val))
    if action.get("body") not in (None, ""):
        val = action.get("body")
        parts.append(json.dumps(val, ensure_ascii=False, sort_keys=True)
                     if isinstance(val, (dict, list, tuple)) else str(val))
    return " ".join(parts)


def _action_fields(action):
    params = action.get("params") or {}
    url = str(params.get("url") or params.get("endpoint") or "")
    # 载荷常被百分号编码：匹配前先解一次，否则 "drop table" 匹配不到 "drop%20table"。
    url_dec = unquote(url)
    path = str(params.get("path") or "")
    query = ""
    if url:
        try:
            parts_u = urlsplit(url)
            if not path:
                path = parts_u.path or "/"
            query = unquote(parts_u.query or "")
        except Exception:
            pass
    host = ""
    if url:
        try:
            _pu = urlsplit(url)
            _hn = (_pu.hostname or "").strip("[]").lower()
            if ":" in _hn:
                _hn = "[%s]" % _hn
            _prt = _pu.port
            _def_p = 443 if (_pu.scheme or "").lower() == "https" else 80
            host = ("%s:%d" % (_hn, _prt)) if (_prt is not None and _prt != _def_p) else _hn
        except Exception:
            host = ""
    if not host:
        host = str(params.get("host") or "").lower()
    filename = str(params.get("filename") or params.get("file") or
                   params.get("upload_name") or "")
    raw_fns = params.get("filenames")
    filenames = []
    if isinstance(raw_fns, (list, tuple)):
        filenames.extend(str(x) for x in raw_fns if str(x or "").strip())
    elif isinstance(raw_fns, str) and raw_fns.strip():
        filenames.append(raw_fns.strip())
    if filename and filename not in filenames:
        filenames.append(filename)
    expanded_fns = []
    for fn in filenames:
        for cand in (fn, re.split(r"[/\\]", fn)[-1]):
            if cand and cand not in expanded_fns:
                expanded_fns.append(cand)
    filenames = expanded_fns
    method = str(params.get("method") or action.get("method") or "GET").upper()
    role_s = str(params.get("role") or "")
    desc = str(action.get("description") or "")
    body_text = _payload_text(action, params)
    extra_bt = str(params.get("body_text") or "")
    if extra_bt:
        body_text = (body_text + "\n" + extra_bt) if body_text else extra_bt
    kind_s = str(action.get("kind") or "")
    path_l = " ".join(unquote(str(x)) for x in (path, filename)).lower()
    query_l = query.lower()
    body_l = body_text.lower()
    meta_l = " ".join((kind_s, method, desc)).lower()
    hay = " ".join(x for x in (
        kind_s, method, role_s, url, url_dec, path, " ".join(filenames), desc, body_text) if x)
    pviews = scope_util.normalize_path_views(path)
    canon_path = pviews["canonical"] if pviews.get("ok") else path
    return {"method": method, "url": url, "path": canon_path, "host": host,
            "filename": filename, "filenames": filenames, "role": role_s,
            "hay": hay, "hay_l": hay.lower(),
            "query": query, "body": body_text,
            "path_l": path_l, "query_l": query_l,
            "body_l": body_l, "meta_l": meta_l,
            "_raw_path": path, "_path_ok": bool(pviews.get("ok")),
            "_path_suspicious": bool(pviews.get("suspicious"))}


def _keyword_in(value, text_l):
    """v8.3.3 R3（GT-2）：ASCII 词按边界匹配，非 ASCII 仍按子串。

    "update" 不再命中 "/getUpdateLog" 或 "updated_at"；"delete" 仍命中
    "/api/delete"、"action=delete"、{"action":"delete"}。
    """
    val = str(value or "").strip().lower()
    if not val or not text_l:
        return False
    if re.match(r"^[a-z0-9_.\-]+$", val):
        pat = r"(?<![a-z0-9])" + re.escape(val) + r"(?![a-z0-9])"
        return bool(re.search(pat, text_l))
    return val in text_l


def _explicit_allow_rule(data, f):
    """v8.3.3 R3（GT-1）：是否被显式授权（http 联合规则或明确的 method 规则）。

    只读通配（method:read_only）不算例外（GT-2）；明确写方法（如 allow POST）
    或 allow http "POST /path" 才算授权，用来压过仅命中路径词的 keyword deny。
    """
    for r in data.get("allow") or []:
        if r.get("write_auth") or r.get("exception"):
            continue
        kind = r.get("kind")
        if kind == "http":
            if _match(r, f)[0]:
                return r
        elif kind == "method":
            val = r.get("value")
            if isinstance(val, (list, tuple)):
                vals = [str(x).strip().upper() for x in val]
            else:
                vals = [str(val).strip().upper()]
            if "READ_ONLY" in vals or "READONLY" in vals or "SAFE" in vals:
                continue
            if f["method"] in vals:
                return r
    return None


def _match(rule, f):
    """返回 (hit, reason)。hit=True 表示这条规则被这个动作命中。"""
    kind = rule.get("kind") or "keyword"
    value = rule.get("value")
    if not value:
        return False, ""
    if kind == "method":
        # v7.7.1 P1-3：method 可以是列表——"不增删改"语义一条规则禁掉四个方法。
        if isinstance(value, (list, tuple)):
            methods = [str(x).strip().upper() for x in value]
            return f["method"] in methods, \
                "方法 %s 在 %s 中" % (f["method"], "/".join(methods))
        value = str(value).strip()
        if value.lower() in ("read_only", "readonly", "safe"):
            return f["method"] in READ_ONLY_METHODS, "方法 %s 只读" % f["method"]
        return f["method"] == value.upper(), "方法等于 %s" % value.upper()
    value = str(value).strip()
    if not value:
        return False, ""
    if kind == "http":
        parts = value.split(None, 1)
        if len(parts) != 2:
            return False, "http 规则格式应为 'METHOD /path'"
        want_method = parts[0].strip().upper()
        want_path = parts[1].strip()
        if not want_path.startswith("/"):
            want_path = "/" + want_path
        if f["method"] != want_method:
            return False, ""
        if want_path.endswith("*"):
            hit = f["path"].startswith(want_path[:-1])
        elif "*" in want_path:
            hit = fnmatch.fnmatch(f["path"], want_path)
        else:
            hit = f["path"] == want_path
        return hit, "方法 %s + 路径 %s 命中 %s" % (f["method"], f["path"], want_path)
    if kind == "filename":
        fns = f.get("filenames") or ([f["filename"]] if f.get("filename") else [])
        if not fns:
            return False, ""
        for fn in fns:
            if value.lower() in str(fn).lower():
                return True, "文件名 %s 命中 %s" % (fn, value)
        return False, ""
    if kind == "role":
        rs = str(f.get("role") or "").strip().lower()
        return bool(rs) and rs == value.strip().lower(), "角色 %s 命中 %s" % (f.get("role"), value)
    if kind == "host":
        # 端口语义：value 不带端口时匹配该主机任意端口；value 带显式 host:port 时严格匹配端口。
        v_clean = value.lower().strip()
        if "://" in v_clean:
            try:
                _vu = urlsplit(v_clean)
                _vh = (_vu.hostname or "").lower()
                _vp = _vu.port or (443 if _vu.scheme == "https" else 80)
                v_clean = ("%s:%s" % (_vh, _vp)) if ":" not in _vh else ("[%s]:%s" % (_vh, _vp))
            except Exception:
                pass
        fh = ""
        fp = None
        try:
            pu = urlsplit(f.get("url") or "")
            fh = (pu.hostname or "").strip("[]").lower()
            fp = pu.port or (443 if (pu.scheme or "").lower() == "https" else 80)
        except Exception:
            fh = str(f.get("host") or "").lower().split(":")[0]
            fp = None
        fhost_for_pat = f.get("host") or fh
        has_vport = False
        if v_clean.startswith("["):
            has_vport = "]:" in v_clean
        else:
            has_vport = v_clean.count(":") == 1
        if has_vport and not any(ch in v_clean for ch in "*?["):
            vh_raw, vp_raw = v_clean.rsplit(":", 1)
            vh = vh_raw.strip("[]")
            try:
                vp = int(vp_raw)
            except Exception:
                return False, ""
            ok = (fh == vh and fp == vp)
            return ok, "主机 %s 端口匹配规则 %s" % (fhost_for_pat, v_clean)
        ok = fnmatch.fnmatch(fhost_for_pat, v_clean) or fnmatch.fnmatch(fh, v_clean)
        return ok, "主机 %s 命中 %s" % (fhost_for_pat, value)
    if kind == "path":
        if scope_util.path_prefix_matches(f["path"], value):
            return True, "路径 %s 命中路径前缀 %s" % (f["path"], value)
        return False, ""
    hit = _keyword_in(value, f["hay_l"])
    return hit, ("文本含 %s" % value) if hit else ""


def _applicable(rule, f):
    """这条规则管不管这个动作？

    filename / host / path 这类字段规则，只对带相应字段的动作适用：
    一条「上传文件名必须含 xxx」的 allow 规则，不该把不带文件名的 GET 也拦掉。
    """
    kind = rule.get("kind") or "keyword"
    if kind == "filename":
        return bool(f.get("filename") or f.get("filenames"))
    if kind == "role":
        return bool(f.get("role"))
    if kind == "host":
        return bool(f["host"])
    if kind == "path":
        return bool(f["path"])
    if kind == "http":
        return bool(f["path"] and f["method"])
    return True


def reverse_explain(rule):
    """v8.1.3 P0-6r：这条规则除了当前请求，还会拦掉什么。"""
    if not isinstance(rule, dict):
        return []
    kind, val = rule.get("kind"), rule.get("value")
    if kind == "path":
        return ["GET %s" % val, "GET %s/" % val, "GET %s/*" % val,
                "所有方法访问该前缀"]
    if kind == "method":
        vals = val if isinstance(val, (list, tuple)) else [val]
        if list(vals) == ["read_only"] or str(val) == "read_only":
            return ["POST/PUT/PATCH/DELETE 任意路径",
                    "GET/HEAD 仍放行"]
        return ["%s 任意路径" % "/".join(str(x).upper() for x in vals)]
    if kind == "host":
        return ["该 host 的全部路径与端口", "其它 host 不受影响"]
    if kind == "keyword":
        return ["URL/路径/query 词边界命中 %r 的请求" % val,
                "请求体（JSON/form/body）与请求头含 %r 的请求" % val,
                "已显式授权的方法或 http 联合 allow 命中路径词时不误杀（query/body 仍拦）",
                "若只想拦某类路径，请改成 deny kind=path 或 kind=http"]
    if kind == "filename":
        return ["文件名匹配 %r 的上传/下载" % val]
    if kind == "http":
        return ["仅放行 %r 这一组 method+path" % val,
                "其它方法/路径仍按原 allow 策略判定"]
    return ["同 kind 的其它动作"]


def _match_allow_branch(rules, f):
    """一条 allow 分支：同 kind OR，不同 kind AND。

    返回 (hits, missing_kind, missing_rules)；hits 为 None 表示分支未命中。
    """
    groups = {}
    for r in rules:
        groups.setdefault(r["kind"], []).append(r)
    hits = []
    for kind, group in groups.items():
        got = None
        for rule in group:
            hit, why = _match(rule, f)
            if hit:
                got = (rule, why)
                break
        if not got:
            return None, kind, group
        hits.append(got)
    return hits, "", []


def _cmd(target, rest):
    base = "body.py --target %s constraint" % Path(target)
    return base + ((" " + rest) if rest else "")


def _deny_fix(target, code, rule, f, data):
    """v8.3.3 R3（GT-5）：每条拒绝都带可直接执行的 fix / 改法。"""
    method, path = f.get("method") or "GET", f.get("path") or "/"
    add_http = _cmd(target, "add --side allow --kind http --value '%s %s'" % (method, path))
    if code == "CONSTRAINT_DENY":
        kind = (rule or {}).get("kind")
        val = (rule or {}).get("value")
        if kind == "keyword":
            rm = _cmd(target, "rm --kind keyword --value '%s'" % val)
            return ("若该路径/方法已获授权：%s；若只想拦某类路径：%s 后改用 "
                    "--kind path/--kind method；整句中文等永不命中的词直接 rm"
                    % (add_http, rm))
        rm = _cmd(target, "rm --kind %s --value '%s'" % (kind, val))
        return "若确属授权范围：%s；否则换用不被该规则命中的路径/方法" % rm
    if code == "CONSTRAINT_NOT_IN_ALLOW":
        exc = _cmd(target, "add --side allow --kind path --value '%s' --exception" % path)
        return "放行当前请求：%s；或为 deny 开例外：%s" % (add_http, exc)
    if code == "CONSTRAINT_NOT_IN_WRITE_AUTH":
        return ("若已获写授权：%s（DELETE 需单独授权）"
                % _cmd(target, "add --side allow --kind method --value '%s' --write-auth"
                       % method))
    if code == "CONSTRAINT_PENDING":
        cid = ""
        for c in _load_pending(target):
            for side in SIDES:
                if c.get(side) == rule:
                    cid = c.get("id") or ""
        return ("先裁决冲突：%s --action keep|drop-allow|drop-deny --by <人> --quote <原话>"
                % _cmd(target, "resolve --id %s" % cid))
    if code == "CONSTRAINT":
        return "检查 constraints.json 语法：%s" % _cmd(target, "lint")
    return "修改 constraints.json 或换符合 allow/deny 的动作"


def evaluate(target, action):
    """裁决一个动作。返回 {allowed, code, reason, rule, side, fix}。"""
    data = load(target)
    if data.get("broken"):
        return {"allowed": False, "code": "CONSTRAINT", "side": "deny",
                "reason": "constraints.json 无法解析", "rule": None,
                "fix": _deny_fix(target, "CONSTRAINT", None, {}, data)}
    f = _action_fields(action)
    if not f.get("_path_ok", True):
        return {"allowed": False, "code": "PATH_INVALID", "side": "deny",
                "reason": "请求路径包含控制字符/NUL/非法 UTF-8 编码",
                "rule": None, "fix": "修正请求路径"}
    if f.get("_path_suspicious"):
        rules_all = list(data.get("allow") or []) + list(data.get("deny") or [])
        has_path_rule = any(
            (isinstance(r, dict) and r.get("kind") in ("path", "http"))
            or (isinstance(r, str) and r.strip().startswith("/"))
            for r in rules_all)
        if has_path_rule:
            return {"allowed": False, "code": "PATH_TRAVERSAL_DENIED", "side": "deny",
                    "reason": "路径存在编码分隔符/点段遍历混淆，且配置了路径约束，保守拒绝",
                    "rule": None,
                    "fix": "改用不含编码分隔符/点段遍历的规范路径"}
    # P2-21：未裁决的 allow/deny 冲突按“先别动”处理，直到控制面 resolve。
    for c in _load_pending(target):
        for side in SIDES:
            r = c.get(side) or {}
            if r and _applicable(r, f) and _match(r, f)[0]:
                out = {"allowed": False, "code": "CONSTRAINT_PENDING",
                       "side": side,
                       "reason": "约束冲突待人工裁决 %s（%s:%s）；"
                                 "先 constraints resolve --id %s"
                                 % (c.get("id"), r.get("kind"), r.get("value"),
                                    c.get("id")),
                       "rule": r}
                out["fix"] = _deny_fix(target, "CONSTRAINT_PENDING", r, f, data)
                return out
    overridden = []
    explicit = _explicit_allow_rule(data, f)
    for rule in data.get("deny") or []:
        if not _applicable(rule, f):
            continue
        hit, why = _match(rule, f)
        if not hit:
            continue
        # v8.3.3 R3（GT-1/GT-2/GT-3）：keyword deny 的边界修正与显式授权优先。
        # 只有「仅命中路径/文件名/元信息词」且存在显式 allow（method 明文或
        # http 联合规则）时才不误杀；命中 query（如 ?x=delete）或 body
        # （{"action":"delete"}）仍然 deny。method:read_only 不算例外。
        if (rule.get("kind") == "keyword" and explicit is not None
                and not _keyword_in(rule.get("value"), f["body_l"])
                and not _keyword_in(rule.get("value"), f["query_l"])
                and (_keyword_in(rule.get("value"), f["path_l"])
                     or _keyword_in(rule.get("value"), f["meta_l"]))):
            overridden.append({
                "reason": "显式授权的 %s 请求（%s %s）优先于仅命中路径词的 "
                          "keyword deny[%s]" % (f["method"], f["method"],
                                               f["path"], rule.get("value")),
                "rule": {"kind": "keyword", "value": rule.get("value")},
                "allowed_by": {"kind": explicit.get("kind"),
                               "value": explicit.get("value")}})
            continue
        # v8.0.6：allow 侧的 exception 规则是「deny 的例外」，命中即可放行。
        # 它不参与下面的 allow 收窄分组，所以不会出现"加一条 exception 把 GET 全封"。
        for ex in data.get("allow") or []:
            if not ex.get("exception") or not _applicable(ex, f):
                continue
            if _match(ex, f)[0]:
                out = {"allowed": True, "code": "OK_EXCEPTION", "side": "allow",
                       "reason": "命中 exception 放行，覆盖 deny[%s:%s]"
                                 % (rule["kind"], rule["value"]), "rule": ex}
                if overridden:
                    out["overridden_keywords"] = overridden
                return out
        out = {"allowed": False, "code": "CONSTRAINT_DENY", "side": "deny",
               "reason": "命中 constraints.deny[%s:%s] — %s"
                         % (rule["kind"], rule["value"], why), "rule": rule}
        out["fix"] = _deny_fix(target, "CONSTRAINT_DENY", rule, f, data)
        return out
    allow = [r for r in (data.get("allow") or []) if _applicable(r, f)]
    # v7.7.2 P1-3：write_auth 规则是"授权声明"，不是"范围收窄"。
    # 它若参与 AND 分组，会把"允许写测试"变成"只准写"——GET 全被拦死。
    # 收窄由 host/path/filename（以及非 write_auth 的 method 规则）负责；
    # write_auth 只用来回答"这个方法是否被 MISSION 明确授权"，见 write_authorized()。
    allow = [r for r in allow if not r.get("write_auth") and not r.get("exception")]
    if allow:
        # v8.3.0：allow 改为 OR-of-AND 分支。
        # branch 0 = 现有按 kind 的 AND 组（保持旧行为）；
        # 每条 kind=http 的联合规则 = 一条独立分支，用来表达
        # "只读 GET 之外，再精确放行 POST /login" 这类 MISSION。
        legacy = [r for r in allow if r.get("kind") != "http"]
        composites = [r for r in allow if r.get("kind") == "http"]
        branches = []
        if legacy:
            branches.append(("legacy", legacy))
        for rule in composites:
            branches.append(("http", [rule]))
        for label, branch in branches:
            hits, missing_kind, missing_rules = _match_allow_branch(branch, f)
            if hits is not None:
                code = "OK_HTTP" if label == "http" else "OK"
                out = {"allowed": True, "code": code, "side": "allow",
                       "reason": "命中 constraints.allow（%s）— %s"
                                 % (label, "；".join(w for _, w in hits)),
                       "rule": hits[0][0]}
                if overridden:
                    out["overridden_keywords"] = overridden
                    out["reason"] += "；已覆盖路径词 keyword deny"
                return out
        shown = []
        for r in allow:
            v = r.get("value")
            shown.append("/".join(str(x) for x in v)
                         if isinstance(v, (list, tuple)) else str(v))
        out = {"allowed": False, "code": "CONSTRAINT_NOT_IN_ALLOW",
               "side": "allow",
               "reason": "constraints.allow 的所有分支均未命中（候选：%s）。"
                         "若只想为 deny 开例外，请加 exception:true；"
                         "若要放行 method+path，请加 kind=http 的联合规则"
                         % ", ".join(shown),
               "rule": None}
        out["fix"] = _deny_fix(target, "CONSTRAINT_NOT_IN_ALLOW", None, f, data)
        return out
    # v7.7.2 P1-3：容器里存在"写授权"声明时，写方法必须落在授权集合内。
    # 读方法不受影响——否则"允许无害化写测试"会把 GET 一起锁死。
    wa = [r for r in (data.get("allow") or []) if r.get("write_auth") and _applicable(r, f)]
    if wa and f["method"] in WRITE_METHODS:
        if not any(_match(r, f)[0] for r in wa):
            allowed_methods = sorted({m for r in wa
                                      for m in (r.get("value") if isinstance(
                                          r.get("value"), (list, tuple)) else [r.get("value")])})
            out = {"allowed": False, "code": "CONSTRAINT_NOT_IN_WRITE_AUTH",
                   "side": "allow",
                   "reason": "MISSION 只授权了 %s，%s 不在授权内（删除类必须单独授权）"
                             % ("/".join(allowed_methods), f["method"]),
                   "rule": wa[0]}
            out["fix"] = _deny_fix(target, "CONSTRAINT_NOT_IN_WRITE_AUTH", wa[0], f, data)
            return out
    out = {"allowed": True, "code": "OK", "side": "", "reason": "无适用约束", "rule": None}
    if overridden:
        out["overridden_keywords"] = overridden
        out["reason"] += "；已覆盖路径词 keyword deny"
    return out


def authorize_scope_method(target, host, method, path, by="", quote="",
                           note=""):
    """显式、可审计地把 scope host_policy 已允许的 method+path 放行过 deny。

    这是对 2026-12-16 冲突的受控修复入口：绝不自动删除 mission 的 deny，
    必须给出确认人 --by 与用户原话 --quote。写入一条 allow kind=http 的
    exception（写方法同时标 write_auth），后续 evaluate 命中 exception 放行，
    write_authorized 也能识别写授权；并在 constraints.scope-auth.jsonl 留审计。
    """
    by = str(by or "").strip()
    quote = str(quote or "").strip()
    if not by or not quote:
        raise ValueError("authorize-scope 必须给 --by 和 --quote（人工确认）")
    method = str(method or "").strip().upper()
    if method not in READ_ONLY_METHODS + WRITE_METHODS:
        raise ValueError("method 非法: %s" % method)
    path = str(path or "").strip()
    if not path:
        raise ValueError("path 不能为空")
    if not path.startswith("/"):
        path = "/" + path
    host = str(host or "").strip().lower()
    if not host:
        raise ValueError("host 不能为空")
    scope_p = Path(target) / "scope.json"
    if not scope_p.exists():
        raise ValueError("scope.json 不存在")
    scope = json.loads(scope_p.read_text(encoding="utf-8"))
    try:
        import host_policy
        pols = host_policy.policies(scope)
    except Exception as exc:
        raise ValueError("加载 host_policy 失败: %s" % exc)
    # host 支持短名匹配 host:<port> 或完整 host:port 精确匹配
    pol = pols.get(host)
    if pol is None:
        cands = [h for h in pols if h.split(":")[0] == host]
        if len(cands) == 1:
            host, pol = cands[0], pols[cands[0]]
    if not pol:
        raise ValueError("host 未配置 host_policy: %s" % host)
    methods = [str(m).upper() for m in (pol.get("methods") or []) if str(m).strip()]
    if methods and method not in methods:
        raise ValueError("method %s 不在 host_policy[%s].methods（%s）"
                         % (method, host, "/".join(methods)))
    inc = [str(p) for p in (pol.get("include_paths") or []) if str(p).strip()]
    if inc:
        try:
            import host_policy as _hp
            matched = any(_hp._matches(path, p) for p in inc)
        except Exception:
            matched = any(path == p or path.startswith(p.rstrip("/") + "/") for p in inc)
        if not matched:
            raise ValueError("path %s 不在 host_policy[%s].include_paths（%s）"
                             % (path, host, ", ".join(inc)))
    value = "%s %s" % (method, path)
    why = "scope授权同步：%s %s（by=%s；quote=%s%s）" % (
        method, path, by, quote, ("；" + note) if note else "")
    add(target, "http", value, side="allow", why=why, source="human_scope_auth",
        write_auth=(method in WRITE_METHODS), exception=True)
    rec = {"ts": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
           "host": host, "method": method, "path": path, "rule": value,
           "by": by, "quote": quote, "note": str(note or "")}
    audit_p = Path(target) / "constraints.scope-auth.jsonl"
    with audit_p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return {"schema": "constraint-authorize-scope/v1", "ok": True,
            "host": host, "method": method, "path": path, "rule": value,
            "write_auth": method in WRITE_METHODS, "audit": str(audit_p)}


def write_authorized(target, url, method):
    """v7.7.2 P1-3：这个方法是否被 MISSION 的"允许无害化写测试"显式授权。

    只认带 write_auth 标记的 allow 规则；普通 method allow（如"只允许 GET/HEAD"）
    不算写授权。probe 的 --allow-write 闸用它做第二判据。
    """
    try:
        data = load(target)
    except Exception:
        return False
    f = _action_fields({"kind": "http", "params": {"url": url, "method": method}})
    for r in data.get("allow") or []:
        if not r.get("write_auth"):
            continue
        if not _applicable(r, f):
            continue
        hit, _why = _match(r, f)
        if hit:
            return True
    return False


def summary(target):
    data = load(target)
    return {"schema": "constraints-summary/v1",
            "allow": data.get("allow") or [], "deny": data.get("deny") or [],
            "counts": {"allow": len(data.get("allow") or []),
                       "deny": len(data.get("deny") or [])},
            "path": str(path_of(target))}


_CJK_RE = re.compile(r"[\u4e00-\u9fff]")


def _dead_keyword_reason(value):
    """v8.3.3 R3（GT-4）：判断一条 deny keyword 是不是永不命中的死规则。

    真实请求里不会出现整句中文/带空格的 mission 散文（"不做 DoS/压力测试"、
    "不上传 webshell"）；这类规则永远匹配不到任何 URL/body，属死规则。
    """
    val = str(value or "").strip()
    if not val:
        return "空值"
    if re.search(r"\s", val):
        return "含空白字符，HTTP 字段中不会出现整句"
    if _CJK_RE.search(val) and len(val) >= 4:
        return "整句中文（>=4 字），不是请求里的可匹配词"
    if re.search(r"[。；，！？：、]", val):
        return "含中文标点，是散文不是词"
    return ""


def _dead_keyword_fix(target, rule):
    val = str(rule.get("value") or "")
    low = val.lower()
    if any(w in low for w in ("删除", "delete", "remove", "clear", "reset", "destroy")):
        return ("%s add --side deny --kind method --value DELETE（或 --kind http "
                "'DELETE /path/*'）；随后 %s rm --kind keyword --value '%s'"
                % (_cmd(target, ""), _cmd(target, ""), val))
    if any(w in low for w in ("上传", "upload", "webshell")):
        return ("%s add --side deny --kind path --value /upload（按实际路径改）；"
                "随后 rm 该 keyword" % _cmd(target, ""))
    if any(w in low for w in ("跨", "scope", "越界", "外部")):
        return ("由 scope.json hosts 精确 host:port 强制；删除该死规则：%s rm "
                "--kind keyword --value '%s'" % (_cmd(target, ""), val))
    return ("删除该死规则（%s rm --kind keyword --value '%s'）；若要表达范围，"
            "改用 --kind path/--kind method/--kind http 的结构化规则"
            % (_cmd(target, ""), val))


def lint(target):
    """v8.1.1 P5.3 / v8.3.3 R3：静态体检 allow 收窄、死规则、scope 口径冲突。

    只读，不改文件。dead_rule 是 warning（带 suggested_rewrite/fix）；
    组合错误是 error。
    """
    data = load(target)
    if data.get("broken"):
        return {"schema": "constraints-lint/v1", "ok": False,
                "errors": [{"code": "CONSTRAINTS_UNREADABLE",
                            "message": "constraints.json 无法解析",
                            "fix": _cmd(target, "lint")}],
                "warnings": [], "path": str(path_of(target))}
    allow = data.get("allow") or []
    deny = data.get("deny") or []
    errors, warnings = [], []
    narrow = [r for r in allow
              if r.get("kind") in NARROW_KINDS
              and not r.get("exception") and not r.get("write_auth")]
    for r in narrow:
        warnings.append({
            "code": "ALLOW_NARROWS",
            "kind": r.get("kind"), "value": r.get("value"),
            "message": "allow 侧收窄规则（%s:%s）会把不匹配的请求全部拒绝；"
                       "确认不是漏了 exception:true"
                       % (r.get("kind"), r.get("value")),
            "fix": "%s add --side allow --kind %s --value '%s' --exception"
                   % (_cmd(target, ""), r.get("kind"), r.get("value"))})
    ro = [r for r in allow if r.get("kind") == "method"
          and str(r.get("value")).lower() in ("read_only", "readonly", "safe")]
    if ro and narrow:
        errors.append({
            "code": "READONLY_PLUS_NARROW",
            "message": "同时存在 method:read_only 与非 exception 的 %s allow 规则："
                       "除这些规则命中的路径外，所有读请求都会被拒（几乎一定是写错）"
                       % "/".join(sorted({str(r.get("kind")) for r in narrow})),
            "fix": "给上述 %s allow 规则补 --exception，或删除它们" % "/".join(
                sorted({str(r.get("kind")) for r in narrow}))})
    # v8.3.3 R3（GT-4）：deny keyword 死规则（整句中文/带空格/中文标点）
    dead = []
    for r in deny:
        if r.get("kind") != "keyword":
            continue
        reason = _dead_keyword_reason(r.get("value"))
        if not reason:
            continue
        item = {"code": "dead_rule", "kind": "keyword", "value": r.get("value"),
                "message": "deny keyword %r 永不命中（%s），等于没写约束" % (
                    r.get("value"), reason),
                "reason": reason,
                "suggested_rewrite": "改成 kind=method/path/http 的结构化规则，或删除",
                "fix": _dead_keyword_fix(target, r)}
        dead.append(item)
        warnings.append(item)
    # v8.3.3 R3（GT-6）/ v8.4：scope / host_policy 与 constraints deny method 口径相反
    try:
        denied_m = set()
        for r in deny:
            if r.get("kind") != "method":
                continue
            val = r.get("value")
            vals = [str(x).upper() for x in val] if isinstance(val, (list, tuple)) \
                else [str(val).upper()]
            if any(v in ("READ_ONLY", "READONLY", "SAFE") for v in vals):
                denied_m.update(WRITE_METHODS)
            else:
                denied_m.update(vals)
        scope_p = Path(target) / "scope.json"
        scope = (json.loads(scope_p.read_text(encoding="utf-8"))
                 if scope_p.exists() else {})
        allowed = {str(m).upper() for m in (scope.get("allowed_methods") or [])}
        conflict = sorted(allowed & denied_m)
        if conflict:
            warnings.append({
                "code": "SCOPE_CONSTRAINTS_METHOD_CONFLICT",
                "methods": conflict,
                "message": "scope.allowed_methods 声明允许 %s，但 constraints.deny "
                           "禁止它们；运行期以 constraints 为准（scope 口径需同步）"
                           % "/".join(conflict),
                "suggested_rewrite": "把 scope.json allowed_methods 收窄为与 "
                                     "constraints 一致，或在 constraints 中移除对应 deny",
                "fix": "编辑 %s/scope.json 删除 allowed_methods 中的 %s"
                       % (Path(target), ",".join(conflict))})
        # v8.4：逐 host 的 host_policies.methods 与 constraints.deny 冲突。
        # 这是 2026-12-16 实际故障：work host_policies 允许 POST，但 mission
        # 的只读约束仍全局 deny POST/PUT/PATCH/DELETE，请求在 constraints 被
        # 静默拦死。这里显式告警，并给出人工确认后的精确放行命令，绝不自动放宽。
        try:
            import host_policy
            pols = host_policy.policies(scope)
        except Exception:
            pols = {}
        for host, pol in (pols or {}).items():
            pm = {str(m).upper() for m in (pol.get("methods") or []) if str(m).strip()}
            hit = sorted(pm & denied_m)
            if not hit:
                continue
            inc = list(pol.get("include_paths") or [])
            ex_host = host.split(":")[0]
            fixes = []
            for m in hit:
                for path in (inc[:4] or ["<确切的授权路径>"]):
                    fixes.append("%s constraint authorize-scope --host %s --method %s --path %s "
                                 "--by <确认人> --quote <用户原话>"
                                 % (_cmd(target, ""), ex_host, m, path))
            warnings.append({
                "code": "HOST_POLICY_CONSTRAINTS_METHOD_CONFLICT",
                "host": host,
                "methods": hit,
                "include_paths": inc,
                "message": "scope.host_policies[%s].methods 允许 %s，但 constraints.deny "
                           "禁止这些方法；运行期会在 constraints 层拒绝（host_policy 的放行不会生效）"
                           % (host, "/".join(hit)),
                "suggested_rewrite": "若用户已确认允许这些方法，用 authorize-scope 为每个"
                                     " host+method+path 落可审计 exception；否则从 host_policies.methods 删除 %s"
                                     % "/".join(hit),
                "fix": " ; ".join(fixes[:4])})
    except Exception:
        pass
    return {"schema": "constraints-lint/v1", "ok": not errors,
            "errors": errors, "warnings": warnings,
            "dead_rules": dead,
            "counts": {"allow": len(allow), "deny": len(deny),
                       "narrow": len(narrow), "read_only": len(ro),
                       "dead_rule": len(dead)},
            "path": str(path_of(target))}
