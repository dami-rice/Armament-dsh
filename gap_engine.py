#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gap_engine.py —— v3.7 gap 驱动 + 去重 + gap 升级。

固定 gap（v3.6）：
  api-prefix-unverified
  endpoint-unlocated
  out-of-scope-reference
  budget-exhausted

v3.7 新增派生状态：同一 gap 下连续 3 个登录变体均 404 时，
endpoint-unlocated 升级为 login-endpoint-absent；升级后不再生成登录候选。

所有 http 候选在生成前先过 tested_urls（ledger + evidence/manual/*.json）；
已测 URL 直接拒绝，reason=already_tested。不联网、不执行、不写 state。
"""
import json
import sys
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import ledger as ledger_mod  # noqa: E402
import read_context  # noqa: E402

GAP_TYPES = (
    "api-prefix-unverified",
    "endpoint-unlocated",
    "out-of-scope-reference",
    "budget-exhausted",
)
DERIVED_GAP_TYPES = GAP_TYPES + ("login-endpoint-absent", "login-page-chunk-undiscovered",
                                "endpoint-untested", "login-surface-unprobed",
                                "login-write-pending")
PRIORITY = {
    "endpoint-untested": 0,
    "login-surface-unprobed": 0,
    "login-page-chunk-undiscovered": 0,
    "login-endpoint-absent": 0,
    "endpoint-unlocated": 0,
    "api-prefix-unverified": 1,
    "login-write-pending": 1,
    "out-of-scope-reference": 2,
    "budget-exhausted": 3,
}
LOGIN_VARIANTS = (
    "/api/auth/login",
    "/api/system/login",
    "/api/user/login",
    "/api/oauth/token",
    "/api/sys/login",
    "/api/sso/login",
)
MAX_VARIANTS_PER_NEXT = 2
NEXT_SCHEMA = "next-decision/v1"


@lru_cache(maxsize=4096)
def _read_json_cached(path_str, mtime_ns, size):
    return json.loads(Path(path_str).read_text(encoding="utf-8"))


def _read_json(path, default=None):
    try:
        p = Path(path)
        st = p.stat()
        return _read_json_cached(str(p), st.st_mtime_ns, st.st_size)
    except Exception:
        return default


def _read_list(path):
    data = _read_json(path, [])
    if isinstance(data, dict):
        return [data]
    return data if isinstance(data, list) else []


def _closed_gaps(target):
    """v7.0 #3/#9：body close-gap 写入的显式消解记录。"""
    p = Path(target) / "gaps-closed.jsonl"
    if not p.exists():
        return []
    rows = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        if isinstance(row, dict) and row.get("gap_type"):
            rows.append(row)
    return rows


def _closed_by(gap, closed):
    for row in closed:
        if row.get("gap_type") != gap.get("gap_type"):
            continue
        url = str(row.get("url") or "").strip()
        if url:
            if _norm_url(url) != _norm_url(gap.get("url") or ""):
                continue
        return row
    return None


def _scope(target):
    return _read_json(Path(target) / "scope.json", {}) or {}


def _root_url(scope):
    host = str((scope.get("hosts") or [""])[0] or "").strip()
    scheme = str(scope.get("scheme") or "http").strip().lower()
    return "%s://%s/" % (scheme, host) if host else ""


def _path_of(url):
    try:
        return urlsplit(str(url or "")).path or ""
    except Exception:
        return ""


def _norm_url(url):
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        p = urlsplit(raw)
        return "%s://%s%s" % (p.scheme.lower(), p.netloc.lower(), p.path or "/") \
            + (("?" + p.query) if p.query else "")
    except Exception:
        return raw


def _manual_rows(target):
    root = Path(target) / "evidence" / "manual"
    if not root.exists():
        return []
    rows = []
    for f in sorted(root.glob("*.json")):
        d = _read_json(f, [])
        items = d if isinstance(d, list) else [d]
        for r in items:
            if isinstance(r, dict):
                rows.append((f, r))
    return rows


def tested_urls(target):
    """url -> status；v3.9 只从账本全量重建的 tested-urls/v2 读。"""
    if hasattr(target, "root") and not isinstance(target, (str, Path)):
        target = target.root
    target = Path(target)
    return ledger_mod.tested_urls(target)


def is_tested(target, url):
    return _norm_url(url) in {_norm_url(u) for u in tested_urls(target)}


def reject_reason(target, url):
    """生成 http 动作前的统一拒绝原因。"""
    return "already_tested" if is_tested(target, url) else ""


def write_tested_urls(target, out=None):
    """v3.9：tested_urls 只从账本重建，不再手工维护。"""
    target = Path(target)
    data = ledger_mod.rebuild_tested_urls(target, out=out)
    p = Path(out) if out else (target / "tested-urls.json")
    return p, data


def _variant_trials(target):
    """按 ledger/manual 顺序返回登录变体的观察；同一 URL 去重。"""
    target = Path(target)
    roots = _root_url(_scope(target))
    variants = {_norm_url(roots + v.lstrip("/")) for v in LOGIN_VARIANTS} if roots else set()
    seen = {}
    for r in ledger_mod.read(target):
        u = _norm_url(r.get("url"))
        if u in variants:
            seen[u] = r.get("status")
    for f, r in _manual_rows(target):
        u = _norm_url(r.get("url"))
        if not u and r.get("path") and roots:
            u = _norm_url(roots + str(r.get("path")).lstrip("/"))
        if u in variants:
            seen[u] = r.get("status")
    return list(seen.items())


def _login_located(target):
    """只认 /api 下、非 404/非 SPA 同根的登录观察；404 不算定位。"""
    for name in ("api_login_probe.json", "api_login_verify.json"):
        f = Path(target) / "evidence" / "manual" / name
        for row in _read_list(f):
            if not isinstance(row, dict):
                continue
            url = str(row.get("url") or "")
            if not _path_of(url).startswith("/api/"):
                continue
            if int(row.get("status") or 0) in (404, 410):
                continue
            if row.get("same_as_root") is True:
                continue
            if "html" in str(row.get("content_type") or "").lower():
                continue
            return True, str(f), row
    # 变体池里出现 2xx/401/403 JSON 也算定位。
    for u, status in _variant_trials(target):
        if int(status or 0) in (200, 201, 202, 204, 401, 403):
            return True, str(target / "tested-urls.json"), {"url": u, "status": status}
    return False, "", {}


def _endpoint_absent_streak(target):
    """连续 3 个登录变体均 404 -> 升级 login-endpoint-absent。"""
    trials = _variant_trials(target)
    if len(trials) < 3:
        return False, trials
    return all(int(s or 0) in (404, 410) for _, s in trials[-3:]), trials


def _v38_chunk(target):
    """v5.3：login-chunk.json 不再要人工喂；缺失时从已抓 body 自动生成。"""
    p = Path(target) / "login-chunk.json"
    if p.exists():
        return _read_json(p, {}) or {}
    try:
        from recon import extract
        return extract.build_login_chunk(target)
    except Exception:
        return {}


def _v38_decision(target, ctx=None):
    """v3.8 二选一：扫出登录 URL -> api-verify；扫不出 -> auth_method_review。

    已记录的 405 + Allow POST 用 local 复核（不重复发 GET）；若只扫出 URL
    但尚无验证记录，才给 GET 动作。
    """
    chunk = _v38_chunk(target)
    if not chunk:
        return None
    scan = chunk.get("scan") or {}
    urls = [x for x in (scan.get("login_urls") or []) if isinstance(x, dict)]
    selected = chunk.get("selected") or {}
    ver = chunk.get("login_verification") or {}
    # v7.9.6：空 chunk（没有 source / login_urls / forms / selected）不是
    # "登录页已抓到但扫不出 URL"，不能据此生成 login-page-chunk-undiscovered。
    # 否则没有登录面的目标会被一个永远消不掉的假 gap 拖死收口。
    if not (chunk.get("source") or urls or (scan.get("forms") or [])
            or selected or ver):
        return None
    count = (ctx or {}).get("tested_urls_count", 0)
    basis = [
        "login-chunk.json#selected=%s" % (selected.get("name") or ""),
        "login-logic.json#login_logic",
    ]
    if ver:
        basis.append("evidence/manual/api_login_url_verify.json#status=%s" % ver.get("status"))
    if urls:
        first = urls[0]
        status = ver.get("status")
        if status in (200, 401, 403, 405):
            return {
                "candidate_id": "prop:api-verify",
                "kind": "propose",
                "claim": "登录 URL 已从 %s 检出；GET %s 返回 %s + Allow: %s；端点存在但只允许 POST，只读复核记录" % (
                    selected.get("name") or "chunk", first.get("resolved_url"),
                    status, ver.get("allow") or "?"),
                "gap_type": "endpoint-unlocated",
                "verification_mode": "api-verify",
                "decision_basis": basis + [
                    "tested-urls.json#count=%d" % count,
                    "probe-ledger.jsonl#v3.8 GET /api/basic/users/login=405",
                ],
                "action": {
                    "kind": "local",
                    "params": {
                        "task": "api_verify",
                        "url": first.get("resolved_url"),
                        "status": status,
                        "allow": ver.get("allow") or "",
                        "evidence": "evidence/manual/api_login_url_verify.json",
                        "replay": False,
                    },
                    "judge": "local",
                },
                "expected_signal": "记录显示 405 且 Allow 含 POST；仅复核，不 POST、不带账号；405 不等于登录成功",
                "failure_criterion": "若记录是 404/HTML/无 Allow POST -> api-verify failed；不得把 405 当登录成功",
                "risk": "low",
                                "confidence": "high",
                "writes_frontier": False,
            }
        return {
            "candidate_id": "prop:api-verify",
            "kind": "propose",
            "claim": "登录 URL 已从 %s 检出；先 GET 基线，再按授权验证参数/凭证/验证码/写面" % (selected.get("name") or "chunk"),
            "gap_type": "endpoint-unlocated",
            "verification_mode": "api-verify",
            "decision_basis": basis + ["tested-urls.json#count=%d" % count],
            "action": {
                "kind": "http",
                "params": {
                    "url": first.get("resolved_url"),
                    "method": "GET",
                    "allowed_methods": ["GET", "HEAD", "OPTIONS"],
                    "credentials": "none",
                    "body": "none",
                },
                "judge": "http",
            },
            "expected_signal": "只记录 200/401/403/405/404 与 content-type；405 仅说明方法不允许",
            "failure_criterion": "404 或 HTML = URL 不在该路径；401/403 = 认证边界；200 = 需看 content-type；不得 POST",
            "risk": "low",
                        "confidence": "medium",
            "writes_frontier": False,
        }

    # 扫不出登录 URL：gap 升级，不再生成任何登录变体
    return {
        "candidate_id": "prop:auth-method-review",
        "kind": "propose",
        "claim": "登录页 chunk 已抓到但扫不出登录 URL；转认证方式复核，不再换登录路径名",
        "gap_type": "login-page-chunk-undiscovered",
        "verification_mode": "auth_method_review",
        "decision_basis": basis + ["tested-urls.json#count=%d" % count],
        "action": {
            "kind": "local",
            "params": {
                "task": "auth_method_review",
                "root": "evidence/manual",
                "selected_chunk": selected.get("name") or "",
            },
            "judge": "local",
        },
        "expected_signal": "复核认证方式/动态路由入口；不生成任何登录端点候选",
        "failure_criterion": "若仍无认证方式，保持 login-page-chunk-undiscovered；不得继续换登录路径名",
        "risk": "low",
                "confidence": "high",
        "writes_frontier": False,
    }


def _row_is_api_json_2xx(row):
    """一条观察是否是"/api/ 前缀下 2xx 且回 JSON"。"""
    if not isinstance(row, dict):
        return False
    if not _path_of(str(row.get("url") or "")).startswith("/api/"):
        return False
    try:
        if int(row.get("status") or 0) // 100 != 2:
            return False
    except Exception:
        return False
    if row.get("looks_json") is True:
        return True
    if "application/json" in str(row.get("content_type") or "").lower():
        return True
    return str(row.get("verdict") or "").lower() in ("json", "api")


def _api_prefix_candidate_exists(target):
    """是否存在任何 /api/ 面（已测/已发现/候选）。没有就说明这是通用启发式假 gap。"""
    target = Path(target)
    try:
        for u in tested_urls(target):
            if "/api/" in _path_of(u).lower():
                return True
    except Exception:
        pass
    try:
        from recon.model import ReconGraph
        g = ReconGraph(target)
        for e in g.endpoints.values():
            if "/api/" in _path_of(e.get("url")).lower():
                return True
    except Exception:
        pass
    return False


_PREFIX_VERIFY_CACHE = {}
_PREFIX_ACTION_FILE_CACHE = {}
_PREFIX_TRAFFIC_CACHE = {}


def _prefix_action_match(f):
    """单文件增量缓存：文件 (mtime,size) 未变就不再 json.loads。"""
    try:
        st = f.stat()
    except OSError:
        return None
    sig = (st.st_mtime_ns, st.st_size)
    fp = str(f)
    hit = _PREFIX_ACTION_FILE_CACHE.get(fp)
    if hit is not None and hit[0] == sig:
        return hit[1]
    row = None
    d = _read_json(f, {}) or {}
    if isinstance(d, dict):
        cand = dict(d)
        req = d.get("request") if isinstance(d.get("request"), dict) else {}
        if not cand.get("url") and req.get("url"):
            cand["url"] = req.get("url")      # probe 证据把 url 放在 request 里
        resp = d.get("response") if isinstance(d.get("response"), dict) else {}
        if resp:
            cand.setdefault("status", resp.get("status"))
            cand.setdefault("content_type",
                            (resp.get("headers") or {}).get("Content-Type")
                            or (resp.get("headers") or {}).get("content-type"))
            body = str(resp.get("body") or "").lstrip()
            if body.startswith(("{", "[")):
                cand.setdefault("looks_json", True)
        if _row_is_api_json_2xx(cand):
            row = cand
    if len(_PREFIX_ACTION_FILE_CACHE) >= 4096:
        _PREFIX_ACTION_FILE_CACHE.clear()
    _PREFIX_ACTION_FILE_CACHE[fp] = (sig, row)
    return row


def _prefix_traffic_match(tp):
    try:
        st = tp.stat()
    except OSError:
        return None
    key = (str(tp), st.st_mtime_ns, st.st_size)
    if key in _PREFIX_TRAFFIC_CACHE:
        return _PREFIX_TRAFFIC_CACHE[key]
    row = None
    for line in tp.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            cur = json.loads(line)
        except Exception:
            continue
        if _row_is_api_json_2xx(cur):
            row = cur
            break
    if len(_PREFIX_TRAFFIC_CACHE) >= 32:
        _PREFIX_TRAFFIC_CACHE.clear()
    _PREFIX_TRAFFIC_CACHE[key] = row
    return row


def _api_prefix_verified(target):
    """有一条 /api/... 的 2xx JSON 观察，才算前缀已证实。

    v7.7.2 P1-2：以前只扫 evidence/manual/api_base_verify*.json，而 probe 落的是
    evidence/action/*.json + traffic.jsonl，于是"证据明明在、gap 永远关不掉"。
    改成多源，优先级：人工确认 > traffic.jsonl > evidence/action。

    v8.4.3：旧 key 包含 evidence/action 目录 mtime，新增任一证据文件都会让整个
    268 文件目录全量 json.loads（cProfile 冷扫 0.48s）。现在按单文件 (mtime,size)
    增量缓存，目录变化只解析新增/变更文件。
    """
    target = Path(target)
    manual_dir = target / "evidence" / "manual"
    action_dir = target / "evidence" / "action"
    tp = target / "traffic.jsonl"

    def _mt(p):
        try:
            st = p.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return (0, 0)

    try:
        key = (str(target), _mt(manual_dir), _mt(tp), _mt(action_dir))
        cached = _PREFIX_VERIFY_CACHE.get(key)
        if cached is not None:
            return cached
    except Exception:
        key = None
    # 1. 人工确认优先（保留原逻辑，人是最高优先级）
    for f in sorted(manual_dir.glob("api_base_verify*.json")):
        for row in _read_list(f):
            if _row_is_api_json_2xx(row):
                res = (True, str(f), row)
                if key is not None:
                    _PREFIX_VERIFY_CACHE[key] = res
                return res
    # 2. traffic.jsonl：probe 的正式流水
    if tp.exists():
        row = _prefix_traffic_match(tp)
        if row is not None:
            res = (True, str(tp), row)
            if key is not None:
                _PREFIX_VERIFY_CACHE[key] = res
            return res
    # 3. evidence/action：单请求证据（含 response 嵌套）
    for f in sorted(action_dir.glob("*.json")):
        cand = _prefix_action_match(f)
        if cand is not None:
            res = (True, str(f), cand)
            if key is not None:
                _PREFIX_VERIFY_CACHE[key] = res
            return res
    res = (False, "", {})
    if key is not None:
        if len(_PREFIX_VERIFY_CACHE) >= 32:
            _PREFIX_VERIFY_CACHE.clear()
        _PREFIX_VERIFY_CACHE[key] = res
    return res


def _out_of_scope_count(target):
    data = _read_json(Path(target) / "out-of-scope.json", {}) or {}
    try:
        return int(data.get("count") or len(data.get("items") or []))
    except Exception:
        return 0


def _api_candidates(target):
    data = _read_json(Path(target) / "api-candidates.json", {}) or {}
    return [x for x in (data.get("items") or []) if isinstance(x, dict)]


def _login_candidate(items):
    for x in items:
        raw = str(x.get("raw") or "")
        if "/api/login" in raw or raw.strip() == "/login":
            return x
    return {}


def infer_gaps(target):
    """返回 gap（命中项），按优先级排序（读上下文内按 target 复用）。"""
    key = ("gap_engine.infer_gaps", read_context.target_key(target), str(target))
    hit = read_context.lookup(key)
    if hit is not read_context._MISSING:
        return hit
    val = _infer_gaps_impl(target)
    read_context.put(key, val)
    return val


def _infer_gaps_impl(target):
    """返回 gap（命中项），按优先级排序。"""
    target = Path(target)
    scope = _scope(target)
    prefix_ok, prefix_file, prefix_row = _api_prefix_verified(target)
    login_ok, login_file, login_row = _login_located(target)
    out_count = _out_of_scope_count(target)
    budget = ledger_mod.budget(target)
    tested = tested_urls(target)
    tested_file = _read_json(target / "tested-urls.json", {}) or {}
    trials = _variant_trials(target)
    streak, trials = _endpoint_absent_streak(target)
    v38 = _v38_decision(target, {"tested_urls_count": len(tested)})
    gaps = []

    # v5.3：已发现但没测的端点 / 没探测的登录面，一律算 gap。
    # 这是「不得 no_gap 秒停」的硬判定，不依赖 login-chunk 是否存在。
    try:
        from recon.model import ReconGraph
        graph = ReconGraph(target)
        tested_norm = {_norm_url(u) for u in tested}
        untested = []
        for e in graph.endpoints.values():
            if "unreachable" in (e.get("tags") or []):
                continue
            if str(e.get("method") or "GET").upper() not in ("GET", "HEAD", "OPTIONS"):
                continue
            if e.get("status") == 404:
                continue
            if _norm_url(e.get("url")) in tested_norm or e.get("url") in tested:
                continue
            untested.append(e.get("url"))
        if untested:
            gaps.append({
                "gap_type": "endpoint-untested",
                "reason": "已发现 %d 个端点尚未只读抓取（例：%s）" % (len(untested), untested[0]),
                "evidence": ["recon/endpoints.json", "probe-ledger.jsonl"],
            })
        from recon import extract as extract_mod
        surface = extract_mod.login_surface(target)
        forms = surface.get("forms") or []
        pending_reads = []
        try:
            import surface as surface_mod
            pending_reads = surface_mod.candidates(target)
        except Exception:
            pending_reads = []
        if pending_reads:
            gaps.append({
                "gap_type": "login-surface-unprobed",
                "reason": "识别到 %d 个登录/表单面；还有 %d 个基线探测未做（GET/OPTIONS/hidden/表单字段）"
                          % (len(forms), len(pending_reads)),
                "evidence": ["login-chunk.json", "recon/auth_surfaces.json"],
            })
        if forms and any(str(f.get("method") or "GET").upper() in ("POST", "PUT", "PATCH")
                         for f in forms):
            gaps.append({
                "gap_type": "login-write-pending",
                "reason": "登录提交属于写操作；在 scope/constraints 内验证（不是阴性）",
                "evidence": ["login-chunk.json", "recon/auth_surfaces.json"],
            })
    except Exception:
        pass

    if not prefix_ok:
        candidate = _api_prefix_candidate_exists(target)
        gaps.append({
            "gap_type": "api-prefix-unverified",
            # v7.9.2 WP6：目标根本没有 /api/ 面时，这是通用启发式假 gap，
            # 降级为 soft；只有确实存在 /api/ 候选才硬卡收口。
            "severity": "hard" if candidate else "soft",
            "reason": ("没有 /api/ 下的 2xx JSON 观察；前缀未证实" if candidate
                       else "未发现任何 /api/ 候选；目标技术栈可能不是 REST（软提示）"),
            "evidence": [],
        })
    elif not login_ok:
        if v38 and v38.get("verification_mode") == "auth_method_review":
            gaps.append({
                "gap_type": "login-page-chunk-undiscovered",
                "reason": "登录页 chunk 已抓到，但其中没有登录 URL 字面量；转认证方式复核",
                "evidence": [str(target / "login-chunk.json"), str(target / "login-logic.json")],
            })
        elif streak:
            gaps.append({
                "gap_type": "login-endpoint-absent",
                "reason": "已试 3 个变体，均 404；登录端点候选池暂不生成",
                "evidence": [str(target / "evidence" / "manual"), str(target / "probe-ledger.jsonl")],
            })
        elif v38 and v38.get("verification_mode") == "api-verify":
            gaps.append({
                "gap_type": "endpoint-unlocated",
                "reason": "登录 URL 已从 app~9298 检出（GET 405 + Allow: POST）；仍无登录成功证据，保持 endpoint-unlocated 直到可验证的认证结论",
                "evidence": [str(target / "login-chunk.json"), str(target / "login-logic.json"),
                             str(target / "evidence" / "manual" / "api_login_url_verify.json")],
            })
        else:
            gaps.append({
                "gap_type": "endpoint-unlocated",
                "reason": "api 基址已由 %s 证实，但 /api 下的登录端点仍未定位" % prefix_file,
                "evidence": [prefix_file, login_file] if login_file else [prefix_file],
            })
    if out_count:
        gaps.append({
            "gap_type": "out-of-scope-reference",
            "reason": "chunk 引用了 scope 外 host；只标记，不探测",
            "evidence": [str(target / "out-of-scope.json")],
        })
    if budget.get("remaining") == 0:
        gaps.append({
            "gap_type": "budget-exhausted",
            "reason": "预算已用尽，非阴性",
            "evidence": [str(target / "probe-ledger.jsonl")],
        })
    # v7.0：显式 close-gap 的条目不再出现在待测面里；保留 closed_gaps 审计视图。
    closed_rows = _closed_gaps(target)
    kept, closed_hits = [], []
    for g in gaps:
        row = _closed_by(g, closed_rows)
        if row:
            closed_hits.append({"gap_type": g.get("gap_type"),
                                "by": row.get("by") or "",
                                "evidence": row.get("evidence") or [],
                                "reason": g.get("reason") or ""})
        else:
            kept.append(g)
    gaps = kept
    gaps.sort(key=lambda g: PRIORITY.get(g["gap_type"], 99))
    return {
        "schema": "gap-context/v1",
        "target": str(target),
        "gaps": gaps,
        "closed_gaps": closed_hits,
        "primary": gaps[0]["gap_type"] if gaps else "",
        "api_prefix_verified": prefix_ok,
        "endpoint_located": login_ok,
        "out_of_scope_count": out_count,
        "tested_urls_count": len(tested),
        "tested_urls_file_count": int(tested_file.get("count") or 0),
        "ledger_rows": int(tested_file.get("ledger_rows") or len(ledger_mod.read(target))),
        "tested_urls_difference": tested_file.get("difference_reason") or "",
        "unauth_get_probe": {
            "requests": int((_read_json(target / "unauth-get-probe.json", {}) or {}).get("requests") or 0),
            "summary": (_read_json(target / "unauth-get-probe.json", {}) or {}).get("summary") or {},
            "body_saved": bool((_read_json(target / "unauth-get-probe.json", {}) or {}).get("body_saved")),
        },
        "variant_trials": [{"url": u, "status": s} for u, s in trials],
        "v38": {
            "mode": (v38 or {}).get("verification_mode", ""),
            "gap_type": (v38 or {}).get("gap_type", ""),
            "selected": (_v38_chunk(target).get("selected") or {}).get("name", ""),
        } if v38 else {},
        "budget": budget,
        "scope": {
            "hosts": scope.get("hosts") or [],
            "allowed_methods": scope.get("allowed_methods") or [],
            "authorized": bool(scope.get("authorized")),
        },
    }


def _host_of(url):
    try:
        return urlsplit(str(url or "")).netloc.lower()
    except Exception:
        return ""


def _in_scope(url, scope):
    host = _host_of(url)
    return bool(host) and host in {
        str(h).strip().lower() for h in (scope.get("hosts") or []) if str(h).strip()
    }


def _basis(paths):
    return [str(x) for x in paths if str(x).strip()]


def _variant_id(path):
    slug = path.strip("/")
    if slug.startswith("api/"):
        slug = slug[4:]
    return "prop:api-" + slug.replace("/", "-")


def _baseline_locations(target):
    p = Path(target) / "evidence" / "baseline" / "baseline.jsonl"
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            r = json.loads(line)
        except Exception:
            continue
        loc = str((r.get("headers") or {}).get("location") or "").strip()
        if loc:
            out.append(loc)
    return out


def _own_login_paths(target):
    """目标自己暴露的登录路径：baseline Location 或 api-candidates 里的 login 字面量。

    v4.0：LOGIN_VARIANTS 是 Spring 惯例，不是通用知识；目标自己给了入口就用目标的，
    没给才退到变体池。
    """
    out = []
    for loc in _baseline_locations(target):
        if loc.startswith("/") and "login" in loc.lower():
            out.append(loc)
    for x in _api_candidates(target):
        raw = str(x.get("raw") or "")
        if raw.startswith("/") and "login" in raw.lower():
            out.append(raw)
    seen, uniq = set(), []
    for p in out:
        if p not in seen:
            seen.add(p)
            uniq.append(p)
    return uniq


def _variant_actions(target, ctx):
    """未测变体候选：同源、GET/OPTIONS、未测、最多 2 条。"""
    scope = _scope(target)
    root = _root_url(scope)
    if not root:
        return [], [], []
    tested = {_norm_url(u) for u in tested_urls(target)}
    decisions, rejected = [], []
    # v4.0：优先目标自己的登录路径；目标没给才用通用变体池
    for variant in (_own_login_paths(target) or list(LOGIN_VARIANTS)):
        url = _norm_url(root + variant.lstrip("/"))
        cid = "prop:api-login-endpoint" if not decisions else _variant_id(variant)
        if _norm_url(url) in tested:
            rejected.append({"candidate_id": cid, "reason": "already_tested"})
            continue
        if not _in_scope(url, scope):
            rejected.append({"candidate_id": cid, "reason": "out_of_scope"})
            continue
        decisions.append({
            "candidate_id": cid,
            "kind": "propose",
            "claim": "登录端点未定位；只读尝试未测变体，不提交账号、不 POST",
            "gap_type": "endpoint-unlocated",
            "decision_basis": [
                "probe-ledger.jsonl#prior login probes=404",
                "evidence/manual/api_login_probe.json#prior login 18:54:46 404",
                "evidence/manual/api_base_verify_b2.json#/api/common/license/expiredate=200 JSON",
                "api-candidates.json#login raw=/login",
                "tested-urls.json#count=%d" % len(tested),
                "variant_pool#%s" % variant,
            ],
            "action": {
                "kind": "http",
                "params": {
                    "url": url,
                    "method": "GET",
                    "allowed_methods": ["GET", "OPTIONS"],
                    "credentials": "none",
                    "body": "none",
                },
                "judge": "http",
            },
            "expected_signal": "status=200/401/403 且 content-type=application/json；不得是根 SPA",
            "failure_criterion": "404 不代表端点不存在，需换变体；连续 3 个变体均 404 则 gap 升级 login-endpoint-absent",
            "risk": "medium",
                        "confidence": "medium",
            "writes_frontier": False,
        })
        if len(decisions) >= MAX_VARIANTS_PER_NEXT:
            break
    return decisions, rejected, trials_meta(target)


def trials_meta(target):
    return [{"url": u, "status": s} for u, s in _variant_trials(target)]


def _html_link_action(target, ctx):
    """从已落盘的 HTML facts 里选同源、无参数、未测的 GET 链接。

    v4.0：下一步由目标自己页面里的链接决定，不硬编码任何路径。
    """
    scope = _scope(target)
    tested = {_norm_url(u) for u in tested_urls(target)}
    # v7.7.0：新目录 finds/，旧目录 facts/ 仍然读，兼容历史目标
    roots = [Path(target) / "evidence" / "finds", Path(target) / "evidence" / "facts"]
    existing = [b for b in roots if b.exists()]
    if not existing:
        return None
    candidates = []
    files = []
    for b in existing:
        files.extend(sorted(b.glob("*.json")))
    for p in files:
        f = _read_json(p, {}) or {}
        for u in f.get("links") or []:
            if not u.startswith(("http://", "https://")):
                continue
            if not _in_scope(u, scope) or _norm_url(u) in tested:
                continue
            if "?" in u or "#" in u:
                continue
            candidates.append(u)
    if not candidates:
        return None
    url = candidates[0]
    reason = reject_reason(target, url)
    if reason:
        return None
    return {
        "candidate_id": "prop:html-link:%s" % urlsplit(url).path,
        "kind": "propose",
        "claim": "只读打开页面里抽出的同源公开链接",
        "gap_type": "endpoint-unlocated",
        "decision_basis": ["evidence/facts#links", url],
        "action": {
            "kind": "http",
            "params": {"url": url, "method": "GET",
                       "allowed_methods": ["GET", "OPTIONS"],
                       "credentials": "none", "body": "none"},
            "judge": "http",
        },
        "expected_signal": "status=200 且 content-type 含 html",
        "failure_criterion": "404 或 5xx -> 链接无效，不补发包",
        "risk": "low",
                "confidence": "medium",
        "writes_frontier": False,
    }


def _endpoint_action(target, ctx):
    # 目标自己页面里的链接优先于"惯例变体"：链接是目标自己说的，变体是猜的。
    d = _html_link_action(target, ctx)
    if d:
        return d
    decisions, rejected, _ = _variant_actions(target, ctx)
    return decisions[0] if decisions else None


def _prefix_action(target, ctx):
    scope = _scope(target)
    root = _root_url(scope)
    if not root:
        return None
    # v4.0：不再硬编码任何目标的 /api/ 路径；只从目标自己的 api-candidates 里选。
    # 没有候选就返回 None —— 缺证据不猜，gap 保持 api-prefix-unverified。
    picks = [str(x.get("raw") or "") for x in _api_candidates(target)
             if str(x.get("raw") or "").startswith("/api/")]
    if not picks:
        return None
    url = _norm_url(root + picks[0].lstrip("/"))
    if not _in_scope(url, scope):
        return None
    reason = reject_reason(target, url)
    if reason:
        return None
    return {
        "candidate_id": "prop:api-prefix-verify",
        "kind": "propose",
        "claim": "只读确认目标自己的 /api 基址；不猜子路径、不提交参数",
        "gap_type": "api-prefix-unverified",
        "decision_basis": ["api-candidates.json#raw=%s" % picks[0], "scope.json#hosts"],
        "action": {
            "kind": "http",
            "params": {
                "url": url,
                "method": "GET",
                "allowed_methods": ["GET", "OPTIONS"],
                "credentials": "none",
                "body": "none",
            },
            "judge": "http",
        },
        "expected_signal": "status=200 且 content-type=application/json；不得是根 SPA",
        "failure_criterion": "status=404、content-type=text/html 或 same_as_root=true -> 前缀未证实",
        "risk": "medium",
                "confidence": "medium",
        "writes_frontier": False,
    }


def _budget_action(target, ctx):
    return {
        "candidate_id": "prop:budget-review",
        "kind": "propose",
        "claim": "预算已用尽；只做预算复核，不补发包",
        "gap_type": "budget-exhausted",
        "decision_basis": ["probe-ledger.jsonl#budget"],
        "action": {
            "kind": "local",
            "params": {"task": "budget_review", "root": "evidence/manual"},
            "judge": "local",
        },
        "expected_signal": "host 明确增加预算或结束本轮；budget_exhausted=true",
        "failure_criterion": "预算仍为 0 时不得发包；open 状态标 budget_exhausted，不是阴性",
        "risk": "low",
                "confidence": "high",
        "writes_frontier": False,
    }


def _scope_action(target, ctx):
    return {
        "candidate_id": "prop:scope-review",
        "kind": "propose",
        "claim": "范围外引用只登记，需 host 扩展授权后才可探测",
        "gap_type": "out-of-scope-reference",
        "decision_basis": ["out-of-scope.json#count=%d" % ctx.get("out_of_scope_count", 0)],
        "action": {
            "kind": "local",
            "params": {"task": "scope_review", "root": "out-of-scope.json"},
            "judge": "local",
        },
        "expected_signal": "out-of-scope.json 有引用；本动作不产生网络请求",
        "failure_criterion": "未扩展授权前不得出现该 host 的请求或候选",
        "risk": "low",
                "confidence": "high",
        "writes_frontier": False,
    }


def _absent_action(target, ctx):
    return {
        "candidate_id": "prop:auth-method-review",
        "kind": "propose",
        "claim": "已试 3 个登录变体，均 404；转认证方式复核，不再换登录名",
        "gap_type": "login-endpoint-absent",
        "decision_basis": [
            "variant_trials#last3=404",
            "probe-ledger.jsonl#/api/login 404",
            "tested-urls.json#count=%d" % ctx.get("tested_urls_count", 0),
        ],
        "action": {
            "kind": "local",
            "params": {"task": "auth_method_review", "root": "evidence/manual"},
            "judge": "local",
        },
        "expected_signal": "复核认证方式/动态路由入口；不生成任何登录端点候选",
        "failure_criterion": "若仍未找到认证方式，保持 login-endpoint-absent；不得继续换登录路径名",
        "risk": "low",
                "confidence": "high",
        "writes_frontier": False,
    }


def _untested_action(target, ctx):
    """第一个已发现但未测的只读端点。"""
    from recon.model import ReconGraph
    graph = ReconGraph(target)
    tested = {_norm_url(u) for u in tested_urls(target)}
    for e in sorted(graph.endpoints.values(), key=lambda x: x.get("url") or ""):
        if str(e.get("method") or "GET").upper() not in ("GET", "HEAD", "OPTIONS"):
            continue
        if "unreachable" in (e.get("tags") or []) or e.get("status") == 404:
            continue
        if _norm_url(e.get("url")) in tested:
            continue
        return {
            "candidate_id": "prop:untested:%s" % make_id_prop(e.get("url")),
            "kind": "propose",
            "claim": "已发现但未抓取的端点，先做基线 GET，再按授权扩方法/参数",
            "gap_type": "endpoint-untested",
            "decision_basis": ["recon/endpoints.json#%s" % (e.get("evidence") or ["?"])[0]],
            "action": {
                "kind": "http",
                "params": {"url": e.get("url"), "method": "GET",
                           "allowed_methods": ["GET", "HEAD", "OPTIONS"],
                           "credentials": "none", "body": "none"},
                "judge": "http",
            },
            "expected_signal": "status 与 content-type 落证据；不提交参数",
            "failure_criterion": "404 才把该端点移出覆盖；401/403 是认证边界不是不存在",
            "risk": "low", "confidence": "high",
            "writes_frontier": False,
        }
    return None


def make_id_prop(value):
    import hashlib
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:8]


def _surface_action(target, ctx):
    try:
        import surface
        cands = surface.candidates(target)
    except Exception:
        cands = []
    if not cands:
        return None
    c = cands[0]
    return {
        "candidate_id": c["candidate_id"],
        "kind": "propose",
        "claim": c["why"],
        "gap_type": "login-surface-unprobed",
        "decision_basis": ["login-chunk.json", "recon/auth_surfaces.json"],
        "action": {"kind": "http",
                   "params": {"url": c["url"], "method": c["method"],
                              "allowed_methods": ["GET", "HEAD", "OPTIONS"],
                              "credentials": "none", "body": "none"},
                   "judge": "http"},
        "expected_signal": "200/401/403/405 记录端点存在；404 才是 ruled_out",
        "failure_criterion": "基线探测不等于漏洞结论；按授权继续参数/账号/写面/变体验证",
        "risk": "low", "confidence": "medium",
        "writes_frontier": False,
    }


def _write_pending_action(target, ctx):
    return {
        "candidate_id": "prop:login-write",
        "kind": "propose",
        "claim": "登录提交是写动作；由 scope/constraints/预算裁决，不再出审批卡",
        "gap_type": "login-write-pending",
        "decision_basis": ["login-chunk.json#form.method=POST"],
        "action": {"kind": "local",
                   "params": {"task": "write-in-scope"},
                   "judge": "local"},
        "expected_signal": "scope 内写动作直接放行；越界/约束命中则拒绝",
        "failure_criterion": "被 scope/constraint/budget 拒绝；这不是阴性",
        "risk": "high", "confidence": "high",
        "writes_frontier": False,
    }


def _decision_for_gap(target, gap_type, ctx=None):
    ctx = ctx if ctx is not None else infer_gaps(target)
    if gap_type == "endpoint-untested":
        return _untested_action(target, ctx)
    if gap_type == "login-surface-unprobed":
        return _surface_action(target, ctx)
    if gap_type == "login-write-pending":
        return _write_pending_action(target, ctx)
    if gap_type == "login-page-chunk-undiscovered":
        return _v38_decision(target, ctx)
    if gap_type == "endpoint-unlocated":
        v38 = _v38_decision(target, ctx)
        if v38:
            return v38
        return _endpoint_action(target, ctx)
    if gap_type == "login-endpoint-absent":
        return _absent_action(target, ctx)
    if gap_type == "api-prefix-unverified":
        return _prefix_action(target, ctx)
    if gap_type == "budget-exhausted":
        return _budget_action(target, ctx)
    if gap_type == "out-of-scope-reference":
        return _scope_action(target, ctx)
    return None


def decisions_from_gaps(target):
    """只产 gap 对应决策；v5.3 先处理未测端点/登录面，再看 login chunk。"""
    ctx = infer_gaps(target)
    primary = ctx.get("primary") or "endpoint-unlocated"
    if primary in ("endpoint-untested", "login-surface-unprobed", "login-write-pending"):
        d = _decision_for_gap(target, primary, ctx=ctx)
        return ([d] if d else []), ctx
    v38 = _v38_decision(target, ctx)
    if v38:
        return [v38], ctx
    if primary == "endpoint-unlocated":
        decisions, rejected, trials = _variant_actions(target, ctx)
        return decisions, ctx
    d = _decision_for_gap(target, primary, ctx=ctx)
    return ([d] if d else []), ctx


def build_next(target, run_id="v38-offline", source_decisions=None, records=None):
    """从 gap 推 next-decision；v3.8 有登录页 chunk 时只允许 api-verify / auth_method_review。"""
    target = Path(target)
    ctx = infer_gaps(target)
    primary = ctx.get("primary") or "endpoint-unlocated"
    decisions, rejected = [], []
    if primary in ("endpoint-untested", "login-surface-unprobed", "login-write-pending"):
        d = _decision_for_gap(target, primary, ctx=ctx)
        if d:
            decisions.append(d)
    else:
        v38 = _v38_decision(target, ctx)
        if v38:
            decisions.append(v38)
        elif primary == "endpoint-unlocated":
            decisions, rejected, trials = _variant_actions(target, ctx)
        else:
            d = _decision_for_gap(target, primary, ctx=ctx)
            if d:
                decisions.append(d)
    if not decisions:
        d = _decision_for_gap(target, "endpoint-unlocated", ctx=ctx)
        if d:
            decisions.append(d)
    for d in decisions:
        d["failure_signal"] = d.get("failure_criterion")
    data = {
        "schema": NEXT_SCHEMA,
        "target": str(target),
        "generated": datetime.now().isoformat(timespec="seconds"),
        "planner": "rule",
        "mode": "propose",
        "from_run": run_id,
        "gap_context": {
            "schema": ctx["schema"],
            "primary": ctx["primary"],
            "gaps": [{"gap_type": g["gap_type"], "reason": g["reason"]}
                     for g in ctx["gaps"]],
            "api_prefix_verified": ctx["api_prefix_verified"],
            "endpoint_located": ctx["endpoint_located"],
            "out_of_scope_count": ctx["out_of_scope_count"],
            "tested_urls_count": ctx["tested_urls_count"],
            "tested_urls_file_count": ctx.get("tested_urls_file_count", 0),
            "ledger_rows": ctx.get("ledger_rows", 0),
            "tested_urls_difference": ctx.get("tested_urls_difference", ""),
            "unauth_get_probe": ctx.get("unauth_get_probe") or {},
            "already_tested": {"count": ctx["tested_urls_count"], "reason": "already_tested"},
            "variant_trials_count": len(ctx["variant_trials"]),
            "v38": ctx.get("v38") or {},
            "rejected": rejected,
            "scope_hosts": ctx["scope"]["hosts"],
        },
        "budget": ctx["budget"],
        "decisions": decisions,
    }
    out = target / "next-decision.json"
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return out, data


def main():
    import argparse
    ap = argparse.ArgumentParser(description="gap 驱动 next-decision（离线，0 请求）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--run-id", default="v37-offline")
    args = ap.parse_args()
    path, data = build_next(args.target, run_id=args.run_id)
    print(json.dumps({
        "path": str(path),
        "primary": data["gap_context"]["primary"],
        "budget": data["budget"],
        "tested_urls_count": data["gap_context"]["tested_urls_count"],
        "candidate_ids": [x.get("candidate_id") for x in data["decisions"]],
        "first_action": (data["decisions"] or [{}])[0].get("action"),
        "rejected": data["gap_context"]["rejected"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
