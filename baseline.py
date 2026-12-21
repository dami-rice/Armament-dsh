#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""baseline.py —— 最小基线观察（GET / + HEAD /）。

v5.3 关键变化：
1. **保存响应正文**：`body_saved=true`，原文落到
   evidence/baseline/body/<sha12>.<ext>，记录 sha256 / 字符数 / 截断标记。
   正文是 recon 抽取 form/input/script 的唯一来源，丢正文等于丢登录面。
2. **scheme 自愈**：`http://host:443` 收到
   "plain HTTP request was sent to HTTPS port" 时，自动改 https 重试一次，
   并把纠正写回 scope.json（不再拿空 body 当基线）。
3. 每个 host 用自己的 scheme（scope.scheme_by_host）。

顺序、不并发、不跟随跨域跳转、不枚举；最多 3 条。
"""
import argparse
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import fingerprint  # noqa: E402
import scope_util  # noqa: E402
import secretscan  # noqa: E402
import target_paths  # noqa: E402
from adapters.redirect import scoped_opener  # noqa: E402
from adapters.traffic import append as append_traffic  # noqa: E402
from core.contracts import Action, Target  # noqa: E402
from core.policy import Policy  # noqa: E402

BODY_LIMIT = 200_000
EXT = {"html": ".html", "json": ".json", "xml": ".xml", "javascript": ".js"}


def _scope(target):
    return json.loads(target_paths.scope_path(target).read_text(encoding="utf-8"))


def _error_class(exc):
    name = type(exc).__name__.lower()
    text = str(exc).lower()
    if "timeout" in name or "timed out" in text:
        return "NETWORK_TIMEOUT"
    if "ssl" in name or "certificate" in text or "tls" in text:
        return "TLS"
    if "connection" in name or "refused" in text or "unreachable" in text:
        return "NETWORK"
    if "url" in name or "http" in text:
        return "HTTP"
    return "UNKNOWN"


def _class_from_text(err):
    t = str(err or "").lower()
    if not t:
        return ""
    if "timeout" in t or "timed out" in t:
        return "NETWORK_TIMEOUT"
    if "ssl" in t or "certificate" in t or "tls" in t:
        return "TLS"
    if "connection" in t or "refused" in t or "unreachable" in t or "reset" in t:
        return "NETWORK"
    return "HTTP"


def _ext_for(content_type, url):
    ct = str(content_type or "").lower()
    for key, ext in EXT.items():
        if key in ct:
            return ext
    path = urlsplit(url).path.lower()
    for ext in (".html", ".htm", ".json", ".xml", ".js", ".txt"):
        if path.endswith(ext):
            return ".html" if ext in (".htm",) else ext
    return ".txt"


def _save_body(target, raw, text, content_type, url):
    """正文落盘（脱敏后）；返回 (rel_path, sha256, chars, truncated)。"""
    safe_text, _ = secretscan.redact_text(text)
    sha = hashlib.sha256(safe_text.encode("utf-8", "ignore")).hexdigest()
    rel = "evidence/baseline/body/%s%s" % (sha[:12], _ext_for(content_type, url))
    p = Path(target) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    truncated = len(raw) >= BODY_LIMIT
    p.write_text(safe_text, encoding="utf-8", errors="ignore")
    return rel, sha, len(safe_text), truncated


def _fetch(target, base, method, scope):
    """发一次只读请求；返回 (status, headers, text, raw, final_url, err, guard_blocked)。"""
    req = urllib.request.Request(base + "/", headers={
        "User-Agent": "ai-pentest-framework/baseline"}, method=method)
    opener, guard = scoped_opener(target.hosts)
    status, headers, text, final_url, err, raw = None, {}, "", base + "/", "", b""
    try:
        with opener.open(req, timeout=15) as r:
            status = getattr(r, "status", None)
            headers = dict(r.headers.items())
            final_url = r.geturl()
            raw = r.read(BODY_LIMIT)
            text = raw.decode("utf-8", "ignore") if method == "GET" else ""
    except urllib.error.HTTPError as e:
        status = e.code
        headers = dict(e.headers.items()) if e.headers else {}
        raw = e.read(BODY_LIMIT) if method == "GET" else b""
        text = raw.decode("utf-8", "ignore")
    except Exception as e:  # noqa: BLE001
        err = "%s: %s" % (type(e).__name__, str(e)[:200])
    return status, headers, text, raw, final_url, err, guard.blocked


def collect(target, max_records=3, save_body=True):
    target = Target.from_path(Path(target).resolve())
    scope = target.scope or {}
    hosts = list(scope.get("hosts") or [])
    if not hosts:
        return [{"error": "scope.hosts 为空"}]
    if len(hosts) == 1:
        endpoints = [(hosts[0], ("GET", "HEAD"))]
    else:
        # 企业清单模式：每台一个只读 GET，总数受 max_records 约束。
        endpoints = [(h, ("GET",)) for h in hosts[:max_records]]
    out = []
    for host, methods in endpoints:
        scheme = scope_util.scheme_for(scope, host)
        for method in methods:
            if len(out) >= max_records:
                break
            base = "%s://%s" % (scheme, host)
            action = Action(id="baseline-%s" % method.lower(), kind="http",
                            params={"url": base + "/", "method": method}, budget=1)
            decision = Policy(target, allow_write=False).check(action)
            if not decision.allowed:
                out.append({"method": method, "url": base + "/", "status": None,
                            "reachable": False, "error_class": "POLICY",
                            "error": decision.reason, "gate": "policy",
                            "next": "改 scope 或换动作；不是网络失败，不自动重试"})
                continue
            status, headers, text, raw, final_url, err, blocked = _fetch(target, base, method, scope)
            corrected = ""
            # scheme 自愈：明文打 TLS 端口 → 自动换 https 重试一次
            if method == "GET" and scope_util.looks_like_scheme_error(status, text):
                alt = scope_util.alternate(scheme)
                alt_base = "%s://%s" % (alt, host)
                alt_action = Action(id="baseline-%s-alt" % method.lower(), kind="http",
                                    params={"url": alt_base + "/", "method": method}, budget=1)
                if Policy(target, allow_write=False).check(alt_action).allowed:
                    s2, h2, t2, r2, f2, e2, b2 = _fetch(target, alt_base, method, scope)
                    if s2 is not None:
                        status, headers, text, raw, final_url, err, blocked = s2, h2, t2, r2, f2, e2, b2
                        corrected = "%s->%s" % (scheme, alt)
                        scheme = alt
                        base = alt_base
                        try:
                            scope = scope_util.set_scheme(target.root, host, alt)
                        except Exception:
                            pass
            safe = {k: ("[redacted]" if k.lower() in secretscan.SENSITIVE_HEADERS else v)
                    for k, v in headers.items()}
            fp = fingerprint.classify(status or 0, text, fingerprint.load_baselines(target.root))
            content_type = safe.get("Content-Type") or safe.get("content-type") or ""
            body_saved = False
            body_path = ""
            body_sha = ""
            body_chars = 0
            truncated = False
            if method == "GET" and status is not None and save_body:
                body_path, body_sha, body_chars, truncated = _save_body(
                    target.root, raw, text, content_type, base + "/")
                body_saved = True
            rec = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "method": method, "url": base + "/", "final_url": final_url,
                "status": status, "bytes": len(raw) if status else 0,
                "headers": safe, "title": fingerprint.title_of(text),
                "server": safe.get("Server") or safe.get("server") or "",
                "content_type": content_type,
                "body_sha256": body_sha or hashlib.sha256(
                    text.encode("utf-8", "ignore")).hexdigest(),
                "body_saved": body_saved, "body_path": body_path,
                "body_chars": body_chars, "body_truncated": truncated,
                "body_policy": "saved" if body_saved else "not-saved",
                "scheme": scheme, "scheme_autocorrected": corrected,
                "verdict": fp["verdict"], "wall": fp["wall"],
                "reachable": status is not None,
                "error_class": _class_from_text(err) if status is None else "",
                "next": ("" if status is not None else
                         "把这次失败写成 fact；agent 可在同 scope 内换候选，全部不可达再问用户"),
                "redirect_blocked": blocked, "error": err,
            }
            out.append(rec)
            if status is not None:
                append_traffic(target, action, type("O", (), {
                    "status": status, "body": text,
                    "evidence": body_path or "evidence/baseline/baseline.jsonl"})(),
                    via="baseline.py")
            if len(out) >= max_records:
                break
    return out


def main():
    ap = argparse.ArgumentParser(description="最小基线观察（默认保存正文）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--max", type=int, default=3)
    ap.add_argument("--write", action="store_true", help="写 evidence/baseline/baseline.jsonl")
    ap.add_argument("--no-body", action="store_true",
                    help="不保存正文（默认保存；只在明确要求脱敏留痕时使用）")
    ap.add_argument("--strict", action="store_true",
                    help="旧行为：任一条不可达返回 1；默认返回 0，交给 agent 决策")
    args = ap.parse_args()
    recs = collect(args.target, max_records=min(3, max(1, args.max)),
                   save_body=not args.no_body)
    data = {"schema": "baseline/v1", "target": args.target, "records": recs}
    if args.write:
        p = target_paths.evidence_dir(args.target, "baseline") / "baseline.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        import evidence_store
        safe_lines = [evidence_store.sanitize_text(json.dumps(r, ensure_ascii=False))
                      for r in recs]
        p.write_text("\n".join(safe_lines) + "\n", encoding="utf-8")
    print(json.dumps(data, ensure_ascii=False, indent=2))
    if args.strict:
        return 0 if all(r.get("status") is not None for r in recs) else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
