# -*- coding: utf-8 -*-
"""skills 脚本的唯一出网通道（v8.0.2）。

技能脚本过去用 urllib 自己发包，绕过了 probe.py：预算不扣、min_gap 不限、
跨域 302 不拦、证据链断在脚本手里。本模块把"发包"收敛成 probe.py batch：

    脚本逻辑（生成请求 / 解析响应）不变 → fetch() 写 req.jsonl → probe batch
    → 读 target/evidence/action/<h>.json → 返回 Response(status/headers/body)

脚本只依赖本模块，不再直接 import urllib 发包。target 由 --target 或
APF_TARGET 提供；没有 target 就拒绝出网（没有 scope 的请求不属于框架）。
"""
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import runtime_env  # noqa: E402

_TARGET = ""


class ProbeGateError(RuntimeError):
    """probe.py 拒绝或失败：脚本应把它当成"没有观测"，不是"目标无漏洞"。"""


def configure(target=""):
    global _TARGET
    raw = str(target or "").strip()
    project = ""
    if not raw:
        project = str(os.environ.get("APF_PROJECT") or "").strip()
    resolved = runtime_env.resolve_target_arg(target=raw or None,
                                              project=project or None)
    _TARGET = str(resolved) if resolved else ""
    return _TARGET


def current_target():
    if not _TARGET:
        raise ProbeGateError(
            "技能脚本必须绑定 target：传 --target <target_dir>、--project <共享库 slug>，"
            "或设置 APF_TARGET / APF_PROJECT；没有 scope 的请求不允许出网")
    return _TARGET


class Response(object):
    """urllib response 的最小替身：status / headers / read(size) / 上下文管理。"""

    def __init__(self, status, headers, body, evidence, url):
        self.status = status
        self.code = status
        self.headers = headers or {}
        self._body = body or b""
        self.evidence = evidence
        self._url = url

    def read(self, size=-1):
        if size is None or size < 0:
            return self._body
        return self._body[:size]

    def getcode(self):
        return self.status

    def geturl(self):
        return self._url

    def info(self):
        return self.headers

    def close(self):
        return None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Opener(object):
    """urllib opener 替身：open(Request) 走 probe batch。"""

    def __init__(self, no_follow=False):
        self.no_follow = no_follow

    def open(self, req, timeout=None, data=None):
        headers = dict(getattr(req, "header_items", lambda: [])())
        body = getattr(req, "data", None)
        method = getattr(req, "get_method", lambda: "GET")()
        return fetch(getattr(req, "full_url", ""), method=method,
                     headers=headers, body=body, timeout=timeout,
                     no_follow=self.no_follow)


def build_opener(no_follow=False):
    current_target()
    return Opener(no_follow=no_follow)


def _decode_stdout(stdout):
    text = (stdout or "").strip()
    if not text:
        raise ProbeGateError("probe.py 没有输出")
    try:
        return json.loads(text)
    except Exception:
        start = text.find("{")
        if start >= 0:
            try:
                return json.loads(text[start:])
            except Exception:
                pass
    raise ProbeGateError("probe.py 输出无法解析: %s" % text[:180])


def fetch(url, method="GET", headers=None, body=None, timeout=None, no_follow=False):
    """发一条请求：req.jsonl → probe batch → 读证据。"""
    target = current_target()
    if not url:
        raise ProbeGateError("fetch 缺少 url")
    if isinstance(body, bytes):
        body_text = body.decode("utf-8", errors="replace")
    else:
        body_text = body
    item = {"url": url, "method": str(method or "GET").upper(),
            "headers": headers or {}, "body": body_text,
            "note": "skill-probe-gate", "no_follow": bool(no_follow)}
    plan_dir = Path(target) / "ops" / "skill-http"
    plan_dir.mkdir(parents=True, exist_ok=True)
    plan = plan_dir / ("%s.jsonl" % uuid.uuid4().hex[:12])
    plan.write_text(json.dumps(item, ensure_ascii=False) + "\n", encoding="utf-8")

    cmd = [runtime_env.PYTHON, str(runtime_env.ROOT / "probe.py"),
           "--target", target, "batch", "--file", str(plan)]
    if timeout:
        cmd.extend(["--timeout", str(float(timeout))])
    try:
        proc = subprocess.run(cmd, cwd=str(runtime_env.ROOT), capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=max(30.0, float(timeout or 15.0) * 4))
    except subprocess.TimeoutExpired:
        raise ProbeGateError("probe batch 超时（%s）" % url)
    out = _decode_stdout(proc.stdout)
    results = out.get("results") or []
    if not results:
        raise ProbeGateError("probe batch 无结果: %s" % (out.get("code") or proc.stderr[-180:]))
    r = results[0]
    if not r.get("ok"):
        raise ProbeGateError("probe 拒绝/失败 %s: %s %s" % (
            r.get("code") or "GATE", r.get("status"), url))

    evidence = r.get("evidence") or ""
    rec = {}
    if evidence:
        ep = Path(target) / evidence
        try:
            rec = json.loads(ep.read_text(encoding="utf-8"))
        except Exception:
            rec = {}
    resp = rec.get("response") or {}
    status = resp.get("status", r.get("status"))
    rheaders = resp.get("headers") or {}
    if resp.get("encoding") == "binary" and resp.get("raw_ref"):
        try:
            raw = (Path(target) / resp["raw_ref"]).read_bytes()
        except Exception:
            raw = b""
    else:
        raw = str(resp.get("body") or "").encode("utf-8")
    if not rec and r.get("status") is not None:
        raw = b""
    return Response(status, rheaders, raw, evidence, url)
