#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fingerprint.py —— 响应指纹 + "假阳性墙"识别（不发包）.

为什么需要它（2026-11-30 在 target.example 上实测踩的坑）：
    upload_trace 生成的候选里，/probe.jsp、/scas/<id>/probe.jsp、/.;/probe.jsp、
    /probe.jsp;.css、/%2e/probe.jsp 全部返回 200 —— 但它们都是同一张登录页
    （LoginFilter 把 *.jsp 全接到登录页，根上下文 26883B、/scas 8953B 两种尺寸）。
    旧判据 status=200 / (status,bytes) 差分把 12 条"命中"全判成落点，实际一条都不是。

    200 ≠ 命中。必须先问三件事：
      1. 这个 body 是不是已知墙（登录页 / 404 模板 / 错误页）？
      2. 它是不是和基线完全一样（sha 相同）？
      3. 它的 title / 长度是不是和墙一致？
    只有"不是墙 且 不等于基线"才算 hit。

判定与登记是分开的：
      - 登记（register）：人看过一眼确认"这是登录页"，把 sha 写进 baselines.json
      - 判定（classify）：sha 命中基线 → 墙；没命中 → 走保守启发式（password 框 + 登录文案）

证据格式：probe.py 落盘的是 "HTTP <status>\\n<headers>\\n\\n<body>"，
backfill 时按这个格式切，body 与实时 body 的 sha 口径一致（都截 200000 字符）。
"""
import hashlib
import json
import re
import time
from pathlib import Path

TEXT_CAP = 200000          # 与 probe.EVIDENCE_BODY_LIMIT 对齐，保证 sha 口径一致

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.S | re.I)
PASSWORD_INPUT = re.compile(r"<input[^>]+type=[\"']?password", re.I)
LOGIN_HINTS = re.compile(r"(登录|登陆|请登录|用户登录|login|log\s*on|sign\s*in)", re.I)
NOTFOUND_TITLE = re.compile(r"(404|not\s*found|不存在|未找到|找不到)", re.I)
NOTFOUND_BODY = re.compile(r"\b404\b[\s\S]{0,200}\b(not\s*found|不存在|未找到)\b", re.I)
JAVA_STACK = re.compile(r"(?:at\s+[\w.$]+\([\w.]+:\d+\)|Exception[\s\S]{0,300}at\s+(?:com|java|org)\.)")
# v8.1.1 P4：边缘 WAF 拦截页与 SPA 回退页。
# 实测 /upload/../web.config 的失败响应是 4509B 的 WAF 404（sha 46256faddd2d3fd1），
# 旧判据把它当 not_found → "被拦"被写成"不存在"，把未到达当成了排除。
WAF_HINTS = re.compile(
    r"(easyconn|易安联|安全网关|request\s+rejected|access\s+denied|拦截|"
    r"web\s*application\s*firewall|incapsula|cloudflare|mod_security|"
    r"您的请求|非法请求|访问被拒绝)", re.I)
SPA_HINTS = re.compile(
    r"(<div[^>]+id=[\"']?app[\"']?|<script[^>]+src=[\"'][^\"']*/index[.\-]|"
    r"<app-root|__NUXT__|__NEXT_DATA__)", re.I)
WALL_KINDS = ("login_wall", "soft_404", "error", "blocked", "spa_fallback")


def sha_of_text(text):
    """sha256 前 16 位；与证据落盘同一截断口径。"""
    return hashlib.sha256((text or "")[:TEXT_CAP].encode("utf-8", "ignore")).hexdigest()[:16]


def title_of(text):
    m = TITLE_RE.search(text or "")
    return re.sub(r"\s+", " ", m.group(1)).strip()[:80] if m else None


def heur_wall(status, text):
    """保守启发式：只在证据很强时才判墙，宁可漏判也不把真内容判成墙。

    v8.1.1 P4：新增 blocked（边缘 WAF）与 spa_fallback（SPA 首页回退）。
    两者都只是**提示**：真正作为 baseline 生效要人先 register。
    """
    t = text or ""
    # 边缘 WAF 拦截页先于 denied：403 也可能是被网关拦下，不是应用层鉴权拒绝。
    # 三个条件同时满足才算（宁漏不误），且只作提示，register 后才作 baseline。
    if status in (403, 405, 406, 418, 501) and 3000 <= len(t) <= 8000 \
            and WAF_HINTS.search(t[:8000]):
        return "blocked"
    if status in (401, 403):
        return "denied"
    # 登录页：password 输入框 + 登录文案（二者同时满足）
    if PASSWORD_INPUT.search(t) and LOGIN_HINTS.search(t[:8000]):
        return "login_wall"
    if status == 200:
        # SPA 回退：小 HTML + app 挂载点/入口脚本
        if len(t) < 3000 and SPA_HINTS.search(t[:4000]):
            return "spa_fallback"
        # soft-404：标题写着 404/不存在，或小页面里 404 + Not Found 同时出现
        if NOTFOUND_TITLE.search(title_of(t) or ""):
            return "soft_404"
        if len(t) < 3000 and NOTFOUND_BODY.search(t):
            return "soft_404"
        # 错误页：Java 堆栈特征
        if JAVA_STACK.search(t[:6000]):
            return "error"
    if status >= 500:
        return "error"
    return None


def classify(status, body, baselines=None):
    """返回指纹字典；verdict ∈ hit/login_wall/soft_404/denied/error/not_found/empty/unreachable."""
    text = body.decode("utf-8", "ignore") if isinstance(body, (bytes, bytearray)) else (body or "")
    sha = sha_of_text(text)
    bl = baselines or {}
    wall = None
    matched = None
    if sha in (bl.get("login_wall") or {}):
        wall, matched = "login_wall", "baseline"
    elif sha in (bl.get("soft_404") or {}):
        wall, matched = "soft_404", "baseline"
    elif sha in (bl.get("error") or {}):
        wall, matched = "error", "baseline"
    elif sha in (bl.get("blocked") or {}):
        wall, matched = "blocked", "baseline"
    elif sha in (bl.get("spa_fallback") or {}):
        wall, matched = "spa_fallback", "baseline"
    else:
        wall = heur_wall(status, text)
        if wall:
            matched = "heuristic"
    # v8.1.1 P4：blocked 优先于 not_found —— 被 WAF 拦下不等于资源不存在。
    blocked = bool(wall == "blocked")
    if status == 0:
        verdict = "unreachable"
    elif blocked:
        verdict = "blocked"
    elif status == 404:
        verdict = "not_found"
    # v7.7.3 FI-W09：以前 405/415 与 200 一样都算 hit，"方法不允许"被当成命中。
    elif status == 405:
        verdict = "method_not_allowed"
    elif status == 415:
        verdict = "unsupported_media"
    elif status in (400, 422):
        verdict = "bad_request"
    elif status in (301, 302, 303, 307, 308):
        verdict = "redirect"
    elif wall in ("login_wall", "soft_404", "denied", "error", "spa_fallback"):
        verdict = wall
    elif not text.strip():
        verdict = "empty"
    else:
        verdict = "hit"
    return {"status": status, "len": len(text), "sha": sha,
            "title": title_of(text), "wall": wall, "wall_by": matched,
            "verdict": verdict}


# ---------------------------------------------------------------- 基线登记
def baselines_path(target):
    if isinstance(target, (str, __import__("os").PathLike)):
        return Path(target) / "baselines.json"
    return Path(target.root) / "baselines.json"


def load_baselines(target):
    p = baselines_path(target)
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"login_wall": {}, "soft_404": {}, "error": {}}


def register(target, kind, fp, url="", note=""):
    """把一个指纹登记为某种墙；kind ∈ login_wall/soft_404/error."""
    if kind not in WALL_KINDS:
        raise ValueError("kind 必须是 %s 之一" % (WALL_KINDS,))
    bl = load_baselines(target)
    bl.setdefault(kind, {})
    bl[kind][fp["sha"]] = {"title": fp.get("title"), "len": fp.get("len"),
                           "status": fp.get("status"), "url": url,
                           "note": note, "ts": time.strftime("%Y-%m-%dT%H:%M:%S")}
    baselines_path(target).parent.mkdir(parents=True, exist_ok=True)
    baselines_path(target).write_text(json.dumps(bl, ensure_ascii=False, indent=2), encoding="utf-8")
    return bl


# ---------------------------------------------------------------- 证据文本解析
def split_evidence(resp_text):
    """'HTTP 200\\nheaders\\n\\nbody' -> (status, body_text)。截断标记去掉再算 sha。"""
    if not resp_text:
        return 0, ""
    lines = resp_text.split("\n", 1)
    m = re.match(r"HTTP\s+(\d+)", lines[0])
    status = int(m.group(1)) if m else 0
    rest = lines[1] if len(lines) > 1 else ""
    if "\n\n" in rest:
        body = rest.split("\n\n", 1)[1]
    elif rest.startswith("\n"):
        body = rest[1:]                 # 没有响应头时："HTTP 200\n\nbody"
    else:
        body = ""
    body = re.sub(r"\n\.\.\.\[truncated \d+ chars\]$", "", body)
    return status, body


def classify_evidence(resp_text, baselines=None):
    status, body = split_evidence(resp_text)
    return classify(status, body, baselines)


def repair_traffic(target, write=True):
    """把粘连行拆开：一行里出现 }{ 时，用 raw_decode 逐个切出对象，再逐行写回。

    成因是并发 append 的交错写入（已在 probe._append_line_atomic 修掉），
    这里负责修复历史账本。坏到切不出对象的行原样保留并报告，不静默丢弃。
    """
    root = Path(getattr(target, "root", target))
    p = root / "traffic.jsonl"
    if not p.exists():
        return {"lines": 0, "split_lines": 0, "extra_objects": 0, "unrecoverable": 0}
    dec = json.JSONDecoder()
    out, split_lines, extra, unrecoverable = [], 0, 0, 0
    for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not ln.strip():
            continue
        try:
            json.loads(ln)
            out.append(ln)
            continue
        except Exception:
            pass
        objs, pos, s = [], 0, ln.strip()
        while pos < len(s):
            # 跳过对象之间的分隔符（理论上只有换行，粘连后可能什么都没有）
            while pos < len(s) and s[pos] in " \t\r\n":
                pos += 1
            if pos >= len(s):
                break
            try:
                o, end = dec.raw_decode(s, pos)
                objs.append(o)
                pos = end
            except Exception:
                break
        if objs:
            split_lines += 1
            extra += len(objs) - 1
            out.extend(json.dumps(o, ensure_ascii=False) for o in objs)
        else:
            unrecoverable += 1
            out.append(ln)
    if write and split_lines:
        tmp = p.with_suffix(".jsonl.tmp")
        tmp.write_text("\n".join(out) + "\n", encoding="utf-8")
        tmp.replace(p)
    return {"lines": len(out), "split_lines": split_lines,
            "extra_objects": extra, "unrecoverable": unrecoverable,
            "written": bool(write and split_lines)}


def backfill_traffic(target, write=True):
    """给 traffic.jsonl 里没有 sha 的行补指纹；返回 (总数, 补充数, 各 verdict 计数)。"""
    root = Path(getattr(target, "root", target))
    p = root / "traffic.jsonl"
    if not p.exists():
        return {"total": 0, "filled": 0, "verdicts": {}}
    bl = load_baselines(root)
    out, total, filled, verdicts = [], 0, 0, {}
    for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not ln.strip():
            continue
        try:
            o = json.loads(ln)
        except Exception:
            continue                      # 坏行原样跳过，不重写（避免二次破坏）
        total += 1
        if "sha" not in o and o.get("evidence"):
            ep = root / o["evidence"]
            if ep.exists():
                fp = classify_evidence(ep.read_text(encoding="utf-8", errors="ignore"), bl)
                o.update(sha=fp["sha"], title=fp["title"], wall=fp["wall"], verdict=fp["verdict"])
                filled += 1
        verdicts[o.get("verdict", "?")] = verdicts.get(o.get("verdict", "?"), 0) + 1
        out.append(json.dumps(o, ensure_ascii=False))
    if write and filled:
        tmp = p.with_suffix(".jsonl.tmp")
        tmp.write_text("\n".join(out) + "\n", encoding="utf-8")
        tmp.replace(p)
    return {"total": total, "filled": filled, "verdicts": verdicts}


if __name__ == "__main__":
    login = ('HTTP 200\ncontent-type: text/html\n\n<html><head><title>用户登录</title></head>'
             '<body><form><input type="text" name="u"><input type="password" name="p"></form></body></html>')
    nf = 'HTTP 200\n\n<html><head><title>404 Not Found</title></head><body>x</body></html>'
    real = 'HTTP 200\n\n<html><head><title>probe</title></head><body>ABC</body></html>'
    st, body = split_evidence(login)
    assert st == 200 and "password" in body
    c1 = classify_evidence(login)
    c2 = classify_evidence(nf)
    c3 = classify_evidence(real)
    assert c1["verdict"] == "login_wall" and c1["wall_by"] == "heuristic", c1
    assert c2["verdict"] == "soft_404", c2
    assert c3["verdict"] == "hit", c3
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        # 登记后同一 sha 必须走 baseline 命中；不同尺寸的同款登录页走启发式
        register(td, "login_wall", c3, url="http://x/", note="手工确认")
        bl = load_baselines(td)
        c4 = classify_evidence(real, bl)
        assert c4["verdict"] == "login_wall" and c4["wall_by"] == "baseline", c4
        c5 = classify_evidence(login, bl)
        assert c5["verdict"] == "login_wall" and c5["wall_by"] == "heuristic", c5
        assert classify(0, b"", bl)["verdict"] == "unreachable"
        assert classify(404, b"x", bl)["verdict"] == "not_found"
    print(json.dumps({"selftest": "ok", "login": c1["sha"], "hit": c3["sha"]}, ensure_ascii=False))
