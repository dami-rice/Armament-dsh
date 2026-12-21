# -*- coding: utf-8 -*-
"""importer.py —— 外部工具流量解析（v7.3 B6）。

只解析，不发包；把 curl / HAR / raw HTTP 统一成
{method,url,status,headers,request_body,response_body,index}。
"""
import json
import shlex
from pathlib import Path


def _headers_from_curl(items):
    out = {}
    for h in items:
        if ":" in h:
            k, v = h.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def parse_curl(text):
    toks = shlex.split(str(text).replace("\\\n", " "))
    if toks and toks[0] == "curl":
        toks = toks[1:]
    method, url, body = "GET", "", None
    headers = []
    i = 0
    while i < len(toks):
        t = toks[i]
        if t in ("-X", "--request") and i + 1 < len(toks):
            method = toks[i + 1].upper()
            i += 2
        elif t in ("-H", "--header") and i + 1 < len(toks):
            headers.append(toks[i + 1])
            i += 2
        elif t in ("-d", "--data", "--data-raw", "--data-binary") and i + 1 < len(toks):
            body = toks[i + 1]
            i += 2
        elif t.startswith("http://") or t.startswith("https://"):
            url = t
            i += 1
        else:
            i += 1
    if not url:
        raise ValueError("curl 解析失败：没有找到 URL")
    if body is not None and method == "GET":
        method = "POST"
    return [{"method": method, "url": url, "status": 0,
             "headers": _headers_from_curl(headers),
             "response_headers": {},
             "request_body": body or "", "response_body": "", "index": 0}]


def parse_har(text):
    data = json.loads(text)
    entries = ((data.get("log") or {}).get("entries")) or []
    out = []
    for idx, e in enumerate(entries):
        req = e.get("request") or {}
        resp = e.get("response") or {}
        url = str(req.get("url") or "")
        if not url:
            continue
        hdrs = {str(h.get("name")): str(h.get("value") or "")
                for h in (req.get("headers") or []) if h.get("name")}
        resp_hdrs = {str(h.get("name")): str(h.get("value") or "")
                     for h in (resp.get("headers") or []) if h.get("name")}
        post = req.get("postData") or {}
        content = resp.get("content") or {}
        out.append({"method": str(req.get("method") or "GET").upper(),
                    "url": url, "status": int(resp.get("status") or 0),
                    "headers": hdrs, "response_headers": resp_hdrs,
                    "request_body": post.get("text") or "",
                    "response_body": content.get("text") or "", "index": idx})
    if not out:
        raise ValueError("HAR 解析失败：log.entries 为空")
    return out


def parse_raw(text, response_text=""):
    lines = str(text).replace("\r\n", "\n").split("\n")
    if not lines:
        raise ValueError("raw 解析失败：空文件")
    first = lines[0].strip()
    parts = first.split()
    if len(parts) < 2:
        raise ValueError("raw 解析失败：首行不是 'METHOD URL HTTP/x'（第 1 行）")
    method, url = parts[0].upper(), parts[1]
    i = 1
    req_hdrs = {}
    while i < len(lines) and lines[i].strip():
        line = lines[i]
        if ":" in line:
            k, v = line.split(":", 1)
            req_hdrs[k.strip()] = v.strip()
        i += 1
    request_body = "\n".join(lines[i + 1:]).strip("\n") if i < len(lines) else ""
    status = 0
    resp_hdrs = {}
    if response_text:
        rlines = str(response_text).replace("\r\n", "\n").split("\n")
        rfirst = rlines[0].strip()
        rp = rfirst.split()
        if len(rp) >= 2 and rp[1].isdigit():
            status = int(rp[1])
        j = 1
        while j < len(rlines) and rlines[j].strip():
            line = rlines[j]
            if ":" in line:
                k, v = line.split(":", 1)
                resp_hdrs[k.strip()] = v.strip()
            j += 1
    return [{"method": method, "url": url, "status": status,
             "headers": req_hdrs, "response_headers": resp_hdrs,
             "request_body": request_body,
             "response_body": response_text or "", "index": 0}]


def parse_file(path, fmt="auto", response_path=""):
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="ignore")
    fmt = str(fmt or "auto").lower()
    if fmt == "auto":
        s = text.lstrip()
        if s.startswith("curl "):
            fmt = "curl"
        elif s.startswith("{") and '"log"' in s[:2000]:
            fmt = "har"
        else:
            fmt = "raw"
    if fmt == "curl":
        return "curl", parse_curl(text)
    if fmt == "har":
        return "har", parse_har(text)
    if fmt == "raw":
        resp = Path(response_path).read_text(encoding="utf-8", errors="ignore") \
            if response_path else ""
        return "raw", parse_raw(text, resp)
    raise ValueError("不支持的 format: %s（auto/curl/har/raw）" % fmt)
