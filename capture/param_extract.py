# -*- coding: utf-8 -*-
"""capture.param_extract —— 从真实请求中抽取参数名/来源/脱敏样例。

只落参数名、来源和截断后的样例，样例统一过 `redact.py`。multipart 文件只记
字段名与字节数，不读文件内容。本模块不发起任何 HTTP 请求。
"""
import json
import re
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    import redact as _redact
except Exception:
    _redact = None

MAX_SAMPLE = 100
SENSITIVE_NAMES = ("token", "access_token", "refresh_token", "password", "passwd", "pwd",
                   "secret", "api_key", "apikey", "session", "sessionid", "authorization",
                   "cookie", "csrf")


def _safe_sample(value, name=""):
    if str(name or "").strip().lower() in SENSITIVE_NAMES:
        return "[redacted]"
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)
    text = str(value if value is not None else "")
    if _redact:
        try:
            text, _findings = _redact.redact(text)
        except Exception:
            pass
    return text[:MAX_SAMPLE]


def _json_rows(obj, prefix=""):
    rows = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = ("%s.%s" % (prefix, key)) if prefix else str(key)
            if isinstance(value, (dict, list)):
                rows.extend(_json_rows(value, path))
            else:
                rows.append({"source": "json", "name": str(key), "nested_path": path,
                             "sample": _safe_sample(value, key)})
    elif isinstance(obj, list):
        for idx, value in enumerate(obj):
            path = ("%s[%d]" % (prefix, idx)) if prefix else "[%d]" % idx
            if isinstance(value, (dict, list)):
                rows.extend(_json_rows(value, path))
            else:
                rows.append({"source": "json", "name": prefix.split(".")[-1] if prefix else "[]",
                             "nested_path": path, "sample": _safe_sample(value, path)})
    return rows


def _multipart_rows(body, content_type):
    boundary = ""
    m = re.search(r"boundary=([^;]+)", content_type or "", re.I)
    if m:
        boundary = m.group(1).strip().strip('"')
    if not boundary:
        return []
    chunks = body.split(("--" + boundary).encode("utf-8", "replace"))
    rows = []
    for chunk in chunks:
        if b"\r\n\r\n" not in chunk:
            continue
        head, payload = chunk.split(b"\r\n\r\n", 1)
        header_text = head.decode("utf-8", "replace")
        name_m = re.search(r'name="([^"]*)"', header_text, re.I)
        file_m = re.search(r'filename="([^"]*)"', header_text, re.I)
        if not name_m:
            continue
        name = name_m.group(1)
        payload = payload.rstrip(b"\r\n-")
        if file_m:
            rows.append({"source": "multipart-file", "name": name,
                         "nested_path": name, "sample": "filename=%s;bytes=%d" %
                         (file_m.group(1)[:40], len(payload))})
        else:
            rows.append({"source": "multipart-field", "name": name, "nested_path": name,
                         "sample": _safe_sample(payload.decode("utf-8", "replace"), name)})
    return rows


def extract(method, url, headers=None, body=b""):
    """返回参数行列表；body 只用于 JSON/form/multipart 字段名与样例。"""
    headers = {str(k).lower(): v for k, v in (headers or {}).items()}
    ctype = str(headers.get("content-type") or "")
    rows = []
    for name, value in parse_qsl(urlparse(str(url)).query, keep_blank_values=True):
        rows.append({"source": "query", "name": name, "nested_path": name,
                     "sample": _safe_sample(value, name)})

    if isinstance(body, str):
        body = body.encode("utf-8", "replace")
    body = body or b""
    if "application/json" in ctype.lower() or body.lstrip().startswith((b"{", b"[")):
        try:
            rows.extend(_json_rows(json.loads(body.decode("utf-8", "replace"))))
        except Exception:
            pass
    elif "application/x-www-form-urlencoded" in ctype.lower():
        for name, value in parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True):
            rows.append({"source": "form", "name": name, "nested_path": name,
                         "sample": _safe_sample(value, name)})
    elif "multipart/form-data" in ctype.lower():
        rows.extend(_multipart_rows(body, ctype))

    out = []
    seen = set()
    for row in rows:
        key = (row.get("source"), row.get("name"), row.get("nested_path"))
        if key in seen:
            continue
        seen.add(key)
        out.append({"url": str(url), "source": row.get("source"),
                    "name": row.get("name"), "nested_path": row.get("nested_path"),
                    "sample": row.get("sample")})
    return out


def merge_file(path, rows):
    """按 (source,name,nested_path) 合并参数文件；原子替换。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = []
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            existing = data.get("params") if isinstance(data, dict) else (data or [])
        except Exception:
            existing = []
    by_key = {(str(r.get("source")), str(r.get("name")), str(r.get("nested_path"))): dict(r)
              for r in existing if isinstance(r, dict)}
    for row in rows:
        key = (str(row.get("source")), str(row.get("name")), str(row.get("nested_path")))
        old = by_key.get(key)
        if old:
            if len(str(row.get("sample") or "")) > len(str(old.get("sample") or "")):
                old["sample"] = row.get("sample")
        else:
            by_key[key] = dict(row)
    data = {"schema": "param-detail/v1", "url": (rows[0].get("url") if rows else ""),
            "params": list(by_key.values())}
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    import os
    os.replace(str(tmp), str(path))
    return data


def names(rows):
    out = []
    for row in rows or []:
        name = str((row or {}).get("name") or "")
        if name and name not in out:
            out.append(name)
    return out