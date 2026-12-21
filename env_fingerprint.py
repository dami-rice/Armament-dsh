# -*- coding: utf-8 -*-
"""env_fingerprint.py —— P1-11：证据环境指纹（DNS/TLS/ALPN/出口地址）。

目的不是“证明目标是谁”，而是回答“这次证据和上次是不是同一个环境”。
复算前先比 env；不一致标 environment_drift，不静默把差异当结论。

TLS 证书按 DER 字节 sha256；ALPN 取实际协商值；egress_ip 优先读
APF_EGRESS_IP（人显式声明），否则记本机到目标的源地址，字段名不变但
文档里说明是 observed_source_ip。
"""
import hashlib
import os
import socket
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

FIELDS = ("resolved_ip", "tls_cert_sha256", "alpn", "egress_ip")


def capture(url, timeout=5.0):
    u = urlsplit(str(url or ""))
    host = (u.hostname or "").strip()
    port = u.port or (443 if u.scheme == "https" else 80)
    out = {"schema": "env-fingerprint/v1", "url": str(url or ""), "host": host,
           "port": port, "resolved_ip": "", "tls_cert_sha256": "", "alpn": "",
           "egress_ip": os.environ.get("APF_EGRESS_IP", ""),
           "observed_source_ip": "", "tls_error": "", "dns_error": "",
           "ts": time.strftime("%Y-%m-%dT%H:%M:%S")}
    if not host:
        out["dns_error"] = "URL 缺少 host"
        return out
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        out["resolved_ip"] = infos[0][4][0] if infos else ""
    except Exception as exc:
        out["dns_error"] = str(exc)
    if u.scheme != "https":
        return out
    ctx = ssl.create_default_context()
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except Exception:
        pass
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            out["observed_source_ip"] = raw.getsockname()[0]
            if not out["egress_ip"]:
                out["egress_ip"] = out["observed_source_ip"]
            with ctx.wrap_socket(raw, server_hostname=host) as ss:
                out["alpn"] = ss.selected_alpn_protocol() or ""
                cert = ss.getpeercert(binary_form=True)
                if cert:
                    out["tls_cert_sha256"] = hashlib.sha256(cert).hexdigest()
    except Exception as exc:
        out["tls_error"] = str(exc)
    return out


def compare(old, new):
    old = old or {}
    new = new or {}
    drift = []
    for k in FIELDS:
        a, b = str(old.get(k) or ""), str(new.get(k) or "")
        if a != b:
            drift.append({"field": k, "before": a, "after": b})
    return {"schema": "env-drift/v1", "drift": bool(drift),
            "environment_drift": bool(drift), "fields": drift,
            "note": "DNS/TLS/ALPN/出口变化时不得直接复用旧结论"}


def compare_with(target, url, recorded):
    current = capture(url)
    res = compare(recorded, current)
    res["current"] = current
    res["target"] = str(target)
    return res