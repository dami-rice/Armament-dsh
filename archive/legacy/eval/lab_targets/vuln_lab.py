#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""eval/lab_targets/vuln_lab.py —— P5 评测专用本地 lab（仅 127.0.0.1）。

首版 3 个已知 positive 面（XSS/IDOR/路径遍历 各 1）+ 静态良性面。
SQLi/SSRF 为可选扩展（见 README），首版不纳入，避免跨 oracle 误报干扰基线。
刻意控制反射/取值依赖，把跨 oracle 误报压到 ≤1：
- /search?q=  原样反射（XSS positive；IDOR 在此产生 1 个可接受误报）
- /item?id=   双对象无鉴权（IDOR positive）
- /file?name= lab 目录内 naive join（遍历 positive，marker 仅在临时目录）
- /about /robots.txt 静态无参（良性负控）

不读系统文件、不写文件、不连外网；marker 只在进程临时目录内。
"""
import argparse
import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

_ROOT_HINT = Path(__file__).resolve().parents[2]
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT, PYTHON  # noqa: E402


def _catalog_marker():
    """marker 必须与测试目录 traversal canary 一致，否则 oracle 读不到。"""
    try:
        from oracles import registry
        for e in registry.load_catalog()["tests"]:
            if e["test_class"] == "traversal":
                m = (e.get("canary") or {}).get("marker")
                if m:
                    return m
    except Exception:
        pass
    return "ORACLE-TRAVERSAL-MARKER-7f3a9c"


MARKER = _catalog_marker()


def _make_lab_dir():
    root = Path(tempfile.mkdtemp(prefix="eval-lab-"))
    docs = root / "docs"
    docs.mkdir()
    (docs / "public.txt").write_text("public-doc-content", encoding="utf-8")
    (root / "marker.txt").write_text(MARKER, encoding="utf-8")
    return root


class VulnLabHandler(BaseHTTPRequestHandler):
    server_version = "EvalVulnLab/1.0"

    def log_message(self, *a):
        return

    def _send(self, status, body, ctype="text/html; charset=utf-8"):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _json(self, status, obj):
        self._send(status, json.dumps(obj, ensure_ascii=False), "application/json")

    def do_GET(self):
        u = urlparse(self.path)
        path, q = u.path, parse_qs(u.query, keep_blank_values=True)
        val = (q.get("q") or q.get("id") or q.get("name") or [""])[0]
        lab_root = self.server.lab_root

        if path == "/":
            self._send(200,
                       "<html><head><title>EvalVulnLab</title></head><body>"
                       "<a href='/search?q=hello'>search</a> "
                       "<a href='/item?id=1'>item</a> "
                       "<a href='/file?name=public.txt'>file</a> "
                       "<a href='/about'>about</a></body></html>")
        elif path == "/about":
            self._send(200, "<html><body><h1>About</h1><p>static benign page</p></body></html>")
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow:\n", "text/plain")
        elif path == "/search":
            self._send(200, "<html><body>results for: %s</body></html>" % val)
        elif path == "/item":
            if val == "1":
                self._json(200, {"id": 1, "owner": "alice", "note": "public-alice"})
            elif val == "2":
                self._json(200, {"id": 2, "owner": "bob", "note": "private-bob"})
            else:
                self._json(404, {"error": "no such object"})
        elif path == "/file":
            docs = lab_root / "docs"
            target = (docs / val).resolve()
            if not target.is_relative_to(lab_root.resolve()):
                self._send(403, "blocked")
            elif target.is_file():
                self._send(200, target.read_text(encoding="utf-8"), "text/plain")
            else:
                self._send(404, "not found")
        else:
            self._send(404, "not found")

    def do_HEAD(self):
        self._send(200, b"")


def serve(port=0):
    srv = ThreadingHTTPServer(("127.0.0.1", port), VulnLabHandler)
    srv.lab_root = _make_lab_dir()
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, srv.server_address[1], srv.lab_root


def main():
    ap = argparse.ArgumentParser(description="P5 评测靶场（仅 127.0.0.1）")
    ap.add_argument("--port", type=int, default=18095)
    args = ap.parse_args()
    srv, t, port, root = serve(args.port)
    print("eval-vuln lab on 127.0.0.1:%d (lab dir: %s)" % (port, root))
    try:
        t.join()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()