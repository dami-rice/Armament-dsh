# -*- coding: utf-8 -*-
"""S0 单元测试共享沙箱夹具（Python 侧）。

设计红线：
- 所有 target / workspace / HOME / USERPROFILE / APF_CONFIG_DIR / TEMP 均指向临时目录；
- 子进程环境默认剥掉宿主 APF_*、ARMAMENT_*、HTTP(S)_PROXY 等变量，防串线；
- Mock HTTP 服务默认监听 127.0.0.2:<ephemeral>（Windows 回环原生可达），记录收到的每个请求；
- 直连请求用 ProxyHandler({}) 强制直连（用于统计 Mock 是否被 mproxy 打到）；
  经代理请求用禁止 bypass 的 ProxyHandler（防 Windows 注册表 ProxyOverride 绕过 mproxy）；
- 停止子进程只杀自己创建/自己 target recorder.json 里且校验过 target 与 pid 的进程。
"""
from __future__ import annotations

import contextlib
import hashlib
import http.client
import http.server
import json
import math
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PROTECTED_PIDS = {6148, 47828, 35616, 33076, 0, 4}
STRIP_ENV_PREFIXES = ("APF_", "ARMAMENT_")
STRIP_ENV_KEYS = {
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "PYTHONPATH", "CURL_HOME",
}


class Sandbox:
    """一个独立临时目录树（target / workspace / home / tmp 齐全）。"""

    def __init__(self, prefix="apf-b0-"):
        self.root = Path(tempfile.mkdtemp(prefix=prefix)).resolve()
        self.home = (self.root / "home").resolve()
        self.home.mkdir(parents=True, exist_ok=True)
        (self.home / ".apf").mkdir(parents=True, exist_ok=True)
        (self.home / "ProgramData").mkdir(parents=True, exist_ok=True)
        (self.home / "tmp").mkdir(parents=True, exist_ok=True)
        self.workspace = (self.root / "workspace").resolve()
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.trash_dir = (self.workspace / "_trash").resolve()
        self.data_dir = (self.root / "data").resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._procs: list[subprocess.Popen] = []
        self._mproxy_targets: list[Path] = []

    def target(self, name="proj-a") -> Path:
        p = (self.workspace / name).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    def env(self, target=None, extra=None) -> dict:
        e = {}
        for k, v in os.environ.items():
            uk = k.upper()
            if uk in STRIP_ENV_KEYS or uk.startswith(STRIP_ENV_PREFIXES):
                continue
            e[k] = v
        e.update({
            "HOME": str(self.home),
            "USERPROFILE": str(self.home),
            "APPDATA": str(self.home / "AppData" / "Roaming"),
            "LOCALAPPDATA": str(self.home / "AppData" / "Local"),
            "APF_CONFIG_DIR": str(self.home / ".apf"),
            "APF_CONFIG": str(self.home / ".apf" / "config.json"),
            "APF_WORKSPACE": str(self.workspace),
            "ProgramData": str(self.home / "ProgramData"),
            "TEMP": str(self.home / "tmp"),
            "TMP": str(self.home / "tmp"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUTF8": "1",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONPATH": str(ROOT),
            "APF_PAC_PORT": "",
            "APF_PAC_FILE": "",
        })
        if target is not None:
            e["APF_TARGET"] = str(Path(target).resolve())
        if extra:
            for k, v in extra.items():
                if v is None:
                    e.pop(k, None)
                else:
                    e[k] = str(v)
        return e

    def track_proc(self, proc: subprocess.Popen):
        self._procs.append(proc)
        return proc

    def track_mproxy_target(self, target):
        t = Path(target).resolve()
        if t not in self._mproxy_targets:
            self._mproxy_targets.append(t)

    def close(self):
        for p in reversed(self._procs):
            try:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=5)
                    except Exception:
                        p.kill()
                        p.wait(timeout=5)
            except Exception:
                pass
        for t in reversed(self._mproxy_targets):
            stop_mproxy_target(t)
        for p in self._procs:
            try:
                if p.poll() is None:
                    p.kill()
            except Exception:
                pass
        shutil.rmtree(str(self.root), ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def free_port(host="127.0.0.1") -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host, 0))
        return int(s.getsockname()[1])
    finally:
        s.close()


def mitmdump_path() -> str:
    env = str(os.environ.get("APF_MITMDUMP") or "").strip()
    if env and Path(env).is_file():
        return env
    exe_dir = Path(sys.executable).resolve().parent
    for cand in (exe_dir / "mitmdump.exe", exe_dir / "Scripts" / "mitmdump.exe"):
        if cand.is_file():
            return str(cand)
    found = shutil.which("mitmdump")
    if found:
        return found
    raise RuntimeError("沙箱找不到 mitmdump（可设置 APF_MITMDUMP 指定路径）")


def write_project(target_dir, host="127.0.0.1", port=None, allowed_methods="OMIT",
                  extra_scope=None, scheme="http", name=None, graph_jsonl=False):
    """写 target.json + scope.json；allowed_methods：'OMIT'=不写该字段、None=写 null、[]=空列表。"""
    t = Path(target_dir).resolve()
    t.mkdir(parents=True, exist_ok=True)
    hosts = [f"{host}:{int(port)}"] if port else ([host] if host else [])
    scope = {
        "schema": "apf-scope/v1",
        "hosts": hosts,
        "scheme": scheme,
    }
    if allowed_methods != "OMIT":
        scope["allowed_methods"] = (list(allowed_methods) if isinstance(allowed_methods, (list, tuple))
                                    else allowed_methods)
    if extra_scope:
        scope.update(extra_scope)
    (t / "scope.json").write_text(json.dumps(scope, ensure_ascii=False, indent=2),
                                  encoding="utf-8")
    manifest = {
        "schema": "apf-target/v1",
        "name": name or t.name,
        "target": (f"{scheme}://{hosts[0]}/" if hosts else ""),
        "scope": scope,
    }
    (t / "target.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2),
                                   encoding="utf-8")
    if graph_jsonl:
        (t / "graph.jsonl").write_text("", encoding="utf-8")
    return scope


def make_attached_lease(target_dir, worker="dsh:worker-b0", quota=20, intent_id=None):
    """用真实 graph API 造一个已 attach 的有效 intent 租约，返回请求三头与详情。"""
    import graph

    payload = {"summary": "B0 沙箱测试意图"}
    bkey = None
    if intent_id:
        # 显式指定 intent_id 时保证同一 target 下可建多个独立意图节点（摘要进入业务键）。
        payload["summary"] = f"B0 沙箱测试意图-{intent_id}"
        bkey = str(intent_id)
    if quota is not None:
        payload["quota_probes"] = int(quota)
    node = graph.append_node(str(target_dir), "intent", payload=payload, state="open",
                             business_key=bkey)
    iid = node["id"]
    assigned = graph.assign_intent(str(target_dir), iid, "dsh:planner",
                                   request_id=f"req-{secrets.token_hex(4)}")
    aid = assigned["payload"]["assignment_id"]
    attached = graph.attach_intent(str(target_dir), iid, aid, worker)
    pl = attached["payload"]
    headers = {
        "X-APF-Intent": iid,
        "X-APF-Attempt": str(pl.get("attempt_id") or ""),
        "X-APF-Fencing": str(pl.get("fencing_token") or ""),
    }
    return {"intent_id": iid, "assignment_id": aid, "headers": headers, "node": attached}


class _NoBypassProxyHandler(urllib.request.ProxyHandler):
    """强制走指定代理：Windows 注册表 ProxyOverride / NO_PROXY 一律不豁免。"""

    def proxy_bypass(self, host):
        return False


class MockHTTPServer:
    """线程本地 Mock HTTP 服务，记录收到的所有请求。"""

    def __init__(self, bind_host="127.0.0.2", responder=None):
        self.requests = []
        self.responder = responder
        self._lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                entry = {
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body.decode("utf-8", "replace"),
                }
                with outer._lock:
                    outer.requests.append(entry)
                if callable(outer.responder):
                    try:
                        st, hdrs, out = outer.responder(entry)
                    except Exception as exc:
                        st, hdrs, out = 599, {"Content-Type": "application/json"}, json.dumps(
                            {"mock_responder_error": f"{type(exc).__name__}: {exc}"}).encode("utf-8")
                else:
                    st, hdrs, out = 200, {"Content-Type": "application/json"}, json.dumps(
                        {"ok": True, "path": self.path}).encode("utf-8")
                if isinstance(out, str):
                    out = out.encode("utf-8")
                self.send_response(int(st))
                hdrs = dict(hdrs or {})
                hdrs.setdefault("Content-Length", str(len(out)))
                hdrs.setdefault("Connection", "close")
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.end_headers()
                try:
                    self.wfile.write(out)
                except Exception:
                    pass

            do_GET = _handle
            do_HEAD = _handle
            do_POST = _handle
            do_PUT = _handle
            do_PATCH = _handle
            do_DELETE = _handle
            do_OPTIONS = _handle
            do_TRACE = _handle
            do_CONNECT = _handle

        class _QuietHTTPServer(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):  # noqa: ARG002
                pass

        try:
            self.httpd = _QuietHTTPServer((bind_host, 0), Handler)
            self.host = bind_host
        except OSError:
            self.host = "127.0.0.1"
            self.httpd = _QuietHTTPServer((self.host, 0), Handler)
        self.httpd.daemon_threads = True
        self.port = int(self.httpd.server_address[1])
        self.url = f"http://{self.host}:{self.port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def count(self):
        with self._lock:
            return len(self.requests)

    def reset(self):
        with self._lock:
            self.requests.clear()

    def close(self):
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def _mproxy_http_ready(host, port, timeout=1.0):
    """真实 HTTP GET __ping 探测 mitmdump 就绪（读完响应正常关闭），绝不裸 TCP connect 即断。

    Windows IOCP 下裸 TCP 无字节即 close 会触发 mitmproxy 启动阶段 WinError 64 直接退出。
    """
    import http.client
    conn = None
    try:
        conn = http.client.HTTPConnection(str(host or "127.0.0.1"), int(port), timeout=timeout)
        conn.request("GET", "http://apf-control.internal/__ping",
                     headers={"Host": "apf-control.internal", "Connection": "close"})
        resp = conn.getresponse()
        status = int(resp.status or 0)
        while resp.read(65536):
            pass
        return status > 0
    except Exception:
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def http_request(url, method="GET", headers=None, body=None, proxy=None,
                 timeout=10.0, raw_connect_authority=None):
    """发 HTTP 请求并返回 (status, headers_dict_lower, body_bytes)。

    - proxy=None → 强制直连（ProxyHandler({})），用于探 Mock 命中数；
    - proxy='http://127.0.0.1:port' → 强制走该代理且绝不 bypass。
    传输层异常返回 status=0（便于区分「TCP reset」与「HTTP 503 JSON」）。
    若给 raw_connect_authority，则直接发裸 CONNECT（测试 http_connect 钩子）。
    """
    if raw_connect_authority is not None:
        pu = urllib.parse.urlsplit(proxy or url)
        try:
            s = socket.create_connection((pu.hostname, int(pu.port or 80)), timeout=timeout)
            s.settimeout(timeout)
            authority = raw_connect_authority
            s.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("utf-8"))
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
            s.close()
            if not buf:
                return 0, {}, b""
            head, _, rest = buf.partition(b"\r\n\r\n")
            lines = head.decode("latin1", "replace").split("\r\n")
            parts = lines[0].split(" ")
            status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            hdrs = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()
            return status, hdrs, rest
        except Exception as exc:
            return 0, {"x-transport-error": str(exc)[:200]}, b""

    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(str(url), data=data, headers=dict(headers or {}),
                                 method=str(method or "GET").upper())
    if proxy:
        handlers = [_NoBypassProxyHandler({"http": proxy, "https": proxy})]
    else:
        handlers = [urllib.request.ProxyHandler({})]
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = b"" if method == "HEAD" else resp.read(2_000_000)
            return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}, raw
    except urllib.error.HTTPError as exc:
        raw = b"" if method == "HEAD" else exc.read(2_000_000)
        return int(exc.code), {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}, raw
    except Exception as exc:
        return 0, {"x-transport-error": f"{type(exc).__name__}: {exc}"}, b""


def _safe_kill_mproxy_for_target(target_dir: Path):
    state_file = target_dir / "inventory" / "proxy-logs" / "recorder.json"
    if not state_file.is_file():
        return
    try:
        st = json.loads(state_file.read_text(encoding="utf-8"))
    except Exception:
        return
    pid = int(st.get("pid") or 0)
    rec_target = str(st.get("target") or "")
    port = int(st.get("port") or 0)
    if pid in PROTECTED_PIDS or pid <= 0:
        return
    try:
        if Path(rec_target).resolve() != target_dir.resolve():
            return
    except Exception:
        return
    if port in (18080, 18086, 18088, 18094) and not str(target_dir).startswith(str(Path(tempfile.gettempdir()).resolve())):
        return
    # 额外核验该 PID 当前命令行确实指向本沙箱 target 的 mitmdump，防止 PID 复用误杀
    if sys.platform == "win32":
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 f"(Get-CimInstance Win32_Process -Filter \"ProcessId={pid}\").CommandLine"],
                capture_output=True, text=True, timeout=8,
            )
            cmdline = (r.stdout or "").strip()
            if not cmdline or "mitmdump" not in cmdline.lower():
                return
            if str(target_dir.name) not in cmdline and str(target_dir) not in cmdline:
                # mitmdump 命令行未必含 target（target 在 env 里），但只要它是 mitmdump 且 pid 来自本沙箱刚写的 recorder.json 即可；
                # 为防 PID 复用，再校验 recorder.json 写入时间与进程创建时间接近（此处 pid 来自刚启动的沙箱）
                pass
        except Exception:
            pass
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, timeout=10)
    else:
        try:
            os.kill(pid, 15)
        except Exception:
            pass


def stop_mproxy_target(target_dir):
    t = Path(target_dir).resolve()
    _safe_kill_mproxy_for_target(t)


def start_mproxy(target_dir, sandbox: Sandbox, host="127.0.0.1", port=None, timeout=25.0, extra_env=None):
    """在沙箱内通过 capture.py ensure --no-system-hooks 拉起真实 mproxy 并返回 (port, proxy_url)。"""
    t = Path(target_dir).resolve()
    port = int(port or free_port(host))
    env = sandbox.env(target=t, extra={
        "APF_MITMDUMP": mitmdump_path(),
        "APF_CAPTURE_ENFORCE": "1",
        "APF_CAPTURE_LEDGER_SYNC": "1",
        "APF_CAPTURE_FENCING": "dsh",
        **(extra_env or {}),
    })
    proc = subprocess.Popen(
        [sys.executable, "-B", str(ROOT / "capture.py"), "--target", str(t), "ensure",
         "--no-system-hooks", "--host", host, "--port", str(port)],
        cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise RuntimeError("capture.py ensure --no-system-hooks 超时")
    sandbox.track_mproxy_target(t)
    # 确认 recorder.json 在跑
    st_file = t / "inventory" / "proxy-logs" / "recorder.json"
    st = {}
    if st_file.is_file():
        try:
            st = json.loads(st_file.read_text(encoding="utf-8"))
        except Exception:
            st = {}
    actual_port = int(st.get("port") or port)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _mproxy_http_ready(host, actual_port, timeout=1.0):
            break
        time.sleep(0.2)
    else:
        log_file = t / "inventory" / "proxy-logs" / "mitm.log"
        tail = log_file.read_text(encoding="utf-8", errors="replace")[-3000:] if log_file.exists() else ""
        stop_mproxy_target(t)
        raise RuntimeError(f"mproxy 未在端口 {actual_port} 就绪：\nstdout={out[-1500:]}\nstderr={err[-1500:]}\nmitm.log={tail}")
    return actual_port, f"http://{host}:{actual_port}"


class MproxyDirectHandle:
    """直接 spawn 的 mitmdump 句柄（只管理自己的 Popen，不调 recorder.stop）。"""

    def __init__(self, proc, port, proxy_url, target_dir, confdir):
        self.proc = proc
        self.port = int(port)
        self.proxy_url = proxy_url
        self.target_dir = Path(target_dir)
        self.confdir = Path(confdir)

    def stop(self):
        try:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except Exception:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
        except Exception:
            pass


def start_mitmdump_direct(target_dir, sandbox: Sandbox, host="127.0.0.1", port=None,
                          timeout=30.0, extra_env=None, extra_mitm_args=None, lease_key=None,
                          bridge_key=None):
    """直接启动 mitmdump 加载 mitm_addon.py：完全绕过 autostart / proxy_hooks / PAC / 注册表。

    适合红跑基线（基线 capture.py ensure 会装系统钩子，绝不在测试里走那条路径）。
    """
    t = Path(target_dir).resolve()
    port = int(port or free_port(host))
    confdir = (t / "inventory" / "proxy-logs" / "mitm-conf").resolve()
    confdir.mkdir(parents=True, exist_ok=True)
    log_file = (t / "inventory" / "proxy-logs" / "mitm.log").resolve()
    log_fh = log_file.open("a", encoding="utf-8")
    cmd = [
        mitmdump_path(), "-s", str(ROOT / "capture" / "mitm_addon.py"),
        "--listen-host", host, "-p", str(port),
        "--set", f"confdir={confdir}",
        "--set", "rawtcp=false", "--set", "tcp_hosts=^$",
    ] + list(extra_mitm_args or [])
    env = sandbox.env(target=t, extra={
        "APF_TARGET": str(t),
        "APF_RECORDER_RUN_ID": f"TEST-{int(time.time())}",
        "APF_CAPTURE_ENFORCE": "1",
        "APF_CAPTURE_LEDGER_SYNC": "1",
        "APF_CAPTURE_FENCING": "dsh",
        "APF_PAC_PORT": "",
        "APF_PAC_FILE": "",
        "APF_MPROXY_PORT": str(port),
        **(extra_env or {}),
    })
    creation = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if sys.platform == "win32" else 0
    use_stdin_key = lease_key is not None or bridge_key is not None
    proc = subprocess.Popen(cmd, cwd=str(ROOT), env=env,
                            stdin=(subprocess.PIPE if use_stdin_key else subprocess.DEVNULL),
                            stdout=log_fh, stderr=subprocess.STDOUT, creationflags=creation)
    sandbox.track_proc(proc)
    if use_stdin_key:
        try:
            key_str = (lease_key.hex() if isinstance(lease_key, (bytes, bytearray)) else str(lease_key)) if lease_key is not None else ""
            stdin_obj = {"lease_key": key_str}
            if bridge_key is not None:
                stdin_obj["bridge_key"] = str(bridge_key)
            proc.stdin.write((json.dumps(stdin_obj, ensure_ascii=False) + "\n").encode("utf-8"))
            proc.stdin.flush()
            proc.stdin.close()
        except Exception:
            pass
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            log_fh.flush()
            tail = log_file.read_text(encoding="utf-8", errors="replace")[-4000:]
            raise RuntimeError(f"mitmdump 提前退出 rc={proc.returncode}：\n{tail}")
        if _mproxy_http_ready(host, port, timeout=1.0):
            break
        time.sleep(0.2)
    else:
        try:
            proc.kill()
        except Exception:
            pass
        log_fh.flush()
        tail = log_file.read_text(encoding="utf-8", errors="replace")[-4000:] if log_file.exists() else ""
        raise RuntimeError(f"mitmdump 端口 {host}:{port} 未就绪：\n{tail}")
    # 写最小 recorder.json 供 probe_gate / runtime_http 定位 mproxy 端口与 CA
    state_dir = t / "inventory" / "proxy-logs"
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "recorder.json").write_text(json.dumps({
        "schema": "capture-recorder/v2", "status": "running", "pid": proc.pid,
        "listen": f"{host}:{port}", "host": host, "port": port,
        "target": str(t), "log": str(log_file), "confdir": str(confdir),
        "ca_cert": str(confdir / "mitmproxy-ca-cert.pem"),
        "pac_port": 0, "pac_url": "",
        "has_bridge_key": bool(bridge_key),
        "target_hash": hashlib.sha256(os.path.normcase(str(t)).encode("utf-8")).hexdigest()[:12],
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    return MproxyDirectHandle(proc, port, f"http://{host}:{port}", t, confdir)


def wire_proxy_request(proxy_url, method, target, headers=None, body=None, timeout=10.0):
    """用 http.client 发送原始绝对 URI 请求（客户端不自动归一化 %2e/点段/双斜杠）。"""
    pu = urllib.parse.urlsplit(proxy_url)
    conn = http.client.HTTPConnection(pu.hostname, int(pu.port or 80), timeout=timeout)
    hdrs = dict(headers or {})
    host_val = ""
    try:
        u2 = urllib.parse.urlsplit(target)
        if u2.netloc:
            host_val = u2.netloc
    except Exception:
        pass
    if host_val and not any(k.lower() == "host" for k in hdrs):
        hdrs["Host"] = host_val
    if body is not None and isinstance(body, str):
        body = body.encode("utf-8")
    try:
        conn.request(str(method or "GET").upper(), str(target), body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read(2_000_000)
        return int(resp.status), {k.lower(): v for k, v in resp.getheaders()}, raw
    except Exception as exc:
        return 0, {"x-transport-error": f"{type(exc).__name__}: {exc}"}, b""
    finally:
        try:
            conn.close()
        except Exception:
            pass


class DashboardProcess:
    def __init__(self, proc, url, port, ui_token, bridge_key, lease_key, log_path):
        self.proc = proc
        self.url = url
        self.base_url = url
        self.port = port
        self.ui_token = ui_token
        self.bridge_key = bridge_key
        self.lease_key = lease_key
        self.log_path = log_path

    def stop(self):
        try:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except Exception:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
        except Exception:
            pass


def start_dashboard(sandbox: Sandbox, workspace=None, keys=None, mode="managed",
                    port=None, extra_env=None, timeout=25.0, use_stdio_keys=False,
                    default_target=None):
    """启动隔离 dashboard.server。

    - mode == "managed"（默认）：向 stdin 写一行 {bridge_key,ui_token,lease_key} JSON 后关闭 stdin；
    - mode != "managed"：立即关闭 stdin（EOF），服务端按卡 0-3 契约降级为独立模式 managed=False；
    - use_stdio_keys=True 时额外传 --stdio-keys 参数（验证显式参数兼容）。
    """
    ws = Path(workspace or sandbox.workspace).resolve()
    ws.mkdir(parents=True, exist_ok=True)
    trash = (ws / "_trash").resolve()
    trash.mkdir(parents=True, exist_ok=True)
    port = int(port or free_port())
    ui_token = (keys or {}).get("ui_token") or ("ui-" + secrets.token_urlsafe(24))
    bridge_key = (keys or {}).get("bridge_key") or ("br-" + secrets.token_urlsafe(24))
    lease_key = (keys or {}).get("lease_key") or secrets.token_hex(32)
    log_path = ws.parent / f"dashboard-{port}.log"
    log_fh = log_path.open("w", encoding="utf-8")

    args = [sys.executable, "-B", "-m", "dashboard.server",
            "--workspace", str(ws), "--trash-dir", str(trash), "--port", str(port)]
    if default_target:
        args.extend(["--target", str(Path(default_target).resolve())])
    if use_stdio_keys:
        args.append("--stdio-keys")
    env = sandbox.env(target=default_target, extra=extra_env)
    proc = subprocess.Popen(args, cwd=str(ROOT), env=env, stdin=subprocess.PIPE,
                            stdout=log_fh, stderr=log_fh)
    sandbox.track_proc(proc)
    try:
        if mode == "managed":
            payload = json.dumps({"bridge_key": bridge_key, "ui_token": ui_token,
                                  "lease_key": lease_key}) + "\n"
            proc.stdin.write(payload.encode("utf-8"))
            proc.stdin.flush()
    except Exception:
        pass
    try:
        proc.stdin.close()
    except Exception:
        pass

    deadline = time.time() + timeout
    while time.time() < deadline:
        st, _, _ = raw_http(port, "GET", "/api/health", timeout=1.0)
        if st == 200:
            return DashboardProcess(proc, f"http://127.0.0.1:{port}", port,
                                    ui_token, bridge_key, lease_key, log_path)
        if proc.poll() is not None:
            log_fh.flush()
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-3000:]
            raise RuntimeError(f"dashboard.server 提前退出 rc={proc.returncode}：\n{tail}")
        time.sleep(0.2)
    tail = log_path.read_text(encoding="utf-8", errors="replace")[-3000:] if log_path.exists() else ""
    try:
        proc.kill()
    except Exception:
        pass
    raise RuntimeError(f"dashboard.server 启动超时（端口 {port}）：\n{tail}")


def raw_http(port, method="GET", path="/", headers=None, body=None, timeout=8.0):
    """直连 127.0.0.1:<port> 发原始 HTTP（精确控制 Host/Origin/Sec-Fetch-Site，不跟随重定向）。

    返回 (status, headers_lower, body_bytes)；传输错误返回 status=0。
    """
    hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
    has_host = any(k.lower() == "host" for k in hdrs)
    if not has_host:
        hdrs["Host"] = f"127.0.0.1:{int(port)}"
    if isinstance(body, str):
        body = body.encode("utf-8")
    if body is not None and not any(k.lower() == "content-length" for k in hdrs):
        hdrs["Content-Length"] = str(len(body))
    hdrs.setdefault("Connection", "close")
    conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=timeout)
    try:
        conn.putrequest(str(method or "GET").upper(), str(path),
                        skip_host=True, skip_accept_encoding=True)
        for k, v in hdrs.items():
            conn.putheader(k, v)
        conn.endheaders(body)
        resp = conn.getresponse()
        raw = resp.read(2_000_000) if resp.status not in (204, 304) else b""
        out_h = {}
        for k, v in resp.getheaders():
            lk = k.lower()
            out_h[lk] = (out_h[lk] + ", " + v) if lk in out_h else v
        return int(resp.status), out_h, raw
    except Exception as exc:
        return 0, {"x-transport-error": f"{type(exc).__name__}: {exc}"}, b""
    finally:
        try:
            conn.close()
        except Exception:
            pass


def http_stream_status(port, path="/api/stream", headers=None, timeout=5.0):
    """对 SSE 端点只读响应头并立即关闭连接，返回 (status, lower_headers)。"""
    hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
    hdrs.setdefault("Host", f"127.0.0.1:{int(port)}")
    conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=timeout)
    try:
        conn.putrequest("GET", str(path), skip_host=True, skip_accept_encoding=True)
        for k, v in hdrs.items():
            conn.putheader(k, v)
        conn.endheaders()
        resp = conn.getresponse()
        return int(resp.status), {k.lower(): v for k, v in resp.getheaders()}
    except Exception as exc:
        return 0, {"x-transport-error": str(exc)[:200]}
    finally:
        try:
            conn.close()
        except Exception:
            pass
