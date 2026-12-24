# -*- coding: utf-8 -*-
"""capture.recorder —— 宿主工具流量采集（mproxy / HAR）。

产物（都在 target/inventory/proxy-logs/）：
- flows.jsonl            每次 HTTP 交互一行（flow_id + 轻量索引 + blob 引用）
- blobs/                 脱敏后的请求/响应正文（sha256 去重）
- url_index.jsonl        成功流量（2xx/3xx）聚合索引
- failed_index.jsonl     失败流量（4xx/5xx/无响应）聚合索引
- params/{URLID}.json    参数详情（脱敏样例）
- requests/{URLID}.log   请求摘要（脱敏头 + 200B 预览）

安全红线：不落 cookie / authorization / token 原文；二进制正文不落盘。
mproxy 只拦截 scope 内主机（allow_hosts），范围外流量走 TCP 隧道放行；
录制流量只是观察面，不是正式 finding 证据。
"""
import base64
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse, urlunparse

from . import param_extract, store

RECORDER = "inventory/proxy-logs/recorder.json"
LOG = "inventory/proxy-logs/mitm.log"
ADDON = Path(__file__).with_name("mitm_addon.py")
URL_INDEX = store.URL_INDEX_REL
FAILED_INDEX = store.FAILED_INDEX_REL
FLOWS = store.FLOWS_REL
PARAMS_DIR = store.PARAMS_REL
REQUESTS_DIR = store.REQUESTS_REL
DEFAULT_PORT = 18080
ALLOWED_CATEGORIES = ("page", "api", "js", "resource", "other", "unknown")


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def _target_dir(target):
    root = Path(target).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(str(tmp), str(path))


def _read_jsonl(path):
    return store.read_jsonl(path)


append_jsonl = store.append_jsonl


def url_id(method, url):
    """URL 稳定 ID：sha1(method|url_without_query)[:12]，不暴露主机细节。"""
    parsed = urlparse(str(url))
    base = urlunparse(parsed._replace(query="", fragment=""))
    raw = "%s|%s" % (str(method or "GET").upper(), base)
    return "URL-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def category(url, content_type=""):
    ctype = str(content_type or "").lower()
    path = urlparse(str(url)).path.lower()
    if "html" in ctype or path.endswith((".html", ".htm", ".php", ".jsp", ".asp", ".aspx")):
        return "page"
    if "json" in ctype or "/api/" in path or path.endswith(("/graphql", "/rest")):
        return "api"
    if path.endswith(".js"):
        return "js"
    if re.search(r"\.(png|jpg|jpeg|gif|svg|ico|css|woff2?|ttf)$", path):
        return "resource"
    return "other"


def _mitmdump():
    env_exe = str(os.environ.get("APF_MITMDUMP") or "").strip()
    if env_exe and Path(env_exe).exists():
        return env_exe
    # 便携运行时可能是 venv：python 在 Scripts/ 或 bin/，mitmdump 位于同目录或
    # sys.prefix 的 Scripts/bin 下；同时保留旧布局（与解释器同目录）。
    exe_dir = Path(sys.executable).parent
    dirs = [exe_dir, exe_dir / "Scripts", exe_dir / "bin", exe_dir.parent / "Scripts", exe_dir.parent / "bin"]
    for d in dirs:
        for name in ("mitmdump.exe", "mitmdump"):
            p = d / name
            if p.exists():
                return str(p)
    return shutil.which("mitmdump") or ""


def _state_path(target):
    return _target_dir(target) / RECORDER


def _pid_alive(pid):
    if not pid:
        return False
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if sys.platform == "win32":
        try:
            import ctypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return False
            try:
                code = ctypes.c_ulong()
                ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
                return bool(ok and code.value == STILL_ACTIVE)
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _tail(path, limit=1200):
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""
    return text[-limit:]


def scope_hosts(target):
    """从 target.json / scope.json 提取精确 host（去端口、小写）。"""
    root = _target_dir(target)
    hosts = []
    for name in ("target.json", "scope.json"):
        data = _read_json(root / name, {}) or {}
        for item in (data.get("hosts") or []):
            if isinstance(item, dict):
                item = item.get("host") or item.get("endpoint") or ""
            raw = str(item or "").strip().lower()
            if not raw:
                continue
            raw = raw.split("://")[-1].split("/")[0]
            if raw.startswith("[") and "]" in raw:
                raw = raw.split("]")[0].lstrip("[")
            elif ":" in raw and raw.count(":") == 1:
                raw = raw.split(":")[0]
            if raw and raw not in hosts:
                hosts.append(raw)
    return hosts


def allow_hosts_regex(hosts):
    parts = []
    for h in hosts or []:
        h = str(h or "").strip().lower()
        if not h:
            continue
        if h == "*":
            return ""
        rx = re.escape(h).replace(r"\*", "[^:]+")
        parts.append(rx)
    if not parts:
        return ""
    return "^(?:%s)(?::\\d+)?$" % "|".join(parts)


def _port_free(host, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            return s.connect_ex((host, int(port))) != 0
    except Exception:
        return False


def _wait_port(host, port, timeout=6.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, int(port)), timeout=0.3):
                return True
        except Exception:
            time.sleep(0.15)
    return False


def _index_state_for_addon(root):
    """加载既有 url_index/failed_index 的聚合状态（兼容旧缓存）。"""
    rows = []
    for rel in (URL_INDEX, FAILED_INDEX):
        rows.extend(store.read_jsonl(Path(root) / rel))
    state = {}
    for row in rows:
        url = str(row.get("url") or "")
        methods = row.get("methods") or [row.get("method") or "GET"]
        if isinstance(methods, str):
            methods = [methods]
        method = str(methods[0] or "GET").upper()
        uid = str(row.get("id") or "")
        if not uid:
            uid = url_id(method, url)
        entry = state.setdefault(uid, {
            "request_count": 0, "status_codes": [],
            "first_seen": row.get("first_seen") or row.get("seen_at") or "",
            "last_seen": row.get("last_seen") or row.get("seen_at") or "",
        })
        entry["request_count"] = max(entry["request_count"], int(row.get("request_count") or 1))
        for code in row.get("status_codes") or ([row.get("status")] if row.get("status") is not None else []):
            try:
                entry["status_codes"].append(int(code))
            except (TypeError, ValueError):
                pass
    return state


def start(target, host="127.0.0.1", port=DEFAULT_PORT, extra_args=None, allow_hosts=None):
    root = _target_dir(target)
    (root / "inventory" / "proxy-logs").mkdir(parents=True, exist_ok=True)
    current = status(target)
    if current.get("running"):
        raise RuntimeError("capture recorder 已在运行: pid=%s" % current.get("pid"))
    mitm = _mitmdump()
    if not mitm:
        raise RuntimeError("找不到 mitmdump；先安装 mitmproxy，或改用 HAR 导入")
    hosts = scope_hosts(target) if allow_hosts is None else list(allow_hosts)
    allow_re = allow_hosts_regex(hosts) if allow_hosts is None else allow_hosts_regex(allow_hosts)
    confdir = root / "inventory" / "proxy-logs" / "mitm-conf"
    confdir.mkdir(parents=True, exist_ok=True)
    log = root / LOG
    cmd = [mitm, "-s", str(ADDON), "--listen-host", str(host), "-p", str(int(port)),
           "--set", "confdir=%s" % confdir]
    if allow_re:
        cmd.extend(["--set", "allow_hosts=%s" % allow_re])
    cmd.extend([str(x) for x in (extra_args or [])])
    pac_port = 0
    for cand in range(int(port) + 1, int(port) + 8):
        if _port_free(host, cand):
            pac_port = cand
            break
    try:
        from . import proxy_hooks as _ph
        pac_file = str(_ph.PAC_PATH)
    except Exception:
        pac_file = ""
    env = dict(os.environ)
    env["APF_TARGET"] = str(root)
    env["APF_RECORDER_RUN_ID"] = time.strftime("RUN-%Y%m%d-%H%M%S")
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    # v8.4.0 P2-3：旁路代理硬闸默认开启；显式 APF_CAPTURE_ENFORCE=0 仅供调试。
    env.setdefault("APF_CAPTURE_ENFORCE", "1")
    env.setdefault("APF_CAPTURE_LEDGER_SYNC", "1")
    if pac_port:
        env["APF_PAC_PORT"] = str(pac_port)
    if pac_file:
        env["APF_PAC_FILE"] = pac_file
    exact_hosts = [h for h in hosts if "*" not in h]
    if exact_hosts:
        env["APF_CAPTURE_HOSTS"] = ",".join(exact_hosts)
    else:
        env.pop("APF_CAPTURE_HOSTS", None)
    fh = log.open("a", encoding="utf-8")
    creation = 0
    if sys.platform == "win32":
        creation = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen(cmd, cwd=str(Path(__file__).resolve().parents[1]),
                            stdout=fh, stderr=subprocess.STDOUT, env=env,
                            creationflags=creation)
    if not _wait_port(host, port, timeout=7.0) or proc.poll() is not None:
        rc = proc.poll()
        if rc is None:
            try:
                proc.terminate()
            except Exception:
                pass
        fh.close()
        raise RuntimeError("mitmdump 启动失败 rc=%s：%s" % (rc, _tail(log)))
    state = {
        "schema": "capture-recorder/v2", "status": "running", "pid": proc.pid,
        "listen": "%s:%s" % (host, port), "host": str(host), "port": int(port),
        "target": str(root), "addon": str(ADDON), "log": str(log),
        "confdir": str(confdir), "run_id": env["APF_RECORDER_RUN_ID"],
        "started_at": now_iso(), "cmd": cmd, "hosts": hosts,
        "allow_hosts": allow_re,
        "pac_port": pac_port, "pac_file": pac_file,
        "pac_url": ("http://%s:%d/proxy.pac" % (host, pac_port)) if pac_port else "",
        "ca_cert": str(confdir / "mitmproxy-ca-cert.pem"),
        "ca_cer": str(confdir / "mitmproxy-ca-cert.cer"),
        "note": "录制流量只作侦察输入，不是正式 finding 证据；正式证据用 record-exchange/verify",
    }
    _write_json(_state_path(target), state)
    return state


def _stop_process(pid):
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True,
                       text=True, encoding="utf-8", errors="replace", timeout=10)
    else:
        try:
            os.kill(int(pid), 15)
        except OSError:
            pass
    deadline = time.time() + 5
    while time.time() < deadline and _pid_alive(pid):
        time.sleep(0.15)


def stop(target):
    root = _target_dir(target)
    state = _read_json(_state_path(target), {}) or {}
    pid = state.get("pid")
    if not pid:
        _deactivate_hooks(root)
        return {"schema": "capture-recorder-stop/v1", "ok": True, "already_stopped": True}
    # 只终止状态仍为 running 且确实存活的录制器；避免已停止的旧状态在 PID 被系统复用后误杀无关进程。
    was_running = state.get("status") == "running" and _pid_alive(pid)
    if was_running:
        _stop_process(pid)
    state["status"] = "stopped"
    state["stopped_at"] = now_iso()
    _write_json(_state_path(target), state)
    _deactivate_hooks(root)
    return {"schema": "capture-recorder-stop/v1", "ok": True, "pid": pid,
            "running": _pid_alive(pid), "state": state}


def _deactivate_hooks(root):
    try:
        from . import proxy_hooks
        proxy_hooks.on_recorder_stopped(Path(root))
    except Exception:
        pass


def _unique_urls(rows):
    out = []
    for row in rows:
        url = row.get("url")
        if url and url not in out:
            out.append(url)
    return out


def status(target):
    root = _target_dir(target)
    state = _read_json(_state_path(target), {}) or {}
    flows = _read_jsonl(root / FLOWS)
    failed = _read_jsonl(root / FAILED_INDEX)
    params = sorted((root / PARAMS_DIR).glob("*.json")) if (root / PARAMS_DIR).exists() else []
    running = bool(state.get("pid")) and _pid_alive(state["pid"]) and state.get("status") == "running"
    blobs_dir = root / store.BLOBS_REL
    blob_count = sum(1 for _ in blobs_dir.rglob("*.txt")) if blobs_dir.exists() else 0
    return {"schema": "capture-recorder-status/v2", "running": running,
            "pid": state.get("pid") if running else state.get("pid"),
            "listen": state.get("listen"), "hosts": state.get("hosts") or scope_hosts(target),
            "flows": len(flows), "unique_urls": len(_unique_urls(flows)),
            "failed_urls": len(_unique_urls(failed)), "params_files": len(params),
            "blobs": blob_count, "ca_cert": state.get("ca_cert"), "log": state.get("log"),
            "last_flow": flows[-1] if flows else None, "state": state,
            "note": "录制流量只作侦察输入，不是正式 finding 证据"}


def _headers_summary(headers):
    safe = store.sanitize_headers(headers)
    parts = []
    for key, value in safe.items():
        v = str(value).replace("\r", " ").replace("\n", " ")
        parts.append("%s=%s" % (key.lower(), v[:300]))
    return "; ".join(sorted(parts))


def _har_body(req):
    post = req.get("postData") or {}
    text = post.get("text") or ""
    if not text and post.get("encoding") == "base64":
        try:
            return base64.b64decode(text)
        except Exception:
            return b""
    return str(text).encode("utf-8", "replace")


def _har_resp_body(resp):
    content = resp.get("content") or {}
    text = content.get("text") or ""
    if not text:
        return b""
    if content.get("encoding") == "base64":
        try:
            return base64.b64decode(text)
        except Exception:
            return b""
    return str(text).encode("utf-8", "replace")


def _har_rows(har):
    entries = ((har or {}).get("log") or {}).get("entries") or []
    rows = []
    for entry in entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url") or "")
        if not url.startswith(("http://", "https://")):
            continue
        method = str(req.get("method") or "GET").upper()
        headers = store.sanitize_headers(req.get("headers"))
        resp_headers = store.sanitize_headers(resp.get("headers"))
        ctype = str(((resp.get("content") or {}).get("mimeType")) or
                    _header_get(headers, "content-type", ""))
        req_body = _har_body(req)
        resp_body = _har_resp_body(resp)
        try:
            status_code = int(resp.get("status") or 0)
        except (TypeError, ValueError):
            status_code = 0
        params = param_extract.extract(method, url, headers, req_body)
        rows.append({
            "url": url, "method": method, "status": status_code,
            "content_type": ctype, "category": category(url, ctype),
            "headers": headers, "req_body": req_body,
            "response_headers": resp_headers, "resp_body": resp_body,
            "params": params, "param_names": param_extract.names(params),
            "request_size": len(req_body),
            "response_size": len(resp_body),
            "seen_at": now_iso(), "id": url_id(method, url),
        })
    return rows


def _header_get(headers, name, default=""):
    for k, v in (headers or {}).items():
        if str(k).lower() == name:
            return v
    return default


def _index_counts(root):
    counts = {}
    for rel in (URL_INDEX, FAILED_INDEX):
        for row in _read_jsonl(root / rel):
            uid = str(row.get("id") or "")
            if not uid:
                methods = row.get("methods") or [row.get("method") or "GET"]
                uid = url_id(methods[0] if methods else "GET", row.get("url") or "")
            counts[uid] = max(counts.get(uid, 0), int(row.get("request_count") or 1))
    return counts


def _write_request(target, row):
    path = _target_dir(target) / REQUESTS_DIR / ("%s.log" % row["id"])
    path.parent.mkdir(parents=True, exist_ok=True)
    line = "%s\t%s\t%s\t%s\treq[%s]\tresp[%s]\t%s\n" % (
        row["seen_at"], row["method"], row["url"], row["status"],
        _headers_summary(row.get("request_headers")), _headers_summary(row.get("response_headers")),
        row.get("response_preview") or "")
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())


def ingest_har(target, har_path):
    root = _target_dir(target)
    har = _read_json(har_path, None)
    if not isinstance(har, dict):
        raise RuntimeError("HAR 读取失败或不是 JSON 对象: %s" % har_path)
    rows = _har_rows(har)
    if not rows:
        raise RuntimeError("HAR 无 http(s) 请求: %s" % har_path)
    (root / "inventory" / "proxy-logs").mkdir(parents=True, exist_ok=True)
    counts = _index_counts(root)
    for idx, row in enumerate(rows, 1):
        uid = row["id"]
        counts[uid] = counts.get(uid, 0) + 1
        meta = {
            "flow_id": store.new_flow_id("HAR", idx), "uid": uid, "run_id": "HAR",
            "source": "har", "url": row["url"], "method": row["method"],
            "status": row["status"], "status_codes": [row["status"]],
            "category": row["category"], "params": row["param_names"],
            "request_count": counts[uid], "first_seen": row["seen_at"],
            "last_seen": row["seen_at"], "seen_at": row["seen_at"],
            "request_headers": row["headers"], "response_headers": row["response_headers"],
            "error": "",
        }
        flow = store.record_exchange(root, meta, req_body=row["req_body"],
                                     resp_body=row["resp_body"], content_type=row["content_type"])
        success = 200 <= int(row["status"]) < 400
        append_jsonl(root / (URL_INDEX if success else FAILED_INDEX), flow)
        if row["params"]:
            param_extract.merge_file(root / PARAMS_DIR / ("%s.json" % uid), row["params"])
        _write_request(target, flow)
    st = status(target)
    return {"schema": "capture-ingest/v1", "source": "har", "rows": len(rows),
            "flows": st["flows"], "failed_urls": st["failed_urls"],
            "params_files": st["params_files"], "blobs": st.get("blobs", 0),
            "note": "录制流量只作侦察输入；再跑 recon.py ingest 入图"}


def read_flows(target):
    """读取 proxy-logs/flows.jsonl（不存在时回退 url_index + failed_index）。"""
    root = _target_dir(target)
    rows = _read_jsonl(root / FLOWS)
    if not rows:
        rows = _read_jsonl(root / URL_INDEX) + _read_jsonl(root / FAILED_INDEX)
    return rows


def read_params(target, flow_id):
    root = _target_dir(target)
    data = _read_json(root / PARAMS_DIR / ("%s.json" % flow_id), {}) or {}
    rows = data.get("params") if isinstance(data, dict) else data
    return [r for r in rows or [] if isinstance(r, dict)]


def main():
    import argparse
    ap = argparse.ArgumentParser(description="capture recorder（mproxy/HAR）")
    ap.add_argument("--target", required=True)
    ap.add_argument("cmd", choices=["start", "stop", "status", "ingest"])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--har", default="")
    args = ap.parse_args()
    if args.cmd == "start":
        out = start(args.target, host=args.host, port=args.port)
    elif args.cmd == "stop":
        out = stop(args.target)
    elif args.cmd == "ingest":
        if not args.har:
            raise SystemExit("ingest 需要 --har <file.har>")
        out = ingest_har(args.target, args.har)
    else:
        out = status(args.target)
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()