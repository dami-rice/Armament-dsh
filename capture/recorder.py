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
import contextlib
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
import urllib.error
import urllib.request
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
    """并发安全的原子 JSON 写：每次写独立随机临时文件 + 带重试的 os.replace，不留固定 .tmp。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name("%s.tmp.%d.%d.%d" % (path.name, os.getpid(), threading.get_ident(), time.time_ns()))
    data = json.dumps(obj, ensure_ascii=False, indent=2)
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
        last_exc = None
        for _ in range(25):
            try:
                os.replace(str(tmp), str(path))
                return
            except OSError as exc:
                last_exc = exc
                time.sleep(0.005)
        if last_exc is not None:
            raise last_exc
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def target_hash_for(target_dir) -> str:
    """项目 mproxy 唯一身份哈希：规范化绝对路径（Windows 小写+反斜杠）的 sha256 前 12 位。"""
    norm = os.path.normcase(os.path.abspath(str(target_dir)))
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:12]


def _verify_ping(port, target_dir, timeout=1.5):
    """直连本机 mproxy 的 __ping（不经 HTTP_PROXY 环境变量），校验 magic 与 target_hash。"""
    try:
        p = int(port or 0)
        if p <= 0:
            return False
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", p, timeout=timeout)
        try:
            conn.request("GET", "http://apf-control.internal/__ping", headers={"Host": "apf-control.internal"})
            resp = conn.getresponse()
            status = int(resp.status or 0)
            raw = resp.read(65536)
        finally:
            conn.close()
        if status != 200:
            return False
        js = json.loads(raw.decode("utf-8", "replace"))
        return bool(isinstance(js, dict) and js.get("apf_mproxy") is True
                    and str(js.get("target_hash") or "") == target_hash_for(target_dir))
    except Exception:
        return False


@contextlib.contextmanager
def recorder_start_lock(target, timeout=30.0):
    """跨进程 mproxy 启动互斥锁（.recorder-start.lock），Windows msvcrt / POSIX fcntl 实现。"""
    root = _target_dir(target)
    lock_dir = root / "inventory" / "proxy-logs"
    lock_dir.mkdir(parents=True, exist_ok=True)
    lock_path = lock_dir / ".recorder-start.lock"
    fh = open(lock_path, "a+b")
    deadline = time.time() + float(timeout or 30.0)
    locked = False
    try:
        if fh.seek(0, os.SEEK_END) == 0:
            fh.write(b"\0")
            fh.flush()
        fh.seek(0)
        while True:
            try:
                if sys.platform == "win32":
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError:
                if time.time() >= deadline:
                    raise TimeoutError("获取 mproxy 启动锁超时: %s" % str(lock_path))
                time.sleep(0.05)
        yield str(lock_path)
    finally:
        try:
            if locked:
                try:
                    if sys.platform == "win32":
                        import msvcrt
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            fh.close()


_start_lock = recorder_start_lock
_recorder_start_lock = recorder_start_lock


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
    """等待代理 HTTP 服务就绪：发真实 GET /__ping 并读完响应再关闭连接。

    禁止裸 TCP connect 后立即 close：Windows IOCP AcceptEx 下这种连接后无字节即断
    会在 mitmproxy 启动窗口触发 WinError 64（指定的网络名不再可用）导致进程直接退出。
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            import http.client
            conn = http.client.HTTPConnection(str(host or "127.0.0.1"), int(port), timeout=1.0)
            try:
                conn.request("GET", "http://apf-control.internal/__ping",
                             headers={"Host": "apf-control.internal", "Connection": "close"})
                resp = conn.getresponse()
                status = int(resp.status or 0)
                while resp.read(65536):
                    pass
                if status > 0:
                    return True
            finally:
                conn.close()
        except Exception:
            pass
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


def prepare_addon_snapshot(target):
    """为本次 mproxy 启动生成独立、运行期不改写的 addon 快照目录，返回快照 mitm_addon.py 路径。

    背景：mitmproxy 12 对 -s 脚本默认开启 watcher（每秒比对 mtime 自动重载单文件，但不重载
    sys.modules 中已 import 的 capture.guard / recorder 子模块）。若 -s 直接指向可变工作树，
    开发编辑会触发“新 addon + 旧子模块”混血自锁。快照目录每次启动唯一且运行期不再改动，
    工作树后续编辑不会改变其 mtime；快照内包含同源 capture/*.py 与顶层 lease_auth.py/graph.py。
    """
    root = _target_dir(target)
    snap_base = root / "inventory" / "proxy-logs" / "mitm-addon-snapshot"
    run_tag = time.strftime("%Y%m%d-%H%M%S") + "-" + hashlib.sha256(
        ("%s-%s-%s" % (os.getpid(), time.time_ns(), str(root))).encode("utf-8")
    ).hexdigest()[:10]
    snap_root = snap_base / run_tag
    snap_cap = snap_root / "capture"
    cap_dir = Path(__file__).resolve().parent
    # 仅快照 capture/ 包目录；根级 .py 与包目录（oracles、recon、core 等）由 PYTHONPATH 次项源仓库根按原生包优先规则解析，
    # 避免把 oracles.py 单独拷到快照根后遮蔽源仓库根的 oracles/ 包造成循环导入。
    shutil.copytree(cap_dir, snap_cap,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "test_*", "test_*.py"))
    return snap_cap / "mitm_addon.py"


def cleanup_inactive_addon_snapshots(target, keep=None, min_age_seconds=3600, dry_run=False):
    """清理 <target>/inventory/proxy-logs/mitm-addon-snapshot/ 下不被当前引用且已过保留期的旧快照目录。

    安全与兼容契约：
    - 只处理 mitm-addon-snapshot 目录的直接子目录（跳过普通文件、符号链接、Windows junction）；
    - 始终保护 recorder.json 里 "addon" 指向的快照目录（祖先包含匹配）与 keep 显式传入的路径；
    - min_age_seconds 默认 3600（1 小时），避免误删刚创建/仍在启动中的并发快照；
    - dry_run=True 只把待删目录列入 removed 而不实际删除；
    - 任何单个目录清理失败只记入 failed（result["ok"]=False），绝不向外抛异常影响已启动的 mproxy。
    """
    import stat as _stat

    root = Path(_target_dir(target)).resolve()
    base = root / "inventory" / "proxy-logs" / "mitm-addon-snapshot"
    result = {
        "ok": True,
        "base": str(base),
        "removed": [],
        "failed": [],
        "kept_active": [],
        "kept_explicit": [],
        "kept_recent": [],
        "kept_skipped": [],
        "dry_run": bool(dry_run),
    }

    def _is_within(child_path, parent_path):
        if not child_path or not parent_path:
            return False
        try:
            return os.path.commonpath([str(child_path), str(parent_path)]) == str(parent_path)
        except ValueError:
            return False

    try:
        if not base.exists() and not base.is_symlink():
            return result
        base_res = base.resolve()
        if base.is_symlink() or os.path.isjunction(str(base)) or not _is_within(base_res, root):
            result["kept_skipped"].append({"path": str(base), "reason": "unsafe_snapshot_base"})
            result["ok"] = False
            return result
        if not base_res.is_dir():
            return result
    except OSError as exc:
        result["failed"].append({"path": str(base), "error": str(exc)})
        result["ok"] = False
        return result

    protected_active = []
    try:
        st_disk = _read_json(_state_path(target), default={}) or {}
        addon_val = str((st_disk.get("addon") if isinstance(st_disk, dict) else "") or "").strip()
        if addon_val:
            addon_p = Path(addon_val)
            addon_res = (root / addon_p).resolve() if not addon_p.is_absolute() else addon_p.resolve()
            protected_active.append(addon_res)
    except Exception:
        pass

    protected_explicit = []
    keep_items = []
    if isinstance(keep, (str, os.PathLike)):
        keep_items = [keep]
    elif keep:
        try:
            keep_items = list(keep)
        except TypeError:
            keep_items = [keep]
    for item in keep_items:
        try:
            s = str(item or "").strip()
            if not s:
                continue
            p = Path(s)
            protected_explicit.append((root / p).resolve() if not p.is_absolute() else p.resolve())
        except Exception:
            continue

    try:
        entries = sorted(base_res.iterdir(), key=lambda x: x.name)
    except OSError as exc:
        result["failed"].append({"path": str(base_res), "error": str(exc)})
        result["ok"] = False
        return result

    def _rm_error_handler(func, p, _exc_info):
        try:
            os.chmod(p, 0o700)
        except OSError:
            pass
        func(p)

    now_t = time.time()
    for entry in entries:
        try:
            st = entry.stat(follow_symlinks=False)
            if entry.is_symlink() or os.path.isjunction(str(entry)) or not _stat.S_ISDIR(st.st_mode):
                result["kept_skipped"].append({"path": str(entry), "reason": "not_plain_dir_or_link"})
                continue
            cand_res = entry.resolve()
            if cand_res.parent != base_res:
                result["kept_skipped"].append({"path": str(entry), "reason": "outside_snapshot_base"})
                continue
            if any(_is_within(ap, cand_res) for ap in protected_active):
                result["kept_active"].append(str(cand_res))
                continue
            if any(_is_within(kp, cand_res) for kp in protected_explicit):
                result["kept_explicit"].append(str(cand_res))
                continue
            age = now_t - float(st.st_mtime)
            if min_age_seconds is not None and age < float(min_age_seconds):
                result["kept_recent"].append(str(cand_res))
                continue
            if not dry_run:
                shutil.rmtree(str(entry), onerror=_rm_error_handler)
            result["removed"].append(str(cand_res))
        except Exception as exc:
            result["failed"].append({"path": str(entry), "error": str(exc)})
    result["ok"] = len(result["failed"]) == 0
    return result


def start(target, host="127.0.0.1", port=DEFAULT_PORT, extra_args=None, allow_hosts=None,
          system_pac=False, bridge_key=""):
    with recorder_start_lock(target, timeout=30.0):
        state = _start_impl(target, host=host, port=port, extra_args=extra_args,
                            allow_hosts=allow_hosts, system_pac=system_pac, bridge_key=bridge_key)
    # 锁外尽力清理非活跃旧快照：保护 recorder.json 当前 addon 引用与本启动快照，任何异常都不影响 mproxy。
    try:
        cleanup_inactive_addon_snapshots(target, keep=[state.get("addon")])
    except Exception:
        pass
    return state


def _ascii_ca_mirror(ca_cert) -> str:
    """Windows 用户名含非 ASCII 时，Git Bash 自带 curl 的 OpenSSL 读 CA 路径会失败（curl 77）。

    把同一份 PEM 证书镜像到纯 ASCII 公共路径并返回该路径；非 Windows、路径已是 ASCII
    或镜像失败时回退原路径。
    """
    ca = str(ca_cert or "")
    if not ca:
        return ""
    if sys.platform != "win32" or all(ord(ch) < 128 for ch in ca):
        return ca
    try:
        src = Path(ca)
        if not src.is_file():
            return ca
        data = src.read_bytes()
        tag = hashlib.sha256(str(src.resolve()).encode("utf-8")).hexdigest()[:16]
        for key in ("PROGRAMDATA", "PUBLIC"):
            base = os.environ.get(key) or ""
            if not base or any(ord(ch) >= 128 for ch in base):
                continue
            try:
                d = Path(base) / "Armament" / "ca"
                d.mkdir(parents=True, exist_ok=True)
                dest = d / ("mitm-ca-%s.pem" % tag)
                if not dest.is_file() or dest.read_bytes() != data:
                    tmp = dest.with_name(dest.name + ".tmp-%d" % os.getpid())
                    tmp.write_bytes(data)
                    os.replace(tmp, dest)
                return str(dest)
            except Exception:
                continue
    except Exception:
        pass
    return ca


def _start_impl(target, host="127.0.0.1", port=DEFAULT_PORT, extra_args=None, allow_hosts=None,
                system_pac=False, bridge_key=""):
    root = _target_dir(target)
    (root / "inventory" / "proxy-logs").mkdir(parents=True, exist_ok=True)
    current = status(target)
    if current.get("running"):
        raise RuntimeError("capture recorder 已在运行: pid=%s" % current.get("pid"))
    mitm = _mitmdump()
    if not mitm:
        raise RuntimeError("找不到 mitmdump；先安装 mitmproxy，或改用 HAR 导入")
    hosts = scope_hosts(target) if allow_hosts is None else list(allow_hosts)
    # 不再给 mitmdump 传 allow_hosts：那会让 mitmproxy 对越界请求静默放行直连（绕过 addon），
    # 改为所有流量进入 addon，由 guard/scope 检查并对越界请求返回 403（0 上游命中）。
    confdir = root / "inventory" / "proxy-logs" / "mitm-conf"
    confdir.mkdir(parents=True, exist_ok=True)
    snapshot_addon = prepare_addon_snapshot(root)
    log = root / LOG
    # tcp_hosts 必须是「永不匹配」的正则 ^$：空字符串会被 mitmproxy 解析成 ['']，
    # 而空正则匹配所有主机，导致全部 HTTPS 走原始 TCP 透传、addon 记账完全失效。
    cmd = [mitm, "-s", str(snapshot_addon), "--listen-host", str(host), "-p", str(int(port)),
           "--set", "confdir=%s" % confdir,
           "--set", "rawtcp=false", "--set", "tcp_hosts=^$"]
    _skip_next = False
    for x in (extra_args or []):
        sx = str(x)
        if _skip_next:
            _skip_next = False
            continue
        if sx == "--set":
            _skip_next = True
            continue
        if "allow_hosts" in sx or "tcp_hosts" in sx or sx == "--rawtcp" or sx.startswith("--rawtcp="):
            continue
        cmd.append(sx)
    # 系统 PAC 服务默认关闭（pac_port=0、env 置空）；仅显式 system_pac=True 才分配 PAC 端口。
    pac_port = 0
    pac_file = ""
    if system_pac:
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
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("PYTHONPYCACHEPREFIX", None)
    snap_root_str = str(snapshot_addon.resolve().parents[1])
    repo_root_str = str(Path(__file__).resolve().parents[1])
    env["PYTHONPATH"] = snap_root_str + os.pathsep + repo_root_str
    # v8.4.0 P2-3：旁路代理硬闸默认开启；显式 APF_CAPTURE_ENFORCE=0 仅供调试。
    env.setdefault("APF_CAPTURE_ENFORCE", "1")
    env.setdefault("APF_CAPTURE_LEDGER_SYNC", "1")
    env["APF_SYSTEM_PAC"] = "1" if system_pac else "0"
    env["APF_PAC_PORT"] = str(pac_port) if (system_pac and pac_port) else ""
    env["APF_PAC_FILE"] = pac_file if system_pac else ""
    env["APF_MPROXY_PORT"] = str(int(port))
    env.pop("APF_ALLOW_LOOPBACK_CONTROL", None)
    env.pop("APF_CAPTURE_HOSTS", None)
    fh = log.open("a", encoding="utf-8")
    creation = 0
    if sys.platform == "win32":
        creation = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen(cmd, cwd=repo_root_str,
                            stdin=subprocess.PIPE, stdout=fh, stderr=subprocess.STDOUT, env=env,
                            creationflags=creation)
    # 任务卡 1-6：通过 stdin 首行 JSON 交付租约签名密钥（绝不走环境变量），写完即关闭让 mproxy 收到 EOF。
    try:
        _root_dir = str(Path(__file__).resolve().parents[1])
        if _root_dir not in sys.path:
            sys.path.insert(0, _root_dir)
        import lease_auth as _lease_auth
        _lk_hex = _lease_auth.get_lease_key_hex()
    except Exception:
        _lk_hex = ""
    try:
        _stdin = getattr(proc, "stdin", None)
        if _stdin is not None:
            _stdin.write((json.dumps({"lease_key": _lk_hex, "bridge_key": str(bridge_key or "")}) + "\n").encode("utf-8"))
            _stdin.close()
    except Exception:
        pass
    if not _wait_port(host, port, timeout=7.0) or proc.poll() is not None:
        rc = proc.poll()
        if rc is None:
            try:
                proc.terminate()
            except Exception:
                pass
        fh.close()
        raise RuntimeError("mitmdump 启动失败 rc=%s：%s" % (rc, _tail(log)))
    raw_ca = confdir / "mitmproxy-ca-cert.pem"
    ca_compat = _ascii_ca_mirror(raw_ca)
    state = {
        "schema": "capture-recorder/v2", "status": "running", "pid": proc.pid,
        "listen": "%s:%s" % (host, port), "host": str(host), "port": int(port),
        "target": str(root), "addon": str(snapshot_addon), "source_addon": str(ADDON), "log": str(log),
        "confdir": str(confdir), "run_id": env["APF_RECORDER_RUN_ID"],
        "started_at": now_iso(), "cmd": cmd, "hosts": hosts,
        "allow_hosts": "",
        "system_pac": bool(system_pac),
        "has_lease_key": bool(_lk_hex),
        "has_bridge_key": bool(bridge_key),
        "pac_port": pac_port, "pac_file": pac_file,
        "pac_url": ("http://%s:%d/proxy.pac" % (host, pac_port)) if pac_port else "",
        "ca_cert": str(raw_ca),
        "ca_cert_compat": ca_compat,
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


_FILE_STATS = {}
_FILE_STATS_LOCK = threading.Lock()


def _jsonl_stats(p):
    """按字节偏移增量统计 JSONL 行数、最后一行与 URL 去重集合（只消费到最后一个换行符）。"""
    p = Path(p)
    key = str(p.resolve())
    with _FILE_STATS_LOCK:
        ent = _FILE_STATS.get(key)
        if ent is None:
            ent = {"offset": 0, "count": 0, "last": None, "urls": set()}
            _FILE_STATS[key] = ent
        try:
            size = p.stat().st_size if p.exists() else 0
        except OSError:
            size = 0
        if size < int(ent["offset"]):
            ent["offset"] = 0
            ent["count"] = 0
            ent["last"] = None
            ent["urls"] = set()
        if size > int(ent["offset"]):
            try:
                with p.open("rb") as fh:
                    fh.seek(int(ent["offset"]))
                    chunk = fh.read(size - int(ent["offset"]))
            except OSError:
                chunk = b""
            last_nl = chunk.rfind(b"\n")
            if last_nl >= 0:
                complete = chunk[:last_nl + 1]
                for raw in complete.splitlines():
                    if not raw.strip():
                        continue
                    try:
                        row = json.loads(raw.decode("utf-8", "replace"))
                    except Exception:
                        continue
                    if not isinstance(row, dict):
                        continue
                    ent["count"] += 1
                    ent["last"] = row
                    if row.get("url"):
                        ent["urls"].add(str(row.get("url")))
                ent["offset"] += len(complete)
        return ent


def status(target):
    root = _target_dir(target)
    state = _read_json(_state_path(target), {}) or {}
    fs_flows = _jsonl_stats(root / FLOWS)
    fs_failed = _jsonl_stats(root / FAILED_INDEX)
    params = sorted((root / PARAMS_DIR).glob("*.json")) if (root / PARAMS_DIR).exists() else []
    proc_running = bool(state.get("pid")) and _pid_alive(state["pid"]) and state.get("status") == "running"
    mproxy_verified = _verify_ping(state.get("port"), root) if proc_running else False
    running = bool(proc_running and mproxy_verified)
    blobs_dir = root / store.BLOBS_REL
    blob_count = sum(1 for _ in blobs_dir.rglob("*.txt")) if blobs_dir.exists() else 0
    return {"schema": "capture-recorder-status/v2", "running": running,
            "mproxy_verified": bool(mproxy_verified), "verified": bool(mproxy_verified),
            "target_hash": target_hash_for(root), "has_bridge_key": bool(state.get("has_bridge_key")),
            "pid": state.get("pid") if running else state.get("pid"),
            "listen": state.get("listen"), "hosts": state.get("hosts") or scope_hosts(target),
            "flows": int(fs_flows["count"]), "unique_urls": len(fs_flows["urls"]),
            "failed_urls": len(fs_failed["urls"]), "params_files": len(params),
            "blobs": blob_count, "ca_cert": state.get("ca_cert"), "log": state.get("log"),
            "last_flow": fs_flows["last"], "state": state,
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
        # 普通请求详情日志只 flush 交给 OS 页缓存，不逐条 os.fsync（预算账本/预留仍同步 fsync）
        fh.flush()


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