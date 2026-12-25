# -*- coding: utf-8 -*-
"""capture.proxy_hooks —— 把 mproxy 旁路透明接入宿主工具。

核心原则：AI 不需要记住任何包转发命令，照常用 curl / python / 浏览器即可。

当前覆盖：
- 环境变量文件：inventory/proxy-logs/proxy.env / proxy-env.ps1 / proxy-env.cmd
  （给需要手动 source 或 capture.py run 兜底的工具）
- Python：在 site-packages 写入受管 sitecustomize 块，导入 ~/.apf/proxy_hook.py；
  按当前工作目录匹配 ~/.apf/active-proxies/ 项目注册（多项目并行不串线），
  找不到才回退 ~/.apf/active-proxy.json，自动设置 HTTP(S)_PROXY 与 CA。
- curl：不再写全局 ~/_curlrc（多项目会串线）；每个目标在
  inventory/proxy-logs/curlrc 写项目级配置，老全局受管块在激活时清理。
- Windows 浏览器/系统工具：写 PAC 并设置 HKCU AutoConfigURL；把 mproxy CA
  导入当前用户 Root 存储（stop 时还原/删除）。
- 其他语言/工具：capture.py run -- <cmd> 注入环境变量；或先 source proxy.env。

所有改动都带受管标记并可逆；capture.py stop 会清理（异常退出可再执行 stop）。
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

HOME_APF = Path.home() / ".apf"
ACTIVE_PATH = HOME_APF / "active-proxy.json"
PROXY_REGISTRY_DIR = HOME_APF / "active-proxies"
BACKUP_PATH = HOME_APF / "proxy-backup.json"
HOOK_PY = HOME_APF / "proxy_hook.py"
def _pac_path():
    if sys.platform == "win32":
        pd = Path(os.environ.get("ProgramData") or r"C:\ProgramData")
        if pd.is_dir():
            return pd / "apf-agent" / "apf-proxy.pac"
    return HOME_APF / "apf-proxy.pac"


PAC_PATH = _pac_path()
SITE_BACKUP = HOME_APF / "proxy-hook-files.json"
CURL_SHIM_BACKUP = HOME_APF / "curl-shim.json"

CURL_BEGIN = "# >>> APF capture proxy (managed) >>>"
CURL_END = "# <<< APF capture proxy (managed) <<<"
SITE_BEGIN = "# >>> APF capture proxy hook (managed) >>>"
SITE_END = "# <<< APF capture proxy hook (managed) <<<"

HOOK_SOURCE = r'''# APF capture proxy hook (auto-generated; do not edit)
import hashlib as _apf_hashlib
import json as _apf_json
import os as _apf_os
import socket as _apf_socket
from pathlib import Path as _apf_Path


def _apf_pick_state():
    """多项目并行：按当前工作目录匹配项目自己的代理注册，找不到才回退旧单槽。"""
    home = _apf_Path.home() / ".apf"
    reg_dir = home / "active-proxies"
    try:
        cwd = _apf_Path.cwd().resolve()
        chain = [cwd] + list(cwd.parents)
        for base in chain:
            key = _apf_hashlib.sha1(_apf_os.path.normcase(str(base)).encode("utf-8", errors="replace")).hexdigest()[:16]
            p = reg_dir / (key + ".json")
            if p.exists():
                state = _apf_json.loads(p.read_text(encoding="utf-8"))
                if int(state.get("port") or 0) > 0:
                    return state
    except Exception:
        pass
    p = home / "active-proxy.json"
    try:
        if p.exists():
            return _apf_json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        pass
    return None


def _apf_apply():
    try:
        if str(_apf_os.environ.get("APF_NO_PROXY_HOOK") or "").lower() in ("1", "true", "yes"):
            return
        # 项目级 proxy-env / capture.py run 已显式注入本项目代理时，绝不让全局
        # active-proxy 单槽覆盖它（多项目并行时否则会串到别的 mproxy）。
        if str(_apf_os.environ.get("APF_CAPTURE_PROXY_FIXED") or "").lower() in ("1", "true", "yes"):
            return
        state = _apf_pick_state()
        if not state:
            return
        host = state.get("host") or "127.0.0.1"
        port = int(state.get("port") or 0)
        if port <= 0:
            return
        s = _apf_socket.socket()
        s.settimeout(0.05)
        try:
            alive = s.connect_ex((host, port)) == 0
        finally:
            s.close()
        if not alive:
            return
        proxy = state.get("proxy_url") or ("http://%s:%d" % (host, port))
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            _apf_os.environ[k] = proxy
        # 不再自动豁免 localhost/127.0.0.1：否则目标端口映射到本机的本地靶场
        # 会绕过 mproxy，flows/ledger 无记录。仅保留用户显式配置的非回环例外。
        existing = str(_apf_os.environ.get("NO_PROXY") or "")
        kept = []
        for part in existing.split(","):
            item = part.strip()
            low = item.lower()
            if not item or low == "*" or low in ("localhost", "::1", "0.0.0.0") or low.startswith("127."):
                continue
            if item not in kept:
                kept.append(item)
        no_proxy = ",".join(kept)
        _apf_os.environ["NO_PROXY"] = no_proxy
        _apf_os.environ["no_proxy"] = no_proxy
        ca = state.get("ca_cert_compat") or state.get("ca_cert") or ""
        if ca and _apf_Path(ca).exists():
            for k in ("REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"):
                _apf_os.environ[k] = ca
        _apf_os.environ["NODE_USE_ENV_PROXY"] = "1"
    except Exception:
        pass


_apf_apply()
'''

SITE_BLOCK = '''
# >>> APF capture proxy hook (managed) >>>
def _apf_proxy_hook_boot():
    import os as _apf_os
    _apf_hook = _apf_os.path.join(_apf_os.path.expanduser("~"), ".apf", "proxy_hook.py")
    if _apf_os.path.isfile(_apf_hook):
        try:
            _apf_ns = {"__file__": _apf_hook, "__name__": "__apf_proxy_hook__"}
            with open(_apf_hook, "r", encoding="utf-8") as _apf_fh:
                _apf_code = compile(_apf_fh.read(), _apf_hook, "exec")
            exec(_apf_code, _apf_ns)
        except Exception:
            pass
_apf_proxy_hook_boot()
del _apf_proxy_hook_boot
# <<< APF capture proxy hook (managed) <<<
'''


def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _atomic_write_text(path, text, mode="w", encoding="utf-8"):
    import tempfile
    import time as _t
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, mode, encoding=encoding, newline="") as fh:
            fh.write(text)
            fh.flush()
        last_exc = None
        for _ in range(25):
            try:
                os.replace(str(tmp_path), str(path))
                return
            except OSError as exc:
                last_exc = exc
                _t.sleep(0.005)
        if last_exc is not None:
            raise last_exc
    finally:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass


def _write_json(path, obj):
    _atomic_write_text(path, json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")


def _replace_block(text, begin, end, block):
    lines = (text or "").splitlines()
    out = []
    skipping = False
    for line in lines:
        if line.strip() == begin:
            skipping = True
            continue
        if skipping:
            if line.strip() == end:
                skipping = False
            continue
        out.append(line)
    cleaned = "\n".join(out).strip("\n")
    block = block.strip("\n")
    if cleaned:
        return cleaned + "\n\n" + block + "\n"
    return block + "\n"


def _remove_block(text, begin, end):
    lines = (text or "").splitlines()
    out = []
    skipping = False
    for line in lines:
        if line.strip() == begin:
            skipping = True
            continue
        if skipping:
            if line.strip() == end:
                skipping = False
            continue
        out.append(line)
    return "\n".join(out).strip("\n")


def _posix(p):
    try:
        return Path(p).resolve().as_posix()
    except Exception:
        return str(p or "").replace("\\", "/")


def proxy_env_map(state):
    host = state.get("host") or "127.0.0.1"
    port = int(state.get("port") or 0)
    proxy = state.get("proxy_url") or ("http://%s:%d" % (host, port))
    ca = _posix(state.get("ca_cert_compat") or state.get("ca_cert") or "")
    env = {
        "APF_CAPTURE_PROXY_FIXED": "1",
        "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy,
        "http_proxy": proxy, "https_proxy": proxy, "all_proxy": proxy,
        "NO_PROXY": "", "no_proxy": "",
        "NODE_USE_ENV_PROXY": "1",
    }
    if ca:
        env.update({"REQUESTS_CA_BUNDLE": ca, "SSL_CERT_FILE": ca,
                    "CURL_CA_BUNDLE": ca, "NODE_EXTRA_CA_CERTS": ca})
    return env


def write_env_files(root, state):
    root = Path(root)
    log_dir = root / "inventory" / "proxy-logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    env = proxy_env_map(state)
    env_lines = ["# APF capture proxy env (managed by capture.py; source or dot-source this file)"]
    for k, v in env.items():
        env_lines.append("export %s='%s'" % (k, str(v).replace("'", "'\"'\"'")))
    _atomic_write_text(log_dir / "proxy.env", "\n".join(env_lines) + "\n", encoding="utf-8")
    ps_lines = ["# APF capture proxy env (PowerShell; dot-source this file)"]
    for k, v in env.items():
        ps_lines.append("$env:%s = '%s'" % (k, str(v).replace("'", "''")))
    _atomic_write_text(log_dir / "proxy-env.ps1", "\n".join(ps_lines) + "\n", encoding="utf-8")
    cmd_lines = ["@echo off", "rem APF capture proxy env (call this file before tools)"]
    for k, v in env.items():
        cmd_lines.append('set "%s=%s"' % (k, v))
    _atomic_write_text(log_dir / "proxy-env.cmd", "\r\n".join(cmd_lines) + "\r\n", encoding="utf-8")
    return {"env": str(log_dir / "proxy.env"),
            "ps1": str(log_dir / "proxy-env.ps1"),
            "cmd": str(log_dir / "proxy-env.cmd")}


# ---------------- curl ----------------

def _curlrc_path():
    home = Path.home()
    return home / ("_curlrc" if sys.platform == "win32" else ".curlrc")


def _curl_block(state):
    host = state.get("host") or "127.0.0.1"
    port = int(state.get("port") or 0)
    ca = _posix(state.get("ca_cert_compat") or state.get("ca_cert") or "")
    lines = [CURL_BEGIN,
             'proxy = "http://%s:%d"' % (host, port),
             'noproxy = ""']
    if sys.platform == "win32":
        lines.append('ssl-no-revoke')
    if ca:
        lines.append('cacert = "%s"' % ca)
    lines.append(CURL_END)
    return "\n".join(lines)


def _writable_dir(path):
    try:
        p = Path(path)
        if not p.is_dir():
            return False
        probe = p / (".apf_w_%d" % os.getpid())
        probe.write_text("x", encoding="utf-8")
        probe.unlink()
        return True
    except Exception:
        return False


def _system_curl_exe():
    if sys.platform == "win32":
        cand = Path(os.environ.get("SystemRoot") or r"C:\WINDOWS") / "System32" / "curl.exe"
        if cand.exists():
            return str(cand)
    return shutil.which("curl.exe" if sys.platform == "win32" else "curl") or ""


def _find_curl_shim_dir():
    """Windows 用户名含非 ASCII 时，系统 curl 读不到 %USERPROFILE%\\_curlrc；
    在 PATH 前部找一个可写的 ASCII shim 目录，放一份 curl.exe 副本 + 同目录
    _curlrc（curl 会读取 exe 同目录配置）。优先已有 shim 目录；若 PATH 中有
    位于系统 curl 之前的缺失 ASCII bin 目录（如残留 D:\\MinGW\\bin），则创建该
    叶子目录并在 stop 时删除。"""
    if sys.platform != "win32":
        return {"dir": "", "created_dir": False}
    old_info = _read_json(CURL_SHIM_BACKUP, None) or {}
    old_dir = str(old_info.get("dir") or "")
    if old_dir and Path(old_dir).is_dir() and _writable_dir(old_dir):
        return {"dir": old_dir, "created_dir": bool(old_info.get("created_dir")),
                "created_dirs": list(old_info.get("created_dirs") or [])}
    env_dir = str(os.environ.get("APF_CURL_SHIM_DIR") or "").strip()
    if env_dir:
        if _writable_dir(env_dir):
            return {"dir": env_dir, "created_dir": False}
        try:
            parent = Path(env_dir).parent
            if str(parent).isascii() and parent.is_dir():
                Path(env_dir).mkdir(parents=True, exist_ok=False)
                if _writable_dir(env_dir):
                    return {"dir": env_dir, "created_dir": True}
        except Exception:
            pass
    real = _system_curl_exe()
    real_dir = str(Path(real).resolve().parent).lower() if real else ""
    missing_candidates = []
    for raw in str(os.environ.get("PATH") or "").split(os.pathsep):
        d = raw.strip().strip('"')
        if not d:
            continue
        try:
            rd = str(Path(d).resolve()) if Path(d).exists() else str(Path(d).absolute())
        except Exception:
            continue
        if real_dir and rd.lower() == real_dir:
            break  # 已走到系统 curl 目录，后面的 PATH 项无效
        if Path(rd).is_dir():
            name = Path(rd).name.lower()
            if "shim" in name and not any((Path(rd) / n).exists() for n in ("curl.exe", "curl.cmd", "curl.bat")):
                if _writable_dir(rd) and str(Path(rd)).isascii():
                    return {"dir": rd, "created_dir": False, "created_dirs": []}
        else:
            p = Path(rd)
            if str(p).isascii() and p.name.lower() in ("bin", "shims"):
                # 允许最多补两级缺失目录（如残留 PATH 里的 D:\MinGW\bin）
                ancestor = p.parent
                depth = 1
                while not ancestor.exists() and depth < 2:
                    ancestor = ancestor.parent
                    depth += 1
                if ancestor.exists() and ancestor.is_dir():
                    missing_candidates.append(rd)
    # 其次：缺失的 ASCII PATH 叶子目录（父目录可补建），仅创建一个
    for rd in missing_candidates:
        created_dirs = []
        try:
            cur = Path(rd)
            chain = []
            while not cur.exists():
                chain.append(cur)
                cur = cur.parent
            for d in reversed(chain):
                d.mkdir(exist_ok=False)
                created_dirs.append(str(d))
            if _writable_dir(rd):
                return {"dir": rd, "created_dir": True, "created_dirs": created_dirs}
        except Exception:
            for d in reversed(created_dirs):
                try:
                    Path(d).rmdir()
                except Exception:
                    pass
            continue
    return {"dir": "", "created_dir": False, "created_dirs": []}


def _curl_rc_project_text(state):
    """项目级 curl 配置文件（放在目标目录内，不写全局 ~/_curlrc）。"""
    host = state.get("host") or "127.0.0.1"
    port = int(state.get("port") or 0)
    ca = _posix(state.get("ca_cert_compat") or state.get("ca_cert") or "")
    lines = ["# APF capture proxy for this target (managed by capture.py)",
             'proxy = "http://%s:%d"' % (host, port),
             'noproxy = ""']
    if sys.platform == "win32":
        lines.append('ssl-no-revoke')
    if ca:
        lines.append('cacert = "%s"' % ca)
    return "\n".join(lines) + "\n"


def install_curl(state, root=None):
    """不再写全局 ~/_curlrc / curl shim（多项目并行会互相串线）。

    改为：清理遗留的全局受管块 + 在目标目录写项目专属
    inventory/proxy-logs/curlrc；Worker 用 `curl -q -K <项目curlrc>` 或
    `curl -q` + 先加载 proxy-env.ps1（curl -q 必须在首参数以禁用全局配置）。
    """
    out = {"ok": True, "global_managed": False,
           "note": "已禁用全局 _curlrc 写入，避免多项目代理串线"}
    cleaned = uninstall_curl()
    out["global_cleaned"] = bool(cleaned.get("removed") or cleaned.get("shim_removed"))
    root = root or state.get("target") or ""
    if str(root).strip():
        try:
            log_dir = Path(root) / "inventory" / "proxy-logs"
            log_dir.mkdir(parents=True, exist_ok=True)
            rc = log_dir / "curlrc"
            rc.write_text(_curl_rc_project_text(state), encoding="utf-8")
            out.update({"path": str(rc), "ok": True})
        except Exception as exc:
            out.update({"ok": False, "error": str(exc)})
    return out


def _remove_curl_shim(info):
    if not isinstance(info, dict):
        return
    rc = Path(info.get("rc") or "")
    exe = Path(info.get("exe") or "")
    try:
        if rc and rc.exists():
            if info.get("created_rc") or not info.get("original_rc"):
                rc.unlink()
            else:
                rc.write_text(info.get("original_rc") or "", encoding="utf-8")
    except Exception:
        pass
    try:
        if info.get("created_exe") and exe and exe.exists():
            exe.unlink()
    except Exception:
        pass
    try:
        dirs = list(info.get("created_dirs") or [])
        if not dirs and info.get("created_dir") and info.get("dir"):
            dirs = [info.get("dir")]
        for d in reversed(dirs):
            p = Path(d)
            if p.is_dir():
                try:
                    p.rmdir()
                except OSError:
                    pass
    except Exception:
        pass


def uninstall_curl():
    p = _curlrc_path()
    out = {"ok": True, "path": str(p), "removed": False}
    try:
        if p.exists():
            old = p.read_text(encoding="utf-8", errors="replace")
            new = _remove_block(old, CURL_BEGIN, CURL_END)
            if new.strip():
                p.write_text(new + "\n", encoding="utf-8")
            else:
                try:
                    p.unlink()
                except Exception:
                    p.write_text("", encoding="utf-8")
            out["removed"] = True
    except Exception as exc:
        out = {"ok": False, "path": str(p), "error": str(exc)}
    try:
        info = _read_json(CURL_SHIM_BACKUP, None)
        if info:
            _remove_curl_shim(info)
            try:
                CURL_SHIM_BACKUP.unlink()
            except Exception:
                pass
            out["shim_removed"] = info.get("dir")
    except Exception as exc:
        out.setdefault("shim_error", str(exc))
    return out


# ---------------- Python sitecustomize ----------------

def _sitecustomize_candidates():
    dirs = []
    try:
        import site
        for d in list(site.getsitepackages() or []):
            dirs.append(d)
        try:
            dirs.append(site.getusersitepackages())
        except Exception:
            pass
    except Exception:
        pass
    # 常见系统 Python 目录（仅已存在的，避免凭空建一堆目录）
    try:
        home = Path.home()
        patterns = [
            home / "AppData" / "Roaming" / "Python" / "Python*" / "site-packages",
            home / "AppData" / "Local" / "Programs" / "Python" / "Python*" / "Lib" / "site-packages",
            Path(sys.base_prefix) / "Lib" / "site-packages",
        ]
        for pat in patterns:
            parent = pat.parent
            if not parent.exists():
                continue
            for d in sorted(parent.parent.glob(pat.name)) if "*" in pat.name else [pat]:
                if d.exists() and d.is_dir():
                    dirs.append(str(d))
    except Exception:
        pass
    out = []
    seen = set()
    for d in dirs:
        try:
            key = str(Path(d).resolve()).lower()
        except Exception:
            key = str(d).lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            Path(d).mkdir(parents=True, exist_ok=True)
        except Exception:
            continue
        out.append(Path(d))
    return out


def install_sitecustomize(state):
    try:
        HOME_APF.mkdir(parents=True, exist_ok=True)
        HOOK_PY.write_text(HOOK_SOURCE, encoding="utf-8")
        backup = _read_json(SITE_BACKUP, {}) or {}
        results = []
        for d in _sitecustomize_candidates():
            target = d / "sitecustomize.py"
            existed = target.exists()
            old = target.read_text(encoding="utf-8", errors="replace") if existed else ""
            new = _replace_block(old, SITE_BEGIN, SITE_END, SITE_BLOCK)
            try:
                target.write_text(new, encoding="utf-8")
            except Exception as exc:
                results.append({"path": str(target), "ok": False, "error": str(exc)})
                continue
            if str(target) not in backup:
                backup[str(target)] = {"existed": bool(existed), "original": old if existed else ""}
            results.append({"path": str(target), "ok": True, "created": not existed})
        _write_json(SITE_BACKUP, backup)
        return {"ok": any(r.get("ok") for r in results), "hook": str(HOOK_PY),
                "files": results}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def uninstall_sitecustomize():
    backup = _read_json(SITE_BACKUP, {}) or {}
    results = []
    paths = list(backup.keys())
    for d in _sitecustomize_candidates():
        p = str(d / "sitecustomize.py")
        if p not in paths:
            paths.append(p)
    for path in paths:
        p = Path(path)
        if not p.exists():
            continue
        try:
            info = backup.get(path)
            if isinstance(info, dict) and "original" in info:
                if info.get("existed"):
                    p.write_text(info.get("original") or "", encoding="utf-8")
                else:
                    p.unlink()
            else:
                old = p.read_text(encoding="utf-8", errors="replace")
                new = _remove_block(old, SITE_BEGIN, SITE_END)
                if new.strip():
                    p.write_text(new + "\n", encoding="utf-8")
                elif backup.get(path, {}).get("existed"):
                    p.write_text(new + "\n", encoding="utf-8")
                else:
                    p.unlink()
            results.append({"path": path, "ok": True})
        except Exception as exc:
            results.append({"path": path, "ok": False, "error": str(exc)})
    try:
        if SITE_BACKUP.exists():
            SITE_BACKUP.unlink()
    except Exception:
        pass
    return {"ok": True, "files": results}


# ---------------- Windows PAC / registry / CA ----------------

def _pac_text(hosts, host="127.0.0.1", port=18080, states=None):
    rules = []
    entries = list(states) if states is not None else [{
        "host": host, "port": port, "hosts": list(hosts or [])}]
    for st in entries:
        sh = str((st or {}).get("host") or "127.0.0.1")
        try:
            sp = int((st or {}).get("port") or 0)
        except Exception:
            sp = 0
        if sp <= 0:
            continue
        for h in (st or {}).get("hosts") or []:
            h = str(h or "").strip().lower()
            if not h:
                continue
            if h == "*":
                rules.append("  return \"PROXY %s:%d\";" % (sh, sp))
                continue
            if "*" in h:
                import re as _re
                suffix = h.replace("*.", "")
                rx = r"^(.+\\.)?" + _re.escape(suffix).replace(r"\*", "[^.]+") + r"$"
                rules.append("  if (/%s/i.test(host)) return \"PROXY %s:%d\";" % (
                    rx.replace("/", r"\/"), sh, sp))
            else:
                esc = h.replace('"', '\\"')
                rules.append('  if (host === "%s" || dnsDomainIs(host, ".%s")) return "PROXY %s:%d";'
                             % (esc, esc, sh, sp))
    if not rules:
        rules = ['  return "PROXY %s:%d";' % (host, port)]
    return ("// APF capture proxy PAC (managed; capture.py stop removes registry setting)\n"
            "function FindProxyForURL(url, host) {\n"
            "  host = String(host || \"\").toLowerCase();\n"
            + "\n".join(rules) + "\n"
            "  return \"DIRECT\";\n}\n")


def _win_refresh():
    try:
        import ctypes
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, 0, 0)  # SETTINGS_CHANGED
        wininet.InternetSetOptionW(0, 37, 0, 0)  # REFRESH
    except Exception:
        pass


def _winreg_mod(reg=None):
    if reg is not None:
        return reg
    import winreg
    return winreg


def _reg_query(key, name, reg):
    try:
        val, typ = reg.QueryValueEx(key, name)
        return True, val, typ
    except FileNotFoundError:
        return False, None, None
    except OSError as exc:
        if getattr(exc, "winerror", None) in (2, None):
            return False, None, None
        raise


def _reg_is_loopback_url(val):
    from urllib.parse import urlsplit
    try:
        u = urlsplit(str(val or "").strip())
        host = (u.hostname or "").lower()
        return u.scheme in ("http", "https", "file") and host in ("127.0.0.1", "localhost", "::1")
    except Exception:
        return False


def _win_backup_and_set_pac(pac_uri, reg=None):
    r = _winreg_mod(reg)
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    names = ("AutoConfigURL", "ProxyEnable", "ProxyServer", "ProxyOverride")
    old_backup = _read_json(BACKUP_PATH, None)
    if not isinstance(old_backup, dict):
        old_backup = {}
    items = {}
    with r.OpenKey(r.HKEY_CURRENT_USER, key_path, 0,
                   r.KEY_READ | r.KEY_SET_VALUE) as key:
        for n in names:
            exists, val, typ = _reg_query(key, n, r)
            prev = {"exists": bool(exists)}
            if exists:
                prev["value"] = val
                prev["type"] = typ
            # APF 只改 AutoConfigURL 与 ProxyEnable；其余字段 applied 记录当前值用于精确比对
            if n == "AutoConfigURL":
                applied = pac_uri
            elif n == "ProxyEnable":
                applied = 0
            else:
                applied = val if exists else None
            items[n] = {"previous": prev, "applied": applied}
        r.SetValueEx(key, "AutoConfigURL", 0, r.REG_SZ, pac_uri)
        try:
            r.SetValueEx(key, "ProxyEnable", 0, r.REG_DWORD, 0)
        except Exception:
            pass
    backup = {
        "version": 2,
        "items": items,
        "pac_uri": pac_uri,
        "cert_thumbprints": list(old_backup.get("cert_thumbprints") or []),
        "ca_thumbprints": list(old_backup.get("ca_thumbprints") or []),
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    _write_json(BACKUP_PATH, backup)
    _win_refresh()
    return {"ok": True, "pac_uri": pac_uri,
            "version": 2,
            "backup": {k: v.get("previous") for k, v in items.items()}}


def _win_restore_proxy(reg=None):
    r = _winreg_mod(reg)
    backup = _read_json(BACKUP_PATH, None)
    if not isinstance(backup, dict):
        return {"ok": True, "restored": False, "skipped": []}
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    restored_fields = []
    skipped = []
    try:
        with r.OpenKey(r.HKEY_CURRENT_USER, key_path, 0,
                       r.KEY_READ | r.KEY_SET_VALUE) as key:
            if backup.get("version") == 2 and isinstance(backup.get("items"), dict):
                for n, item in backup["items"].items():
                    if not isinstance(item, dict) or "applied" not in item:
                        skipped.append({"field": n, "code": "SKIPPED_NO_APPLIED",
                                        "reason": "SKIPPED_NO_APPLIED"})
                        continue
                    applied = item.get("applied")
                    exists_cur, cur_val, _cur_typ = _reg_query(key, n, r)
                    matches = (cur_val == applied) if (exists_cur or applied is not None) else True
                    if not exists_cur and applied is None:
                        matches = True
                    if not matches:
                        skipped.append({
                            "field": n, "code": "SKIPPED_USER_MODIFIED",
                            "reason": "SKIPPED_USER_MODIFIED",
                            "current": cur_val if exists_cur else None,
                            "applied": applied,
                        })
                        continue
                    prev = item.get("previous") or {}
                    if prev.get("exists"):
                        val = prev.get("value")
                        typ = prev.get("type") or (r.REG_DWORD if isinstance(val, int) else r.REG_SZ)
                        r.SetValueEx(key, n, 0, typ, val)
                    else:
                        try:
                            r.DeleteValue(key, n)
                        except FileNotFoundError:
                            pass
                    restored_fields.append(n)
            else:
                # 旧格式备份（无 version:2 / applied 佐证）：绝不写 ProxyServer / ProxyEnable，
                # 仅当当前 AutoConfigURL 恰为备份里记录的 loopback PAC 时清除它。
                orig = (backup.get("original") or {}).get("AutoConfigURL") or {}
                if orig.get("exists"):
                    orig_val = str(orig.get("value") or "")
                    exists_cur, cur_val, _ = _reg_query(key, "AutoConfigURL", r)
                    if exists_cur and _reg_is_loopback_url(orig_val) and cur_val == orig_val:
                        try:
                            r.DeleteValue(key, "AutoConfigURL")
                            restored_fields.append("AutoConfigURL")
                        except FileNotFoundError:
                            pass
                skipped.append({"field": "ProxyServer", "code": "SKIPPED_LEGACY_NO_APPLIED",
                                "reason": "SKIPPED_LEGACY_NO_APPLIED"})
    except Exception as exc:
        return {"ok": False, "error": str(exc), "skipped": skipped}
    _win_refresh()
    return {"ok": True, "restored": True,
            "restored_fields": restored_fields, "skipped": skipped}


def _cert_thumbprint(pem_path):
    try:
        pem = Path(pem_path).read_text(encoding="utf-8", errors="replace")
        der = ssl.PEM_cert_to_DER_cert(pem)
        import hashlib
        return hashlib.sha1(der).hexdigest().upper()
    except Exception:
        return ""


def install_windows_proxy(state, hosts):
    if sys.platform != "win32":
        return {"ok": True, "skipped": "non-windows"}
    out = {"ok": False}
    try:
        HOME_APF.mkdir(parents=True, exist_ok=True)
        PAC_PATH.parent.mkdir(parents=True, exist_ok=True)
        PAC_PATH.write_text(_pac_text(hosts, state.get("host") or "127.0.0.1",
                                      int(state.get("port") or 18080),
                                      states=registry_states() or None), encoding="utf-8")
        pac_uri = str(state.get("pac_url") or "").strip() or PAC_PATH.resolve().as_uri()
        out["pac"] = _win_backup_and_set_pac(pac_uri)
        out["pac_uri"] = pac_uri
        # CA 导入当前用户 Root（仅 Windows 有 certutil）
        cer = Path(state.get("ca_cer") or (Path(state.get("confdir") or "") / "mitmproxy-ca-cert.cer"))
        pem = Path(state.get("ca_cert_compat") or state.get("ca_cert") or "")
        cert_file = cer if cer.exists() else pem
        thumb = _cert_thumbprint(pem if pem.exists() else cer)
        out["ca_thumbprint"] = thumb
        if cert_file.exists():
            r = subprocess.run(["certutil", "-user", "-addstore", "-f", "Root", str(cert_file)],
                               capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=20)
            out["ca_add_rc"] = r.returncode
            out["ca_add_out"] = (r.stdout or "")[-400:]
            if r.returncode == 0 and thumb:
                backup = _read_json(BACKUP_PATH, {}) or {}
                thumbs = list(backup.get("ca_thumbprints") or [])
                if thumb not in thumbs:
                    thumbs.append(thumb)
                backup["ca_thumbprints"] = thumbs
                cthumbs = list(backup.get("cert_thumbprints") or [])
                if thumb not in cthumbs:
                    cthumbs.append(thumb)
                backup["cert_thumbprints"] = cthumbs
                _write_json(BACKUP_PATH, backup)
            out["ca_installed"] = r.returncode == 0
        else:
            out["ca_note"] = "CA 证书文件尚未生成（mproxy 首次启动后才会有）"
        out["ok"] = True
    except Exception as exc:
        out["error"] = str(exc)
    return out


def uninstall_windows_proxy(reg=None):
    if sys.platform != "win32":
        return {"ok": True, "skipped": "non-windows"}
    out = {}
    backup = _read_json(BACKUP_PATH, {}) or {}
    thumbs = []
    for key_name in ("cert_thumbprints", "ca_thumbprints"):
        for t in backup.get(key_name) or []:
            s = str(t or "").strip()
            if s and s not in thumbs:
                thumbs.append(s)
    for thumb in thumbs:
        try:
            r = subprocess.run(["certutil", "-user", "-delstore", "Root", str(thumb)],
                               capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=20)
            out.setdefault("ca_remove", []).append({"thumb": thumb, "rc": r.returncode})
        except Exception as exc:
            out.setdefault("ca_remove", []).append({"thumb": thumb, "error": str(exc)})
    out["registry"] = _win_restore_proxy(reg=reg)
    try:
        if BACKUP_PATH.exists():
            BACKUP_PATH.unlink()
    except Exception:
        pass
    return out


# ---------------- activate / deactivate ----------------

def _norm_target(root):
    try:
        return os.path.normcase(str(Path(root).resolve()))
    except Exception:
        return os.path.normcase(str(root or ""))


def _same_target(a, b):
    return bool(a) and bool(b) and _norm_target(a) == _norm_target(b)


def _registry_path(root):
    key = hashlib.sha1(_norm_target(root).encode("utf-8", errors="replace")).hexdigest()[:16]
    return PROXY_REGISTRY_DIR / ("%s.json" % key)


def _process_registry_path(root):
    key = hashlib.sha1(_norm_target(root).encode("utf-8", errors="replace")).hexdigest()[:16]
    return Path(HOME_APF) / "active-proxies" / ("%s.json" % key)


def register_process(target, state=None):
    """只登记本项目 mproxy 进程条目到 ~/.apf/active-proxies/<hash>.json。

    纯本地进程登记：绝不写全局 active-proxy.json、绝不刷新 PAC、绝不改注册表、
    绝不安装 sitecustomize/curl/Windows 系统钩子（无副作用，适合默认启动路径）。
    """
    root = Path(target).resolve()
    p = _process_registry_path(root)
    st = dict(state or {}) if isinstance(state, dict) else {}
    entry = dict(st)
    entry.update({
        "schema": "apf-process-proxy/v1",
        "target": str(root),
        "host": st.get("host") or "127.0.0.1",
        "port": int(st.get("port") or 0),
        "pid": st.get("pid") or 0,
        "registered_pid": os.getpid(),
        "process_only": True,
        "registered_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    })
    entry["proxy_url"] = st.get("proxy_url") or (
        "http://%s:%d" % (entry["host"], entry["port"]) if entry["port"] else "")
    _write_json(p, entry)
    return {"ok": True, "path": str(p), "entry": entry}


def unregister_process(target):
    """只删除本 target 对应的 active-proxies 进程登记文件，无任何系统/PAC 副作用。"""
    root = Path(target).resolve()
    p = _process_registry_path(root)
    removed = False
    try:
        if p.exists():
            p.unlink()
            removed = True
    except OSError:
        pass
    return {"ok": True, "path": str(p), "removed": removed}


def _pid_alive_local(pid):
    """只读探测 PID 是否存活（Windows 用 OpenProcess + GetExitCodeProcess，绝不向进程发信号）。"""
    try:
        pid = int(pid or 0)
    except Exception:
        return False
    if pid <= 0:
        return False
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes
            k32 = ctypes.windll.kernel32
            h = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
            if not h:
                return False
            try:
                code = wintypes.DWORD(0)
                ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
                return bool(ok and int(code.value) == 259)  # STILL_ACTIVE
            finally:
                k32.CloseHandle(h)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _batch_cmdlines_win32(pids):
    """一次 PowerShell 批量读取候选 PID 的 CommandLine（只读查询）；失败返回 None 降级为仅按 PID 判断。"""
    if not pids:
        return {}
    try:
        ps = (
            "$pids = @(%s); "
            "$list = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | "
            "Where-Object { $pids -contains $_.ProcessId } | "
            "ForEach-Object { @{ pid = [int]$_.ProcessId; cmd = [string]$_.CommandLine } }); "
            "ConvertTo-Json -InputObject $list -Compress"
        ) % (", ".join(str(int(p)) for p in pids))
        kw = {}
        if sys.platform == "win32":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=8, **kw)
        if r.returncode != 0 or not (r.stdout or "").strip():
            return None
        raw = json.loads(r.stdout)
        items = raw if isinstance(raw, list) else [raw]
        out = {}
        for it in items:
            if isinstance(it, dict) and it.get("pid") is not None:
                out[int(it["pid"])] = str(it.get("cmd") or "")
        return out
    except Exception:
        return None


def registry_states():
    """返回在册且属主 mitmdump 进程仍存活的项目级 active 代理；死 PID 清其注册文件，不杀任何进程。

    若仍有其它项目活代理存活，保持其注册文件与 PAC/系统钩子不动。
    """
    out = []
    candidates = []
    try:
        files = sorted(PROXY_REGISTRY_DIR.glob("*.json")) if PROXY_REGISTRY_DIR.is_dir() else []
    except Exception:
        files = []
    for p in files:
        try:
            data = _read_json(p, {}) or {}
            if not (isinstance(data, dict) and data.get("target") and int(data.get("port") or 0) > 0):
                continue
        except Exception:
            continue
        try:
            pid = int(data.get("pid") or 0)
        except Exception:
            pid = 0
        if pid <= 0:
            try:
                pid = int(data.get("registered_pid") or 0)
            except Exception:
                pid = 0
        if pid > 0 and not _pid_alive_local(pid):
            try:
                if p.exists():
                    p.unlink()
            except Exception:
                pass
            continue
        candidates.append((p, pid, data))

    alive_pids = [pid for (_p, pid, _d) in candidates if pid > 0]
    cmd_map = _batch_cmdlines_win32(alive_pids) if (sys.platform == "win32" and alive_pids) else None
    for p, pid, data in candidates:
        keep = True
        if cmd_map is not None and pid in cmd_map:
            cmd = (cmd_map.get(pid) or "")
            cmd_l = cmd.replace("/", "\\").lower()
            tgt = str(data.get("target") or "").replace("/", "\\").lower()
            has_mitm = ("mitmdump" in cmd_l) or ("mitm_addon" in cmd_l)
            has_target = bool(tgt) and (tgt in cmd_l)
            # 仅对已登记的受管 mproxy（或带 target 归属）做严格匹配；无命令行佐证时不误杀归属
            if not has_mitm and data.get("process_only"):
                keep = False
            elif not has_mitm and not has_target:
                keep = False
        if not keep:
            try:
                if p.exists() and data.get("process_only"):
                    p.unlink()
            except Exception:
                pass
            continue
        out.append(data)
    out.sort(key=lambda x: str(x.get("updated_at") or ""))
    return out


def active_state_for(root):
    """按项目读取 active 代理状态（多项目并行不再受全局单槽影响）。

    顺序：项目注册表 → 旧版 active-proxy.json（若目标匹配）→
    目标自己的 recorder.json（若 running 且有端口）。
    """
    if not root:
        return {}
    p = _registry_path(root)
    data = _read_json(p, {}) or {}
    if isinstance(data, dict) and _same_target(data.get("target"), root):
        return data
    legacy = active_state()
    if isinstance(legacy, dict) and _same_target(legacy.get("target"), root):
        return legacy
    try:
        root_p = Path(root).resolve()
        rec = _read_json(root_p / "inventory" / "proxy-logs" / "recorder.json", {}) or {}
        if (isinstance(rec, dict) and str(rec.get("status") or "") == "running"
                and int(rec.get("port") or 0) > 0):
            host = rec.get("host") or "127.0.0.1"
            port = int(rec.get("port") or 0)
            return {
                "schema": "apf-active-proxy/v1", "target": str(root_p),
                "host": host, "port": port,
                "proxy_url": "http://%s:%d" % (host, port),
                "hosts": list(rec.get("hosts") or []),
                "ca_cert": _posix(rec.get("ca_cert_compat") or rec.get("ca_cert") or ""),
                "pid": rec.get("pid"), "pac_port": rec.get("pac_port"),
                "pac_url": rec.get("pac_url") or "",
                "updated_at": rec.get("started_at") or "",
            }
    except Exception:
        pass
    return {}


def active_state():
    return _read_json(ACTIVE_PATH, {}) or {}


def _refresh_pac_registry():
    """按注册表重写多项目 PAC（Windows），不覆盖备份。"""
    if sys.platform != "win32":
        return
    try:
        states = registry_states()
        if not states:
            return
        PAC_PATH.parent.mkdir(parents=True, exist_ok=True)
        PAC_PATH.write_text(_pac_text([], states=states), encoding="utf-8")
        _win_refresh()
    except Exception:
        pass


def activate(root, state, hosts=None, install_system=True):
    root = Path(root).resolve()
    hosts = list(hosts or state.get("hosts") or [])
    host = state.get("host") or "127.0.0.1"
    port = int(state.get("port") or 18080)
    proxy_url = "http://%s:%d" % (host, port)
    active = {
        "schema": "apf-active-proxy/v1", "target": str(root), "host": host,
        "port": port, "proxy_url": proxy_url, "hosts": hosts,
        "ca_cert": _posix(state.get("ca_cert_compat") or state.get("ca_cert") or ""), "pid": state.get("pid"),
        "pac_port": state.get("pac_port"), "pac_url": state.get("pac_url") or "",
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    PROXY_REGISTRY_DIR.mkdir(parents=True, exist_ok=True)
    _write_json(_registry_path(root), active)
    # 仍写一份“最近激活”兼容外部旧读取方；内部状态查询一律走 active_state_for(root)
    _write_json(ACTIVE_PATH, active)
    sys_hooks = install_windows_proxy(active, hosts) if (install_system and sys.platform == "win32") else {"ok": True, "skipped": "non-windows"}
    out = {"env_files": write_env_files(root, active), "python": install_sitecustomize(active),
           "curl": install_curl(active, root=root), "system": sys_hooks}
    out["active"] = str(ACTIVE_PATH)
    out["registry"] = str(_registry_path(root))
    out["ok"] = bool((out.get("python") or {}).get("ok") or (out.get("curl") or {}).get("ok"))
    return out


def deactivate_all():
    remaining = registry_states()
    out = {"curl": uninstall_curl(), "python": uninstall_sitecustomize()}
    if remaining:
        # 仍有其它项目活代理在册：绝不调用 uninstall_windows_proxy、绝不删活项目注册与共享 PAC
        out["kept"] = [str((r or {}).get("target") or "") for r in remaining]
        out["skipped"] = "LIVE_PROXIES_REMAIN"
        return out
    if sys.platform == "win32":
        out["system"] = uninstall_windows_proxy()
    for p in (ACTIVE_PATH, PAC_PATH, HOOK_PY):
        try:
            if p.exists():
                p.unlink()
        except Exception:
            pass
    try:
        if PROXY_REGISTRY_DIR.is_dir():
            for p in PROXY_REGISTRY_DIR.glob("*.json"):
                try:
                    p.unlink()
                except Exception:
                    pass
            try:
                PROXY_REGISTRY_DIR.rmdir()
            except OSError:
                pass
    except Exception:
        pass
    return out


def deactivate_target(root):
    """只注销指定项目；其它项目的代理注册保持不动。"""
    active = active_state()
    removed = False
    try:
        p = _registry_path(root)
        if p.exists():
            p.unlink()
            removed = True
    except Exception:
        pass
    remaining = registry_states()
    if active and _same_target(active.get("target"), root):
        if remaining:
            # 把兼容槽切到另一个仍在册的项目
            _write_json(ACTIVE_PATH, remaining[-1])
            _refresh_pac_registry()
            return {"ok": True, "removed": removed, "kept_active_for": remaining[-1].get("target"),
                    "remaining": len(remaining)}
        return deactivate_all()
    # 停止的不是兼容槽：若还有其它项目则刷新 PAC 规则，否则保留现状
    if remaining:
        _refresh_pac_registry()
        return {"ok": True, "removed": removed, "remaining": len(remaining)}
    return {"ok": True, "removed": removed, "remaining": 0}


def on_recorder_stopped(root):
    return deactivate_target(root)


def hook_status(root=None):
    active = active_state_for(root) if root else active_state()
    curl_p = _curlrc_path()
    curl_ok = curl_p.exists() and CURL_BEGIN in curl_p.read_text(encoding="utf-8", errors="ignore")
    site_files = []
    for d in _sitecustomize_candidates():
        p = d / "sitecustomize.py"
        if p.exists():
            try:
                if SITE_BEGIN in p.read_text(encoding="utf-8", errors="ignore"):
                    site_files.append(str(p))
            except Exception:
                pass
    shim = _read_json(CURL_SHIM_BACKUP, None) or {}
    proj_rc = ""
    if root:
        try:
            proj_rc = str(Path(root) / "inventory" / "proxy-logs" / "curlrc")
        except Exception:
            proj_rc = ""
    return {"active": active, "active_file": str(ACTIVE_PATH),
            "curl_managed": bool(curl_ok), "curlrc": str(curl_p),
            "curl_project_rc": proj_rc,
            "curl_project_rc_exists": bool(proj_rc and Path(proj_rc).is_file()),
            "curl_shim": shim.get("dir") or "",
            "sitecustomize_managed": site_files, "pac_exists": PAC_PATH.exists(),
            "backup_exists": BACKUP_PATH.exists()}