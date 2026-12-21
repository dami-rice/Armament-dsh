# -*- coding: utf-8 -*-
"""capture.proxy_hooks —— 把 mproxy 旁路透明接入宿主工具。

核心原则：AI 不需要记住任何包转发命令，照常用 curl / python / 浏览器即可。

当前覆盖：
- 环境变量文件：inventory/proxy-logs/proxy.env / proxy-env.ps1 / proxy-env.cmd
  （给需要手动 source 或 capture.py run 兜底的工具）
- Python：在 site-packages 写入受管 sitecustomize 块，导入 ~/.apf/proxy_hook.py；
  只要 ~/.apf/active-proxy.json 存在且端口存活，自动设置 HTTP(S)_PROXY 与 CA。
- curl：~/_curlrc（Windows）/ ~/.curlrc（POSIX）写受管块，stop 时还原。
- Windows 浏览器/系统工具：写 PAC 并设置 HKCU AutoConfigURL；把 mproxy CA
  导入当前用户 Root 存储（stop 时还原/删除）。
- 其他语言/工具：capture.py run -- <cmd> 注入环境变量；或先 source proxy.env。

所有改动都带受管标记并可逆；capture.py stop 会清理（异常退出可再执行 stop）。
"""
from __future__ import annotations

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
import json as _apf_json
import os as _apf_os
import socket as _apf_socket
from pathlib import Path as _apf_Path


def _apf_apply():
    try:
        if str(_apf_os.environ.get("APF_NO_PROXY_HOOK") or "").lower() in ("1", "true", "yes"):
            return
        p = _apf_Path.home() / ".apf" / "active-proxy.json"
        if not p.exists():
            return
        state = _apf_json.loads(p.read_text(encoding="utf-8"))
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
        no_proxy = "localhost,127.0.0.1,::1"
        existing = str(_apf_os.environ.get("NO_PROXY") or "")
        for part in existing.split(","):
            if part.strip() and part.strip() not in no_proxy:
                no_proxy += "," + part.strip()
        _apf_os.environ["NO_PROXY"] = no_proxy
        _apf_os.environ["no_proxy"] = no_proxy
        ca = state.get("ca_cert") or ""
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


def _write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(str(tmp), str(path))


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
    ca = _posix(state.get("ca_cert") or "")
    env = {
        "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy,
        "http_proxy": proxy, "https_proxy": proxy, "all_proxy": proxy,
        "NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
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
    (log_dir / "proxy.env").write_text("\n".join(env_lines) + "\n", encoding="utf-8")
    ps_lines = ["# APF capture proxy env (PowerShell; dot-source this file)"]
    for k, v in env.items():
        ps_lines.append("$env:%s = '%s'" % (k, str(v).replace("'", "''")))
    (log_dir / "proxy-env.ps1").write_text("\n".join(ps_lines) + "\n", encoding="utf-8")
    cmd_lines = ["@echo off", "rem APF capture proxy env (call this file before tools)"]
    for k, v in env.items():
        cmd_lines.append('set "%s=%s"' % (k, v))
    (log_dir / "proxy-env.cmd").write_text("\r\n".join(cmd_lines) + "\r\n", encoding="utf-8")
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
    ca = _posix(state.get("ca_cert") or "")
    lines = [CURL_BEGIN,
             'proxy = "http://%s:%d"' % (host, port),
             'noproxy = "localhost,127.0.0.1,::1"',
             'ssl-no-revoke']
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


def install_curl(state):
    out = {"ok": False}
    p = _curlrc_path()
    try:
        old = p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""
        new = _replace_block(old, CURL_BEGIN, CURL_END, _curl_block(state))
        p.write_text(new, encoding="utf-8")
        out.update({"ok": True, "path": str(p)})
    except Exception as exc:
        out["error"] = str(exc)
    # 非 ASCII 用户名：额外放 PATH 前部 shim（exe 同目录 _curlrc）
    try:
        if sys.platform == "win32" and not str(Path.home()).isascii():
            real = _system_curl_exe()
            found = _find_curl_shim_dir()
            shim_dir = (found or {}).get("dir") or ""
            if real and shim_dir:
                info = _read_json(CURL_SHIM_BACKUP, None) or {}
                same_dir = bool(info.get("dir") and str(Path(info["dir"]).resolve()) == str(Path(shim_dir).resolve()))
                if info.get("dir") and not same_dir:
                    _remove_curl_shim(info)
                    info = {}
                exe = Path(shim_dir) / "curl.exe"
                rc = Path(shim_dir) / "_curlrc"
                existed_exe = exe.exists()
                existed_rc = rc.exists()
                old_rc = rc.read_text(encoding="utf-8", errors="replace") if existed_rc else ""
                if same_dir and info:
                    created_exe = bool(info.get("created_exe", not existed_exe))
                    created_rc = bool(info.get("created_rc", not existed_rc))
                    created_dir = bool(info.get("created_dir") or (found or {}).get("created_dir"))
                    created_dirs = list(info.get("created_dirs") or (found or {}).get("created_dirs") or [])
                    orig_rc = info.get("original_rc") if not created_rc else None
                else:
                    created_exe = not existed_exe
                    created_rc = not existed_rc
                    created_dir = bool((found or {}).get("created_dir"))
                    created_dirs = list((found or {}).get("created_dirs") or [])
                    orig_rc = old_rc if existed_rc else None
                if not existed_exe:
                    shutil.copy2(real, exe)
                # 若已有本工具写入的块则只更新；否则保留用户原内容
                rc.write_text(_replace_block(old_rc, CURL_BEGIN, CURL_END, _curl_block(state)), encoding="utf-8")
                _write_json(CURL_SHIM_BACKUP, {
                    "dir": shim_dir, "exe": str(exe), "rc": str(rc),
                    "created_exe": created_exe, "created_rc": created_rc,
                    "created_dir": created_dir, "created_dirs": created_dirs,
                    "original_rc": orig_rc,
                })
                out["shim_dir"] = shim_dir
                out["shim_exe"] = str(exe)
            elif real and not shim_dir:
                out["shim_note"] = "未找到可写的 PATH shim 目录；curl 可用 capture.py run -- curl ... 兜底"
    except Exception as exc:
        out.setdefault("shim_error", str(exc))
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

def _pac_text(hosts, host="127.0.0.1", port=18080):
    rules = []
    for h in hosts or []:
        h = str(h or "").strip().lower()
        if not h:
            continue
        if h == "*":
            rules.append("  return \"PROXY %s:%d; DIRECT\";" % (host, port))
            break
        if "*" in h:
            import re as _re
            suffix = h.replace("*.", "")
            rx = r"^(.+\\.)?" + _re.escape(suffix).replace(r"\*", "[^.]+") + r"$"
            rules.append("  if (/%s/i.test(host)) return \"PROXY %s:%d; DIRECT\";" % (
                rx.replace("/", r"\/"), host, port))
        else:
            esc = h.replace('"', '\\"')
            rules.append('  if (host === "%s" || dnsDomainIs(host, ".%s")) return "PROXY %s:%d; DIRECT";'
                         % (esc, esc, host, port))
    if not rules:
        rules = ['  return "PROXY %s:%d; DIRECT";' % (host, port)]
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


def _win_backup_and_set_pac(pac_uri):
    import winreg
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0,
                        winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
        names = ("AutoConfigURL", "ProxyEnable", "ProxyServer", "ProxyOverride")
        backup = _read_json(BACKUP_PATH, None)
        if not isinstance(backup, dict) or "original" not in backup:
            original = {}
            for n in names:
                try:
                    val, typ = winreg.QueryValueEx(key, n)
                    original[n] = {"exists": True, "value": val, "type": typ}
                except FileNotFoundError:
                    original[n] = {"exists": False}
            backup = {"original": original, "ca_thumbprints": []}
            _write_json(BACKUP_PATH, backup)
        winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, pac_uri)
        try:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        except Exception:
            pass
    _win_refresh()
    return {"ok": True, "pac_uri": pac_uri,
            "backup": {k: v for k, v in (backup.get("original") or {}).items()}}


def _win_restore_proxy():
    import winreg
    backup = _read_json(BACKUP_PATH, None)
    if not isinstance(backup, dict):
        return {"ok": True, "restored": False}
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0,
                            winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
            for n, info in (backup.get("original") or {}).items():
                if info.get("exists"):
                    typ = info.get("type") or winreg.REG_SZ
                    winreg.SetValueEx(key, n, 0, typ, info.get("value"))
                else:
                    try:
                        winreg.DeleteValue(key, n)
                    except FileNotFoundError:
                        pass
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    _win_refresh()
    return {"ok": True, "restored": True}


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
                                      int(state.get("port") or 18080)), encoding="utf-8")
        pac_uri = str(state.get("pac_url") or "").strip() or PAC_PATH.resolve().as_uri()
        out["pac"] = _win_backup_and_set_pac(pac_uri)
        out["pac_uri"] = pac_uri
        # CA 导入当前用户 Root（仅 Windows 有 certutil）
        cer = Path(state.get("ca_cer") or (Path(state.get("confdir") or "") / "mitmproxy-ca-cert.cer"))
        pem = Path(state.get("ca_cert") or "")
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
                _write_json(BACKUP_PATH, backup)
            out["ca_installed"] = r.returncode == 0
        else:
            out["ca_note"] = "CA 证书文件尚未生成（mproxy 首次启动后才会有）"
        out["ok"] = True
    except Exception as exc:
        out["error"] = str(exc)
    return out


def uninstall_windows_proxy():
    if sys.platform != "win32":
        return {"ok": True, "skipped": "non-windows"}
    out = {}
    backup = _read_json(BACKUP_PATH, {}) or {}
    for thumb in backup.get("ca_thumbprints") or []:
        try:
            r = subprocess.run(["certutil", "-user", "-delstore", "Root", str(thumb)],
                               capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=20)
            out.setdefault("ca_remove", []).append({"thumb": thumb, "rc": r.returncode})
        except Exception as exc:
            out.setdefault("ca_remove", []).append({"thumb": thumb, "error": str(exc)})
    out["registry"] = _win_restore_proxy()
    try:
        if BACKUP_PATH.exists():
            BACKUP_PATH.unlink()
    except Exception:
        pass
    return out


# ---------------- activate / deactivate ----------------

def active_state():
    return _read_json(ACTIVE_PATH, {}) or {}


def activate(root, state, hosts=None, install_system=True):
    root = Path(root).resolve()
    hosts = list(hosts or state.get("hosts") or [])
    host = state.get("host") or "127.0.0.1"
    port = int(state.get("port") or 18080)
    proxy_url = "http://%s:%d" % (host, port)
    active = {
        "schema": "apf-active-proxy/v1", "target": str(root), "host": host,
        "port": port, "proxy_url": proxy_url, "hosts": hosts,
        "ca_cert": _posix(state.get("ca_cert") or ""), "pid": state.get("pid"),
        "pac_port": state.get("pac_port"), "pac_url": state.get("pac_url") or "",
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    _write_json(ACTIVE_PATH, active)
    out = {"env_files": write_env_files(root, active), "python": install_sitecustomize(active),
           "curl": install_curl(active)}
    if install_system:
        out["system"] = install_windows_proxy(active, hosts) if sys.platform == "win32" else {"ok": True, "skipped": "non-windows"}
    out["active"] = str(ACTIVE_PATH)
    out["ok"] = bool((out.get("python") or {}).get("ok") or (out.get("curl") or {}).get("ok"))
    return out


def deactivate_all():
    out = {"curl": uninstall_curl(), "python": uninstall_sitecustomize()}
    if sys.platform == "win32":
        out["system"] = uninstall_windows_proxy()
    for p in (ACTIVE_PATH, PAC_PATH, HOOK_PY):
        try:
            if p.exists():
                p.unlink()
        except Exception:
            pass
    return out


def on_recorder_stopped(root):
    active = active_state()
    target = str(Path(root).resolve())
    if active and str(active.get("target") or "") and str(Path(active.get("target")).resolve()) != target:
        # 全局只维护一个 active 代理；停的不是当前 active 目标就不动钩子
        return {"ok": True, "kept_active_for": active.get("target")}
    return deactivate_all()


def hook_status():
    active = active_state()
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
    return {"active": active, "active_file": str(ACTIVE_PATH),
            "curl_managed": bool(curl_ok), "curlrc": str(curl_p),
            "curl_shim": shim.get("dir") or "",
            "sitecustomize_managed": site_files, "pac_exists": PAC_PATH.exists(),
            "backup_exists": BACKUP_PATH.exists()}