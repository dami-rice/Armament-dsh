# -*- coding: utf-8 -*-
"""运行环境与共享工作区入口：仓库根、解释器、配置、共享项目库只在这里解析。

统一配置（跨平台、跨 agent 共享同一个项目库）：
    ~/.apf/config.json          （可用 APF_CONFIG 覆盖文件位置）
    {
      "schema": "apf-config/v1",
      "workspace": "/path/to/shared-library",   # 项目库根（默认 ~/.apf/workspace）
      "app_home": "/path/to/Armament",          # 可选：共享框架代码目录
      "dashboard_port": 8799,
      "default_project": ""                     # 可选
    }

优先级：
    命令行 --target/--project
      > APF_TARGET / APF_PROJECT
      > APF_WORKSPACE（仅项目库根）
      > ~/.apf/config.json
      > legacy ~/.apf-dashboard.json 的首个 workspace
      > ~/.apf/workspace

APF_HOME   覆盖代码根（默认取本文件所在目录）
APF_PYTHON 覆盖解释器（默认 sys.executable）

所有会生成子进程命令的模块都从这里取 ROOT / PYTHON，避免写死
``python3`` 或某个人的绝对路径。
"""
from __future__ import annotations

import contextlib
import json
import hashlib
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(os.environ.get("APF_HOME") or Path(__file__).resolve().parent).resolve()
PYTHON = os.environ.get("APF_PYTHON") or sys.executable

CONFIG_SCHEMA = "apf-config/v1"
PROJECTS_SCHEMA = "apf-projects/v1"
DEFAULT_DASHBOARD_PORT = 8799


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _norm_path(value):
    return Path(str(value).strip()).expanduser().resolve()


# ---------------------------------------------------------------------------
# 配置文件
# ---------------------------------------------------------------------------

def config_dir():
    env = str(os.environ.get("APF_CONFIG_DIR") or "").strip()
    if env:
        return _norm_path(env)
    return _norm_path(Path.home() / ".apf")


def config_path():
    env = str(os.environ.get("APF_CONFIG") or "").strip()
    if env:
        return _norm_path(env)
    return config_dir() / "config.json"


def run_dir():
    return config_dir() / "run"


def dashboard_run_path():
    return run_dir() / "dashboard.json"


def load_config():
    """读取用户级统一配置；文件不存在或损坏时返回空 dict。"""
    path = config_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _atomic_write_text(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".%s." % path.name, suffix=".tmp",
                               dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp, str(path))
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def save_config(config):
    data = dict(config or {})
    data["schema"] = CONFIG_SCHEMA
    data["updated_at"] = _now()
    path = config_path()
    _atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    return data


def legacy_dashboard_config_path():
    return _norm_path(Path.home() / ".apf-dashboard.json")


def legacy_workspaces():
    """读取旧版 ~/.apf-dashboard.json 的 workspaces 列表（仅作兼容回退）。"""
    path = legacy_dashboard_config_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    raw = data.get("workspaces")
    if not isinstance(raw, list):
        return []
    out = []
    for item in raw:
        text = str(item or "").strip()
        if not text:
            continue
        try:
            p = _norm_path(text)
        except Exception:
            continue
        if p not in out:
            out.append(p)
    return out


# ---------------------------------------------------------------------------
# 统一路径：项目库根 / 框架根 / 仪表盘端口
# ---------------------------------------------------------------------------

def app_home():
    """共享框架代码目录：APF_HOME > config.app_home（有效时）> 当前副本 ROOT。"""
    env = str(os.environ.get("APF_HOME") or "").strip()
    if env:
        try:
            return _norm_path(env)
        except Exception:
            pass
    cfg = load_config()
    raw = str(cfg.get("app_home") or "").strip()
    if raw:
        try:
            p = _norm_path(raw)
            if p.is_dir() and ((p / "runtime_env.py").is_file()
                               or (p / "body.py").is_file()):
                return p
        except Exception:
            pass
    return ROOT


DRIFT_SCHEMA = "framework-drift/v1"
DRIFT_KEY_FILES = (
    "VERSION", "body.py", "body_api.py", "campaign.py", "runtime_http.py",
    "role_policy.py", "roles_runtime.py", "core/policy.py",
    "capture/guard.py", "capture/mitm_addon.py", "capture/recorder.py",
    "recon/coverage.py", "dashboard/static/app.js", "SKILL.md",
)


def _as_framework_root(path):
    """把候选路径归一为含 VERSION 的框架代码根（兼容 skill 副本下的 framework/）。"""
    try:
        p = Path(path).expanduser().resolve()
    except Exception:
        return None
    for cand in (p / "framework", p):
        try:
            if (cand / "VERSION").is_file() or (cand / "body.py").is_file():
                return cand
        except Exception:
            continue
    return None


def _file_sha256(path):
    try:
        h = hashlib.sha256()
        with Path(path).open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


def _default_drift_candidates():
    out = []
    try:
        la = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        out.append(la / "Doubao" / "User Data" / "Default" / ".doubao" /
                   "agent_mode" / "workspace" / ".user_skills" / "armament")
        out.append(Path.home() / ".workbuddy" / "skills" / "Armament")
        out.append(Path.home() / ".zcode" / "skills" / "armament")
    except Exception:
        pass
    return out


def framework_drift(paths=None):
    """检测当前框架副本与 app_home/常见 skill 副本是否一致（v8.4.0 P3-2）。

    只比较关键文件（VERSION + 主链路脚本）的 sha256，不扫用户产物。
    paths 显式给出时只检查 current + 这些路径（测试用）；未给出时检查
    config.app_home + APF_CHECK_COPIES + 常见 WorkBuddy/ZCode/豆包 skill 副本。
    """
    current = Path(__file__).resolve().parent
    configured_home = str(load_config().get("app_home") or "").strip()
    raw_candidates = []
    explicit = bool(paths is not None)
    if paths is not None:
        raw_candidates.extend(list(paths))
    else:
        env_copies = str(os.environ.get("APF_CHECK_COPIES") or "").strip()
        if env_copies:
            explicit = True
            raw_candidates.extend(x.strip() for x in env_copies.split(os.pathsep) if x.strip())
        else:
            if configured_home:
                raw_candidates.append(configured_home)
            raw_candidates.extend(_default_drift_candidates())
    candidates = [("current", current)]
    candidates.extend(("copy", p) for p in raw_candidates)
    seen = set()
    copies = []
    current_hashes = {rel: _file_sha256(current / rel) for rel in DRIFT_KEY_FILES}
    for kind, raw in candidates:
        root = _as_framework_root(raw)
        if root is None:
            if kind == "copy":
                copies.append({
                    "kind": kind, "input": str(raw), "framework_root": "",
                    "exists": False, "version": "", "same_version": False,
                    "missing": [], "drifted": [], "in_sync": False,
                    "reason": "目录不存在或不含 VERSION/body.py",
                })
            continue
        key = str(root)
        if os.name == "nt":
            key = key.casefold()
        if key in seen:
            continue
        seen.add(key)
        version = ""
        try:
            version = (root / "VERSION").read_text(encoding="utf-8").strip()
        except Exception:
            version = ""
        missing, drifted = [], []
        for rel in DRIFT_KEY_FILES:
            if _file_sha256(root / rel) != current_hashes.get(rel, ""):
                if not (root / rel).is_file():
                    missing.append(rel)
                else:
                    drifted.append(rel)
        same_version = bool(version and version == (
            (current / "VERSION").read_text(encoding="utf-8").strip()
            if (current / "VERSION").is_file() else ""))
        in_sync = same_version and not missing and not drifted
        copies.append({
            "kind": kind, "input": str(raw), "framework_root": str(root),
            "exists": True, "version": version, "same_version": same_version,
            "missing": missing, "drifted": drifted, "in_sync": bool(in_sync),
            "reason": "" if in_sync else "版本或关键文件哈希不一致",
        })
    others = [c for c in copies if c.get("kind") != "current"]
    current_version = ""
    try:
        current_version = (current / "VERSION").read_text(encoding="utf-8").strip()
    except Exception:
        current_version = ""
    in_sync_all = all(c.get("in_sync") for c in others)
    return {
        "schema": DRIFT_SCHEMA,
        "current_root": str(current),
        "current_version": current_version,
        "configured_app_home": configured_home,
        "checked": len(copies),
        "copies": copies,
        "in_sync": bool(in_sync_all),
        "advice": ("" if in_sync_all else
                   "发现框架副本漂移：把当前仓库根镜像同步到各副本的 framework/（robocopy /MIR），"
                   "同步 references/scripts/SKILL.md，然后重跑 preflight 与 doctor。"),
    }


def library_root():
    """共享项目库根：APF_WORKSPACE > config.workspace > legacy > ~/.apf/workspace。"""
    env = str(os.environ.get("APF_WORKSPACE") or "").strip()
    if env:
        first = next((part.strip() for part in env.split(os.pathsep) if part.strip()), "")
        if first:
            try:
                return _norm_path(first)
            except Exception:
                pass
    cfg = load_config()
    raw = str(cfg.get("workspace") or "").strip()
    if raw:
        try:
            return _norm_path(raw)
        except Exception:
            pass
    legacy = legacy_workspaces()
    if legacy:
        return legacy[0]
    return config_dir() / "workspace"


def maybe_redirect(script=None):
    """若用户配置了共享 app_home 且与当前副本不同，透明切到共享框架执行同名脚本。

    这样同一台机器上多个 agent 的 skill 副本即使各自独立解压，实际运行的也是同一份
    共享框架代码（数据目录同样统一）。以下情况不重定向：
      - 环境变量 APF_HOME 已设置（调用方明确指定/已在共享框架内）；
      - APF_NO_HOME_REDIRECT=1（测试夹具隔离）；
      - 未配置 app_home / 目录失效 / 目标脚本不存在 / 目标就是当前文件。
    仅应在脚本入口（``if __name__ == "__main__"``）调用，返回 False 表示未重定向。
    """
    flag = str(os.environ.get("APF_NO_HOME_REDIRECT") or "").strip().lower()
    if flag in ("1", "true", "yes", "on"):
        return False
    if str(os.environ.get("APF_HOME") or "").strip():
        return False
    cfg = load_config()
    raw = str(cfg.get("app_home") or "").strip()
    if not raw:
        return False
    try:
        home = _norm_path(raw)
    except Exception:
        return False
    try:
        if home == ROOT or not home.is_dir():
            return False
    except Exception:
        return False
    name = ""
    if script:
        try:
            name = Path(script).name
        except Exception:
            name = ""
    if not name:
        name = Path(sys.argv[0]).name
    target = home / name
    if not target.is_file():
        return False
    try:
        if script and Path(script).resolve() == target.resolve():
            return False
        if not script and Path(sys.argv[0]).resolve() == target.resolve():
            return False
    except Exception:
        pass
    # 防降级保护（2026-12-22）：app_home 若还指向旧仓库，透明重定向会让新插件
    # 静默执行旧代码（例如旧 body.py 不认 BODY_ROLE_PID=self，verify 直接 int 报错）。
    # 目标脚本或 runtime_env.py 明显旧于当前副本时，拒绝重定向并告警，除非显式
    # 设置 APF_ALLOW_STALE_REDIRECT=1。仍允许“目标更新”的共享升级场景。
    allow_stale = str(os.environ.get("APF_ALLOW_STALE_REDIRECT") or "").strip().lower()
    if allow_stale not in ("1", "true", "yes", "on"):
        try:
            src_main = Path(script).resolve() if script else Path(sys.argv[0]).resolve()
            checks = [(src_main, target)]
            cur_runtime = Path(__file__).resolve()
            old_runtime = home / cur_runtime.name
            if old_runtime.is_file():
                checks.append((cur_runtime, old_runtime))
            stale = []
            for src, dst in checks:
                try:
                    sm = float(src.stat().st_mtime)
                    dm = float(dst.stat().st_mtime)
                except Exception:
                    continue
                if sm - dm > 1.0:
                    stale.append(str(dst))
            if stale:
                sys.stderr.write(
                    "[apf] 已拒绝透明重定向到较旧的框架副本：%s\n"
                    "[apf] 当前执行：%s\n"
                    "[apf] 请更新 ~/.apf/config.json 的 app_home 指向当前框架，"
                    "或设置 APF_ALLOW_STALE_REDIRECT=1 强制启用。\n"
                    % (stale[0], src_main))
                sys.stderr.flush()
                return False
        except Exception:
            pass
    env = os.environ.copy()
    env["APF_HOME"] = str(home)
    env["APF_PYTHON"] = PYTHON
    argv = [PYTHON, str(target)] + list(sys.argv[1:])
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:
        pass
    try:
        rc = subprocess.call(argv, env=env)
    except Exception:
        return False
    raise SystemExit(rc)


def dashboard_port(default=DEFAULT_DASHBOARD_PORT):
    env = str(os.environ.get("APF_DASHBOARD_PORT") or "").strip()
    candidates = [env]
    cfg = load_config()
    candidates.append(str(cfg.get("dashboard_port") or "").strip())
    for raw in candidates:
        if not raw:
            continue
        try:
            port = int(raw)
            if 1 <= port <= 65535:
                return port
        except (TypeError, ValueError):
            continue
    return int(default)


def default_project():
    cfg = load_config()
    return str(cfg.get("default_project") or "").strip()


def ensure_config(workspace=None, app_home_path=None, dashboard_port_value=None,
                  default_project_name=None, adopt_legacy=True):
    """幂等创建/更新用户级配置，返回最新配置 dict。

    已有配置字段不会被覆盖，除非显式传入对应参数。
    """
    cfg = dict(load_config())
    if workspace:
        ws = _norm_path(workspace)
    else:
        cur = str(cfg.get("workspace") or "").strip()
        legacy = legacy_workspaces() if adopt_legacy else []
        if cur:
            ws = _norm_path(cur)
        elif legacy:
            ws = legacy[0]
        else:
            ws = config_dir() / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    cfg["workspace"] = str(ws)

    if app_home_path:
        home = _norm_path(app_home_path)
    else:
        cur_home = str(cfg.get("app_home") or "").strip()
        if cur_home:
            try:
                p = _norm_path(cur_home)
                home = p if p.is_dir() else ROOT
            except Exception:
                home = ROOT
        else:
            home = ROOT
    cfg["app_home"] = str(home)

    if dashboard_port_value is not None:
        port = int(dashboard_port_value)
        if not (1 <= port <= 65535):
            raise ValueError("dashboard_port 必须在 1..65535 之间")
        cfg["dashboard_port"] = port
    elif "dashboard_port" not in cfg:
        cfg["dashboard_port"] = DEFAULT_DASHBOARD_PORT

    if default_project_name is not None:
        cfg["default_project"] = str(default_project_name or "").strip()

    save_config(cfg)
    ensure_library(ws)
    return cfg


# ---------------------------------------------------------------------------
# 项目登记（projects.json，带跨进程文件锁）
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def file_lock(path, timeout=5.0, stale=60.0):
    """轻量跨平台文件锁（O_CREAT|O_EXCL）。超时会抛 TimeoutError。"""
    lock = Path(path)
    lock.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.time() + max(0.1, float(timeout))
    fd = None
    while fd is None:
        try:
            fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, str(os.getpid()).encode("ascii", "ignore"))
            except OSError:
                pass
        except FileExistsError:
            try:
                age = time.time() - lock.stat().st_mtime
                if age > float(stale):
                    lock.unlink()
                    continue
            except FileNotFoundError:
                continue
            except OSError:
                pass
            if time.time() >= deadline:
                raise TimeoutError("等待文件锁超时：%s" % lock)
            time.sleep(0.05)
    try:
        yield lock
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            lock.unlink()
        except OSError:
            pass


def projects_manifest_path(workspace=None):
    ws = _norm_path(workspace) if workspace else library_root()
    return ws / "projects.json"


def _empty_manifest():
    return {"schema": PROJECTS_SCHEMA, "roots": [], "projects": []}


def read_projects_manifest(workspace=None):
    """读取 <workspace>/projects.json；不存在/损坏时返回空 manifest。"""
    path = projects_manifest_path(workspace)
    data = {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            data = raw
    except Exception:
        data = {}
    roots = []
    raw_roots = data.get("roots")
    if isinstance(raw_roots, list):
        roots = [str(x).strip() for x in raw_roots if str(x or "").strip()]
    projects = []
    raw_projects = data.get("projects")
    if isinstance(raw_projects, list):
        for item in raw_projects:
            if not isinstance(item, dict):
                continue
            p = str(item.get("path") or "").strip()
            n = str(item.get("name") or "").strip()
            if p or n:
                projects.append({"name": n or Path(p).name, "path": p})
    return {"schema": PROJECTS_SCHEMA, "roots": roots, "projects": projects}


def _manifest_entry_path(raw, ws):
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        p = Path(text).expanduser()
        if not p.is_absolute():
            p = Path(ws) / p
        return p.resolve()
    except Exception:
        return None


def ensure_library(workspace=None):
    """确保共享库目录与 projects.json 存在（幂等、带锁）。"""
    ws = _norm_path(workspace) if workspace else library_root()
    ws.mkdir(parents=True, exist_ok=True)
    manifest_path = ws / "projects.json"
    if not manifest_path.exists():
        with file_lock(ws / ".projects.lock"):
            if not manifest_path.exists():
                _atomic_write_text(
                    manifest_path,
                    json.dumps(_empty_manifest(), ensure_ascii=False, indent=2) + "\n",
                )
    return ws


def register_project(path, name=None, workspace=None):
    """把项目登记进 <workspace>/projects.json（原子写 + 文件锁）。"""
    ws = _norm_path(workspace) if workspace else library_root()
    ws.mkdir(parents=True, exist_ok=True)
    target = Path(path).expanduser().resolve()
    slug = str(name or target.name).strip() or target.name
    lock = ws / ".projects.lock"
    with file_lock(lock):
        manifest = read_projects_manifest(ws)
        roots = list(manifest.get("roots") or [])
        seen = set()
        for raw in roots:
            p = _manifest_entry_path(raw, ws)
            if p is not None:
                seen.add(os.path.normcase(str(p)))
        key = os.path.normcase(str(target))
        if key not in seen:
            roots.append(str(target))
        projects = []
        replaced = False
        for item in manifest.get("projects") or []:
            ip = _manifest_entry_path(item.get("path"), ws)
            ikey = os.path.normcase(str(ip)) if ip is not None else ""
            if ikey == key or str(item.get("name") or "").strip() == slug:
                if not replaced:
                    projects.append({"name": slug, "path": str(target)})
                    replaced = True
                continue
            projects.append(item)
        if not replaced:
            projects.append({"name": slug, "path": str(target)})
        data = {
            "schema": PROJECTS_SCHEMA,
            "roots": roots,
            "projects": projects,
        }
        _atomic_write_text(
            ws / "projects.json",
            json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        )
    return data


# ---------------------------------------------------------------------------
# 项目发现与解析
# ---------------------------------------------------------------------------

def _project_last_active(path):
    """粗略取项目最近活跃时间（秒），用于默认 target 排序。"""
    p = Path(path)
    best = 0.0
    for name in ("state.db", "target.json", "probe-ledger.jsonl", "action-trace.jsonl"):
        fp = p / name
        try:
            if fp.exists():
                best = max(best, fp.stat().st_mtime)
        except OSError:
            pass
    if not best:
        try:
            best = p.stat().st_mtime
        except OSError:
            best = 0.0
    return best


def list_projects(workspace=None):
    """返回共享库内已初始化项目列表（按最近活跃降序）。"""
    ws = _norm_path(workspace) if workspace else library_root()
    candidates = []
    seen = set()

    def add(p):
        if p is None:
            return False
        try:
            raw = Path(p).expanduser()
            # 先做便宜的 is_dir + target.json 存在性检查，避免对大量非项目子目录
            # 逐个 resolve()（Windows 上 getfinalpathname 每次约 0.4ms）。
            if not raw.is_dir() or not (raw / "target.json").is_file():
                return False
            rp = raw.resolve()
        except Exception:
            return False
        key = os.path.normcase(str(rp))
        if key in seen:
            return True
        seen.add(key)
        candidates.append({
            "name": rp.name,
            "path": str(rp),
            "last_active": _project_last_active(rp),
        })
        return True

    if ws.is_dir() and not add(ws):
        try:
            for child in sorted(ws.iterdir()):
                if child.is_dir() and child.name not in ("_trash", ".git", "__pycache__", "node_modules"):
                    add(child)
        except OSError:
            pass
    manifest = read_projects_manifest(ws)
    for raw in manifest.get("roots") or []:
        root = _manifest_entry_path(raw, ws)
        if root is None or not root.is_dir():
            continue
        if not add(root):
            try:
                for child in sorted(root.iterdir()):
                    if child.is_dir() and child.name not in ("_trash", ".git", "__pycache__", "node_modules"):
                        add(child)
            except OSError:
                pass
    for item in manifest.get("projects") or []:
        p = _manifest_entry_path(item.get("path"), ws)
        if p is not None and p.is_dir():
            if not add(p):
                try:
                    for child in sorted(p.iterdir()):
                        if child.is_dir() and child.name not in ("_trash", ".git", "__pycache__", "node_modules"):
                            add(child)
                except OSError:
                    pass
    candidates.sort(key=lambda x: (-x.get("last_active", 0), x.get("name", "")))
    return candidates


def find_project(name, workspace=None):
    """按项目目录名 / manifest 名查找项目目录；找不到返回 None。"""
    raw = str(name or "").strip()
    if not raw:
        return None
    ws = _norm_path(workspace) if workspace else library_root()
    # 1) 直接位于共享库下的一层目录（含尚未初始化的新项目 slug）
    direct = ws / raw
    if direct.is_dir():
        return direct.resolve()
    key = raw.lower()
    # manifest 里登记的项目显示名
    manifest = read_projects_manifest(ws)
    for item in manifest.get("projects") or []:
        if str(item.get("name") or "").lower() == key:
            p = _manifest_entry_path(item.get("path"), ws)
            if p is not None and p.is_dir():
                return p
    for item in list_projects(ws):
        if str(item.get("name") or "").lower() == key:
            return Path(item["path"]).resolve()
    # 2) manifest roots 自身的 basename
    for raw_root in manifest.get("roots") or []:
        p = _manifest_entry_path(raw_root, ws)
        if p is not None and p.name.lower() == key:
            return p
    return None


def resolve_target_arg(target=None, project=None, workspace=None):
    """把 --target / --project / 环境变量解析成绝对路径。

    规则：
      - --project / APF_PROJECT：项目 slug（共享库下）或显式路径；
      - 绝对路径、./、../、带目录分隔符的相对路径：保持原有 cwd 语义；
      - 裸名字（slug）：优先解析到共享项目库；若共享库下不存在但 cwd 下同名目录
        已存在，则沿用 cwd（兼容旧用法）；否则返回共享库下待创建路径。
    """
    ws = _norm_path(workspace) if workspace else library_root()
    if project is not None and str(project).strip():
        raw = str(project).strip()
        p = Path(raw).expanduser()
        if p.is_absolute():
            return p.resolve()
        if raw.startswith(("./", ".\\", "../", "..\\")) or ("/" in raw or "\\" in raw):
            return p.resolve()
        found = find_project(raw, ws)
        if found is not None:
            return found
        return (ws / raw).resolve()

    raw = str(target or "").strip()
    if not raw:
        env_tgt = str(os.environ.get("APF_TARGET") or "").strip()
        if env_tgt:
            raw = env_tgt
        else:
            env_proj = str(os.environ.get("APF_PROJECT") or "").strip()
            if env_proj:
                return resolve_target_arg(project=env_proj, workspace=ws)
            return None
    p = Path(raw).expanduser()
    if p.is_absolute():
        return p.resolve()
    if raw.startswith(("./", ".\\", "../", "..\\")):
        return p.resolve()
    if "/" in raw or "\\" in raw:
        return p.resolve()
    found = find_project(raw, ws)
    if found is not None:
        return found
    if p.exists():
        return p.resolve()
    return (ws / raw).resolve()


def ensure_project(name, workspace=None):
    """确保共享库下存在指定 slug 的项目目录（不写 target.json）。"""
    ws = ensure_library(workspace)
    p = resolve_target_arg(project=name, workspace=ws)
    p.mkdir(parents=True, exist_ok=True)
    return p


def is_within(path, parent):
    try:
        p = Path(path).expanduser().resolve()
        root = Path(parent).expanduser().resolve()
        return p == root or root in p.parents
    except Exception:
        return False


def is_in_library(path, workspace=None):
    """路径是否位于共享项目库根下。"""
    ws = _norm_path(workspace) if workspace else library_root()
    return is_within(path, ws)


# ---------------------------------------------------------------------------
# 仪表盘运行记录
# ---------------------------------------------------------------------------

def write_dashboard_run(info):
    path = dashboard_run_path()
    data = dict(info or {})
    data.setdefault("updated_at", _now())
    _atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    return path


def read_dashboard_run():
    try:
        data = json.loads(dashboard_run_path().read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


# ---------------------------------------------------------------------------
# workspace 边界与兼容入口
# ---------------------------------------------------------------------------

_WORKSPACE_ROOTS_CACHE = {"key": None, "val": None}


def workspace_roots():
    """target 目录允许落在的 workspace 根列表（v8.3.3 R5 / SO-3）。

    - 显式配置 APF_WORKSPACE（可用 os.pathsep 分隔多个）时只认它；
    - 未配置时允许：共享项目库根（~/.apf/config.json / legacy / 默认
      ~/.apf/workspace）、用户主目录、临时目录、当前工作目录、框架根。
      这样共享库与测试临时目录都可用，同时把 /etc、C:\\Windows 等系统位置
      挡在外面。生产/受限环境可显式设置 APF_WORKSPACE 收窄允许根。
    """
    import read_context
    key = "runtime_env.workspace_roots"
    hit = read_context.lookup(key)
    if hit is not read_context._MISSING:
        return hit
    env = str(os.environ.get("APF_WORKSPACE") or "").strip()
    # 缓存键覆盖显式 env、config_dir/env、cwd：热路径避免每次对 5~6 个根做 Path.resolve()。
    ckey = (env, str(os.environ.get("APF_CONFIG_DIR") or ""),
            str(os.environ.get("APF_HOME") or ""), str(Path.cwd()), str(Path.home()))
    if not env:
        try:
            ckey = ckey + (str(library_root()),)
        except Exception:
            pass
    if _WORKSPACE_ROOTS_CACHE["key"] == ckey and _WORKSPACE_ROOTS_CACHE["val"] is not None:
        val = _WORKSPACE_ROOTS_CACHE["val"]
        read_context.put(key, val)
        return val
    if env:
        out = []
        for part in env.split(os.pathsep):
            part = part.strip()
            if part:
                try:
                    out.append(Path(part).expanduser().resolve())
                except Exception:
                    pass
        if out:
            val = tuple(out)
            _WORKSPACE_ROOTS_CACHE["key"] = ckey
            _WORKSPACE_ROOTS_CACHE["val"] = val
            read_context.put(key, val)
            return val
    roots = []
    candidates = [library_root()]
    candidates.extend([Path.home(), Path(tempfile.gettempdir()), Path.cwd(), ROOT])
    for p in candidates:
        try:
            r = p.resolve()
            if r not in roots:
                roots.append(r)
        except Exception:
            pass
    val = tuple(roots)
    _WORKSPACE_ROOTS_CACHE["key"] = ckey
    _WORKSPACE_ROOTS_CACHE["val"] = val
    read_context.put(key, val)
    return val


def workspace_root():
    """向后兼容的单根入口：返回共享项目库根（或允许根列表首项）。"""
    try:
        return library_root()
    except Exception:
        roots = workspace_roots()
        return roots[0] if roots else ROOT