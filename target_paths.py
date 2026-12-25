#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""target_paths —— target 目录布局的唯一约定。

只做路径，不读内容、不判断目标。所有模块都从这里取路径，
避免每个脚本各自拼 ``evidence/...`` 导致布局漂移。
"""
from functools import lru_cache
from pathlib import Path

import read_context

MANIFEST = "target.json"
SCOPE = "scope.json"
PROFILE = "frontier-profile.json"
STATE = "state.db"
MISSION = "MISSION.md"
MISSION_JSON = "mission.json"
ROLE_PLAN = "role-plan.json"
ROLE_RECEIPTS = "roles.json"
TRAFFIC = "traffic.jsonl"
LEDGER = "probe-ledger.jsonl"
TRACE = "action-trace.jsonl"
CHECKPOINT = "checkpoint.json"
FINDINGS = "findings.json"


def _p(target):
    """接受 path 或 core.contracts.Target；只取根目录。

    注意不能用 ``getattr(target, "root", ...)``：pathlib.Path 本身有 .root
    属性（绝对路径返回 "/"），会把 target 目录吃掉。
    """
    import os
    if isinstance(target, (str, os.PathLike)):
        return Path(target)
    return Path(target.root)


OWNER = ".apf-owner"


def _check_workspace(resolved):
    """v8.3.3 R5 SO-3：target resolve 后必须落在 workspace 根下。"""
    try:
        import runtime_env
        roots = runtime_env.workspace_roots()
    except Exception:
        roots = ()
    if not roots:
        return
    for r in roots:
        try:
            if resolved == r or r in resolved.parents:
                return
        except Exception:
            continue
    raise ValueError(
        "TARGET_OUTSIDE_WORKSPACE: target 目录 %s 不在 workspace 根 %s 下；"
        "请把 target 放进共享项目库（默认 ~/.apf/workspace，可用 --project <slug>），"
        "或设置 APF_WORKSPACE 显式指定允许根"
        % (resolved, ", ".join(str(x) for x in roots)))


def resolve_target_arg(target=None, project=None):
    """统一解析 --target / --project / APF_* 到绝对路径（见 runtime_env）。"""
    import runtime_env
    return runtime_env.resolve_target_arg(target=target, project=project)


_RESOLVE_CACHE = {}


def target_dir(target):
    # 读上下文内复用：一次快照里各模块会对同一 target 调几十次，
    # 每次 resolve()+workspace 校验在 Windows 上都很贵。
    key = ("target_paths.target_dir", read_context.target_key(target))
    hit = read_context.lookup(key)
    if hit is not read_context._MISSING:
        return hit
    p = _p(target)
    import os
    rkey = (str(p), "" if p.is_absolute() else os.getcwd())
    resolved = _RESOLVE_CACHE.get(rkey)
    if resolved is None:
        try:
            resolved = p.resolve()
        except Exception as exc:
            raise ValueError("TARGET_PATH_INVALID: %s (%s)" % (p, exc))
        if len(_RESOLVE_CACHE) > 2048:
            _RESOLVE_CACHE.clear()
        _RESOLVE_CACHE[rkey] = resolved
    # 每次仍执行 workspace 边界校验（workspace_roots 内部已按 env 缓存，开销微秒级）。
    _check_workspace(resolved)
    read_context.put(key, p)
    return p


def owner_path(target):
    return _p(target) / OWNER


def ensure_owner(target):
    """写 .apf-owner（已存在不覆盖）；返回绝对路径字符串。"""
    import json as _json
    import os as _os
    import time as _time
    root = _p(target).resolve()
    root.mkdir(parents=True, exist_ok=True)
    p = root / OWNER
    if not p.exists():
        data = {
            "schema": "apf-owner/v1",
            "target": root.name,
            "root": str(root),
            "framework": "armament",
            "pid": _os.getpid(),
            "created_at": _time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        tmp = p.with_name("%s.tmp.%d" % (p.name, _os.getpid()))
        tmp.write_text(_json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                       encoding="utf-8")
        _os.replace(tmp, p)
    return str(p)


def manifest_path(target):
    return _p(target) / MANIFEST


def scope_path(target):
    return _p(target) / SCOPE


def profile_path(target):
    return _p(target) / PROFILE


def state_path(target):
    return _p(target) / STATE


def mission_path(target):
    return _p(target) / MISSION


def mission_json_path(target):
    return _p(target) / MISSION_JSON


def role_plan_path(target):
    return _p(target) / ROLE_PLAN


def role_receipts_path(target):
    return _p(target) / ROLE_RECEIPTS


def traffic_path(target):
    return _p(target) / TRAFFIC


def ledger_path(target):
    return _p(target) / LEDGER


def trace_path(target):
    return _p(target) / TRACE


def evidence_dir(target, kind="action"):
    return _p(target) / "evidence" / kind


def checkpoint_path(target):
    return _p(target) / CHECKPOINT


class PathEscapeError(ValueError):
    """证据路径越出 target 根目录。"""


def safe_rel(target, rel, must_exist=False):
    """把证据引用规范成 target 内相对路径；越界/非法一律拒绝。

    允许写绝对路径，但解析后必须仍在 target 根目录内；符号链接按真实路径
    判断。返回 POSIX 风格相对路径，便于跨平台落库。
    """
    if rel is None or str(rel).strip() == "":
        return ""
    root = _resolved_root(str(target))
    raw = str(rel).strip()
    p = Path(raw)
    if not p.is_absolute():
        relpath = _safe_rel_relative(str(root), raw)
        if must_exist and not (root / relpath).exists():
            raise FileNotFoundError(raw)
        return relpath
    cand = p.resolve()
    try:
        relpath = cand.relative_to(root)
    except ValueError:
        raise PathEscapeError(
            "EVIDENCE_PATH_ESCAPE: %s 不在 target 根目录 %s 内" % (rel, root))
    if must_exist and not cand.exists():
        raise FileNotFoundError(str(rel))
    return relpath.as_posix()


@lru_cache(maxsize=256)
def _resolved_root(root_str):
    return Path(root_str).resolve()


@lru_cache(maxsize=8192)
def _safe_rel_relative(root_str, rel_str):
    root = Path(root_str)
    cand = (root / Path(rel_str)).resolve()
    try:
        relpath = cand.relative_to(root)
    except ValueError:
        raise PathEscapeError(
            "EVIDENCE_PATH_ESCAPE: %s 不在 target 根目录 %s 内" % (rel_str, root))
    return relpath.as_posix()
