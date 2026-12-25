#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core.contracts —— 通用 AI 渗透 runtime 的最小契约

这里不出现任何产品名、协议名、SRC 名称。执行器只认这些对象：

  Target       一次授权范围（root/scope/凭证挂载点）
  Action       要做的一件事（http / probe / local / gate / custom）
  Observation  做完之后看到什么（状态、响应、证据路径、错误）
  PolicyDecision 这件事在当前 scope 下允不允许做

Target-specific 的东西放在 adapters/ 和 target pack，不放这里。
"""
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class Target:
    root: Path
    scope: Dict[str, Any] = field(default_factory=dict)
    name: str = ""
    manifest: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_path(cls, root):
        root = Path(root)
        scope = {}
        manifest = {}
        mpath = root / "target.json"
        scope_file = "scope.json"
        if mpath.exists():
            try:
                manifest = json.loads(mpath.read_text(encoding="utf-8"))
            except Exception as exc:
                raise ValueError("target.json 不是合法 JSON：%s" % str(exc)[:120])
            if not isinstance(manifest, dict):
                raise ValueError("target.json 不是合法 JSON 对象")
            raw_sf = manifest.get("scope")
            if isinstance(raw_sf, str) and raw_sf.strip():
                scope_file = raw_sf.strip()
        sp = root / scope_file
        if sp.exists():
            try:
                scope = json.loads(sp.read_text(encoding="utf-8"))
            except Exception as exc:
                raise ValueError("scope 文件不是合法 JSON：%s" % str(exc)[:120])
            if not isinstance(scope, dict):
                raise ValueError("scope 文件不是合法 JSON 对象")
            if scope.get("schema_version") == "scope/v4":
                import scope_schema as _ss
                _norm_v4 = _ss.normalize_scope(scope)
                _view_v4 = _ss.legacy_view_for_target_scope(_norm_v4)
                _merged = dict(scope)
                _merged.update(_view_v4)
                scope = _merged
        elif mpath.exists() or (root / "graph.jsonl").exists():
            scope = {"hosts": [], "_missing_scope_file": True}
        name = manifest.get("name") if isinstance(manifest.get("name"), str) else ""
        return cls(root=root, scope=scope,
                   name=name or root.name,
                   manifest=manifest)

    @property
    def hosts(self):
        # v8.1.3 P0-6r：hosts[] 允许是字符串（v2）或对象（v3：
        # {host, include_paths, exclude_paths, methods, roles}）。
        out = []
        h_list = self.scope.get("hosts") if isinstance(self.scope, dict) else []
        for h in (h_list if isinstance(h_list, list) else []):
            if isinstance(h, dict):
                value = h.get("host") or h.get("hostname") or ""
            else:
                value = h
            value = str(value or "").strip().lower()
            if value:
                out.append(value)
        return out

    @property
    def host_entries(self):
        """v3 视图：把字符串 host 也归一成对象，调用方不用分支。"""
        out = []
        h_list = self.scope.get("hosts") if isinstance(self.scope, dict) else []
        for h in (h_list if isinstance(h_list, list) else []):
            if isinstance(h, dict):
                item = dict(h)
                item["host"] = str(item.get("host") or item.get("hostname") or "").lower()
            else:
                item = {"host": str(h or "").lower()}
            if item["host"]:
                out.append(item)
        return out


@dataclass
class Action:
    """一个可审计动作；params 由 adapter 解释，core 不解释具体协议。"""
    id: str
    kind: str                    # http / probe / local / gate / custom
    params: Dict[str, Any] = field(default_factory=dict)
    budget: int = 0
    description: str = ""

    def to_dict(self):
        return {"id": self.id, "kind": self.kind, "params": self.params,
                "budget": self.budget,
                "description": self.description}


@dataclass
class Observation:
    ok: bool
    kind: str
    status: Optional[int] = None
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    evidence: str = ""
    error: str = ""
    meta: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self, body_limit=4000):
        return {
            "ok": self.ok, "kind": self.kind, "status": self.status,
            "headers": dict(self.headers),
            "body": (self.body or "")[:body_limit],
            "evidence": self.evidence, "error": self.error,
            "meta": dict(self.meta),
        }


@dataclass
class PolicyDecision:
    allowed: bool
    reason: str = ""
    remaining_budget: Optional[int] = None
    code: str = "OK"
    hint: str = ""
    checks: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self):
        # v8.3.3 R3（GT-5）：拒绝码同时带 fix（可直接执行的命令或改法），
        # 与 hint 同源；旧消费者读 hint 不受影响。
        return {"allowed": self.allowed, "reason": self.reason,
                "remaining_budget": self.remaining_budget,
                "code": self.code, "hint": self.hint,
                "fix": self.hint,
                "checks": list(self.checks)}
