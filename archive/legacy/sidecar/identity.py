# -*- coding: utf-8 -*-
"""sidecar 角色 token 签发器。

- 复用框架的 mission.spawn-plan 生成一次性 nonce；
- 不预签 token；supervisor 真正 spawn 某个槽位时才按 agent_id 换 token；
- Verifier 只有按需拉起时才签，保持“有漏洞才拉起”；
- token 只留在内存，不写 registry / events。
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

_ROOT_HINT = next((p for p in Path(__file__).resolve().parents if (p / "runtime_env.py").exists()), Path(__file__).resolve().parents[1])
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT, PYTHON  # noqa: E402

import roles_runtime  # noqa: E402


class RoleTokenError(RuntimeError):
    pass


def _parse_stdout(text: str) -> Dict[str, Any]:
    raw = str(text or "").strip()
    try:
        return json.loads(raw)
    except Exception:
        for line in reversed([x for x in raw.splitlines() if x.strip().startswith("{")]):
            try:
                return json.loads(line)
            except Exception:
                continue
    raise RoleTokenError("role hello 输出无法解析: %s" % raw[:500])


class RoleTokenBroker:
    def __init__(self, target: str, workers: int = 3, ttl: int = 1800,
                 python: str = "", enabled: bool = True):
        self.target = str(Path(target).resolve())
        self.workers = max(1, int(workers or 3))
        self.ttl = max(60, int(ttl or 1800))
        self.python = str(python or PYTHON)
        self.enabled = bool(enabled)
        self.cards: Dict[str, Dict[str, Any]] = {}
        self.tokens: Dict[str, str] = {}
        self.error = ""
        self.role_plan_id = ""

    def bootstrap(self, force: bool = False) -> bool:
        """生成 role plan；token 在真正 spawn 某个槽位时按需签发。"""
        if not self.enabled:
            return False
        try:
            # 已有有效 receipt 时不自动重签，避免把用户在用的角色全部踢掉。
            receipts = (roles_runtime.load_receipts(self.target).get("receipts") or {})
            valid = [k for k, v in receipts.items()
                     if isinstance(v, dict) and int(v.get("expires_at") or 0) > roles_runtime._now()]
            if valid and not force:
                self.error = ("已有有效 role receipt（%s）；未自动签发 token。"
                              "需要 sidecar 接管请用 --force-role-tokens" % ",".join(sorted(valid)))
                return False
            plan = roles_runtime.spawn_plan(self.target, ttl=self.ttl,
                                            workers=self.workers, force=force)
            self.role_plan_id = str(plan.get("role_plan_id") or "")
            self.cards = {str(c.get("role") or ""): c for c in (plan.get("cards") or [])}
            # 不预签：supervisor 真正 spawn 某个槽位时，才用该 agent_id 换 token。
            # 这样 Verifier 仍是按需拉起，agent 与 receipt 也能严格对上。
            return True
        except Exception as exc:
            self.error = str(exc)
            return False

    def token_for(self, role: str, agent: str = "") -> str:
        role = str(role or "")
        agent = str(agent or "")
        if not role:
            return ""
        key = "%s|%s" % (role, agent)
        if key in self.tokens:
            return self.tokens[key]
        card = self.cards.get(role)
        if not card:
            return ""
        try:
            token = self._hello(card, agent or str(card.get("agent_slot") or role))
        except RoleTokenError as exc:
            # 同一角色换了一代 agent：nonce 已消费时用 role rotate 重签该角色。
            text = str(exc)
            if "nonce" not in text and "绑定" not in text and "已消费" not in text:
                self.error = text
                return ""
            try:
                rotated = roles_runtime.rotate(self.target, role, agent=agent or None,
                                               ttl=self.ttl)
                card = dict(rotated.get("card") or {})
                card["base_role"] = "Verifier" if role == "Verifier" else (
                    "Planner" if role == "Planner" else "Worker")
                self.cards[role] = card
                token = self._hello(card, agent or str(card.get("agent_slot") or role))
            except Exception as exc2:
                self.error = str(exc2)
                return ""
        self.tokens[key] = token
        return token

    def _hello(self, card: Dict[str, Any], agent: str = "") -> str:
        role = str(card.get("role") or "")
        agent = str(agent or card.get("agent_slot") or role)
        nonce = str(card.get("nonce") or "")
        if not nonce:
            raise RoleTokenError("启动卡没有 nonce: %s" % role)
        argv = [self.python, str(ROOT / "body.py"),
                "--target", self.target,
                "--role", role,
                "role", "hello",
                "--role", role,
                "--agent", agent,
                "--nonce=%s" % nonce,
                "--session", str(card.get("role_plan_id") or self.role_plan_id)]
        proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        data = _parse_stdout(proc.stdout)
        if proc.returncode != 0 or not data.get("ok"):
            raise RoleTokenError("role hello 失败 %s: %s"
                                  % (role, data.get("error") or data.get("reason") or proc.stderr))
        token = str(data.get("token") or "")
        if not token:
            raise RoleTokenError("role hello 没有返回 token: %s" % role)
        return token

    def status(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "role_plan_id": self.role_plan_id,
            "roles": sorted(self.cards),
            "issued": sorted(set(k.split("|", 1)[0] for k in self.tokens)),
            "error": self.error,
        }
