#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core.executor —— Action 调度；只负责选 adapter、过 policy、留 trace。"""
from datetime import datetime
from pathlib import Path

from .contracts import Observation
from .policy import Policy


class Executor:
    def __init__(self, adapters=None, policy=None):
        self.adapters = list(adapters or [])
        self.policy = policy

    def register(self, adapter):
        self.adapters.append(adapter)
        return self

    def execute(self, action, target, allow_write=False, dry_run=False):
        policy = self.policy or Policy(target, allow_write=allow_write)
        decision = policy.check(action)
        if not decision.allowed:
            return Observation(ok=False, kind=action.kind, error=decision.reason,
                               meta={"policy": decision.to_dict(), "dry_run": dry_run})
        if dry_run:
            return Observation(ok=True, kind=action.kind, meta={
                "dry_run": True, "policy": decision.to_dict(), "action": action.to_dict()})

        for adapter in self.adapters:
            if adapter.supports(action):
                try:
                    obs = adapter.execute(action, target, decision, policy)
                except Exception as e:
                    obs = Observation(ok=False, kind=action.kind,
                                      error="%s: %s" % (type(e).__name__, e))
                self._trace(target, action, obs)
                return obs
        obs = Observation(ok=False, kind=action.kind,
                          error="没有 adapter 支持 kind=%s" % action.kind)
        self._trace(target, action, obs)
        return obs

    def _trace(self, target, action, obs):
        p = Path(target.root) / "action-trace.jsonl"
        rec = {"ts": datetime.now().isoformat(timespec="seconds"),
               "action": action.to_dict(), "observation": obs.to_dict()}
        try:
            with p.open("a", encoding="utf-8") as f:
                import json
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:
            pass
