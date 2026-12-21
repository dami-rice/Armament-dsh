# -*- coding: utf-8 -*-
"""doctor.py —— P2-16：错误分层自检（gate / campaign / role / network）。

每层只回答“这层是否可用、失败时下一步修什么”，不把网络错误混成角色错误。
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import body_api  # noqa: E402
import campaign  # noqa: E402
import env_fingerprint  # noqa: E402
import roles_runtime  # noqa: E402
import target_paths  # noqa: E402


def _gate(target):
    try:
        res = body_api.can_close(target)
        hard = res.get("hard_reasons") or []
        # P3-2：can_close 的裁决字段是 close（旧代码读 can_close 恒假）；兼容两键。
        can = bool(res.get("close", res.get("can_close", False)))
        return {"layer": "gate", "ok": can,
                "blockers": hard[:8],
                "fix": [] if can else
                       ["先处理 hard_reasons；不要用 report 绕过"]}
    except Exception as exc:
        return {"layer": "gate", "ok": False, "blockers": [str(exc)],
                "fix": ["修 body can-close 报错；检查 target 文件完整性"]}


def _runtime():
    """P3-2：框架副本/app_home 漂移层（版本 + 关键文件哈希）。"""
    try:
        import runtime_env
        rep = runtime_env.framework_drift()
        drifted = []
        for c in rep.get("copies") or []:
            if c.get("kind") == "current":
                continue
            if not c.get("in_sync"):
                drifted.append({
                    "path": c.get("framework_root") or c.get("input") or "",
                    "version": c.get("version") or "",
                    "missing": c.get("missing") or [],
                    "drifted": c.get("drifted") or [],
                    "reason": c.get("reason") or "",
                })
        ok = bool(rep.get("in_sync"))
        return {"layer": "runtime", "ok": ok,
                "current_root": rep.get("current_root") or "",
                "current_version": rep.get("current_version") or "",
                "checked": rep.get("checked", 0),
                "drifted": drifted,
                "fix": [] if ok else
                       ["同步框架副本（robocopy 仓库根到各副本 framework /MIR，保留 _user_meta.json），"
                        "再跑 selftest_gate 与 doctor"]}
    except Exception as exc:
        return {"layer": "runtime", "ok": False, "drifted": [],
                "reason": str(exc),
                "fix": ["检查 runtime_env.py 与副本目录权限"]}


def _campaign(target):
    try:
        g = campaign.guard(target)
        return {"layer": "campaign", "ok": bool(g.get("ok")),
                "state": g.get("state"), "code": g.get("code") or "",
                "reason": g.get("reason") or "",
                "fix": [] if g.get("ok") else
                       ["body campaign resume/start；确认 STOP 是否人为触发"]}
    except Exception as exc:
        return {"layer": "campaign", "ok": False, "code": "CAMPAIGN_ERROR",
                "reason": str(exc), "fix": ["检查 campaign.json / ops 目录权限"]}


def _role(target):
    try:
        st = roles_runtime.status(target)
        missing = st.get("missing") or []
        return {"layer": "role", "ok": bool(st.get("ready") or st.get("can_probe")),
                "can_probe": bool(st.get("can_probe")),
                "can_verify": bool(st.get("can_verify")),
                "missing": missing,
                "fix": [] if st.get("can_probe") else
                       ["mission spawn-plan 后按卡 role hello；缺 Verifier 时按需再拉"]}
    except Exception as exc:
        return {"layer": "role", "ok": False, "missing": [str(exc)],
                "fix": ["先 mission spawn-plan；检查 role-plan.json"]}


def _network(target):
    try:
        scope = json.loads(Path(target_paths.scope_path(target)).read_text(encoding="utf-8"))
        hosts = [str(h if not isinstance(h, dict) else (h.get("host") or ""))
                 for h in (scope.get("hosts") or [])]
        hosts = [h for h in hosts if h]
        if not hosts:
            return {"layer": "network", "ok": False, "reason": "scope.hosts 为空",
                    "fix": ["target.py scope-add --host host:port"]}
        scheme = str(scope.get("scheme") or "https")
        fp = env_fingerprint.capture("%s://%s/" % (scheme, hosts[0]), timeout=3.0)
        ok = bool(fp.get("resolved_ip") or fp.get("tls_cert_sha256"))
        return {"layer": "network", "ok": ok, "host": hosts[0],
                "resolved_ip": fp.get("resolved_ip"),
                "tls_error": fp.get("tls_error"),
                "dns_error": fp.get("dns_error"),
                "fix": [] if ok else
                       ["检查 DNS/代理/出口；不要在没有连通性时把结果判成 ruled_out"]}
    except Exception as exc:
        return {"layer": "network", "ok": False, "reason": str(exc),
                "fix": ["检查 scope.json 与网络权限"]}


def run(target):
    layers = [_runtime(), _gate(target), _campaign(target), _role(target), _network(target)]
    return {"schema": "doctor/v1", "ok": all(x.get("ok") for x in layers),
            "layers": layers,
            "first_failure": next((x.get("layer") for x in layers if not x.get("ok")), "")}