#!/usr/bin/env python3
"""check_roles.py —— 角色可见性验收门（先于 host next 主循环）。

用法: python check_roles.py <target_dir>

角色 agent 名由框架生成，规则见 roles_runtime._slot()：
    "<role.lower()>-<VERSION 去点>"  例如 8.3.1 -> planner-832 / worker-1-832
版本升级后后缀自动变化，所以本脚本从 framework/VERSION 现算，不写死。

v8.1.1 P9：两种 role_mode
  team（默认）：四角色必须在对话列表或 organizer 的 task progress 中可见/可核验，agent 名与当前版本一致。
  solo：平台配额只允许 1 个 organizer 时的合规降级。不要求对话可见，
        但必须有进程隔离证据（roles.json 的 bound_pid 或 .sidecar/agents.json
        的 running 记录，且 PID 确实活着）。输出 degraded: true，退出码 0。
        没有 solo 声明或没有任何绑定 → 仍然退出 1，不许拿 solo 当默认。

退出码:
  0 = team 四角色合规，或 solo 有进程隔离证据（degraded）
  1 = 缺角色 / 名字不合规 / solo 但无任何绑定（不得发包）
  2 = 缺 roles.json（还没执行 mission bootstrap）或读不到 VERSION
"""
import json
import os
import sys
import time
from pathlib import Path

ROLES = ["Planner", "Worker-1", "Worker-2", "Verifier"]


def _version_digits(skill_root):
    vp = Path(skill_root) / "framework" / "VERSION"
    if not vp.is_file():
        vp = Path(skill_root) / "VERSION"  # 兼容 GitHub 仓库源码布局
    ver = vp.read_text(encoding="utf-8").strip()
    digits = "".join(ch for ch in ver if ch.isdigit())
    if not digits:
        raise ValueError("VERSION 里没有数字: %r" % ver)
    return digits, ver


def _pid_alive(pid):
    """保守判断 PID 是否还活着。Windows 用 OpenProcess，绝不用 os.kill(pid,0)。"""
    try:
        pid = int(pid or 0)
    except Exception:
        return False
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            h = ctypes.windll.kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not h:
                return False
            code = ctypes.c_ulong()
            ok = ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code))
            ctypes.windll.kernel32.CloseHandle(h)
            return bool(ok) and code.value == STILL_ACTIVE
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def _role_mode(target):
    try:
        data = json.loads((Path(target) / "target.json").read_text(encoding="utf-8"))
    except Exception:
        return "team", {}
    return str(data.get("role_mode") or "team").strip().lower(), data


def _sidecar_pids(target):
    p = Path(target) / ".sidecar" / "agents.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return []
    out = []
    for rec in (data.get("agents") or {}).values():
        if not isinstance(rec, dict) or str(rec.get("status") or "") != "running":
            continue
        pid = rec.get("pid")
        if _pid_alive(pid):
            out.append({"agent_id": rec.get("agent_id") or "",
                        "role": rec.get("role") or "", "pid": int(pid),
                        "source": ".sidecar/agents.json"})
    return out


def _load_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _iso_epoch(text):
    s = str(text or "").strip()
    if not s:
        return 0
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return int(time.mktime(time.strptime(s[:19], fmt)))
        except Exception:
            pass
    try:
        from datetime import datetime
        return int(datetime.fromisoformat(s).timestamp())
    except Exception:
        return 0


def _plan_roles(plan, target):
    """从 role-plan.json 推导应到岗角色；老 target 无 plan 时退回旧四角色。"""
    if not isinstance(plan, dict) or not plan.get("role_plan_id"):
        return list(ROLES), "legacy-fallback"
    workers = [str(x) for x in (plan.get("workers") or []) if str(x).strip()] or ["Worker"]
    if "verifiers" in plan:
        verifiers = [str(x) for x in (plan.get("verifiers") or []) if str(x).strip()]
    else:
        verifiers = ["Verifier"]
    if not verifiers:
        verifiers = ["Verifier"]
    roles = ["Planner"] + workers + verifiers
    seen = set()
    return [r for r in roles if not (r in seen or seen.add(r))], "role-plan"


def _solo_bindings(target, receipts):
    """solo 模式下的隔离证据：收据 bound_pid 活着，或 sidecar 有活着进程。"""
    out = []
    for role, rec in (receipts or {}).items():
        if not isinstance(rec, dict):
            continue
        pid = rec.get("bound_pid")
        if _pid_alive(pid):
            out.append({"role": role, "agent": rec.get("agent") or "",
                        "pid": int(pid), "source": "roles.json"})
    out.extend(_sidecar_pids(target))
    return out


def main():
    if len(sys.argv) < 2:
        print("usage: python check_roles.py <target_dir>")
        return 2
    target = Path(sys.argv[1])
    path = target / "roles.json"
    if not path.exists():
        print("[FAIL] 缺 roles.json：还没执行 mission bootstrap")
        return 2
    skill_root = Path(__file__).resolve().parent.parent
    try:
        digits, ver = _version_digits(skill_root)
    except Exception as exc:
        print("[FAIL] 读不到框架版本: %s" % exc)
        return 2
    print("框架 VERSION=%s -> agent 后缀=%s" % (ver, digits))

    data = json.loads(path.read_text(encoding="utf-8"))
    receipts = data.get("receipts") or {}
    receipts_plan_id = str(data.get("role_plan_id") or "")
    mode, _manifest = _role_mode(target)
    print("role_mode=%s" % mode)

    if mode == "solo":
        binds = _solo_bindings(target, receipts)
        for b in binds:
            print("  binding role=%-10s pid=%-6s source=%s"
                  % (str(b.get("role") or b.get("agent_id")), b.get("pid"), b.get("source")))
        if not binds:
            print("[FAIL] solo 模式但没有任何活着的 PID 绑定（roles.json.bound_pid 或 "
                  ".sidecar/agents.json）；solo 不是免检，必须能证明进程隔离")
            return 1
        print("\n[PASS-DEGRADED] solo：%d 个 PID 绑定可证明隔离；角色未在对话可见"
              % len(binds))
        print(json.dumps({"schema": "check-roles/v1", "ok": True, "degraded": True,
                          "role_mode": "solo", "visible_agents": 0,
                          "bindings": binds}, ensure_ascii=False))
        return 0

    plan = _load_json(target / "role-plan.json", {}) or {}
    roles, roles_source = _plan_roles(plan, target)
    cards_doc = _load_json(target / "state" / "role-cards.json", {}) or {}
    cards_exists = (target / "state" / "role-cards.json").exists()
    cards = cards_doc.get("cards") if isinstance(cards_doc, dict) and isinstance(cards_doc.get("cards"), dict) else {}
    cards_source = "file" if cards_exists else "plan-fallback"
    try:
        stale_after = max(120, int(os.environ.get("APF_ROLE_STALE_SECONDS") or 900))
    except Exception:
        stale_after = 900
    now = time.time()
    print("roles_source=%s stale_after=%ss cards_source=%s" % (roles_source, stale_after, cards_source))

    problems = []
    warnings = []
    visible = 0
    liveness = {}
    slot_report = {}
    seen_agents = {}
    plan_nonces = plan.get("nonce_sha256") if isinstance(plan.get("nonce_sha256"), dict) else {}
    plan_hashes = plan.get("prompt_sha256") if isinstance(plan.get("prompt_sha256"), dict) else {}

    def slot_name(role):
        return "%s-%s" % (str(role).lower(), digits)

    # 1) plan / cards 对账：plan 声明的每个槽位都应有当前计划下的卡片记录。
    for role in roles:
        card = cards.get(role) if isinstance(cards.get(role), dict) else None
        if cards_exists:
            if not card:
                problems.append("plan 槽位 %s 缺少启动卡台账记录（state/role-cards.json）" % role)
            else:
                if str(card.get("role_plan_id") or "") and str(plan.get("role_plan_id") or "") and \
                        str(card.get("role_plan_id")) != str(plan.get("role_plan_id")):
                    problems.append("槽位 %s 的启动卡属于旧 role_plan_id" % role)
                if plan.get("prompt_rev") and card.get("prompt_rev") and \
                        str(card.get("prompt_rev")) != str(plan.get("prompt_rev")):
                    problems.append("槽位 %s 的启动卡 prompt_rev 落后（%s != %s）"
                                    % (role, card.get("prompt_rev"), plan.get("prompt_rev")))
                psha = str(plan_hashes.get(role) or "")
                csha = str(card.get("prompt_sha256") or "")
                if psha and csha and psha != csha:
                    problems.append("槽位 %s 的启动卡 prompt_sha256 与 plan 不一致" % role)
        else:
            # 旧 target 无卡片台账：以 plan 中 nonce hash 是否存在视为已发卡。
            if plan and not plan_nonces.get(role):
                problems.append("plan 槽位 %s 既无卡片台账也无 nonce hash（未发卡）" % role)

    # 2) receipts + 存活新鲜度 + 命名/别名/重复 agent 对账。
    for role in roles:
        want = slot_name(role)
        rec = receipts.get(role)
        if not isinstance(rec, dict):
            problems.append("未 hello: %s（期望 agent=%s）" % (role, want))
            slot_report[role] = {"plan": True, "card": role in cards if cards_exists else True,
                                 "receipt": False, "agent": "", "expected_agent": want,
                                 "state": "missing_receipt"}
            continue
        agent = str(rec.get("agent") or "")
        ok_name = agent == want
        seen_ts = _iso_epoch(rec.get("last_seen")) or _iso_epoch(rec.get("created_at"))
        age = max(0.0, now - seen_ts) if seen_ts > 0 else None
        stale = bool(age is None or age > stale_after)
        liveness[role] = {"last_seen": rec.get("last_seen") or "", "age_seconds":
                          (round(age, 1) if age is not None else None),
                          "stale": stale, "bound_pid": int(rec.get("bound_pid") or 0)}
        if agent:
            seen_agents.setdefault(agent.lower(), []).append(role)
        print("%-10s agent=%-18s bound_pid=%-6s last_seen=%-20s age=%-7s %s"
              % (role, agent, rec.get("bound_pid"), rec.get("last_seen"),
                 ("%.0fs" % age) if age is not None else "?",
                 "OK" if (ok_name and not stale) else
                 ("STALE" if ok_name else "BAD(期望 %s)" % want)))
        if not ok_name:
            problems.append("%s 的 agent 名不合规或为重复别名: %r（应为 %r）"
                            % (role, agent, want))
        else:
            visible += 1
        if stale:
            problems.append("%s 存活心跳过期: last_seen=%r（%.0fs 前，阈值 %ss）"
                            % (role, rec.get("last_seen") or "", age or 0, stale_after))
        if receipts_plan_id and plan.get("role_plan_id") and \
                str(receipts_plan_id) != str(plan.get("role_plan_id")):
            problems.append("%s 所在 roles.json 属于旧 role_plan_id（%s != %s）"
                            % (role, receipts_plan_id, plan.get("role_plan_id")))
        card = cards.get(role)
        slot_report[role] = {
            "plan": True, "card": bool(card) if cards_exists else bool(plan_nonces.get(role)),
            "receipt": True, "agent": agent, "expected_agent": want,
            "fresh": not stale, "age_seconds": round(age, 1) if age is not None else None,
            "state": "active" if (ok_name and not stale) else ("stale" if ok_name else "bad_name"),
        }
    for agent, rs in seen_agents.items():
        if len(rs) > 1:
            problems.append("多个角色共用 agent %s: %s" % (agent, ",".join(rs)))
    for role, rec in receipts.items():
        if isinstance(rec, dict) and role not in roles:
            problems.append("存在 plan 外 receipt: %s（与 role-plan 不一致）" % role)
    if cards_exists:
        for role in cards:
            if role not in roles:
                problems.append("启动卡台账存在 plan 外角色: %s" % role)

    if problems:
        print("\n[FAIL] " + "; ".join(problems))
        print("→ 按 SKILL.md「第三步半：角色派生」用角色卡上的 agent_slot 建四个 agent，"
              "活角色保持 watch-event 心跳，再跑本脚本")
        print(json.dumps({
            "schema": "check-roles/v1", "ok": False, "degraded": False,
            "role_mode": "team", "visible_agents": visible,
            "roles": roles, "stale_after_seconds": stale_after,
            "liveness": liveness, "slot_report": slot_report,
            "reconciliation": {"ok": False, "cards_source": cards_source,
                               "problems": problems},
        }, ensure_ascii=False))
        return 1
    print("\n[PASS] 全部槽位已 hello、命名规范、心跳新鲜，plan/cards/receipt 对账一致；"
          "确认它们在对话列表或 organizer 的 task progress 中可见/可核验后再进入 host next")
    print(json.dumps({"schema": "check-roles/v1", "ok": True, "degraded": False,
                      "role_mode": "team", "visible_agents": visible,
                      "roles": roles, "stale_after_seconds": stale_after,
                      "liveness": liveness, "slot_report": slot_report,
                      "reconciliation": {"ok": True, "cards_source": cards_source,
                                         "problems": []}},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())