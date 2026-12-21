#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""host_adapters.py —— 宿主 Agent 平台适配预设与能力探测报告接入。

框架仍然是 host-first；本模块只做两件事：
  1. 给不同宿主平台提供可执行的“怎么创建角色 / 怎么唤醒同一子代理”配方；
  2. 读取 apf-agent-probe 的 report.json，保存为每宿主能力档案，供 host next / CLI 使用。

推荐宿主（一级，2026-12-18 评审）：zcode / workbuddy / doubao-work
条件支持：trae-code（回合边界需 Schedule 或外部消息续命，不做专门优化）
不推荐：qwen-go（回合制一次性子任务，无法维持常驻多角色）

解析顺序：显式参数 > APF_HOST 环境变量 > 环境特征自动识别 > config.host > generic。
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import runtime_env

SCHEMA = "apf-host-adapter/v1"
PROFILE_SCHEMA = "apf-host-profile/v1"
RECOMMENDED_HOSTS = ["zcode", "workbuddy", "doubao-work"]

ALIASES = {
    "zcode": "zcode", "z-code": "zcode", "zcode-hy": "zcode", "zcode_cli": "zcode",
    "workbuddy": "workbuddy", "work-buddy": "workbuddy", "work": "workbuddy",
    "doubao-work": "doubao-work", "doubao": "doubao-work", "doubao-office": "doubao-work",
    "doubao_work": "doubao-work", "豆包工作": "doubao-work", "豆包": "doubao-work",
    "trae": "trae-code", "trae-code": "trae-code", "traecode": "trae-code",
    "qwen-go": "qwen-go", "qwen": "qwen-go", "qianwen-go": "qwen-go",
    "千问go": "qwen-go", "千问": "qwen-go",
    "generic": "generic", "unknown": "generic",
}

TIER_LABELS = {
    "recommended": "推荐（一级）",
    "optional": "条件支持（非首选）",
    "not_recommended": "不推荐",
    "probed": "已探测（自定义宿主）",
    "generic": "通用（未指定宿主）",
}

_BUILTIN = {
    "zcode": {
        "id": "zcode", "label": "ZCode", "tier": "recommended",
        "mode": "persistent-team", "grade": "A",
        "probe_summary": "2026-12-18 能力探测：4/4 并发、SendMessage 同 agentId 续跑、75s 长命令、后台 finalize 后存活 69.3s",
        "capabilities": {
            "max_parallel": 4, "parallel_4": True, "resume_same_agent": True,
            "long_command_75s": True, "background_survives_turn": True,
            "auto_continue": True, "scheduled_trigger": True, "headless_cli": False,
            "probe_verified": True,
        },
        "spawn": {
            "summary": "单条消息内并行派发 4 个独立子代理（general-purpose）",
            "howto": "用平台的 Agent/子代理工具一次并行发起 4 个独立子代理，分别对应 planner / worker1 / worker2 / verifier；"
                     "每个子代理独立执行角色卡 must_run 与 prompt，角色名写进标题/说明并保存平台 agentId 到角色表。"
                     "若创建子代理因角色卡文本报 403：改用卡片 neutral_prompt + prompt_file 交接，再单独发送 must_run hello。",
        },
        "resume": {
            "mechanism": "SendMessage",
            "summary": "向同一 agentId 发 SendMessage 续跑/唤醒，不要新建替代代理",
            "howto": "角色完成或阻塞后，用 SendMessage 把新指令发给之前保存的同一 agentId；Planner/Worker/Verifier 固定各自 agentId。"
                     "子代理 `--agent` 仍填角色卡 agent_slot（如 planner-840），平台 agentId 另记角色表用于 SendMessage。",
        },
        "wake": {
            "summary": "后台子代理完成会自动通知并重新唤起宿主，无需用户新消息；可用 CronCreate 做定时/周期触发。",
            "turn_boundary": "event-driven",
        },
        "caveats": [
            "headless CLI 未实测；跨机无人值守需用 CronCreate 或外部调度唤起宿主。",
        ],
    },
    "workbuddy": {
        "id": "workbuddy", "label": "WorkBuddy", "tier": "recommended",
        "mode": "persistent-team", "grade": "A",
        "probe_summary": "2026-12-18 能力探测：4/4 并行具名成员、SendMessage/Agent resume 同 agent_id、75s 长命令、后台 finalize 后存活 73.1s",
        "capabilities": {
            "max_parallel": 4, "parallel_4": True, "resume_same_agent": True,
            "long_command_75s": True, "background_survives_turn": True,
            "auto_continue": True, "scheduled_trigger": True, "headless_cli": False,
            "probe_verified": True,
        },
        "spawn": {
            "summary": "同一 team 内并行创建 4 个具名团队成员",
            "howto": "单条消息内并行派发 4 个 Agent/general-purpose 子代理，队友名/标题优先使用角色卡 agent_slot"
                     "（planner-840 / worker-1-840 / worker-2-840 / verifier-840），保存 agent_id / task_id。"
                     "若平台对长角色卡报 403 内容审查：改用卡片 neutral_prompt 创建，让它读取 prompt_file"
                     "（target/state/spawn-prompts/...），再把 must_run hello 作为单独一条消息发送。",
        },
        "resume": {
            "mechanism": "SendMessage 或 Agent(resume=agent_id)",
            "summary": "按成员名 SendMessage 或用 Agent resume 传同一 agent_id",
            "howto": "用 SendMessage 按队友名发消息，或 Agent 工具 resume 传入原 agent_id；不要给同一角色重复新建成员。"
                     "每个成员独立跑 must_run + prompt。",
        },
        "wake": {
            "summary": "单回合内 agent loop 自动连续执行；automation 支持 once + rrule 定时/周期触发；成员完成后回到宿主继续。",
            "turn_boundary": "event-driven-or-automation",
        },
        "caveats": [
            "automation 定时触发不等于 headless CLI；外部脚本直接触发未验证。",
            "automation 最小间隔约为 1 小时（FREQ=MINUTELY 会被平台拒绝）；短巡检不要依赖 2 分钟 automation，改用回合内 watch-event / 阻塞等待或外部 driver。",
            "多角色在同一 team 内可见，角色表需记录每个成员的 agent_id。",
        ],
    },
    "doubao-work": {
        "id": "doubao-work", "label": "豆包工作（Doubao Work）", "tier": "recommended",
        "mode": "persistent-team", "grade": "",
        "probe_summary": "一级推荐（既有四角色编排流程）；本次未单独跑 host_probe，可用 `python apf.py host import-probe` 补充实测档案",
        "capabilities": {
            "max_parallel": 4, "parallel_4": None, "resume_same_agent": None,
            "long_command_75s": None, "background_survives_turn": None,
            "auto_continue": True, "scheduled_trigger": None, "headless_cli": None,
            "probe_verified": False,
        },
        "spawn": {
            "summary": "create_agent(agent_type=\"OrganizerAgent\", title=角色卡 agent_slot)",
            "howto": "优先用 create_agent 创建 OrganizerAgent 承载角色，title 用角色卡 agent_slot；"
                     "平台限制每个请求只能建 1 个 organizer 时，先建 1 个 organizer 再由它在会话内派生 4 角色，"
                     "用 peek_task_progress 或 scripts/check_roles.py 核验 agent_id 与命名。",
        },
        "resume": {
            "mechanism": "同一子代理/任务继续会话（按平台能力）",
            "summary": "向同一子代理/任务续发消息；无法续跑时用 role rotate 重签并重建该角色",
            "howto": "保留每个角色的 agent_id；继续对话/发消息时只发回同一个子代理。若平台只能新建，改用 role rotate 生成新卡并重建，"
                     "旧 token 失效，不要同进程换 token 冒充。",
        },
        "wake": {
            "summary": "宿主单回合内自动多步工具执行；跨回合靠用户继续或宿主定时/事件触发（按当前平台实际工具）。",
            "turn_boundary": "turn-or-scheduled",
        },
        "caveats": [
            "禁止同一上下文轮流扮演四角色；scripts/check_roles.py 必须退出 0。",
            "平台限制 MainAgent 每次只能建 1 个 OrganizerAgent 时：由该 Planner Organizer 在会话内派生 Worker/Verifier；"
            "若旧 agent_id 报 entity not found（子会话已结束），在 Organizer 内用 `body --target <T> --role Leader role rotate --role Worker-1` "
            "重签该槽位，按返回的新卡 agent_slot 重新派生并经 must_run 发 must_run hello；token 轮换后旧身份立即失效，不要复用旧 id。",
            "首个 WAKE_* 必须用宿主平台 send_message(agent_id, message) 直接唤醒子代理；只执行 msg_command 只是写框架收件箱，不会触发平台唤醒（首次常表现为需要再补发一条消息）。",
            "如需能力量化数据，运行 host_probe 后执行 `python apf.py host import-probe <report.json>`。",
        ],
    },
    "trae-code": {
        "id": "trae-code", "label": "Trae Code", "tier": "optional",
        "mode": "persistent-team", "grade": "A",
        "probe_summary": "2026-12-18 能力探测：4/4 并发、Agent resume 同 Agent ID 续跑、75s 长命令、后台 finalize 后存活 68.5s；但宿主回合结束后不会自行开启新回合",
        "capabilities": {
            "max_parallel": 4, "parallel_4": True, "resume_same_agent": True,
            "long_command_75s": True, "background_survives_turn": True,
            "auto_continue": True, "scheduled_trigger": True, "headless_cli": False,
            "probe_verified": True,
        },
        "spawn": {
            "summary": "单条消息内并行派发 4 个 general-purpose 子代理",
            "howto": "用 Agent 工具一次并行派发 4 个子代理承载 planner/worker1/worker2/verifier；保存 Agent ID。",
        },
        "resume": {
            "mechanism": "Agent resume（同一 Agent ID）",
            "summary": "用 Agent resume 传原 Agent ID 续跑同一子代理",
            "howto": "完成后向原 Agent ID 发 resume；不要新建替代代理。",
        },
        "wake": {
            "summary": "单回合内自动连续执行；回合结束后不会自行开启新回合，需 Schedule 或外部消息唤醒。",
            "turn_boundary": "scheduled-or-external",
        },
        "caveats": [
            "不作为一级推荐：回合边界自动续跑较弱，需 Schedule/外部 driver 定时唤醒 Planner。",
            "框架只做通用适配，不做 Trae 专门优化。",
        ],
    },
    "qwen-go": {
        "id": "qwen-go", "label": "千问 Go", "tier": "not_recommended",
        "mode": "turn-based-driver", "grade": "",
        "probe_summary": "2026-12-18 运行诊断：常驻 host 循环与角色唤醒不足，回合暂停后角色失联，不建议常驻团队模式",
        "capabilities": {
            "max_parallel": None, "parallel_4": False, "resume_same_agent": False,
            "long_command_75s": None, "background_survives_turn": None,
            "auto_continue": False, "scheduled_trigger": None, "headless_cli": None,
            "probe_verified": False,
        },
        "spawn": {
            "summary": "一次性子任务",
            "howto": "如必须使用，只作为单步执行器；不要假设子代理会常驻监听或自动续跑。",
        },
        "resume": {
            "mechanism": "不稳定",
            "summary": "不能依赖同一子代理续跑/唤醒",
            "howto": "每轮由宿主/用户重新驱动；优先使用回合制外部 driver 或换推荐宿主。",
        },
        "wake": {
            "summary": "回合停止后不会自动继续；需要用户发新消息。",
            "turn_boundary": "user-only",
        },
        "caveats": [
            "不推荐用于 APF 四角色常驻模式；仅可作单 Agent 辅助。",
        ],
    },
    "generic": {
        "id": "generic", "label": "通用宿主（未指定）", "tier": "generic",
        "mode": "turn-based-driver", "grade": "",
        "probe_summary": "未指定宿主；可用 `python apf.py host list` 查看推荐宿主，或设置 APF_HOST / 导入探测报告",
        "capabilities": {
            "max_parallel": None, "parallel_4": None, "resume_same_agent": None,
            "long_command_75s": None, "background_survives_turn": None,
            "auto_continue": None, "scheduled_trigger": None, "headless_cli": None,
            "probe_verified": False,
        },
        "spawn": {
            "summary": "按角色卡创建独立子代理（优先并行）",
            "howto": "优先一次并行创建 planner / worker1 / worker2 / verifier 四个独立子代理；不支持并发时逐个创建并如实记录。",
        },
        "resume": {
            "mechanism": "按平台能力（优先同一会话续跑）",
            "summary": "平台支持向已有子代理发消息时，续跑同一子代理；否则按回合制外部 driver 驱动",
            "howto": "不要假设子代理会常驻；如果只能新建，记录为 turn-based 并由宿主/用户每轮驱动。",
        },
        "wake": {
            "summary": "按平台实际能力；无法自动唤醒时由用户消息或外部定时器触发。",
            "turn_boundary": "unknown",
        },
        "caveats": [
            "推荐宿主：zcode / workbuddy / 豆包工作。设置 APF_HOST 或运行 `python apf.py host import-probe <report.json>` 启用适配。",
        ],
    },
}


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def normalize_host(name):
    raw = str(name or "").strip()
    key = raw.lower().replace(" ", "-").replace("_", "-")
    if raw in ALIASES:
        return ALIASES[raw]
    if key in ALIASES:
        return ALIASES[key]
    if key in _BUILTIN:
        return key
    # 自定义宿主名：保留安全 slug
    cleaned = "".join(ch if (ch.isalnum() or ch in "-_.") else "-" for ch in key).strip("-._")
    return cleaned or "generic"


def profiles_dir():
    return runtime_env.config_dir() / "host-profiles"


def profile_path(host_id):
    return profiles_dir() / ("%s.json" % normalize_host(host_id))


def _atomic_write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp.%d" % os.getpid())
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(str(tmp), str(path))


def load_saved_profile(host_id):
    p = profile_path(host_id)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _deep_copy(obj):
    return json.loads(json.dumps(obj, ensure_ascii=False))


def _merge_saved(adapter, saved):
    if not isinstance(saved, dict) or not saved:
        return adapter
    out = _deep_copy(adapter)
    caps = dict(out.get("capabilities") or {})
    for k, v in (saved.get("capabilities") or {}).items():
        if v is not None:
            caps[k] = v
    out["capabilities"] = caps
    if saved.get("grade"):
        out["grade"] = saved.get("grade")
    if saved.get("mode"):
        out["mode"] = saved.get("mode")
    if saved.get("tier"):
        out["tier"] = saved.get("tier")
    out["probe"] = {
        "observed_at": saved.get("observed_at") or "",
        "imported_at": saved.get("imported_at") or "",
        "source": saved.get("source") or "",
        "gaps": saved.get("gaps") or [],
        "summary": saved.get("probe_summary") or out.get("probe_summary") or "",
    }
    if not out.get("label") or out.get("id") == "generic":
        if saved.get("label"):
            out["label"] = saved.get("label")
    return out


def get_adapter(host_id=None):
    """返回单个宿主适配器（内置预设 + 本机 probe 导入档案合并）。"""
    hid = normalize_host(host_id)
    saved = load_saved_profile(hid)
    if hid in _BUILTIN:
        base = _deep_copy(_BUILTIN[hid])
        if saved and saved.get("label") and hid == "generic":
            base["label"] = saved.get("label")
        return _merge_saved(base, saved)
    if saved:
        base = _deep_copy(_BUILTIN["generic"])
        base.update({
            "id": hid,
            "label": saved.get("label") or hid,
            "tier": saved.get("tier") or "probed",
            "mode": saved.get("mode") or "turn-based-driver",
            "grade": saved.get("grade") or "",
        })
        return _merge_saved(base, saved)
    base = _deep_copy(_BUILTIN["generic"])
    base["id"] = hid
    base["label"] = host_id or "通用宿主（未指定）"
    return base


def detect_env_host():
    """从环境特征做保守识别（不读密钥，只看变量名前缀）。"""
    keys = list(os.environ.keys())
    upper = [k.upper() for k in keys]
    if os.environ.get("APF_HOST"):
        return normalize_host(os.environ.get("APF_HOST")), "env:APF_HOST"
    checks = [
        ("WORKBUDDY", "workbuddy"),
        ("ZCODE", "zcode"),
        ("TRAE", "trae-code"),
        ("QWEN", "qwen-go"),
        ("QIANWEN", "qwen-go"),
        ("DOUBAO_OFFICE", "doubao-work"),
    ]
    for prefix, hid in checks:
        if any(k.startswith(prefix) for k in upper):
            return hid, "env-detect:%s" % prefix
    return "", ""


def active_adapter(host=None, target=None):
    """解析当前生效的宿主适配器。

    解析顺序：显式 host 参数 > APF_HOST > 环境特征 > config.host > generic。
    不按项目绑定单一宿主，允许多宿主子代理共用同一共享项目库。
    """
    resolved = ""
    if host:
        hid = normalize_host(host)
        resolved = "argument"
    else:
        hid, resolved = detect_env_host()
        if not hid:
            cfg = runtime_env.load_config()
            conf_host = str(cfg.get("host") or "").strip()
            if conf_host:
                hid = normalize_host(conf_host)
                resolved = "config.host"
            else:
                hid = "generic"
                resolved = "fallback"
    adapter = get_adapter(hid)
    adapter["resolved_from"] = resolved
    return adapter


def compact_adapter(adapter):
    """给 host next / CLI JSON 的精简适配器摘要。"""
    a = adapter or _BUILTIN["generic"]
    caps = a.get("capabilities") or {}
    spawn = a.get("spawn") or {}
    resume = a.get("resume") or {}
    wake = a.get("wake") or {}
    return {
        "id": a.get("id") or "generic",
        "label": a.get("label") or a.get("id") or "generic",
        "tier": a.get("tier") or "generic",
        "tier_label": TIER_LABELS.get(a.get("tier") or "generic", ""),
        "recommended": (a.get("id") in RECOMMENDED_HOSTS),
        "recommended_hosts": list(RECOMMENDED_HOSTS),
        "mode": a.get("mode") or "",
        "grade": a.get("grade") or "",
        "resolved_from": a.get("resolved_from") or "",
        "max_parallel": caps.get("max_parallel"),
        "probe_verified": bool(caps.get("probe_verified")),
        "spawn_summary": spawn.get("summary") or "",
        "spawn_howto": spawn.get("howto") or "",
        "resume_mechanism": resume.get("mechanism") or "",
        "resume_summary": resume.get("summary") or "",
        "resume_howto": resume.get("howto") or "",
        "wake_summary": wake.get("summary") or "",
        "turn_boundary": wake.get("turn_boundary") or "",
        "caveats": list(a.get("caveats") or []),
    }


def list_hosts():
    """列出所有内置宿主 + 本机导入的自定义档案。"""
    out = []
    seen = set()
    for hid in ["zcode", "workbuddy", "doubao-work", "trae-code", "qwen-go", "generic"]:
        a = get_adapter(hid)
        seen.add(hid)
        out.append(compact_adapter(a))
    d = profiles_dir()
    if d.is_dir():
        for p in sorted(d.glob("*.json")):
            hid = p.stem
            if hid in seen:
                continue
            a = get_adapter(hid)
            seen.add(hid)
            out.append(compact_adapter(a))
    return out


def import_probe_report(report, host_id="", source_path=""):
    """把 apf-agent-probe 的 report.json 保存为宿主能力档案（~/.apf/host-profiles/<id>.json）。"""
    if isinstance(report, (str, Path)):
        p = Path(report).expanduser().resolve()
        source_path = source_path or str(p)
        data = json.loads(p.read_text(encoding="utf-8"))
    elif isinstance(report, dict):
        data = report
    else:
        raise ValueError("report 必须是路径或 dict")
    if not isinstance(data, dict):
        raise ValueError("探测报告不是 JSON 对象")
    label = str(data.get("label") or "").strip()
    hid = normalize_host(host_id or label or "unknown")
    caps = data.get("capabilities") if isinstance(data.get("capabilities"), dict) else {}
    hr = caps.get("host_reported") if isinstance(caps.get("host_reported"), dict) else {}
    if not caps and "grade" not in data and "recommended_mode" not in data:
        raise ValueError("不是可识别的 APF 能力探测报告（缺少 capabilities/grade）")
    mode = str(data.get("recommended_mode") or data.get("mode") or "").strip()
    caps_out = {
        "max_parallel": int(caps.get("parallel_children_max") or 0),
        "parallel_4": bool(caps.get("parallel_4")),
        "long_command_75s": bool(caps.get("long_command_75s")),
        "resume_same_agent": caps.get("resume_same_agent"),
        "background_survives_turn": caps.get("background_survives_turn"),
        "auto_continue": hr.get("platform_auto_continue"),
        "scheduled_trigger": hr.get("scheduled_trigger"),
        "headless_cli": hr.get("headless_cli"),
        "conversation_visible": hr.get("conversation_visible"),
        "probe_verified": True,
    }
    saved = {
        "schema": PROFILE_SCHEMA,
        "id": hid,
        "label": label or hid,
        "tier": "recommended" if hid in RECOMMENDED_HOSTS else ("optional" if hid == "trae-code" else "probed"),
        "grade": str(data.get("grade") or ""),
        "mode": mode,
        "probe_summary": ("%s 能力探测：grade=%s mode=%s 并发=%s/4 75s=%s 续跑=%s 后台=%s" % (
            data.get("finalized_at") or data.get("report_generated_at") or "未知时间",
            data.get("grade") or "?", mode or "?",
            caps_out.get("max_parallel") or "?", caps_out.get("long_command_75s"),
            caps_out.get("resume_same_agent"), caps_out.get("background_survives_turn"))),
        "capabilities": caps_out,
        "gaps": list(data.get("gaps") or []),
        "observed_at": str(data.get("finalized_at") or data.get("report_generated_at") or ""),
        "imported_at": _now(),
        "source": Path(source_path).name if source_path else "probe-report",
    }
    _atomic_write_json(profile_path(hid), saved)
    return saved


def render_text(adapter):
    a = adapter or {}
    caps = a.get("capabilities") or {}
    lines = []
    lines.append("%s（%s）" % (a.get("label") or a.get("id"), a.get("id")))
    lines.append("  等级/模式   : %s / %s" % (a.get("grade") or "-", a.get("mode") or "-"))
    lines.append("  分级        : %s" % TIER_LABELS.get(a.get("tier") or "generic", a.get("tier") or "-"))
    if a.get("resolved_from"):
        lines.append("  解析来源    : %s" % a.get("resolved_from"))
    if a.get("probe_summary"):
        lines.append("  探测/说明   : %s" % a.get("probe_summary"))
    lines.append("  推荐宿主    : %s" % " / ".join(RECOMMENDED_HOSTS))
    lines.append("  能力        : max_parallel=%s resume=%s long75=%s background=%s auto=%s scheduled=%s headless=%s" % (
        caps.get("max_parallel"), caps.get("resume_same_agent"), caps.get("long_command_75s"),
        caps.get("background_survives_turn"), caps.get("auto_continue"),
        caps.get("scheduled_trigger"), caps.get("headless_cli")))
    lines.append("  创建角色    : %s" % ((a.get("spawn") or {}).get("summary") or "-"))
    lines.append("    %s" % ((a.get("spawn") or {}).get("howto") or "-"))
    lines.append("  续跑/唤醒   : %s" % ((a.get("resume") or {}).get("summary") or "-"))
    lines.append("    %s" % ((a.get("resume") or {}).get("howto") or "-"))
    lines.append("  唤醒/回合   : %s" % ((a.get("wake") or {}).get("summary") or "-"))
    for c in (a.get("caveats") or []):
        lines.append("  注意        : %s" % c)
    return "\n".join(lines)