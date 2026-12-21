---
name: armament
description: Armament —— 用 ai-pentest-framework（APF）驱动授权渗透测试。适用于受委托的授权渗透、漏洞验证、安全评估、红队作业等场景：需要按 Leader/Planner/Worker/Verifier 四角色分工、用任意 HTTP 工具测试并由旁路自动采集流量与记账、把结论落成可复算证据时使用。当用户提到 Armament、APF、ai-pentest-framework、授权渗透测试、渗透测试框架、漏洞复现取证时使用。不适用于未授权的目标探测，也不适用于纯代码审计或纯被动信息收集。
agent_created: true
when_to_use: 用户要求用 APF 框架做授权渗透测试、需要多角色协作的漏洞验证、需要可复算证据的报告、或要按框架流程跑完整闭环时
effort: high
allowed-tools: PowerShell Bash Read Write Edit Glob Grep
license: 随框架原始许可
---

# Armament —— APF 授权渗透测试（宿主版）

> 宿主是大脑，框架是盔甲。框架不做 LLM 决策：它管范围锁、约束、预算、旁路取证、角色隔离和收口闸门；
> 你负责按框架返回的动作派角色、跑流程。完整参考在 `references/`，**开工不需要先把它们读完**。

版本以 `framework/VERSION` 为准，具体字段以 `body.py --help` / `body.py <子命令> --help` 为准。

## 一、最快启动：两条命令

在技能包根目录（或主仓库根目录）执行。Windows 控制台若有中文乱码，先 `$env:PYTHONUTF8="1"`。

```powershell
# 1) 建目标 + 拿角色卡：scope 精确到 host:port；本地靶机加 --lab，真实目标不要加
#    --brief 省掉重复 prompt 正文（按卡内 prompt_file 读取）；省略 --file 时自动找/生成最小任务单
python body.py --target ./eng mission bootstrap --scope 127.0.0.1:8000 --lab --brief

# 2) 主循环
python body.py --target ./eng host next --brief --json
```

已经 init 过目标时，第一步可只保留 `mission bootstrap --brief`（也可用原来的 `init` 再 `mission bootstrap`）。
`host next --brief` 只裁剪展示字段，`next_action`、tick 推进和全部判定不变；要看完整 `can_close`/`tick_result` 去掉 `--brief` 即可。

就这样。**不需要**先跑 `preflight.py` / `selftest_gate.py` / `prompt_lint.py`，**不需要** `apf.py setup`、`host list`、
`check_roles.py` 或 Dashboard；这些是排错/进阶工具。需要自定义禁测项或目标时，把 `MISSION.md` 写到 `./eng/MISSION.md`
（或 `--file` 传入）再 bootstrap 即可，结构见 `references/03-mission.md`。

`--target ./eng` 就是普通本地目录；不用 `--project`，除非你确实要落进共享项目库（进阶见 `references/01-quickstart.md` 末尾）。
`mission bootstrap` 默认 `--workers 2`、宿主驱动（无需任何模型 key）；要更多 Worker 就 `--workers N`。
`--brief` 角色卡中 `prompt` 正文在 `prompt_file`，创建/唤醒角色时读取对应文件（`neutral_prompt` 内已带绝对路径）。

## 二、跑起来：按 `host next` 做事

`host next --json` 返回 `next_action.code`，**一次只做一个动作**，做完再问下一次：

- `CREATE_PLANNER` / `CREATE_WORKERS` / `CREATE_VERIFIER`：用 bootstrap 卡里的 `must_run` 原样执行，再原样把 `prompt` 交给该角色。
  **Planner / Worker / Verifier 必须是独立子代理**（独立会话、独立 agent_id），不能一个上下文轮流扮演。
  Verifier 按需创建：返回 `CREATE_VERIFIER` 再拉。
- `ROTATE_PLANNER` / `ROTATE_WORKER`：按 `command_argv` 跑 `role rotate` 拿新卡，新建/唤醒对应角色；旧卡不要再用。
- `WAKE_PLANNER` / `WAKE_WORKER` / `WAKE_VERIFIER`：给已上岗角色发消息，按返回里的命令/意图号唤醒。
- `WAIT`：等，别重复派单；`REPAIR_ORPHAN` / `CLOSE_GOAL` / `ACK_DIRECTIVE` / `REPORT_TO_USER`：照返回的 `command(s)` 执行。
- `BLOCKED_REQUEST`：角色向用户/Leader 要授权或输入，转告用户，不要绕过。

稳定契约只有三条：① `host next` 给下一步；② 流量走旁路 mproxy 自动采集与硬闸；③ `can-close.close=true` 只代表当前打法走完，不代表能交付。
**遇到文档与实现不一致，以 `--help` 和返回 JSON 为准，并反馈差异，不要为迁就文档改框架。**

## 三、不能破的底线

1. **授权与 scope**：只打用户给出、写进 scope 的精确 `host:port`；不跨 scope、不扫网段、不碰未授权 host。**默认只读（GET/HEAD/OPTIONS）**；写/上传/删除/状态变更必须用户明确授权后加 `--allow-write` 或扩展 `scope.allowed_methods`。破坏性动作须写清恢复方案。
2. **四角色隔离**：Planner 只派单不下场发包；Worker 按意图干活；Verifier 独立复核证据（`agent_id_only` 等于没复核）。Leader 负责编排与对用户汇报。
3. **旁路取证**：所有 HTTP 尽量走框架自动拉起的 mproxy 旁路（`body.py` 的 target 命令会自动 ensure；需要时 `capture.py --target <T> ensure`）。
   Worker 直接用 curl / Python / 浏览器等任意工具访问目标即可，框架按 running intent 自动记配额并在代理层硬拦越界/超限（403 + `X-APF-Guard`）。
   多意图并行时必须带 `X-APF-Intent: <intent_id>` 请求头归属流量与配额。`probe.py` 只是历史兼容工具。
4. **预算**：每个 intent 配额默认 200、硬下限 100（侦察 100–150，利用/验证 150–300，利用链 300+），**没有全渗透总请求上限**；
   接近 70% 且有正信号由 Planner 追加预算；`min_gap` 最小 1.0 秒防手滑。
5. **诚实收口**：没有可复现证据与独立复核不得写 `confirmed`；确实没洞就如实 ruled_out / 写缺口。`can-close` 的硬阻塞不要绕过。

## 四、命令速查

```powershell
# 状态与排错（只读/编排命令不需要写 --role Leader）
python body.py --target ./eng status
python body.py --target ./eng state
python body.py --target ./eng can-close
python body.py --target ./eng doctor          # 环境/旁路/角色健康

# 角色/消息（通常 host next 会直接给命令，照抄即可）
python body.py --target ./eng --role Leader role status
python body.py --target ./eng --role Leader msg inbox --agent <你的槽位>
python body.py --target ./eng --role Leader campaign resume --extend-minutes 60   # 时间盒到期后续跑

# 目标维护
python body.py --target ./eng --role Leader target scope-add --host <host:port>
python body.py --target ./eng --role Leader mission init --file ./eng/MISSION.md --confirm
python body.py --target ./eng --role Leader mission check
```

角色槽位名、token、TTL 心跳都写在角色卡的 `must_run` / `prompt` 里，照卡执行，不要手写版本号或别名后缀。
收据到期导致 `ROLE_NOT_READY` 时跑 `role rotate --role <角色>` 拿新卡，不要手动改 `roles.json`。

## 五、什么时候看进阶文档

| 需要 | 看 |
|---|---|
| 自定义 MISSION、禁测项/方法授权、预算语义 | `references/03-mission.md` |
| `host next` 决策表、租约/心跳、唤醒与超时 | `references/02-loop.md` |
| 旁路流量、证据格式、复核与收口 | `references/04-evidence.md` |
| 常见报错（ROLE_NOT_READY / TARGET_OUTSIDE_WORKSPACE / 403 等） | `references/05-troubleshoot.md` |
| 共享项目库 `--project`、多宿主配方、Dashboard、web 控制台 | `references/01-quickstart.md`、`docs/HOST_ADAPTERS.md` |

Dashboard、`scripts/preflight.py`、`scripts/selftest_gate.py`、`framework/prompt_lint.py`、`framework/check_roles.py` 都是**可选**工具，
不是启动前提；`host next` 返回异常或角色持续不工作时再用它们定位。

## 六、本技能不附带靶场

`framework/lab/` 是框架自测用的，不是开工前提，不要删也不要拿它当唯一目标。用户给了目标就用真实 scope；
没有目标就先问用户。开始前确认：目标已获授权、scope 精确、起点（URL/凭据/测试账号）已明确。