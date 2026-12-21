# 宿主 Agent 适配指南

> 适用版本：v8.4.0（宿主适配增量，`VERSION` 保持 `8.4.0`）

Armament 是 **host-first** 的：真正决定“怎么创建角色、怎么把同一角色唤醒”的是宿主 Agent 平台。
`host_adapters.py` 把常见宿主平台的差异收敛成一份可执行的「宿主适配器」，让同一个共享项目库
可以在 ZCode、WorkBuddy、豆包工作等不同 agent 里协作，而不需要每个 agent 维护一份 APF。

---

## 1. 推荐宿主（2026-12-18 评审）

| 宿主 | 推荐级别 | 2026-12-18 能力探测 / 结论 | 关键适配点 |
|---|---|---|---|
| **ZCode** | **推荐（一级）** | `zcode-hy`：4/4 子代理并发、`SendMessage` 同 agentId 续跑、75 秒长命令、finalize 后后台存活 69.3 秒、CronCreate 可用 | 单条消息内并行派 4 个独立子代理；用 `SendMessage` 续跑原 agentId；后台完成会自动唤起宿主 |
| **WorkBuddy** | **推荐（一级）** | 4/4 具名团队成员并行、`SendMessage`/`Agent resume` 同 agent_id 续跑、75 秒长命令、finalize 后后台存活 73.1 秒、automation 支持 once+rrule | 成员名/标题用角色卡 `agent_slot`；按名字 `SendMessage` 或 `Agent(resume=agent_id)`；保留每个成员 agent_id |
| **豆包工作** | **推荐（一级）** | 既有四角色 host-first 编排流程（本次未单独跑 host_probe，可按需导入实测档案） | `create_agent(agent_type="OrganizerAgent", title=<agent_slot>)`；单请求只允许 1 个 organizer 时先建 1 个再由其内部派生 4 角色；`scripts/check_roles.py` 必须退出 0 |
| **Trae Code** | 条件支持（非首选） | 4/4 并发、`Agent resume` 同 Agent ID 续跑、75 秒长命令、finalize 后后台存活 68.5 秒；但**回合结束后不会自行开启新回合**（仅单回合内自动继续） | 需用 Schedule 或外部消息定时唤醒 Planner；框架只做通用适配，不做 Trae 专门优化 |
| **千问 Go** | **不推荐** | 回合制聊天 + 一次性子任务，常驻 host 循环与角色唤醒不足，暂停后角色容易失联 | 不建议跑四角色常驻模式；只可作单 Agent 辅助或回合制外部 driver |

> 推荐列表也写在 `host_adapters.RECOMMENDED_HOSTS`，`host next --json` 每次都会返回
> `host_adapter.recommended_hosts`，避免宿主 agent 靠旧记忆选平台。

---

## 2. 宿主解析顺序

```text
显式 --host 参数
  > 环境变量 APF_HOST
  > 环境特征自动识别（WORKBUDDY* / ZCODE* / TRAE* / QWEN* / DOUBAO_OFFICE*）
  > ~/.apf/config.json 的 host 字段
  > generic（通用模板）
```

- 自动识别只看环境变量**前缀**，不读密钥、不发起网络请求。
- 同一台电脑上有多个宿主时，优先用环境变量按会话指定，避免改全局配置：
  - PowerShell：`$env:APF_HOST = "zcode"`
  - bash：`export APF_HOST=workbuddy`
- `apf.py host set <id>` 只改 `~/.apf/config.json` 的默认值，**不会覆盖已设置的 `APF_HOST`**。
- 解析不到宿主时退回 `generic`：仍可运行，但创建/续跑提示是保守的通用模板；建议显式设置 `APF_HOST`。

别名会自动归一化：`zcode-hy → zcode`，`work → workbuddy`，`doubao / 豆包工作 → doubao-work`，
`trae → trae-code`，`千问 → qwen-go`。

---

## 3. 常用命令

```bash
# 查看所有内置宿主与能力分级
python apf.py host list

# 查看当前解析到的宿主（含创建/续跑/唤醒配方）
python apf.py host current --json

# 查看某个宿主详情
python apf.py host show zcode

# 设置默认宿主（APF_HOST 仍优先）
python apf.py host set workbuddy

# 把 apf-agent-probe 的 report.json 导入为本机能力档案
python apf.py host import-probe <path/to/report.json>
python apf.py host list --json
```

能力档案保存到 `~/.apf/host-profiles/<id>.json`（若设置 `APF_CONFIG_DIR` 则跟随配置目录）。
档案只存当前机器的能力观测数据，不写入仓库，也不含 token / cookie 等凭据。

---

## 4. `host next --json` 里的 `host_adapter`

每次 `host next` 返回顶层 `host_adapter`（精简摘要），宿主在 `CREATE_*` / `WAKE_*` / `ROTATE_*`
动作前先读它：

| 字段 | 用途 |
|---|---|
| `id` / `label` / `tier` / `recommended_hosts` | 当前宿主与推荐等级 |
| `spawn_summary` / `spawn_howto` | 用当前平台的什么工具创建独立角色，以及怎么做 |
| `resume_mechanism` / `resume_summary` / `resume_howto` | 角色完成后如何续跑/唤醒**同一个**子代理 |
| `wake_summary` / `turn_boundary` | 回合边界行为：事件驱动、定时、还是仅用户消息 |
| `caveats` | 该平台的已知限制与注意事项 |

**硬底线不变**：无论哪个平台，每个角色必须有独立会话、独立 `agent_id`，`role hello --agent`
仍填角色卡里的 `agent_slot`；平台自己的 agentId 另记角色表，用于后续 `SendMessage` / resume。
禁止把豆包工作的 `create_agent(...)` 模板原样照搬到 ZCode / WorkBuddy（它们有自己的子代理工具）。

### 各宿主速查

#### ZCode

1. 单条消息内一次并行创建 4 个独立子代理（planner / worker1 / worker2 / verifier）。
2. 每个子代理独立执行角色卡 `must_run`，再把 `prompt` 原样交给它。
3. 保存返回的 `agentId`；后续补单/唤醒用 `SendMessage` 发给同一 `agentId`，不要另建替代代理。
4. 后台子代理完成会自动通知并唤起宿主；跨机无人值守可用 `CronCreate` 定时触发宿主。

#### WorkBuddy

1. 在同一个 team 内并行创建 4 个具名团队成员，名字/标题优先使用角色卡 `agent_slot`
   （如 `planner-840`、`worker-1-840`、`worker-2-840`、`verifier-840`），保存 `agent_id` 与 `task_id`。
2. 续跑用 `SendMessage` 按成员名发送，或 `Agent(resume=agent_id)`。
3. automation 支持 `once` + `rrule` 做定时/周期触发；它不等于 headless CLI。

#### 豆包工作

1. 优先 `create_agent(agent_type="OrganizerAgent", title=<agent_slot>)` 承载角色。
2. 平台限制每个请求只能创建一个 organizer 时：先建一个 organizer，再由它在自己的会话里
   派生其余角色；用 `peek_task_progress` 或 `scripts/check_roles.py` 核验四个独立 agent。
3. 无法向已有子代理续发消息时，用 `role rotate --role <Role>` 生成新卡后重建该角色；
   不要在同一上下文轮流换 token 冒充四个角色。若旧 agent_id 报 `entity not found`（子会话已结束），
   在 Planner Organizer 会话内用 `role rotate --role Worker-N` 重签该槽位，按新卡 `agent_slot` 重新派生并执行 `must_run hello`。
4. `host next` 的所有 `WAKE_*` 已统一返回 `agent_id / agent_ids / msg_targets / message / msg_command`；
   首次与后续唤醒都必须用宿主平台 `send_message(agent_id, message)` 直接发给子代理。
   只执行 `msg_command` 仅写入框架收件箱，不会触发平台唤醒（这是“首次 WAKE 还要再补发一条消息”的根因）。

#### Trae Code（非首选）

- 回合内可自动连续执行、并发/续跑/后台都可用；但回合结束后不会自行开启新回合。
- 必须用 Schedule 或外部消息唤醒宿主/Planner，否则四角色会在回合边界停摆。
- 不做专门优化；如使用，请接受需要外部 driver 定时推进。

#### 千问 Go（不推荐）

- 回合制聊天 + 一次性子任务，常驻 host 与角色唤醒弱；容易出现“角色在线”假象与停摆。
- 若必须使用，按回合制外部 driver 单步推进，不要假设子代理会常驻监听。

---

## 5. 为框架降噪的两项调度修复

这两项对所有宿主生效，尤其减少 ZCode / WorkBuddy 等事件驱动平台被无意义唤醒：

1. **全忙不空转催 Planner**：只有“存在空闲 Worker”或“`running+claimable < 在线 Worker 数`”
   （队列连在线 Worker 都覆盖不了，马上会有人饿死）时，`campaign.tick` 才发 `WAKE_PLANNER`。
   全部在线 Worker 都在忙且队列缓冲已 ≥ 在线 Worker 数时，转为 `WAIT_WORKER`，不再因为
   低于 `在线 Worker 数 + 2` 的水位线而反复打扰 Planner。
   Planner 自身仍按 `在线 Worker 数 + 2` 的目标水位补单，只是宿主不会被无意义唤醒。
2. **未读提醒防重**：`host_watch.send_wake_messages` 发送前检查目标角色是否已有未读的
   `host_watch` 消息；有则抑制重复发送并记 `wake_suppressed` 日志，直到目标读掉收件箱
   或超过 `--repeat-seconds` 节流窗口。

---

## 6. 自行探测新宿主

需要量化某个平台能力时，可让该平台的 agent 执行一次 `apf-agent-probe`（独立探测项目）：
完成 4 并发、同代理续跑、75 秒长命令、后台心跳跨回合与宿主自报，产出 `report.json` 后：

```bash
python apf.py host import-probe <run>/report.json
python apf.py host current --host <id>
```

导入的档案只影响本机配置，不会自动提交到 Git；可据此给新宿主编写预设或决定是否推荐。