# 主循环：host next 驱动

`host next` 是宿主驱动的唯一入口。它把 `campaign.tick` + `roles_runtime.status` + `can-close`
合成**一条**可执行动作，避免你每轮自己猜"现在该建 Planner 还是等 Worker"。

```bash
python body.py --target <T> host next --json
```

**一次只做一件事。** 执行完返回的动作为止，再问下一次。

## 返回结构

```json
{
  "schema": "host-next/v1",
  "ok": true,
  "mode": "host",
  "campaign": { "run_id": "...", "status": "WAITING_PLANNER", "tick": 1, "next_tick_at": "..." },
  "next_action": { "code": "CREATE_PLANNER", "role": "Planner", "note": "...", ... },
  "role_status": { ... },
  "can_close": { ... },
  "tick_result": { ... }
}
```

- `next_action.code` — 你要做的事
- `next_action` 里的 `command_argv` / `command(argv)` / `msg_argv` / `msg_commands` — 现成命令，照抄
- `campaign.status` — 全局状态
- `role_status` — 各角色是否就位

`tick=true`（默认）会推进 campaign 并写 `campaign.json`，这是主循环的一部分。
调试时可用只读模式，但推进必须用默认。

## 决策表（框架内部顺序，你不要重排）

框架自己按固定优先级裁决，顺序即优先级：

1. **终态** — `DONE` / `STOPPED` → 停止，不再发包
2. **旧预算暂停兼容** — `PAUSED_BUDGET` 已废除（预算按 intent 配额、无全渗透总上限）；旧文件残留该状态时提示 `campaign resume` 继续，而不是收尾。`PAUSED_TIME` 到期后 `campaign resume` 重开一轮时间盒（`--extend-minutes N` 追加时长）；通道健康按 host 隔离，单 host 坏只拦该 host（`HOST_CHANNEL_PAUSED`），scope 内全坏才全局 `PAUSED_CHANNEL`
3. **机械自愈优先** — tick 给出的 `REPAIR_ORPHAN` / `CLOSE_GOAL` / `ACK_DIRECTIVE` 直接返回，不被任何角色 spawning/缺失压住
4. **已下卡未上岗** — `WAIT`（等它 hello，**不要重复 CREATE**，nonce 很贵且一次性）
5. **角色就位先于业务动作** — Planner 已过期 → `ROTATE_PLANNER`（`role rotate --role Planner`，按 `command_argv` 执行，禁用旧 bootstrap 卡）；Planner 缺失/未激活 → `CREATE_PLANNER`；Worker 槽位过期 → `ROTATE_WORKER`（`role rotate --role Worker-N`）；其它 Worker 缺失 → `CREATE_WORKERS`
6. **tick 给出的业务动作** — 按 tick 内部顺序翻译
7. **兜底** — `WAIT`，不自己找活干

`role rotate` 成功后会写入 `spawning` 标记（300 秒），紧接着的 `host next` 返回 `WAIT`，
不会因为新卡还没 hello 又被判成首次创建；新代理 hello 后标记清除。

**Planner 僵死兜底**：若 `role status` 显示 Planner 缺失/过期/心跳失联（`stale_roles` 含 `Planner`）或提示词过期，Leader 可用 `body.py --target T --role Leader intent dispatch --source leader ...` 应急派单（按 Planner 同样任务书要求）；Planner 复活后应优先 `ROTATE_PLANNER` 恢复正常分工，不要长期用 Leader 派单。普通 `intent dispatch`（无 `--source leader`）仍只属于 Planner。

## 各 code 怎么处置

| code | 角色 | 你要做什么 |
|---|---|---|
| `START_CAMPAIGN` | Leader | campaign 未启动。先跑 bootstrap，或按 `command` 起 campaign |
| `CREATE_PLANNER` | Planner | 用 bootstrap 返回的 `planner_card`，原样执行 `must_run`，再原样给 `prompt` |
| `ROTATE_PLANNER` | Leader → Planner | Planner receipt 已过期。按 `command_argv` 跑 `role rotate --role Planner --agent <槽位>` 拿新卡（带新 nonce/prompt），新建/唤醒 Planner 子代理执行 `must_run` + `prompt`；**不要复用旧 bootstrap 卡** |
| `ROTATE_WORKER` | Leader → Worker | 某个 Worker 槽位 receipt 已过期。按 `command_argv` 跑 `role rotate --role Worker-N`，重建该槽位子代理；其它仍有效的 Worker 不受影响 |
| `CREATE_WORKERS` | Worker | 用 `worker_cards`，每个 Worker 一张卡，各自独立上下文 |
| `CREATE_VERIFIER` | Verifier | **另起独立进程/子代理**，用 `verifier_card`。可先跑 `role rotate --role Verifier` 拿新卡 |
| `WAKE_VERIFIER` | Verifier | 给已上岗的 Verifier 发消息，让它复核 |
| `WAKE_PLANNER` | Planner | 正常：有空闲 Worker 或队列覆盖不了在线 Worker 数（`needs_refill=true`）或 0 意图停摆时唤醒，按高价值方向补单；全部 Worker 在忙且队列缓冲足够时宿主只给 `WAIT_WORKER`。R10 若 `low_yield=true`（连续 ≥4 条终态无 confirmed）：禁止同类 401/静态无泄露凑数，必须换假设或发 `[blocked_request]`，允许 0 新 intent |
| `WAKE_WORKER` | Worker | 有可领的 open intent 且有 idle Worker；只优先唤醒空闲 Worker（`idle_workers`，带 `intent_ids` 与 claim-next 命令），不要只催忙碌者 |
| `WAIT` | Leader | 等。可能 `spawning`（卡已下未 hello）或队列达到水位且 intent 执行中；**不要重复派单** |
| `REPAIR_ORPHAN` | Leader | 租约过期的 running intent，跑 `body intent reap`（或兼容 `body repair --orphans`）放回 open；未过期租约默认拒绝，确需回收由 Leader 跑 `intent reap --id <iid> --force --reason "..."` |
| `ACK_DIRECTIVE` | Leader | 代人收 directive 回执，跑 `msg ack --id <ref>` |
| `CLOSE_GOAL` | Leader | 已有 verified finding 且绑定目标，按 `commands` 闭合 |
| `REPORT_TO_USER` | Leader | 停手，向用户报告 |

### WAIT 是正常状态

刚唤醒或正在执行时框架会给 120 秒宽限（`set_wake_grace`），宽限到期仍无账本变化才累计无进展。
所以连续几次 `WAIT` 不代表卡死。但连续 `WAIT` 且 `tick` 不涨、`role_status` 不变，就要查：

```bash
python body.py --target <T> --role Leader state
python body.py --target <T> --role Leader status
```

### 等待不算"无进展"

`CREATE_*` / `REPAIR_*` / `CLOSE_*` / `ACK_*` 这几类会清掉 no-progress 计数，
因为"等宿主创建角色"本身是进展。你不用为了"制造进展"去乱发包。

## 三种 orchestration 模式

`mission.json` 的 `orchestration_mode` 决定谁在驱动：

| 模式 | 含义 | 你要做什么 |
|---|---|---|
| `HOST` | 宿主驱动（本技能用的） | 按 `host next` 循环 |
| `SOLO` | 单 agent | 框架会在 bootstrap 时给专门的提示 |
| `ORCHESTRATION=HOST` 且 sidecar 运行 | sidecar 自动驾驶 | 用 `sidecar status` + `msg inbox`，不要跑 `host next` 抢方向盘 |

**不要同时用 sidecar 和 host next**。bootstrap 若返回 `SIDECAR_RUNNING`，
说明 sidecar 已接管，改用 `sidecar status` 推进。

## 通讯：msg 与 directive

- `body msg send --to <role> --kind note --text "..."` — 发消息
- `body msg inbox --agent <你的 agent>` — 看自己的收件箱
- `body msg ack --id <ref>` — 回执（Leader 可代收）

Worker **禁止**发 `kind=stop`：全局 stop 只有 Leader / 用户能发。
本单受阻用 `intent finish blocked`；WAF 拦截不等于结束，先换编码/参数位置/HTTP 方法/路径规范化/入口继续验证，多种变体仍被拦再记 blocked_by=waf（写清已试变体）；预算/角色问题用 `kind=status` 报给 Planner/Leader。

## 租约与心跳

- intent 租约默认 **TTL 300 秒**（`intent claim --ttl`）
- 角色 receipt 心跳按启动卡上的 **`TTL/3` 秒**执行（最少 60 秒，最多 600 秒；默认 TTL 1800 → 每 600 秒一次）：`body role heartbeat`
- Worker 的 `role heartbeat` / `role refresh` 以及任何带 role token 的 Worker 动作，会顺带为自己名下 running intent 续租（仅当剩余不足 180 秒时续，避免刷爆 `graph.jsonl`）；长任务不再因为只续角色心跳而丢失 intent 租约
- 收据过期会让 Worker 的 probe 直接 `ROLE_NOT_READY`；发现 `role_status.prompt_stale` 非空时执行 `prompt_warning.rotate_commands` 里的 `role rotate` 并重建对应角色代理，旧卡不会自动刷新代理提示词
- Worker `intent finish` 收口后会自动 `campaign.tick` 并在返回里带 `campaign_status` / `campaign_actions`，队列状态即时刷新，减少宿主轮询间隔内的空洞

租约过期不是灾难：`REPAIR_ORPHAN` 会把孤儿 intent 放回 open 重派；若只是宿主没来得及 tick，`host_watch` 会先检查 owner receipt，活跃 owner 的 intent 只续租不回收。

## 机械看门狗（R10.4 可选常驻）

`framework/host_watch.py` 是一个**纯机械**的宿主看门狗（不创建子代理、不做 LLM 决策，不能替代 Leader/Planner）：

```bash
python framework/host_watch.py --target <T> --interval 30
python framework/host_watch.py --target <T> --status
```

- 单实例锁 `state/host-watch.lock`（PID 存活检查）；日志写 `ops/host-watch.log`
- 每轮调 `host_mode.next_action(target, tick=True)` 推进 campaign，避免 tick 长时间停摆
- `REPAIR_ORPHAN`：owner receipt 仍活跃 → 只对其 running intent 续租；owner 已死/缺失 → 才 `body_api.repair(orphans=True)`
- `WAKE_PLANNER` / `WAKE_WORKER` / `WAKE_VERIFIER`：通过 `msg.send` 写一条 Leader 提醒消息（同动作默认 120 秒节流，防消息洪水）；仍需 Leader 真正启动子代理去读 inbox
- `ROTATE_PLANNER` / `ROTATE_WORKER` / `CREATE_*` / `CLOSE_GOAL` / `ACK_DIRECTIVE` / `REPORT_TO_USER` 等需要平台建代理或人决定的事项不自动执行，写到 `state/host-watch-pending.json`，由 Leader 消费
- 不要和 sidecar 同时使用；和另一宿主主循环并发时靠锁与 tick 幂等兜底，但消息唤醒可能重复，需按 120 秒节流窗口观察

## 一轮完整时序（实测）

```
host next        → CREATE_PLANNER
（执行 planner must_run，拿 token）
host next        → CREATE_WORKERS
（执行各 worker must_run）
host next        → WAKE_PLANNER / WAKE_WORKER
（Planner dispatch → Worker claim → probe → record）
host next        → CREATE_VERIFIER（有 pending finding 时）
（另起进程执行 verifier must_run → 独立复现 → verify）
host next        → CLOSE_GOAL / WAIT
host next        → DONE
```

## 循环纪律

框架在 `can_close` 里写了 `discipline` 字段，值得记住：

- 先广后聚：至少保留两条机理不同的路线，不因第一个 403/404 收口
- 一条路走透：换参数序、编码、方法、扩展名、入口，再判断死路
- 封锁要有理由：只有材料性新机理才重开；没有理由不许把路线标 `exhausted`
- 对抗式自检：结论用不同路径独立复现一次；证伪与证实同等有价值
- 收口前必须过 `can-close`

## 停手条件

- `DONE` / `STOPPED`
- `REPORT_TO_USER`（需要人决策/连续低收益/通道异常；单 intent 配额耗尽不是全局停止理由，可追加或暂停）
- `can-close` 返回 `close:true` 且用户确认
- kill switch：`AIPENTEST_KILL_SWITCH` 环境变量，或 `body watchdog` 触发

任何时候用户说停，就停。Leader 用 `body msg send --to all --kind stop --text "用户叫停"`，Planner/Worker 收到后停止发包。