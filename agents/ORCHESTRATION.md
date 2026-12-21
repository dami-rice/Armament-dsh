# ORCHESTRATION —— 一个根，三层树

> 本文件只定义“谁创建谁、谁给谁派活”。具体命令仍以 `agents/Leader.md` /
> `Planner.md` / `Worker.md` / `Verifier.md` 为准；不要另写一套启动流程。

## 一句话

**每个用户请求只允许 1 个 Organizer 根（Leader）；Planner 是根下面的调度器，
Worker 池由根创建，Planner 只往队列里派 intent。**

```text
用户
└─ MainAgent（只负责建 1 个 Organizer）
   └─ Organizer / Leader（任务树根，唯一）
      ├─ Planner（拆目标、派 intent；不创建 agent）
      ├─ Worker-1（领单、发包、写证据）
      ├─ Worker-2
      └─ Verifier（按需独立复核）
```

## 硬规则

1. **一个根**：一个用户请求只建 1 个 Organizer/Leader。不得为每个子任务、
   每个 Worker、每条 intent 再建 Organizer；子任务共享同一棵树和同一套账本。
2. **谁创建**：Worker 池由 Organizer/Leader 用 `worker_cards` 创建；Verifier
   由 Leader 按 `host next` 的 `CREATE_VERIFIER` 按需创建。Planner 默认不创建
   任何 agent。
3. **谁派活**：Planner 用 `intent dispatch` 把任务写进队列；Worker 用
   `intent claim-next` 抢单。派单是逻辑队列，不等于创建 agent。
4. **一 agent 一身份**：每个 Worker 一个独立 `agent_id` + 独立 role token。
   禁止同一个进程换 token 轮扮多个 Worker；禁止把 Planner 和 Worker 塞进
   同一个上下文。
5. **不能建就如实降级**：平台不能创建独立子代理时，Leader 返回
   `DEGRADED_NO_SUBAGENT`，由用户显式选择 solo；不得自己扮 Worker 发包，
   不得声称“多 agent 已运行”。

## Planner 需要扩容时

Planner 不直接建 Worker。它给 Leader 发一条结构化状态：

```bash
$PY $B --target $T --role Planner --role-token "$BODY_ROLE_TOKEN" msg send \
  --to Leader --kind status \
  --text "[spawn_request] role=Worker count=2 reason=queue_depth=6 idle=0"
```

Leader 收到后按顺序处理：

1. 跑 `host next --json`，看 `next_action`；
2. 返回 `CREATE_WORKERS`：用剩余 `worker_cards[i]` 建 Worker，每个槽位一个独立
   agent，记录 `agent_id`；
3. 返回 `spawning` / `WAIT_*`：等，不重复建；
4. 没有卡或平台配额拒绝：如实报“平台配额受限”，记录实际 agent 数；不得
   伪造 worker，也不得让 Planner 自己发包补位。

如果平台明确允许 Planner 创建子代理，仍建议由 Leader 统一建池；Planner 亲自
建时必须把每个 `agent_id` 回写给 Leader，并遵守“一个根”的约束。

## 平台层的四个已知上限

| 上限 | 事实 | 处理 |
|---|---|---|
| P1 每请求 1 个 Organizer | 根配额，不是总 agent 数 | 根内部派生 Planner/Worker；不要为并行再开请求 |
| P2 UI 可见性不能机器验证 | `check_roles` 只能验 token 层 | 角色表强制带 `agent_id`；看不到的写“仅 token，未建对话 agent” |
| P3 host 模式 `bound_pid=0` | 独立性只到 `agent_id_only` | 报告如实写；要真 PID 用 sidecar/role_runner |
| P4 子 agent 按批唤醒 | 领取延迟可达约 5 分钟 | 派单后给 ≥5 分钟观测窗，不因 30 秒无人领就重复建 |

## 验收口径

- `roles.json` / `role-plan.json` 里没有第二个 Organizer。
- 每个 Worker 的 `agent_id` 与 `roles.json` 收据能对上；角色表发包数来自
  `probe-ledger.jsonl`，不来自自述。
- Planner 没有 `probe` / `record` / `verify` 记录；Worker 没有 `intent dispatch` 记录。
- 没有独立子代理时，报告里出现 `DEGRADED_NO_SUBAGENT` 或 `agent_id_only`，
  不出现“已多 agent 运行”的假声明。

## 战术节奏（v8.3.3 R3 增补）

- 信息流：Leader 立边界 → Planner 读 `brief` 的 `guardrails` 与 `skill matrix` 派带 `candidate_id/why/falsify` 的 intent → Worker 按卡片 `requires` 自检后探测 → Verifier 独立路径复核 → Leader 看 `can-close` 与 `campaign.py reconcile`。
- 决策源统一优先级：`expand > lead > hypothesis > gap > proposal`；`campaign.py tick` 的 `WAKE_PLANNER.proposals` 只是 strategist 提示，需 Planner 显式确认并 dispatch。
- 约束口径统一：scope 声明的方法若被 constraints deny，`constraint lint` 报 `SCOPE_CONSTRAINTS_METHOD_CONFLICT`；运行期以 constraints 为准，Leader 先统一再跑。
- 卡点先读拒绝码的 `fix`：约束/策略/scope/gate/requirements 都有可执行改法；`REQUIRES_NOT_MET` 先补 `write_auth/verifier/two_accounts`，不要在角色间私自绕过。
