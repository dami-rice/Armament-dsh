# agents/ —— v8 host-first 角色路由

> 唯一入口是根目录 `START_HERE.md`。本目录只定义角色边界，不定义第二套启动流程。
>
> Leader 是主 agent，唯一直接对用户说话；Planner / Worker / Verifier 是子代理；
> Body 是 CLI 躯体，不是 agent。角色只能通过 `body.py` 改状态、经 mproxy 旁路发包，
> 不许直接改 `state.db` / `graph.jsonl` / `traffic.jsonl`。
>
> **组织树见 `ORCHESTRATION.md`**：每个用户请求只允许 1 个 Organizer 根（Leader）；
> Planner 只派 intent，不创建 Worker；Worker 池由 Leader 用 `worker_cards` 创建。

## 路由表

| 角色 | 文件 | 一句话 | 能发包吗 | 能写探索图吗 |
|---|---|---|---|---|
| Leader | `Leader.md` | 收任务、立目标、按 `host next` 派卡、看摘要 | **不能** | 只能 `goal` / `hint` / `msg` |
| Planner | `Planner.md` | 读图、判缺口、派 intent | **不能** | 只能 `intent dispatch` |
| Worker | `Worker.md` | 领一条 intent、执行、写回、即停 | 能（scope 内） | 只能写自己 claim 的 intent |
| Verifier | `Verifier.md` | 独立复现或证伪 finding | 能（scope 内，含写/PoC） | 只能 `verify` / `close-gap` |
| Body | `Body.md` | 无决策的 CLI 躯体 | 不主动发 | 只落库，不决策 |

## 启动顺序

1. 用户给出 `MISSION.md`（任务描述 + 目标 + 预算 + 禁止行为）。
2. Leader 执行：
   ```bash
   python3 body.py env --target <task_dir>       # 先拿 $PY / $B / $T
   $PY $B --target $T --role Leader mission bootstrap --file $T/MISSION.md --workers 3
   ```
3. 先创建 Leader 自己（宿主主 agent），把 `leader_card.prompt` 原样交给它。
4. Leader 按 `$PY $B --target $T --role Leader host next --json` 的 `next_action`：
   - `CREATE_PLANNER`：用 `planner_card` 创建 Planner 子代理；
   - `CREATE_WORKERS`：用对应 `worker_cards[i]` 创建 Worker 子代理；
   - `CREATE_VERIFIER`：才用 `verifier_card` 创建 Verifier；
   - `WAIT_*`：等，不重复创建；nonce 是一次性的。
   **Worker 池由 Leader 建；Planner 不创建 Worker，只 `intent dispatch`。**
5. 每张卡先执行 `must_run` 换 role token，再把卡里的 `prompt` 原样给子代理。
6. 子代理 `hello` 成功后，`role status` 的 `can_probe=true` 即可开始；
   `ready=true` 不是开工前置，Verifier 始终按需拉起。
7. 派单后给子 agent 至少 5 分钟唤醒/领取窗口；不要把 30 秒无人领判成失败，
   也不要为同一个槽位重复建 agent。

## 共同硬边界

1. **范围锁**：只打 `scope.json` 的精确 `host:port`，scheme 必须一致。
2. **写动作**：scope 内 POST/PUT/PATCH/DELETE 直接放行；越界、scheme 不符、
   超预算、超速率一律拒绝。没有额外确认层。
3. **方法与边界**：scope/constraints 内读/写/上传/删除/状态变更/PoC/提权/横向/批量/并发都可测；不设只读/爆破/DoS/exploit 预设禁令，速率与配额按框架硬边界执行。
4. **目标导向收口**：按目标验收与影响面收口；第一次命中不等于停止，授权内可继续扩线验证；WAF/验证码/限流拦截换编码/参数/方法/入口继续。
5. **记账**：每次发包后 `record-exchange`；每个结论带 `from_intent` 血缘。
6. **不越权**：用 `role check --role <角色> --cmd "<命令>"` 自检。

## 统一调用形式

```bash
$PY $B --target $T <子命令> ...
```

- `$PY` / `$B` / `$T` 来自 `body.py env --target <task_dir>`，不要手写解释器或仓库绝对路径。
- 角色命令加全局 `--role <角色>`；执行类命令再加 `--role-token "$BODY_ROLE_TOKEN"`。
- 退出码：`0` 成功/allow；`2` deny/越权/参数错；`3` can-close=false 或角色未就绪。

## 状态文件（写只走 Body）

```
target/
  MISSION.md           用户原文任务单
  mission.json         机器任务单（范围/禁止/目标/阶段）
  role-plan.json       启动卡（只存 nonce sha256）
  roles.json           角色收据（只存 token sha256）
  scope.json           精确 host:port + scheme + 预算
  graph.jsonl          统一探索图（append-only）
  goals.json           目标态；关闭必须带 reason/evidence
  state.db             findings / primitives / traffic 的 canonical 库
  traffic.jsonl        全量请求账本
  probe-ledger.jsonl   预算唯一来源
  evidence/            finds / exchanges / action / verifier 证据
```

没有额外确认层；范围、预算、速率是唯一硬边界。

## 角色手册速查（v8.3.3 R3 战术层）

- 每份手册末尾都有「战术手册」：Planner 选源/派单三件套与卡路由，Worker 探测顺序与拒码 fix，Verifier 独立复现判据，Leader 边界/角色/campaign，Body CLI 对账。
- 配套命令：`body.py brief`（裁剪+guardrails）、`body.py skill matrix`（6 oracle / 6 manual-only）、`body.py constraint lint`（dead_rule/fix）、`campaign.py reconcile`（状态重算）。
