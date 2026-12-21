# ARCHITECTURE_V7 —— 统一探索图 + 五角色边界

> v7.0.0 的目标不是新增攻击面，而是把 v6 的「躯体 CLI」补成
> **一张可追溯的图 + 五个不越权的角色 + 外脑可审计的记账通道**。

## 1. 分层

```
┌────────────────────────────────────────────────────────────┐
│ 人：任务边界 / 目标（写动作在 scope 内直接放行）            │
├────────────────────────────────────────────────────────────┤
│ Leader（对话官）  ── approve/reject/steer/status/graph show │
│ Planner（指挥官） ── graph/candidates/intent dispatch       │
│ Worker（干事）    ── claim/gate/scope-check/记录/发包/即停  │
│ Verifier（验证官）── verify/close-gap/独立复现              │
├────────────────────────────────────────────────────────────┤
│ Body：无决策 CLI（target/state/gate/ledger/traffic/report） │
├────────────────────────────────────────────────────────────┤
│ 磁盘：scope.json / graph.jsonl / goals.json / state.db      │
│       traffic.jsonl / probe-ledger.jsonl / evidence/        │
└────────────────────────────────────────────────────────────┘
```

- Leader 不调用 `gate`/`record-exchange`；Planner 不写 find/finding；
  Worker 只能写自己 claim 的 intent；Verifier 不改原始 evidence。
- `role_policy.py` 是白名单的代码单一来源；`agents/*.md` 是人读说明；
  `body role check` 是机器自检。

## 2. 统一探索图

`target/graph.jsonl` 是 append-only 事件日志。每次创建/更新追加一条**完整快照**，
读取时按 `id` 取最后一条；历史变更不丢，禁止手改/删除。

节点：

| kind | 状态 | 谁创建 | 说明 |
|---|---|---|---|
| `begin` | `open` | Body | 目标初始化 |
| `goal` | `open/met/abandoned` | 人（close-goal） | 目标态镜像；只有人能改终态 |
| `intent` | `open→running→done/blocked/exhausted/stopped/deleted` | Planner | 一条可执行意图 |
| `find` | `confirmed/dismissed` | Worker | 观察到的事实 |
| `finding` | `pending/confirmed/dismissed` | Worker/Verifier | 结论；pending 待独立验证，confirmed 确认，dismissed 证伪 |
| `hint` | `active/consumed` | Leader/人 | 方向提示 |
| `digest` | `active/superseded` | Planner/Verifier | 阶段性摘要 |

字段：

```json
{
  "id": "intent-xxxxxxxxxx",
  "kind": "intent",
  "state": "open",
  "payload": {"summary": "...", "asset_ids": [], "test_class": "login_surface"},
  "priority": 0,
  "origin": "planner",
  "owner": "",
  "parent_ids": ["find-..."],
  "from_intent": "",
  "created_at": "...", "updated_at": "...", "completed_at": "",
  "evidence": [],
  "confidence": "observed",
  "verification": {}
}
```

血缘规则：

1. Planner 派 intent：`parent_ids` 必须指向真实存在的 find/intent。
2. Worker 写 find/finding：`--intent` + `--agent`；body 校验 intent.owner==agent。
   未确认 finding 以 `pending` 入图并带 `needs_verification=true`，Verifier 可直接验证。
3. Verifier 复核：`verification{by,result,independent,evidence,ts}`；
   证据不得与原始 evidence 重叠。
4. 继承只读：后续 intent 可以 `parent_ids` 引用别人的 find/finding，
   但不得向别人的 intent 写回。

## 3. 记账与预算

三层账，各司其职：

| 文件 | 作用 | 谁写 |
|---|---|---|
| `traffic.jsonl` | 全量请求（含外脑） | probe/adapter/body.record-exchange/record |
| `probe-ledger.jsonl` | 预算唯一来源 | 同上（append 同步） |
| `state.traffic` | sqlite 视图，报告同源 | `state.import_traffic`（按 digest 幂等） |

- 外脑发包后必须 `body record-exchange`；`record` 带 HTTP 交换也自动补账。
- audit 全量扫描 `traffic.jsonl`：scope 外 endpoint、scheme 不匹配一律 FAIL；
  `body-records.jsonl` 的 exchange 声明必须能在 ledger 找到 `exchange:<id>`；
  ledger 超过 `max_probes` 即 `BUDGET_EXCEEDED`。
- `gate` 在预算为 0 或动作预算超额时 `deny/BUDGET`，不再 allow。

## 4. 收口

`body can-close` 检查：

- open goals；open routes；blocking gaps；rotation/surface 候选。

默认仍返回 `close=false`。人签目标（所有目标 met/abandoned 且 `closed_by` 是人）
只覆盖目标层：**open_routes / blocking_gaps 仍否决 `close=true`**；
rotation/candidates 只作提示，`residual_reasons` 始终完整保留。

## 5. 能力层（v7.4 Skill Broker）

`skills/` 的 6 个流程包（recon-web / auth-bypass / api-semantics / vuln-verify /
sqli-impact / traversal-file-read）保持原结构；v7.4 在流程包之上加“知识卡 + 外部索引”：

- `body skill list`：内置包、内置卡、target registry；`--scope cards` 只看 12 张知识卡。
- `body skill add --source SKILL.md --format reference`：外部 reference 只建索引，
  不复制全文、不执行脚本。
- `body skill add --text "..." --format card`：用户卡落 `target/skills/user/`。
- `body skill route --scenario ... --role ...`：角色相关路由；无命中返回
  `matched=false`、`items=[]`、`fallback="pending"`，**不默认 recon-web**（决策 3 暂缓）。
- `body skill show --id ... --level card|section`：reference 禁止 `full`；
  `risk=red` 只取判据，`risk=mixed` 只做 `allowed_actions` 内动作。
- `body brief --role planner|worker|verifier`：角色有界上下文；scope/goals/next、
  intent/parents/cards、finding/evidence/counterevidence。
- `body candidates` 每条候选仍带 `skill{package,path}`；`body tools` 追加
  `skill:<包>/<脚本>` 条目（target/tools.json 覆盖时以覆盖为准）。

## 6. 不变量（违反即失败）

1. scope 是唯一硬边界：精确 `host:port` + scheme；不猜子域、不扩 CIDR。
2. 写动作必过 gate；scope 内放行，越界/scheme 不符/超预算拒绝；不再有额外确认层。
3. 方法与数据按授权：读/写/上传/删除/状态变更/PoC/exploit/爆破/并发/横向/影响面扩线在 scope 与 constraints 允许时都可做；速率/配额/预算与 scope 是硬边界，WAF 拦截换变体继续，不设只读或整类禁令。
4. 结论必须有证据；confirmed 必须能被 Verifier 独立复算。
5. 账本只追加；预算以 ledger 行数为唯一口径。
6. `graph.jsonl` / `traffic.jsonl` / `probe-ledger.jsonl` 只追加，不修改。
7. 人签只覆盖目标层：目标 met/abandoned 后仍要清 open_routes/blocking_gaps，硬残项继续否决 close。
