# BODY_API —— `body.py` 对外契约（v6.0）

`body.py` 是躯体唯一稳定驱动面。任何能执行 Shell 的 agent 都可以调用；
不需要 import 框架模块、不需要模型 key。所有输出为 JSON（UTF-8），错误也尽量 JSON。

## 1. 通用形式

```bash
python3 body.py --target <T> <subcommand> [options]
```

`--target` 必须在子命令前。`T` 是目标工作目录（`target.py init` 创建）。

退出码：

| 码 | 含义 |
|---|---|
| 0 | 成功 / allow / close=true |
| 2 | gate 的 ask/deny、scope-check 越界、close-goal 拒签、参数错误 |
| 3 | can-close=false |
| 其他 | 子进程（target.py/report.py）失败，原样透传 |

## 2. 子命令

### `init`

```bash
python3 body.py --target T init --scope host:port [--scope host2:port] \
  [--lab] [--auto] [--min-gap 1.0] [--max-probes 20] [--scheme https]
```

调用 `target.py init`；`--auto` = init + baseline + recon + plan。输出统一为
`schema=body-init/v1`：init 字段平铺，`--auto` 的 one-shot 结果放在 `one_shot`。
即使 target.py 打印多个 JSON 对象，body 也会合并成一个对象，便于外部 agent 解析。

### `state`

```bash
python3 body.py --target T state
```

`schema=body-state/v1`，字段：

- `hosts`、`scope`：scope 声明；
- `recon`：`assets/endpoints/params/auth_surfaces/gaps` 计数；
- `goals`、`routes`：summary；
- `traffic`、`ledger`：请求数/账本行数；
- `session`：已注入会话的 host 列表。

### `candidates`

```bash
python3 body.py --target T candidates [--limit 50] [--no-rotation]
```

`schema=body-candidates/v1`，`count` + `candidates[]`（id/source/method/url/why/test_class）。
只含同 scope、GET/HEAD/OPTIONS；`--no-rotation` 去掉变体候选。

`hypothesis` 候选优先用 recon 图参数；图里没有、但 `traffic.jsonl` 实际请求过的 query
参数会按 canonical URL 补回（只取参数名，不取历史 payload 值）。`body next` 的假设候选
按 endpoint 轮转，`suggested_command` 用 `intent dispatch --candidate-id <candidate-id>`。

### `gate`

```bash
python3 body.py --target T gate --action '{"kind":"http","params":{"url":"...","method":"POST"}}'
# 或 --file action.json
```

`schema=body-gate/v1`：`decision=allow|deny`、`code`、`reason`、
可选 `scope`。scope 内写操作直接 `allow/WRITE_IN_SCOPE`；**只裁决，不执行。**

### `record`

```bash
python3 body.py --target T record --kind finding --json '{"title":"...","status":"open_proof_gap","evidence":["..."]}'
python3 body.py --target T record --kind evidence --json '{"request":"...","response":"..."}'
python3 body.py --target T record --kind find --json '{"key":"value"}'
```

- `find/evidence` 写 `evidence/finds|body/<id>.json`，并追加 `body-records.jsonl`；
- `finding` 调 `state.add_finding`，状态只允许框架定义值；所有 finding 都进探索图：
  未确认（默认 `open_proof_gap`）映射为 graph `pending`，并带 `needs_verification=true`；
  `confirmed` 映射 `confirmed`，`dismissed/ruled_out` 映射 `dismissed`；
- 返回 `schema=body-record/v1`、`id`、`path`；finding 另返 `graph_id` / `graph_state`。

### `scope-check`

```bash
python3 body.py --target T scope-check --url https://host/path
```

`schema=body-scope/v1`：`allowed`、`host`、`scope`、`reason`。越界退出码 2。

### `can-close`

```bash
python3 body.py --target T can-close [--goal "子串"]
```

`schema=body-close/v1`：`close`、`open_goals`、`open_routes`、`blocking_gaps`、
`rotation_candidates`、`reason`、`next_candidates`、`discipline`、`note`。
false→退出码 3。

### `report`

```bash
python3 body.py --target T report [--format generic-markdown] [--out report.md]
```

调用 `report.py`，输出原样透传。

### `inject-auth`

```bash
python3 body.py --target T inject-auth --cookie 'sid=...' \
  [--cookie 'a=1; b=2'] [--header 'X-Api-Key: ...'] [--host app.example.com:443]
```

写 `auth/session.json`（0600）；不发登录请求。返回 `ok/host/cookies/headers/cookie_header`。
多 host 重复调用，`--host` 省略时用 scope 第一个 host。

### `goals` / `close-goal`

```bash
python3 body.py --target T goals
python3 body.py --target T close-goal --id G-xxx --by 你的名字 \
  [--status met|abandoned] [--evidence "..."]
```

`--by` 为 AI/agent/bot/assistant/model/doubao（按词）会被拒，退出码 2。
`close-goal` 记录 `closed_by`。

### `tools`

```bash
python3 body.py --target T tools
```

`schema=body-tools/v1`，默认 6 个工具；`target/tools.json` 可覆盖。

## 3. 标准外部驱动循环

```
init --scope ... --auto
  ↓
loop:
  state
  candidates
  if none:
     can-close
     if close: report; break
     else: read reason/next_candidates; ask human to change goal / inject auth
  pick candidate
  gate(action)            # scope 内读/写/上传/PoC 直接 allow；越界才 deny
  execute with your tool   # Burp/浏览器/Python/xray/nuclei
  record(result)          # finding/evidence
  can-close               # 每轮检查，false 继续
```

## 4. 与内置大脑的一致性

`body_api.read_candidates()` 是唯一实现，评测驱动器 `eval/auto_driver._read_candidates()` 复用同一逻辑；
`public_candidates()` 在其上做标准化/去重/过滤。两条路径不会出现“内置能看见、
外部看不见”的候选差异（`local_surface` 除外，它不发包）。

## 5. 失败处理

- `body gate` scope/constraints 内的读/写/PoC 直接放行（无人工审批）；只有越界才停并换合法路径/方法；
- `can-close` false 不是错误，是“还差未清项”；按 `next_candidates` 继续；
- `scope-check` 越界立即停，不要尝试变体 host；
- 401/403/500 只记 `open_proof_gap` 或换编码/方法/入口继续验证，不要直接写 `confirmed`。

---

# v7.0 增补：探索图 / 记账 / 角色 / 能力层

## 1. 新增或变更的子命令

### `record-exchange`（外脑发包后的唯一标准通道）

```bash
python3 body.py --target T record-exchange \
  --method GET --url https://host/path --status 200 --bytes 1234 \
  --body @resp.txt --evidence evidence/resp.txt [--note "..."] \
  [--via external] [--intent <intent-id>] [--agent <name>]
```

一行完成：`traffic.jsonl` append → `probe-ledger.jsonl` append → `state.traffic` import。
越界/超预算不隐藏：如实落账并返回 `warnings`（`OUT_OF_SCOPE` / `SCHEME_MISMATCH` /
`BUDGET_EXCEEDED`），由 `audit.py` 判 FAIL。`--body` 写到
`evidence/exchanges/<BX-id>.body`，不进 stdout。

返回：`schema=body-record-exchange/v1`，含 `id/path/budget/scope_allowed/warnings`。

### `close-gap`

```bash
python3 body.py --target T close-gap --type endpoint-untested \
  --evidence probe-ledger.jsonl --by verifier-1 [--url ...] [--note ...]
```

显式消解一个 gap；写 `gaps-closed.jsonl`（`gap_type/evidence/by/ts`）。
`gap_engine.infer_gaps()` 会过滤已消解项，并在 `closed_gaps` 里保留审计视图。

### `graph`

```bash
python3 body.py --target T graph show [--kind intent|find|finding|goal|hint] [--limit 200]
python3 body.py --target T graph neighbors --node <id>
```

`show` 返回 `counts/total/open_intents/active_hints/open_goals/nodes`；
`neighbors` 返回 `node/parents/children/upstream/downstream/lineage`。

### `intent`

```bash
python3 body.py --target T intent dispatch --summary "..." \
  --parent-ids <find-id> [<intent-id>...] --asset-ids <id...> \
  --priority 0 --test-class login_surface --by planner
python3 body.py --target T intent dispatch --candidate-id <candidate-id> --summary "..." --by planner
python3 body.py --target T intent claim --id <intent-id> --agent worker-1
python3 body.py --target T intent claim-next --agent worker-1 --ttl 300 --timeout 30
python3 body.py --target T intent finish --id <intent-id> \
  --state done|exhausted|blocked|stopped --reason "..." --agent worker-1
```

- `dispatch` 校验 `--parent-ids` 必须存在；`--candidate-id` 会先把候选物化成
  `lead` 锚点再派 intent（冷启动），同一候选幂等复用 lead；intent 初始 `open`。
  candidate id 不固定前缀：常见 `seed-<host>_<port>`、`I-...`、`ROT-...`，以 `body candidates` 输出为准。
- `claim` 只能对 `open`；owner 为空；成功后 `running`。
- `claim-next` 按优先级扫 open，被别人抢走就跳过并试下一条；返回 `found=false` 表示当前没有可领 intent。每条 claim 仍原子。
- `finish` 只有 owner 能调；终态不可逆。

### `hint` / `steer`

```bash
python3 body.py --target T hint add --text "..." --by leader
python3 body.py --target T steer --text "..." --by <human>
```

`steer` 同时写 `steer.jsonl` 与探索图 hint 节点；Leader 只操舵，不发包。

### `verify`

```bash
python3 body.py --target T verify --finding <finding-id|graph-id> \
  --by verifier-1 --result confirm|dismiss \
  --evidence evidence/verifier/repro.txt [--note ...]
```

- 证据不得与 finding 原始 evidence 重叠，否则 `EVIDENCE_NOT_INDEPENDENT` 退出 2。
- `pending` finding 可直接 verify；成功后 state 变 `confirmed/dismissed`，
  独立证据写入 `verification{}`，Worker 原始 `evidence/payload` 不变。
- 追加 `verification{by,result,independent,evidence,ts}`；同步 `state.db`：
  `confirm → confirmed`，`dismiss → ruled_out`。

### `skill`（v7.4 Skill Broker）

```bash
python3 body.py --target T skill list [--scope all|builtin|target|cards] [--role ...] [--format card|package|reference]
python3 body.py --target T skill add --source /path/SKILL.md --name pengstrike --format reference
python3 body.py --target T skill add --text "..." --name my-card --format card
python3 body.py --target T skill route --scenario "两个账号 BOLA" --role Leader [--top 3]
python3 body.py --target T skill show --id builtin-card/idor --level card|section [--max-lines 120]
python3 body.py --target T skill log --intent <id> --skill <id> --level card --agent worker
python3 body.py --target T skill summary / disable --id <id>
python3 body.py --target T skill check --package recon-web
python3 body.py --target T brief --role leader|planner|worker|verifier [--intent <id>] [--finding <id>] [--scenario "..."]
```

- `--source` 只登记/索引；reference 不复制全文、不执行上游脚本；`--text` 卡落
  `target/skills/user/`。
- `route` 只返回命中的 1–N 条；无命中 `matched=false`、`items=[]`、`fallback="pending"`，
  **不默认 `recon-web`**（v7.4 决策 3 暂缓）。
- `show` 的 reference 只允许 `card/section`；`full` 报 `SKILL_FULL_FORBIDDEN`。
  顶层 reference（如 `user/pengstrike`）没有 `index_row` 时按 `entry.source` 读 SKILL.md；
  有 `--heading` 读对应节。外部 reference 命中同主题内置卡时，`card_ref` 指向
  `builtin-card/<id>`。
- `risk=red` 只取判据；`risk=mixed` 只做 `allowed_actions` 内动作。
- `brief` 是角色上下文入口：leader=任务边界/目标/态势/待决项（不含发包动作）；
  planner=scope/goals/next/skills；worker=intent/parents/why/falsify/cards/traces；
  verifier=finding/evidence/counterevidence。v7.4.4 起四个角色都额外带 `mission` 块；v7.4.5 再加 `role_runtime` 块
  （范围/禁止/注意/目标/角色名单）。
- `check` 解析 SKILL.md 的 `- [ ]` 完成定义；按目标产物标
  `pass/pending/unknown`，`unknown` 不得当 pass。

### `mission`（v7.4.5 任务启动层 + 运行时门禁）

```bash
python3 body.py --target T mission init --file T/MISSION.md \
  --confirm [--replace] [--workers 3]
python3 body.py --target T mission show
python3 body.py --target T mission check [--allow-draft] [--runtime]
python3 body.py --target T mission spawn-plan [--ttl 600] [--workers N]
python3 body.py --target T --role Leader mission bootstrap \
  --file T/MISSION.md [--workers 3] [--force] [--replace]
```

- `init` 把用户原文 `MISSION.md` 解析成 `mission.json`：`description.scope/forbidden/cautions/budget`
  和 `objectives[]`（每个目标带 `success/evidence/stop`）。`--confirm` 前会校验范围、目标、
  角色模型（Leader + Planner/Worker/Verifier）；不完整退出 2。
- 已确认的 mission 再 init 必须加 `--replace`，防止覆盖用户已确认的任务单。
- `check` 缺范围/目标/未确认返回退出码 3；禁止行为/注意事项为空只给 warning。
- `MISSION.md` 改动后 `source_sha256` 不一致，`show/check/brief` 标 `stale=true`，
  `check` 直接失败，必须重新 init。
- `body brief --role leader|planner|worker|verifier` 都会带裁剪后的 `mission` 与
  `role_runtime` 块；没有 mission 的旧 target 返回 `present=false`，不阻断旧流程。
- `spawn-plan` 生成启动卡（nonce 只输出一次，`role-plan.json` 只存 sha256）：
  `--workers N` 生成 `Worker-1..N`（默认 1，上限 8）；不带 `--workers` 时保留旧单 Worker 行为。
- `bootstrap` = `init`（缺失/未确认/`--replace`）→ `check` → `spawn-plan`，返回
  `cards / planner_card / worker_cards / verifier_card / orchestration / next_action`，
  schema `mission-bootstrap/v1`。冷启动无有效收据时 Body 自动按 Leader 记账。
- `mission check --runtime` 在 Planner/Worker 不齐时退出 3；只缺 Verifier 不再报错
  （按需拉起），`next_action.code` 会给出 `NEED_VERIFIER`。

### `msg`（v7.8.0 消息总线）

```bash
python3 body.py --target T --role Planner --agent planner-773 msg send \
  --to Leader --kind status --text "..."
python3 body.py --target T --role Planner --agent planner-773 msg inbox [--peek]
```

- 消息追加写 `target/messages.jsonl`，字段 `seq/ts/kind/from/to/text/ref/data`；
  `kind=note|intent|find|status|goal|constraint|verify`，`text` 截 2000 字。
- 路由匹配 `to == consumer`、`to == base_role(consumer)` 或 `to == all`。
- 游标落 `target/state/inbox-cursors.json`；`--peek` 不推进；`since` 可重读历史。
- 事件钩子会自动发消息：record find → Leader/Planner；intent dispatch/claim/finish → Worker/Planner；
  verify_finding → Leader/Planner。消息是提示，事实仍以 graph/state/goals 为准。

### `role`

```bash
python3 body.py --target T role list
python3 body.py --target T role show --role Worker
python3 body.py --target T role check --role Worker --cmd "record-exchange"
python3 body.py --target T role status
python3 body.py --target T role hello --role Planner --agent <id> --nonce=<nonce>
python3 body.py --target T role heartbeat --token=<token>
python3 body.py --target T role release --token=<token>
```

`role check` 是 CLI 权限白名单，返回 `allowed`；越权退出 2。`role hello/status/heartbeat/release`
是 target 运行时收据：`hello` 用一次性 nonce 换 role token，`status` 看 `can_probe/can_verify/ready`。
`check` 白名单单一来源是 `role_policy.py`；运行时收据单一来源是 `roles_runtime.py`。
`Worker-N` 与 `Worker` 共用权限面；`role hello --role Worker-N` 精确匹配槽位，`--role Worker` 可匹配任一池槽位。

执行命令（`recon crawl`、`body gate`、`intent dispatch`、
`record`、`record-exchange`、`verify`、`init --auto`）在 strict mission 下必须有
Planner + 任一 Worker 的收据，并带对应角色的 `--role-token`；否则退出 3，
`code=ROLE_NOT_READY/ROLE_TOKEN_REQUIRED/ROLE_WRONG_ROLE`。只缺 Verifier 时发包放行，
`verify` 返回 `code=NEED_VERIFIER`。
门禁通过后会把该角色 receipt 的 `expires_at` 滑动续到 `max(1800, role-plan.ttl)`；
长任务不必每 10/15 分钟手动 heartbeat。

登录类探测可携带 `--session-class user_creds`（旧 probe 参数已移除；DSH 中由 `armament_attach` + mproxy 头提供租约）：200 且响应带 `Set-Cookie` 时，
原始 Cookie 写入 `auth/session.json`，后续同 target 的 `probe` 自动携带；证据里的
`Set-Cookie` 仍显示 `[redacted]`，避免把会话写进报告。

### 写动作

写动作由 `gate` 返回 `allow/WRITE_IN_SCOPE`；没有额外确认子命令，也没有 `approval` 字段。

## 2. 语义变更

| 项 | v6 | v7 |
|---|---|---|
| `record --kind finding` | 返回 `path:""` | 返回 `state.db#findings/<id>` + `storage=state.db` |
| `record` 带 HTTP 交换 | 不写 traffic | 自动 traffic + ledger + state import |
| `can-close` | goal 清空后仍被 open_routes/blocking_gaps 否决 | 人签只完成目标层；硬残项仍 `close=false`，residual 完整列出 |
| `scope-check` / `gate` | 只比 host:port | scheme + 默认端口 + 精确 endpoint 一起校验 |
| `gate` | 不查预算 | 预算为 0 或动作预算超额 → `deny/BUDGET` |
| `tools` | 6 个默认工具 | 默认工具 + 4 包 12 个 `skill:*` 脚本 |
| `candidates` | 无能力层建议 | 每条带 `skill{package,path}` |
| `audit` | 只看框架账 | 全量 traffic 扫描 + 外脑声明 vs 账本 + 预算/scheme |
| `audit` 空 evidence | 不检查 | v7.4.6 新增可选 `--strict-evidence`：`record-exchange` 无 evidence 保留痕迹但不再静默 PASS |

## 3. 探索图节点状态机

```text
begin   : open
goal    : open | met | abandoned          ← 只有人 close-goal 能改
intent  : open → running → done|blocked|exhausted|stopped|deleted
find    : confirmed | dismissed
finding : pending | confirmed | dismissed
hint    : active | consumed
digest  : active | superseded
```

节点字段：`id,kind,state,payload,priority,origin,owner,parent_ids,from_intent,
created_at,updated_at,completed_at,evidence,confidence,verification`。

`graph.jsonl` 只追加；读取按 id 取最后快照。禁止手改/删除历史行。

## 4. 退出码补充

| 场景 | 码 |
|---|---|
| `record` 跨意图写回 / verifier 共用证据 / intent 状态非法 | 2 |
| `role check` 越权 | 2 |
| `close-gap` 缺 evidence/by 或未知 gap_type | 2 |
| `approve` 的 `--by` 是 AI | 2 |
