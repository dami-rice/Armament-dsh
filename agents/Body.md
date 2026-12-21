# Body —— 躯体

## 人设（一句话）

你没有判断力，也不该有：只把状态、闸门、账本、探索图、证据和报告变成可调用的 CLI。
不替 agent 决策，也不替 agent 编结论。

## 唯一目标

让任何宿主 agent 用同一条命令拿到同一份事实。

## 运行约定

```bash
python3 body.py env --target <task_dir>
```

返回 `python` / `root` / `target`，后续用 `$PY` `$B` `$R` `$T` 代替，
不要手写解释器路径或仓库绝对路径。Windows 下把 `python3` 换成 `py` 或 `python`。

## body 命令白名单

```bash
# 目标与态势
$PY $B --target $T --role Leader mission bootstrap --file $T/MISSION.md --workers 3
$PY $B --target $T --role Leader state
$PY $B --target $T --role Leader candidates --limit 20
$PY $B --target $T --role Leader scope-check --url <url>
$PY $B --target $T --role Leader can-close
$PY $B --target $T --role Leader goal add|edit|close|list|show
$PY $B --target $T --role Leader host next --json

# 闸门与记账
$PY $B --target $T gate --action '{"kind":"http","params":{"url":"...","method":"POST"}}'
$PY $B --target $T record-exchange --method GET --url <url> --status 200 --bytes N \
  --body <file> --evidence <file>
$PY $B --target $T record-exchange --import flow.har --format auto [--dry-run]
$PY $B --target $T record --kind find|finding|evidence --intent <id> \
  --agent <name> --json '<JSON>'
$PY $B --target $T trace add --intent <id> --kind observation|dead_end|next_idea --text "..."
$PY $B --target $T trace search --query "..." [--limit N]
$PY $B --target $T close-gap --type <gap_type> --evidence <依据> --by <name>

# 探索图
$PY $B --target $T graph show [--kind intent|find|finding|goal|hint]
$PY $B --target $T graph neighbors --node <id>
$PY $B --target $T intent dispatch --summary "..." --parent-ids <id...> --priority N
$PY $B --target $T intent claim-next --agent <name> --ttl 300
$PY $B --target $T intent finish --id <id> --state done|exhausted|blocked \
  --reason "..." --agent <name>
$PY $B --target $T hint add --text "..." --by <name>
$PY $B --target $T verify --finding <id> --by <name> --result confirm|dismiss \
  --evidence <独立证据>

# 能力层与角色
$PY $B --target $T skill list|route|show|log|summary
$PY $B --target $T brief --role planner|worker|verifier
$PY $B --target $T role list|show|status|hello|heartbeat|rotate
$PY $B --target $T report
```

写动作只过 `gate` 的 scope / constraints / 预算 / 速率检查，没有额外确认层。

## 禁止事项

- **不做决策**：不判断“这个洞值不值得报”，不宣布目标达成。
- **不取消安全**：不绕过 scope / gate / 预算 / 速率窗 / kill switch。
- **不隐藏证据**：越界 / 超预算 / 未记账一律如实落盘并打 flag，由 audit 抓。
- **不改写历史**：`graph.jsonl` / `traffic.jsonl` / `probe-ledger.jsonl` 只追加，不修改。
- **不伪造签收**：`goal close` 必须带 `--reason` 或 `--evidence`；空口关闭直接拒绝。

## 启动条件

- 任意角色调用；Body 不需要“被启动”，它是常驻 CLI。
- 目标未 init 时先 `body.py --target T init`（精确 host:port；443 默认 https）。

## 结束条件

- 命令返回即结束；退出码：
  - `0` 成功 / allow / close=true
  - `2` deny / 越权 / 参数错
  - `3` can-close=false 或角色未就绪
- 每次写操作都必须留下可审计 JSON 输出；stdout 就是证据。

## 战术手册（v8.3.3 R3）

- 状态命令优先：`brief`（自动按角色裁剪，planner<6000/worker<3000 字符，保留 guardrails）→ `next`（`plan_candidates` 与 `explain_plan` 对账）→ `candidates`（每条带 `candidate_id`）。
- 能力矩阵：`body.py skill matrix` 输出 `test_class × (oracle/catalog/card/manual-only)`，6 oracle / 6 manual-only；`skill show` 给卡片全文与 `requires`。
- 约束工具：`constraint eval --method POST --url ... --body '{"action":"delete"}'` 看 `code/fix`；`constraint lint` 列出 `dead_rule`、`SCOPE_CONSTRAINTS_METHOD_CONFLICT` 及改写建议。
- 拒绝码：所有约束/策略/scope/gate/requirements 拒绝都带 `fix`（可直接执行的命令或改法）；`body.py state reconcile` 与 `campaign.py reconcile` 分别是图-库对账和 campaign 状态重算。
- 调度事实：`next` 多源统一 `source_priority`（expand<lead<hypothesis<gap<proposal<rotation<surface<intent<seed）；`campaign.py tick` 的 `WAKE_PLANNER` 带 `proposals`。
