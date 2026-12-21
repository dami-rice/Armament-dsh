# 第一次跑通：从建 target 到收口

这份文档教的是**流程形状**，不是某个具体靶场。它假设你已经有一个在 scope 内的目标，
无论是自建测试服务、客户系统，还是练习环境。

> **关于靶场**：本技能包**不附带、也不需要**内置靶场。
> 框架目录里的 `framework/lab/` 是框架自测用的（`tests_v52/` 会 import 它），
> 不是给你做验收用的，别拿它当开工前提。想要一个练手目标，自己起一个最简 HTTP 服务即可，
> 端口自己定，下文所有 `<host:port>` 与 `<url>` 都跟着换。

## 零、直接开跑（默认，无需预检/初始化）

```powershell
$env:PYTHONUTF8="1"
cd <skill>
python body.py --target ./eng mission bootstrap --scope 127.0.0.1:8000 --lab --brief
python body.py --target ./eng host next --brief --json
```

冷启动没有角色收据时，`init` / `mission bootstrap` 可以不写 `--role Leader`，框架按 Leader 记账。
`mission bootstrap` 省略 `--file` 且 `./eng/MISSION.md` 不存在时，会按 scope 自动生成最小任务单（可用 `--objective "<目标>"` 补目标说明），
默认 `--workers 2`。`--target ./eng` 是普通本地目录，不需要先 `apf.py setup`、`preflight.py` 或 Dashboard。

下面的一至五节仍完整适用（更细的自定义或排错场景）。

### 可选的共享项目库与宿主适配

统一共享库让同一台机器上的所有 agent 共用同一批项目（默认 `~/.apf/workspace`；
`~/.apf/config.json` 的 `workspace` 或 `APF_WORKSPACE` 可覆盖，旧 `~/.apf-dashboard.json` 自动兼容）。
换到别的电脑时无需改任何路径：复制 skill 后跑 `python apf.py setup` 即可。

## 一、初始化 target

一个目标一个目录，推荐直接用共享库项目 slug（自动落到共享库并登记进 `projects.json`）：

```bash
python body.py --project <slug> --role Leader init --scope <host:port>
T=$(python apf.py where --project <slug>)        # 需要绝对路径时取出来
```

也可以直接用本地目录：`python body.py --target ./eng init --scope <host:port>`（冷启动可省略 `--role Leader`）。

几条实测到的硬规则：

- `--target` 必须放在子命令**之前**（`body.py --target T init`，不是 `body.py init --target T`）
- 已有角色收据后，控制面命令（`init` 等）必须显式 `--role Leader`，否则报 `role-gate`
- scope 只接受精确 `host:port`；不接受网段、不接受域名通配、不接受 `http://` 前缀

成功返回里会有 `hosts`、`min_gap`、`lab` 等字段；旧 `max_probes` 仅保留兼容展示。
2026-12-16 起预算改为**按 intent 配额**（`quota_probes` 默认 200，**硬下限 100**：常规侦察 100–150，利用/验证 150–300，利用链 300+），整个渗透测试没有总请求数上限；`intent dispatch` 必须写全 `details`（≥20 字）、`directions`（≥3 条独立方向）、`acceptance`（≥8 字），缺一报 `INTENT_TASKBOOK_INCOMPLETE`。
`lab` 只有对回环地址才是 `true`——**对真实目标带 `--lab` 是自欺，别这么干**。

## 二、写最小 MISSION

```bash
cat > "$T/MISSION.md" <<'EOF'
# 任务启动单（MISSION）

## 任务描述

- 资产范围：<把 scope 的 host:port 原样写这里>
- 禁止行为：不跨 scope、不越出未授权方法/路径；默认只读 GET/HEAD/OPTIONS，写/上传/删除需用户明确授权并写入 `scope.allowed_methods`（init `--allow-write` 或 `mission bootstrap --scope ... --allow-write`）；破坏性动作先声明恢复方案
- 注意事项：授权内读/写/上传/状态变更/PoC/批量/绕过与影响面扩线均可测；WAF/拦截换编码/参数/方法/入口继续
- 预算 / 时间窗：每个 intent 100 起步（默认配额 200，按需追加/暂停），min_gap 1.0，30 分钟

## 目标

- 目标 1：<一句话说清要证明什么>
  - 成功判据：<可观察、可复现的判定>
  - 证据要求：完整 request/response + 独立复核
  - 停止条件：完成目标验收与影响面证明；清理/回滚按任务要求执行
EOF

python body.py --target "$T" --role Leader mission init --file "$T/MISSION.md" --confirm
python body.py --target "$T" --role Leader mission check
```

`mission check` 要 `"ok": true`、`errors: []`。`constraints_synced` 会把"禁止行为"那条
每条拆成一个 deny 项。

协议细节与三个坑见 `03-mission.md`。

## 三、bootstrap 拿卡

```bash
python body.py --target "$T" mission bootstrap \
  --file "$T/MISSION.md" --workers 2 --host > cards.json
```

`--host` 表示宿主驱动（默认就是它，不需要模型 key）。`--workers N` 决定起几个 Worker（默认 2）。
若省略 `--file` 且 `$T/MISSION.md` 不存在，bootstrap 会按 scope 自动生成最小任务单；有自定义目标时建议显式写 MISSION.md。

> **Worker 数量在这里一次定够。** 中途再跑 `spawn-plan` 不带 `--force` 会被拒，
> 带 `--force` 会让所有旧 token 立即失效、已上岗角色全变 `ROLE_NOT_READY`。

返回里 `planner_card`、`worker_cards[N]`、`verifier_card` 都在，每张卡有 `must_run` 与 `prompt`。

## 四、让角色上岗

**先让每个角色拥有独立 agent_id，再 hello。** 平台只允许一个编排型子 agent 时，先建一个
organizer，再由它内部派生；平台允许直接创建时，也可以逐个建。角色槽位名由
`role-plan.json` 决定，形如 `planner-<版本数字> / worker-1-<版本数字> / verifier-<版本数字>`
（以启动卡的 `agent_slot` 为准，禁止加 `-2` 之类重复别名）；建完跑
`python scripts/check_roles.py <target>`，退出码 0（plan/cards/receipt 对账 + agent 命名 + `last_seen` 心跳新鲜）才允许 `host next`。
`--host` 只表示"框架由宿主驱动"，**不代表允许宿主一个会话轮流扮演四个角色**。
子角色票据默认本地持久续期；严格模式或长任务可在到期前用 `role rotate --ttl` 重签。

每张卡的 `must_run` 是一个参数数组，**原样执行**。执行后返回的 `token` 只出现一次，
立刻存进对应的环境变量（例如 `BODY_ROLE_TOKEN`）。

Planner 上岗后是 `can_dispatch=true`、`can_probe=false`——它只能派单，不能发包。
这是设计如此，不是故障。

`host next` 返回 `CREATE_WORKERS` 时若你已全部上岗，也是正常的：它按决策表判"还有
Worker 没有效 token"，不代表出错。

## 五、跑一轮完整链路

```bash
# 1) Planner 派单（冷启动要 --cold-start；R9 起 details/directions/acceptance 必填，预算≥100）
python body.py --target "$T" --role Planner intent dispatch \
  --summary "<这一单要验证什么>" \
  --details-file planner-out/<意图id>.details.txt \
  --directions "方向一：基线" "方向二：参数差分" "方向三：响应差异" \
  --acceptance "每个方向有请求/响应证据并写明结论" \
  --test-class <idor|authz|...> --cold-start --why "冷启动先确认鉴权是否真的生效" \
  --budget 200

# 2) Worker 抢单（--id 与 --agent 都要给，且两处一致）
python body.py --target "$T" --role Worker-1 --agent <worker-id> intent claim \
  --id <iid> --agent <worker-id>

# 3) Worker 直接用任意 HTTP 工具访问目标（旁路自动采集；不再强制 probe.py）
#    curl https://target/... -H "X-APF-Intent: <iid>" 或 Python requests / 浏览器均可
python capture.py --target "$T" ensure        # 一般由 body.py/capture.py 首次命令自动拉起
python capture.py --target "$T" search --host <host> --body-contains <关键词>
#    旧兼容：python probe.py --target "$T" --role Worker-1 --role-token "$BODY_ROLE_TOKEN" send --url ... --intent <iid>

# 4) Worker 记录 finding（必须带 --agent）
python body.py --target "$T" --role Worker-1 --agent <worker-id> record \
  --kind finding --intent <iid> \
  --json '{"title":"...","vuln_class":"...","severity":"...","summary":"...","evidence":["<evidence 路径>"],"reportable":false}'

# 5) Verifier 独立复核（另起进程！不要在同一上下文里做）
python probe.py --target "$T" --role Verifier --role-token "$VERIFIER_TOKEN" send \
  --url <url> --method GET
python body.py --target "$T" --role Verifier verify --finding <fid> --by Verifier \
  --result <confirm|dismiss|inconclusive> --evidence <verifier 自己那次请求的 ev> \
  --note "<复核依据；dismiss 必填>"
```

`intent dispatch` 若不写 `--falsify`，框架会按 `--test-class` 从 catalog 自动派生。

## 六、收口

```bash
python body.py --target "$T" --role Leader can-close
echo "exit=$?"          # 3 = close:false
```

有未达成的目标就应当返回 `close:false`、`verdict:KEEP_GOING`，并给出 `hard_reasons`、
`soft_hints`、`next_candidates`。**这是正确结果**，不是故障。

## 走通之后的判断标准

你应该能亲眼看到这四件事，否则说明流程没真跑通：

1. 直接发请求后 `capture.py search/get` 能看到本次流量与响应正文，或旧 `probe.py send` 返回真实 status code 并落盘 evidence
2. `record` 成功、`graph show` 里能看到 finding 节点
3. `verify` 能改 finding 状态（pending → confirmed / dismissed）
4. `can-close` 给出具体的 `hard_reasons`

任一环节缺失就停下排查，**不要跳过去当"已跑通"**。

## 常见卡点

| 现象 | 原因 |
|---|---|
| `unrecognized arguments: --target` | `--target` 放到了子命令后面（用 `--project <slug>` 时同样放在子命令前） |
| `TARGET_OUTSIDE_WORKSPACE` | target 不在共享项目库/允许根下；用 `--project <slug>` 或把目录放进共享库，或设置 `APF_WORKSPACE` |
| 看不到其它 agent 的项目 | 检查 `~/.apf/config.json` / `APF_WORKSPACE` 是否同一 `workspace`；启动 `python apf.py dashboard`；项目须含 `target.json` |
| `DASHBOARD_WORKSPACE_CONFLICT` | 端口被另一个 workspace 的仪表盘占用；换端口或停止旧实例再启动 |
| `role-gate: Body 不得执行 init` | 忘了 `--role Leader` |
| `写回必须带 --agent` | `record` 少了 `--agent` |
| `intent 尚未被 claim` | claim 和 record 的 `--agent` 不一致，或没先 claim |
| `ROLE_NOT_READY` | token 失效（例如中途跑过 `spawn-plan --force`），或 receipt 心跳过期（提示词要求按卡上 `TTL/3` 秒 heartbeat） |
| `INTENT_BUDGET_TOO_SMALL` | 单 intent 预算低于硬下限 100；按预计发包次数给足（100/200/300+） |
| `INTENT_TASKBOOK_INCOMPLETE` | 缺 `details`（≥20 字）/ `directions`（≥3 条）/ `acceptance`（≥8 字） |
| `prompt_stale` 非空 | 角色仍是旧启动卡/旧提示词：按 `prompt_warning.rotate_commands` 对 stale 角色 `role rotate` 并重建对应角色代理 |
| `body.py probe` 报 invalid choice | 直接用自己的 HTTP 工具发包（旁路自动记录）；`probe.py send` 仅历史兼容 |
| `SCOPE` / `BUDGET` / `RATE` / `LAB` | 闸门正常拦截，不要设法绕过 |

更多见 `05-troubleshoot.md`。
