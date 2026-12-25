# 第一次跑通：从建 target 到收口

这份文档教的是**流程形状**，不是某个具体靶场。它假设你已经有一个在 scope 内的目标，
无论是自建测试服务、客户系统，还是练习环境。

> **关于靶场**：本技能包**不附带、也不需要**内置靶场或测试套件。
> 框架不附带评测靶场，不要拿测试数据当开工前提。想要一个练手目标，自己起一个最简 HTTP 服务即可，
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

# 3) Worker 直接用任意 HTTP 工具访问目标（统一经 mproxy 旁路自动采集）
#    curl https://target/... -H "X-APF-Intent: <iid>" 或 Python requests / 浏览器均可
python capture.py --target "$T" ensure        # 一般由 body.py/capture.py 首次命令自动拉起
python capture.py --target "$T" search --host <host> --body-contains <关键词>
#    旧直连兼容出口已彻底移除；请求统一走 armament_exec / mproxy（租约头自动注入）。

# 4) Worker 记录 finding（必须带 --agent）
python body.py --target "$T" --role Worker-1 --agent <worker-id> record \
  --kind finding --intent <iid> \
  --json '{"title":"...","vuln_class":"...","severity":"...","summary":"...","evidence":["<evidence 路径>"],"reportable":false}'

# 5) Verifier 独立复核（另起进程！不要在同一上下文里做）
# 使用复核上下文（armament_exec 自动注入当前复核租约头，无需手写 -H 或指定 curlrc）：
curl -sS "<url>"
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

1. 直接发请求后 `capture.py search/get` 能看到本次流量与响应正文，或经 mproxy 发包后返回真实 status code 并落盘 evidence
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
| `body.py probe` 报 invalid choice | 直接用自己的 HTTP 工具发包（旁路自动记录）；mproxy 代理请求 仅历史兼容 |
| `SCOPE` / `BUDGET` / `RATE` / `LAB` | 闸门正常拦截，不要设法绕过 |

更多见 `05-troubleshoot.md`。

## 附：统一出站执行规则（由 prompts/source 单源生成）

<!-- AUTO-GEN:EXEC_RULES -->
<!-- @generated-file-sha256: 156a035a5e5eabb65518edf9536bd14427b3d0c8800f76181f33017175ffd0d8 -->
## 统一出站执行与边界规则（B3 单一真源）

### 1. 唯一发包通道：armament_exec 与 mproxy
- 所有 shell 命令与目标请求统一通过 `armament_exec(script="...")` 执行（POSIX bash，工作目录默认为目标目录）。不要直接用宿主 pwsh、原生 PowerShell 或未注入代理的 shell 访问目标；DSH 原生 `web_fetch` 无法走 mproxy，访问目标范围 URL 会被出站闸门拒绝。
- 出站默认走当前项目 mproxy（进程内 `HTTP_PROXY` / `HTTPS_PROXY` / `http_proxy` 与 `CURL_HOME` 指向的临时 curlrc 已由执行器自动注入），默认不安装系统代理/PAC 钩子。禁止手动 source 代理环境脚本（禁止加载 `proxy-env.ps1`）、禁止使用 `--noproxy` / `-NoProxy` / `NO_PROXY=*` / 清空 `HTTP_PROXY` 或跳过配置注入的参数绕过代理。
- 租约三头（`X-APF-Intent` / `X-APF-Attempt` / `X-APF-Fencing`）由执行器自动注入（curl 走临时 curlrc，Python `requests` / `urllib` / `httpx` 走 `http_lease` 自动合并）；正常 curl 直接写 `curl -sS http://...` 即可，无需手写 `-H` 三头。手动调用脚本时也不要覆盖或伪造这三头。

### 2. 启动自检与 attach 顺序
1. 第一步本地自检（attach 前目标请求会被 mproxy 以 409 拒绝，属预期）：在 `armament_exec` 内执行临时文件 `mktemp` 读写（例如 `P=$(mktemp "${TMPDIR:-/tmp}/apf-pf.XXXXXX") && printf ok > "$P" && cat "$P" && rm -f "$P"`），并可用 `curl -sS -m 8 http://apf-control.internal/__selfcheck` 检查 mproxy 是否为本目标实例（自检响应不含上游流量、不计配额）。自检成功调用 `armament_preflight(ok=true)`，失败调用 `armament_preflight(ok=false, detail="报错摘要")` 并结束。
2. 第二步绑定派单：调用 `armament_attach(intent_id=..., assignment_id=...)` 绑定 Planner 派单（禁止调用 `armament_claim` 自行抢单或重领）。attach 返回 `attempt_id` 与 `fencing_token`（由工具内部自动持有注入，Worker 不要打印、落盘证据或外传）。派单无 TTL 租约，插件每 60 秒自动心跳，正常收尾必须调用 `armament_finish`。
3. 目标绑定：托管 Worker 可省略工具 `target` 参数（自动使用派单目标）；显式传入必须等于派单目标，否则返回 `TARGET_SCOPE_MISMATCH`。不要在脚本里读取 `.worker_token`、`.tokens` 等凭据文件，不要直接改 Armament 数据目录文件（统一走宿主工具回写）。

### 3. 方法、Scope 与预算边界（与 Scope Grant 机制对齐）
- 默认仅允许只读 GET/HEAD/OPTIONS；写/上传/删除与扩大 hosts 需 Scope Grant 授权。不要把「面板自动派发」理解为默认可写；是否放行以 mproxy `guard` 实时裁决与当前有效 Scope Grant 为准。
- 需要扩大 hosts/端口、增加写方法或突破预算时：说明业务理由并申请 Grant（需要人工审批的在面板确认），获批后使用返回的一次性 `actionRef` 凭据执行对应动作（注意正确拼写为 `actionRef`，不是下划线变体），`actionRef` 不得写进证据正文或跨动作复用。
- 计量口径：`used_actual` 以 mproxy 旁路捕获的实际目标流量为准（唯一扣减配额口径）；`used_reported` 是插件按可见工具调用估算的对照值，不扣配额。脚本内部批量请求同样经 mproxy 自动按实际请求数计量。

### 4. 拦截与错误码处理通则
遇到拦截先看响应 JSON 的 `code`、`action`、`retry_after` 字段与 `X-APF-Guard` 头（`armament_exec` 也会附带处理指引），严格按 `code` 对应动作执行，禁止绕过代理直连或盲目重试：
- 配额类（如 `INTENT_BUDGET_EXCEEDED`）：立即停止一切目标请求，调用 `armament_finish`（或向 Planner 报告）申请追加预算，不要换工具或换路径继续打。
- Scope / 方法类（如 `SCOPE_POLICY_DENIED`、`SCOPE` 越界、`METHOD_DENIED` / `METHOD` 不允许）：停止该 host 或该方法测试；确需继续先申请对应 Scope Grant，不得换编码/改头伪造绕过授权边界。
- 租约与栅栏类（`LEASE_EXPIRED`、`MISSING_LEASE_HEADERS`）：重新 `armament_attach` 核对当前有效派单；`FENCING_REQUIRED` 按 `action` 提示处理（未 attach 先 attach）；`STALE_LEASE` / `FENCING_MISMATCH` 说明派单已换代或隔离，必须停止旧 token 请求并报告 Planner 等待显式 requeue。
- 速率/并发类（`BUDGET_BUSY` 等）：按 `retry_after` 秒数退避后重试，不并发硬冲。
- 浏览器场景票据：需要真实浏览器访问目标时，通过服务接口 `createBrowserSession` 创建带一次性会话票据的隔离浏览器（票据自动注入扩展，URL 不携带令牌，mproxy 兑换票据后按当前实时租约与 scope 裁决；票据过期返回票据失效码，不直接放行也不写污染账本）。

## 常见错误码与标准处理表（action 机读对照）

拦截响应与 `armament_exec` 输出中的 `code`、`action`、`retry_after` 以本表为第一解释口径（与 mproxy `guard` 实时裁决一致）。允许 `action` 枚举仅 5 个：`none`（无需专门处理）、`reattach`（重新 attach 或核对当前派单绑定）、`backoff`（按 `retry_after` 退避后重试）、`request_budget`（停止发包并申请追加预算/Grant）、`stop`（停止该方向并报告，禁止自行绕过或重试旧凭据）。

| code | action | retry_after 建议 | 说明与操作要点 |
| --- | --- | --- | --- |
| INTENT_BUDGET_EXCEEDED | request_budget | 0 | 意图实际流量配额耗尽；立即停止一切目标请求，向 Planner/面板申请追加预算，收尾调用 `armament_finish` |
| BUDGET_BUSY | backoff | 5 | 意图或目标配额并发结算忙/速率窗口排队；按 `retry_after` 秒退避，勿并发重刷 |
| SCOPE_POLICY_DENIED | stop | 0 | 目标 host/端口/路径超出当前 scope 策略；停止该地址，核对简报，确需测试先申请 Scope Grant（需人工确认的在面板操作） |
| SCOPE_INVALID | stop | 0 | scope 参数或结构不合法；核对 target 与 scope 定义，不要尝试编码变形绕过 |
| SCOPE_MISSING | stop | 0 | 缺少有效 scope；先确认项目 scope 已初始化并绑定正确 target |
| SCOPE_CHANGE_NEEDS_GRANT | request_budget | 0 | 修改/扩大 scope（hosts 或方法）需要有效 Scope Grant；走审批后携带一次性 `actionRef` 执行 |
| METHOD_DENIED | stop | 0 | HTTP 方法不被当前 scope 允许（默认仅 GET/HEAD/OPTIONS）；不要换方法绕过，写方法须 Scope Grant 授权 |
| CONNECT_METHOD_DENIED | stop | 0 | CONNECT 隧道目标或方法被拦截；仅允许策略内隧道，勿尝试非授权 CONNECT 直连 |
| LEASE_EXPIRED | reattach | 0 | 当前租约已过期；重新调用 `armament_attach` 绑定有效派单后再经 `armament_exec` 发包 |
| LEASE_REVOKED | stop | 0 | 租约/派单已被撤销；停止该派单所有目标流量并报告 Planner，等待新派单 |
| MISSING_LEASE_HEADERS | reattach | 0 | 请求缺少有效租约头；检查是否绕过 `armament_exec` 或手动破坏了自动注入，重新 attach 并统一走 `armament_exec` |
| FENCING_REQUIRED | reattach | 0 | 当前请求缺 fencing 凭据（常见于 attach 前访问目标）；先完成 `armament_attach`，自检请用 `apf-control.internal/__selfcheck` |
| FENCING_MISMATCH | stop | 0 | fencing token 与当前派单代次不符（旧派单）；禁止重试旧 token，报告 Planner 等待显式 requeue |
| STALE_LEASE | stop | 0 | 过期/陈旧派单租约；旧派单不得继续发请求，等 Planner requeue 生成新代次后再绑定 |
| FENCING_TOKEN_UNAVAILABLE | reattach | 0 | 本地租约凭据暂不可用；先重新 attach 恢复绑定状态，仍失败则报告 Planner |
| INTENT_PAUSED | backoff | 15 | 意图处于暂停状态；暂停目标请求，按 `retry_after` 或 Planner 通知恢复后再继续 |
| PAUSED_CHANNEL | backoff | 15 | 目标通道/项目临时暂停；不要绕开暂停直连，按恢复通知或退避后继续 |
| TARGET_SCOPE_MISMATCH | stop | 0 | 工具显式传入的 target 与本次派单绑定目标不一致；省略 target 自动用派单目标，或改成完全一致的目标名 |
| TARGET_OUTSIDE_WORKSPACE | stop | 0 | target 路径不在允许工作区根下；使用项目库内合法目标目录，不要把目录放到系统路径 |

补充说明：`SCOPE` 与 `METHOD` 在 `guard` 响应里可能作为策略阶段标识（`X-APF-Guard` 头/阶段字段）或上述具体 `code` 前缀出现；判断处理方式时以 JSON `code` 列精确匹配上表，查不到精确 `code` 时按对应 `SCOPE*`/`METHOD*` 的 `stop` 原则先停手并核对授权。浏览器会话票据相关失败（如票据过期/被撤销导致的非 2xx）不会写入目标流量账本；需通过服务重新签发会话票据（不要改用 curl 绕开浏览器会话限制）。
<!-- /AUTO-GEN:EXEC_RULES -->
