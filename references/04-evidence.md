# 证据与收口：什么算证明

这套框架最核心的主张是：**`confirmed` 不是"打过"，是"有可复算证据且经独立复核"**。
判据写错，整份报告就是假的。

## 三层账本

每个请求都会在三个地方留痕，缺一不可：

| 文件 | 记什么 | 谁来写 |
|---|---|---|
| `traffic.jsonl` | 旧探针流量：method、url、status、耗时、指纹 | mproxy 旁路 / runtime_http |
| `inventory/proxy-logs/flows.jsonl` | 旁路流量：每次 HTTP 交换一行（flow_id、脱敏头、正文 sha、参数、状态） | mproxy 自动采集 |
| `inventory/proxy-logs/blobs/` | 旁路正文（脱敏后按 sha256 去重）、`bindings.jsonl` 发现-流量绑定 | capture.py |
| `probe-ledger.jsonl` | 预算占坑：每条请求一行；按 `intent_id` 统计该意图配额（非取证探针消耗，静态取证 `evidence_fetch` 不消耗攻击配额）。2026-12-21 起行带 `usage_kind`：只有 `actual`（mproxy/真实发包）扣配额 `used_actual`；DSH 估算 `reported` 只记 `used_reported` 作对照与异常提示 | mproxy 旁路自动记账 / `runtime_http` 生成 action evidence |
| `state.db` | 结构化事实：intent、finding、goal、route | `body.py record` 等 |

自己写 HTTP 客户端直接打目标，会让前两者对不上，**审计直接失去意义**。
这就是 `eval/no_direct_http.py` 存在的原因。

## 四种结论状态

| 状态 | 含义 | 产生方式 |
|---|---|---|
| `confirmed` | 有可复算证据，独立复核确认 | `verify --result confirm` |
| `ruled_out` | 已证伪 | `verify --result dismiss`（**必须给 `--note`**） |
| `open_proof_gap` | 证据不足，未收口 | `verify --result inconclusive` |
| `pending` | 刚记录，未复核 | `record` 后的初始状态 |

`inconclusive` 是关键设计：勉强 confirm 会制造误报，dismiss 会把真洞判死，
所以留第三种状态。**它不会自动消失**——会在 `can-close` 里升级成硬残项
（`有 N 条结论证据不足（inconclusive，open_proof_gap）`）。

## 什么算证据

一个 finding 至少要有：

1. **可复算的请求**：method、完整 URL、关键 headers、payload
2. **可复算的响应**：status、关键响应体（脱敏后）
3. **差异对照**：对照组是什么？为什么这个差异说明问题？
4. **独立复核**：另一个 agent 用自己的请求复现过

mproxy 代理请求 会自动落盘：

```
evidence/action/<hash>.json    结构化记录（status/bytes/sha/evidence 路径）
evidence/req/<hash>.txt        原始请求
evidence/resp/<hash>.txt       原始响应
evidence/raw/                  （0600 权限）原始证据
```

`record --kind finding --json '{...}'` 时把 evidence 路径带进去：

```json
{
  "title": "...",
  "vuln_class": "idor",
  "severity": "medium",
  "summary": "...",
  "evidence": ["evidence/action/b778f1486f42.json"],
  "reportable": true
}
```

## 什么不算证据

- **"我试了，没成功"** — 这是 `ruled_out` 的素材，不是 finding
- **只有请求没有响应** — 网络失败、超时，落 `open_proof_gap`
- **403/404 就判死** — 先换参数序、编码、方法、扩展名、入口再判断（框架 `discipline` 明写）
- **Worker 自己复现一次就 confirm** — 没有独立复核，框架会记 `agent_id_only`
- **工具输出截图** — 不是可复算证据

## Verifier 的独立性怎么保证

框架用 role token + 一次性 nonce + PID 绑定。`verify` 时会检查 finding 的
`finder_agent` 与 `finder_pid`：

```python
"agent_id_only" if verifier_agent and verifier_agent != finder_agent else "none"
```

- 真正的独立：另一个进程（不同 PID）用另一个 token 复核
- 退化的独立：同一个 agent 换个名字，只记 `agent_id_only`
- 完全没有：自己复核自己，`none`

**`agent_id_only` 就等于"声称独立但其实没独立"。** 交付时必须说明是哪一种。

实测一条 finding 的字段：

```json
{
  "finder_agent": "worker-1-832",
  "finder_pid": 0,
  ...
}
```

> 注意：`bound_pid=0` 是框架已知的遗留问题（用户已明确搁置）。
> 所以在当前版本下，PID 绑定的强度有限，**agent 标识与进程隔离要你在编排层自己保证**。

## Verifier 复核的正确做法

```bash
# 1) 另起独立进程，用 verifier_card 的 must_run 上岗
# 2) 自己发一次独立请求（不要只看 Worker 的 evidence 文件）
# 通过 armament_exec 发请求（代理、CA 与当前租约头已自动注入；method 按候选方法显式 -X 指定）
curl -sS "<同一条 URL>" -X <同一个 method>

# 3) 对照差异，给判定
python body.py --target <T> --role Verifier verify \
  --finding <fid> --by Verifier \
  --result confirm|dismiss|inconclusive \
  --evidence <你自己那次请求的 evidence> \
  --note "<证伪/证实依据>"
```

`dismiss` 不带 `--note` 会直接报 `DISMISS_NEEDS_REASON`。
这不是刁难——"证伪"同样需要有依据，否则等于随手关掉一条线索。

## 收口判定：can-close

```bash
python body.py --target <T> --role Leader can-close
echo "exit=$?"     # 3 = close:false
```

返回字段：

| 字段 | 含义 |
|---|---|
| `close` | 能否收口 |
| `verdict` | `KEEP_GOING` / 其他 |
| `hard_reasons` | 硬阻塞，必须继续 |
| `soft_reasons` | 提示，不阻塞 |
| `residual_reasons` | 残项 |
| `open_goals` / `open_routes` | 未闭合的目标/路线 |
| `blocking_gaps` / `soft_gaps` | 缺口 |
| `unverified_findings` | 未复核的 finding |
| `rotation_candidates` | 需要换 Verifier 的候选（防固定视角漏检） |
| `needs_human_signoff` | 是否需要人签字 |

### close=true 不等于"目标无洞"

框架自己在 `note` 里写了：

> `close=true` 只表示"当前打法走完"，报告仍需人工验证；不代表目标无洞

这句话必须原样传达给用户。收口是"这一轮打完了"，不是"这个目标安全"。

### 人签只覆盖目标层

`discipline` 里明确：

> 人签目标只覆盖目标层：目标 met/abandoned 且 `closed_by` 是人时，若仍有
> `open_routes` / `blocking_gaps`，close 仍为 false；残项必须原样写进报告。

也就是说：**人能关目标，不能消残项。** 残项要写进报告。

### confirmed 只能由 Verifier 落图（P3）

Worker 直接 `record --kind find/finding --status confirmed` 会被统一降级为 `open_proof_gap`，返回 `downgraded=worker_confirmed_requires_verifier`；confirmed 的 evidence 必须是真实存在且非空的本地产证（缺失降级 `confirmed_evidence_missing`）。真正的 confirmed 由 Verifier 执行 `verify --result confirm --evidence ...` 落图，confirmed find 也才能经 `goals.try_close_by_finding(require_verification=True)` 自动闭合目标。

### 覆盖口径 profile（静态站/单表单）

默认口径是 `web`：有参数但参数判据为 0、或按测试类未全覆盖，都会硬拦收口。
对静态站/单表单登录页这类没有 REST 参数面的目标，可由 Leader 显式设置：

```bash
python body.py --target <T> --role Leader coverage profile --set static --reason "单表单静态站，无 REST 参数面"
python body.py --target <T> --role Leader coverage profile   # 查看当前口径
```

`static` 只把 `params-tested-0` / `class-coverage` 降级为 `coverage_waiver` 软提示（原统计仍如实输出，理由落 `target.json`）；`endpoints-reached-0` 永不豁免。未设置时保持 `web`。

`can-close` 的 `open_goal_list` 会列出每个 open 目标及可执行的 `goal close --id <gid> --status abandoned --reason "..."` / `--status met` 命令提示；框架不会静默自动放弃目标。

### 孤立 gap 不拦口

`can_close` 的注释：「孤立 gap 不拦，否则全局永远收不了口」。
所以单个 `open_proof_gap` 不会让 `close` 永远为 false，但同目标下有多条时会升级成硬残项。

## 交付摘要（默认形态）

除非用户明确要求完整报告，**只给摘要**：

```markdown
## 结论摘要

目标：<一句话>　范围：<host:port>
预算使用：各 intent 已用/配额汇总（全渗透不设总请求数上限）　时间窗：<...>

### 已确认（confirmed）
- [severity] 标题
  复现：<method> <url>（证据 evidence/action/xxx.json）
  复核：独立进程复核 / 仅 agent 标识不同（说明是哪一种）

### 已排除（ruled_out）
- 路线 / 现象 —— 证伪依据：<note 里的理由>

### 证据不足（open_proof_gap）
- 标题 —— 缺什么：<具体缺哪一环>

### 未测面与残余风险
- <哪些没测、为什么、可能藏什么>

### 说明
本摘要未经独立人工验证，不得作为对外结论。
```

## 常见造假模式（自己要防）

| 造假 | 表现 | 正解 |
|---|---|---|
| 假 confirmed | 没独立复核就 confirm | 落 `open_proof_gap` 或起独立 Verifier |
| 假 ruled_out | 一个 403 就标 exhausted | 换参数/编码/方法/入口再判 |
| 假收口 | `close-goal --status met` 无 evidence | `_verified_goal_finding` 会拦：met 必须有绑定该 goal 的 confirmed finding |
| 假独立 | 同会话换名字复核 | 说明是 `agent_id_only` |
| 静默跳过 | 缺的项不写进报告 | 缺失项必须显式列出 |

## 报告生成

完整 A/B/C/D 四段报告用 `framework/report.py`。仅在用户明确要求时用，
且生成后必须人工核对每个结论对应的 evidence 是否真的存在。

```bash
python body.py --target <T> --role Leader report
```

## 附：统一出站执行规则（由 prompts/source 单源生成）

<!-- AUTO-GEN:EXEC_RULES -->
<!-- @generated-file-sha256: 50b8ca54b6b7aa6e3eb101727659bd5de5c38ffee14290d15c951cbc129c6ec9 -->
## 统一出站执行与边界规则（单一真源）

### 1. 发包方式：armament_exec 直接发包 + 全局代理池
- 所有 shell 命令与目标请求统一通过 `armament_exec(script="...")` 执行（POSIX bash，工作目录默认为目标目录）。Worker 不要绕过 `armament_exec` 用未受管的 shell 直接访问目标，也不要在脚本里手写固定代理地址。
- 单个 HTTP 基线/差分探测优先用 `armament_probe(url=..., method=..., retries=2/3)`（同样走当前 Worker 出口与代理池，自动把原始请求/响应落盘到 `evidence/probes/PR-*.json|.body`，返回 evidence_ref 并自动登记/更新 Lead 基线）；复杂脚本、批量枚举或需要解析/解码时再用 `armament_exec`。发现新入口/隐藏参数/分支开关/兄弟路由时用 `armament_lead` 结构化登记（Probe 也会自动合并），不要只写在对话里。
- `armament_exec` 直接发包，不再经过 mproxy 流量录制，也没有租约请求头、CA 证书或网络层硬闸。执行器按全局共享代理池的默认出口自动注入 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`（curl 与 Python 均生效）。
- 出口选择：省略 `proxy` 参数时走插件面板设置的默认出口；需要临时换出口时传 `proxy="<代理 id 或名称>"`；需要本次不走代理、直接出口时传 `proxy="direct"`（中文“直连”也可）。代理池为空或默认代理失效时执行器会回退直连并在输出里给出提示。`PROXY_INVALID` 表示显式指定的代理不存在/已禁用/地址非法，核对代理池后再试，不要反复猜 id。
- 不要在脚本里硬编码 `HTTP_PROXY`/`--proxy` 覆盖执行器注入；想换出口就用 `proxy` 参数。若需要真实浏览器访问目标，使用 `createBrowserSession` 创建隔离浏览器会话（同样遵循代理池默认出口/显式 `direct` 选择），用完调用 `closeBrowserSession`。

### 2. 启动自检与 attach 顺序
1. 第一步本地自检：在 `armament_exec` 内执行临时文件 `mktemp` 读写（例如 `P=$(mktemp "${TMPDIR:-/tmp}/apf-pf.XXXXXX") && printf ok > "$P" && cat "$P" && rm -f "$P"`），成功调用 `armament_preflight(ok=true)`；失败传 `ok=false, detail="报错摘要"` 并结束，不要 attach。
2. 第二步绑定派单：调用 `armament_attach(intent_id=..., assignment_id=...)` 绑定 Planner 派单（禁止调用 `armament_claim` 自行抢单或重领）。attach 成功后插件每 60 秒自动心跳；派单没有 TTL 租约，也不注入 fencing 请求头。正常收尾必须调用 `armament_finish`。
3. 目标绑定：托管 Worker 可省略工具 `target` 参数（自动使用派单目标）；显式传入必须等于派单目标，否则返回 `TARGET_SCOPE_MISMATCH`。不要在脚本里读取 `.worker_token`、`.tokens` 等凭据文件，不要直接改 Armament 数据目录文件（统一走宿主工具回写）。

### 3. 授权边界与人工流程（不靠网络层硬拦）
- 授权范围以 mission/scope 与用户明确确认为准：默认仅做只读测试（GET/HEAD/OPTIONS）。需要写/上传/删除、改状态或扩大 hosts/端口范围时，先向用户说明业务理由并申请；由用户确认后通过 `armament_action(action="mission_update", ...)` 更新 scope/任务合同，或由用户在面板确认扩权。插件已取消一次性 `actionRef` / Grant 令牌：用户确认后直接执行并写入审计日志。
- 代理直连（`proxy="direct"`）只是出口选择，不代表可以越过授权范围；不要因为删掉了网络层硬拦截就擅自扩大目标、方法或进行破坏性操作。破坏性/越权行为仍以授权边界与用户确认为准。
- 不再统计请求配额或预算；不要因为“预算/配额”字眼自行停止或减少正常测试。真正需要判断是否继续投入时，按第 4 节走继续确认。

### 4. AI 主动继续确认（armament_ask_continue）
- 当你认真尝试过主要思路、连续多轮没有进展、判断当前方向可能无法突破时，调用 `armament_ask_continue(reason="...", progress="...")`：插件会在用户面板弹窗询问“继续 / 换方向 / 停止”，并阻塞等待用户选择；超时未响应默认按停止处理。
- 不要一遇到小失败、小挫折或单条思路暂时不通就调用；也不要过度保守。只有方向试得差不多、确需用户决定是否继续投入或换方向时才问，并写清已试过什么、卡在哪里、剩余可能性与不确定性。
- 用户选择【继续】：调整思路继续尝试，不要原样重复失败请求。用户选择【换方向】：停止当前死路，转向其它测试思路/漏洞类型/入口。用户选择【停止】：停止发新请求，整理已得结果并调用 `armament_finish` 收尾（按实际选 `exhausted` / `blocked` / `stopped`）。

### 5. 常见错误处理
- `TARGET_SCOPE_MISMATCH`：显式传入的 target 与派单目标不一致；省略 target 或改成一致的目标名。
- `TARGET_NOT_FOUND` / `TARGET_OUTSIDE_WORKSPACE`：目标目录不存在或不在允许工作区；报告 Planner，不要自行切换目录。
- `ASSIGNMENT_STALE` / `WORKER_NOT_FOUND`：当前派单已关闭/隔离/重派或未 attach；停止发请求并报告 Planner，等待新派单。
- `PORTABLE_RUNTIME_INCOMPLETE`：便携运行时缺少 bash/python；把原始报错报告 Planner，不要伪造执行结果。
- `PROXY_INVALID`：显式指定的代理不存在/已禁用/格式非法；省略 `proxy` 用默认出口或改用 `direct`。
- `INTENT_NOT_ACTIVE`：浏览器会话或派单未处于 active attached 状态；先检查 attach 与派单状态。
- 目标返回的 HTTP 4xx/5xx 是测试观察结果，不是插件拦截；按测试计划判断是否需要记录证据或调整策略，不要冒充插件错误码。

## 错误码与处理对照（直接发包模式）

`armament_exec` 不再经 mproxy 裁决，也没有租约/预算/网络层拦截错误码。下面只列当前仍可能出现的插件错误；目标业务响应按真实 HTTP 状态处理。

| code | 含义与处理 |
| --- | --- |
| `TARGET_SCOPE_MISMATCH` | 显式传入的 target 与当前派单目标不一致；省略 target 自动使用派单目标。 |
| `TARGET_NOT_FOUND` | 派单记录的目标目录不存在；停止执行并报告 Planner 核对目标。 |
| `TARGET_OUTSIDE_WORKSPACE` | 目标路径不在允许的工作区根下；报告 Planner，不要放到系统路径。 |
| `ASSIGNMENT_STALE` | 当前派单已关闭/隔离/重派，旧派单不能再执行；停止请求，等 Planner 重新派单。 |
| `WORKER_NOT_FOUND` | 当前会话没有运行中的托管 Worker 派单；确认先由 Planner 派发并 attach。 |
| `INTENT_NOT_ACTIVE` | 创建浏览器会话等操作需要 active attached 的派单；先完成 attach 或等待新派单。 |
| `PORTABLE_RUNTIME_INCOMPLETE` | 便携 bash/python 运行时缺失；把报错摘要报告 Planner，不要伪造成功结果。 |
| `PROXY_INVALID` | 显式指定的代理 id/名称不存在、已禁用或 URL 非法；省略 proxy 用默认出口，或改用 `proxy="direct"`。 |
| `INVALID_PARAMS` | 工具参数缺失或不合法（如 `armament_ask_continue` 缺 reason、decision 非法）；按报错修正参数。 |
| `CONTINUE_NOT_FOUND` | 继续确认请求已处理或已过期（面板弹窗已关闭）；不要重复提交同一个决定。 |
| `CONTROL_DISABLED` | 插件配置禁止控制动作（allowControl=false）；只做只读执行并报告 Planner。 |

### 继续确认（armament_ask_continue）语义
- 工具会阻塞等待面板弹窗结果：`decision=continue`（继续）、`decision=redirect`（换方向）、`decision=stop`（停止）；`status=timeout` 表示用户未在时限内响应，按 `stop` 处理。
- 不要滥用：只在主要方向已认真尝试、连续无进展、判断可能无法继续突破时询问；小失败自行调整，不要一遇挫折就问。
- 收到 `stop` 后不要再发目标请求，整理证据并 `armament_finish`；收到 `redirect` 后换方向；收到 `continue` 后换思路继续。
<!-- /AUTO-GEN:EXEC_RULES -->
