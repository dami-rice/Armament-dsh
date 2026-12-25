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
<!-- @generated-file-sha256: c4719f68f9c361b5be7ae77138c83bf3350416642a6bdfbe08a7f888497188bf -->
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
