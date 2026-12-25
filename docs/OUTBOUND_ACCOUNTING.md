# 出站计量闭环（Outbound Accounting，WP-1）

> 适用版本：dsh-armament 0.7.8 内置 Armament 8.4.6（2026-12-21 WP-1 起，2026-12-22 多项目代理隔离更新）。
> 目标：**mproxy 旁路实际流量 = 唯一扣配额来源**；DSH 工具调用估算只作 `used_reported` 对照；目标范围直连出站被插件闸门和代理闸门双层拦截；租约变更后旧请求自动失效。

## 1. 三条防线

| 层 | 位置 | 作用 | 失败时表现 |
| --- | --- | --- | --- |
| 宿主工具出站闸门 | `outbound_policy.js` + `tools.js` `tools/pre-execute`（仅 worker preset） | 静态分析 Worker 的 `web_fetch` / `pwsh` / `bash` / `cua_run_code` 调用：目标范围 URL 的 `web_fetch` 直接拒绝；内联 HTTP 客户端 + 目标 URL 且未加载 proxy-env / `capture.py run` / 当前 mproxy 端口 → 拒绝；`--noproxy`、`-NoProxy`、清空代理变量等绕过 → 拒绝 | `tools/pre-execute` 返回 `{kind:'deny', info:{name:'ArmamentOutboundPolicy', code}}`，工具不执行，错误码 `WEB_FETCH_NOT_PROXIED` / `DIRECT_HTTP_NOT_PROXIED` / `PROXY_BYPASS_DENIED` |
| mproxy 代理闸门 | `capture/guard.py` + `capture/mitm_addon.py` | 校验 `X-APF-Attempt` + `X-APF-Fencing` 是否匹配当前 running 意图的活动租约；校验 intent 配额、限速、scope、campaign；通过后剥离 `X-APF-Fencing` 再转发上游；`_sync_ledger` 写 `usage_kind=actual` + `attempt_id` | HTTP 409 + `X-APF-Guard: STALE_LEASE / LEASE_EXPIRED / FENCING_REQUIRED`，记入 `blocked_index.jsonl` |
| 账本/审计/界面 | `ledger.py` / `dashboard/dal.py` / `v2.py` / `audit.py` / `audit.py report_facts` | actual 是唯一扣配额口径；reported 不扣配额；效率与报告只统计 actual；全局防失控软顶（running 配额 × 1.5）；Dashboard 展示 `budget.global_soft_cap` 与 `capture.budget_source` | 软顶 exceeded 时自动派单暂停、`armament_worker_run` 拒绝新派发（除非用户明确要求并传 `budget_override=true`） |

## 2. 预算双轨口径（用户确认）

- **`used_actual`**：只统计 `usage_kind=actual` 且 `class != evidence_fetch` 的攻击探针行（mproxy `_sync_ledger` 写入）。唯一扣配额来源，所有 `intent_budget` / 限速后的配额闸门只看它。
- **`used_reported`**：DSH `tools/result` 估算、`armament_note_usage` 手工补记写入，`usage_kind=reported`、`counts_budget=false`。**不扣配额**，用于对账提示：
  - 估算器（`tools.js::inferDshHttpUsage`）统计前先剔除代理地址：`--proxy` / `--proxy-server` / `--preproxy` / `--socks5(-hostname)` / `-Proxy` / `-x` 后的代理 URL、`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY`（含 `$env:` 与 `os.environ`）的 URL 赋值、Python `proxies={...}` 与 JS `proxies: {...}` 对象；`curl --proxy http://127.0.0.1:18092 http://target` 只计 1 条，多个真实目标 URL 仍按 URL 命中数估算；
  - `used_reported > 0` 且 `used_actual == 0` → `reconcile_warning`：仅有估算、无 mproxy 实测；
  - `used_reported > used_actual` → 可能重复估算或旁路漏记 actual；
  - 有实际流量后仅作双栏对照展示。
- `capture.budget_source` 由 `dashboard/dal.py::_collect_capture_status` 判定：
  - `mproxy_actual`：`~/.apf/active-proxies/<目标路径sha1>.json`（找不到时回退项目 `inventory/proxy-logs/recorder.json`，再回退旧 `~/.apf/active-proxy.json`）指向当前目标且端口在监听（mproxy 存活）；
  - `reported_only`：未检测到匹配当前目标的 mproxy 或端口未监听 → 预算退化为仅估算，Dashboard 产生 `capture_reported_only` 提醒，不构成实测闭环。

## 3. 租约栅栏（fencing）与撤销

### 3.1 凭据生成（Planner 派单 / 旧 claim 兼容）

**Planner 单写者派单（DSH 默认路径）**：`armament_worker_run(intent_id=...)` 在 spawn Worker 前调用 `POST /api/dsh/assign` → `graph.assign_intent`，在 graph 文件锁内把 `open` intent 原子占为 `running`，生成：

- `assignment_id = "asg-<node后8位>-<attempts>-<hex8>"`（派单标识；幂等键为 `request_id`）
- `attempt_id = "att-<node后8位>-<attempts>-<hex8>"`（可公开的尝试标识）
- `fencing_token = "fence-<24位hex>"`（**派单凭据**：`/api/dsh/assign` 与 Planner 工具响应都**不返回**，只在 Worker 启动后 `armament_attach(intent_id, assignment_id)` 时返回；只在内存与请求头中使用，不落盘到 worker run 持久化、不写审计事件、不转发上游、不回显证据）
- payload：`planner_assignment=True / assignment_mode="planner" / assignment_state="dispatching"`，owner 先写占位 `dsh:assigned-<id>`，`lease_ts=0`（不使用 TTL 自动回收）；attach 成功后 owner 替换为真实 `dsh:<worker>`、`assignment_state="attached"`。

派出的意图立刻移出待领取池：同一 intent 的第二次 assign 必然失败（只有同 `request_id` 重放幂等返回原派单）；`graph.claim_intent` 对带 `planner_assignment` 标记的意图永久拒绝，`intent_claim_next` / `intent_wait` 也不会把它当作可抢单（旧 CLI Worker 只能领到从未被 Planner 派发过的普通 open 意图，兼容不变）。仪表盘快照与 `normalizeSnapshot` 暴露 `assignment_id`/`assignment_state`/`assignment_request_id`/`planner_assignment`/`quarantine_reason` 供归因与人工确认。

**旧 claim 兼容路径**：非 DSH/旧数据仍可用 `graph.claim_intent`，每次成功 claim 生成 `attempt_id`/`fencing_token`/`fencing_epoch`；`release_intent` / `reclaim_intent` / `reclaim_orphans` 清零，且 `reclaim_intent` / `reclaim_orphans` 跳过 Planner 派单（不会把隔离单自动放回 open）。

### 3.2 请求必须带的头

Worker 发往目标的每条请求：

- `X-APF-Intent: <intent_id>`
- `X-APF-Attempt: <attempt_id>`
- `X-APF-Fencing: <fencing_token>`

`mitm_addon.request()` 校验通过后会将 `X-APF-Fencing` 从转发请求中剥离（不泄露给目标、不进请求日志/证据）；`X-APF-Attempt` 保留用于旁路账本 `attempt_id` 归因。

### 3.3 撤销与重试语义

| 场景 | mproxy 行为 | Worker / Planner 应对 |
| --- | --- | --- |
| 意图已 quarantined / requeued(open) / completed / paused（非 running） | 409 `STALE_LEASE`（带旧 token 或不带 token 都一样） | 旧请求永久作废、不要重试；Worker 停手报 Planner；必须由 Planner 确认旧 Worker 停止后 `armament_assignment_requeue(confirm=true)`，再 `armament_worker_run` 重新派发 |
| `attempt_id` 或 `fencing_token` 与当前派单不符（旧 assignment/旧 token） | 409 `STALE_LEASE` | 旧请求作废；禁止自行 `armament_claim`；停手报 Planner 走显式重派（新派单会轮换全部凭据） |
| 租约 TTL 已过（`lease_ts <= now`）但 token 正确（仅旧 claim 模式） | 409 `LEASE_EXPIRED` | Planner 派单不使用 TTL（`lease_ts=0` 不触发）；旧 claim 模式由心跳续租或重新 claim |
| DSH owner 缺 `X-APF-Attempt`/`X-APF-Fencing`（默认 `dsh` 模式或 `enforce`） | 409 `FENCING_REQUIRED` | 未 attach 先调用 `armament_attach(intent_id, assignment_id)` 拿三头后重发；已 attach 则检查请求头，禁止 `armament_claim` |
| 非 DSH owner 缺头（默认 `dsh` 模式） | 放行，`fencing=missing_alert`，30 秒/意图节流写 `fencing_header_missing` 事件 | 兼容旧脚本；逐步迁移到带三头 |
| 旧 intent（payload 无 `fencing_token` 且从未被 Planner 派单） | 跳过（`fencing=legacy_no_token`） | 兼容上线前创建的 running 节点 |
| `record_dsh_usage` 回传 `attempt_id` 不匹配当前派单 | 拒绝 `ValueError("STALE_ATTEMPT: ...")` | 插件 `noteDshUsage` 自动带 `run.attemptId`（attach 后为本次派单 attempt）；旧 Worker 的估算不记账 |

**关闭/隔离/重派规则（Planner 单写者）**：关闭 `mode=open/quarantined` 必须带匹配的 `assignment_id`（`requeue` 可省略但按 `last_assignment_id` 校验）；`mode=open` 只允许尚未 attach 的 `dispatching` 派单（已 attach 的凭据持有者只能走 `quarantined` 后显式 `requeue`）。spawn 失败或尚未 attach 的 preflight 失败可确认没发包 → `mode=open` 退回待领取（保留 `planner_assignment` 标记，仍只能由 Planner 派发）；已 attach 后非 finish 的异常/取消/失联、以及 attach 超时（插件 watchdog 默认 180 秒，15 秒轮询）→ `mode=quarantined`：清空 token/attempt、`state=quarantined`、记录 `quarantine_reason/by/at` 与 `last_assignment_id`，不会自动回 open；只有显式 `armament_assignment_requeue(intent_id, reason, confirm=true)` 才回 open，保留 attempts 历史并在下次派单生成全新 assignment/attempt/token。插件在 assign 响应丢失时只有刷新态势确认 `assignment_request_id` 与本次 `request_id` 匹配才隔离对应 `assignment_id`，4xx 确定性拒绝绝不触发隔离。

环境变量：`APF_CAPTURE_FENCING = off | audit | dsh | enforce`（默认 `dsh`）。

- `off`：完全关闭 fencing 校验；
- `audit`：所有违规只记录事件（`fencing_header_missing` / `fencing_violation_audit`）并放行，适合灰度观察；
- `dsh`（默认）：DSH owner 强制，非 DSH 缺头只告警；
- `enforce`：所有 owner 缺头/旧 token 一律 409。

### 3.4 409 是本地闸门，不是目标响应

任何 403/409 且 `X-APF-Guard` 存在、或正文 `blocked_by=apf-capture-guard`，都是 mproxy 本地拦截，**未到目标**。不得计入目标响应、阴性结论或 finding 证据。处理顺序：看 `X-APF-Guard` 码 → `FENCING_REQUIRED` 先完成 `armament_attach` 并带齐三头；`STALE_LEASE`/`LEASE_EXPIRED` 是旧派单凭据，停止重试并报 Planner 走显式 `armament_assignment_requeue` 重派（禁止 `armament_claim`）；预算类停止重试并申请追加预算；其他按正文 `fix` 处理。

## 4. 出站策略降级矩阵（诚实边界）

| 出站方式 | 是否经过 mproxy | 插件静态闸门 | 代理闸门 fencing | 预算/归因 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `pwsh`/`bash`：加载 `proxy-env.ps1`/`proxy.env` 后 curl/requests 等 | 是 | 放行（识别 activation） | 强制三头 | actual 扣配额 | 推荐主路径 |
| `python capture.py --target <T> run -- <cmd>` | 是 | 放行（识别 `capture.py ... run`） | 强制三头 | actual 扣配额 | 推荐封装路径 |
| `pwsh`：显式 `-Proxy/-x` / `$env:HTTP_PROXY` 指向当前 active 端口 | 是 | 放行（端口匹配 active） | 强制三头 | actual 扣配额 | 次选 |
| `pwsh`/`bash`：内联 `curl`/`Invoke-WebRequest`/requests/httpx/urllib/axios 等访问 scope URL，未加载 proxy | 否 | **拒绝** `DIRECT_HTTP_NOT_PROXIED` | 不会到达 | 无（不扣配额、无流量） | 包含 `--noproxy`/`-NoProxy`/清空代理变量 → `PROXY_BYPASS_DENIED` |
| `pwsh`/`bash`：直接运行 `.py`/`.ps1` 脚本（脚本内硬编码直连） | 可能否 | 仅能识别“脚本名 + scope URL”；无 URL 文本时无法判定 | 若真直连则不会到达 mproxy | 漏计为 0（对账提示 used_reported 或 capture.reported_only 暴露） | **已知降级**：静态检查不能解析脚本内部逻辑，需靠 skill 规范（脚本必须用 proxy-env）与对账告警、人工抽查兜底 |
| `cua_run_code`：`page.goto/click` 等浏览器页面动作 | 是（系统 PAC） | 放行（不是内联 HTTP 客户端） | 强制三头（浏览器扩展/注入头由技能层保证） | actual 扣配额 | 浏览器请求走 PAC → mproxy |
| `cua_run_code`：内联 `requests.get` / `urllib` / `http.client` / `fetch` 直连 target | 否 | **拒绝** `DIRECT_HTTP_NOT_PROXIED` | 不会到达 | 无 | 需改为页面动作或放进 `capture.py run` |
| DSH 原生 `web_fetch` 访问 scope URL | 否（`dsh-http-proxy` 启动期全局 dispatcher，loopback 固定直连，插件无 per-session 代理 API） | **拒绝** `WEB_FETCH_NOT_PROXIED` | 不会到达 | 无（reported 仅估算且不扣配额） | 已静态核对 DSH 宿主源码；除非改宿主/全局 `process.env`（高风险、影响所有会话），否则无法让 web_fetch 按 intent 走 mproxy |
| DSH 原生 `web_fetch` 访问 scope 外 URL（查文档等） | 否（由宿主策略决定） | 放行 | 不适用（scope 外不进 mproxy） | 不扣配额 | 不污染目标预算 |
| 旧非 DSH 脚本直连（不经插件工具层） | 否 | 不覆盖 | 不会到达 | 漏计 | `capture.reported_only` 与 `reconcile_warning` 暴露；Fencing 默认对非 DSH 缺头只告警（兼容），`enforce` 可收紧但只对到达 mproxy 的请求有效 |
| Python 脚本经 sitecustomize 自动注入代理（未显式加载 proxy-env，但执行环境已受管） | 是 | 会因命令文本无 proxy marker 拒绝 `DIRECT_HTTP_NOT_PROXIED` | 不适用 | — | 比“自动 hook”更严格：要求显式 proxy-env / capture.py run，确保可审计与可复现 |

**降级原则**：静态闸门负责“高置信度直连/绕过”拦截；fencing 负责“到达 mproxy 的请求必须持当前租约”；账本对账与 `capture.budget_source` 负责暴露漏计/未实测；没有宣称不可达的通道已被完美覆盖。S-10 的“工具级代理粒度”在 DSH 公开插件 API 下无解，本方案采用“拒绝 + 审计降级矩阵”的诚实边界。

## 5. 全局防失控软顶

- 位置：`ledger.global_budget(target, factor=1.5)`；`ledger.budget()`、Dashboard `budget.global_soft_cap` 返回。
- 口径：`running_quota` = 所有 `state=running` 意图 quota 之和；`used_actual` = 归属于 running 意图的 actual 攻击行 + 未归因 actual 攻击行（排除 `evidence_fetch` 与 reported）；`soft_cap = int(running_quota × 1.5)`。
- 阈值：`ratio >= 0.8` → `warn`；`ratio >= 1.0` → `exceeded`。
- 动作：`exceeded` 时 `autodispatch._evaluate` 停止自动派单并写 `last_error`；`armament_worker_run` 对有 `intent_id` 的新派发直接拒绝，除非调用方在用户明确确认后传 `budget_override=true`。
- 历史已完成意图的旧花费不计入（只算当前 running 意图与未归因流量），不违背“全渗透无总硬顶、配额按 intent 给足”的长期规则，仅作失控兜底。

## 6. 验证与排障速查

```bash
# 纯项目语法/打包校验（仓库不携带测试文件）
node --check index.js && node --check service.js && node --check tools.js && node --check outbound_policy.js
npm pack --dry-run --json
```

- Dashboard 意图预算双栏：`used_actual`（扣配额）/ `used_reported`（估算对照）。
- Dashboard blocker：`budget_global_cap`（红）、`budget_global_warn`（黄）、`capture_reported_only`（黄）、`budget_reconcile`（黄）。
- 被拦请求：`inventory/proxy-logs/blocked_index.jsonl` 里 `status=409` + `code=STALE_LEASE/LEASE_EXPIRED/FENCING_REQUIRED`；fencing 告警节流事件在 `events.jsonl` 的 `fencing_header_missing` / `fencing_violation_audit`。


## 7. B2 固定过闸顺序、统一 Grant/actionRef 与钥匙分发（`2-1`~`2-7` 落地口径）

### 7.1 `guard.evaluate` 固定流水线顺序（代码权威与文档同步）

以下顺序与 `capture/guard.py::_evaluate_impl` 注释及 `core/policy.py::Policy.check` 一致；与总纲 `2-3` 字面顺序/状态码的差异均显式公开记录，不混称：

1. **预检**：URL 非空与 scheme 合法、请求体 2MB 上限（含 body/keyword 约束时超限 413 fail-closed）；解析 category / static。
2. **单次图快照**：`_graph.load(target_dir)` 单次加载节点与边（同一次判定使用同一快照），定位目标 `intent` 节点；随后 `Target.from_path` 装载外层项目 scope。
3. **归属与 campaign/kill_switch**：`target.intentId` 匹配与节点存在性；`kill_switch` 触发时 **HTTP 503 `KILL_SWITCH`**（B2 红测契约锁定 503，总纲字面建议 `423/403` 的差异在此公开记录）。
4. **角色与租约/epoch/fencing**：`eff_role` 推导（Worker 判定走 Worker 语义）；租约 HMAC `lease_sig`（mproxy 持 `lease_key` 时强制验签）、`lease_epoch` 单调水位、`fencing_token` 校验；角色门只认实际节点归属与可信角色声明的一致性。
5. **scope_mac 防篡改与防回滚**：`scope_schema.verify_scope_integrity(target_dir, target.scope)`；对带 `_integrity.scope_mac` 的 v4 scope 验证 HMAC，失败或版本回退/同版本哈希不一致/已见签名后删 MAC，一律 **HTTP 503 `SCOPE_ROLLBACK`**；无钥匙的历史 legacy scope 兼容返回 `unsigned_legacy`。
6. **项目 Policy.check**：`Policy(target).check(action, skip_rate=False)` 为项目策略权威，内部顺序为 `scheme_check` → `host/port scope（SCOPE）` → `allowed_methods（METHOD）` → `host_policy` → `constraints` → 项目内 rate。因此**越界 host 与非授权 method 同时出现时先返回 `SCOPE`**（scheme/host scope 先于 method，与总纲字面 method 先行的小差异已公开记录）。
7. **intent_scope 派单收窄**：仅在外层项目 `Policy.check` 通过后检查 `payload.intent_scope`（即项目 scope 与 `intent_scope` 取交集）；只要请求载荷 `intent_scope` 键存在且值非 `null`，就要求它是含非空 `endpoints` 的合法对象——为 `{}`、`{"endpoints": []}` 或非对象时直接 **HTTP 403 `INTENT_SCOPE` fail-closed**，绝不因「空配置」退化为全项目 scope 放行。若该字段不存在或为 `null`，则不施加额外的 intent 级收窄（派单入口 `graph.py` / `/api/dsh/assign` 另做 `intent_scope ⊆ project_scope` 子集校验，不子集报 `INTENT_SCOPE_NOT_SUBSET` / HTTP 400）。
8. **campaign / body 约束 → ratelimit.acquire → intent budget reserve**：统一走 `ratelimit.acquire`（旧 `reserve_burst` 已删除）；随后做 intent 预算原子预占 `ledger.reserve`，预占失败撤销本次限速槽位并拒绝，放行时返回 `reservation_id` 与 `ledger_class`。
9. **转发前清头与响应结算**：mproxy 放行后调用 `_strip_internal_headers` **剥离发往上游的全部 `x-apf-*` 前缀头与 `proxy-authorization`**（`X-APF-Intent`/`X-APF-Attempt`/`X-APF-Fencing` 等内部凭据绝不外泄给目标站，`attribution`/`apf_attempt_id` 记入内部账本 meta；mproxy 自身写出的 `X-APF-Guard` 等响应头保留给客户端区分硬闸拦截与业务响应）。响应收口经 `_settle_reservation` 调 `ledger.commit_and_release` 做预留结算（以 `apf_reservation_settled` 防重复结算）。

统一拒绝返回契约（`_deny` / `_apply_deny_contract`）：`{"schema","ok":false,"allowed":false,"code","status","reason","fix","action","retryable","retry_after"}`。其中：
- `code` 是具体拦截原因码（如 `SCOPE`、`INTENT_SCOPE`、`METHOD`、`INTENT_BUDGET_EXCEEDED`、`FENCING_REQUIRED`、`RATE`、`KILL_SWITCH`、`SCOPE_ROLLBACK` 等）；
- `action` 是**五值动作指令枚举** `_VALID_GUARD_ACTIONS = ("none", "reattach", "backoff", "request_budget", "stop")`，默认映射：``INTENT_BUDGET_EXCEEDED→request_budget`且强制 `retryable=False, retry_after=0`；`RATE`/`BUDGET_BUSY→backoff`；`LEASE_EXPIRED`/`FENCING_REQUIRED`/`LEASE_SIG_INVALID`/`LEASE_UNSIGNED→reattach`；`STALE_LEASE`/`ASSIGNMENT_STALE`/`INTENT_PAUSED`/`KILL_SWITCH`/`LEASE_EPOCH_ROLLBACK→stop`；其余默认 `none`；
- `retryable` 为布尔值，`retry_after` 为数值秒（默认 `0`，限速类返回退避秒数）；`fix` 缺省时按 `action` 填充默认处置文案（`request_budget` 明确要求停止重试并 finish 报告 Planner）。

### 7.2 lease_key 跨进程分发与自愈（独立审计补强）

`dashboard_host.js` 生成的 `leaseKey` 原先只经 stdin 传给 dashboard 进程，而 `service.js` 用独立子进程 `capture.py ensure` 拉起 mproxy，导致 mproxy 进程内 `lease_auth` 为空（无 key mproxy 会拒死已签名租约，且无法校验 `scope_mac`）。现修复为：

- `service.js` 统一通过 `_ensureCaptureViaTool` 调用 `capture.py --target <t> --stdio-keys ensure --no-system-hooks`，并通过 `_runTool` 的 `options.stdinText` 把 `{"lease_key": ..., "bridge_key": ...}` 写入子进程 stdin；**钥匙绝不放入 argv 或环境变量**。
- `0.8.7` 起 `/__ping` 额外返回 `lease_ready` 与 `lease_key_fp`（当前 mproxy 进程 lease_key 的 SHA-256 前 16 位）；`service.js::_verifyMproxyTarget` 校验其与本实例 `dashboardHost.leaseKey` 一致。若端口上是不带 key 或带旧 key 的遗留 mproxy（其 `__ping` 也会 200 但会 409 拒掉全部已签名租约），`dshExec` 会先调用 `capture.py stop` 再 `ensure` 用当前钥匙重建；重建后仍不匹配抛 `MPROXY_LEASE_KEY_MISMATCH`，避免 `LEASE_SIG_INVALID (no_key_in_process)` 长时间不愈。
- `0.8.7` 起 `capture.py --stdio-keys` 同时读取 `bridge_key` 并传给 `autostart.ensure` / `recorder.start`（再经 stdin 交给 mitmdump），覆盖 `_ensureCaptureViaTool` 自动拉起 mproxy 的路径，避免浏览器 `/__ticket` 报 `BRIDGE_KEY_INVALID`。
- `capture.py --stdio-keys` 在拉起 mproxy 前：① 守护线程读 stdin 首行 JSON 调 `lease_auth.set_lease_key`；② 若磁盘 `scope.json` 为 v4 且**完全无** `_integrity.scope_mac`，调 `scope_schema.sign_and_write_scope` 补签（已有 MAC 但校验不一致绝不自动重签，防洗白篡改）；随后同进程调 `autostart.ensure` → `recorder.start` 把 `lease_key` 写入 mitmdump stdin。
- `recorder.py` 把布尔标记写入 `inventory/proxy-logs/recorder.json` **顶层字段 `has_lease_key`**（非 `.state` 子对象）。`autostart.ensure` 检测该字段：若为 `false` 而当前进程 `lease_auth.has_lease_key()` 为真，先停止该无钥匙实例并等端口释放，再重起带钥匙的 mproxy（仅操作该目标 `recorder.json` 记录的 PID，不碰系统钩子或其它项目进程）。

### 7.3 统一 Grant 账本、一次性 actionRef 与两条运行时生效路径

- **唯一账本与审计日志**：`grants.py` 读写 `<target>/inventory/scope-grants.json`（`schema: "scope-grants/v1"`，结构 `{schema, grants: [...]}`）与追加审计 `inventory/scope-grants-audit.jsonl`（事件 `issue`/`revoke`）；文件写入用临时文件 + `os.replace` 原子替换，账本修改在 `lock_grant_store`（`threading.RLock`）内串行执行。当前代码**不做**旧 `policy/grants.json` 的自动合并迁移（新账本是独立单一事实源）。
- **字符串伪审批彻底废除**：`grants.add` / `grants.approve` 一律抛 `GrantError("GRANT_APPROVAL_CHANNEL_REQUIRED")`；`by="王工"`/`"deepseek"` 或长 quote 不再能直接发 Grant。`grants.request` 仅向账本追加 `status: "pending"` 的申请记录（不激活、不修改 `scope.json`、不改变任何并发或策略判定）；`concurrency` 无运行时消费者，`scope.json` 的 `concurrency_grant` 写入路径与 `ratelimit.reserve_burst` 均已移除。
- **一次性 `actionRef`（存于签发它的 dashboard Python 进程内存 `_ACTION_REFS`，不落 Worker 可写文件）**：`uuid4().hex` 随机值，记录 `{payload, payload_hash(规范化JSON的SHA256), exp(≤300s), used:False, role, target}`；`consume_action_ref` 在锁内原子校验存在性、`used`（重放返回 `ACTION_REF_USED`）、过期（`ACTION_REF_EXPIRED`）、`target` 一致性与 `payload_hash` 完全一致，通过后立即置 `used=True`。
- **HTTP 接口与鉴权角色**：
  - `POST /api/internal/actionref`：仅 `bridge_key`（`role=="bridge"`）且来源 IP 为回环（`127.0.0.1`/`::1`/`localhost`），`ttl` 上限 300s，返回 `actionRef`。
  - `POST /api/grant/issue`：仅 `bridge_key`，消费 body 携带的 `actionRef`（`payload` 必须与签发时完全一致）后调用 `issue_grant` 签发 `grant_id`（格式 `"G-" + uuid4().hex`）。
  - `POST /api/grant/approve`：仅 `ui_token`（`role=="ui"`）且 `confirm:true`，内部铸 60s `actionRef` 并立即消费后调用 `issue_grant` 返回 `grant_id`（前端已弹确认框）；当 `payload.kind == "scope_relax"` 时额外返回一张与该 payload 绑定的 60s 一次性 `actionRef`（`actionRef`/`action_ref`），供前端随后的 `/api/mission/update` 放宽 scope 使用；其它 kind（如 `budget_extend`）不返还 actionRef。
  - `POST /api/grant/revoke`：按精确 `grant_id` 把该条记录置 `revoked:true`、`status:"revoked"`；**绝不修改 `scope.json`，绝不触碰其它 Grant**（撤 G1 不影响 G2）。
  - `GET /api/grants`：返回账本 `status` 视图（`active`/`pending`/`grants` 列表）。
- **`actionRef` / Grant 的两条真实生效路径**（`Policy`/`guard` 在请求热路径只读签名后的 `scope.json` 与配额账本，**不去合并 `scope-grants.json` 的旁路 scope 记录**）：
  1. **Scope 放宽/收紧走 `/api/mission/update` 直接改写签名 `scope.json`**：服务端把请求与当前 scope 归一成 v4 canonical 后比较 `_ss.is_subset(cand_c, cur_c)`——**收紧（候选为当前子集）无需 `actionRef` 直接放行**；**放宽（非子集）必须携带 `actionRef`**（`body.payload` 缺省时按 `{kind:"scope_relax", allowed_methods, endpoints}` 核对 `payload_hash`），缺失或不匹配返回 403 `SCOPE_CHANGE_NEEDS_GRANT` / `ACTION_REF_*`；通过后 `version` +1 并调用 `scope_schema.sign_and_write_scope` 写入带 `_integrity.scope_mac` 的 `scope/v4` `scope.json`（mproxy 下一次请求即按新签名 scope 判定，且受 `scope_mac` 与 `version` 高水位防回滚保护）。落盘的 `grants` 记录作为审批账本，不直接参与请求匹配。两条合法签发链路：① 面板 `app.js` 保存任务合同时先正常提交 `/mission/update`，遇 `SCOPE_CHANGE_NEEDS_GRANT` 再调 `/api/grant/approve`（`payload={kind:"scope_relax", hosts, allowed_methods}`, `confirm:true`）取得 `actionRef`，携带同一 `payload` 重试；② Router `service.js::executeActionRef`（`action === 'mission_update'` 且含 `hosts`/`allow_methods`）在用户在 DSH 确认后经 `/api/internal/actionref`（bridge key）铸同结构 payload 的一次性 `actionRef`，再带同一 payload 调 `/mission/update`。
  2. **预算追加走 `budget_extend` Grant 原子扣减额度**：`POST /api/intent/budget` 要求 `reason` ≥ 4 字（`BUDGET_REASON_REQUIRED`），`role=="ui"` 必须 `confirm:true`；`actions.adjust_budget` 要求 `extend` 为整数且 `> 0`，进入 `grants.run_budget_grant_transaction`：在账本锁内校验 `grant_id` 存在、`kind == "budget_extend"`、未撤销、未耗尽（`used`/`status=="used"` 拒绝）、未过期、`payload.intent_id` 与目标意图完全一致、剩余额度 `amount - used_amount >= extend`；**先执行预算调整 `adjust_fn()`，成功返回后才持久化累加 `used_amount`**（达到 `amount` 时置 `status="used", used=True`，后续再消费拒止；调整抛异常则不改账本额度）。`dashboard/static/app.js` 预算弹窗先 `/grant/approve`（`confirm:true`）取得 `grant_id`，再调 `/intent/budget`；DSH 桥接侧 `service.js executeActionRef`（`action === 'intent_budget'` 且 `extend > 0`）在用户在 DSH 确认后先 `/api/internal/actionref`（ttl 120s）再 `/api/grant/issue` 换领 `budget_extend` `grant_id`，最后带 `grant_id` 调 `/api/intent/budget`。

### 7.4 mproxy 响应给 Worker 的错误码与 `worker_guidance.js`

`tools.js` 在 `armament_exec` 正常返回（代理头/扁平 JSON 命中已知拦截码）与抛错（stdout/stderr/exit code）两条路径调用 `worker_guidance.js` 生成中文处理指引，统一追加在结果末尾【mproxy/硬闸处理指引】段；指引只引用 `code/action/retry_after` 与 `actionRef`（camelCase），绝不要求 Worker 绕过代理直连，也不包含 `action_ref` 字面量或“绝对隔离/无法绕过”类绝对化承诺。`worker_prompt.js` 同步接入已知错误码与指引提示；`worker_guidance.js` 与 `scope_v4.js` 已加入 `package.json` 的 `files` 发布清单。

### 7.5 `createProject` 初始化顺序与 `hasProxyBypass` 大小写契约（独立审计补强）

- **`createProject` 固定顺序**（`APF_NO_CAPTURE_AUTOSTART=1` 防止 `target.py`/`body.py` 提前拉起未就绪的 mproxy，全程禁止 `--allow-write`）：
  1. 显式调用 `python target.py init --target <P> --host ... --scheme ... [--lab]` 创建 `target.json`（`dal.list_targets` 只把含 `target.json` 的目录识别为合法项目）、初始 `scope.json` 与图谱文件；
  2. 覆写 `scope.json` 为 `scope/v4` 只读规范结构（全局与端点 `allowed_methods` 均为 `["GET","HEAD","OPTIONS"]`，URL 非根路径收敛进 `include_paths`，`subdomains` 默认 `false`），并附兼容视图 `hosts`/`scheme`/`scheme_by_host`（`normalize_scope` 只取白名单字段，额外视图键不影响 canonical `scope_mac`；`mission.py::ensure_quick_mission` 也加了从 `endpoints` 推导 `hosts` 的兜底）；
  3. 调 `body.py mission bootstrap` 创建任务单/角色/约束（此时磁盘已有 `scope.json`，`body.py` 不会重复触发 `target.py init`）；
  4. 再次确认写入 v4 只读 `scope.json`，随后才调用 `_ensureCaptureViaTool`（`capture.py --stdio-keys ensure`）补签 `scope_mac` 并拉起带 `lease_key` 的 mproxy；**mproxy 拉起后绝不再用无签名写盘覆盖 `scope.json`**（否则触发 mproxy `SCOPE_ROLLBACK`）；
  5. 刷新 `/api/targets` 并严格要求新项目出现在列表中（找不到直接抛 `PROJECT_CREATE_FAILED`，绝不回退伪造 `{name, path}` 静默报成功），再执行 `bindSession`。
  - mproxy 启动失败时：删除 `scope.json` 避免可派单、将 `target.json` 标 `init_status: "init_failed"`、写 `state/init-state.json` 并抛 `INIT_FAILED`（HTTP 500）。纯新建初始化异常（`target.py init` 或 `bootstrap` 失败）回滚删除本次新建的项目目录。
- **`outbound_policy.js::hasProxyBypass` 短参大小写敏感**：`flagRe` 只用 `/g`（不加 `/i`），仅匹配小写 `-x` 与 `--proxy`；**小写 `-x`（代理）与大写 `-X`（curl 指定 HTTP 方法，如 `curl -X POST`）严格区分**——`curl -X POST` 不再被误判为代理绕过，真正的 `-x`/`--proxy` 空值或指向非当前项目 `allowedProxyUrl` 的写法仍一律拦截 `PROXY_BYPASS_DENIED`（指向当前项目 `allowedProxyUrl` 的显式代理允许）。

## 凭据存放与转发边界（0.8.1 加固说明）

- **fencing_token 明文位置**：Worker 执行环境变量与运行期内存中 `fencing_token` 为明文（子进程 HTTP 请求需要携带），仅保存在 Worker 进程内存与租约环境变量中，**不写入磁盘持久化文件**（`dsh-workers.json` 与 `recorder.json` 均不落令牌原值）。
- **recorder.json 内容**：`recorder.json` 仅记录 `bridge_key` 是否存在（`has_bridge_key` 布尔值）与 `target_hash`，不记录 `bridge_key`、`lease_key` 或 `fencing_token` 原值。
- **mproxy 上游剥离**：mproxy 本地消费租约与 `X-APF-Session-Ticket` 票据头后，在转发上游前剥离全部 `X-APF-*` 与票据头（含 `X-APF-Bridge-Key`、`X-APF-Fencing`、`X-APF-Session-Ticket`），上游目标站点收不到内部租约、票据或桥接密钥。
- **本地控制端点不记账**：`apf-control.internal/__ping`、`__selfcheck` 与 `__ticket` 属本地控制面流量，在 mitm_addon 本地直接响应，不转发上游、不写 `flows.jsonl`、不计租约结算与预留。

## 会话票据与热重载生命周期边界（0.8.1 收口补强）

- **票据只在内存、热重载不丢、整进程重启即失效**：浏览器会话票据表 `_TICKETS` 与 `bridge_key` 存于 `sys.modules` 常驻内存 holder，单文件热重载后仍在原进程内保持有效；票据**永不以明文写入 `session-tickets.json` 或 `recorder.json`**。mproxy 整进程重启属于新进程，旧票据全部失效（返回 `403 BROWSER_TICKET_INVALID`），调用方应重新 `createBrowserSession` 获取新票据，不应试图持久化票据绕过重新签发。
- **防单文件热重载“新旧混血”**：mitmproxy 的 `-s` watcher 只重载 `mitm_addon.py` 单文件、不重载 `sys.modules` 中已 import 的 `capture.guard` / `capture.recorder`。新版 `mitm_addon` 依赖 `evaluate` 的 `role`/`body_text`/`filenames`/`content_type` 参数与 `_check_fencing` 的 `nodes` 参数等契约；一旦在旧子模块环境热重载，**绝不删参数降级放行**，而是统一走 fail-closed 返回 `503` + 专属码 `ADDON_CONTRACT_MISMATCH`（`/__ping` 亦返回 `apf_mproxy=false` 使 `dshExec` 真伪核验拒绝使用）。恢复方式为经正常启动器整进程重启 mproxy（由启动器经 stdin 重新交付 `lease_key` 与 `bridge_key`），并加载独立快照 `-s` 避免开发编辑再次触发。
