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