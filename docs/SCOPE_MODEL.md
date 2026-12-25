# 范围模型

## 一句话

范围锁支持三种形态：单端点、多端点、企业清单。**所有形态都必须是精确的 `host:port`**；
不接受 `*`、CIDR、正则、子域推断。范围由用户在任务单里明确给出，框架只执行，
不替用户推断。

## 三种形态

| 形态 | 怎么建 | scope.hosts |
|---|---|---|
| 单端点 | `target.py init --target T --host api.example.com:443` | 1 条 |
| 多端点 | 重复 `--host`，或 `--scope-file hosts.txt` | 2..N 条 |
| 企业清单 | `--scope-file enterprise-hosts.txt`（每行一个精确端点） | N 条 |

`--scope-file` 格式：

```
# 一行一个，精确 host:port；# 之后是注释
api.example.com:443
10.20.30.10:8443
[2001:db8::10]:443
```

## 企业清单的完整性锁

`scope.json` 会写：

```json
{
  "mode": "inventory",
  "hosts": ["api.example.com:443", "10.20.30.10:8443"],
  "hosts_digest": "<sha256 of sorted hosts, newline-joined>"
}
```

`target.py init` 的输出里会直接给出 `scope_digest`，用于核对导入前后清单是否一致。
校验顺序：

1. `scope_hosts` 必须与 `scope.hosts` 逐条相等；
2. `scope_digest` 必须与 `hosts_digest` 相等；
3. 任一不等 → 拒绝，不发包。

这样即使有人事后往 `scope.json` 里加一台机器，哈希也会变，旧的清单立即失效。

## 明确不支持

- `*.example.com`、`example.*`：不做通配匹配，也不做子域展开；
- `10.0.0.0/8`、`10.20.0.0/16`：不做 CIDR 展开；
- 正则、域名后缀、端口段 `8000-9000`：不做模式匹配；
- 从根域自动发现子域、从 IP 反查相邻资产：不做资产发现；
- 跨 host 的 302 跟随：仍按跨域拦截，记 `redirect_out_of_scope`。

要覆盖“企业整个范围”，做法是**先把范围内的资产枚举成精确清单**，
再用 `--scope-file` 导入。框架只对清单内的端点发包。

## 预算与速率

- 单端点非 lab：`max_probes` 上限 20；
- 多端点 / 企业清单非 lab：`max_probes` 上限 200，仍必须 `min_gap >= 1.0`；
- 预算是整个 target 一个总池，不按 host 单独分配；ledger 行数是唯一口径；
- 速率/配额/预算按 scope 与框架出口强制执行；已在 scope 内配置的并发/批量按速率配额执行，不设只读/爆破式禁令。
- 注：以下部分为历史版本说明，当前配额/并发/静态授权以代码与 scope/constraints 为准。

## 运行时闸门

- 发包：只看 `scope.json` 的精确 host:port/scheme 与预算；
- 写 / PoC：scope 内直接放行，越界拒绝；
- confirmed：仍要 `verify_finding` 的独立复核与 evidence，不能自签；
- 报告：`report.py` 生成，写入用户指定目录，不自动外发。

### allow 侧的语义方向（v8.1.2 修）

`allow` 只表达"范围"，不表达"禁止"。同一句话放在 `禁止行为` 和 `允许行为` 下，
生成的结构化规则方向相反：

| 原文 | 放在禁止行为 | 放在允许行为 |
|---|---|---|
| 只读 / 只允许 GET/HEAD | `deny method [POST,PUT,PATCH,DELETE]` | `allow method read_only` |
| 不删除 | `deny method [DELETE]` | 忽略（限制不是范围） |
| 允许无害化写测试 | —— | `allow method [POST,PUT,PATCH,DELETE] + write_auth`（不参与收窄） |

`mission init` 写回 `constraints.json` 后会立刻跑 `constraint lint`，返回值里的
`constraints_lint` 就是体检结果；有 error 时先修 allow，别直接开测。
现场事故：`允许行为：只允许 GET/HEAD 只读探测` 曾被解析成"只准写"，
init 之后所有 GET 返回 `CONSTRAINT_NOT_IN_ALLOW`。


## host 级限速（v8.1.1 起，v8.1.2 排队化）

限速的键是 `scheme://host:port`，不是 target 目录。四个 target 副本打同一个 host，
共享同一份状态：`<state_home>/hosts/<sha1(host_key)[:16]>.json`（只存时间戳与 holder，权限 0600）。

- `state_home` 解析顺序：`scope.state_home` > `APF_STATE_HOME` > Windows `%USERPROFILE%\.apf` / POSIX `~/.apf`。
- 权威判定点只有一个：mproxy 旁路 guard 在 budget / policy 之后、记账之前原子占坑（`runtime_http` 经同一代理，不再有直连 `probe.do_request`）。`core/policy.py` 的 RATE 只是只读预检。
- 默认快速失败（返回 `RATE` + `retry_after` + `holder`）。排队要显式开启：`scope.rate_limit.queue_wait_seconds = 3`，或 `probe send --queue`，或 burst 路径。
- 排队实现：锁外 sleep 到可发、锁内重新判定，最多等 `queue_wait_seconds`；不会把窗口让给别的进程插队。
- 单机语义：不承诺跨机共享；多机并行时每台机器各有一份状态。

## 并发与统一 Grant 审批账本（B2 起取代旧 scope 内嵌并发批准）

- 唯一授权账本为 `<target>/inventory/scope-grants.json`（`scope-grants/v1`）；历史 `grants/*.json` 等文件不再读取或消费。
- 授权仅两条合法路径：桥接侧携带一次性 `actionRef`（绑定 `payload_hash`、TTL≤300s、消费一次即作废）调 `/api/grant/issue`；或人工面板同源 `ui_token` + `confirm:true` 调 `/api/grant/approve`。
- 按人名字符串或原话长度自证审批已废除；Grant 签发与撤销绝不直接改写 `scope.json`（范围变更须经 Scope Grant 写 v4 `scope.json` 并递增 `version`、重算 `_integrity.scope_mac`）。
- 所有出站统一经 mproxy 走 host 时间窗与 min_gap 限速；`ratelimit.reserve_burst` 已移除。
- 扩容：`body.py --target T role add-lane --n 3` 只追加 Worker 槽位，`role_plan_id` 不变，旧 token 继续有效（旧行为是 `spawn-plan --force` 全量作废）。

## 预算：按意图配额 + 动态追加（v8.3.1 R9；v8.1.x 全局模型已废）

- 2026-12-16 起：每个 intent 有独立 `quota_probes`（默认 200，**硬下限 100**：常规侦察 100–150，利用/验证 150–300，利用链 300+），在 mproxy guard / ledger 出口硬拦；低于 100 报 `INTENT_BUDGET_TOO_SMALL`。
- 任务书硬闸：`intent dispatch` 强制 `details`≥20 字、`directions`≥3 条独立方向、`acceptance`≥8 字，缺一报 `INTENT_TASKBOOK_INCOMPLETE`。
- 调度水位：目标 `running+claimable >= 在线 Worker 数 + 2`；宿主只在有空闲 Worker 或队列覆盖不了在线 Worker 数时 `WAKE_PLANNER` 补单，全部 Worker 在忙且队列缓冲足够时返回 `WAIT_WORKER`（不空转催 Planner）；有 claimable 且有 idle Worker 时 `WAKE_WORKER` 只优先唤醒空闲槽位。
- **整个渗透测试没有总请求数上限**。旧 `mission.budget.max_probes` / `scope.max_probes` / `total_probe_ceiling` / `evidence_fetch_max` 仅保留 `legacy_*` 兼容展示，不再作为全局闸门；`core.Policy` 不再按旧预算拒绝，审计改为按 intent 配额查 `INTENT_BUDGET_EXCEEDED`。
- `budget_guard()` 恒放行（旧字段分歧不再阻止发包）；接近突破由 Planner 用 `body.py intent budget --id <iid> --extend 100 --reason "<原因>"` 追加；长线低收益用 `intent pause` / `intent resume`。
- 边际收益：`ledger.yield_stats()` 统计"连续多少条没有新增 confirmed"（默认阈值 40），`host next` 以 `yield_warning` 提示切面，不作为硬停止。
- 安全靠授权范围、host 限速、通道健康/低收益提示与人工确认，而非全局请求数硬顶。

## 通道健康（v8.1.2）

- `unreachable` 是独立 verdict：连接失败、网关 5xx（502/503/504/520-524）、envoy 出口故障都算，**不得**写成 `ruled_out`。
- `ledger.channel_health(window=20)`：最近 20 条里 unreachable 占比 ≥60%（且样本 ≥5）→ `campaign.tick` 置 `PAUSED_CHANNEL`，停止烧预算。
- 恢复方式：不再使用直连探针。确认目标/代理恢复后，由 Leader/user 执行 `campaign resume` 显式恢复；恢复后给一段短宽限，由真实 mproxy 流量重新计算通道健康窗口。
- `PAUSED_TIME`（时间盒到点）是独立暂停态；`PAUSED_BUDGET` 已废除（旧状态仅兼容提示 `campaign resume`），不再因全局预算熔断。

## solo / team 两种角色模式（v8.1.1）

- `target.py init --role-mode team|solo`（默认 team）。
- team：Planner / Worker / Verifier 三角色收据齐全才允许对应阶段动作；`scripts/check_roles.py` 做命名与 PID 校验。
- solo：配额受限时只要求"有绑定且 PID 活着"的角色；`check_roles.py` 打印 `[PASS-DEGRADED]` 与 `{"degraded": true, "visible_agents": 0}`，退出码 0。
- solo 不是免检：没有任何绑定（或 PID 已死）仍然退出 1；`can_close` 会带 `role_visibility/solo` soft hint，但不阻塞交付。
- 两种模式都不允许伪造 agent 可见性；降级必须显式写进 target.json，报告里要能看出来。


## B2 补充：scope/v4、intent_scope 与 scope_mac 防回滚

### 1. `scope/v4` 结构（`scope_schema.py` / `scope_v4.js`）

顶层结构为 `{ "schema_version": "scope/v4", "version": <int>=1, "endpoints": [...], "allowed_methods": [...], "constraints": {...}, "_integrity": { "scope_mac": "<hmac-sha256 hex>" } }`（`_integrity` 由签名函数写入）。每个 `endpoints[]` 项包含 `{ scheme, host, port, subdomains, include_paths, exclude_paths, allowed_methods }`：
- `include_paths` / `exclude_paths` 使用路径前缀匹配；空 `include_paths` 归一化为 `["/"]`。
- URL 字符串（如 `http://example.com:8080/app/login`）迁移时把 path `/app/login` 收敛为该端点的 `include_paths`，**不会放大为整站 `"/"`**。
- `scope/v4` 的 JSON Schema 契约见 `schemas/scope_v4.schema.json`，Python 与 JS 的跨语言共享一致性向量见 `schemas/scope_v4_vectors.json`（两侧测试各自读取同一向量文件验证 canonical 输出与判定结果一致）。

### 2. 显式迁移接口（不自动改旧文件、写盘前备份）

- `scope_schema.migrate_scope_to_v4(old_doc) -> v4_dict`：纯转换函数，不写盘（保持单测直接 `m["schema_version"]` 字典访问的接口契约）。
- `scope_schema.migrate_scope_with_warnings(old_doc) -> (v4_dict, warnings)`：纯转换并附带中文 `warnings`（含「已从输入 URL 推导 include_paths …」提示与 exclude 覆盖全量提示）。
- `scope_schema.migrate_scope_file(target_dir, lease_key=None) -> {ok, scope, warnings, backup}`：**仅供显式升级命令/管理界面调用**（`read_scope` 等读取路径绝不自动触发写盘）。流程：先内存迁移成功 → 把原 `scope.json` 原字节备份为 `<target>/scope.v3.bak.json` → 调 `sign_and_write_scope` 写入带 `scope_mac` 且 `version` 递增的新 `scope.json`。旧项目未显式迁移时，legacy `scope.json` 仍可被 `verify_scope_integrity` 按 `unsigned_legacy` 兼容读取（一旦目标见过带 MAC 的签名 scope，再改回无 MAC legacy 则判 `SCOPE_ROLLBACK` 503）。

### 3. 新建项目默认只读与外层收窄

- `createProject` 落盘的初始 v4 `scope.json` 端点与全局 `allowed_methods` **恒为 `["GET","HEAD","OPTIONS"]`**，即使传 `allowWrite:true` 也不会自动获得 POST/PUT/DELETE 权限；确需写方法必须通过 `allow_write` Scope Grant 显式授予。
- URL 输入的 `include_paths` 保留 URL 自带 path（`/` 或空时为 `["/"]`），`subdomains:false`（不自动扩到兄弟子域，遵守 URL 目标不自动扩范围纪律）。
- `scope_mac` 使用 mproxy 与 dashboard 共享的 `lease_key`（经 `capture.py --stdio-keys` 下发给独立 mproxy 进程）对 canonical scope（去 `_integrity`）计算 HMAC-SHA256；任何篡改 `include_paths`/`allowed_methods`/`version` 或删除 `_integrity` 降级的行为都会被 mproxy 以 HTTP 503 `SCOPE_ROLLBACK` 拒绝，并阻止请求到达目标。

### 4. 派单收窄 `intent_scope`

- 意图可通过 `payload.intent_scope` 携带外层项目 scope 的真子集（同样使用 v4 canonical 结构）。`intent_scope` 必须是外层项目 scope 的子集（在派单下发/校验时校验 subset）。
- 出包硬闸只在项目外层 `Policy.check` 通过后，再叠加 `intent_scope` 的 path/method 子集检查，拦截码 `INTENT_SCOPE`（HTTP 403）。
- 安全兜底：`intent_scope` 键存在且值非 `None` 时，若它不是 dict 或 `endpoints` 为空列表，一律判 `INTENT_SCOPE` 403 fail-closed（不允许因为 `endpoints` 空而跳过 if 块放大到整个项目 scope）。

### B2 补充：createProject 初始化顺序（`2-5` 落地）

新建项目必须先生成 `target.json`（显式 `target.py init`，禁用自动拉起 mproxy 与 `--allow-write`），再写入 `scope/v4` 只读 `scope.json`，然后执行 `body.py mission bootstrap`，最后经 `capture.py --stdio-keys ensure` 补签 `scope_mac` 并拉起带 `lease_key` 的 mproxy。绝不能先写 v4 `scope.json` 再直接跑 `mission bootstrap`（`body.py` 只在 `scope.json` 不存在时才调 `target.py init`，会导致 `target.json` 缺失、项目不进 `/api/targets`）；也绝不能在 mproxy 拉起后覆写无签名 `scope.json`（会触发 `SCOPE_ROLLBACK` 全量拒死）。详见 `OUTBOUND_ACCOUNTING.md` 7.5。
