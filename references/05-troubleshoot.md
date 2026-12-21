# 排错速查

这里列的每一条都是实际跑出来的，不是推测。

## 一、环境类

### UnicodeDecodeError / 'gbk' codec can't decode

**症状**
```
UnicodeDecodeError: 'gbk' codec can't decode byte 0xac in position 76
```

**原因**：Windows 默认控制台是 cp936。框架多处 `read_text()` 与 `subprocess(text=True)`
没显式指定 encoding，写入时用了 `ensure_ascii=False`（含中文），读回来按 GBK 解码就崩。
典型触发点是 intent 的 `reason` 字段，里面有中文（如"速率限制：距上次 HTTP 动作 0.20s"）。

**修**：
```bash
export PYTHONUTF8=1 PYTHONIOENCODING=utf-8
# PowerShell
$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"
```

`PYTHONUTF8=1` 会让 `locale.getpreferredencoding()` 返回 UTF-8，
从而"掩盖"这个缺陷。所以**不要用它来验证框架有没有这个问题**——它本来就是掩盖手段。

### 打印到控制台时 UnicodeEncodeError

用 `python -c` 或脚本打印中文到控制台也可能崩。
不需要打印的命令用 `> out.json` 重定向，或显式 `sys.stdout.reconfigure(encoding="utf-8", errors="replace")`。

### WinError 267 / 目录名称无效

```
[WinError 267] The directory name is invalid
```

常见于把 MSYS 的 `/tmp/xxx` 路径传给 Windows 原生 Python。
用 `cygpath -w` 转成原生路径，或用 `D:/Temp/...` 这种写法。

## 二、命令行类

### unrecognized arguments: --target

`--target` 是**全局参数，必须放在子命令之前**：

```bash
# 错
python body.py init --target T --scope host:port
# 对
python body.py --target T --role Leader init --scope host:port
```

同理 `--role`、`--role-token`、`--agent` 都要在子命令前。

### role-gate: Body 不得执行 init

控制面命令（`init`、`mission init`、`campaign` 等）必须带 `--role Leader`。
这是 role 闸门在正常工作，不是 bug。

### `body.py probe` → invalid choice

发包不走 `body.py`，也**不再强制走 `probe.py`**：直接用 curl / Python / 浏览器等访问目标，
旁路自动采集并记账（并发时请求头带 `X-APF-Intent: <iid>`）。仅历史兼容时仍可用：

```bash
python probe.py --target T --role Worker-1 --role-token $TOKEN send --url ... --method GET --intent <iid>
```

### 写回必须带 --agent

`record` 必须显式给 `--agent`，框架要校验 intent 归属人：

```bash
python body.py --target T --role Worker-1 --agent worker-1-830 record \
  --kind finding --intent <iid> --json '{...}'
```

### `record --kind fact` 不产生 finding

`fact` 只作观察记录落 `evidence/facts/` 并写 `fact_recorded` 事件，返回 `kind=fact` / `observation_only=true`，不会进入 graph 的 `find/finding` 计数；要形成待复核结论请用 `record --kind finding`（写清 evidence 与状态）。

### intent 尚未被 claim，先 body intent claim

两种可能：
1. 真的没 claim
2. claim 与 record 的 `--agent` 不一致

```bash
# claim 时两个 --agent 都要给
python body.py --target T --role Worker-1 --agent worker-1-830 intent claim \
  --id <iid> --agent worker-1-830
```

### worker brief 需要 --intent

```bash
python body.py --target T --role Worker brief --role worker --intent <iid>
```

不给 intent 就是"没有方向地乱打"，框架直接拒绝。这是设计。

## 三、角色类

### ROLE_NOT_READY

```json
{"schema":"role-gate/v1","ok":false,"code":"ROLE_NOT_READY","missing":["Planner","Worker"]}
```

**最常见原因：中途跑过 `spawn-plan --force`。**
`--force` 会全量重置 receipt，**所有旧 token 立即失效**。

其他原因：
- token 没设进 `BODY_ROLE_TOKEN`
- receipt 过期（默认 TTL 1800 秒）
- 角色根本没 hello

**修**：重新走一次 `spawn-plan`（不带 `--force`），让所有角色重新 hello。
如果已经在跑循环，优先用 `role heartbeat` 续期，不要重置。

### ROLE_PROCESS_UNBOUND

token 与进程 PID 不匹配。可能是另一个进程用了同一个 token。
**不要共用 token**：每张卡只给一个角色。

### nonce 重复 hello 被拒绝

nonce 一次性。`must_run` 只能执行一次。
需要新卡就 `spawn-plan` 重新生成。

### Planner 的 can_probe 是 false

**这是正常的。** Planner 只能派单，不能发包。
`can_probe=true` 需要 Planner + 至少一个 Worker 在场。

## 四、闸门类（这些是正常工作，不要绕过）

| 码 | 含义 | 正确处理 |
|---|---|---|
| `SCOPE` | 目标不在 scope 内 | 确认是否该测；要扩就重走 `init`，改 scope 而不是改配置绕过 |
| `METHOD` | 方法不被允许 | 看 `scope.json` 的 `allowed_methods` |
| `WRITE` / `ALLOW_WRITE_REQUIRED` | 已移除（测试阶段） | 写方法默认放行，仍受 scope、constraints 与预算限制 |
| `BUDGET` / `BUDGET_EXCEEDED` | 预算用完 | `--extend-budget "<理由>"`，空字符串不行 |
| `RATE` | 触发速率限制 | 等，不要压 `min_gap` |
| `KILL_SWITCH` | 被熔断 | 查 `AIPENTEST_KILL_SWITCH` 与 watchdog |
| `CONSTRAINT` | 命中 MISSION 里的禁止行为 | 这是声明生效了，不是 bug |
| `LAB` | 需要 lab 标记 | 真实目标不该带 `--lab` |
| `DIRECT_HTTP` | 旧闸门提示绕过 probe.py | 仅作历史兼容码；现在发包出口是 mproxy 旁路，所有 HTTP 工具必须经代理（加载 `inventory/proxy-logs/proxy-env.ps1` 或 `capture.py run`），直连产生的响应不得作为 finding 证据；用 `capture.py doctor` 自检 |
| `SELF_REVIEW` | 自己复核自己 | 起独立 Verifier |
| `GOAL_LOCKED` | 目标已闭合 | 不要重复关 |
| `REQUIRES_NOT_MET` | 测试类前置条件未满足（`write_auth/verifier/two_accounts`） | 按 `fix` 补前置；`idor` 的 GET/HEAD 只读对照可加 `--baseline` 暂免 `two_accounts`，写请求和确认型 IDOR 仍需双账号 |
| `FETCH_WALL_PAGE` | `probe fetch` 拿到登录墙/软 404/错误页 | 换真实资源 URL；确需保存该页面作证据加 `--allow-wall` |
| `LEADER_FALLBACK_NOT_NEEDED` | Planner 在线且存活，Leader 无权普通派单 | 让 Planner 派单；仅 Planner 缺失/过期/失联时才可用 `--role Leader intent dispatch --source leader` 应急兜底 |
| `VERIFIER_REQUIRED` | 短档 Worker 直接写 confirmed | 先记 `open_proof_gap`，由 Verifier `verify --result confirm --evidence ...` 复核 |
| `downgraded=worker_confirmed_requires_verifier` | Worker 自证 confirmed 被降级为 pending | 正常流程；等 Verifier 独立复核，不要绕过角色门禁 |
| `downgraded=confirmed_evidence_missing` | confirmed 的 evidence 文件不存在或为空 | 补真实证据文件再 record/verify，不能写不存在的路径 |
| `doctor runtime` 漂移 | `runtime_env.framework_drift()` 发现副本 VERSION/关键文件哈希不一致 | 把当前仓库根镜像同步到各副本 `framework/`，保留 `_user_meta.json`，同步后重跑 `selftest_gate.py` 与 `doctor` |
| 平台创建子代理 403 | WorkBuddy/ZCode 等审查长角色卡文本 | 用角色卡 `neutral_prompt` 创建，子代理读取 `prompt_file`（`state/spawn-prompts/...`），再单独发送 `must_run` 完成 hello |
| `INTENT_BUDGET_EXCEEDED`（旁路 403） | 经 mproxy 的请求被 intent 配额硬闸拦下 | 看响应头 `X-APF-Guard` 与正文 `fix`；Planner 用 `intent budget --extend` 追加，或暂停该意图；被拦记录在 `inventory/proxy-logs/blocked_index.jsonl` |
| `FENCING_REQUIRED`（旁路 409） | DSH Worker 发往目标的请求缺 `X-APF-Attempt`/`X-APF-Fencing` 头 | 重新 `armament_claim` 取最新 `attempt_id`/`fencing_token`，按三头模板重发（`X-APF-Intent` + `X-APF-Attempt` + `X-APF-Fencing`）；409 是本地闸门，不是目标响应 |
| `STALE_LEASE`（旁路 409） | 请求携带的 `attempt_id`/`fencing_token` 与当前活动租约不符（意图已 release/pause/完成，或已被重新 claim） | 旧请求作废、不要重试；若仍应执行，重新 `armament_claim` 用新三头发包；旧脚本继续跑会被持续拒绝 |
| `LEASE_EXPIRED`（旁路 409） | token 正确但租约 TTL 已过期（心跳未续上） | 插件心跳续租后再发；已过期则重新 claim；检查 DSH 插件/8799 是否存活 |
| `DIRECT_HTTP_NOT_PROXIED` / `PROXY_BYPASS_DENIED` / `WEB_FETCH_NOT_PROXIED`（插件拒绝） | `tools/pre-execute` 出站闸门发现直连目标、删除代理变量/`--noproxy`，或使用无法走 mproxy 的 DSH `web_fetch` | 按错误里的 `修复`：用 pwsh 加载 `inventory/proxy-logs/proxy-env.ps1` 或 `capture.py --target <T> run -- <cmd>`，带齐三头；不要换直连方式规避 |
| `capture.budget_source=reported_only`（Dashboard 黄条） | 未检测到匹配当前目标的存活 mproxy（只存在 DSH 估算） | 估算 `used_reported` 不扣配额；检查 `capture.py --target <T> doctor` / `capture status`，确认 active-proxy.json 指向当前目标且端口监听 |
| `budget_global_cap`（Dashboard 红条 / 自动派单暂停） | 当前 running 意图总配额 × 1.5 的全局防失控软顶被突破（含未归因 actual 流量） | 由用户确认追加预算/暂停意图；如确认继续，派发时显式 `budget_override=true`；同时排查失控重试与未归因流量 |
| `CAMPAIGN_*` / `RATE` / `SCOPE`（旁路 403） | 旁路代理 request 钩子硬闸拒绝（campaign 状态/限速/scope/约束） | 按响应正文 `fix` 处理；等待限速窗口或让 Leader 恢复 campaign；静态资源/JS 不走限速与配额 |
| `SIDECAR_*` | sidecar 状态问题 | 见下 |

**闸门拦住了就该停下来想，不是想办法绕。** 框架所有闸门都是单点实现
（`core/policy.py` 与 `probe.py do_request`），绕过一处等于绕过全部。

### 闸门顺序（排查时按这个顺序想）

`policy.check`：kill switch → scope → constraints → budget → rate
`do_request`：campaign guard → legacy gate → lab 检查 → allow_write → intent quota → budget guard → policy check → `ledger.reserve(ttl=120)` → auth headers → scoped opener（拦跨域 302）

知道顺序，就能从报的码反推卡在哪一环。

## 五、sidecar 类

### SIDECAR_REQUIRED / SIDECAR_BACKEND_REQUIRED

只在你显式用了 `--sidecar` 时出现。**默认就是 host 模式，不需要 sidecar**。

### 想回到 host 模式

```bash
python body.py --target T --role Leader mission bootstrap --file T/MISSION.md --host
# 或
python body.py --target T --role Leader mission bootstrap --file T/MISSION.md --no-sidecar
```

### SIDECAR_RUNNING 但你在跑 host next

sidecar 已接管，别抢方向盘。改用 `sidecar status` 与 `msg inbox`。

## 六、已知的框架缺陷（与业务功能无关）

> **这一节会过期。** 下面记的是撰写时在某个版本上实测到的现象，行号尤其容易失效。
> 新版本里可能已修好——所以**先复现再对照**，别看到 `--- passed` 就以为文档错了。
> 复现命令：`python scripts/selftest_gate.py --full`，看它报的失败项与堆栈。

### 测试崩溃 A：test_p8_delivery.py 的 read_text

```python
len((unit / "rotation-attempts.jsonl").read_text().splitlines()) == 3
```

`read_text()` 漏了 `encoding="utf-8"`，而同函数其他三处都有。
`rotation-attempts.jsonl` 里的 `reason` 含中文，于是 GBK 解码崩。

**影响**：只影响测试，不影响运行。修法就是补 `encoding="utf-8"`。
**注意**：若框架已统一加 `PYTHONUTF8=1` 或补了 encoding，这条就不会再出现。

### 测试崩溃 B：test_p2_oracles.py 的空列表索引

```python
p = next((p for p in matches if p["location"] in ("query","path","body")), matches[0])
```

`matches` 为空时 `matches[0]` 抛 `IndexError`。单跑通过，全量序列里可能失败
（依赖前序测试留下的 recon 状态）。

**影响**：只影响测试。它常排在 p8 之前，一崩就会掩盖 A 的现象——
这是"7 条失败"与"直接崩溃"两种观察结果差异的来源。

### bound_pid=0

receipt 里 `bound_pid` 记 0，说明 PID 绑定没真正生效。
用户已明确搁置这一项。**实际影响**：PID 层面的角色隔离强度有限，
所以 Verifier 的独立性要靠你在编排层保证（见 `04-evidence.md`）。

## 七、诊断命令

```bash
# 整体状态
python body.py --target T --role Leader state

# 角色就位情况
python body.py --target T --role Leader status
python body.py --target T --role Leader role status

# 收口判定
python body.py --target T --role Leader can-close

# 图里有什么
python body.py --target T --role Leader graph show

# 消息
python body.py --target T --role Leader msg inbox --agent leader

# 环境自检
python <skill>/scripts/preflight.py --target T

# 门禁是否还拦得住
python <skill>/scripts/selftest_gate.py
```

## 八、修不好了怎么办

1. **先跑 `scripts/selftest_gate.py`** —— 门禁不过说明副本被改过
2. **跑 `scripts/preflight.py --target T`** —— 环境问题一目了然
3. **看 `framework/使用说明.md` 第 9 章「排错速查」** —— 作者原版清单
4. **`body --role Leader intent reap`** —— 回收租约过期/无租约的僵尸 running intent（`--id <iid>` 指定一条，`--force --reason` 仅 Leader 可强制回收活租约）；兼容旧入口 `body repair --orphans`
5. **`state export` / `traffic-repair --dry-run`** —— 账本不一致时用

仍然不通，就停下来问用户，不要靠改代码或绕闸门硬推。

