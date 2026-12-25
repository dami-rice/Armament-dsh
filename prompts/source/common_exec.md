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
