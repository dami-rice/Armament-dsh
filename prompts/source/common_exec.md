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