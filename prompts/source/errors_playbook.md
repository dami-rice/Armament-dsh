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
