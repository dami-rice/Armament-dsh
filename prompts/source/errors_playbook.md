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