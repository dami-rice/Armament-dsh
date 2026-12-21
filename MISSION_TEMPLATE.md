# 任务启动单（MISSION）

> 用法：复制本文件到任务目录，例如 `targets/<task>/MISSION.md`，填完后由 Leader 执行
> `body mission init --target targets/<task> --file targets/<task>/MISSION.md --confirm`。
>
> 一个任务一个 target 目录；`MISSION.md` 放声明，`state.db` 放运行时事实。
> 不要只写“打哪里”，禁止行为和验收口径同样必须写。

## 任务描述

- 资产范围：
- 允许行为：
- 禁止行为：
- 注意事项：
- 预算 / 时间窗：

## 目标

- 目标 1：
  - 成功判据：
  - 证据要求：
  - 停止条件：
- 目标 2：
  - 成功判据：
  - 证据要求：
  - 停止条件：

## 填写示例（可删）

```markdown
## 任务描述

- 资产范围：https://app.example.com:443，只测 /api/*
- 允许行为：读/写/上传/状态变更/PoC/提权/横向/批量等按 scope 与 constraints 执行，方法不设限；命令执行/文件上传可用无害化或授权内验证串，WAF/拦截换编码/参数/方法/入口继续
- 禁止行为：不跨 scope、不越出未授权方法/路径；破坏性/不可逆动作先声明恢复方案；不预设爆破/DoS/只读/exploit 禁令
- 注意事项：登录失败锁定策略按实测速率控制；授权与 constraints 内的方法都可测（含写方法/状态变更、账号/验证码流程、枚举与影响面扩线）；遇 WAF/拦截换编码、参数、方法、入口多方向验证
- 预算 / 时间窗：每个 intent 100 起步（默认配额 200，按预计发包次数给足），min_gap 1.0，2 小时

> 预算按每个 intent 的 `quota_probes` 分配（**硬下限 100**：常规侦察 100–150，利用/验证 150–300，利用链 300+），不是全渗透总硬顶；整个渗透测试没有总请求数上限。
> 旧 `mission.budget.max_probes` / `scope.max_probes` / `total_probe_ceiling` / `evidence_fetch_max` 仅保留兼容展示，不再作为全局闸门；`core.Policy` 与审计按 intent 配额执行。
> 接近突破（已用≥70%且有正信号）时 Planner 用 `body.py intent budget --id <iid> --extend 100 --reason "<原因>"` 追加；长线低收益用 `intent pause` / `intent resume`。
> `intent dispatch` 强制 `details`≥20 字、`directions`≥3 条独立方向、`acceptance`≥8 字；Planner 每轮维持队列水位 `running+claimable >= 在线Worker数+2`。
> 命令执行/上传要显式写“允许行为”，否则 `不删除` 等禁止语义会被解析成 method deny，连 whoami 都发不出去。

## 目标

- 目标 1：RCE
  - 成功判据：拿到可复算的命令输出（whoami/id），可按授权继续验证文件读写/持久化/横向/提权影响链
  - 证据要求：完整 request/response + 独立复核
  - 停止条件：完成目标验收与影响面证明；清理/回滚按任务要求执行
- 目标 2：SQL 注入
  - 成功判据：布尔/报错/时间差异可重复，可按授权继续验证库表/写文件/命令执行影响面
  - 证据要求：对照请求 + 差异证据
  - 停止条件：完成影响面验收；数据读取限于证明所需并脱敏，无边界破坏才停
```
