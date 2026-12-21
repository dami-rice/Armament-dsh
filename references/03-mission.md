# MISSION.md：把任务边界写成机器能读的约束

`MISSION.md` 是**声明**，`state.db` 是**运行时事实**。前者由人写，后者由框架写。

一件事必须先说清：当前框架**没有授权模块**（测试阶段刻意不加，`preflight.py` 也不再检测），
**`MISSION.md` 承担全部范围与禁测项的落盘职责**。它写错了，后面所有闸门都拦在错的地方。

## 最小结构

```markdown
# 任务启动单（MISSION）

## 任务描述

- 资产范围：
- 禁止行为：
- 注意事项：
- 预算 / 时间窗：

## 目标

- 目标 1：
  - 成功判据：
  - 证据要求：
  - 停止条件：
```

四个描述段和至少一个目标，缺一个都过不了 `mission check`。

## 每段怎么写

### 资产范围

**必须精确到 host:port，或明确的路径前缀。**

好：
```
- 资产范围：https://app.example.com:443，只测 /api/*
```

坏：
```
- 资产范围：example.com 及其所有子域        ← 域名通配，无法映射成 scope
- 资产范围：10.0.0.0/24                      ← 网段，框架不支持
- 资产范围：整个测试环境                      ← 不可执行
```

`init --scope` 与 `MISSION.md` 里的资产范围要一致，否则会出现"声明了但打不到"或反之。

### 禁止行为

**这段不是写给人看的，会被同步成机器约束。** 每条拆成一个 deny 项。

实测：上面模板的禁止行为会逐条同步到 `constraints_synced.deny`（数量按实际条目）。这里写**范围边界**（越界 host/未授权方法/不可恢复破坏），不要预设只读/爆破/DoS/exploit 禁令，否则会把 AI 手脚捆住。

写法要求：动词 + 对象，可判定。

好：
```
- 禁止行为：不跨 scope、不访问未授权 host、不执行未授权的破坏性操作
```

坏：
```
- 禁止行为：注意安全，别搞坏东西      ← 无法变成约束
```

### 预算 / 时间窗

```
- 预算 / 时间窗：每个 intent 100 起步（默认配额 200，按预计发包次数给足），min_gap 1.0，2 小时
```

- 预算是**每个 intent 的配额**（`quota_probes`），不是全渗透总硬顶；**硬下限 100，默认 200**；常规侦察 100–150，利用/验证 150–300，利用链 300+
- 整个渗透测试没有总请求数上限，只在用户停止或目标达成时收尾；旧 `max_probes`/`total_probe_ceiling` 仅兼容展示
- `min_gap` 是最小请求间隔（秒），**最小 1.0**，防止手滑打成 DoS
- 时间窗到期会被 watchdog 拦

单意图接近突破（已用≥70% 且有正信号）时由 Planner 追加：`body.py intent budget --id <iid> --extend 100 --reason "<原因>"` 或 `intent resume --id <iid> --extend 100`；长线低收益用 `intent pause`。
R9 起 `intent dispatch` 强制任务书：`details`≥20 字、`directions`≥3 条独立方向、`acceptance`≥8 字，缺一报 `INTENT_TASKBOOK_INCOMPLETE`；Planner 每轮维持队列水位 `running+claimable >= 在线 Worker 数 + 2`。R10 起连续 ≥4 条终态无 confirmed 会触发 `low_yield` 止损：不得用重复 401/基线单凑水位，改为换新假设或发 `[blocked_request]`；`scope.host_policies.methods` 与 mission deny method 冲突时用 `constraint lint` 查看，人工确认后 `constraint authorize-scope --host --method --path --by --quote` 精确放行并落审计。

### 目标

每个目标要有四件事，缺了会落软缺口：

| 字段 | 作用 |
|---|---|
| 目标本身 | 会变成 goal，`close-goal` 时校验 |
| 成功判据 | 什么算达成。必须可复算，不能是"发现了问题" |
| 证据要求 | 需要什么证据。写"完整 request/response + 独立复核"最稳 |
| 停止条件 | 完成目标验收与影响面证明后收口；可按授权继续验证影响链，清理/回滚按任务要求 |

好：
```
- 目标 1：RCE
  - 成功判据：拿到可复算的命令输出（whoami/id），可按授权继续验证文件读写/持久化/横向/提权影响链
  - 证据要求：完整 request/response + 独立复核
  - 停止条件：完成目标验收与影响面证明；清理/回滚按任务要求执行
```

坏：
```
- 目标 1：找漏洞            ← 不可判定
- 目标 1：拿 shell          ← 没有验收/停止条件，容易变成无目标乱打
```

## 三个坑

### 坑一：把"目标"写成"任务"

`mission check` 会区分 `GOAL_IS_TASK` 和 `GOAL_IS_STEP`：
- "扫描端口"是任务（手段），不是目标
- "验证是否存在未授权访问"是目标（结论）

写任务会导致 goal 永远闭合不了——因为任务做完了也不等于达成了什么。

### 坑二：写"目标"但不写成功判据

没有 `成功判据`，`close-goal` 时无法判断 `met`。框架会要求 `--reason`，
而人会写成"感觉差不多了"。这就是假 confirmed 的来源。

### 坑三：禁止行为写得太泛

"不跨 scope"是好约束（可判定）。"不造成危害"是坏约束（不可判定）。
框架只能同步能判定成 deny 项的条目。

## 登记与校验

```bash
python body.py --target <T> --role Leader mission init --file <T>/MISSION.md --confirm
python body.py --target <T> --role Leader mission check
```

`--confirm` 表示人已确认这份声明。没有它 `confirmed: false`。

`mission check` 返回：
```json
{ "schema": "mission-check/v1", "ok": true, "errors": [], "warnings": [], "confirmed": true }
```

`ok:false` 时看 `errors`，逐条修。`--allow-draft` 只对草稿解析用，正式登记不要带。

## 中途改范围怎么办

改 `MISSION.md` 后重新 `mission init --replace`，再 `mission check`。
**不要用 `--force` 或改 `scope.json` 绕过**——那会让已有证据的 scope 依据失效。

范围变更必须重走 `init` 并重新校验 `scope.json`，因为它是运行时边界，不是配置项。

## 查看当前生效的声明

```bash
python body.py --target <T> --role Leader mission show
```

## 与 scope.json 的关系

| 文件 | 谁写 | 内容 |
|---|---|---|
| `MISSION.md` | 人 | 声明：范围、禁止、目标、判据 |
| `mission.json` | `mission init` | 解析后的结构化声明 + goals + constraints |
| `scope.json` | `body init --scope` | 运行时闸门依据：hosts、methods、min_gap；旧 `max_probes` 仅兼容字段，预算看 intent 配额 |

`init --scope` 与 `MISSION.md` 可能不一致，这是两处独立输入。开工前对齐它们，
否则会出现"声明允许但闸门拒绝"或更糟的"声明禁止但闸门放行"。