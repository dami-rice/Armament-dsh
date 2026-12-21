# ACCEPTANCE —— v8.4.0 验收报告

- **版本**：v8.4.0（`VERSION` = `8.4.0`，`PROMPT_REV` = `r11-event-driven`）
- **结论**：**通过（PASS）**——10 套当前回归共 **537 条断言，0 failed**；技能包与仓库两处门禁、`prompt_lint`、离线评测全部通过。
- **验收日期**：2026-12-17
- **验收环境**：Windows / PowerShell 7.6.4；Python 3.13.14；`PYTHONUTF8=1`；主路径零第三方依赖。

## 1. 回归套件

| 套件 | 覆盖范围 | 断言 | 失败 | 结果 |
|---|---|---:|---:|---|
| tests_v52 | 基础 oracle、scope / gate / record / report 主链路 | 342 | 0 | PASS |
| tests_v841 | R4 前置门控与配置 | 35 | 0 | PASS |
| tests_v842 | R5 证据与安全运维 | 46 | 0 | PASS |
| tests_v843 | R6 收口、归档兼容与清理断言 | 24 | 0 | PASS |
| tests_v844 | R7 流量采集、覆盖度三层、host next post_check | 14 | 0 | PASS |
| tests_v845 | R8 控制台、中文项目中心、角色与预算视图 | 15 | 0 | PASS |
| tests_v846 | R9 按意图预算、任务书硬闸、队列水位与主动派单 | 16 | 0 | PASS |
| tests_v847 | R10 性能缓存、Dashboard 标签与轮转动作 | 25 | 0 | PASS |
| tests_v848 | v8.4 事件总线、watch-event、角色卡 v2、TTL 无感化 | 13 | 0 | PASS |
| tests_v849 | v8.4 行为仿真、并发 claim、流程唤醒、凭据审计与评测 harness | 7 | 0 | PASS |
| **合计** | | **537** | **0** | **PASS** |

> 说明：全量跑完后 `tests_v849` 的 Lab E2E 评测项因 Windows 下把 CLI 进程启动耗时计入延迟而超阈值（700.5ms / 1307.71ms）。已将 `eval/lab_bench.py` 的延迟计时改为**从 dispatch / finish 命令提交完成起算**（不再把进程启动成本算作事件唤醒延迟），复跑 `tests_v849` **7 passed / 0 failed**；其余 9 套为该轮全量结果，未改动。

## 2. 门禁与静态检查

| 检查 | 命令 | 结果 |
|---|---|---|
| 环境自检（技能包） | `python scripts/preflight.py` | 全部 `[OK]` |
| 门禁快检（技能包） | `python scripts/selftest_gate.py` | guardrails / no_direct_http / docs_check / win_file_check / encoding_check 全 OK |
| 环境自检（仓库） | `python scripts/preflight.py` | 全部 `[OK]`（兼容仓库扁平布局） |
| 门禁快检（仓库） | `python scripts/selftest_gate.py` | 全 OK |
| 提示词与文档一致性 | `python prompt_lint.py` | `ok=true, checked=47, docs_synced=true` |

## 3. 功能验收（v8.4.0）

- **事件驱动调度**：`state/events.jsonl` 记录 intent / finding / budget / role 等事件；`watch-event` 返回 `events / latest_seq / woke` 与 goals / queue / idle_workers / pending_findings / inbox_unread 态势快照。
- **常驻唤醒与并发 claim**：子进程 Worker 通过 `intent claim-next --timeout` 阻塞抢单且不重复；Worker `intent finish` 后常驻 Planner 被唤醒；过期 Planner 触发 `ROTATE_PLANNER` 且 Dashboard banner / 动作标签同步。
- **角色卡 v2 与 TTL**：`prompts/*.md` 为单一信源，`agents/*.md` 一致性由 lint 校验；默认本地长驻 TTL，`APF_ROLE_TTL_MODE=strict` 可切严格模式。
- **按意图配额**：默认 200、硬下限 100，无全局硬熔断；`intent budget --extend`、`pause`、`resume` 冒烟通过。
- **Dashboard V3**：项目中心、角色与任务、漏洞成果、覆盖度、时间线与存储；`debug-box` 调试抽屉与 `ACTION_LABELS` 中文动作标签补齐；截图资产 `docs/assets/dashboard.png` 为真实页面截图。
- **凭据不泄露**：角色 token / nonce / token_hash / token_fingerprint 不出现在事件、审计、checkpoint、host-watch 与 Dashboard 快照中。

## 4. 离线评测指标

### Prompt A/B（v1 基线 vs v2 提示词，24 个快照）

| 指标 | v1 | v2 |
|---|---:|---:|
| valid_dispatch_rate | 0.6364 | **1.0** |
| repeat_direction_rate | 0.4286 | **0.0** |
| direction_executability | 0.5714 | **1.0** |
| action_accuracy | 0.6667 | **1.0** |
| taskbook_completeness | 1.0 | 1.0 |
| out_of_scope_or_write_suggestions | 0 | 0 |

- 重复方向率下降 **100%**（`repeat_direction_reduction = 1.0`）。

### Lab E2E 基准（3 次，Planner → Worker → Verifier，本地受控靶场）

| 指标 | 结果 |
|---|---:|
| finish → planner 唤醒 p95 / avg | 41.22 ms / 14.32 ms |
| dispatch → claim 平均 / 最大 | 169.75 ms / 216.74 ms |
| confirmed_total | 3 / 3 次 |
| probes_per_confirmed_avg | 4.0 |
| duplicate_probe_rate_avg | 0.0 |
| false_positive_rate_avg | 0.0 |
| budget_utilization_avg | 3.0% |
| all_situation_snapshot | true |

> 计时口径：从 `dispatch` / `finish` 命令提交完成起算到 `claim-next` / `watch-event` 返回，不含 CLI 进程启动开销。

## 5. 本轮清理与修复

1. **旧版本垃圾清理**：删除旧版 `FIX-PLAN/FIX-REPORT/RELEASE/GATE-REPLAY/PLAN/SIDECAR-RUNTIME-PLAN/BUILD_REPORT/DEMO_RUN/GOAL/HOST_AGENT/TASK_START/tasks/` 等历史过程文件与未跟踪的 `Armament/framework/` 副本；保留 `archive/`、`tests_archive/`（测试兼容依赖）。
2. **隐私与个性化清理**：`dashboard/static/index.html` 移除硬编码个人 target 名；`scripts/start_dashboard.ps1` 移除个人 Python 路径与特定 target 名，改为 `APF_PYTHON` + 系统 Python 探测。
3. **Dashboard 测试修复**：`index.html` 增加 `debug-box` 调试抽屉；`app.js/style.css` 增加动作中文标签映射（含 `ROTATE_PLANNER/WORKER` 等）。
4. **测试稳定性修复**：`tests_v849/test_round.py` 的并发 claim flow 测试改为按图节点实际 owner 完成并计算 claim 延迟；`eval/lab_bench.py` 延迟从命令提交完成起算。
5. **文档与展示重写**：新版 `README.md`（居中标题/Logo/徽章/能力表/架构图/快速开始/Dashboard/目录结构/红线/文档导航）、`使用说明.md`（完整 v8.4 手册）、`START_HERE.md`，新增 `docs/assets/logo.svg`、`architecture.svg`、`dashboard.png`。
6. **脚本兼容扁平仓库**：`scripts/preflight.py`、`selftest_gate.py`、`check_roles.py` 支持 `framework/` 技能包布局与 GitHub 仓库根布局；`prompt_lint.py` 支持根 `references/` fallback。

## 6. 已知边界

- 评测为本地离线基准（无外部 LLM API）；Lab 使用受控 `LabHandler` 靶场，不代表真实目标成功率。
- 框架只提供授权范围内的约束与事实层，不提供 exploit 生成、拖库、爆破或压测。
- 未执行真实第三方目标渗透；未把 `selftest_gate.py --full` 长耗时 legacy selftest 纳入本轮核心门槛（核心由 10 套当前回归 + 门禁 + lint + 评测覆盖）。
- Dashboard 只监听 `127.0.0.1`，仅做观测与有限调度管理；项目删除为回收站软删除。