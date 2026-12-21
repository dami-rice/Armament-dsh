# STATE —— ai-pentest-framework

> 状态协议文件：冷启动先读本文件与 `START_HERE.md`。它只回答“现在在哪”。
> 规则：每次大版本收尾必须更新本文件，否则下个会话会按过期状态走。

## 当前版本

**v8.4.0**（`VERSION` = `8.4.0`，2026-12-17 收尾）

定位一句话：**约束层 + 事实层**。框架不自己扫描、不自己循环，只做两件事——把 Agent 的动作限制在授权 scope 内，把每个 HTTP 请求变成可回溯的证据。

## 当前状态（2026-12-17）

- **10 套当前回归全部通过，共 537 条断言，0 failed**（明细见 `ACCEPTANCE.md` / `ACCEPTANCE.json`）。
- **门禁通过**：`preflight.py` 与 `selftest_gate.py` 在技能包布局与 GitHub 仓库扁平布局均 OK；`prompt_lint.py` 输出 `ok=true, checked=47, docs_synced=true`。
- **Dashboard V3 可用**：项目中心、角色与任务、漏洞成果、覆盖度、时间线与存储；SSE 实时刷新；`debug-box` 与动作标签中文映射已补齐。
- **文档与展示已更新**：`README.md`（项目主页）、`使用说明.md`（完整手册）、`START_HERE.md`、`docs/assets/{logo.svg,architecture.svg,dashboard.png}`。
- **仓库已清理**：旧版 `FIX-REPORT/FIX-PLAN/RELEASE/GATE-REPLAY/tasks/` 等历史过程文档已删除；`proto/` 与 `archive/` 作为运行时兼容依赖随仓库发布（`sidecar` shim、门禁桥、权限矩阵、浏览器回填都可导入），`tests_v*`/`tests_archive/`/`eval/`/`lab/` 留在开发环境不随仓库发布。
- **纯净发布包**：`Armament-skill-v8.4.0.zip`（顶层 `Armament/`，含 `SKILL.md`、`references/`、`scripts/`、`framework/`，排除 `__pycache__` 与 `.pyc`）。

### 回归快照

| 套件 | 断言 | 失败 |
|---|---:|---:|
| tests_v52（基础 oracle） | 342 | 0 |
| tests_v841（R4） | 35 | 0 |
| tests_v842（R5） | 46 | 0 |
| tests_v843（R6） | 24 | 0 |
| tests_v844（R7 采集/覆盖度） | 14 | 0 |
| tests_v845（R8 控制台/标签） | 15 | 0 |
| tests_v846（R9 预算/任务书/水位） | 16 | 0 |
| tests_v847（R10 性能/缓存/凭据） | 25 | 0 |
| tests_v848（v8.4 事件总线/角色卡/TTL） | 13 | 0 |
| tests_v849（v8.4 行为/流程/评测） | 7 | 0 |
| **合计** | **537** | **0** |

## v8.4.0 已落地能力

- **事件驱动调度**：`state/events.jsonl` 事件总线 + `watch-event` 常驻长轮询 + 态势快照（goals / queue / idle_workers / pending_findings / inbox_unread 等）。
- **角色卡 v2**：`prompts/{core,planner,worker,verifier}.md` 单一信源，生成 `agents/*.md`，`PROMPT_REV` 哈希校验；`prompt_lint.py` 检查文档同步、命令可用性与白名单。
- **任务书精简**：`details ≥20 字`、`directions 1–3 条`、`acceptance ≥8 字`；不再强迫凑满 3 条重复方向。
- **按意图配额**：单 intent 默认 200、硬下限 100，无全局请求总数上限；支持 `intent budget --extend` / `pause` / `resume`。
- **TTL 无感化**：默认本地长驻模式（约 30 天，随合法调用自动续期）；`APF_ROLE_TTL_MODE=strict` 切换严格短 TTL。
- **凭据与日志审计**：事件、审计、checkpoint、host-watch 与 Dashboard 快照不包含 token / nonce / hash / fingerprint。
- **Dashboard 性能与体验**：服务端 current target 回落；SSE 客户端断开清理；账本/图/覆盖度/技能注册表按文件状态缓存；全中文角色卡与动作标签。

## 已知边界

- 主路径零第三方依赖；Dashboard 仅监听 `127.0.0.1`，只做观测与有限调度管理。
- Prompt A/B 与 Lab E2E 为本地离线基准（无外部 LLM API）；Lab 延迟指标从命令提交完成起算，不含 CLI 进程启动时间。
- 框架只做约束与事实层：以 scope/constraints/速率/预算/证据链为硬边界；方法不设限，读/写/PoC/利用/绕过/影响面扩线按授权执行；仅用于明确授权的安全测试。
- `proto/` 与 `archive/` 是运行时兼容依赖（门禁桥、权限矩阵、浏览器回填、sidecar 兼容层），不要删除；`tests_v*`/`tests_archive/`/`eval/`/`lab/` 属于开发环境回归套件，不随仓库和 npm 包发布。

## 下一步

1. **出洞率优化**（用户后续讨论）：在现有事件驱动调度与按意图配额基础上，继续优化 Planner 候选排序、任务书方向质量与低收益止损。
2. 发布：将本次清理、文档与测试修复提交并推送到 GitHub `main`。