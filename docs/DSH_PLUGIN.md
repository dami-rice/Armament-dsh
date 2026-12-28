<p align="center">
  <img src="assets/logo.svg" width="88" height="88" alt="Armament logo">
</p>

<h1 align="center">dsh-armament · DSH 插件</h1>

<p align="center">
  <img alt="version" src="https://img.shields.io/badge/version-0.10.0-7C3AED?style=flat-square">
  <img alt="single package" src="https://img.shields.io/badge/%E5%AE%89%E8%A3%85-%E5%8D%95%E5%8C%85%E5%8D%B3%E7%94%A8-0EA5E9?style=flat-square">
  <img alt="python" src="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&amp;logo=python&amp;logoColor=white">
  <a href="../README.md"><b>← 返回 Armament 主文档</b></a>
</p>

DeepSeek Harness（DSH）专用插件：把内置的 Armament Python 框架与本地仪表盘接入 DSH，单包安装后即可在对话里创建独立项目、创建初始意图、派发 Worker，并提供会话内全中文态势视图与受控工具。

> **免责声明**：本项目（含插件与内置 Armament 框架）仅允许用于已获得明确授权的安全测试、漏洞复现、防御研究与教学靶场；严禁任何未授权扫描、探测、入侵、攻击、数据窃取或破坏行为。使用者应自行确认测试授权与行为合规，因违规或滥用造成的一切后果由使用者自行承担（违规后果自负），项目作者与贡献者不承担任何责任。

> 自 0.5.0 起，本插件所在仓库 `Armament-dsh` 直接合并了 Armament Python 框架，`package.json` 位于仓库根目录。npm 安装包里同时包含 JS 插件文件与运行所需的 Python 框架，不再需要单独 clone 第二个仓库或手写本机路径。0.6.0 起支持在面板内检查最新版本并一键更新；0.6.1 起仓库公开，公开状态下无需 Token 即可检查与更新；0.6.2 起更新通道优先走 GitHub API 并在不可用时回退 raw / codeload；0.7.0 起发现新版本后先弹出升级确认弹窗，展示更新摘要与升级说明，由用户确认后再生效；0.7.1 起更新缓存绑定当前安装版本，修复本机升级后旧缓存导致的“最新版本低于当前版本”显示问题；0.7.2 起合入纯净版清理、控制台项目删除、Planner 单写者派单、预算双轨与审计加固，并修复远端版本未提升导致检查更新始终显示已是最新的问题；0.7.3 起项目删除前会自动停止该项目仍运行的 mproxy 录制器，解决 Windows 文件占用导致的删除失败；0.7.4 起修复旧目录重定向降级、PAUSED_CHANNEL 通道恢复死锁、多项目代理隔离与工具契约问题；0.7.5 起彻底移除 `probe.py` 直连出口，所有请求统一经 mproxy 并重构通道恢复；0.7.6 起修复 DSH `mission_update` 同步 `scope.json`/`constraints.json` 的方法授权链路；0.7.7 起挂载 `skill-filesystem`/`tool-skill` 修复 Worker 技能加载，禁用 Auto review 逐调用审查阻塞，并补齐 Worker 代理路径上下文与 mproxy 自动启动；0.7.8 起托管 Worker 可省略 `target`（自动绑定本次派单目标、跨目标显式传参 403 `TARGET_SCOPE_MISMATCH`），新增 `worker_prompt.js` 与 `docs/PROMPT_MAP.md`，`armament_worker_run` 支持 `skills` 必读技能参数；0.8.0 起新增 portable 执行层 `armament_exec`，Worker 统一用便携 POSIX bash 执行脚本，自动注入 mproxy 代理/CA/三个租约头，移除原生 `tool-pwsh`/`tool-bash`，修复 loopback `NO_PROXY` 绕过，并提供 `scripts/install-portable-runtime.ps1` 与 `docs/PORTABLE.md`；0.8.1 起加入受管浏览器会话票据、mproxy 真伪校验与启动锁、提示词单一事实源与运行时版本锁定，以及更新器 commit SHA 钉死/镜像同步/本地篡改保护；0.8.2 起修复 Windows 测试基架并清理非活跃旧 mitm-addon 快照；0.8.3 起新增 mproxy 空闲 10 分钟自动停（看门狗 + 审计）、插件退出收尾与只读「流量录制」徽标；0.8.4 起更新检查在 GitHub API 限流/不可用时自动回退 Git smart HTTP `info/refs` 与 `git ls-remote` 解析 commit SHA，并细化错误原因；0.8.5 起修复 Router 桥接 finding/verify 空 intent 400、仪表盘快照/目标扫描锁竞争与写通道 5 秒超时、mproxy `tcp_hosts=` 空串导致 HTTPS 全量透传且流量不落账（改为 `^$`），并镜像 ASCII CA 路径兼容 Windows 中文用户名；0.8.6 起修复 Router 与面板放宽 scope 被 403 `SCOPE_CHANGE_NEEDS_GRANT` 拦截的审批链路（签发一次性 actionRef 并携带同一 payload 重试），插件默认请求超时真正生效为 15 秒，并支持回收本 dataDir 登记的遗留受管仪表盘进程树、在默认端口被外部占用时沿用上次受管端口，阻止插件重载后端口漂移与双实例；0.8.7 起修复保存 scope 时 https 被降级为 http、占位派单 targetPath 为空导致 `TARGET_NOT_FOUND`、mproxy 无 key/旧 key 租约全 409、`bridge_key` 未透传到 mproxy 导致浏览器票据 `BRIDGE_KEY_INVALID`，新增 campaign 时间盒提前告警与 `mode=quarantined` 重派指引；0.8.8 起把 DSH 插件面板变为唯一日常控制入口（新增 banner / 待处理事项 / Campaign 时间盒卡片与面板内确认弹窗，支持启用、续期、恢复、停止，经 `/api/armament/campaign` 走一次性 actionRef 审计链），DSH 新建项目默认带 `--no-campaign` 不自动挂 120 分钟硬时间盒，guard 改为按 `started_ts + 活跃耗时` 现场实时判定到期、`resume --extend-minutes` 保留已用耗时并只追加上限、新增 `campaign extend`，并补齐 `/api/campaign/{start,resume,stop,extend}` 控制路由、快照 `timebox/paused_reason` 透传与 `PAUSED_TIME/PAUSED_CHANNEL` 告警。0.9.0 起执行层改为直接发包 + 全局代理池，彻底移除 mproxy/流量录制链路，并新增 AI 主动继续确认与控制面板减法；0.9.1 修复 Worker spawn 常量重赋值崩溃；0.9.2 修复代理池测试结果 Toast 误报；0.9.3 将租约签名密钥持久化到 `<dataDir>/control/lease-key`；0.9.4 新增本地评分手册管理与基于 DSH 已配置模型的 AI 评级（仅作参考、不覆盖正式严重度），手册数据只保存在本机数据目录；0.9.5 将插件面板由全量平铺改为「概览 / 发现 / 任务 / 配置」四个吸顶功能标签页，点击标签仅显示对应内容，弹窗与继续确认不受影响。0.9.6 修复 AI 评级在真实 DSH 环境下误选首个 provider 导致 `not found` 的问题（改用 `agentDefaultModel.currentSelection()` 的 DSH 当前默认模型），并在评分手册导入文本框预填示例模板、移除 ARTEX 说明。0.9.7 将 AI 评级结果改为覆盖 finding 正式定级（同步写入 severity/severity_final 并锁定，避免自动规则回写；none 映射为 info）。0.10.0 修复项目创建后列表校验命中 `/api/targets` 5 秒 TTL 旧缓存导致 `PROJECT_CREATE_FAILED`：`fresh=1` 现在真正跳过仪表盘缓存并重扫工作区，且不复用旧 in-flight 请求。

## 0.9.4：评分手册与 DSH AI 评级（2026-12-28）

- **评分手册仅本地**：`rubric_store.js` 将手册存于 `<dataDir>/rubrics.json`，不随 git/npm 分发；EDUSRC 默认只在本机预置。面板「评分手册」卡片支持查看/新建/编辑/复制/删除/导入导出/设默认。路由 `GET/POST /api/armament/rubrics`（`create/update/delete/duplicate/set_default/import/export`，导入 1 MB 上限）。
- **AI 评级**：漏洞详情新增「AI 评级」按钮，经 `POST /api/armament/grade` 用 DSH 已配置模型（默认模型优先，`agentDefaultModel.currentSelection()`；若宿主提供 `auxiliaryModel.resolve` 则兼容辅助模型，否则回退 DSH 模型目录）做一次性隔离识别；无需也不支持插件独立 LLM 配置。只向模型提供当前手册与 finding 事实/目标白名单内证据片段，要求严格 JSON 输出。
- **严格校验与覆盖定级**：服务端校验未知/重复 code、分数区间、单选模式最多一条（EDUSRC 不累加）、总分与 severity 一致性；结果写入 `findings.rubric_grade_json`（schema v6，自动补列）并把 AI 定级写入正式 `severity`/`severity_final`、置 `severity_locked=1`（`none` 映射为 `info`），旧定级记入 `severity_audit_json.lock_history`；快照经 `dal.py`/`v2.py`/`service.js` 透传 `rubric_grade`。
- **测试**：新增 `tests/unit/rubric_ai_grade.test.mjs`，覆盖手册 CRUD/导入覆盖/非法校验、单选与多选严格校验、DSH 辅助模型调用与无模型时 `DSH_LLM_UNAVAILABLE`。

## 0.9.3：租约签名密钥跨重启持久化（2026-12-28）

- 将租约签名密钥落盘到 `<dataDir>/control/lease-key`（权限 0600），避免 DSH 重启后旧 intent 的 `lease_sig` 无法校验、永远卡在 dispatching。
- `bridgeKey` 和 `uiToken` 仍按进程随机生成，不落盘复用；`control_plane_auth_node.test.mjs` 新增跨重启密钥复用测试。

## 0.9.2：修复代理池测试结果误报失败（2026-12-28）

- 修复 `client.js` 代理测试读取 `resp.proxy.ok/error` 导致列表「测试可用」但弹出「代理测试失败：连接失败」的问题，改为读取 `last_check_ok` / `last_check_error`。

## 0.9.1：修复 Worker spawn 阶段常量重赋值崩溃（2026-12-28）

- 修复 `tools.js::armament_worker_run` 中 `targetName` 被 `const` 声明却在 assign 返回 canonical target 后重赋值导致的 `TypeError: Assignment to constant variable`（意图已被占用但未 spawn Worker）。改为 `let`，新增 `tests/unit/worker_run_spawn.test.mjs` 回归。

## 0.9.0：减法重构——移除 mproxy/流量录制，新增全局代理池与人工继续确认（2026-12-28）

- **移除 mproxy 与流量录制链路**：删除 `capture/`、`capture.py`、`outbound_policy.js`、`worker_guidance.js`、`skills/_shared/http_lease.py` 以及自动启动/租约/CA/网络层硬拦截；`armament_exec` 改为直接在便携 bash 中发包，按代理池解析结果注入 `HTTP_PROXY/HTTPS_PROXY/ALL_PROXY`，直连时设置 `NO_PROXY=*` 并清空宿主代理变量。代理凭据在输出与日志中脱敏。
- **全局代理池**：新增 `proxy_pool.js`，持久化 `<dataDir>/proxy-pool.json`（`default_id` 为代理 id 或 `direct`），支持 http/https/socks5/socks5h/socks4，默认走代理出口，也允许 Worker 在 `armament_exec` 显式传 `proxy="direct"` 直连；插件面板新增代理池卡片（添加/编辑/删除/测试/设为默认/默认直连），接口 `POST /api/armament/proxy-pool`。
- **AI 主动继续确认**：新增 `armament_ask_continue` 工具与面板弹窗（`pending_continue`、`POST /api/armament/continue`），AI 认真尝试后认为可能无法突破时询问用户「继续执行 / 换方向 / 停止」，可附原因、已完成进度和目标，超时或插件退出默认按停止处理。
- **控制面减法**：面板移除配额/预算、覆盖率/盲区、流量录制徽标与 Planner 提醒；保留 blockers 面板（过滤 Planner 项）；`armament_note_usage` 及相关出站钩子移除；`Scope Grant`/`actionRef` 简化为人工确认 + scope 记录 + 审计（`confirm:true`）；scope 放宽无确认返回 403 `SCOPE_CHANGE_NEEDS_CONFIRM`。
- **Planner 自动派单**：后端自动派单保留并默认开启；只有用户明确要求关闭时持久写 `disabled_by_user: true`，不会自动重开；面板不再显示自动派单提醒。
- **测试**：新增 `proxy_pool.test.mjs`、`portable_direct.integration.mjs`，重写 portable 执行/运行时/提示词测试，移除 mproxy/租约/guard 旧测试；Node 单元测试、剩余 Python 单测与直发 integration 通过。

## 0.8.8：插件面板唯一控制入口与 campaign 时间盒可选化（2026-12-25）

- **插件面板控制闭环**：顶部横幅（banner）与「待处理事项」直接展示阻断原因和建议动作；新增「Campaign 时间盒」卡片，展示状态、上限/已用/剩余分钟、告警与暂停原因，按钮覆盖「启用 120 分钟时间盒」「续期 60 分钟」「续期 60 分钟并恢复」「恢复运行」「停止 campaign」。所有写操作先弹面板内确认，再调 `POST /api/armament/campaign`（`action` 为 `campaign_start/resume/stop/extend`），经 `prepareAction + executeActionRef` 一次性 actionRef 审计（`actor=panel`）。
- **新建项目默认无硬时间盒**：`service.js::createProject` 的 bootstrap 默认追加 `--no-campaign`；需要时间盒时由面板显式启用。DSH 宿主无常驻 ticker 时，不再出现到点后 403 `CAMPAIGN_PAUSED_TIME` 静默拦全部请求的问题。
- **guard 现场判定到期**：`campaign.py::guard` 按 `started_ts` 与活跃耗时实时计算，超限直接返回 `403 CAMPAIGN_PAUSED_TIME`（无需等 tick 写盘）；`status()` 在 live 到期时 `effective_status=PAUSED_TIME`（优先于 `STALE`），并输出 `timebox.enabled/max_minutes/elapsed_minutes/remaining_minutes/expired/warning_code/warning_message`。
- **续期与 extend**：`resume --extend-minutes N` 保留 `started_ts` 与已用耗时、只将 `max_minutes +N`；不带 `--extend-minutes` 时重置新一轮（含 STOPPED 后恢复但已超时的情况）。新增 `campaign.py extend --minutes N`（`campaign.extend`）用于运行中追加时间盒上限或给 `max_minutes=0` 的 campaign 启用时间盒；`PAUSED_TIME` 状态下提示改用 `campaign resume --extend-minutes`；Worker/Planner/Verifier 无权限。
- **控制面与展示补齐**：`dashboard/server.py` 新增 `/api/campaign/{start,resume,stop,extend}`（接入 `POST_ROUTES` 鉴权与缓存失效，UI 角色强制 `by=user`，bridge 角色可由 campaign 权限校验）；`dal.py::camp_view` 与 `v2.py` 增加 `campaign_present/paused_reason/timebox` 及 `PAUSED_TIME/PAUSED_CHANNEL` blocker/banner/临期告警；`service.js`/`tools.js` 增加 `campaign_start/campaign_resume/campaign_stop/campaign_extend` 白名单、参数校验与中文摘要；`client.js` 归一化透传并渲染卡片/横幅/待办/确认弹窗；`app.js` 的 blocker/banner 动作同步支持。
- **测试**：`tests/unit/bugfix_088.test.mjs`（4 项）与 `tests/unit/test_campaign_live_timebox.py`（8 项，含真实仪表盘 `/api/campaign/*` 与 v2 快照回归）。
- **生效提示**：运行中的旧插件/旧仪表盘/旧 mproxy 需重载或重启后加载本版本；已有项目的 `campaign.json` 不会自动迁移。

## 0.8.7：现场五层故障修复、时间盒提前告警与 mproxy 租约自愈（2026-12-25）

- **Scope 协议保留/切换**：`/api/mission/update` 改为基于当前 canonical endpoints 增量更新，不再把 v4 scope 交给 legacy 迁移（v4 无顶层 scheme，会静默降级成 http）。只改方法或端口时保留 https；无 scheme 的 host:port 沿用同 host:port 既有端点，新端点按端口推断（443→https、80→http）；显式 `http://`/`https://` 可切换协议，仍走 Grant/actionRef 审批。`actions.py::update_mission` 用 canonical 兼容视图生成合同 hosts/allow_methods；`app.js::normalizeScopeHost` 保留显式 URL scheme；`service.js` 的 `mission_update.hosts` 参数归一同步保留显式 scheme。
- **Worker 占位派单 targetPath**：`dshAssign` 返回 `target_path`，`armament_worker_run` 用于占位 run/targetRuntime/最终 run；`dshExec` 在 targetPath 为空或不存在时按 `run.target` 重新解析回填，失败报错带 target 名、记录路径与重解析结果。
- **mproxy 租约密钥自愈**：`/__ping` 返回 `lease_ready` 与 `lease_key_fp`（SHA-256 前 16 位）；`service.js::_verifyMproxyTarget` 校验是否匹配本实例 `leaseKey`，不匹配时 `capture.py stop` 后 `ensure` 重建，重建仍不匹配返回 `MPROXY_LEASE_KEY_MISMATCH`。`_ensureCaptureViaTool` 的 stdin JSON 同时传 `lease_key` 与 `bridge_key`，`capture.py --stdio-keys` 透传到 `autostart.ensure`/`recorder.start`，修复浏览器 `/__ticket` `BRIDGE_KEY_INVALID`。
- **Campaign 时间盒提前告警**：剩余时间 ≤ 阈值（默认时间盒 15%，限制 60–600 秒；120 分钟即 600 秒；`APF_CAMPAIGN_TIMEBOX_WARN_SEC` 可覆盖）时写一次 `TIMEBOX_WARNING` action 与 tick/status payload 的 `timebox_warning`，`resume` 重置；到期 `CAMPAIGN_PAUSED_TIME` 硬闸不变。
- **隔离重派指引**：`close_assignment` 缺 `assignment_id` 报错提示改用 `mode=requeue`。
- **测试**：`tests/unit/bugfix_087.test.mjs`（6 项）、`tests/unit/test_campaign_timebox_warning.py`（3 项）、`tests/unit/test_grants_actionref.py::test_08`。

## 0.8.6：Scope Grant 放宽链路、15 秒超时生效与受管仪表盘端口回收（2026-12-25）

- **Router `mission_update` 放宽 scope**：`service.js::executeActionRef` 在用户 DSH 确认后，经 `/api/internal/actionref`（bridge key）铸一次性 actionRef，并与 `/api/mission/update` 使用同一 `scope_relax` payload 与 `confirm: true`，不再直接 403。
- **面板保存任务合同放宽 scope**：`app.js` 区分鉴权 403 与业务 403 `SCOPE_CHANGE_NEEDS_GRANT`（后者不再误弹 token 输入框）；遇放宽时先调用 `/api/grant/approve`（同源 UI + confirm）签发 Scope Grant，`server.py` 对 `kind=scope_relax` 额外返回 60 秒一次性 actionRef，再用同一 payload 重试 `/mission/update` 并消费；其它 kind 的 Grant 审批不返还 actionRef，原有无 actionRef 仍 403 的门槛保持不变。
- **请求超时 15 秒真正生效**：`index.js` 不再用 `config.requestTimeoutMs ?? 5000` 覆盖 `service.js` 的 15000ms 默认值。
- **受管仪表盘遗留实例回收**：`dashboard_host.js` 在 `<dataDir>/control/dashboard-instance.json` 登记本实例（instance_tag/launcher_pid/server_pid/port/workspace）；启动时校验 workspace 与命令行 `dashboard.server --instance-tag <tag>` 后按进程树回收（Windows `taskkill /T /F`）上一受管实例，优先使用配置端口；若默认端口被外部服务（如旧独立实例）占用则绝不触碰外部进程，并优先沿用上次登记的受管端口，避免每次重载都漂移随机端口与累积双实例；非本插件登记的旧服务仍绝不触碰。`server.py` argparse 增加 `--instance-tag`（仅用于进程识别，不参与鉴权），`dispose()` 同时清理 launcher 与 venv 实际解释器子进程并移除登记。
- **测试**：新增 `tests/unit/router_mission_scope_ui.test.mjs`（插件超时透传、Router actionRef 链路、遗留受管实例同端口回收）与 `test_grants_actionref.py::test_07_ui_scope_grant_approve_returns_one_time_actionref_and_updates_scope`；另补齐既有认证、授权、版本与运行测试。

## 0.8.5：Router 桥接回写、仪表盘锁竞争与 mproxy HTTPS 记账修复（2026-12-25）

- **Router 桥接回写 400**：`armament_finding_record` / `armament_finding_verify` 回写显式 `routerWrite: true`，`service.js::dshRecord` 仅在该开关下允许空 `intent_id`；`/api/dsh/record` 仅接受显式布尔 `router_write: true` 且限定 finding / Verifier 复核证据 / 带归因意图，Worker 无 intent 仍在本地 400 `INTENT_REQUIRED`，保留 owner 锁。
- **仪表盘锁竞争与写通道超时**：`_BUILD_LOCK` 仅保护项目目录变更；快照按 target 加锁并用代数失效避免陈旧回填，构建中写操作不排队；`/api/targets` 5 秒 TTL 单飞缓存；`service.js` 默认请求超时 15 秒。
- **mproxy HTTPS 记账**：`recorder.py` 将 `--set tcp_hosts=` 改为 `--set tcp_hosts=^$` 并过滤 extra_args 覆盖，HTTPS 恢复被 HTTP addon 拦截并写入 `flows.jsonl` / `probe-ledger.jsonl`（`usage_kind=actual`），意图预算恢复累计；新增真实 mitmdump + 自签 TLS 上游 E2E。
- **Windows 中文路径 CA**：`recorder.py` 生成 ASCII CA 镜像 `ca_cert_compat`，`proxy_hooks` / `http_lease.py` / `service.js` 执行 CA 优先使用，浏览器 SPKI 保持原路径。
- **生效提示**：运行中的旧 mproxy 与旧 DSH 插件进程需重启/重载后才生效。

## 0.8.4：更新检查 commit SHA 解析回退与错误明细（2026-12-25）

- **修复 `UPDATE_COMMIT_UNRESOLVED`**：GitHub API 未认证限流（HTTP 403 `x-ratelimit-remaining: 0`）或不可用时，`updater.js::_resolveCommitSha` 依次回退到 Git smart HTTP `info/refs?service=git-upload-pack`（纯 fetch，不占 API 限额、不依赖本机 git）与本机 `git ls-remote`（PATH 或 `gitPath` 可用时）。只接受目标引用的精确匹配，结果仍钉死 40 位 commit SHA，不放宽为浮动分支下载。
- **错误明细**：全部通道失败时把 API 限流、info/refs、git ls-remote 各自原因拼入 `UPDATE_COMMIT_UNRESOLVED` 报错并写 warn 日志。
- **测试**：新增 `tests/unit/updater_ref_fallback.test.mjs`（4 项）。

## 0.8.3：mproxy 空闲自动停、退出收尾与只读录制状态（2026-12-25）

- **空闲看门狗**：`capture/idle_stop.py` + `dashboard/server.py` 后台线程每 60 秒检查（`APF_MPROXY_IDLE_CHECK_SEC`），运行中 mproxy 连续 `APF_MPROXY_IDLE_STOP_SEC`（默认 600，`0/off` 关闭）无活动则正常停止并写 `inventory/proxy-logs/idle-stop.jsonl`；活动信号含 `activity.json`（在途执行/浏览器会话/最近执行）、`flows.jsonl`/`url_index.jsonl`/`failed_index.jsonl` mtime 与 `recorder.json` 启动时间。
- **活动标记与退出收尾**：`service.js` 维护 `activity.json`（`armament_exec` 在途计数、受管浏览器会话数），`dispose()` 遍历目标清单与 workspace 兜底停止运行中的录制器；仪表盘 `main()` 的 `finally` 尽力收尾。
- **只读状态**：`dal.py` 快照新增 `idle_timeout_sec` / `last_activity_at` / `busy` / `busy_reason`；`client.js` 顶部只读徽标「流量录制 开/关 · :端口」，不新增写入口。
- **测试**：新增 `test_mproxy_idle_stop.py`（15 项）与 `mproxy_idle_activity.test.mjs`（3 项）。

## 0.8.2：Windows 测试基架修复与非活跃旧快照清理（2026-12-25）

- **测试基架**：`runNpm` 按大小写无关合并 `PATH`/`Path`，修复 Windows 双键导致内层 npm 取不到 `pwsh`/`powershell`；测试探针增加 `agent: false` / `Connection: close` 修复 keep-alive 半关闭连接 `ECONNRESET`。
- **旧快照清理**：`capture/recorder.py::cleanup_inactive_addon_snapshots()` 在启动时尽力清理不被当前 `recorder.json` 引用的超龄 `mitm-addon-snapshot/` 目录（默认保留 1 小时，失败不影响启动）；新增 `test_recorder_snapshot_cleanup.py`（12 项）。

## 0.8.1：浏览器票据、mproxy 真伪与卫生、提示词单源与运行时锁定（2026-12-24）

- **受管浏览器票据**：`createBrowserSession` 签发绑定 `(intent_id, attempt_id, fencing_token)` 的限时票据（`X-APF-Session-Ticket`），限定 `127.0.0.1` 代理（SPKI 固定）；mproxy 本地验证票据并覆盖权威租约头，关闭会话或租约后票据即刻失效，票据请求不写流量账本。
- **mproxy 真伪与卫生**：`recorder.status` 校验 `__ping`/`__selfcheck` magic 与 `target_hash`；`recorder.start` 支持 `bridge_key` 经 stdin 传递；跨进程启动锁与 JSON/env 原子写；敏感头脱敏补全 `x-apf-session-ticket` / `x-apf-bridge-key` / `x-apf-fencing`。
- **提示词单源**：`prompts/source/` 唯一真源 + `scripts/build_prompts.py`（`--check` 哈希防篡改）+ `scripts/sync_armament_skill.ps1`；统一默认只读 GET/HEAD/OPTIONS 与 Scope Grant 口径。
- **更新器与运行时加固**：commit SHA 钉死下载与 `applied_commit_sha` 记录、精确镜像同步、原子备份/回滚、本地篡改检测拒绝（`UPDATE_LOCAL_MODIFIED`）、同版本新提交提示；`requirements-lock.txt` 锁定 PyYAML/mitmproxy；版本单源对齐；`armament_exec` 子进程私有 `TMPDIR` 与 JSON 写跨进程文件锁。
- **测试**：`updater_mirror.test.mjs` 等 B3 回归套件。

- **统一执行入口**：新增 `armament_exec(script, cwd?, timeout_ms?, target?)`，底层用便携 Git Bash/MSYS bash 执行 POSIX 脚本；`service.js::dshExec` 自动绑定当前 Worker 派单目标、拒绝 `--noproxy`/清空代理等绕过、必要时 `capture.py ensure --no-system-hooks` 拉起项目 mproxy，并自动注入代理、CA 与 `X-APF-Intent`/`X-APF-Attempt`/`X-APF-Fencing`（curl 临时 curlrc，Python requests 临时 sitecustomize）。Worker 不再需要手工 `source proxy-env` 或写 `-H`。
- **Worker preset 收口**：`cordis.patch.yml` 移除 Worker 的 `tool-pwsh`/`tool-bash`，`worker_prompt.js` 与工具说明统一要求先 `armament_exec` 本地自检 → `armament_preflight` → `armament_attach` → `armament_exec` 执行所有命令 → `armament_finish`。
- **便携运行时**：新增 `portable_runtime.js`、`portable_exec.js` 与 `scripts/install-portable-runtime.ps1`；安装到 `%USERPROFILE%\.dsh\armament\runtime\win32-x64`（默认 junction，无需管理员权限，不改系统 PATH/PAC/证书），自动探测 Git for Windows 与带 mitmdump 的 venv；运行时缺失返回 `PORTABLE_RUNTIME_INCOMPLETE` 并提示安装脚本。
- **安全与稳定性**：`capture/proxy_hooks.py` 不再豁免 `localhost/127.0.0.1/::1`，curlrc/环境强制 `NO_PROXY=""`；fencing token 仅保存在进程内存、不落 `dsh-workers.json`；mproxy 转发上游前剥离 `X-APF-Fencing`；`portable_exec.js` 用 GNU `timeout -k 2` + Node `taskkill` 兜底杀进程树；日志落盘前脱敏令牌。
- **验证与文档**：`docs/PORTABLE.md` 说明安装、脚本示例、409/400 排障与安全边界；开发期真实 Git Bash + venv + mproxy 端到端验证通过（curl/Python requests 均经 mproxy、预算按 actual 记账、未 attach 409、绕过 400、无令牌泄漏）。

## 0.7.8：托管 Worker 目标作用域、提示词单一事实源与回归测试（2026-12-23）

- **目标作用域兜底**：`service.js::resolveCallerTarget()` 对托管 Worker 自动使用派单记录的 `targetPath`；`armament_status` / `armament_intent_brief` / `armament_attach` / `armament_heartbeat` / `armament_record` / `armament_finish` 可省略 `target`，显式传入其他目标返回 403 `TARGET_SCOPE_MISMATCH`；Router 会话绑定逻辑不变。
- **提示词与技能合同**：新增 `worker_prompt.js` 生成动态任务 prompt；`armament_worker_run` 新增 `skills` 参数（逗号/换行分隔），Router/Worker persona 同步要求先调用 `skill` 工具加载必读技能；`docs/PROMPT_MAP.md` 记录各层提示词唯一维护位置，`prompts/*.md` 标注 `[LEGACY]`。
- **回归测试（开发期）**：开发期使用 Node 内置测试与 Python unittest 覆盖目标作用域、提示词/技能解析、Worker/Router 工具隔离与 agent 透传，以及 attach/record/finish 的 owner 闸门；按纯净版约定，`tests/` 不随仓库发布，`package.json` 不保留测试脚本，发布包通过 `package.json` 的 `files` 白名单排除 `tests/`。
- **平台支持**：Windows 为当前正式支持路径（PowerShell + `pwsh`）；POSIX（bash + `proxy.env`）分支已在代码与提示词中提供，但尚未作为正式验收平台。

## 0.7.7：修复 Worker 技能加载、Auto review 阻塞与运行时上下文（2026-12-23）

- **技能目录与工具**：Armament Router/Worker preset 均挂载 `@deepseek-ai/dsh-skill-filesystem` 与 `@deepseek-ai/dsh-tool-skill`；技能库位于 `%USERPROFILE%\.dsh\skills` 真实目录（只保留 8 个：`pengstrike`、`claude-bughunter`、`edusrc`、`edusrc-report`、`edusrc-auto-submit`、`payloader-web-attack-manual`、`butian-report`、`butian-auto-submit`；无软链接），Worker 通过 `skill` 工具加载，不再磁盘搜索 SKILL.md。
- **Auto review 禁用**：桌面 profile 增加 `auto-review` 禁用行（保留 bundle 可恢复）；`workerPermissionCheck` 拒绝 `preset=auto` 并返回 `denied_auto_review`，旧 Auto 会话自动迁移到完全权限。
- **任务合同与路径**：`mission_update` 归一 `scope`/hosts/URL/裸域名，支持 `methods` 与 `allowed_writes:true`；Worker 派发上下文补齐目标目录、`proxy-env.ps1`、`proxy.env`、`curlrc`、`capture.py` 精确路径；bootstrap 后二次触发 mproxy 自动启动。
- **复核指引**：`armament_finding_verify` 明确使用 `repro_summary` 生成 Verifier 独立证据，避免复用 Worker 证据路径。

## 0.7.6：修复 mission_update 方法授权未同步（2026-12-22）

- **DSH 工具参数归一**：`armament_action(mission_update)` 不再把 `scope` 当自由字符串列表；支持 `scope: {hosts, allow_methods}` 与顶层 `hosts`/`allow_methods`，`goals` 支持字符串/对象数组，合法方法大小写归一并拒绝未知方法。
- **控制台侧兜底**：`dashboard/actions.py::update_mission` 拒绝无可更新字段的空操作，支持 `scope` 结构与字符串 goals，保留未提交的 forbidden，并在修改 `scope.allowed_methods` 时同步 `constraints.json` 中 mission 来源的 method 规则，避免 `method:read_only` 继续拦截 POST。
- **工具说明同步**：`tools.js` 明确 `allow_methods` 为完整替换列表。

## 0.7.5：彻底移除直连 probe.py，统一经 mproxy 出站（2026-12-22）

- **移除直连出口**：删除 `probe.py` 与 legacy adapter，新增 `runtime_http.py` 并迁移内部调用方；frontier/planner/strategist/body env 与技能 `probe_gate.py` 全部改为项目 mproxy 通道。
- **通道恢复**：删除 `--channel-check` / `X-APF-Channel-Check` 豁免；`campaign resume` 清理暂停快照并给宽限窗口，由真实 mproxy 流量重建健康度，所有请求重新过 fencing/campaign/policy/限速/配额。

## 0.7.4：修复通道恢复、代理隔离与工具契约问题（2026-12-22）

- **通道恢复**：`probe.py send --channel-check` 跳过角色收据闸门与 intent/配额/watchdog/去重/限速并按只读 GET/HEAD 发送（暂停时 Worker 收据可能已过期，避免 `ROLE_NOT_READY` 恢复死锁）；`capture/guard.py` 在 fencing 前识别 `X-APF-Channel-Check` 仅放行 campaign 的 paused-channel 探针；`campaign.py`/`dal.py`/`v2.py` 展示 `INVALID_STATE` 与真实 channel-check 恢复命令。
- **代理隔离**：项目级 `~/.apf/active-proxies/<key>.json` 注册与项目内 `curlrc` 取代全局 `~/_curlrc`，避免多项目代理串线；Python/Node/Dashboard 均按目标识别代理与 recorder。
- **部署与工具契约**：拒绝旧目录降级重定向；`mission_update` 兼容数组/字符串；操作凭据延长至 10 分钟并区分无效/已用/过期；`blocked` 意图支持显式 requeue；finding 复核引导使用 `repro_summary` 生成独立 Verifier 证据。

## 0.7.3：修复项目删除被 mproxy 文件锁阻塞（2026-12-22）

- **删除前停止 mproxy**：插件 `deleteTarget` 在调用 `/api/project/trash` 前执行 `capture.py --target <path> stop`，释放目标项目 `inventory/proxy-logs/mitm.log` 的 Windows 文件锁。
- **Dashboard 兜底与错误提示**：dashboard 软删除接口同样先停止目标 recorder，并在移动失败时重试；仍被占用时返回 409 `PROJECT_IN_USE` 和中文占用说明，不再返回原始 HTTP 500 `WinError 32`。
- **Recorder 停止保护**：`capture/recorder.py` 仅终止状态为 running 且 PID 存活的录制器，避免 PID 复用误杀。

## 0.7.2：纯净版与今日功能合入（2026-12-22）

- **版本发布**：`package.json` / `PLUGIN_VERSION` 提升为 `0.7.2`，使面板检查更新能够识别 `main` 上的新版本并进入升级确认流程。
- **纯净版清理**：移除测试、评测靶场、开发门禁与验收文件；`proto/` 与 `archive/legacy/sidecar` 运行兼容层继续随仓库与更新包发布。
- **功能合入**：控制台项目下拉红色 `×` 确认删除、Planner 单写者派单与显式重派、mproxy 实际流量扣配额与 DSH 估算 `used_reported` 分离、代码审计 P0/P1/P2 修复。
- **更新器修补**：覆盖安装不再跳过 `archive`，并校验 `proto/bridge.py` 与 `archive/legacy/sidecar/__init__.py` 存在，避免在线升级丢失兼容层。

### 0.7.2 明细：纯净版清理（2026-12-22）

- **移除测试与评测文件**：删除 `tests/`、`proto/test_*.py`、`archive/legacy/eval/`、`run_suite.py`、`selftest.py`、`scripts/selftest_gate.py`、`prompt_lint.py`、`ACCEPTANCE.json`、`ACCEPTANCE.md`；仓库只保留运行所需模块、用户文档与兼容层。
- **保留运行时兼容**：`proto/` 运行模块与 `archive/legacy/sidecar` 继续随包发布，保证权限矩阵、浏览器回填、门禁桥与 `sidecar` 子命令可用。
- **打包与忽略规则**：`package.json` 移除 `test` 脚本；`.gitignore` 新增 `tests/`、`tests_archive/`、`tests_v*/`、`eval/`、`archive/legacy/eval/`，避免本地测试/评测文件再次混入。
- **文档同步**：README、使用说明、SKILL、START_HERE、排错文档与预算文档移除已删除测试入口的引用。

### 0.7.2 明细：发布完整性修复（2026-12-21）

- **补齐运行时兼容目录**：从完整框架仓库 v8.4.6 恢复 `proto/` 与 `archive/`（含 `archive/legacy/sidecar`、`archive/legacy/eval`），修复 `permission.py`、`browser/runner.py`、`browser/bib_bridge.py`、`sidecar/__init__.py` 的导入与 `body.py sidecar` 子命令；`package.json files` 增加 `proto`、`archive` 随包发布（测试目录仍不进仓/不进包）。
- **门禁 fail-closed**：`body_api.py` 的 can-close 读取 `proto.bridge` 失败时不再静默返回空 `gate_blockers`，而是生成 `PROTO_BRIDGE_UNAVAILABLE` 硬阻塞并写入 `hard_reasons`。
- **测试入口降级**：`selftest.py` 对未随仓发布的 `tests_v*` 明确 skip（核心自测继续跑）；`run_suite.py` 对缺失测试包给出清晰错误（不再裸 traceback）。
- **测试残留清理**：移除 `fingerprint.py` 的 `__main__` 内嵌自测，迁入 `tests/test_fingerprint.py`。
- **文案同步**：`README.md` / `STATE.md` 更新“仓库不带 tests 目录、运行时带 proto/archive”的说明。
- **未提交说明**：本轮只改源码与文档，未提交 Git、未重新打包安装。

### 0.7.2 明细：DSH 预算记账口径拆分（2026-12-21）

- **唯一扣配额来源**：`probe-ledger.jsonl` 行新增 `usage_kind`（`actual` / `reported`）；mproxy 旁路写入 `usage_kind=actual`，只有 actual 流量扣减 intent 配额（`used_actual` / `used` / `remaining`）；通用 adapter 也属 actual。
- **DSH 估算只对照**：`body_api.record_dsh_usage` / `/api/dsh/usage` / 插件 `tools/result` 估算统一写 `usage_kind=reported`，汇总到 `used_reported`，不扣配额、不影响 `remaining`；旧账本 `source=dsh` 行按 reported 兼容识别。
- **对账告警**：仅有估算无 mproxy 实际流量（`actual_capture_missing`）、或估算高于实际时，生成 `reconcile_warning`，在快照预算、Worker 预算卡、Worker/Planner 简报中提示；正常“实际 > 估算”不误报。
- **提示词同步**：`tools.js` 与 `prompts/worker.md` 明确“mproxy 实际流量是唯一扣配额来源；`armament_note_usage` 只补 `used_reported` 对照，不替代旁路”；仪表盘与简报改为“实际/估算对照”双栏展示。
- **未提交说明**：本轮只改源码并补回归测试，未提交 Git，也未打包安装到 DSH profile。

### 0.7.2 明细：DSH 默认漏洞标准与用户自定义标准（2026-12-21）

- **DSH 默认漏洞标准**：新增 `reporting/standards/dsh.json`（`vuln-standard/v1`，`Armament DSH 通用漏洞标准 v1.0`）与 `reporting/standard.py`；默认判定链路（`reporting/base.py`、`state.py`、`dashboard/dal.py`、`body_api.py`、`audit.py`）从 `reporting/edusrc.py` 切到 `reporting/standard.py`，EDUSRC 保留为显式可选 profile。默认要求 `entry` / `controllability` / `sink` 三段证据、证据文件真实存在、等级 ≥ low 才 `reportable`；`confirmed` 仍需独立 Verifier 复核。
- **用户自定义标准**：支持目标级 `<target>/vuln-standard.json`（覆盖层，未写字段继承 DSH 默认，写入前展开为完整标准并保存；非法文件回退内置并在 `error` 说明）。每次 set/reset 写 `<target>/ops/standard-audit.jsonl`，并按新标准重算 finding。
- **工具与接口**：新增 Router 工具 `armament_standard`（show/validate/set/reset，支持 `standard` JSON 或 `standard_file` 路径）；`armament_record` / `armament_finding_record` 新增 `segments` 参数并随 finding 持久化到 gate 判定；后端新增 `/api/dsh/standard`、`actions.dsh_standard`、`service.dshStandard`，快照新增 `vuln_standard` 摘要；Router/Worker 预设提示词与派发提示词补充三段证据与标准说明。
- **文档**：新增 [VULN_STANDARD.md](../VULN_STANDARD.md)、`docs/vuln-standard.schema.json`、`docs/examples/vuln-standard-custom.example.json`。
- **未提交说明**：本轮仅改源码，尚未提交 Git 或重新打包；本地 DSH profile 与 8799 仪表盘进程未改动。

## 0.7.1：修复更新缓存跨版本残留（2026-12-21）

- **反向版本显示修复**：更新状态不再把低于当前安装版本的旧缓存作为“最新版本”返回，避免出现“当前 v0.7.0 → 最新 v0.6.2”；此时 `latest_version` 归一化为当前版本、`update_available=false`，界面按已是最新处理。
- **缓存绑定当前版本**：`plugin-update.json` 新增 `checked_current_version`（检查时的本机插件版本）。读取缓存时若与当前 `package.json` 版本不一致（或旧格式缓存缺少该字段），`stale=true`，面板会自动重新检查；强制检查仍正常拉取远端版本。
- **写入时机**：检查成功写入当前版本；在线更新成功后写入新安装版本；安装发现远端不高于当前版本时同样更新检查记录。
- **回归测试**：新增旧缓存跨版本/旧格式自动过期与重新检查、_buildStatus 低版本归一化、更新后缓存版本记录断言；版本号对齐 `package.json` / `PLUGIN_VERSION` = `0.7.1`。

## 0.7.0：更新确认弹窗与升级摘要（2026-12-21）

- **升级确认弹窗**：点击「检查更新」发现新版本后不再直接覆盖安装，而是弹出更新弹窗，展示 `当前版本 → 最新版本`、发布日期、本次更新摘要与升级说明，由用户选择「暂不升级」或「立即升级」。
- **更新摘要**：`updater.js` 检查更新时额外读取仓库 `CHANGELOG.md`，通过 `extractChangelogSection` 提取目标版本章节（标题/日期/要点，最多 8 条），随 `GET /api/armament/update` 返回 `release_title / release_date / release_notes / release_url / upgrade_summary`；读取失败静默降级，不影响版本检查。摘要缓存写入 `~/.dsh/armament/plugin-update.json`，不含 Token。
- **升级进度与结果**：升级过程中弹窗显示进度条、百分比与当前阶段提示，更新中不可关闭；完成提示重启 DSH；失败展示中文错误并可重试；已是最新、检查失败同样有明确弹窗反馈。自动检查保持静默，仅以「查看更新」按钮提示。
- **回归测试**：新增 CHANGELOG 章节解析、更新摘要字段与持久化、客户端弹窗静态断言；版本号对齐 `package.json` / `PLUGIN_VERSION` 均为 `0.7.0`。

## 0.6.2：公开更新通道容错与文档版本（2026-12-21）

- **API 优先 + 双通道回退**：版本检查优先请求 `api.github.com/.../contents/package.json`（公开仓库匿名可访问，私有 fork 自动携带 Token），仅在 API 失败或限流时回退 `raw.githubusercontent.com`；更新包下载优先 `api.github.com/.../tarball/<ref>`，失败时回退 `codeload.github.com`，提高公开仓库在 raw/codeload 偶发超时网络下的可用性。
- **其余同 0.6.1**：公开仓库、免责声明、DSH 专用 README、在线更新跳过 `tests/` 等开发文件。
- 版本号对齐：`package.json` / `PLUGIN_VERSION` 均为 `0.6.2`。

## 0.6.1：公开仓库、免责声明与 DSH 专用介绍（2026-12-21）

- **公开仓库**：`dami-rice/Armament-dsh` 设为公开仓库；面板检查与一键更新在公开状态下无需 Token（私有 fork 仍支持 `githubToken` 或本机 Git 凭据）。
- **免责声明**：README、插件文档、包描述与 GitHub 仓库介绍统一加入“仅限已获明确授权的安全测试，禁止未授权非法测试，违规后果自负”的声明。
- **DSH 专用 README**：重写仓库首页介绍，围绕 DSH 会话隔离、Router/Worker 预设、工具链、Worker 回写、原生审批、宿主自动派单、单包仪表盘与面板一键更新展开，不再直接复用纯 Armament 框架的通用宿主介绍。
- **在线更新净化**：从 GitHub 源码 tarball 覆盖安装时跳过 `tests/`、`__pycache__/`、`.git`、`.gitignore` 等开发文件，与 npm 单包白名单保持一致。
- 版本号对齐：`package.json` / `PLUGIN_VERSION` 均为 `0.6.1`。

## 0.6.0：面板内版本检查与一键更新（2026-12-21）

- **面板入口**：Armament 控制台标题右侧上方新增版本区域，显示「当前 vX → 最新 vY」；有更新时按钮为「一键更新」，已是最新时为「检查更新」，检查/更新中显示进度并禁用按钮；检查结果缓存默认 6 小时，过期后打开面板自动检查一次。
- **更新来源**：从仓库 `package.json` 的 `repository`（或 `updateRepo`）解析 GitHub 仓库；先把 `updateRef`（默认 `main`）解析并钉死为 40 位 commit SHA（GitHub API `commits/<ref>`，未认证限流/不可用时自动回退 Git smart HTTP `info/refs` 与 `git ls-remote`，不放宽为浮动分支下载），再按该 commit SHA 读取 `package.json` 版本（API contents，失败回退 raw）并比较 semver；公开仓库无需 Token，私有 fork 或 API 限流场景优先用插件配置 `githubToken` / 环境变量 `ARMAMENT_GITHUB_TOKEN` / `GITHUB_TOKEN` / `GH_TOKEN`，未配置时调用本机 `git credential fill` 读取已保存的 GitHub 凭据。Token 只在内存中使用，不写入状态文件、日志或 API 响应。
- **下载与安装**：点击「一键更新」后异步下载 GitHub tarball 到临时目录，用系统 `tar` 解压并校验包名/版本/必要文件；将当前插件目录备份到 `~/.dsh/armament/updates/backup`，再覆盖安装插件目录（跳过 `tests/`、`__pycache__/`、`.git`、`.gitignore` 等开发文件）；安装失败时尝试从备份回滚并返回中文错误；完成后提示「重启 DSH 后生效」。
- **开发目录保护**：如果插件目录存在 `.git`（运行自 Git 源码仓库），拒绝在线覆盖更新，避免破坏开发工作树。
- **新增路由**：`GET /api/armament/update` 返回当前更新状态；`POST /api/armament/update` 接收 `{action:"check"|"apply"}`，异步执行，客户端轮询 `/api/armament/update` 获取进度。更新状态缓存在 `~/.dsh/armament/plugin-update.json`（只含版本号/检查时间/来源/仓库，不含 Token）。
- **配置项**：`gitPath`（本机 git 路径，不在 PATH 中时指定）、`tarPath`、`updateRepo`、`updateRef`、`githubToken`、`updateCheckTtlMs`；运行依赖系统 `tar`（Windows 10+ 自带 bsdtar）和访问 GitHub 的网络。
- 版本号对齐：插件 `package.json` / `PLUGIN_VERSION` 均为 `0.6.0`。

## 0.5.0：单包安装与自动拉起仪表盘（方案 A）

- **单安装包**：仓库根目录即 DSH 组合包根；`files` 白名单打包 JS 插件 + Python 框架（`body.py`、`dashboard/`、`agent/` 等运行目录，不再包含已移除的 `capture/`），不携带 `tests_v*`、`tests_archive/`、`__pycache__`、运行数据与本地目标；本机评分手册 `rubrics.json` 永不进入仓库或安装包。
- **自动定位框架与 Python**：`frameworkDir` 默认就是插件包根目录（由 `import.meta.url` 定位，与当前工作目录无关）；Python 按 `pythonPath` → 环境变量 `ARMAMENT_PYTHON` → 包内便携运行时（为方案 B 预留）→ 系统 `python` / `python3` / `py` 顺序查找，并校验为 Python 3.8+。
- **自动拉起本地仪表盘**：`autoStartDashboard` 默认开启；首次请求工具或页签时先探测当前 `dashboardUrl`，已有健康 Armament 仪表盘则直接复用（绝不会杀掉外部进程）；不可达则用内置 Python 以 `--workspace <数据目录> --port <端口>` 拉起，默认工作区 `~/.dsh/armament/workspace`，默认端口 `8799`，被其他进程占用时自动改用空闲本地端口并在服务内部更新 `dashboard_url`。
- **空工作区可启动**：仪表盘支持只传 `--workspace` 而不传 `--target/--project`，`/api/targets` 返回空目标列表与工作区路径，插件创建首个项目后即可被发现，无需重启仪表盘。
- **生命周期**：插件卸载/停用（`ctx.effect` cleanup）时停止自己拉起的仪表盘子进程；复用已有外部仪表盘时不会停止它。若找不到 Python 或启动失败，健康检查返回中文 `dashboard_error`，不会崩溃宿主。
- **内置修复**：`createIntent` 现在会先按 `role status` 读取真实 Worker 槽位（`workers=1` 时为 `Worker`，`workers>=2` 时为 `Worker-1..N`），不再在 `workers=1` 时因硬编码 `Worker-1` 导致角色上岗失败。
- 版本号对齐：插件 `package.json` / `PLUGIN_VERSION` 均为 `0.5.0`。

## 安装（单包）

1. 先**完全退出 DSH Desktop**，再在终端安装（或直接用 DSH 插件页安装本地路径 / tarball）：
   ```powershell
   dsh plugin --profile desktop add <npm 包名或本地绝对路径>
   dsh plugin --profile desktop add D:\path\to\dsh-armament-0.9.4.tgz
   ```
2. （Worker 执行层需要）在插件仓库根目录安装一次便携运行时（Git for Windows 便携 bash/curl + 带 PyYAML 的 venv；不需要管理员权限，不改系统 PATH/PAC/证书）：
   ```powershell
   pwsh -NoProfile -File .\scripts\install-portable-runtime.ps1
   ```
   默认安装到 `%USERPROFILE%\.dsh\armament\runtime\win32-x64`；详见 [PORTABLE.md](PORTABLE.md)。
3. 重启 DSH Desktop，进入「Armament 指挥台」会话或打开 Armament 页签。
4. 首次调用工具/页签时，插件自动复用已有仪表盘或拉起内置仪表盘；无需配置 `frameworkDir` / `pythonPath`。

要求：控制面与仪表盘需要本机 Python 3.8+（或通过 `pythonPath` / 环境变量 `ARMAMENT_PYTHON` 指定）；Worker 的 `armament_exec` 需要已安装便携运行时，不再依赖 mitmproxy/CA/租约注入。

## 组成

- 组合包 `dsh-armament`（仓库根目录）：同时携带 Host/Client/工具 JS 与 Armament Python 框架。
- Host 插件 `index.js` / `service.js` / `dashboard_host.js`：提供 `armament` 服务，并注册 `/api/armament/*` 回环路由（仅访问已认证 Peer），含代理池、评分手册（`/api/armament/rubrics`）与 AI 评级（`/api/armament/grade`）。
- Client 插件 `client.js`：在会话 `conversation.view` 插槽注册「Armament」页签，展示目标、横幅、KPI、角色、Worker、意图队列、代理池、评分手册、阻塞、确认发现（含 AI 评级参考）与时间线。
- 评分手册与评级模块：`rubric_store.js` 管理本机 `<dataDir>/rubrics.json`；`llm_grader.js` 通过 DSH 宿主 `llm` / `agentDefaultModel`（兼容 `auxiliaryModel`）调用已配置模型并做严格输出校验；`state.py` schema v6 持久化 `findings.rubric_grade_json` 并经仪表盘快照透传。
- 工具子插件 `dsh-armament/tools`：由两个 Agent 预设分别挂载。
  - `armament-router`（Armament 指挥台）：`armament_health`、`armament_targets`、`armament_status`、`armament_project_create`、`armament_intent_create`、`armament_intent_brief`、`armament_worker_run`、`armament_assignment_requeue`、`armament_autodispatch`、`armament_action` 等。
  - `armament-worker`（Armament Worker）：只读态势与意图简报工具、回写工具（`armament_attach`、`armament_heartbeat`、`armament_record`、`armament_finish`；`armament_claim` 已禁用并提示改用 attach）+ shell/文件/网页工具。
- 桥接只调用 Armament 仪表盘 HTTP API，不读取目标目录里的 `.worker_token` 等凭据文件；返回前按白名单裁剪字段，移除证据路径、LLM 运行时配置等内部信息。

## Worker 回写（0.1.4 修复仪表盘看不到 DSH 测试）

- 仪表盘只读 Armament 目标目录里的状态库，DSH 会话本身不是它的数据源。Worker 子代理通过宿主工具把结果写入 Armament 的官方 `body_api`：
  - `armament_claim` → 仪表盘 `POST /api/dsh/claim` → `body_api.intent_claim`，将意图 owner 设为 `dsh:<worker>`，状态变为 running。
  - `armament_record` → `POST /api/dsh/record` → `body_api.record(kind=evidence|fact)`，写入 `evidence/body/BR-*.json` 并触发事件。
  - `armament_heartbeat` → `POST /api/dsh/heartbeat` → `body_api.intent_heartbeat`（可选；DSH Worker 默认 `ttl=0` 不设租约，通常无需调用）。
  - `armament_finish` → `POST /api/dsh/finish` → `body_api.intent_finish`，意图变为 done/exhausted/blocked 并在时间线留痕。
- owner 标识由 DSH 宿主从 `exec.agent` 推导（不接收模型伪造的 target/owner/token）；不向 DSH 暴露任何 Armament 角色 token。写入仍受 `allowControl` 总开关控制。
- `armament_worker_run` 的提示词与 Worker 预设已要求：Planner 先在 spawn 前原子派单，Worker 启动后先 preflight 再 `armament_attach(intent_id, assignment_id)` 绑定、测试中 record、结束前 finish，否则仪表盘不会出现该次测试记录。

## 可见性修复（0.1.5）

- 目标下拉框与标题副行显示各目标的 `last_active`（如 `12-20 14:53 更新`），避免只看到目标名里的创建日期 `20261219` 而误以为没有今天的测试。
- 左栏顶部新增「今日 DSH 测试记录」卡片：只汇总今天 `dsh:` Worker 的 `armament_claim` / `armament_record` / `armament_finish` 事件、证据条数与已完成意图；日期由快照 `ts_iso` 与意图 `completed_at` 判断。
- 时间线透传 `ts_iso`，跨天事件显示 `MM-DD HH:MM`，当日事件显示 `HH:MM`。

## 布局重排（0.1.6–0.1.7）

- `Worker 状态` 提升为标题下方第一块内容：5 个 Worker 横向卡片展示在线/空闲/执行中与当前意图，Planner/Verifier/Watchdog 收进同一行状态 chips。
- 精简视觉层级：去掉重复彩色 pill 与嵌套边框，统一卡片圆角/分隔线/字号；KPI 合并为一条三列统计栏；列表改为轻量分隔行。
- 主内容保持两列：左列今日 DSH 测试、需要你处理、意图队列、目标；右列确认发现、覆盖与盲区、近期时间线；目标选择与刷新收进标题右侧。

## 漏洞详情与处置入口（0.1.8）

- 移除「需要你处理」阻塞卡片：需要处置时直接在 DSH 对话框让 Agent 调用 `armament_action`，经 DSH 原生确认弹窗批准后执行。
- 「确认发现」条目可点击，弹出漏洞详情（标题、摘要、评级/状态/类型/CWE/结论/端点/参数/证据数/更新时间，以及报告依据、缺失段、修复缺口）。快照白名单新增这些字段，仍不返回 `evidence_paths`。

## 今日测试详情与只读收敛（0.1.9）

- 「今日 DSH 测试」每条记录可点击，弹窗展示完整事件内容、发生时间、事件类型、操作者；能匹配到意图时附带意图状态、摘要、负责人、预算、结论与时间。
- 顶部提示横幅不再渲染「提醒 Planner 补单」等操作项：页面只做只读展示，需提醒 Planner / 追加预算 / 暂停意图等处置统一在对话中由 Agent 调用 `armament_action` 并经原生弹窗确认。

## 一对话一项目（0.2.0 → 0.4.0 起严格隔离）

- 每个 DSH 会话通过 `conversation.view` 的 `sessionId` 绑定一个 Armament 目标项目，映射持久化在 `~/.dsh/armament/session-bindings.json`；**新对话默认未绑定，绝不自动继承全局 current 或旧项目**，切换/创建项目只影响当前对话。
- 新增 `/api/armament/session`（GET 查询绑定，未绑定返回 `unbound:true`；POST 显式绑定已有项目）；`/api/armament/snapshot` 与 `/api/armament/stream` 支持 `session` 参数，未绑定时返回 `409 NO_SESSION_PROJECT`，按会话解析项目并只返回该对话派出的 DSH Worker。
- `armament_status` / `armament_intent_brief` / `armament_worker_run` / `armament_action` 以及 Worker 回写工具默认跟随调用会话绑定的项目；`armament_worker_run` 会把目标写进 Worker 提示词，要求子代理显式传 target。
- Armament 页签在未绑定时显示空状态并每 2 秒轻量轮询；Router 后台创建并绑定项目后自动切入该项目，下拉框始终允许显式选择已有项目。

## 独立项目与初始意图（0.4.0）

- 新增 Router 工具 `armament_project_create`：在 Armament 工作区新建独立项目（`<workspace>/<slug>`），调用官方 `body.py mission bootstrap --scope ... --scheme ... --objective ... --workers N --brief [--lab] [--allow-write]`，写入中文 `display_name`，随后只把当前对话绑定到新项目并同步自动派单目标。全回环 scope 默认 `lab=true`；非回环地址不允许 `lab`；支持 `host:port` 或 URL 逗号/换行分隔的多个 scope。
- 新增 Router 工具 `armament_intent_create`：通过 Armament 官方 Planner 角色门禁（自动完成 Worker-1 / Verifier 上岗收据，最后刷新 Planner 并 `intent dispatch --cold-start`）创建可被 Worker 领取的初始意图。角色 token 只在进程内局部使用，不返回模型、不写审计/错误信息。
- Router 预设提示词升级：用户给出测试目标/授权后按「`armament_project_create` 创建本对话独立项目 → `armament_intent_create` 创建初始意图 → `armament_worker_run` 派发（或开启 `armament_autodispatch`）」执行，禁止复用其他对话旧项目或历史结果。
- 插件配置新增 `frameworkDir`（Armament 框架目录，含 `body.py`）、`pythonPath`（可用 Python 解释器）与 `projectTimeoutMs`（默认 45000）；也可用环境变量 `ARMAMENT_FRAMEWORK_DIR` / `ARMAMENT_PYTHON`。插件会校验项目目录、清理初始化失败的半成品目录，并在工具失败时返回中文原因。
- 0.4.1：修复首次打开 Armament 页签时短暂闪现“当前对话还没有 Armament 项目”的问题——启动完成前只显示加载中，且未绑定轮询在启动完成后才启动。

## M1 止血项（0.4.5）

- **A1 Worker 权限预检与 DSH 意图释放**：`workerPermissionCheck` 改成三态（`denied` 硬拒 / `verified_full` / `unverified_host_service_missing` 不误拒）；Worker 第一步必须用命令工具自检并调用新工具 `armament_preflight`，失败时服务端结算 Worker 槽位并上报 `failed_preflight`，不得 claim；新增 `POST /api/dsh/release`，Worker 结束、异常或预检失败时自动释放仍为 running 且 owner 匹配的意图，不再被 ttl=0 + owner 锁死。
- **A4 finding 服务端幂等去重**：`body_api.record` 对候选（open_proof_gap）与已确认 finding 统一按规范化 `METHOD + path + category/root_cause` 指纹去重；重复命中时合并证据、严重度与受影响点并更新已有图节点，返回 `merged/duplicate_of`；支持 `force_new_finding` 留痕覆盖。
- **B2 归因链**：`armament_finding_record` / `armament_finding_verify` / `armament_record` 新增 `related_intent_id`（纯归因，不校验也不改 owner；旧 `intent_id` 仅作归因别名）；来源意图写入 finding payload、图关系与验证记录。
- **B3 结构化收尾**：`armament_finish` 支持 `summary` 与 `coverage_refs`；Worker 不传摘要时服务端按证据与图节点自动生成机器摘要（`finish_summary_source=auto`）；覆盖账尚未落地前 `coverage_refs` 明确返回不可用，不造假；收尾唤醒项透传摘要、覆盖状态、剩余项与证据引用。
- **B5 小修**：意图状态流对齐图库（blocked→open 等）；终态意图重新打开时清理 `completed_at`；`intent_resume` 支持 `paused/blocked` 并级联解除依赖它的下游 blocked 意图。

## 自动派单（0.3.0）

- 新增 Router 工具 `armament_autodispatch(action=status|enable|disable)`：用户明确要求时开启/关闭/查看当前对话的自动派单；`enable` 先经 DSH 原生弹窗确认，再为当前会话创建一个绑定到该会话的 DSH Schedule 任务，映射持久化在 `~/.dsh/armament/auto-dispatch.json`。
- DSH 会话是回合制的，不会因为队列里出现待领取意图就自动唤醒 Router。0.3.0 新增宿主侧 `AutoDispatchManager`：默认每 15 秒用轻量 HTTP 检查已开启会话的 Armament 快照；只有当存在“待领取”（`proposed`）意图、该意图没有运行中的 DSH Worker、且自动派发并发未满（默认最多 2 个、节流默认 60 秒）时，才通过 `ctx.schedule.submit()` 向该会话的 Schedule 任务提交一条来源观测。Schedule 服务随后把存储的派单指令和观测数据投递到会话收件箱，Router 被唤醒并在对话框中自动调用 `armament_worker_run` 派发 Worker。队列为空或并发已满时不消耗模型回合。
- Schedule 任务本身保留每天一次的兜底 recurrence（`every_seconds=86400`），真实触发由宿主条件投递驱动；在 DSH「自动化任务」页面可见，也可由用户暂停/删除（删除后插件会自动停用本地自动派单）。
- `armament_worker_run` 增加防重复/状态保护：指定 `intent_id` 时先查当前会话是否有同意图运行中的 DSH Worker；并在目标快照里校验该意图仍为“待领取”，否则不派生 Worker。
- 新增只读接口 `GET /api/armament/autodispatch?session=...`（`state=1` 附带当前待领取/运行中数量）；Armament 页签顶部显示「自动派单 开/关」小状态，不提供页面写按钮，开关仍走对话确认。
- Router 预设提示词补充自动派单行为约束：收到【Armament 自动派单】消息时只对“待领取”意图调用 `armament_worker_run`，不重复派发、不自行改定时任务。

## 健康文本清理（0.1.13）

- `armament_health` 的快照文本同步清理：不再输出 Planner/Verifier/Watchdog、旧角色槽位与旧版待派单横幅，只保留目标、发现、意图、覆盖、DSH Worker 与待处理项。

## 独立分支清理（0.1.12）

- 清理 DSH 页签中的旧 Armament 角色残留：移除旧角色槽位卡片/统计脚注、Planner/Verifier 状态 chips、旧版 Planner 待派单横幅及其样式与渲染代码。
- Worker 面板现在只展示 DSH Worker 子代理：执行中显示蓝色卡片，空闲时显示空状态；绿色横幅只在有 DSH Worker 执行时出现，结束后自动收起。

## 横幅同步（0.1.11）

- DSH Worker 执行中时，横幅同步切换为「N 个 DSH Worker 正在工作」，并注明 Armament 旧角色队列统计不含 DSH 子代理，避免顶部与横幅互相矛盾。

## DSH Worker 实时可见性与看门狗收敛（0.1.10）

- `armament_worker_run` 派生的 DSH Worker 子代理会在插件内登记运行态，经快照的 `dsh_workers` 返回并在「Worker 状态」面板置顶展示（名称、任务短标题、已运行时间、目标、意图/手动派单），结束时自动收敛；手动派单（未带 `intent_id`）也能显示“正在工作”，不再只读 Armament 的 5 个旧角色槽位。
- 旧 Armament 角色槽位只在确实有执行中槽位时展示卡片，空闲时折叠为一行说明；修复 planner `queue` 为对象时被误归一化为 `0` 的问题，并正确归一化 `idle_workers`/`online_workers`/`running_workers` 列表长度。
- 移除 Watchdog chip：`host_watch` 属于旧 Armament Python 角色运行时的看门狗（campaign tick、旧角色租约与唤醒），DSH Super-agent 子代理生命周期不依赖它，显示“未运行”只会误导；后端字段仍保留兼容。

## 控制动作与审批

`armament_action` 只允许 5 个动作：`intent_budget`、`intent_pause`、`worker_add`、`planner_remind`、`mission_update`。调用时先通过 DSH 原生 `userQuestions.ask` 请求用户确认；用户同意后签发 120 秒有效、只能使用一次的 `action_ref` 并立即执行，执行结果写入 `~/.dsh/armament/audit.jsonl`。

`/api/armament/action` 是 POST handler 路由（不用仅支持 GET/HEAD 的 `resource`），没有有效 `actionRef` 时返回 `403 APPROVAL_REQUIRED`。`/api/project/*`、`/api/trash/*`、`/api/role/rotate` 永不代理。`allowControl: false` 可整体禁用控制动作。

## 配置

零配置默认值如下（`cordis.patch.yml` 无需写本机路径）：

```yaml
- id: armament
  config:
    autoStartDashboard: true      # 首次请求自动探测/拉起本地仪表盘
    requestTimeoutMs: 5000
    cacheMs: 1200
    allowControl: true
    projectTimeoutMs: 45000
    # 以下均为可选覆盖；默认值已能直接工作：
    # dashboardPort: 8799         # 默认端口；被占用时自动换空闲端口
    # dashboardUrl: http://127.0.0.1:8799   # 指定已有外部仪表盘；健康时复用且退出时不杀它
    # workspace: D:\dsh-arm\workspace       # 默认 ~/.dsh/armament/workspace
    # dataDir: D:\dsh-arm\data              # 审计/绑定/自动派单状态，默认 ~/.dsh/armament
    # pythonPath: C:\path\to\python.exe     # 默认按 python -> 包内运行时 -> python3/py 查找
    # frameworkDir: C:\path\to\Armament     # 默认就是插件包根目录（body.py 所在目录）
    # autoDispatchFile: ...
    # autoDispatchPollMs: 15000
    # gitPath: D:\path\to\git.exe         # PATH 中没有 git 时指定，用于读取本机 GitHub 凭据
    # tarPath: C:\Windows\System32\tar.exe # 默认自动查找系统 tar
    # updateRepo: https://github.com/dami-rice/Armament-dsh.git # 默认取 package.json.repository
    # updateRef: main
    # githubToken: ...                    # 私有 fork 或 API 限流时可选；公开仓库无需 Token（也可用 ARMAMENT_GITHUB_TOKEN / GITHUB_TOKEN / GH_TOKEN）
    # updateCheckTtlMs: 21600000          # 版本检查缓存时长，默认 6 小时
```

环境变量覆盖：`ARMAMENT_PYTHON`、`ARMAMENT_FRAMEWORK_DIR`、`ARMAMENT_WORKSPACE`、`ARMAMENT_HOME`、`ARMAMENT_DASHBOARD_URL`、`ARMAMENT_GITHUB_TOKEN`（或 `GITHUB_TOKEN` / `GH_TOKEN`）、`ARMAMENT_GIT`、`ARMAMENT_TAR`。

## 发布校验

```powershell
node --check index.js; node --check service.js; node --check updater.js; node --check dashboard_host.js; node --check autodispatch.js; node --check outbound_policy.js; node --check tools.js; node --check client.js
```

单包内容验证（不安装也可检查打包清单）：

```powershell
npm pack --dry-run --json    # 确认包含 body.py/dashboard/ 与运行兼容目录，不含 tests*/eval*/__pycache__
```

## 当前版本限制（P1 待补）

- 当前实现是可安装、可验证的首版：真实仪表盘快照、全中文视图、工具注册、Worker 派生、按会话绑定项目、宿主条件触发自动派单、带审批的白名单控制动作已打通。
- 0.5.0 方案 A 已完成单包合并与自动拉起仪表盘；0.6.0 增加面板内版本检查与一键更新（在线覆盖更新需重启 DSH 生效，依赖系统 `tar` 与 GitHub 网络；仓库公开后无需 Token，私有 fork 可配置 `githubToken` 或本机 Git 凭据）；0.6.1 公开仓库、补充免责声明并重写 DSH 专用首页介绍；0.6.2 更新通道改为 GitHub API 优先并保留 raw / codeload 回退；0.7.0 新增更新确认弹窗、CHANGELOG 更新摘要与升级进度反馈。仍依赖目标机器有 Python 3.8+。跨平台便携 Python 运行时（方案 B，真正零系统 Python 依赖）尚未实现，`dashboard_host.js` 已预留 `runtime/<platform>-<arch>/` 候选路径。
- **平台支持声明（0.7.8）**：Windows 为当前正式支持路径（PowerShell / `pwsh`、`proxy-env.ps1`）；代码与提示词中已提供 POSIX（bash / `proxy.env`）分支，但尚未在 Linux/macOS 上做端到端验收，不作为正式支持平台。
- 回归测试（开发期）：使用 Node 内置测试与 Python unittest 覆盖 Worker 目标作用域、提示词/技能解析、角色工具隔离与 record/finish owner 闸门；测试文件不随纯净仓库发布，发布包通过 `package.json` 的 `files` 白名单排除 `tests/`。
- 已在 DSH 0.3.0-rc.4 实测：`Armament 指挥台` / `Armament Worker` 预设挂载、`armament_health` 工具、`armament_worker_run` 派生 Worker、`armament_action` 原生确认弹窗（取消分支不发送写请求）、会话 `Armament` 页签渲染真实快照。
- 自动派单依赖 DSH 宿主运行和宿主 Schedule 服务；DSH 关闭时不巡检。每会话的自动派单任务本身保留每天一次的兜底触发，若当天队列为空会唤醒一次 Router 做空检查。
- 完整事件网关（SSE 事件持久化/断线重放、多 Worker 对账、完整投递留痕）、Worker 崩溃/跨进程冷恢复、宿主内 token 换取全链路、原生 approval 深度整合和页面内控制按钮仍属于后续迭代。
- 工具目前只返回文本摘要；`/api/armament/stream` 已提供基础 SSE 摘要流，前端页签使用 2 秒轮询。

## Planner 单写者派单（WP-2，2026-12-21）

- **取消 DSH Worker 抢单**：`armament_worker_run` 现在必须显式传 `intent_id`；工具先在 spawn Worker 前调用 `svc.dshAssign` → `POST /api/dsh/assign` → `graph.assign_intent`，在 graph 文件锁内把 `open` 意图原子占为 `running`（`assignment_mode=planner`、`assignment_state=dispatching`），生成 `assignment_id`/`attempt_id`/`fencing_token`，owner 先写占位 `dsh:assigned-<id>`。占用成功即移出待领取池：同一 intent 第二次派发必失败（仅同 `request_id` 幂等重放），`armament_claim` 对 DSH Worker 返回禁用提示，`graph.claim_intent` / legacy `claim-next` / `intent_wait` 永久跳过带 `planner_assignment` 标记的意图；从未被 Planner 派发过的普通 open 意图仍可被旧 CLI claim（兼容不变）。
- **Worker attach 绑定**：Worker 自检后调用新工具 `armament_attach(intent_id, assignment_id, target?)` → `/api/dsh/attach` → `graph.attach_intent`：owner 换成真实 `dsh:<worker>`、`assignment_state=attached`，返回本次 `attempt_id` 与 `fencing_token` 并开始插件 60 秒心跳。自 0.7.8 起托管 Worker 可省略 `target`（自动使用派单记录的目标目录）；显式传入与派单目标不一致会返回 403 `TARGET_SCOPE_MISMATCH`。`/api/dsh/assign` 响应与 Planner 工具结果都不返回 token；token 只在 `armament_attach` 返回与内存中使用，不写进 worker run 持久化/审计/证据。attach 前任何目标请求被 mproxy 以 `FENCING_REQUIRED`/`STALE_LEASE` 拒绝；attach 后带 `X-APF-Intent`/`X-APF-Attempt`/`X-APF-Fencing` 才放行。
- **隔离而非自动回 open**：已 attach 的 Worker 非 finish 结束/异常/取消/失联 → 调用 `/api/dsh/assignment` `mode=quarantined`：清空 `assignment_id`/`attempt_id`/`fencing_token`，`state=quarantined`，记录 `quarantine_reason/by/at`、`last_assignment_id` 并保留 `planner_assignment` 标记；旧 Worker 的任何迟到请求（带旧 token 或不带 token）均 409 `STALE_LEASE`。`reclaim_orphans`/`reclaim_intent` 跳过 Planner 派单，心跳只刷新存活时间不产生 TTL。spawn 失败或尚未 attach 的 preflight 失败确认未发包 → `mode=open` 安全退回待领取，可重新派发。
- **attach 超时 watchdog**：`service.js` 为每次派单记录 `spawnDeadline`（默认 180 秒，可在插件配置中通过 `attachTimeoutMs` 覆盖，服务层下限 5000ms）；独立定时器每 15 秒扫描未 attach 的运行的派单，到期后尽力 dispose/interrupt 宿主句柄、run 标 `lost/spawn_attach_timeout`、派单转 `quarantined` 并通知 autoDispatch（`state=spawn_timeout`）。
- **显式重派**：新增 Router 工具 `armament_assignment_requeue(intent_id, reason, confirm=true)` → `/api/dsh/assignment` `mode=requeue` → `graph.close_assignment`：仅 `quarantined → open`，保留 attempts 历史并记录 requeue 原因/时间；此后旧 `assignment_id` 失效，重新 `armament_worker_run` 会生成全新 assignment/attempt/token。未传 `confirm=true` 或缺少 reason 一律不执行。
- **Dashboard/审计/事件**：快照与 `dashboard.dal/v2` 暴露 `assignment_id`/`assignment_state`/`assignment_request_id`/`planner_assignment`/`quarantine_reason`，意图状态新增中文「已隔离 · 待确认」与 `blocked`/`quarantined` 计数，V2 增加 `intent_quarantined` 阻塞提示；新增事件 `intent_assigned`/`intent_attached`/`intent_quarantined`/`intent_requeued`。相关 Python/Node 回归：`tests/test_planner_assignment.py` 14 例 + `tests/bridge.test.mjs` 新增 WP-2 契约用例外，原有用例全部保留通过。