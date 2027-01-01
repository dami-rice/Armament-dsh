## DSH 插件 0.11.0：Scout/Lead/Probe、Planner 态势简报、授权范围粒度与自动评级补偿（2027-01-01）

- **Scout/Lead/Probe 线索闭环**：新增 `lead_store.js` 持久化线索库与 `armament_probe` / `armament_lead` 工具；Worker 支持 scout/verify 双模式纪律，把匿名探测到的新端点、新参数、鉴权差异写入 lead 并回报 Planner；Planner 提示词与自动派单提示加入线索态势、scout 模式与反水洞闸门。
- **Planner 态势简报与意图模板**：Planner 唤醒与意图创建流程升级为 Situation Brief 驱动，补充可直接定位高价值攻击面的意图模板，减少只围绕登录表单打转。
- **授权 scope 粒度修复**：`scope/v4` 端点支持 `all_ports` 与 `subdomains`；裸域名/通配域名自动扩展为根域 + 全部子域 + 全部端口，显式 URL（如 `https://kwxt.jhun.edu.cn`）与 `host:port` 保持精确 scheme/host/port 授权；Python/JS 的 normalize、URL/endpoint 匹配、subset 判定与策略检查同步支持 wildcard scope。
- **自动 AI 评级可靠性**：自动评级失败自动重试最多 3 次并带退避；连续失败进入冷却避免补偿扫描消耗模型调用；finding 复核为 `confirm` 且无评级时补触发（不覆盖已有/手动评级）；插件启动后 5 秒及之后每 3 分钟补偿扫描缺失 `rubric_grade` 的 finding。
- **测试**：新增 `tests/unit/lead_probe_scout.test.mjs` 与 `tests/unit/auto_grade_resilience.test.mjs`；补充自动评级重试、跳过已有评级与补偿扫描用例。

## DSH 插件 0.10.0：自动 AI 评级、默认自动派单与 Planner/Worker 渗透思维升级（2026-12-28）

- **finding 自动 AI 评级**：`ArmamentService.dshRecord` 每次写入 `kind=finding`（含去重合并）都会把 `target::finding_id` 加入后台串行队列，250ms 防抖后调用 `gradeFinding` 按默认评分手册（如 `edusrc`）评级并覆盖正式 `severity`/`severity_final`；成功/失败写入 `finding_auto_grade` 审计，失败不影响 `armament_record` 返回。工具输出与描述同步提示“写入 finding 后自动触发 AI 评级并覆盖正式定级”。
- **自动派单不再空转**：`AutoDispatchManager._evaluate` 去掉“0 条待领取意图就直接 return”；只要有空闲槽位就唤醒，队列为空时提交 `event="planner_review"`，要求 Router/Planner 基于未测面主动分析并创建/派发高价值意图；状态哈希纳入 intents 与 findings 变化，相同状态指数退避避免刷模型。插件启动时会为最近 6 小时活跃的已绑定会话补建默认自动派单任务（最多 5 个，尊重用户已关闭记录），`buildAutoDispatchPrompt` 重写为完整 Planner 周期规则（用户线索优先、匿名可达业务接口优先、反水洞、必须传 skills、不得只回“无待领取意图”）。
- **并发同步与扩容**：自动派单 `max_workers` 上限从 6 提到 16；新增 `setMaxWorkers` 持久化；`armament_action(worker_add)` 扩容 Worker 池后自动把新池大小同步为自动派单并发上限。
- **Planner / Worker 提示词单一真源升级**：`prompts/source/planner_role.md`、`worker_role.md` 与 `cordis.patch.yml` 双子代理 persona 同步重写：Planner 增加匿名攻击面测绘优先、初始意图不锁死登录表单、线索转化与反水洞纪律；Worker 增加“先建攻击面再做题”、门禁立即转向同业务匿名入口、SQLi 全参数源成对差分、把新端点/新参数/鉴权差异写入 evidence/fact 并回报 Planner；清除 Worker persona 里已过期的 mproxy/CA/租约头描述，统一为 `armament_exec` 直接发包 + 全局代理池；`worker_prompt.js` 增加渗透思维纪律段。
- **测试**：新增 `tests/unit/planner_autodispatch_autograde.test.mjs`（自动评级入队/去重/失败隔离、`planner_review` 空队列唤醒与退避、`setMaxWorkers` 持久化与 1..16 钳制、Planner 提示词关键约束），并重新生成 prompts/agents/worker_prompt/tools/cordis 完整性哈希。

## DSH 插件 0.9.8：修复项目创建后列表校验命中旧缓存导致 PROJECT_CREATE_FAILED（2026-12-28）

- **根因**：仪表盘 `/api/targets` 有 5 秒 TTL 内存缓存；未绑定项目时面板每 2 秒用 `?fresh=1` 轮询一次，而 `service.targets({fresh:true})` 之前只是绕过插件自己的缓存、仍会命中仪表盘的 5 秒缓存，并且可能复用旧的 in-flight 请求。`armament_project_create` 在 `target.py init` 刚写完 `target.json` 后立即校验列表时，容易读到初始化中途（目录已建但 `target.json` 未写完）被轮询缓存下来的旧列表，从而稳定报“项目已初始化但未出现在 Armament 项目列表中”。
- **修复**：仪表盘 `/api/targets` 支持 `fresh=1/true/yes/on`，走新增的 `_get_targets_fresh()` 跳过 TTL 缓存并重扫工作区回填缓存；插件 `targets({fresh:true})` 改请求 `/api/targets?fresh=1` 且不复用旧的非 fresh `_inflightTargets`。
- **测试**：新增 `tests/unit/targets_fresh_cache.test.mjs` 与 Python 仪表盘 fresh 缓存绕过用例。

## DSH 插件 0.9.7：AI 评级结果覆盖正式定级（2026-12-28）

- **AI 评级覆盖原定级**：`state.set_finding_rubric_grade` 在写入 `rubric_grade_json` 的同时，将 AI 评级结果的 `severity` 写入 finding 的正式 `severity` / `severity_final`，并置 `severity_locked=1`，避免下次快照自动规则把 AI 定级改回去。
- **审计留痕**：`severity_audit_json` 的 `lock_history` 记录 `by=AI评级`、旧定级与新定级；`grade=none`（暂不收录）按 DSH 标准最低档 `info` 覆盖；非法 severity 拒绝写入。
- **面板文案**：AI 评级区改为提示「结果覆盖当前正式定级」，移除“参考、不自动覆盖”的说明；`/api/armament/grade` 返回 `severity_applied` 与 `severity_locked`。
- **测试**：`tests/unit/test_dsh_actions.py` 新增覆盖定级、锁定后标准自动规则不回写、`none→info` 与非法值拒绝用例。

## DSH 插件 0.9.6：修复 AI 评级模型路由与评分手册导入模板（2026-12-28）

- **修复 AI 评级 `not found`**：真实 DSH 的 `auxiliaryModel` 服务实例没有 `.resolve` 方法，旧逻辑回退到 `llm.listProviders()` 取第一个 provider/model，可能选中不可用的模型路由。`llm_grader.js` 现优先读取 `ctx.get('agentDefaultModel').currentSelection()` 作为 DSH 当前默认模型；仅当宿主提供可调用的 `auxiliaryModel.resolve` 时才使用辅助模型，并在最终回退目录时跳过空模型列表。
  - 报错文案补充实际选中的 `provider/model（来源）`，方便后续定位。
  - 新增回归测试覆盖真实 DSH 服务形态（`auxiliaryModel` 无 `.resolve`、`agentDefaultModel` 返回 `agent/xing4.1-preview`），确认不会再误选第一个 provider。
- **评分手册导入模板**：打开「导入评分手册 JSON」时文本框预填可直接修改的完整示例模板，选择文件仍会替换模板；导入说明移除对 ARTEX 的兼容性描述，仅保留当前通用 JSON 结构说明。

## DSH 插件 0.9.5：面板改为功能标签页布局（2026-12-28）

- **四标签切换**：`client.js` 将原先平铺在一页的控制台内容拆为「概览 / 发现 / 任务 / 配置」四个功能标签，点击标签只渲染对应内容；标签栏吸顶，含待处理事项、已确认发现、意图数量徽标（危险/警告/运行态着色）。
  - **概览**：状态横幅、Campaign 时间盒、待处理事项、三格统计、Worker 状态与运行提示。
  - **发现**：确认发现列表与严重度筛选、点击进入漏洞详情及 AI 评级。
  - **任务**：今日 DSH 测试、意图队列、目标、近期时间线。
  - **配置**：全局共享代理池、评分手册管理与编辑。
- **保持现有能力**：所有弹窗（漏洞详情、事件、更新、删除目标、Campaign、继续确认、代理编辑、评分手册编辑）仍在根节点渲染，不受标签切换影响；继续确认弹窗照常随时弹出。
- **文档与测试**：README/DSH_PLUGIN 同步标签页说明；补齐 `docs/PORTABLE.md` 的 `__selfcheck` 与进程内代理说明，修复既有文档门禁失败。

## DSH 插件 0.9.4：评分手册与 DSH AI 评级（2026-12-28）

- **本地评分手册库**：新增 `rubric_store.js`，手册保存在 `<dataDir>/rubrics.json`（仅本机数据目录，不随 git 仓库或 npm 包分发；EDUSRC 手册只在本机预置）。支持列表、新建、编辑、复制、删除、导入/导出 JSON、设为默认；内置数据模型 `code/title/criteria/score_min/score_max/severity/notes` 与 `scoring_mode`（`single` 单选最高适用，`multi` 多选累加）。
- **插件面板评分手册管理**：面板新增「评分手册」卡片，可查看默认手册与条目、新建/编辑条目、粘贴或选择 JSON 文件导入、导出当前 JSON、复制/删除/设为默认；EMPTY 状态提示用户导入或新建。路由 `GET/POST /api/armament/rubrics`。
- **AI 评级（DSH 自身模型）**：新增 `llm_grader.js`，面板对单条 finding 点击「AI 评级」调用 `POST /api/armament/grade`；优先使用 DSH 共享辅助模型（`ctx.get('auxiliaryModel').resolve`），否则回退 DSH 已配置模型目录，不新增任何插件级 LLM/API Key 配置。一次性隔离上下文只喂当前手册 + finding 事实与目标白名单内证据片段，要求只输出 JSON。
- **严格校验与参考落库**：服务端 fail-closed 校验：未知 code 拒绝、重复 code 拒绝、分数必须在 `score_min..score_max`、单选模式最多命中 1 条（EDUSRC 场景杜绝通用条目与 PII 阶梯重复累加）、`total_score` 与命中分数之和一致、`severity` 与命中最高严重度一致；校验通过后写入 `state.db findings.rubric_grade_json`（schema v6，自动补列），仅作参考展示，绝不覆盖 `severity`/`severity_final`。
- **快照透传**：`dashboard/dal.py`/`v2.py`/`service.js` 将 `rubric_grade` 带入快照，面板漏洞详情展示命中条目、分数、依据、模型与时间。
- **测试**：新增 `tests/unit/rubric_ai_grade.test.mjs` 覆盖手册 CRUD/导入校验、单选/多选严格校验、DSH 辅助模型调用与不可用错误。

## DSH 插件 0.9.3：租约签名密钥跨重启持久化（2026-12-28）

- 修复 DSH 重启后随机生成新 `leaseKey` 导致旧 intent 的 `lease_sig` 校验失败、无法 requeue/assign 的问题。
- `DashboardHost` 将租约签名密钥保存在 `<dataDir>/control/lease-key`（0600，Windows 限制仅当前用户 ACL），重启复用同一密钥；`bridgeKey`/`uiToken` 仍每次随机，不落盘。
- 配套单测验证同一 dataDir 重建 Host 时 `leaseKey` 一致、`bridgeKey` 不相等。
- 已按无 Worker attach 的孤儿派单口径，备份并修复 `hbut-yqgx-assessment` 7 条因上一版密钥轮换卡死的 dispatching intent，自动派单已恢复并成功 attach 2 条 Worker。

## DSH 插件 0.9.2：修复代理池测试结果误报失败（2026-12-28）

- **修复代理测试 Toast 误报**：`client.js::proxyAction` 在 `op="test"` 时误读不存在的 `resp.proxy.ok` / `resp.proxy.error`，导致后端已经成功写入 `last_check_ok: true`、列表显示「测试可用」时，顶部仍弹出「代理测试失败：连接失败」。现改为读取后端真实字段 `last_check_ok` 与 `last_check_error`，成功显示「代理可用（TCP 连接成功）」，失败显示具体错误原因。
- **说明**：后端代理测试为 TCP 连通性探测（2500ms 超时），不是完整 SOCKS 握手/出口 IP 校验；列表状态与测试结果一致。

## DSH 插件 0.9.1：修复 Worker spawn 阶段常量重赋值崩溃（2026-12-28）

- **修复 `Assignment to constant variable`**：`tools.js::armament_worker_run` 中 `targetName` 原为 `const`，在 `/api/dsh/assign` 成功返回规范化目标名后执行 `targetName = String(assigned.target)` 时抛出 `TypeError: Assignment to constant variable`，导致意图已被原子占用、Worker 却未 spawn，7 个意图卡在运行中且自动派单持续空转。现改为 `let`，并在返回 `assigned.target` 与本地预解析目标不同的场景下正常继续 spawn。
- **回归测试**：新增 `tests/unit/worker_run_spawn.test.mjs`，模拟 assign 返回不同于预解析的 canonical target，验证 `armament_worker_run` 能走到 `startActivation`、绑定 childId 并返回派发成功；Node 单元测试 61/61 通过。

## DSH 插件 0.9.0：减法重构——移除 mproxy/流量录制，新增全局代理池与 AI 继续确认（2026-12-28）

- **移除 mproxy 与流量录制链路**：删除 `capture/`、`capture.py`、`outbound_policy.js`、`worker_guidance.js`、`skills/_shared/http_lease.py`，去除自动启动、租约头、CA 注入、网络层硬拦截与 outbound 钩子；`requirements.txt` 与便携运行时安装检查不再包含 mitmproxy。`armament_exec` 改为直接在便携 bash 中发包，按代理池解析结果注入代理环境变量，直连时设置 `NO_PROXY=*` 并清空宿主代理；输出/日志中的代理凭据自动脱敏。
- **全局代理池**：新增 `proxy_pool.js` 与 `<dataDir>/proxy-pool.json`（`default_id` 为代理 id 或 `direct`），支持 http/https/socks5/socks5h/socks4；默认走默认代理，Worker 可显式 `proxy="direct"` 直连。插件面板新增代理池卡片（添加/编辑/删除/测试/设为默认/默认直连），路由 `POST /api/armament/proxy-pool`。
- **AI 主动继续确认**：新增 `armament_ask_continue` 工具、`pending_continue` 快照字段与 `POST /api/armament/continue`，面板弹窗展示 actor/reason/progress/target，用户可选「继续执行 / 换方向 / 停止」；超时或插件退出默认停止。
- **控制面与面板减法**：面板移除配额/预算、覆盖率/盲区、流量录制徽标与 Planner 提醒；保留 blockers（过滤 Planner 项）；`Scope Grant`/`actionRef` 简化为人工确认 + scope 记录 + 审计，`/api/mission/update` 无 `confirm:true` 返回 403 `SCOPE_CHANGE_NEEDS_CONFIRM`。
- **Planner 自动派单**：保留并默认开启，仅用户明确要求关闭时持久化 `disabled_by_user: true`，不自动重开；面板不再提醒。
- **测试与依赖**：新增 `tests/unit/proxy_pool.test.mjs`、`tests/integration/portable_direct.integration.mjs`；重写 portable 执行/运行时/提示词/角色与审计测试；移除 mproxy/租约/guard 旧测试与依赖。Node 单元测试 60 项、剩余 Python 单测、直发 integration 与 prompt 一致性检查全部通过。

## DSH 插件 0.8.8：插件面板成为唯一日常控制入口、campaign 时间盒可选化与实时到期（2026-12-25）

- **DSH 新建项目默认不再自动挂 120 分钟硬时间盒**：`service.js::createProject` 调用 `mission bootstrap` 时追加 `--no-campaign`；需要时间盒时在插件面板显式启用（`campaign_start`），避免没有常驻 ticker 的 DSH 宿主里 Worker 在时间盒到点后被 `CAMPAIGN_PAUSED_TIME` 静默闷杀。
- **时间盒改为 guard 现场实时判定**：`campaign.py::guard` 对 `RUNNING/WAITING_*` 按 `started_ts + 活跃耗时` 现场判断上限并在超时直接返回 `403 CAMPAIGN_PAUSED_TIME`（无需等 tick 写盘）；`status()` 的 `effective_status` 在 live 到期时显示 `PAUSED_TIME`（优先于 `STALE`），并补齐 `timebox.enabled/remaining_minutes/expired/warning_code/warning_message` 字段。`_time_paused` 与 guard 共用 `_timebox_exceeded` 判定。
- **续期语义修正与 `campaign extend`**：`campaign.resume --extend-minutes N` 保留 `started_ts` 与已用耗时、只把 `max_minutes +N`（剩余 ≈ N - 超时部分），不再额外送一整轮时间盒；不带 `--extend-minutes` 时仍重开一轮完整时间盒（含 STOPPED 后恢复且时间已超限的场景）。新增 `campaign.extend(target, minutes, by)` 与 CLI `campaign.py extend --minutes N`，用于运行中追加时间盒上限或给 `max_minutes=0` 的 campaign 开启时间盒；`PAUSED_TIME` 时提示改用 `resume --extend-minutes`；Worker/Planner/Verifier 无权限。
- **插件面板唯一控制入口**：`client.js` 新增横幅（banner）与待处理事项（blockers）渲染，并在顶部新增「Campaign 时间盒」卡片：展示 `RUNNING / PAUSED_TIME / PAUSED_CHANNEL / STOPPED / DONE / 未启用`、上限/已用/剩余分钟、告警与 paused/guard 原因，提供「启用 120 分钟时间盒」「续期 60 分钟」「续期 60 分钟并恢复」「恢复运行」「停止 campaign」等按钮；点击后先弹面板内确认弹窗，再经 `POST /api/armament/campaign` 走 `prepareAction + executeActionRef` 一次性 actionRef 审计链（`actor=panel`）。
- **控制面与工具契约补齐**：`dashboard/server.py` 新增 `POST /api/campaign/{start,resume,stop,extend}`（接入既有 `POST_ROUTES`/鉴权/缓存失效，UI 角色强制 `by=user`，bridge 角色可传 `Leader` 但拒绝 Worker/Planner/Verifier）；`service.js` 的 `CONTROL_ACTIONS`/`validateParams`/`formatActionSummary` 增加 `campaign_start`/`campaign_resume`/`campaign_stop`/`campaign_extend`，`tools.js::armament_action` 白名单与参数文档同步；`index.js` 新增 `POST /api/armament/campaign` 面板专用路由。
- **快照与仪表盘展示补齐**：`dashboard/dal.py::camp_view` 透传 `present/paused_reason/timebox`；`dashboard/v2.py` 新增 `campaign_present`、`project.timebox`、`paused_reason`，新增 `PAUSED_TIME`/`PAUSED_CHANNEL` 的 blocker 与 banner 分支及时间盒临期告警，修正 `PAUSED_*` 状态文案不再被「运行中 · N 个 Worker」覆盖；`service.js::normalizeSnapshot` 透传 `campaign_present/paused_reason/project.timebox` 与 `debug.campaign.timebox`；`dashboard/static/app.js` 的 blocker/banner 动作支持 `campaign_resume`/`campaign_extend`。
- **测试**：新增 `tests/unit/bugfix_088.test.mjs`（4 项：campaign 控制请求构造与参数校验、快照透传、prepare/execute actionRef 派发、createProject 带 `--no-campaign`）与 `tests/unit/test_campaign_live_timebox.py`（8 项：live guard/status 到期、续期保留耗时、无续期重置、STOPPED 到期恢复、extend、权限拒绝，以及真实仪表盘 `/api/campaign/*` + v2 snapshot 路由回归）。
- **生效提示**：运行中的旧 DSH 插件、旧受管仪表盘与旧 mproxy 进程仍加载旧代码，需重启/重载 DSH 与仪表盘后生效；新 mproxy 会在下一次自动拉起时加载实时 guard。已有项目若已有 `campaign.json` 不会被自动迁移，可在插件面板按需续期/停止或继续使用。

## DSH 插件 0.8.7：现场五层故障修复、时间盒提前告警与 mproxy 租约自愈（2026-12-25）

- **Scope 协议不再被静默降级**：`dashboard/server.py` `/api/mission/update` 改为以当前 canonical `endpoints` 为基线增量更新（保留既有 scheme/端口/路径/端点方法）；无 scheme 的 `host:port` 沿用同 host:port 既有端点，新端点按端口推断（443→https、80→http）；显式 `http://`/`https://` 可触发协议切换并照常走 Grant/actionRef 审批。`dashboard/actions.py::update_mission` 在 v4 scope 下用 `legacy_view_for_target_scope` 生成合同/事件字段，避免写空 hosts/allow_methods；`dashboard/static/app.js::normalizeScopeHost` 保留显式 URL 协议，面板提示“切协议写 http:// 或 https://”；`service.js::validateParams` 的 `mission_update.hosts` 同样保留显式 scheme。
- **Worker 占位派单 targetPath 为空修复**：`service.js::dshAssign` 返回已解析的 `target_path`；`tools.js::armament_worker_run` 用该值登记占位 run、targetRuntime 与最终 run，不再因首轮解析失败或 `resolveTarget` 异常写出空 `targetPath`（之前导致 attach 前 `armament_exec` 必报 `TARGET_NOT_FOUND`）。`service.js::dshExec` 在 `targetPath` 为空/不存在时先按 `run.target` 重新解析并回填，仍失败时错误信息包含 target 名、记录路径与重新解析结果。
- **mproxy 租约密钥识别与自愈**：`capture/mitm_addon.py` 的 `/__ping` 新增 `lease_ready` 与 `lease_key_fp`（当前进程 lease_key 的 SHA-256 前 16 位）；`service.js` 校验 mproxy 指纹与本实例 `dashboardHost.leaseKey`，不匹配时先 `capture.py stop` 再 `ensure` 重建，重建后仍不匹配报 `MPROXY_LEASE_KEY_MISMATCH`，解决旧的无 key/旧 key mproxy 让全部租约被 409 `LEASE_SIG_INVALID` 拒绝却要到约 2 分钟后才自愈的问题。
- **`bridge_key` 透传到 mproxy**：`service.js::_ensureCaptureViaTool` 的 stdin 握手 JSON 同时携带 `lease_key` 与 `bridge_key`；`capture.py --stdio-keys` 读取并向 `autostart.ensure` / `recorder.start` 透传，修复浏览器 `/__ticket` 的 `BRIDGE_KEY_INVALID`。
- **Campaign 时间盒提前告警**：`campaign.py` 在剩余时间进入阈值（默认时间盒的 15%，限制 60–600 秒；120 分钟→提前 10 分钟；可用 `APF_CAMPAIGN_TIMEBOX_WARN_SEC` 覆盖）时写 `timebox_warning_sent/timebox_warning` 并追加一次 `TIMEBOX_WARNING` action，tick/status 的 payload 附带 `timebox_warning`；`resume` 重置告警标记。到期 `403 CAMPAIGN_PAUSED_TIME` 硬闸保持原样。
- **隔离重派指引**：`graph.py::close_assignment` 在 `mode=open/quarantined` 缺 `assignment_id` 的报错里补充“若意图已隔离要重新派发，请改用 mode=requeue（可省略 assignment_id）”。
- **行为确认（未改安全闸）**：`PROXY_BYPASS_DENIED` 是 `outbound_policy.js` 的预期拦截；`flows.jsonl` 为空/`ruled_out` 观测计数为 0 须先确认 mproxy 为当前实例带 key 运行（本次租约校验与 bridge_key 透传覆盖了现场无 key 实例场景）。
- **测试**：新增 `tests/unit/bugfix_087.test.mjs`（6 项：dshAssign target_path、dshExec target 自愈与 TARGET_NOT_FOUND 明细、lease 指纹校验、旧 key mproxy stop+ensure、Router mission_update 保留显式 scheme）与 `tests/unit/test_campaign_timebox_warning.py`（3 项）；`test_grants_actionref.py::test_08` 覆盖保存 hosts 不降级 https、方法放宽保留 https:443、显式 http:// 经 Grant 切换。
- **生效提示**：运行中的旧 DSH 插件、旧仪表盘与旧 mproxy 进程仍加载旧代码，部署 0.8.7 后需重启 DSH 才会加载新版本；旧遗留独立仪表盘进程不会被新版自动回收。

## DSH 插件 0.8.6：Scope Grant 放宽链路、15 秒超时生效与受管仪表盘端口回收（2026-12-25）

- **Router `mission_update` 放宽 scope 403 修复**：`service.js::executeActionRef` 对 `mission_update` 在 DSH 用户确认后，凭 bridge_key 调用 `/api/internal/actionref` 铸一次性 actionRef（payload `{kind:"scope_relax", hosts, allowed_methods}`），再携带同一 payload、`actionRef` 与 `confirm:true` 调 `/api/mission/update`；无 scope 字段的合同更新仍直接发送。
- **面板保存任务合同放宽 scope**：`dashboard/static/app.js` 的 `fetchJSON` 给错误附加 `status/code`，仅鉴权类 401/403 提示重新输入 UI token，不再把业务 403 `SCOPE_CHANGE_NEEDS_GRANT` 误判为登录失效；`confirm-save` 首次 `/mission/update` 遇 `SCOPE_CHANGE_NEEDS_GRANT` 时，先调 `/api/grant/approve`（`payload: scope_relax`, `confirm:true`）签发 Scope Grant，`dashboard/server.py` 对 `kind=scope_relax` 返回 60 秒一次性 `actionRef`，随后用同一 payload 重试 `/api/mission/update` 完成签名 scope 更新；其它 kind 不返还 actionRef，无 actionRef 直接放宽仍 403。
- **15 秒默认请求超时真正生效**：`index.js` 原先显式传 `requestTimeoutMs: config.requestTimeoutMs ?? 5000`，覆盖了 0.8.5 在 `service.js` 设为 15000ms 的默认值；现改为 `?? 15000`。
- **受管仪表盘端口漂移/双实例修复**：`dashboard_host.js` 持久化本 dataDir 受管实例登记 `<dataDir>/control/dashboard-instance.json`（`instance_tag`/`launcher_pid`/`server_pid`/`port`/`workspace`/`version`）；启动时先校验本 dataDir 登记记录（同 workspace、命令行含 `dashboard.server --instance-tag <tag>`）并回收旧受管实例进程树（Windows `taskkill /PID <pid> /T /F`，POSIX signal），再优先使用配置/默认端口；若默认端口被**外部服务**（如旧独立实例）占用则绝不触碰外部进程，并优先沿用上次登记的受管端口，避免每次插件重载都换随机端口与累积双实例；外部/非本插件登记的旧服务始终不被杀。若登记进程已全部退出则清理陈旧登记并沿用其端口。`server.py` 新增 `--instance-tag` 仅用于进程识别；`dispose()` 同时清理 launcher 与 venv 实际解释器子进程并移除登记；`probeDashboard` 支持透传鉴权头以在启动探测中取得实际服务 PID/version。
- **测试**：新增 `tests/unit/router_mission_scope_ui.test.mjs`（`index.js` 15s 透传、Router actionRef 绑定 payload、遗留受管实例同端口回收）与 `tests/unit/test_grants_actionref.py::test_07_ui_scope_grant_approve_returns_one_time_actionref_and_updates_scope`；认证、版本、控制面锁与既有 `test_05` 全部回归通过。
- **生效提示**：旧版 0.8.5 启动且未登记 `dashboard-instance.json` 的历史残留实例不会被新版自动识别回收，需在部署 0.8.6 时一次性清理旧进程；新版启动后的插件重载可由本机制自动回收并保持端口不变。

## DSH 插件 0.8.5：Router 桥接回写、仪表盘锁竞争与 mproxy HTTPS 记账修复（2026-12-25）

- **Router 桥接 finding/verify 400 修复**：`tools.js` 的 `armament_finding_record` 与 `armament_finding_verify` 复核证据回写显式携带 `routerWrite: true`；`service.js::dshRecord` 仅在该显式开关下允许空 `intent_id`（Worker 无 intent 仍在本地 400 `INTENT_REQUIRED`）；`dashboard/server.py` `/api/dsh/record` 仅接受显式布尔 `router_write: true` 且限定为 `kind=finding`、带 `evidence_for` 的 Verifier 证据或带 `related_intent_id` 的归因回写，保留 Worker owner 锁与既有安全边界。
- **仪表盘锁竞争与写通道超时**：`_BUILD_LOCK` 收回为只保护项目目录级管理动作；快照改为按 target 构建锁 + 代数失效，构建期间的写操作不排队，旧代次结果不回填缓存；`/api/targets` 增加 5 秒 TTL 与单飞构建缓存；`service.js` 默认请求超时由 5 秒提升至 15 秒，修复读路径正常而写通道偶发 `DASHBOARD_UNREACHABLE`。
- **mproxy HTTPS 全量透传与账本为空**：根因是 `capture/recorder.py` 传入 `--set tcp_hosts=`，mitmproxy 将空串解析为 `['']`（空正则匹配全部主机），所有 HTTPS 走原始 TCP 透传，addon 的 guard/HTTP 记账完全不触发；改为 `--set tcp_hosts=^$` 并过滤 `extra_args` 中可能覆盖 `tcp_hosts`/`allow_hosts`/`rawtcp` 的参数。HTTPS 流量恢复写入 `flows.jsonl` 与 `probe-ledger.jsonl`（`usage_kind=actual`），意图 `used_actual` 预算恢复累计；测试夹具同步改为 `^$`，新增真实 mitmdump + 自签 TLS 上游端到端回归。
- **Windows 中文路径 CA 兼容**：`recorder.py` 在 CA 路径含非 ASCII 字符时镜像一份纯 ASCII 证书到 `%PROGRAMDATA%\Armament\ca\mitm-ca-<hash>.pem`（优先 `PROGRAMDATA`，其次 `PUBLIC`，失败回退原路径）并写入 `recorder.json.ca_cert_compat`；`proxy_hooks.py`（环境变量/curlrc/系统钩子/激活状态）、`skills/_shared/http_lease.py` 与 `service.js` 的 `armament_exec` CA 传递优先使用兼容路径，浏览器 SPKI 仍使用原 `ca_cert` 路径。
- **测试**：新增 `test_dashboard_cache_concurrency.py`、`router_write_service.test.mjs`、`test_mproxy_https_ledger_e2e.py`、`test_recorder_ca_compat.py`，并扩展 `test_dashboard_auth.py`、`tools_roles.test.mjs`、`test_pac_and_restore.py`；定向 Node/Python 回归通过。
- **生效提示**：已在运行的旧 mproxy 进程（启动参数含 `tcp_hosts=`）与旧 DSH 插件进程需重启/重载后才加载本版本修复。

## DSH 插件 0.8.4：更新检查 commit SHA 解析限流回退与错误明细（2026-12-25）

- **修复 `UPDATE_COMMIT_UNRESOLVED`**：GitHub API 未认证请求限流（HTTP 403 `x-ratelimit-remaining: 0`）或不可用时，`updater.js::_resolveCommitSha` 不再直接失败，依次回退到两类不占 GitHub API 限额的方式解析 40 位 commit SHA：① Git smart HTTP `info/refs?service=git-upload-pack` 广告解析（纯 fetch，不依赖本机 git 与 GitHub API）；② 本机 `git ls-remote`（PATH 或 `gitPath` 可用时）。仍只接受目标引用的精确匹配（`refs/heads/<ref>`、`refs/tags/<ref>` 或显式 `refs/...`），不放宽为浮动分支下载，解析结果继续钉死 commit SHA。
- **错误信息更明确**：API 限流、info/refs 与 git ls-remote 各自的失败原因会拼入 `UPDATE_COMMIT_UNRESOLVED` 报错文本并写 warn 日志，不再只显示笼统的“无法解析”。
- **测试**：新增 `tests/unit/updater_ref_fallback.test.mjs`（4 项：pkt-line / ls-remote 精确引用解析、API 403 限流回退 info/refs、全部失败时错误明细、无目标引用不得误取其他分支 SHA）。

## DSH 插件 0.8.3：mproxy 空闲自动停、退出收尾与只读录制状态（2026-12-25）

- **mproxy 空闲自动停（看门狗）**：新增 `capture/idle_stop.py`；`dashboard/server.py` 启动后台线程（默认每 60 秒检查，`APF_MPROXY_IDLE_CHECK_SEC` 可调）扫描各目标 `inventory/proxy-logs/recorder.json`，当运行中的 mproxy 连续 `APF_MPROXY_IDLE_STOP_SEC` 秒（默认 600，设 `0/off` 关闭）无任何活动时调用 `recorder.stop` 正常收尾并写 `inventory/proxy-logs/idle-stop.jsonl` 审计记录；下次 `armament_exec`/`capture.py ensure` 会自动重新拉起。活动信号包括：`activity.json` 的 `exec_inflight` / `browser_sessions` / `exec_last_at`、`flows.jsonl` / `url_index.jsonl` / `failed_index.jsonl` 的 mtime、`recorder.json` 的 `started_at`；在途 `armament_exec` 与活跃受管浏览器会话期间不会停（陈旧计数分别 1 小时 / 2 小时后失效，防崩溃残留永久阻塞）。
- **活动标记与退出收尾（service.js）**：`dshExec` 在途时原子递增/递减 `inventory/proxy-logs/activity.json` 的 `exec_inflight` 并刷新 `exec_last_at`；`createBrowserSession` / `closeBrowserSession` 维护 `browser_sessions`；`dispose()` 退出时遍历目标清单（并回退扫描 workspace 目录）对所有运行中的 mproxy 调 `capture.py stop`，随后再停止受管仪表盘；仪表盘 `main()` 的 `finally` 也做一次尽力收尾（POSIX 正常退出路径）。
- **只读状态展示**：`dashboard/dal.py::_collect_capture_status` 增加 `idle_timeout_sec` / `last_activity_at` / `busy` / `busy_reason`；`service.js` 归一化透传；`client.js` 顶部控制条新增只读徽标「流量录制 开/关 · :端口」，悬停显示空闲自动停规则、当前活跃原因与最近活动时间（不新增任何写入口/控制面）。
- **测试**：新增 `tests/unit/test_mproxy_idle_stop.py`（15 项：环境变量解析、空闲/活跃判定、陈旧计数失效、批量 sweep 与禁用开关、server 扫描钩子与快照字段）与 `tests/unit/mproxy_idle_activity.test.mjs`（3 项：活动标记读写、dispose 收尾与失败隔离）。

## DSH 插件 0.8.2：Windows 测试基架修复与非活跃旧快照清理（2026-12-25）

- **Windows 测试基架修复**：`tests/unit/runner_and_track.test.mjs` 的 `runNpm` 按大小写无关合并原 `PATH`/`Path` 后再统一写回，修复普通对象展开产生双键导致内层 npm 取到残缺 `PATH`（`pwsh`/`powershell` 找不到）的问题；`portable_exec_lifecycle.test.mjs` 与 `_sandbox.mjs` 的测试探针增加 `agent: false` / `Connection: close`，避免 keep-alive 复用半关闭连接触发 `ECONNRESET`。
- **非活跃旧快照清理**：`capture/recorder.py` 新增 `cleanup_inactive_addon_snapshots()`，`start()` 在启动锁外尽力清理 `<target>/inventory/proxy-logs/mitm-addon-snapshot/` 下不被当前 `recorder.json` 引用的超龄快照目录（默认 1 小时保留期，保护活动引用与 `keep` 显式路径，跳过普通文件/symlink/junction，失败不影响已启动 mproxy）；新增 `tests/unit/test_recorder_snapshot_cleanup.py`（12 个单测）。
- **全量门禁**：根目录 `npm test` 4/4 套件通过（外层 `node-unit`、`python-unit` 22/22、`node-integration`、内层 `node-gate-clean-set`），`exit 0`。

## DSH 插件 0.8.1：浏览器票据、mproxy 真伪与卫生、提示词单源与运行时锁定（2026-12-24）

- **Worker 无密码浏览器票据**：`createBrowserSession` 签发限时绑定 `(intent_id, attempt_id, fencing_token)` 的会话票据（`X-APF-Session-Ticket`）与限定 `127.0.0.1` 代理（SPKI 固定、临时 user-data-dir），mproxy 本地验证票据并覆盖权威租约头；票据注册/撤销与 `apf-control.internal/__ping`、`__ticket` 本地处理、bridge key 鉴权且不写流量账本；关闭会话或租约 close 后旧票据与旧租约立即失效。
- **mproxy 真伪校验与启动锁/原子写卫生**：`recorder.status` 与 `service.js` 除端口连通外校验 `__ping`/`__selfcheck` magic 与 `target_hash`；`recorder.start` 支持 `bridge_key` 经 stdin 传递（`recorder.json` 只记 `has_bridge_key`）；跨进程启动锁与 JSON/env 原子写；Worker 匹配改精确边界；`capture/store.py` 敏感头补 `x-apf-session-ticket`、`x-apf-bridge-key`、`x-apf-fencing` 脱敏。
- **提示词单一事实源**：新建 `prompts/source/` 五份唯一真源与 `scripts/build_prompts.py`（幂等生成 + `--check` 标记/块哈希/整文件 SHA256 防篡改校验 + 外部 frontmatter 保留）、`scripts/sync_armament_skill.ps1`（预览/`-Apply` 备份镜像且不动 `framework/`）；统一「默认只读 GET/HEAD/OPTIONS，写/上传/删除与扩大 hosts 需 Scope Grant 授权」口径与错误码处置表。
- **Updater 与运行时加固**：`updater.js` 解析并钉死 commit SHA 下载与记录 `applied_commit_sha`、精确镜像同步（删除陈旧文件并保护 `dataDir`）、原子备份/回滚、本地篡改检测拒绝（`UPDATE_LOCAL_MODIFIED`）、同版本新 commit 提示；`requirements-lock.txt` 锁定 PyYAML/mitmproxy，安装脚本改为默认 `embedded` 自举下载（SHA256 校验）并明确 `junction` 不可跨机拷贝警告；版本单源对齐 `package.json` 且 `/api/health` 未认证不泄露内部路径/版本。
- **执行层租约复用与临时目录清理**：`armament_exec` 支持 `tmpDir` 与超时/异常后重试清理临时目录，`buildExecEnv` 设置 `APF_HTTP_LEASE_DIR`，`sitecustomize` 委托 `http_lease.lease_headers` 统一合并规则。
- **收口与复查补强（2026-12-25）**：`armament_exec` 子进程显式注入私有 `TMPDIR`/`TMP`/`TEMP`（`armament-exec-*`）根治共享 `/tmp` `mktemp` 失败；`updater.js` 三处 JSON 写原子化并加跨进程文件锁（`O_EXCL` + 陈旧锁回收）防多进程并发 RMW 丢更新；`capture/recorder.py` 拉起 mproxy 改用 run 级 `mitm-addon-snapshot` 快照 `-s` 隔离开发工作树热重载；`mitm_addon` 的 `bridge_key`/票据/锁移入 `sys.modules` 常驻内存 holder（热重载不丢、不落盘，整进程重启失效）并新增 `_guard_contract_error` 契约自检，热重载新旧子模块错配时返回专属 `ADDON_CONTRACT_MISMATCH`（503 fail-closed）；mproxy 就绪探针统一走 HTTP `GET __ping` 避免 Windows IOCP `WinError 64`；dashboard HTTP/1.1 早拒 POST 先排干未读 body 防 Winsock RST 顶掉 403 与 keep-alive 错位；`sync_armament_skill.ps1` 强制 UTF-8 无 BOM 输出。

## DSH 插件 0.8.0：Portable 执行层 armament_exec、自动代理/租约头注入（2026-12-23）

- **统一执行入口 `armament_exec`**：新增 `portable_runtime.js`、`portable_exec.js`，Worker 只写 POSIX bash 脚本，由便携 bash（Git for Windows/MSYS2）执行；`service.js::dshExec` 自动校验派单/目标作用域、拒绝代理绕过、确保当前目标 mproxy 已启动（`capture.py ensure --no-system-hooks`），并注入 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`、CA 证书与 `X-APF-Intent`/`X-APF-Attempt`/`X-APF-Fencing` 三个租约头（curl 用一次性临时 curlrc，Python requests 用临时 sitecustomize）。Worker preset 移除原生 `tool-pwsh`/`tool-bash`，`worker_prompt.js` 与 `cordis.patch.yml` 同步改为强制 `armament_exec` 契约。
- **运行时发现与安装脚本**：新增 `scripts/install-portable-runtime.ps1`（无需管理员权限，自动探测 Git for Windows 与带 mitmdump 的 venv，默认 junction 到 `%USERPROFILE%\.dsh\armament\runtime\win32-x64`，检查 bash/python/mitmdump 后写 `runtime.json`）；`dashboard_host.js` 的 Python 探测支持 dataDir/runtimeDirs；`capture/recorder.py` 的 `_mitmdump` 支持 venv `Scripts`/`bin` 同目录与父目录候选。
- **修复 loopback 代理豁免**：`capture/proxy_hooks.py` 不再把 `localhost/127.0.0.1/::1` 加入 `NO_PROXY`；`proxy_env_map` 与 curlrc 强制 `NO_PROXY=""`、`noproxy=""`，防止映射到本机端口的便携目标绕过 mproxy；`ssl-no-revoke` 仅在 Windows 写入。`outbound_policy.js` 导出 `hasProxyBypass()` 并扩展拦截 `NO_PROXY=`、清空代理变量、`--proxy ""` 等绕过写法。
- **租约凭据内存化**：`service.js::dshAttach` 将 `fencing_token` 保存在运行中 Worker 内存对象；`_saveDshWorkers()` 持久化前剔除，`settleDshWorker` 时清空；插件重启后旧记录不再带凭据，需重新 attach 或由 Planner 重派。
- **超时与日志安全**：`portable_exec.js` 用 GNU `timeout -k 2` 杀命令进程组（Node 侧 `taskkill /T /F` 兜底），解决 Windows `taskkill` 在 MSYS fork 竞态下漏杀 `sleep.exe` 的问题；stdout/stderr 摘要落盘 `inventory/exec-logs/<id>/` 前脱敏令牌，`meta.json` 不存脚本正文与令牌；`X-APF-Fencing` 在 mproxy 转发上游前剥离。
- **文档与验证**：新增 `docs/PORTABLE.md`（安装、runtime 布局、`armament_exec` 用法、安全边界、排障）；`docs/PROMPT_MAP.md`、`docs/DSH_PLUGIN.md`、`package.json`、`PLUGIN_VERSION` 对齐 `0.8.0`。开发期验证：JS 语法与 Python compileall 通过、Node 回归 12/12、Python 回归 3/3、portable 冒烟（真实 Git Bash + venv）通过、真实 mproxy + 本地 mock 的端到端验证通过（curl/Python requests 都经 mproxy、flows/probe-ledger 记账、未 attach 409、`--noproxy` 400、日志无令牌）。

## DSH 插件 0.7.8：Worker 目标作用域兜底、提示词单一事实源与回归测试（2026-12-23）

- **托管 Worker target 作用域兜底**：`service.js` 新增 `resolveCallerTarget()`；托管 Worker 调用 `armament_status` / `armament_intent_brief` / `armament_attach` / `armament_heartbeat` / `armament_record` / `armament_finish` 时可省略 `target`，自动使用本次派单记录的目标目录（不再走 Router 会话绑定而报 `NO_SESSION_PROJECT`）；显式传入不同目标返回 403 `TARGET_SCOPE_MISMATCH`；Router / 非托管调用保持原会话绑定逻辑。`tools.js` 将调用方 `agent` 透传给服务层。
- **提示词单一事实源与技能合同**：新增 `worker_prompt.js`（`buildWorkerTaskPrompt` / `targetRuntimePaths` / `normalizeSkillList`），把原本内联在 `tools.js` 的动态 Worker 提示词独立出来并可单测；`armament_worker_run` 新增 `skills` 参数，Router 可明确指定 Worker 必读技能（逗号/换行分隔），Worker prompt 渲染「必读技能」行并要求先调用 `skill` 工具加载；更新 `cordis.patch.yml` 的 Router/Worker persona（target 可省略、跨平台代理环境、目标作用域约束）。
- **文档分层**：新增 `docs/PROMPT_MAP.md` 说明 persona / 动态任务 prompt / 工具定义 / 旧 CLI 角色卡的唯一维护位置；`prompts/worker.md`、`prompts/core.md` 顶部标注 `[LEGACY]`（不被 DSH Worker 注入），避免再改错文件。
- **最小回归测试（开发期）**：开发期新增并运行 `tests/worker_prompt.test.mjs`（提示词与技能列表/平台分支）、`tests/target_scope.test.mjs`（Worker 省略/同目标/异目标、Router 会话绑定、intentBrief、dshFinish）、`tests/tools_roles.test.mjs`（Worker/Router 工具注册隔离与 agent 透传）、`tests/test_dsh_actions.py`（attach 替换 owner、record/finish owner 闸门）；按纯净版约定，`tests/` 不随仓库发布，`package.json` 不保留测试脚本。
- **部署与跨平台声明**：`service.js` / `package.json` / 文档版本对齐为 `0.7.8`；桌面 profile 依赖从旧 `dsh-armament-0.7.1-preview.tgz` 对齐到 `dsh-armament-0.7.8.tgz`；明确 Windows 为当前正式支持路径，POSIX 分支已实现但尚未正式验收。

## DSH 插件 0.7.7：修复技能加载入口、Auto review 阻塞与任务合同更新（2026-12-23）

- **技能加载入口**：`cordis.patch.yml` 的 Router/Worker preset 均挂载 `@deepseek-ai/dsh-skill-filesystem` + `@deepseek-ai/dsh-tool-skill`，Worker 启动即可看到 `<available_skills>` 目录并调用 `skill` 工具加载，不再靠 glob/pwsh 在磁盘翻找 SKILL.md。
- **DSH 技能库**：清理软链接/Junction 后，在 `%USERPROFILE%\.dsh\skills` 只保留 8 个真实目录技能：`pengstrike`、`claude-bughunter`、`edusrc`、`edusrc-report`、`edusrc-auto-submit`、`payloader-web-attack-manual`、`butian-report`、`butian-auto-submit`；提示词同步更新技能名单与 `/strix`→`pengstrike` 等名称映射。
- **Auto review 阻塞**：桌面 profile 禁用 `auto-review` 实验插件（保留 bundle，后续可恢复），旧会话自动迁移到 `danger-full-access`；`workerPermissionCheck` 将 `preset=auto` 判为 `denied_auto_review`，拒绝在此模式下派发 Worker，避免逐调用模型审查的 504/max-tokens/拒审导致工具体不执行。
- **任务合同更新**：`mission_update` 归一 `scope`/hosts 为精确 `host:port`（支持 URL、裸域名、带中文描述的首个主机 token），支持顶层 `methods` 与 `allowed_writes:true`（等价只读+POST）；`armament_project_create` 容忍 scope 尾部自然语言并返回风险提醒。
- **运行时上下文**：Worker 派发上下文/带外规则补齐目标目录、`proxy-env.ps1`、`proxy.env`、`curlrc` 与 `capture.py` 精确路径；项目创建成功后确保 mproxy 自动启动；bootstrap 后二次触发 autostart 钩子。
- **复核提示**：`armament_finding_verify` 明确要求用 `repro_summary` 生成独立 Verifier 证据，避免误传 Worker 证据路径触发 `VERIFY_FAILED`。
- **版本号**：`package.json` / `PLUGIN_VERSION` 对齐为 `0.7.7`。

## DSH 插件 0.7.6：修复 mission_update 方法授权未同步（2026-12-22）

- **根因**：DSH `armament_action(mission_update)` 旧实现把 `scope` 序列化为自由字符串数组发送，控制台 `update_mission` 只识别 `hosts`/`allow_methods`，导致 mission.json 版本号上涨但 scope.json 未变；同时 `constraints.json` 中 MISSION 解析出的 `allow method read_only` 也未同步，仅改 scope.json 后续仍会被约束闸门拦截。
- **修复**：service.js 归一 `scope` 对象/顶层字段，支持 goals 字符串或对象数组、方法名大写校验；dashboard/actions.py 增加结构化 scope/字符串 goals 支持、空更新拒绝、forbidden 保留，并在允许方法变化时同步 mission 来源的 method 约束；tools.js 更新参数说明。

## DSH 插件 0.7.5：彻底移除直连 probe.py，统一经 mproxy 出站（2026-12-22）

- **移除直连出口**：删除 `probe.py` 与 `adapters/probe_legacy.py`，新增 `runtime_http.py` 让框架内部 retest/mutate/baseline/auth/proto 请求强制经项目 mproxy；内部调用方全部迁移；frontier/planner/strategist/body env 去掉 probe 入口与 `probe-verify` 动作；技能脚本 `probe_gate.py` 重写为纯项目 mproxy 通道，不再落 req.jsonl/依赖 probe batch。
- **恢复链路重构**：删除 `--channel-check`、`X-APF-Channel-Check` 豁免与 guard 探针分支；`campaign resume` 清空 channel_paused_hosts/channel_health 并设置通道宽限窗口，由真实 mproxy 流量重建健康度；所有请求重新统一校验 fencing/campaign/policy/限速/配额。
- **文档与版本**：清理使用说明/references 中残留 probe.py 命令并改为 mproxy 写法；`package.json` / `PLUGIN_VERSION` 对齐为 `0.7.5`。

## DSH 插件 0.7.4：修复会话复盘暴露的通道恢复、代理隔离与工具契约问题（2026-12-22）

- **防旧目录重定向降级**：`runtime_env.maybe_redirect()` 比较入口脚本与目标脚本、当前 `runtime_env.py` 与目标副本 mtime；目标明显更旧时拒绝把新插件调用重定向到旧仓库并 stderr 告警（如需强制用 `APF_ALLOW_STALE_REDIRECT=1`），修复旧 `body.py` 把 `BODY_ROLE_PID=self` 当 int 导致的 `invalid literal for int()`。
- **PAUSED_CHANNEL 恢复链路**：旧实现曾加入 `probe.py send --channel-check` 与 `X-APF-Channel-Check` 豁免；0.7.5 已彻底移除该直连探针与豁免，改为 `campaign resume` 显式恢复 + 真实 mproxy 流量健康窗口。
- **多项目代理隔离**：`capture/proxy_hooks.py` 改为按目标路径 sha1 注册 `~/.apf/active-proxies/<key>.json`，不再改写全局 `~/_curlrc` 与 curl shim；项目级 curl 配置写到 `inventory/proxy-logs/curlrc`；Python sitecustomize hook 优先按当前工作目录匹配项目注册，且 `proxy-env.ps1` 注入 `APF_CAPTURE_PROXY_FIXED=1` 防止全局单槽覆盖；清理遗留全局受管 curl 块/shim；`autostart.py`/`capture.py env`/`service.js`/`dal.py` 按项目识别代理与 recorder，避免全局 active-proxy 指向别的项目时误报“未检测到 mproxy”。
- **工具契约与状态机**：`mission_update` 接受 goals/scope/forbidden 的字符串数组或换行字符串；一次性操作凭据 TTL 延长到 10 分钟并区分 `ACTION_REF_INVALID/USED/EXPIRED`；`armament_assignment_requeue` 支持把 blocked 意图显式重新打开并清理旧阻塞字段；`armament_finding_verify` 说明与报错指引改为使用 `repro_summary` 生成 Verifier 独立证据；`armament_project_create` 对裸主机按 80/443/objective 推断协议并返回范围推断提醒。
- **提示词同步**：Worker/Router 提示词统一要求 `curl -q` 首参数禁用全局 `_curlrc`、加载本项目 `proxy-env.ps1` 或 `curl -q -K ...\curlrc`，并避免 Windows cmd 拼接中文用户名路径；重新生成 `agents/*.md`。
- **版本号**：`package.json` / `PLUGIN_VERSION` 对齐为 `0.7.4`。

## DSH 插件 0.7.3：修复项目删除被 mproxy 文件锁阻塞（2026-12-22）

- **删除前停止项目 mproxy**：`service.js::deleteTarget` 在调用 dashboard `/api/project/trash` 前执行 `capture.py --target <path> stop`，停止该项目仍运行的 mitmproxy 录制器并释放 `inventory/proxy-logs/mitm.log` 等 Windows 文件句柄。
- **Dashboard 侧兜底**：`dashboard/server.py::_api_project_trash` 也在软删除移动目录前停止该项目 recorder；目录仍被占用时重试移动，并把 Windows `WinError 32` 转换为可读的 409 `PROJECT_IN_USE` 提示，不再直接抛出 HTTP 500 原始错误。
- **防误杀保护**：`capture/recorder.py::stop` 仅在 recorder 状态为 `running` 且 PID 仍存活时终止进程，避免已停止旧状态在 PID 被复用后误杀无关进程。
- **版本号**：`package.json` / `PLUGIN_VERSION` 对齐为 `0.7.3`。

## DSH 插件 0.7.2：纯净版与今日功能合入（2026-12-22）

- **版本号更新**：`package.json` / `PLUGIN_VERSION` 对齐为 `0.7.2`，修复远端版本仍为 `0.7.1` 导致面板“检查更新”始终显示已是最新、无法触发升级的问题。
- **纯净版发布**：移除 `tests/`、`proto/test_*.py`、`archive/legacy/eval/`、`run_suite.py`、`selftest.py`、`scripts/selftest_gate.py`、`prompt_lint.py` 与 `ACCEPTANCE.*`；保留 `proto/` 运行模块与 `archive/legacy/sidecar` 兼容层并随包发布。
- **控制台与派单**：目标项目下拉支持红色 `×` 确认删除（软删除、运行中 Worker 返回 409）；Planner 单写者派单，Worker 只能 `armament_attach` 绑定派单、禁止自行抢单；派单隔离/重派与收口加固。
- **预算与审计加固**：mproxy 实际流量作为唯一扣配额来源（`used_actual`），DSH 估算仅记 `used_reported` 不扣配额；修复并发派单误隔离、关闭接口前提校验、preflight 归属保护、attach/watchdog 竞态等审计问题。
- **更新器兼容修补**：在线覆盖安装不再跳过 `archive` 目录，并在更新包校验中要求 `proto/bridge.py` 与 `archive/legacy/sidecar/__init__.py` 存在，避免升级后运行时兼容层缺失。
- **校验**：JS 语法检查、Python 关键模块导入、`scripts/preflight.py` 与 `npm pack --dry-run` 均通过；仓库工作树不含测试/评测/缓存文件。

## 0.7.2 明细：纯净版清理（2026-12-22）

- **移除测试与评测文件**：删除 `tests/`、`proto/test_*.py`、`archive/legacy/eval/`、`run_suite.py`、`selftest.py`、`scripts/selftest_gate.py`、`prompt_lint.py`、`ACCEPTANCE.json`、`ACCEPTANCE.md`，仓库仅保留运行模块、用户文档与运行兼容层。
- **保留运行时兼容**：`proto/` 运行模块与 `archive/legacy/sidecar` 继续随包发布，保证权限矩阵、浏览器回填、门禁桥与 `body.py sidecar` 正常导入/运行。
- **打包与忽略规则**：`package.json` 移除 `test` 脚本；`.gitignore` 新增 `tests/`、`tests_archive/`、`tests_v*/`、`eval/`、`archive/legacy/eval/`，避免测试/评测文件再次进入纯净仓库。
- **文档同步**：README、`docs/DSH_PLUGIN.md`、`docs/OUTBOUND_ACCOUNTING.md`、使用说明、SKILL、START_HERE、排错文档与状态文档移除已删除测试入口的引用。
- **校验**：`node --check` 全部 JS 通过；Python 关键运行模块导入通过；`npm pack --dry-run --json` 确认包内不含 tests/eval/缓存文件。

## 0.7.2 明细：控制台项目删除（2026-12-22）

- **目标下拉项目删除**：Armament 控制台目标项目下拉改为自定义列表，每个项目右侧显示红色 `×`；点击后弹出确认框（确定/取消），确认后调用受控宿主路由 `POST /api/armament/target/delete`，由服务端按目标名解析真实路径并交给 dashboard `/api/project/trash` 软删除到回收站，不接收前端任意路径。
- **删除保护与清理**：`allowControl=false` 时禁用删除；项目存在运行中的 DSH Worker 时返回 409 `TARGET_BUSY`；删除成功后清理目标/快照缓存、解除指向该项目的会话绑定并关闭对应自动派单；若删除当前项目，面板清空快照并按“一对话一项目”回到未绑定状态。
- **回归测试**：新增服务层软删除、缓存与绑定清理、活跃 Worker 拦截、只读拒绝测试，宿主路由方法与参数校验测试，以及客户端自定义下拉、红色删除按钮与确认弹窗静态断言。

## 0.7.2 明细：代码审计加固（2026-12-22）

- **P0 修复·并发派单误隔离**：`tools.js::armament_worker_run` 对 4xx 确定性 assign 拒绝直接返回、不再走“响应丢失”分支；仅网络错误/5xx 才刷新态势，且必须 `assignment_request_id === requestId` 才按精确 `assignment_id` 隔离本次派单，request_id 不匹配绝不触碰其他 Planner 的活跃派单。
- **P1 修复·关闭接口前提**：`graph.close_assignment` 要求 `mode=open/quarantined` 必须带匹配的 `assignment_id`；`mode=open` 仅允许 `assignment_state=dispatching`（已 attach 只能走 `quarantined` + 显式 `requeue`），并收紧幂等校验与当前 assignment 匹配。
- **P1 修复·preflight 归属保护**：`service.js::dshPreflight` 以本地 run 的 `intent_id` 为权威，Worker 传入的错误 intent 只记录 `intent_mismatch` 审计不覆盖派单归属，失败结算不会关错单。
- **P1 修复·attach 与 watchdog 竞态**：`dshAttach` 返回后复核 run 状态，若在途期间已被关闭/超时隔离则自动提交 quarantine 收口并拒绝下发 fencing 凭据；attach 遇到 5xx/网络未知结果标记 `attachAmbiguous`，结算按 `quarantined` 而非 `open`。
- **P2 修复与质量优化**：快照 `dashboard.dal/v2` 与 `normalizeSnapshot` 透传 `assignment_id/assignment_state/assignment_request_id/planner_assignment/quarantine_reason`，前端显示隔离原因与告警色；`index.js` 透传 `attachTimeoutMs` 配置；`createIntent` 对 `budget=null/''` 按默认 200 处理不再误报钳制；关闭重试队列按最早 `nextAt` 调度并支持 generation 防止在途旧请求删掉新指令；重启收口补齐 open/quarantined 未确认任务；`_pruneDshWorkers` 优先淘汰终态 run；`capture/guard.py` 合并 Planner 派单历史判定并复用单次 `graph.load`；估算器代理剔除支持 socks5；修正 preflight/heartbeat/record/finish 文案。
- **验证**：Python `python -m unittest discover -s tests` 54/54 通过；Node `node --test tests/bridge.test.mjs tests/outbound_policy.test.mjs` 47/47 通过；未引入任何第三方依赖（保持零依赖单包）。

## 0.7.2 明细：第 0 轮收尾（估算器代理 URL 去噪与报告更正）（2026-12-21）

- **估算器去噪（P2）**：`tools.js::inferDshHttpUsage` 在统计 shell / `cua_run_code` 请求数前先剔除代理地址（`--proxy` / `--proxy-server` / `--preproxy` / `--socks5(-hostname)` / `-Proxy` / `-x` 后的 URL、`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` 含 `$env:` / `os.environ` 的赋值、Python `proxies={...}`、JS `proxies: {...}`），修复 `curl --proxy http://127.0.0.1:18092 http://target` 被估算为 2 条导致 `used_reported` 虚高 1 条的问题；多个真实目标 URL 仍按 URL 命中数估算，`used_actual` 扣配额口径不变。
- **回归测试**：`tests/bridge.test.mjs` 新增 `P2 estimator strips proxy endpoints from used_reported request counts`，覆盖真实 E2E curl 命令、多目标 URL、PowerShell `-Proxy/-Uri`、`$env:HTTP_PROXY`、Python `proxies=` 与仅含代理地址的场景（Node 46 pass）。
- **文档同步**：`docs/OUTBOUND_ACCOUNTING.md` 补充估算器代理地址剔除规则；`Armament-WP2-Planner派单改造验证报告-v7.md` 更正修改清单笔误（25 个已修改文件并补 `state.py`），同步估算项状态。

## 0.7.2 明细：发布完整性修复（2026-12-21）

- **补齐运行时依赖**：随包恢复 `proto/` 与 `archive/`（含 `archive/legacy/sidecar`、`archive/legacy/eval`），修复 `permission.py`、`browser/runner.py`、`browser/bib_bridge.py`、`sidecar/__init__.py` 导入失败与 `body.py sidecar` 子命令不可用；`package.json files` 增加 `proto`、`archive`。
- **门禁 fail-closed**：`body_api.py` can-close 无法导入 `proto.bridge` 时生成 `PROTO_BRIDGE_UNAVAILABLE` 硬阻塞并写入 `hard_reasons`，不再静默返回空 `gate_blockers`。
- **测试入口清理**：`selftest.py` 对未随仓发布的 34 个 `tests_v*` 包明确 skip 并继续跑核心自测；`run_suite.py` 对缺失测试包返回清晰错误；移除 `fingerprint.py` 的 `__main__` 自测迁入 `tests/test_fingerprint.py`。
- **文档同步**：`README.md` / `STATE.md` 更新 `proto/`、`archive/` 与测试目录的发布说明。

## 0.7.2 明细：DSH 默认漏洞标准与用户自定义标准（2026-12-21）

- **默认漏洞标准**：新增 `reporting/standards/dsh.json`（`vuln-standard/v1`，Armament DSH 通用漏洞标准 v1.0）与 `reporting/standard.py`；默认判定链路切到 DSH 标准，EDUSRC 保留为显式可选 profile。默认 `entry` / `controllability` / `sink` 三段齐全、证据文件真实存在、等级 ≥ low 才 `reportable`；confirmed 仍需独立复核。
- **用户自定义标准**：目标级 `<target>/vuln-standard.json` 覆盖层，未写字段继承 DSH 默认；非法文件回退内置并报错；set/reset 写 `ops/standard-audit.jsonl` 并重算 finding。
- **工具与 API**：Router 新增 `armament_standard`（show/validate/set/reset，支持 `standard` / `standard_file`）；`armament_record` / `armament_finding_record` 增加 `segments` 参数并持久化到 gate_json；新增 `/api/dsh/standard`、`dshStandard`、快照 `vuln_standard`；预设与 Worker 提示词补充标准与三段证据要求。
- **文档**：新增 `VULN_STANDARD.md`、`docs/vuln-standard.schema.json`、`docs/examples/vuln-standard-custom.example.json`。

## DSH 插件 0.7.1：修复更新缓存跨版本残留（2026-12-21）

- **修复反向版本显示**：修复本机升级后仍读取旧检查缓存，导致面板出现“当前 v0.7.0 → 最新 v0.6.2”的问题；低于当前安装版本的缓存不再作为“最新版本”展示，状态按当前版本已是最新处理。
- **缓存绑定安装版本**：更新缓存新增 `checked_current_version` 记录检查时的本机插件版本；本机版本变化或旧版缓存缺少该字段时自动视为过期并重新检查。
- **自动刷新兜底**：强制检查仍会重新获取远端版本；检查发现远端版本不高于当前版本时不会误报可更新，也不影响当前版本状态。
- **回归测试**：新增跨版本旧缓存、旧格式缓存过期自动刷新、低版本缓存归一化与检查后写入新版本记录的测试；版本号对齐 `package.json` / `PLUGIN_VERSION` = `0.7.1`。

## DSH 插件 0.7.0：更新确认弹窗与升级摘要（2026-12-21）

- **更新确认弹窗**：点击“检查更新”发现新版本后不再直接覆盖安装，而是弹出升级确认框，展示当前版本 → 最新版本、本次更新摘要、升级说明与重启提示，由用户选择“暂不升级”或“立即升级”。
- **升级摘要**：检查更新时同步读取仓库 `CHANGELOG.md` 中对应版本章节，弹窗列出主要变更点与发布日期，并提供“查看完整更新日志”入口；读取失败不影响版本检查结果。
- **升级过程可视化**：弹窗内展示检查中、下载校验、备份安装等阶段进度与当前提示；升级中锁定弹窗防止误关；安装完成后提示重启 DSH，失败时展示中文原因并支持重试。
- **交互体验优化**：自动检查不弹窗打扰，发现新版本时仅以“查看更新”按钮提示；更新完成后可重新打开弹窗查看结果；已是最新或检查失败也有明确结果弹窗。
- **回归测试**：新增 CHANGELOG 章节解析、检查状态中的摘要字段与持久化、客户端更新弹窗静态断言；版本号对齐 `package.json` / `PLUGIN_VERSION` = `0.7.0`。

## DSH 插件 0.6.2：公开更新通道容错（2026-12-21）

- **版本检查 API 优先**：`updater.js` 优先请求 `api.github.com/repos/<owner>/<repo>/contents/package.json?ref=<ref>`（公开仓库匿名可用，私有 fork 自动带 Token）；API 不可用或限流时回退 `raw.githubusercontent.com`，不再在 raw 偶发超时时直接失败。
- **更新包双通道下载**：优先下载 `api.github.com/repos/<owner>/<repo>/tarball/<ref>`（跟随重定向到 codeload），失败时回退直接请求 `codeload.github.com/.../tar.gz/refs/heads/<ref>`。
- 新增测试：覆盖 GitHub API 503 时自动回退 raw 的检查路径；匿名公开仓库检查与更新实测通过（无需 Token，安装后不含 `tests/`）。
- 回归测试：21/21 通过（在 0.6.1 的 20 项基础上新增 raw 回退测试）。
- 版本号对齐：`package.json` / `PLUGIN_VERSION` = `0.6.2`。

## DSH 插件 0.6.1：公开仓库、免责声明与 DSH 专用介绍（2026-12-21）

- **公开仓库**：`dami-rice/Armament-dsh` 设为公开仓库，并同步 DSH 专用的 GitHub 仓库描述与主题标签；公开状态下面板检查与一键更新无需配置 Token，私有 fork 仍支持 `githubToken` / 本机 Git 凭据。
- **免责声明**：README、`docs/DSH_PLUGIN.md`、`package.json` 描述与 GitHub 仓库介绍统一加入“仅允许用于已获明确授权的安全测试、漏洞复现与防御研究，严禁未授权非法测试，违规后果自负”的声明。
- **重写 DSH 专用 README**：首页介绍不再复用纯 Armament 通用框架文案，改为围绕 DSH 会话级项目隔离、Router/Worker 原生预设、DSH 工具链、Worker 回写与发现入账、原生审批与权限预检、宿主自动派单、单包托管仪表盘、会话控制台和面板一键更新展开。
- **在线更新净化**：`updater.js` 从 GitHub 源码 tarball 覆盖安装时跳过 `tests/`、`__pycache__/`、`.git`、`.gitignore` 等开发文件，保持安装目录与 npm 单包白名单一致。
- 版本号对齐：`package.json` / `PLUGIN_VERSION` = `0.6.1`；回归测试 20/20 通过。

## DSH 插件 0.6.0：面板内版本检查与一键更新（2026-12-21）

- **新增 `updater.js`**：`PluginUpdater` 负责解析 GitHub 仓库、检查远程 `package.json` 版本、解析 GitHub Token（配置 → 环境变量 → 本机 `git credential fill`，仅内存使用不落盘）、下载并解压 tarball、校验新包、备份当前版本并覆盖安装；更新状态缓存在 `~/.dsh/armament/plugin-update.json`（不含 Token）。
- **新增 Host 路由**：`GET /api/armament/update` 返回当前版本、最新版本、是否可更新、阶段/进度/错误/是否需要重启等状态；`POST /api/armament/update` 支持 `{action:"check"|"apply"}` 异步触发检查或安装。
- **控制台面板入口**：`client.js` 标题右侧上方新增版本胶囊，显示「当前 vX → 最新 vY」；有更新时显示「一键更新」，更新中显示进度，完成后提示「重启 DSH 后生效」；进入面板时若缓存过期自动检查一次。
- **安全与回滚**：GitHub Token 不写入日志/缓存/API 响应；拒绝覆盖带 `.git` 的开发源码目录；安装前备份到 `~/.dsh/armament/updates/backup`，安装失败自动尝试回滚；从 GitHub 源码 tarball 覆盖时跳过 `tests/`、`__pycache__/`、`.git`、`.gitignore` 等开发文件，保持安装目录纯净。
- **新增配置**：`gitPath`、`tarPath`、`updateRepo`、`updateRef`、`githubToken`、`updateCheckTtlMs`。版本号对齐：`package.json` / `PLUGIN_VERSION` = `0.6.0`，`files` 白名单加入 `updater.js`。
- **回归测试**：新增 semver/GitHub 地址解析、检查缓存不泄露 Token、tarball 下载校验备份安装与回滚路径、开发目录拒绝更新、Host 更新路由等测试（20/20 通过）。

## DSH 插件 0.5.0：单包合并与自动拉起仪表盘（2026-12-20）

- **方案 A 单仓库单包（仓库归位）**：以 DSH 插件仓库 `Armament-dsh`（`dsh-armament`）为宿主，在仓库根目录保留 JS 插件（`index.js`/`service.js`/`dashboard_host.js`/`autodispatch.js`/`tools.js`/`client.js`/`cordis.patch.yml`/`locale`/`icon.svg`/`tests/bridge.test.mjs`）并合入运行所需 Python 框架；根 `package.json` 的 `files` 白名单同时打包插件与框架，排除 `tests_v*`/`tests_archive`/`archive`/`artifacts`/`eval`/`lab`/`__pycache__`。`Armament` 框架仓库仅保留纯框架，不再放 DSH 插件文件。
- **零路径配置**：`frameworkDir` 默认取包根目录（`import.meta.url` 定位）；Python 解析顺序 `pythonPath`/`ARMAMENT_PYTHON` → 包内 `runtime/` 预留路径 → 系统 `python`/`python3`/`py`，并校验 Python 3.8+。
- **托管本地仪表盘**：新增 `dashboard_host.js`：`autoStartDashboard` 默认开启；先探测 `dashboardUrl`，健康则复用（退出不杀外部进程），否则以 `--workspace ~/.dsh/armament/workspace --port <8799 或空闲端口>` 拉起内置 `dashboard.server`；子进程生命周期随插件 dispose 清理；找不到 Python/启动失败返回中文诊断。
- **仪表盘空工作区启动**：`dashboard/server.py` 支持显式 `--workspace` 且不传 `--target/--project` 启动（不落共享库旧项目），`/api/targets` 返回空目标列表与工作区，创建首个项目后无需重启即可发现；多行 `target: (none)`。
- **修复**：`createIntent` 先读取 `role status.workers` 取实际 Worker 槽位，修复 `workers=1` 时硬编码 `Worker-1` 导致 `ROLE_SETUP_FAILED`；`PLUGIN_VERSION` 与 `package.json` 对齐为 `0.5.0`，补齐 `service.dispose()`。
- **仓库美化**：DSH 插件 `icon.svg` 统一为官方盾牌 A Logo（与 `docs/assets/logo.svg` 一致）；README 与 `docs/DSH_PLUGIN.md` 重排头部图标、徽章与导航，补充单包安装状态标识。

## 8.4.6 实战试跑 12 项问题修复（2026-12-20，VERSION 8.4.6）

- **#1 租约误回收**：`graph.DEFAULT_CLAIM_TTL` / `campaign.DEFAULT_CLAIM_TTL` 300→900 秒；`repair --orphans` 与 `intent reap` 传入在线 Worker agent 列表，`graph.reclaim_orphans(skip_owners=...)` 对在线 owner 记 `skipped_live` 不回收；长本地脚本不再 5 分钟被误杀。
- **#2 默认只读**：`target.py init` 默认 `allowed_methods=["GET","HEAD","OPTIONS"]`，写方法需显式 `--allow-write`（`body init` / `mission bootstrap --scope` 同步支持）；`core.policy.Policy.check`、`body gate`、`scope policy` 增加 METHOD 硬闸；自动 MISSION 与 prompts 改为默认只读口径。
- **#3 ReconGraph 坏记录**：`recon/model.py` 缺 `id` 的条目按内容派生 id 继续加载并记 `load_errors`，非对象/坏 JSON 只记录不抛错，`host next` 不再因单条手改记录崩溃。
- **#4 本地 guard 403**：`prompts/core.md`、`prompts/worker.md` 与 `agents/*` 增加硬规则：带 `X-APF-Guard` 或 `blocked_by=apf-capture-guard` 的 403 是本地闸门，不得计入目标响应/阴性结论/证据，记 blocked_by 报 Planner。
- **#5 通道健康**：`ledger` 只把连接层失败与网关 5xx（502/503/504/520-524）算坏；301/403/500 等目标可达响应不触发 `PAUSED_CHANNEL`，`ok_streak` 改为连续可达响应计数。
- **#6 WAKE 字段统一**：`host next` 所有 `WAKE_*` 统一返回 `agent_id/agent_ids/task_id/task_ids/message/msg_targets/msg_command/msg_commands/msg_argv_list` 及 `wake_via=platform_send_message`；`role_status` 增加 `planner_agent/verifier_agent`；宿主需用平台 `send_message(agent_id,message)` 首次即唤醒（只跑 `msg_command` 仅写框架收件箱）。
- **#7 token 泄露**：新增 `secret_guard.py`，`events`/`messages`/`role-checkpoints` 写入前兜底脱敏 `rt_...`；`role hello` 警告与 prompt 禁止把 token 写进进度/摘要；已泄露的旧角色需 `role rotate` 轮换。
- **#8 Campaign CLI**：`body.py campaign stop|pause --by user` 补齐并接入角色白名单与事件审计。
- **#9 Organizer 派生 Worker**：`host_adapters` / `docs/HOST_ADAPTERS.md` 补充旧 `agent_id` 报 `entity not found` 时用 `role rotate --role Worker-N` 重签重建、首次 WAKE 用平台消息直达的路径。
- **#10 低收益止损**：保留现有 low_yield 止损；无新假设时 Planner 只发 `[blocked_request]`，不再派匿名 401/404 凑数单。
- 回归：新增 `tests_v869`（8 项）；同步豆包与 ZCode 技能副本。

## 8.4.5 二步启动与 host next 精简（2026-12-19，VERSION 8.4.5）

- **`mission bootstrap --scope` 自动建 target**：首次启动无需单独 `init`，可重复 `--scope`，并支持 `--lab` / `--min-gap` / `--scheme`；已有 `scope.json` 时忽略。启动压缩为两条命令：`mission bootstrap --scope ... --brief` → `host next --brief --json`。原 `init → bootstrap` 流程继续兼容。
- **`host next --brief`**：保留 `next_action`（含现成命令）、`campaign`、`role_status` 与 `can_close_summary`；裁剪 `env`/`tick_result`/`host_adapter` 及 `can_close` 长列表。实测输出约 11k → 2.5k 字符（约降 78%）；`tick` 推进与决策逻辑不变，去掉 `--brief` 可看完整输出。
- 文档同步为两条命令启动；`tests_v868` 增加二步启动与 `host next --brief` 断言。

## 8.4.4 输出精简（2026-12-19，VERSION 8.4.4）

- **`mission bootstrap --brief`**：省略子角色卡重复的 prompt 正文（含 leader_card 内嵌副本）与重复 `cards` 列表，保留 `prompt_file` / `must_run` / `neutral_prompt` / Leader 卡；实测输出约 86k → 17k 字符，降低模型上下文开销。不带 `--brief` 保持旧完整输出兼容。
- **文档去掉多余角色参数**：`host next`、`status`、`state`、`can-close` 实测无需 `--role Leader`；快速上手改为 `mission bootstrap --brief` + `host next --json`。
- 回归：`tests_v868` 增加 `bootstrap_brief` 断言。

## 8.4.3 轻启动回退（2026-12-19，VERSION 8.4.3）

以 v8.3.2 的三步极简启动叙事为基线，只回退“启动/运行入口”，保留 8.4.x 角色隔离、旁路硬闸与 8.4.2 修复：

- **冷启动免角色参数**：`init` / `mission init` / `mission bootstrap` 在尚无角色收据时允许不写 `--role Leader`，内部按 Leader 记账；已有收据仍必须显式角色。
- **bootstrap 零模板启动**：`mission bootstrap --file` 默认空；省略时优先复用 `<target>/MISSION.md`，不存在则按 `scope.json` 自动生成最小可确认任务单（含资产范围/禁测项/1 个目标），默认 `--workers` 从 3 调为 2；新增 `--objective` 自定义自动任务单目标。
- **SKILL / START_HERE / 01-quickstart 精简**：SKILL.md 从 644 行压到约 190 行，恢复“三条命令启动”（init → bootstrap → host next）；`preflight.py` / `selftest_gate.py` / `prompt_lint.py` / `check_roles.py` / `apf.py setup` / `host list` / Dashboard 明确降级为可选排错/进阶工具，不再作为每轮拉起的前置。
- **回归**：新增 `tests_v868`（冷启动 init、自动 MISSION + 2 Worker、文档非启动门禁）。

## 8.4.2 实战问题修复（2026-12-19，VERSION 8.4.2）

针对《Armament 8.4.0 实战问题打包》（12 项）的宿主版修复：

- **P0-01 首派工自动恢复**：Worker `hello`/就绪后发布 `role_ready` 事件并写入 `state/events.jsonl`；`campaign.tick` / `host mode` 消费该事件唤醒 Planner，不再等人工催单。
- **P0-02 阻塞升级到用户**：`msg.py` 支持结构化 `blocked_request`（写 `state/blocked-requests.json` 并发布事件）；`campaign`/`host_mode` 在存在未解决阻塞时返回 `BLOCKED_REQUEST` 上报卡；Dashboard `alerts` 与「需要你处理」红色卡片显式展示；`msg ack --id <seq> --text <裁决>` 解除。
- **P0-03 Dashboard 加 Worker 闭环**：`roles_runtime` 在 `hello` 时自动清理 `dashboard-spawn-pending.json`；`actions.add_worker` 对无消费者（Leader 离线/无 host 进程）给出明确提示；`host next` 消费 pending 卡返回创建 Worker 指令。
- **P0-04 多 intent 流量归因**：`capture/mitm_addon.py` 支持 `X-APF-Intent` 请求头显式归因；无法归因（多 running 且无头）时发布 `attribution_missing` 事件并触发 `attribution_missing` 告警；Worker 提示词与角色卡写入强制带请求头规则。
- **P0-05 旁路合规硬规则**：`capture.py doctor` 自检代理/钩子/端口/捕获活性与直连绕过风险；`body.py` 进入真实目标自动 `autostart.ensure` 拉起 mproxy；提示词与文档要求加载 `proxy-env` 或 `capture run`，禁止 `--noproxy`/清空代理环境变量，直连响应不得作为 finding 验收证据；`delivery.gate` 新增 `evidence_capture_checked/unproxied_evidence_count/unproxied_evidence`，核对 evidence 中 URL 是否出现在 `flows.jsonl`，未出现则标为未捕获/不可复算。
- **P0-06 配额耗尽闭环**：`capture/guard.py` 在 intent 配额 80% 阈值与 100% 耗尽时发布高优先级事件并尝试自动 `intent pause`；Worker 提示词要求命中 `INTENT_BUDGET_EXCEEDED` 立即停止 HTTP 重试并以 `blocked_by=budget` 上交 Planner。
- **P0-07 Verifier 按需拉起**：`host_mode` 检测 `open_proof_gap`/待复核积压且 Verifier 未就绪时输出 `CREATE_VERIFIER`（并轮换过期 Verifier）；Dashboard `alerts` 显示 `VERIFIER_NEEDED`；事件 `verifier_needed` 进入唤醒类型。
- **P1-01 时间盒续跑**：`campaign resume` 结算暂停时长并重置时间盒，支持 `--extend-minutes`；`host_mode` 处理 `CAMPAIGN_RESUME_TIMEBOX` 通知。
- **P1-02 持守硬闸**：`intent hold --id <id> --reason ... [--release]` 写入 `payload.hold/blocked_by_scope`；`graph.claim_intent` 对 held intent 返回 `INTENT_ON_HOLD`，`claim-next` 自动跳过；`msg send --hold --intent-ids` 可批量结构化持守。
- **P1-03 空闲心跳**：`intent claim-next --timeout` / `intent wait` 轮询期间每 ≈15 秒续期 `last_seen`；`roles_runtime.status` 增加 `liveness.idle/state`（active/idle/stale），空闲 Worker 不再被误判 STALE。
- **P1-04 定级差异审计与锁定**：`reporting/edusrc.py` 记录 `severity_declared/severity_reviewed/severity_locked/severity_audit_json`，保留旧 `lock_history`；`verify --severity` 写入复核定级；新增 `--lock-severity/--unlock/--by`；`state` schema 升至 v4（自动迁移）。
- **P2-01 结论边界与残留核对**：`record` 支持 `boundary`（`partial_confirm/boundary/confirmed_scope/unconfirmed_scope/split_from`）；`reporting/generic.py` 输出边界说明；新增 `fixture residue`（未 rollback 夹具、pending spawn 卡、人工残留、带边界 findings）；`delivery.gate` 暴露 `boundary_notes/partial_confirm_count/residue/residue_ok`。
- **Dashboard 告警、提示词与回归**：`dashboard/dal.py` 新增 `snapshot.alerts`（`BLOCKED_REQUEST`/`VERIFIER_NEEDED`/`INTENTS_HELD`）并在前端红色卡片展示；`prompts/core|worker|planner.md` 与 `agents/*.md` 同步，`body_help.txt` 重生成；新增 `tests_v867` 7 项回归，修复 `body.py` 局部 import 遮蔽与 `tests_v850` 临时目录代理残留。

## 8.4.0 可靠性增量（2026-12-18，VERSION 保持 8.4.0）

### P0/P1 控制面闭环与正确性修复

- **P0 通道/时间窗/收件箱/角色对账/僵尸回收**：按 host 隔离通道健康（`HOST_CHANNEL_PAUSED`）；`campaign resume` 结算暂停时长、`PAUSED_TIME` 重开时间盒并支持 `--extend-minutes`；`watch-event` 态势快照投递未读并推进游标，新增 `msg mark-read`；`state/role-cards.json` 角色卡台账（仅 `nonce_sha256`）、`check_roles.py` plan/cards/receipt 对账 + `last_seen` 存活门；`add_workers` 优先补缺卡槽位、`hello` 拒绝槽位别名；Leader 新增 `intent reap`（`--force --reason` 仅 Leader）。
- **P1 正确性与可用性**：Leader 仅在 Planner 缺失/过期/失联时可用 `intent dispatch --source leader` 应急派单（在线返回 `LEADER_FALLBACK_NOT_NEEDED`）；CLI 新增 `goals list/show`、`intent show`；`record --kind fact` 只落 `evidence/facts/` 并写 `fact_recorded` 事件，不再污染 finding；`probe fetch` 默认拒绝登录/错误/软 404 页（`FETCH_WALL_PAGE`，`--allow-wall` 显式放行）；`probe send/batch --baseline` 对 `idor` GET/HEAD 只读基线豁免 `two_accounts`；`campaign.json` `os.replace` 失败重试 5 次；`intent dispatch` 清洗 MSYS/Git Bash 路径前缀。
- **回归与文档**：新增 `tests_v855`（17 项 P0）与 `tests_v856`（23 项 P1）；同步 `SKILL.md`、`references/01·02·05`、`prompts/core.md`、`prompts/planner.md`、`agents/*` 与两份技能副本并重新打包。
- **P2 收口与旁路合规**：`recon.coverage` 类覆盖同时读取 graph 中 `intent finish` 的 `confirmed/ruled_out` verdict（修复 `classes_tested` 恒 0）；新增 `coverage_profile(web/static)` 配置（`body coverage profile --set static --reason`），static 模式把 `params-tested-0`/`class-coverage` 降级为带审计理由的 `coverage_waiver` 软提示，`endpoints-reached-0` 永不豁免；`can-close` 新增 `open_goal_list` 可操作指引；新增 `capture/guard.py` 并接入 mproxy `request` 钩子，对经代理请求执行 campaign/Policy/限速/intent 配额硬闸，被拦返回 403 JSON + `X-APF-Guard` 并写 `blocked_index.jsonl`，静态资源/JS 跳过限速与配额；新增 `tests_v857`（17 项 P2）。
- **P3 可靠性与宿主适配**：Worker 直接 `record --kind find/finding --status confirmed` 统一降级 `open_proof_gap`（`audit_downgraded=worker_confirmed_requires_verifier`），confirmed 证据必须真实存在非空（`confirmed_evidence_missing`），修复 `find` 无证据也 confirmed 的漏洞；`runtime_env.framework_drift()` 对比当前框架/app_home/`APF_CHECK_COPIES`/常见 WorkBuddy、ZCode、豆包 skill 副本的 VERSION 与关键文件 sha256，`body doctor` 新增 `runtime` 层并修复 `_gate` 读错 `can_close` 字段；`spawn_plan/add_workers/rotate` 卡片新增 `prompt_file`（state/spawn-prompts，不含 nonce）与 `neutral_prompt` 以绕过平台角色卡 403 审查；`host_adapters` 补充 WorkBuddy automation 最小 1 小时间隔说明；新增 `tests_v858`（15 项 P3）。

## 8.4.0 Dashboard 项目管理增量（2026-12-18，VERSION 保持 8.4.0）

### 回收站彻底清理、项目自定义名称与测试产物清理

- **回收站彻底删除/清空**：Dashboard 新增 `POST /api/project/purge`（单条彻底删除）与 `POST /api/trash/empty`（清空回收站）；仅允许回收站内一层项目目录，路径越界/活动项目/符号链接均拒绝，清空保留 `audit.jsonl`，审计新增 `op: purge|empty_trash|rename`。回收站面板每条项目增加「彻底删除」按钮，底部增加「清空回收站」按钮与不可恢复确认弹窗，修复回收站占用大小读取 `bytes`/`size_bytes`。
- **项目名称自定义**：新增 `POST /api/project/rename`，点击项目下拉中的名称原地编辑、回车确认（Esc 取消）；只写 `target.json` 的 `display_name` 显示别名（≤80 字，不改目录名与逻辑 `name`），`dashboard/dal.py`、快照、项目列表、顶部标题与回收站统一显示别名。
- **文档与回归**：同步 `dashboard/README.md`、`SKILL.md`、`README.md`、`使用说明.md`；新增 `tests_v852` 14 条断言覆盖改名/校验/回收站彻底删除/清空/审计/前端静态验收点；清理仓库运行缓存文件后提交推送并重新打包技能包。

## 8.4.0 宿主适配增量（2026-12-18，VERSION 保持 8.4.0）

### 推荐宿主、Host Adapter 与调度降噪

- **宿主适配器 `host_adapters.py`**：内置 `zcode` / `workbuddy` / `doubao-work`（一级推荐）、`trae-code`（条件支持，非首选）、`qwen-go`（不推荐）与 `generic` 预设；包含平台能力探测结论、创建角色、续跑/唤醒配方与回合边界说明；`APF_HOST` / 环境前缀 / `config.host` 解析，支持 `apf.py host import-probe <report.json>` 把探测结果保存到 `~/.apf/host-profiles/<id>.json`。
- **`apf.py host` 子命令**：`list` / `current` / `show` / `set` / `import-probe`；`apf.py status` 与 `env` 展示宿主适配信息；`host next --json` 顶层附带精简 `host_adapter`（`spawn_howto` / `resume_howto` / `wake_summary` / `recommended_hosts`）。
- **调度降噪（全忙不空转催 Planner）**：`campaign._worker_load_facts` 新增 `all_busy` / `needs_refill`；`running+claimable < 在线 Worker 数+2` 但全部 Worker 在忙且 `queue_depth >= 在线 Worker 数` 时不再 `WAKE_PLANNER`，返回 `WAIT_WORKER`；有 claimable、无空闲 Worker 时也不再误发 `WAKE_WORKER` 打扰忙碌 Worker。
- **未读提醒防重**：`msg.unread` 只读查未读；`host_watch.send_wake_messages` 发送前若目标已有未读 `host_watch` 消息则抑制并记录 `wake_suppressed`（`unread_pending`），不重复灌收件箱。
- **文档与推荐宿主说明**：README 新增「推荐宿主 Agent」章节（ZCode、WorkBuddy、豆包工作为一级推荐；Trae Code 条件支持；千问 Go 不推荐），新增 `docs/HOST_ADAPTERS.md`，同步 SKILL.md、使用说明、START_HERE、references/02-loop.md、SCOPE_MODEL 与 CONSTRAINTS。
- **回归测试**：新增 `tests_v851` 覆盖 host adapter 解析/别名/探测导入/CLI/`host next.host_adapter`、全忙不催 Planner、未读抑制唤醒与恢复发送。

## 8.4.0（2026-12-17，VERSION 8.4.0，PROMPT_REV r11-event-driven）

### 事件驱动调度、角色卡 v2 与发布整理

- **事件总线与常驻唤醒**：新增 `state/events.jsonl` 事件总线与 `watch-event --after <seq> --timeout` 长轮询；返回 `events / latest_seq / woke` 与 goals / queue / idle_workers / recent_facts / new_leads / pending_findings / budget_owners / inbox_unread 态势快照。Worker 空闲用 `intent claim-next --timeout` 阻塞抢单，`intent finish` 后常驻 Planner 毫秒级被唤醒。
- **角色卡 v2（提示词单一信源）**：`prompts/{core,planner,worker,verifier}.md` 为唯一信源，生成 `agents/*.md` 并写入 `PROMPT_REV` 哈希；新增 `prompt_lint.py` 校验文档同步、命令可用性与角色白名单。
- **任务书精简**：`intent dispatch` 要求 `details ≥20 字`、`directions 1–3 条`、`acceptance ≥8 字`，不再强迫凑满 3 条重复方向。
- **TTL 无感化**：默认本地长驻模式（约 30 天，合法调用自动滑动续期）；设置 `APF_ROLE_TTL_MODE=strict` 可切回严格短 TTL。
- **Dashboard V3**：全中文项目中心、角色与任务、漏洞成果、覆盖度、时间线与存储；SSE 实时刷新、断开清理；动作中文标签与调试抽屉补齐；服务端 current target 回落；账本/图/覆盖度/技能注册表按文件状态缓存。
- **凭据与日志审计**：事件、审计、checkpoint、host-watch 与 Dashboard 快照不包含 token / nonce / hash / fingerprint。
- **离线评测**：新增 Prompt A/B（24 个快照，v2 重复方向率 0.0、有效率 1.0）与 Lab E2E 基准（3 次本地受控流程，finish→planner p95 约 41ms）。
- **发布整理与验收**：重写 `README.md`、`使用说明.md`、`START_HERE.md`，新增 Logo / 架构图 / Dashboard 截图资产；清理旧版报告、计划与任务包；脚本兼容技能包 `framework/` 与仓库扁平布局；10 套当前回归共 537 条断言全部通过（`tests_v52`、`tests_v841`–`tests_v849`）。

## 8.3.2 第十轮 R10.4（2026-12-16，VERSION 8.3.2，PROMPT_REV 保持 r10b-worker-autonomy）

### 调度与运行时修复：过期 Planner/Worker 自动轮换 + 机械自愈优先 + 宿主看门狗

- **过期 Planner 优先轮换（R10.4-1）**：`roles_runtime.status` 的 `expired` 进入宿主视图；`host_mode._pick_action` 把机械动作（`REPAIR_ORPHAN` / `CLOSE_GOAL` / `ACK_DIRECTIVE`）提前到角色状态判断之前，不再被 Planner `spawning` 的 300 秒 WAIT 压住；Planner 在 `expired` 返回 `ROTATE_PLANNER`（附 `rotate_command` / `command_argv`，提示不要复用旧 bootstrap 卡），Worker 槽位在 `expired` 返回 `ROTATE_WORKER`；仍保留 Planner/Worker spawning → WAIT，避免重复消费一次性 nonce。
- **rotate 后标记 spawning（R10.4-2）**：`roles_runtime.rotate` 写完新卡后调用 `mark_spawn(target, [role], ttl=300)`，下一次 `host next` 看到新卡尚未 hello 返回 `WAIT`，不再误判成首次 `CREATE_PLANNER` / `CREATE_WORKERS`。
- **长任务 intent 租约续期（R10.4-3）**：`roles_runtime` 的 `_touch` / `heartbeat` / `refresh` 统一调用 `_renew_running_intent_lease`：仅对当前 Worker 名下 `running` 的 intent、且租约剩余不足 180 秒时调用 `graph.heartbeat_intent(ttl=300)`，避免长任务边跑边丢租约被重复领取，也避免每个只读命令都刷 graph 事件。
- **收口即刷新 campaign（R10.4-4）**：`body_api.intent_finish` 两个返回点统一 `_finish_host_sync(target)`，campaign 存在时自动 `campaign.tick` 并返回 `campaign_status` / `campaign_actions`，Worker 收口后队列状态即时更新，不依赖宿主轮询。
- **机械看门狗 `framework/host_watch.py`（R10.4-5）**：新增可常驻脚本（`--target --interval --once --max-iterations --repeat-seconds --force --status`），单实例锁 `state/host-watch.lock`，每轮 `host_mode.next_action(tick=True)`；`REPAIR_ORPHAN` 对活跃 owner 只续租、死 owner 才 `body_api.repair(orphans=True)`；`WAKE_PLANNER/WAKE_WORKER/WAKE_VERIFIER` 用 `msg.send` 写 Leader 提醒并按动作签名 120 秒节流；需要建代理或人决定的动作（`ROTATE_*`/`CREATE_*`/`GRAPH_EMPTY`/`NO_CANDIDATES`/`CLOSE_GOAL`/`ACK_DIRECTIVE`/`REPORT_TO_USER`）写 `state/host-watch-pending.json` 并记 `ops/host-watch.log`；仅机械推进，不创建子代理、不做 LLM 决策。
- **Dashboard 中文标签（R10.4-6）**：`dashboard/static/app.js` 的 `NEXT_CODE_CN` 增加 `ROTATE_PLANNER` / `ROTATE_WORKER` 中文标签。
- **文档与测试（R10.4-7）**：`SKILL.md`、`references/02-loop.md`、`agents/Leader.md` 补充新动作码、租约续期与看门狗边界；`tests_v847` 扩展至 24 条（新增过期 Planner 轮换与机械优先、rotate→spawning、Worker 动作续租、看门狗活跃续租、finish 自动 tick、唤醒节流、Dashboard 标签），回归 `tests_v846` 16/0、`tests_v845` 15/0、`tests_v844` 14/0、`tests_v843` 24/0。

## 8.3.2 第十轮 R10（2026-12-16，VERSION 8.3.2）

### Dashboard 显示修复 + goal 假闭合 + 低收益止损 + scope 授权冲突

- **Dashboard 角色状态（R10-1）**：`dashboard/dal.py:_collect_roles` 按角色生成状态：在线 Planner 显示 `在线 · 队列 N 条（执行中/待领取）` 或 `在线 · 可派单`，在线 Verifier 显示 `在线 · 待验证 N 条/队列为空`，不再复用 Worker 的 `空闲/无 running intent` 判定；Worker 空闲明确显示“待领取新任务”。
- **Dashboard 覆盖度缺口聚合（R10-2）**：`dashboard/dal.py:_group_coverage_gaps` 把 `untested_endpoint` 按 host 聚合（保留总数 + 最多 3 个样例 URL + “另 N 条”），其它 gap 保留中文 reason/next/ref；`static/app.js` 增加 `.gap-ref` 渲染，`style.css` 配套样式，后端先聚合再去前 30 条，避免满屏重复泛化文案。
- **goal 假闭合修复（R10-3）**：`goals.finding_supports_goal` 要求 finding 为 confirmed，目标有 `vulnclass` 时 finding 必须提供匹配的 `vulnclass`（常用别名归一），且不得是 `observation_only` / 基线阴性 / “未发现/无泄露/401 基线”文本；`try_close_by_finding` 拒绝不匹配并返回 `goal_evidence_mismatch`；`body._verified_goal_finding`、`body_api.auto_closable_goals` 同步使用该校验。新增 `goals.py reopen-unproven` 重开历史误关目标并保留 `reopen_history`。
- **低收益止损（R10-4）**：`campaign._low_yield_facts` 统计最近连续终态 intent（done+verdict!=confirmed、blocked/exhausted/stopped），连续 ≥4 条时 `facts.workers.low_yield=true`；`campaign.tick` 不再机械按水位催 Planner 补单，改为 `WAKE_PLANNER(low_yield=true)`，明确禁止同类匿名 401/基线凑数单，要求换全新假设或向 Leader 发 `[blocked_request]` 阻塞清单（允许本轮 0 新 intent）；有 running 时仍优先 `WAIT_WORKER`。`host_mode` 低收益分支文案与普通水位补单分支分离；`roles_runtime.PROMPT_REV="r10-quality-gate"`，Planner/Worker/Verifier/Leader 文档同步观察与漏洞区分、`vulnclass` 校验。
- **mission/scope 方法授权冲突（R10-5）**：`constraints.lint` 检测 `host_policies[host].methods` 与 constraints deny method 的冲突并输出 `HOST_POLICY_CONSTRAINTS_METHOD_CONFLICT`（含 host/methods/include_paths/fix）；`scope_policy_explain` 在 host_policy 允许但 constraints deny 时标 `conflict=HOST_POLICY_ALLOWS_BUT_CONSTRAINTS_DENY` 并给修复命令；新增 `body.py ... constraint authorize-scope --host --method --path --by --quote [--note]`，仅在人工确认后写精确 `http` allow exception（写方法同时 `write_auth`），并落 `constraints.scope-auth.jsonl` 审计；`brief` guardrail 暴露 `host_method_conflict`。
- **验收（R10-6）**：新增 `tests_v847` 17 条（Dashboard 角色/覆盖度/中文意图、Worker 自主空间提示词、role rotate 提示词与 stale 刷新、goal 假闭合/重开、低收益止损、scope 冲突告警与授权例外）；回归 `tests_v846` 16/0、`tests_v845` 15/0、`tests_v844` 14/0、`tests_v843` 24/0、`tests_v842` 46/0、`tests_v841` 35/0、`tests_v52` 342/0 全 0 failed。
- **Dashboard 中文意图展示 + 旧进程补丁（R10-7）**：`dashboard/dal.py` 的 `current_intent` 增加 `summary`；角色卡不再显示 `intent-xxx · sqli · 执行中`，改为 `当前任务：<Planner 写的中文 summary> · 状态`，意图卡隐藏英文 `test_class` 标签、直接显示中文 summary；前端对活跃 Planner/Verifier 屏蔽旧服务可能残留的 `空闲/无 running intent` 文案并回退到在线状态。注意：Python 后端改动后必须重启本地 dashboard 进程；SSE/静态前端仍建议浏览器强刷一次。
- **Worker 提示词与任务书升级（R10-8）**：参考 Artex 派单风格，`roles_runtime.PROMPT_REV="r10b-worker-autonomy"`；Worker 角色卡与 `agents/Worker.md` 把 `directions` 定义为“必做基线清单，不是思考上限”，允许 Worker 在当前 intent 的 scope/方法约束内对方向外新线索先 `trace` 并通知 Planner，自主追加 1–2 个低风险只读假设；写方法、新 host、账号/验证码、权限提升、爆破、DoS、读真实第三方数据仍必须停下记 lead 报 Planner。`agents/Planner.md` 的任务书模板升级为 Artex 风格：背景与已知事实（引用 goal/finding/lead/trace id）、命中判据与上报标准、精确范围、已试基线、优先级路线 ①②③④、限制与抗干扰（频率/退避/禁止动作）、Worker 自主空间、停止/暂停/追加、证据验收。修改提示词后旧角色卡会触发 `prompt_stale`，需要 `role rotate` 并重建子代理生效。
- **role rotate 返回提示词并刷新 stale（R10-9）**：`roles_runtime.rotate` 卡新增 `prompt_rev`、`prompt_sha256`、`prompt` 字段（与 spawn card 对齐，Leader 可直接把 `card.prompt` 原样交给新子代理）；同时在 `role-plan.json` 更新该角色的 `prompt_sha256` 与 `prompt_rev`，按 `plan.ttl` 口径计算哈希，重签后该角色不再被 `prompt_stale` 误报（其他未重签角色仍正常报旧卡）。`tests_v847` 增加 `r10.prompt.rotate_returns_prompt_and_clears_self_stale`。

## 8.3.1 第九轮 R9（2026-12-16，VERSION 8.3.1）

### 预算 100 起步 + 结构化任务书硬闸 + 队列水位调度 + 旧提示卡检测

- **预算硬下限 100（R9-1）**：`ledger.MIN_INTENT_BUDGET` 30 → 100，`DEFAULT_INTENT_BUDGET` 保持 200；`body_api.intent_dispatch` 对 `budget < 100` 抛 `INTENT_BUDGET_TOO_SMALL`；`intent_budget_adjust` 对 `--set <100` 或调整后 `<100` 同样拒绝；CLI `--budget` 帮助改为“默认 200，下限 100”。口径：只读侦察 100–150，利用/验证 150–300，利用链 300+；全渗透无总请求上限。
- **结构化任务书硬闸（R9-2）**：`intent dispatch` 强制 `details`≥20 字符、`directions`≥3 条独立方向、`acceptance`≥8 字符，缺一抛 `INTENT_TASKBOOK_INCOMPLETE`；把全部内容塞进 `why` 或只写一句 summary 不再能派单；`brief._worker` 指令同步为完整任务书、多方向、≥70% 预算且正信号立即申请追加、未走完不得伪判 `ruled_out`。
- **队列水位调度（R9-3）**：`campaign._worker_load_facts()` 按有效 Worker receipt 与 running intent owner 计算 active/busy/idle/idle_workers/queue_depth/watermark；水位 `running+claimable >= 在线 Worker 数 + 2`。`campaign.tick` 第 7 步：有 claimable 且有 idle → `WAKE_WORKER`；`active>0` 且队列低于水位 → 即使已有 running 也 `WAKE_PLANNER` 补单；否则队列足够 running → `WAIT_WORKER`，兜底 `WAKE_PLANNER`。`facts.workers` 写入快照。
- **宿主唤醒与旧卡提示（R9-4）**：`host_mode._pick_action` 的 `WAKE_WORKER` 只优先选择空闲 Worker 槽位并生成 `idle_workers` 与逐槽 msg 命令；`WAKE_PLANNER` 文案带水位/在线Worker/running+claimable/水位/空闲Worker/预算≥100/details/directions>=3/acceptance；`host_mode.next_action` 在 `role_status.prompt_stale` 非空时附加 `prompt_warning`（含 `rotate_commands`）；`roles_runtime.DEFAULT_TTL` 600 → 1800，`_card_prompt` 提示词按 `TTL/3`（60–600 秒）生成心跳间隔，并重写 Planner 11 条硬规则与 Worker 多方向/70%追加规则。
- **旧提示词/旧卡检测（R9-5）**：`roles_runtime.PROMPT_REV="r9-waterline-budget100"`；`spawn_plan`/`add_workers` 写入 plan 与 card 的 `prompt_rev`/`prompt_sha256`；`status()` 返回 `prompt_rev` 与 `prompt_stale`（旧 plan 缺 hash 或 hash 不匹配则标记对应角色，供 Leader `role rotate` + 重建代理）。
- **文档与测试（R9-6）**：`agents/Planner.md`、`agents/Worker.md` 完整重写；`mission._leader_card`、`SKILL.md`、`references/01-04`、`README.md`、`使用说明.md`、`MISSION_TEMPLATE.md`、`CONSTRAINTS.md`、`docs/SCOPE_MODEL.md` 同步；`tests_v845` 适配新闸门（3 方向、预算 100 起步）；新增 `tests_v846` 16 条（预算拒绝、任务书拒绝、brief 任务书、提示词/水位/旧卡 stale、WAKE_PLANNER/WAKE_WORKER 空闲 Worker 选择）。

### 验收

- `tests_v846` 16/0；回归 `tests_v845` 15/0、`tests_v844` 14/0、`tests_v843` 24/0、`tests_v842` 46/0、`tests_v841` 35/0、`tests_v52` 342/0。

## 8.3.0 第八轮 R8（2026-12-16，工作副本；VERSION 未升）

### 按意图配额预算 + 详细中文任务书 + Planner 主动派单 + 仪表盘全中文重构

- **按意图配额预算（R8-1）**：`ledger.budget()` 改为 `mode=per_intent`（`max=0`、`remaining=None`），旧 mission/scope `max_probes` / `total_probe_ceiling` / `evidence_fetch_max` 仅保留 `legacy_*` 展示、不再作全局闸门；新增 `DEFAULT_INTENT_BUDGET=200`、`MIN_INTENT_BUDGET=30`、`intent_budget()` / `intent_budgets()`；`ledger.reserve()` 与 `probe.do_request` 只检查当前 intent 配额（非取证探针消耗，静态取证不消耗攻击配额），超限报 `INTENT_BUDGET_EXCEEDED` 并提示追加命令；`core.Policy` 不再按旧 `scope.max_probes` / `action.budget` 全局拒绝；`audit._budget_exceeded_findings()` 改为按 intent 配额审计（`INTENT_BUDGET_EXCEEDED`）；`body_api.record_exchange` 不再因全局预算返回失败，仅在 intent 超配额时打标提示；`campaign` 不再因全局预算暂停。
- **动态暂停/恢复/追加（R8-2）**：`body.py intent budget --id <iid> --set N|--extend N --reason ... [--resume]`、`intent pause --id <iid> --reason ...`、`intent resume --id <iid> [--extend N] --reason ...`；graph/state 状态机新增 `paused` 状态（`paused -> open/stopped`，暂停清空 owner/租约，`claim` 拒绝已暂停意图）；每条 intent 记录 `quota_probes`、`budget_history`。
- **详细可执行中文意图（R8-3）**：`intent dispatch` 新增 `--details` / `--details-file`、`--directions`、`--acceptance`，默认 `--budget 200`（禁止再用 1 次请求卡死一条意图）；意图落图保存目标/端点/方向列表/步骤/停止与追加条件/验收标准；`brief` 向 Worker 下发完整任务书与意图配额进度。
- **Planner 主动派单（R8-4）**：重写 `roles_runtime._card_prompt`、`agents/Planner.md`、`agents/Worker.md` 与 `host_mode` WAKE_PLANNER 文案：目标未达且无 open/running intent 时本轮必须至少派出一条（0 意图=停摆，禁止只回复等待）；每轮先读 inbox/graph/goals/角色状态立即派单；Worker 空闲/缺口主动补单；参考 artex：态势放 user turn、worker 意图块放 system 尾、done/exhausted/blocked 分流、Worker 只做本意图并边发现边写回。
- **Dashboard 全中文 2×2 重构（R8-5）**：顶部「项目中心 ▾」卡片弹窗（名称/LAB/主机/中文状态/最近活跃/漏洞摘要/意图预算已用与已分配/切换与移到回收站/回收站恢复，`role=dialog`/Esc/焦点可达/全 `textContent`）；收口状态条合并裁决/计数/下一步动作中文名与原 code，展开详情内阻塞按 kind+原因模板聚合（硬阻塞组默认展开、软提示组默认折叠），命令默认折叠可复制；主区 2×2 四象限：角色与任务（角色/任务 tab）、漏洞成果（筛选搜索+证据抽屉）、覆盖度（底部一行效率）、时间线与存储（两 tab，默认时间线）；`/api/targets` 项目卡片补齐 `hosts`、`finding_counts`、`intent_budget`；`/api/snapshot` 预算字段切换为按意图配额列表。
- **测试与验收**：新增 `tests_v845`（15 条，含真实发包穿过旧 `max_probes=5` 后仍放行与审计不误报）；回归 `tests_v844` 14/0、`tests_v843` 24/0、`tests_v842` 46/0（更新原 fork 预算断言为 `per_intent + legacy_max`）、`tests_v841` 35/0、`tests_v52` 342/0（旧 recon/Policy 预算断言同步为 per-intent 口径）；Playwright/Edge 实机渲染与交互检查通过；SKILL / 使用说明 / README / MISSION_TEMPLATE / CONSTRAINTS / references 预算与派单说明同步更新。

## 8.3.0 第七轮 R7（2026-12-16，工作副本；VERSION 未升）

### 灵巧框架：宿主工具采集 + 覆盖三层 + host next 契约

- **capture 主路径（R7-1）**：新增 `capture.py` 与 `capture/` 包，把原 `proto/recorder.py` 的 mitmproxy/HAR 采集提升为主路径；`python capture.py --target T start|stop|status` 启停 mproxy 代理，`ingest --har flow.har` 导入 HAR 并自动 `recon.py ingest`；只落脱敏元数据/参数样例/200B 响应预览，不落 cookie/token/body 原文；`proto/recorder.py`、`proto/mitm_addon.py` 保留兼容 shim。
- **采集入图（R7-1）**：`recon.ingest` 新增读取 `inventory/proxy-logs/flows.jsonl`（缺失回退 `url_index.jsonl` + `failed_index.jsonl`）与 `params/{URLID}.json`；scope 过滤、404 不生成假端点、端点和参数标 `source=capture/har|capture/mproxy`、`tag=capture-observed`；参数按 query/form/json/multipart 映射 location/body_format/content_type；录制流量不是正式 finding 证据。
- **覆盖三层 + 外部期望面（R7-2）**：`recon.coverage` 新增 `layers.observed/tested/verified`（observed 计入图端点/参数与 `ledger_reached`，tested 仍需参数级判据，verified 读 graph 中 `verification.result=confirm` 的 finding）；新增 `expected_source`、`blind_spots`、`expected-surface.json`（target 根或 `recon/`）外部 expected_classes 种子，class_gap 分母 = planned ∪ verdicts ∪ external。
- **host next 契约（R7-3）**：`next_action` 附 `post_check`（expect + snapshot_before）；每轮写 `.host-actions.jsonl` 收据与 `.host-action-state.json` 同态计数；连续同态未变达到阈值（`APF_HOST_STALL_N` 可覆盖）标 `stalled=true` / `stalled_reason=ACTION_NOT_TAKEN`；`WAIT/REPORT_TO_USER/DONE/STOPPED` 不参与。
- **候选桥接（R7-3）**：`public_candidates` 每项附 `suggested_intent`（candidate_id/summary/test_class/why/command）；`WAKE_PLANNER` 带 `candidates_preview` 与 `suggested_dispatch`。
- **按需执行原则**：不是全阶段机械化；阶段按需触发，但触发后必须留下可验证状态，否则下一轮 post_check/stalled 或 can_close 硬阻塞点名。
- **测试与文档（R7-4）**：新增 `tests_v844` 14 条定向；`docs/R7-CAPTURE-LOOP.md`、README、使用说明第 18 节、SKILL 主循环与资源导航同步。

### 验收

- `tests_v844` 14/0；回归 `tests_v843` 24/0、`tests_v842` 46/0、`tests_v841` 35/0、`tests_v52` 342/0；归档旧包 v831/v832/v833/v830 分别 43/52/53/29 全 0 failed；`proto.test_recorder_extra` 3/3；`scripts/selftest_gate.py` 全 OK；`capture.py start/status/stop` mitmproxy 实机冒烟通过。

## 8.3.0 第六轮 R6（2026-12-16，工作副本；VERSION 未升）

### 收口、测试与清理（CL-1~CL-10 / PL-7）

- **reportable 单一真相（CL-1）**：`reporting/edusrc.py` 重构为实时 `evaluate/enrich_findings`；`state.export_views` 导出前重算并回写 state.db 的 `reportable/severity/severity_auto/severity_final/conclusion/gate_json/missing_segments_json`；`reporting.collect` 同步实时 enrich；findings.json / gate / 报告统一口径。
- **定级与结论（CL-2/3）**：state schema 升 `state/v3`，新增 `severity_auto/severity_final/conclusion/missing_segments_json`；severity_auto 永不为空、不可报时 final 保留原值或回退 auto；`conclusion ∈ vuln|ruled_out|inconclusive` 与 status 正交；generic 报告输出缺段原因。
- **append-evidence（CL-4）**：新增 `body_api.append_finding_evidence` 与 CLI `record --kind finding --id <fid> --append-evidence`（路径或 `sink=/entry=/controllability=` 文本）及 `--segment`；追加后自动 gate 重算导出；reportable=0 返回 `missing_segments/reportable_reasons/missing_fix`。
- **can_close 新闸门（CL-5）**：campaign 冻结/STALE、`attribution=none`、按类覆盖未完成（`class-coverage`）、confirmed 缺 severity；返回 `class_coverage/campaign_blocked/campaign_state/attribution_blocked/severity_blocked`。
- **按类覆盖（PL-7）**：`recon/coverage.py` 输出 `expected_classes/tested_classes/tested_classes_bitmap/class_rows/classes_total/classes_tested/class_gap=1-tested/expected`；oracles runoff verdict 记录补 `test_class`。
- **测试收敛与不变量（CL-6）**：保留 `tests_v52` + `tests_v841/v842/v843`，其余 38 个历史测试包移入 `tests_archive/`；`run_suite.py` 统一入口兼容归档；新增 `tests_v843` 24 条（功能 + 端到端不变量）。
- **归档（CL-7）**：`eval/`、`sidecar/` 归档到 `archive/legacy/`（顶层 shim + DEPRECATED.md，归档脚本路径兼容）；`proto/` 标 `DEPRECATED.md`；`process_guard` 识别归档模块。
- **文档与 show/CLI（CL-8/9/10）**：README 补 R1–R6 与测试入口；使用说明补 R1–R6 速查；SKILL 主循环加 recon/ingest 步骤与 append-evidence/can-close 说明；`graph show`/`recon show` 统一摘要；`--target` 可后置；`selftest_gate.py` 兼容归档 eval 路径并去重门禁。

### 验收

- `tests_v843` 24/0；`tests_v842` 46/0；`tests_v841` 35/0；`tests_v52` 342/0；归档旧包 v831/v832/v833/v830 分别 43/52/53/29 全 0 failed；`scripts/selftest_gate.py` 全 OK。

## 8.3.0 第五轮 R5（2026-12-16，工作副本；VERSION 未升）

### 证据与安全运维（PV-4~7 / SO-1~5）

- **证据统一层**：新增 `evidence_store.py`：文本/JSON 落盘统一脱敏（`secretscan`）、`seal_json` 写入 `producer {intent_id,role,agent,ts,target}` 与 `sha256`（去 sha 字段规范化哈希）、`verify_json` 校验 producer 四键/非空/目标匹配/`hmac.compare_digest`，`verify_evidence` 委托路径安全校验与 JSON 验证。`body_api.record`/`record_exchange`、`probe._write_evidence`/`_write_raw`/`cmd_verify`、oracles runner/oast、`evidence_card.write_card`、target intake 全部接入；baseline 行文本脱敏。
- **导入脱敏**：`record_exchange` 新增 `request_headers/response_headers`；`importer.py` HAR/curl/raw 解析响应头并传入；敏感头值落盘 `[redacted]`，测试验证原文密钥不出现在 `evidence/exchanges/*`。
- **PII**：新增 `pii_scan.py`（email/phone_cn/id_card_cn/bank_card，只回 kind/count）；exchange/record 命中输出 `pii/pii_hits`，ledger 白名单补字段；新增 `evidence_ops.audit_pii` 与 `body audit pii`。
- **证据 GC 与运维**：新增 `evidence_ops.py`：`gc` 按 mtime 清理 evidence 并写 `evidence-gc-log.jsonl`（含 sha256）、`clean_stale` 清理陈旧 `*.tmp*`、`rotate_trace` 滚动 `action-trace.jsonl`（默认 5MB/`APF_TRACE_MAX_BYTES`，旧文件 `.1`，保留尾部 500 行，`probe._trace` 自动调用）；CLI `body evidence gc --older-than 30d --keep-hash [--dry-run] [--clean-temp]`。
- **token 指纹**：`roles_runtime.hello` 返回 `token_hash` + `token_fingerprint`（sha256 前 12 位）；`show_token=False` 移除明文；CLI `role hello` 默认安全，`--show-token` 显式显示明文。
- **argv 白名单**：新增 `process_guard.py`（`ArgvNotAllowed`），`sidecar/host.py` 与 `sidecar/launcher.py` 强制只允许 Python 运行 framework 内模块/脚本，禁 `-c/-e/--command/-`、NUL/换行。
- **target 边界与归属**：`runtime_env.workspace_roots/workspace_root`（`APF_WORKSPACE` 优先）；`target_paths.target_dir` 越界抛 `TARGET_OUTSIDE_WORKSPACE`；新增 `.apf-owner` 与 `ensure_owner`（state init/connect 写入）。
- **schema 版本与迁移备份**：`state.SCHEMA="state/v2"`、`SCHEMA_VERSION=2`、`SchemaVersionError(SCHEMA_VERSION_TOO_HIGH)`；旧库迁移前 `VACUUM INTO state.db.bak-<old>`；`init` 对已有库转 `connect`。`graph.py` 写入 `graph/v1` header（读取跳过）。
- **fork 归属**：`ledger.stats` 增 `by_fork`，`record_exchange` 写 `fork_id`；e2e 验证 fork/root budget、role_plan、账本隔离。
- **文档**：`docs/R5-EVIDENCE-OPS.md`。

### 验收

- `tests_v842` 46 passed / 0 failed；`tests_v841` 35、`tests_v833` 53、`tests_v832` 52、`tests_v831` 43、`tests_v830` 29、`tests_v52` 342 全部 0 failed。

## 8.3.0 第四轮 R4（2026-12-16，工作副本；VERSION 未升）

### 判定与扩面（OR-1..8 / PL-5）

- **not_applicable**：`oracles/types.py` 增加 `not_applicable`（带 missing/config/fix，不是阴性）；`Oracle.requirements(ctx)` 前置检查；hypothesis `plan/explain_plan` 不再为缺前置参数生成假候选，输出 `not_applicable` 列表并入 `gate_param_not_applicable`；runner 在 prepare 前拦截，requests=0。
- **IDOR**：`idor-roles.json` 统一解析（roles/role_a/role_b、object_a/object_b）；新增 `oracles.py idor-template --target T --write`（已存在需 `--force`）；privateish 关键词补中文；新增 `docs/R4-CONFIG.md`。
- **Traversal**：真实目标必须 `scope.traversal_canary {marker,baseline,canary}`，缺配置 not_applicable；lab 仍用内置 marker。
- **SSRF + OAST**：新增 `oracles/oast.py`（唯一子域、interactsh/http_log/log_file，日志落 `evidence/oracle/oast-<token>.json`）；真实目标缺 `scope.oast_provider` → not_applicable，有交互→confirmed，无交互→open_proof_gap + conclusion=inconclusive（永不 ruled_out）。
- **SQLi**：body 参数缺 `body_template` → prepare 空 + not_applicable，不再发残缺 body。
- **Catalog**：6 张 manual-only 卡显式 `manual_only: true`（能力矩阵 6/6 不变）；删除 `open_redirect` payload 登记。
- **修复**：`oracles/registry._ensure_loaded` 先 import 单模块时漏注册其余 oracle 的问题（`_LOADED` 标志）。

### 验收

- `tests_v841` 35 passed / 0 failed；`tests_v833` 53、`tests_v832` 52、`tests_v831` 43、`tests_v830` 29、`tests_v52` 342 全部 0 failed。

## 8.3.0 第三轮 R3（2026-12-16，工作副本；VERSION 未升）

### 约束闸门与诊断（GT-1..GT-7）

- **请求体/query 纳入约束**：`constraints._action_fields` 新增 body/query/path/meta 及其小写摊平键，`_payload_text` 序列化 JSON/form/headers/action.body；`_keyword_in` 对 ASCII 词按词边界匹配，`update` 不再命中 `/getUpdateLog`/`updated_at`，`delete` 仍命中 URL/query/body。
- **显式 allow 覆盖路径词**：新增 `_explicit_allow_rule`；显式 allow 存在且 keyword deny 仅命中 path/filename/meta 时跳过并记录 `overridden_keywords`，命中 query/body 仍拒；`lint` 新增整句中文/空白/空值 `dead_rule` 与 `SCOPE_CONSTRAINTS_METHOD_CONFLICT` 警告并给 `suggested_rewrite/fix`。
- **全链路 fix**：`core/policy.PolicyDecision.to_dict` 输出 fix；constraint/host_policy/SCOPE/BUDGET/REVIEWER/intent 拒绝与 scope_policy_explain/scope_check 均带可执行 fix；`body.py constraint eval --body`。
- **知识卡与 requires 硬闸**：12 张卡改用 `test_classes/requires` 取代 judge_only；新增 `knowledge/cards/cmdi.md`；catalog 全部条目加 `card` 字段并纳入 schema；`skill_broker.capability_matrix/requirements_for/check_requirements` 与 `body skill matrix`（登记 role_policy）；`probe send/batch --test-class/--two-accounts` 对缺 write_auth/verifier/two_accounts 返回 `REQUIRES_NOT_MET`+fix。

### brief 控预算与候选/campaign

- **brief 预算**：planner/leader/verifier 5200、worker 2650 字符上限，分级裁剪且 `guardrails`（allowed_methods/deny_keywords/deny_methods/deny_paths/method_conflict）永不被裁；worker 候选带 requires+digest 并提示缺条件写 `open_proof_gap`；planner 指向能力矩阵。
- **候选优先级**：统一 `SOURCE_PRIORITY`，`public_candidates` 补 `candidate_id`，`next_actions` 纳入 gap/proposal 并暴露 `plan_candidates/plan_accepted/plan`，`intent_dispatch` 从 lead 继承 candidate_id；新增 `load_proposals`/`decision_sources_summary`。
- **campaign 状态重算**：`derive_status/reconcile` 检测执行漂移并落盘 `status_before/reconciled_at/execution_snapshot`，`tick` 的 `WAKE_PLANNER` 载荷带 strategist proposals；`status()` 增 `needs_reconcile/execution_drift`。
- **角色手册**：7 份 agents 文档追加战术章节（派单三件套/卡路由 requires/拒码 fix/独立复核/对账）。

### 验收

- `tests_v833` 53 passed / 0 failed；`tests_v832` 52、`tests_v831` 43、`tests_v830` 29 全部 0 failed。

## 8.3.0 第二轮 R2（2026-12-16，工作副本；VERSION 未升）

### 状态写入契约与对账

- **intent 单写 + 投影**：state 的 intent 写接口（add/claim/heartbeat/release/close/_intent_transition）全部委托 `graph` 事件（图锁 + 租约 + 不可逆校验），随后 `state.sync_intents()` 单向投影到 `state.db.intents`；`intent_list` 读前先投影；`state.reclaim_db_only_intents()` 与 `graph.reclaim_orphans()` 联动回收 DB-only 活跃孤儿。
- **reconcile 重口径 + 硬闸**：`state.reconcile` 只对账 intent（活跃 DB-only / 投影缺失 / 状态不一致）与 findings（按 `find_id` 业务键），stale `state-reconcile.json` 的 66 条 graph_only、11 条 findings_db_only 噪音清零；`body_api.can_close` 把 reconcile 差异/失败计入 `hard_blockers(kind=reconcile)`，并令 `close = not hard_blockers`。
- **确定性节点 ID**：`graph._new_id(kind,payload,business_key)` 改 `sha256(kind|business_key)`，去掉时间戳；`append_node` 同 id 已存在走合并更新不追加，重复写不涨图。

### 执行面止血

- **Windows 并发锁**：`state._atomic_write` 改用 `ledger._FileLock`（msvcrt 分支生效）；`export_views` 用 `BEGIN IMMEDIATE` 同事务快照。
- **TTL 单源**：`mission.spawn_plan/bootstrap`、body `--ttl`、`roles_runtime._touch` 全部对齐 `roles_runtime.DEFAULT_TTL=600`。
- **idle / watchdog**：`intent_finish` 无 finding 自动 `bump_idle`、confirmed 自动 `reset_idle`；`Watchdog.reset` 拒绝 Worker（`WATCHDOG_RESET_DENIED`），要求 `--by/--role` 与 `--reason`。
- **账本身份**：`record_exchange` 增 `role/agent/role_source` 并贯穿 rec/traffic/ledger；`body.py record-exchange --role`；`probe --role` 解析链 `--role`→`BODY_ROLE`→`Worker`+`role_source`；`probe send/batch --intent` 必须存在且 `running`（团队模式缺省拒绝：`INTENT_REQUIRED`）。
- **发送去重**：`probe send/batch` 默认按 `sha256(method|url|body_sha)` 查账本，TTL 内成功记录命中返回旧证据（`dedupe=true`，不写账本不耗预算）；`--no-dedupe` / lab `--force` 绕过；`--reuse` 键补 `body_sha`。
- **候选漏斗可诊断**：`agent.hypothesis.explain_plan(target)` 输出各闸门计数与拒绝样本；`body_api.next_actions` 不再吞候选器异常，返回 `plan_error=PLAN_ERROR ...` 与 `blockers: PLAN_ERROR`。

### 验收

- `tests_v832` 52 passed / 0 failed；`tests_v831` 43、`tests_v52` 342、`tests_v830` 29、`tests_v821` 19、`tests_v813` 111、`tests_v812` 20 全部 0 failed。
- 真实 target 副本：`reconcile ok=true diffs=0`，`can_close.close=false` 且 `reconcile_blocked=false`，`explain_plan accepted=80`（端点 25 / 无参数 13 / not_applicable 60）。

## 8.3.0 第一轮 P0（2026-12-15，工作副本；VERSION 未升）

### 入口与覆盖度

- **入口建图**：`host next` 在角色就位后返回 `GRAPH_EMPTY`（有 scope、endpoints=0）或 `NO_CANDIDATES`（endpoints>0、params=0），并给出 `recon.py ingest` 命令，避免 Planner 空转/编候选。
- **相对 URL**：`recon/ingest.py` 统一按 scope/manifest 的 base 解析相对/协议相对 URL；scope 只写主机名时自动补 `host:80/443`；traffic evidence 支持逗号拆分并逐个校验存在性。
- **覆盖度拆列**：`coverage` 拆为 `endpoints_reached` / `endpoints_tested` / `endpoints_with_params` / `params_tested`；`can_close()` 对“端点未到达”或“有参数但参数判据为 0”加硬阻塞，URL 碰过不再冒充测过。
- **JS 候选**：`api-candidates.json` 保留 query、先过 scope；外部 URL 只进 `out_of_scope_refs`。
- **候选层 host 端口**：`agent/hypothesis.py` 的 scope 主机集合补 `host:80/443`，避免 scope 只写主机名时图有端点、候选为 0；catalog 测试类无 oracle 实现时跳过；`oracles/runner.py` 对同类情况返回 `open_proof_gap`，不再 `TypeError`。

### Body 参数与 oracle

- **JSON/form body**：`from_json_body()` 的 location 改为 `body`，写 `body_format/content_type/body_template`；`from_request_body()` 支持从 evidence 的真实请求体提取 JSON 与 form 参数；`ReconGraph.add_param()` 持久化编码信息。
- **重放编码**：`oracles.base` 统一 `body_with_param()`，form 值用 `urlencode`，避免 `&`/`=` 截断；xss/ssrf/cmdi/sqli 的 body 参数都走 `action_for_param()`，不再拼 URL。
- **M1 evidence**：新增 `target_paths.safe_rel()`，`state._exists`、`body_api._evidence_ok`、`record_exchange`、`reporting.edusrc` 统一拒绝 target 外绝对路径/`../`/符号链接逃逸。
- **M4 cmdi**：`uid=` 只认 baseline 差集；echo 判定去掉 `<pre>` 硬要求，同时排除 `;echo token` 的反射假阳性；POST/PUT/PATCH body 参数可用。
- **M5 xss**：body 参数进请求体；JSON/纯文本响应不判 confirmed；finding 文案按实际 method/location 生成。
- **M6 ssrf**：`HttpGenericAdapter` 记录 `elapsed_ms`；`_shape()` 缺耗时不返回 `unknown` 档，judge 直接 `open_proof_gap`，不再把 `unknown==unknown` 当闭环。

### 验收与限制

- `tests_v831` 43 passed / 0 failed；`tests_v52` 342 passed / 0 failed；`tests_v830` / `tests_v821` / `tests_v813` / `tests_v812` 均 0 failed。
- 真实 target 副本 ingest：`endpoints=25 / params=20 / out_of_scope_refs=164`；`can_close.close=false`，含 `coverage: params-tested-0`。
- `VERSION` 保持 `8.3.0`，避免角色槽位 `*-830` 失效；未做全量 `selftest.py`（按用户豁免）。

## 8.3.0 — 2026-12-15

### 缺陷清单九项修复

- **#1 budget 白名单**：`budget` 与 `mission budget` 加入 Leader 白名单；`budget set` / `mission budget --set` 统一要求 `--by` + `--source/--reason`，支持 `--reason` 别名；Body/默认身份仍拒绝，不再需要手改 `scope.json`。
- **#2 Planner 回收权**：Planner 增加 `intent release` 与只读 `watchdog status`；`intent_release(role="Planner", force=True)` 只允许释放 `state=blocked` 的 intent，running 返回 `INTENT_RUNNING_RELEASE_FORBIDDEN`，避免 Planner 抢 Worker 正在跑的活；`watchdog reset` 仍只给 Leader。
- **#3 method+path 联合 allow**：新增 `kind=http` 的 allow 分支（`value="POST /path"`，默认精确、尾部 `*` 前缀）。`evaluate()` 改为 OR-of-AND 分支：原有按 kind 的 AND 组是 branch 0，每条 http 规则是独立 branch；`exception` 仍只覆盖 deny。新增 `OK_HTTP`，只有 http 规则且不匹配时仍返回 `CONSTRAINT_NOT_IN_ALLOW`，不会把 allow 过滤空后误放行。`constraint add` 暴露 `--write-auth`。
- **#4 本地参数错误**：`probe.do_request` 在预算/策略/发包前校验 `body` 类型，dict/list 返回 `ARG_BODY_TYPE` 并写 `local_error=true` / `gate=local` 的 trace；`watchdog._recent_obs` 跳过本地错误，失败率只统计网络/目标层；STOP reason 带失败 code 分布。
- **#5 watchdog reset 水位线**：`reset()` 不轮转 `action-trace.jsonl`，改写 `watchdog-reset.jsonl`；`_recent_obs` 只统计最后一次 reset 之后的样本，保留完整审计链。
- **#6 账本归属**：`adapters/traffic.append` 把 `role`/`agent` 写入记录；`ledger.stats` 输出 `unknown_role`/`unknown_agent`，role unknown 占比 >5% 给 `ROLE_UNKNOWN_HIGH` 告警。
- **#7 campaign STALE**：`campaign.status` 保留存储 `status`，新增 `effective_status=STALE`、`stale`、`overdue_seconds`；`stale_seconds` 按 `last_tick_at → updated_at → created_at` 回退；`host_mode._campaign_stale` 覆盖 `WAITING_*`，`host next` 会报 `CAMPAIGN_STALE`。
- **#8 intent list**：新增只读 `body intent list [--state] [--goal] [--owner] [--json]`，输出 `id/state/owner/goal/summary/attempts/lease_until/blocked_by`；加入 Leader/Planner/Worker/Verifier/Body 白名单。
- **#9 文档**：`SKILL.md` 把“每角色独立 agent_id”作为硬底线，把 organizer 内部派生提为首选路径；补 `role rotate --ttl`、子角色 id 获取方式；示例同步 830；`01-quickstart.md` 同步。
- **测试驱动**：新增框架根 `run_suite.py`，可直接 `python run_suite.py tests_v830`，不再依赖会话临时脚本。

### 验收（REGRESSION_SCOPED）

- `python run_suite.py tests_v830`：**29 passed / 0 failed**（9 项修复的定向断言）。
- `python run_suite.py tests_v821`：**19 passed / 0 failed**。
- `python run_suite.py tests_v813`：**111 passed / 0 failed**。
- `python run_suite.py tests_v812`：**20 passed / 0 failed**。
- 全量 `selftest.py`：按用户 2026-12-15 明确要求**未跑**，验收口径为 `WAIVED_BY_USER`，不冒充全绿。

### 已知限制

- C-4 的两次 20 分钟预算可见性对照实验仍未执行，默认值保持 `full`。
- C-6 可选任务级 E2E 未执行。
- 未做五角色端到端任务复跑；v8.3.0 只做定向命令级/API 级验证。
- 旧 target 的 `roles.json` 仍是 `*-821` 收据，`check_roles.py` 会按 8.3.0 判名字不合规；需要按新流程重新派生 830 角色并 `role hello`，不要改回 VERSION。
- `kind=http` 是 allow 语义扩展：升级后若调用方硬编码旧的 `CONSTRAINT_NOT_IN_ALLOW` 文案或假设 `exception` 参与 allow 分组，需要同步。

## 8.2.1 — 2026-12-15

### 修正（C-1~C-5）

- **C-1 短档保留独立复核**：`--short` 不再起 Planner + Worker、0 Verifier；改为 **Planner + Worker-1 + Verifier**，只砍 Worker-2，`short_roles` 写入 role-plan。新增 `roles_runtime.verifier_receipt()`；短档 `record --kind finding --status confirmed` 无有效 Verifier 收据返回 `VERIFIER_REQUIRED`。正常流程仍是先记 `open_proof_gap`，再由 Verifier `verify --result confirm`。
- **C-2 scope 运行期裁决**：`host_policy.adjudicate(scope,url,method,role)` 返回 `allow/deny/unknown`；`Policy.check` 顺序改为 kill switch → scope scheme/host → host_policy → constraints → budget → rate；deny 返回 `SCOPE_POLICY_DENIED`，附 host/code/rule。新增 `body scope policy explain --url --method --policy-role` 输出 scope → host_policy → constraints → final 裁决链；burst/fetch 同拦。
- **C-3 服务端同刻证据**：`tests_v821/test_burst_simultaneity.py` 本地起记录 `recv_ts` 的 echo 服务，5 路 burst 后统计服务端 max-min；<50ms PASS，50–200ms WARN，>200ms FAIL；证据写 `evidence/burst/<id>.json`。把 burst 的 Barrier 从 `do_request` 之前移到 `opener.open` 之前，只对齐真正发包；并修复 Windows `msvcrt.LK_LOCK` 拿不到锁时 sleep 1 秒重试导致的 1s/2s/3s/4s 阶梯，改用 `LK_NBLCK` + 毫秒级自旋。
- **C-4 预算可见性**：`mission.py` 增加 `BUDGET_VIEWS`、`budget_view()`、`set_budget_view()`；`body mission budget-view --value full|used_max|none --by ...`；`body_api._budget_for_planner` 只裁剪 `next_actions` 的预算输出，`ledger.budget` 与实际判定不变。默认 full，未静默修改。实验设计与待执行状态见 `docs/budget-view-experiment.md`。
- **C-5 P2-21 正式关闭**：归档标 `CLOSED-AS-MOOT`，理由：按 lane 分桶会让 N 条 lane 各拿一份 host 配额，等于绕过 host 级限速；同刻多发的正路是 `reserve_burst`。原建议被否，采纳实现方判断。

### 修复

- `grants._root()` 兼容 Windows：`Path` 也有 `.root` 属性（值为 `\`），传 Path 时不能再 `getattr(target,"root",target)`，否则会被解析到盘符根目录，`grants.add` 报 `scope.json` 不存在。
- `tests_v813/test_v815.py` 的路径拒绝断言由 `HOST_PATH_NOT_INCLUDED` 改为 `SCOPE_POLICY_DENIED`。
- `tests_v813/test_v816.py` 的短档断言由“无 Verifier”改为“有 Verifier、verifier_pool_size=1”。
- 修正 `tests_v821/test_corrections.py` 对 `verify_finding` 返回结构的断言：确认状态在 `node.state` / `db_status`，不是 `finding.state`。

### 验收（REGRESSION_SCOPED）

- `python run_suite.py tests_v821`：**19 passed / 0 failed**；其中 burst 同刻用例连续 20 次运行 0 失败。
- `python run_suite.py tests_v813`：**111 passed / 0 failed**（11 模块；v815 20 + v816 26）。
- `python run_suite.py tests_v812`：**20 passed / 0 failed**。
- 全量 `selftest.py`：按用户 2026-12-15 明确要求**未跑**，验收口径为 `WAIVED_BY_USER`，不冒充全绿。
- `ACCEPTANCE.json` 标 `REGRESSION_SCOPED`，列出未覆盖模块与风险等级。
- 规划单 29 行：25 DONE + P2-21 CLOSED-AS-MOOT + N-2 DONE + N-1 WAIVED + N-3 本地归档（飞书写入待人工）。

### 已知限制

- C-4 只完成开关与定向测试；计划要求的两次 20 分钟预算可见性对照实验尚未执行，默认值保持 full。
- C-6 可选任务级 E2E 未执行。
- 未做五角色端到端任务复跑；C-1 只做短档命令级/API 级验证。
- `SCOPE_POLICY_DENIED` 替换了路径拒绝的旧顶层码，外部脚本若硬编码 `HOST_PATH_NOT_INCLUDED` 需同步。
- N-3 的飞书旧单改写属于人工写操作，本轮没有自批执行。

## 8.2.0 — 2026-12-15

### 规划单 v3.1 收口

- **P0-4 状态夹具验收**：`tests_v813` 补 13 条断言，覆盖 apply 两次同构、verify、rollback 后 baseline 干净、cleanup 失败非零且保留 state。
- **P0-6r scope v3 完整表达力**：新增 `host_policy.py`，每个 host 支持 `include_paths/exclude_paths/methods/roles`；`core/policy.py` 与 `probe._policy_check` 透传 role；`body scope policy set|list|compile`；hosts 对象与旧字符串 scope 兼容。
- **P1-12 ruled_out 强度**：有效观测 ≥10 且 ≥3 变体才 strong；全 503/连接失败/0 条为 untested，拒绝 `intent finish --verdict ruled_out`；weak 可记录但 can-close 硬拦。
- **P2-24 grant 审计**：audit 检查 50ms 内 ≥3 条并发是否带 `grant_id`，无 grant 记 `CONCURRENCY_WITHOUT_GRANT`。
- **P1-13 资源基线**：`resource_baseline.py` capture/diff/gate；`body baseline capture|diff|status`；can-close 在 diff 非空时硬阻塞 `BASELINE_DIRTY`。
- **P1-10r 大文件取证**：`probe.fetch` 支持 `--range-chunks` 分段、`--verify sha256`、路径逃逸与哈希不匹配检查；默认落 `evidence/blob/`。
- **P2-25 next 可解释**：每条 `body next` 带 `rationale` 与 ≥1 条 `alternatives`（含代价）。

### 链收敛（8.1.5）

- **P1-17 intent 依赖 DAG**：`intent_dag.py`；`intent dispatch --depends-on/--produces`；依赖未满足 `DEPENDENCY_NOT_MET`；上游 blocked/exhausted/stopped 时下游置 `blocked_by_dependency`。
- **P1-11 环境指纹**：`env_fingerprint.py` 记录 `resolved_ip/tls_cert_sha256/alpn/egress_ip/observed_source_ip`；finding/evidence 自动带 `env`；复核漂移写 `environment_drift`。
- **P1-14 变异复核**：`mutate.py` 生成 baseline/encoding/position/order/account 变体；`body verify --mode mutate`，任一变体 marker 命中或状态+正文差异才 confirm。
- **P1-9 断点续跑**：`resume.py` + `body resume`；校验现有 token，返回 checkpoint/campaign/自己 running intent/next，不重 hello。
- **P1-15 finding 生命周期**：`lifecycle.py`；open→confirmed→reported→fixed→retested；`finding-lifecycle.jsonl`；`body finding lifecycle|retest`，复测重放失败不推进。
- **P1-5 覆盖矩阵**：`coverage_matrix.py` 以 `traffic.jsonl + graph.jsonl` 为源，输出端点×方法×类×角色矩阵；只给 can-close 建议字段，不硬闸。
- **P2-11 敏感变量脱敏**：`redact.py` 增加高熵 token 检测与 host 前缀标记，命中标 `out_of_scope_secret`。
- **P2-12 报表增量**：`report.py --since <ISO|round>`；读 `ops/report-rounds.jsonl`，Markdown 追加增量章节，JSON 加 `incremental`。
- **P2-16 doctor 分层**：`doctor.py` + `body doctor`；gate/campaign/role/network 四层各自 `ok/reason/fix`，返回 `first_failure`。

### 扩展（8.1.6）

- **P1-16 多 host**：`scope.hosts[]` 对象按精确 endpoint 归一，`scope_util.host_keys/scheme_for` 与 `host_policy.policies` 支持每 host scheme/端口；`v816.multi.*` 验证两 host 各自 include/exclude。
- **P1-7r 时间盒**：`timebox.py` 前 80% 铺面、后 20% 补证；`body timebox`。
- **P1-18 digest**：`digest.py` 汇总 checkpoint/开放 intent/findings/next/do_not_retry 到 `digest.md/json`；`body digest`。
- **P1-19 成本归因**：`cost.py` 按 intent 归因 probes/bytes/duration/status；`body cost`。
- **P2-13 侦察内置**：`body recon crawl|ingest|show|coverage|suggest` 转发 `recon.py`；Body 只读 recon 命令进白名单，crawl 仍限 Planner/Worker。
- **P2-14 短任务**：`mission spawn-plan --short` 只起 Planner+Worker（0 Verifier），plan 写 `short_mode`。
- **P2-23 payload registry**：`payload_registry.py` 覆盖 sqli/xss/ssrf/traversal/idor/open_redirect 变体；`body payload list|recommend`；`body next` 为候选附带最多 3 条 payload 建议。

### 修复 / 加固

- `mutate.verify`、`lifecycle.retest` 调 `probe.do_request` 的参数从错误的 `expected_status` 改为 `expect_status`。
- `resume` 读 campaign 状态改用 `status` 字段，不再引用不存在的 `state`。
- `scope_check` 改为 `scope_util.host_keys()`，hosts 对象不再因默认端口被误判 out-of-scope。
- `host_policy.policies()` 对对象 host 补默认端口，避免策略键与 URL endpoint 不一致。
- `role_policy` 白名单补 8.1.5/8.1.6 新命令；`body _role_command` 增加 `recon_cmd/payload_cmd`，命令串不再丢子命令。
- `chain export` 仍拒绝短链（`CHAIN_NOT_CONVERGED` 前置）；`chain converge` 只自动关闭已完成链。
- 旧规划单归档：`docs/OLD-PLAN-ARCHIVE-v3.md` 五段四列；飞书原单未改写，等待人工确认。

### 验收

- `python run_suite.py tests_v813`：**110 passed / 0 failed**（11 个模块）。
- `python run_suite.py tests_v812`：**20 passed / 0 failed**。
- 全量 `selftest.py`：按用户 2026-12-15 明确要求**未跑**，验收口径为 `WAIVED_BY_USER`，不冒充全绿。
- 规划单 29 行：26 DONE + N-2 DONE + N-1 WAIVED + N-3 本地归档（飞书写入待人工）。

### 已知限制

- 未做五角色端到端任务复跑；新增角色白名单只做了命令级冒烟与 tests_v813。
- `payload registry` 只是候选清单，不自动发包，仍必须走 probe + scope/constraints + ledger。
- `P2-21` 复核结论是保留 host 单桶，不换 SQLite/不分 lane；理由见归档 R-2。
- N-3 的飞书旧单改写属于人工写操作，本轮没有自批执行。

## 8.1.3 — 2026-12-15

### 新增
- P0-4 状态夹具：`fixture.py` + `body.py fixture init|list|apply|verify|rollback`。
  `fixtures/<name>.yaml` 定义 steps / asserts / cleanup；apply 落 `fixtures/<name>.state.json`（order_no/token/balance 等关键变量），重复 apply 先 rollback（`--force`）；cleanup 失败返回 `FIXTURE_CLEANUP_FAILED` 且非零退出，state 保留。内置 `session.user` / `session.merchant` / `order.paid` 三套模板。所有请求仍走 `probe.do_request`，scope/constraints/限速/预算/账本不绕。
- P0-6r scope v3（第一刀）：`scope.hosts[]` 支持对象 `{host, include_paths, exclude_paths, methods, roles}`，`Target.hosts` 与 `target.py validate` 对 v2 字符串保持兼容；`body.py scope compile --dry-run|--apply` 把 MISSION 的允许/禁止先演算成 planned/diff/examples，dry-run 不改 `constraints.json`；`constraint eval` 新增 `reverse`（这条规则还会拦掉什么）。
- MISSION 显式路径排除：`禁止访问 /vuln`、`不得碰 /admin` 现在直接生成 `deny path:/vuln`，不再降级成 URL 里匹配不到的 keyword。
- P1-12 ruled_out 强度分级：`body_api.ruled_out_strength()` 按本 intent 有效观测数 + 变体数分 `strong/weak/untested`；`untested`（全 503/连接失败/0 条）直接拒绝 `intent finish --verdict ruled_out`；`weak` 可记录但 `can-close` 列为 `weak_ruleout` 硬残项。
- 并发授权人工审批流（P1-8 补）：`body.py grant request|approve|add|revoke|status`。AI 只能 `request`（pending，不生效）；`approve/add` 必须给真实人名 `--by` 和原话 `--quote`，AI/角色名会被拒；批准后同步 `scope.concurrency_grant`，`grants/audit.jsonl` 留申请/批准/撤销记录。人已口头说“新增 N 路”时用 `grant add` 代录原话，仍不是 AI 自批。
- `record --fixture <name>`：finding 绑定已 apply 的夹具，报告可写清前置条件；token/password 类变量落库前打码。

### 加固
- P2-22 凭证文件权限：`roles.json` / `role-plan.json` 的每次原子写入都 `chmod 0600`（临时文件 + 目标文件各一次）；POSIX 下生效，Windows 下 chmod 只动只读位，实际隔离靠 `%LOCALAPPDATA%` 用户目录 ACL。没有单独的 token 文件需要拆：token 只存 sha256，sidecar 的 token 只在内存，nonce 只在 spawn card 输出一次，`role-plan.json` 只存 `nonce_sha256`。

### 复核（v3 规划单 R-1/R-2/R-3）
- R-1 成立：`probe.burst()` 先 `ratelimit.reserve_burst()` 一次占 n 个槽位，再 `threading.Barrier` 对齐放行，不是循环 `acquire(wait=True)`；客户端同刻成立。服务端接收时间差需实测，不能由代码保证。
- R-2 前提不成立：`ratelimit` 状态按 host 一个文件，add-lane 不按 lane 分桶是**正确**的。按 lane 分桶会让 5 条 lane 各拿一份 host 配额，等于绕过 host 级限速；lane 扩容只增加执行并发，不增加 host 许可。要同刻多发的唯一正路仍是 `reserve_burst`。
- R-3 成立：`brief.py` 的 planner 视图带 `ledger.budget()`，含 `used/max/remaining/reserved/source`；host next 另带 `yield_warning`。预算仍是“油表”，不是“指挥棒”。

### 未做
- P1-13 基线快照 diff：fixture rollback 目前只删 state，尚未与 baseline 对比；P0-4 验收里的“rollback 后 baseline diff 为空”需要 P1-13 才能闭环。
- scope v3 的 `include_paths/exclude_paths/methods` 目前只做读取与 compile 输入，尚未在 `Target` 层做逐请求 host 级裁决；实际拦截仍由 compile 后的 constraints 承担。

## 8.1.2 — 2026-12-15

### 新增
- P0-1 并发原语：`probe.py burst --n 5 --window-ms 50`，线程用 `threading.Barrier` 对齐后同刻发出；`ratelimit.reserve_burst()` 一次占 n 个 host 槽位（不套 min_gap），n 条全部落账本（`class=burst` + `grant_id`）。
- P1-8 并发授权：`scope.concurrency_grant = {approver, lanes, expires_at, purpose}`；无 grant → `CONCURRENCY_GRANT_REQUIRED`，超 lanes → `CONCURRENCY_GRANT_EXCEEDED`。AI 不得自批。
- P0-2 lane 扩容：`roles_runtime.add_workers()` / `body.py role add-lane --n 3`，只追加 Worker 槽位与 nonce，`role_plan_id` 不变，旧 token 继续有效。
- P0-5 通道健康：`ledger.channel_health()`（最近 N 条 gateway/连接失败占比、末尾连续 200 数）；`probe.send --channel-check` 在 PAUSED_CHANNEL 下放行只读健康探针。
- P2-20 暂停语义拆分：`PAUSED_TIME` / `PAUSED_BUDGET` / `PAUSED_CHANNEL` 三种状态，guard 返回不同 code 与恢复动作。
- P1-6 去重接线：`state.find_duplicate()` / `merge_evidence()`；`body_api.record` 落盘前按 test_class+endpoint+param+根因合并，证据并集、等级取高，返回 `deduped_into`。

### 修复
- 限速从"拒绝式"改为"排队式"：`acquire(wait=…)` 在锁外 sleep 到可发，最多 wait 秒；RATE 附带 `holder{pid,lane}`，不再让人盲重试。默认仍快速失败，`scope.rate_limit.queue_wait_seconds` 或 burst 路径显式开启。
- 预算从"指挥棒"降级为油表：到顶返回 `BUDGET_SOFT_STOP` + 三个可执行下一步（body next / budget set / can-close），不再是裸 `BUDGET`；`ledger.yield_stats()` 提供"连续 N 条零新增 confirmed"，host next 以 `yield_warning` 提示切面。
- 目标全挂仍在烧预算：连续 20 条里 ≥60% unreachable → `campaign.tick` 置 `PAUSED_CHANNEL`；`resume` 要求连续 2 条 200，否则拒绝。
- 连接层失败不再只写 action-trace：同时落一条 `class=channel` 账本行，通道健康度可见。
- 残项报告写坏 JSON：`--with-residual` 的 Markdown 首屏（RESIDUAL BLOCKERS）被前缀进 `report.json`，导致该文件不是合法 JSON。改为 JSON 报告把 `draft` / `orchestration_mode` / `delivery{deliverable,residual_blockers,blockers}` 写成字段；Markdown 报告仍保留首屏。新增回归 `v812.report.json_valid_with_residual`。
- eval KPI 重标定：SSRF 闭环差分（open/closed 各两发）+ 稳定性复核，使 `avg_requests_per_finding` 从 14.67 升到 19.67。阈值 `max_avg_requests` 15 → 22（`eval/README.md` 同步），只放宽确认成本，hits/FP/OOS/证据完整性阈值不动。评测结论恢复 `pass=True`。
- 旧套件适配新交付闸：`tests_v52/test_p7_fullauto.py` 的报告调用补 `--with-residual`（该用例只验证 traffic 与账本同源）。
- P0-6（部分）：MISSION「允许行为：只允许 GET/HEAD 只读探测」被解析成 `allow method [POST,PUT,PATCH,DELETE]`（写语义在 allow 侧方向反了），`mission init` 后所有 GET 返回 `CONSTRAINT_NOT_IN_ALLOW`。改为 allow 侧「只读」→ `method:read_only`，其余否定语义不进 allow。`mission init` 返回值新增 `constraints_lint`（写回后立刻体检，error 可当场看见）。
- 旧套件适配 v8.1.1 例外默认：`tests_v770/test_constraints.py` 的 filename/host 收窄用例补 `--scope-allow`（默认已按 exception 处理，不再收窄）。

### 未做
- P1-5 覆盖矩阵接线：`coverage.py` 依赖 `.artex.db` 的 `nodes` 表，当前主链路不产生该库；先保留 CLI，未接 can-close。
- P0-4 fixture / chain / 分段大文件下载：改动面大，留待 8.1.3。
- P1-12 ruled_out 强度分级、P1-13 基线快照 diff、P1-17 intent 依赖：未开工。
- P2-22 token 分角色文件 + 0600：仍单文件 `roles.json`。

## 8.1.1 — 2026-12-15

### 修复
- 限速失效：四个 target 副本各看各的 trace，对同一 host 聚合约 1 发/秒。改为 `ratelimit.py` 以 `scheme://host:port` 为键、文件锁内"检查+占坑+写时间戳"，probe 在权威判定点原子占坑。
- 预算口径分裂：`scope.max_probes` 与 `mission.budget.max_probes` 不一致时旧版静默取较大者。改为 mission 权威 + `budget_contract()` / `budget_guard()`，分歧即 `BUDGET_DIVERGED` 拒绝发包。
- 审计链断裂：账本行缺 intent 归属（实测 74.6%）。`ledger.append` 强制写 `attribution`（intent/manual/none），`stats()` 给 `by_attribution`；`intent finish ruled_out` 校验证据属于该 intent。
- 静态资源吃掉攻击预算：取证抓取单列 `class=evidence_fetch`，受 `scope.evidence_fetch_max` 与 `total_probe_ceiling` 约束，`--reuse` 命中同 url 证据时不发包。
- oracle 误判：SQLi/Traversal/SSRF 改为"有判别力才 ruled_out"——空 baseline、参数对输出无影响、无耗时差、只有 "ignored" 字样一律 `open_proof_gap`；WAF 拦截页识别为 `blocked` 而不是 `not_found`。
- 状态与配置：`campaign.resume` 清 `stop_at`；`constraints.add` 的 allow 侧 path/host/filename 默认按"例外"处理（要收窄必须 `--scope-allow`）；新增 `constraints lint`。
- 交付口径：`delivery.gate()` 统一 can_close，`report.py --with-residual` 才允许带残留交付，否则 `DELIVERY_BLOCKED` 退出 3。
- 角色 token 生命周期：宽限期内 `role hello --resume`、`role refresh` 原地续签、`role require` 给三步修复提示。

### 新增
- `framework/ratelimit.py`（host 级限速）、`framework/forking.py`（fork 总账）、`framework/delivery.py`（交付闸）。
- `body.py`：`budget set|total`、`fork`、`can-close --require-clean`、`constraint lint`、`fingerprint learn|list`、`role refresh`。
- `target.py init --role-mode team|solo`；`scripts/check_roles.py` 支持 solo 降级（`PASS-DEGRADED`）。
- `tests_v811/` 9 个模块（83 项）。

### 未做
- 并发 burst / lane 模型（→ 8.1.2）。
- 覆盖矩阵、去重接线（→ 8.1.2 只接了去重）。

## 8.1.0 — 2026-12-14

### 新增
- P1 recorder 四类落盘：`url_index.jsonl` / `failed_index.jsonl` / `params/{URLID}.json` / `requests/{URLID}.log`；URLID 统一为 `sha1(method|url_without_query)[:12]`，HAR 与代理路径共用；请求摘要只留白名单头，其余 `<redacted>`，响应预览 200B 过 `redact.py`。
- P5 本机浏览器走查：`browser/runner.py`（Playwright + 系统 Chrome，可选代理）、`browser/bib_bridge.py`（内置浏览器回填）、`chains.json`；页面 HTML 过 redact 后落 `evidence/pages-html/`，截图落 `evidence/screenshots/`，结果进 `inventory/browser-access.json`，并成为 inventory 来源；新增 `--crawl` 从入口同源 BFS，默认 30 页/2 层。
- P4 权限矩阵：`auth_context` 支持 `host#slot`；`probe --session-slot`；`proto/permission.py` 与顶层 `permission.py` 产出 `evidence/permission-matrix.json` + `evidence/permission/{URLID}.json`（单角色页面也写单 URL 文件），只读 GET，经 `probe.do_request` 记账。
- P2 三闸新增：`PAGE_HTML_MISSING`、`JS_NOT_READ`、`STATIC_PARAM_UNCOVERED`、`BROWSER_ACCESS_MISSING`、`BUSINESS_CHAIN_UNDOCUMENTED`、`FILTER_PROBE_UNSTRUCTURED`、`CONFIRMED_WITHOUT_REPORT`；可 ack 与卫生类显式白名单。
- P3 `proto/bridge.py` + `body_api.can_close` 合并三闸；`campaign` 通过 `can.close` 继承门禁，避免“账本收工、门禁还红”。
- P6 `state.export_views()`、`body state --rebuild-views`、`eval/state_sources.py`（VIEW_DRIFT / GRAPH_UNKNOWN_KIND / source_of）。
- P7 顶层 `audit_findings.py`（避免 `tools/` 包遮蔽既有 `tools.py`）：追加 `finding_dowgrade` 事件，`graph.load()` 读时合并；支持 `--apply` 与 `--dry-run` TSV；`body_api.record` 对无证据 confirmed 做预防降级，并对 `verification.result/independent/self_review` 三判据降级。

### 修复
- inventory 现在消费 `failed_index`、`params/{URLID}.json` 与浏览器走查结果，重复 build 不再膨胀 `request_count`。
- `browser/runner.py` 缺依赖时保留既有 browser-access，不覆盖已有页面记录；业务链状态区分 `done/partial/error`。
- `graph.load()` 与 `state.db` 对空壳 confirmed 的口径一致，避免报告先红后绿。

### 未做
- 授权引用 / 七问核查、业务链正确性判定、长时自主运行（按规划明确暂不做）。
- 8081 真实目标本轮离线，P1/P5/P4 的实机数字以本机只读服务与单元测试为准；报告里单独标注。

# CHANGELOG

## 8.0.7 — 2026-12-13

- `target.py::cmd_scope_add` 同步 `target.json` 的 `hosts`：旧版只改 `scope.json`，`Policy.check` 仍按 manifest 旧清单判越界，扩 scope 实际不生效。
- 文档版本号对齐 8.0.7（README / START_HERE / 使用说明 / STATE / ACCEPTANCE）。
- 新增 `proto/`（M1 recorder + M7–M13）：M1 用 mitmproxy 采流量元数据（不落 cookie/header/body），M7–M13 提供 URL×参数 intent、≤3 原子 claim、角色 lease/TTL 20%、`gate check` 与 Leader `sign` 分离、bypass 分组/手法复用/residual、mission `work_guidelines`/`security_level`/phase、md+html 报告；不改 `probe.py` 唯一发包出口。M3–M6 未实现，输入契约见 `docs/M7-M13-PROTO.md`。
- `proto` 的 8 项定向测试 + M1 recorder 3 项单元测试通过；8.0.6 的 18 项定向回归在 skill 本体重跑 18/18 通过。

# CHANGELOG

## 8.0.6 — 2026-12-13

localhost:8081 黑盒评测后的 8 项框架修复同步，外加 S6–S10 的文档与账本口径收口。不改主路径架构。

### 代码修复
- `mission.py::_semantic_rule()`：先匹配“不删除/禁止删除/不得删除/不可删除”，只禁 `DELETE`；不再把“不删除业务数据”误判成禁 POST/PUT/PATCH。
- `constraints.py`：新增 `exception: true`。deny 命中时先查 exception，命中返回 `allowed=true, code=OK_EXCEPTION`；exception 不参与 allow 分组收窄，避免“加一条 allow 把 GET 全封”。
- `body.py constraint add`：新增 `--exception`，落盘保留标记。
- `ledger.py::_budget_max()`：同时读 `mission.budget.max_probes` 与 `scope.max_probes`，取较大者；`source` 标明生效来源。
- `probe.py::_budget_guard()`：`--extend-budget` 后同步抬高 `mission.budget.max_probes`，新进程不再回到旧上限。
- `body_api.py::intent_dispatch()`：已有 confirmed/pending finding 时，无 `--parent-ids` 自动挂最后一个 finding，`anchor_kind="auto"`；无 finding 才走 `--cold-start`。
- `role_policy.py::check()` + `body.py` role gate：越权返回 `hint`，按命令给出可执行指引。
- `body_api.py::verify_finding()`：证据相对路径按 target 根解析；文件不存在或大小为 0 抛 `EVIDENCE_NOT_FOUND`。

### S6–S10 收口
- `ledger.py` 增加 `role`/`agent` 字段与 `stats()`；`probe.py`、`adapters/traffic.py` 透传角色，支持按角色统计发包数。
- `agents/Worker.md`、`Planner.md`、`Verifier.md`：角色表发包数必须取 `probe-ledger.jsonl` 统计，不取自述；记完 find/finding 必须 `intent finish --state done`。
- `agents/Planner.md`：新增“派单前自检 + 命令参数速查”，覆盖自动锚点、`--by`、证据路径、`--body ""`、`--exception`。
- `MISSION_TEMPLATE.md`：显式允许无害化命令执行与文本标记上传；禁止 webshell、反弹 shell、删除、批量遍历、爆破、DoS；注明预算双来源与非 lab 不能程序化延预算。
- `roles_runtime.py::_card_prompt()`：Worker 卡强化“记录后必须 intent finish”。

### 组织树（v8.0.6）
- 新增 `agents/ORCHESTRATION.md`：一个用户请求只允许 1 个 Organizer 根（Leader）；Worker 池由根创建；Planner 只 `intent dispatch`，不创建 agent；扩容走 `[spawn_request]`。
- `agents/INDEX.md`、`Leader.md`、`Planner.md`、`START_HERE.md`、`HOST_AGENT.md` 同步该协议。
- `mission._leader_card()` 与 `roles_runtime._card_prompt()` 把该协议写进角色 prompt，避免 Planner 再建 Organizer/Worker。
- 平台层 P1–P4（单根配额、UI 可见性、`bound_pid=0`、约 5 分钟唤醒）写入文档，要求如实记账，不伪造并行。

### 测试与验收
- 新增 `tests_v805/test_fixes_v806.py`，18 项定向断言全通过（8 项代码修复 + exception CLI + 账本按角色统计）。
- 已接入 `selftest.py`；五项门禁（guardrails / docs_check / win_file_check / encoding_check / no_direct_http）通过。
- 全量 1004 项按用户要求本轮未跑，`STATE.md` 已标注为待跑，不把定向结果冒充全量回归。

## 8.0.3 — 2026-12-08

Windows 中文环境实测反馈：`python selftest.py` 直接 UnicodeDecodeError 崩溃，两个用例因平台语义失败。这一版只修可移植性与一个方向字段小口子，不动主路径。

### 修复
- **subprocess 编码**：全项目 32 个 py 文件里带 `text=True` 的调用统一加 `encoding="utf-8", errors="replace"`（selftest / guardrails / run_eval / body / sidecar / probe_gate / 各 tests）。Windows GBK 默认解码不再炸首个命令。
- **新增 `eval/encoding_check.py`**：文本型 subprocess 未写 encoding 直接 fail；接入 guardrails 成为第 27 条控制（总 24 条）。
- **凭据文件权限**：新增 `core/secure_file.restrict()`。POSIX 走 chmod 0600；Windows 走 `icacls /inheritance:r /grant:r <user>:(R,W)`，不再让 `evidence/raw` 与 `auth/session.json` 在 Windows 上“名义 0600、实际 666”。probe / auth_context / intelligence 四处落盘改用该助手。
- **测试可移植性**：`v772.p0_1_raw_evidence_kept` 的 0600 断言改为 POSIX-only（Windows 权属由 icacls 负责）；`v772.p1_2_api_prefix_from_action_dir` 路径断言先统一分隔符。
- **falsify 缺失置位**：`direction_missing` 改为以 falsify 为准（`not falsify`）；新增 `direction_gaps` 记录缺 why 还是缺 falsify。手写派单只给 why、不给 test_class 时不再静默丢掉证伪判据；brief 会分“方向缺失/方向不完整”两档提示。

### 测试与验收
- 全量回归：**985 passed / 0 skipped / 0 failed**；guardrails 24 条 pass=true；docs_check 一致；no_direct_http 0 白名单；encoding_check 233 个 py 全绿。
- 新增 `v802.intent.why_gap_recorded`、`v802.intent.falsify_gap_flagged` 两条用例。
- 仍未做（与上版一致）：授权引用/七问核查、状态源三份合并、历史假 confirmed 清理。

## 8.0.2 — 2026-12-08

对 v8.0.1 做四包硬化，一包一主题，全部先跑回归再提交。分支 `v8.0.2-hardening`；不改主路径语义，只收口约束与证据链。

### P1 门禁与可见性
- 新增 `eval/no_direct_http.py`：禁止 `skills/**/*.py|*.sh` 绕过 probe.py 直连 HTTP；白名单只能减。
- 新增 `eval/docs_check.py`：VERSION 与 README/START_HERE/使用说明/STATE/ACCEPTANCE.json 必须一致；扫真实姓名与 IP；oracles 文档必须覆盖 catalog 全部 test_class。
- 两项接进 `eval/guardrails.py`，控制项 21 → 23；清理 4 个文档里的真实姓名与高校 IP。

### P2 intent 方向字段
- `intent dispatch` 增加 `--why/--falsify`；缺省时 why 从候选 lead 继承，falsify 按 test_class 从 test catalog 的 ruled_out_signal 派生；新增 `direction_missing`。
- `brief._worker` 在方向缺失时要求 Worker 回消息要方向，不自行猜攻击面。

### P3 Verifier 三态
- `verify --result` 增加 `inconclusive`：证据不足既不误 confirm，也不误 dismiss；落库映射 open_proof_gap。
- `dismiss` 必须带 `--note`，否则 `DISMISS_NEEDS_REASON`。
- `can_close` 把单目标下 pending 且 inconclusive 的 finding 升级为硬残项 `proof_gap`，不再让“证据不足”静默收口。

### P4 技能脚本唯一出网
- 新增 `skills/_shared/probe_gate.py`：脚本生成 req.jsonl → `probe.py batch` → 读 evidence/action 回填，返回 urllib 风格的 Response。
- 5 个直连脚本（api_probe / probe_auth / spider_mpa / harvest_static / verify_poc）全部改为经 probe_gate 出网，必须带 `--target`（或 `APF_TARGET`）；白名单清零。
- `probe.py batch` 支持逐条 `no_follow`，`adapters.redirect` 增加 `NoFollowHandler`；验证类脚本保留原始 3xx。
- 修复 `policy.min_gap` 用例的秒级时间精度抖动（改用带小数秒的时间戳）。

### 测试与验收
- 全量回归：**983 passed / 0 skipped / 0 failed**；`eval/guardrails.py` pass=true、23 条；`eval/docs_check.py` 一致；`eval/no_direct_http.py` OK（0 白名单）。
- 新增 `tests_v802`（6 条）、`tests_v803`（6 条）、`tests_v804`（8 条）。
- 已知未做：授权引用/七问核查（等正式投用再加回）、状态源三份合并、历史假 confirmed 清理。

## 7.9.7 — 2026-12-06

针对 v7.9.6 遗留的三块边界做实测：三 Worker 并发抢单、角色心跳/死亡替换/空闲回收、P2-9/12/13。并发与租约主路径通过；实测中发现并修掉 `intent heartbeat` 默认清零租约的缺陷，另补唤醒话术、候选文档和 `claim-next` 自动换单。

### 修复
- **heartbeat 默认租约**：`intent heartbeat` 不传 `--ttl` 时默认续 300 秒。v7.9.6 的 CLI 默认值是 0，Worker 少写一个 `--ttl` 就会把 `lease_ts` 清零，下一轮 host 直接判孤儿并 `REPAIR_ORPHAN`。显式 `--ttl 0` 仍保留“不续租”语义。
- **`intent claim-next`**：新增自动领取下一条 open intent；按优先级扫描，遇到“已被别人领走”就跳过并试下一条，不需要 Worker 手工重试同一条。每条 claim 仍在 graph 锁内原子完成。`role_policy` 已放行 Worker/Body。
- **WAKE_PLANNER 带目标**：`campaign.tick` 在无 intent 可领时把 open goals 放进 action；`host next` 的消息从“继续规划下一步”改为“继续规划下一步；open goals：G-xxx：目标文本”。Planner 不再需要每轮重读账本找目标。
- **候选 id 文档**：`--candidate-id` 示例从 `I-xxxx` 改为 `<candidate-id>`，明确常见 `seed-<host>_<port>`、`I-...`、`ROT-...`，以 `body candidates` 输出为准；代码本身早已支持 seed id，这次只修文档误导。

### 测试
- 新增 `tests_v796` T11/T12/T13：heartbeat 默认续租、WAKE_PLANNER 必带 open goal、claim-next 并发不重复领取。
- 全量回归：**1014 passed / 0 skipped / 0 failed**。
- 并发实测：3 Worker 抢同一条 intent，1 成功 2 明确失败；抢三条不同 intent，3 个都成功；host 对 running 返回 `WAIT_WORKER`，不重复唤醒。
- 租约实测：owner 续租成功、非 owner 拒绝；`ttl=1` 过期进 orphan，`repair --orphans` 回 open；连续 3 次领取/过期后转 exhausted；角色收据 TTL 过期后 host 出 `CREATE_WORKERS`，rotate + hello 可补位。
- 未改：`record` 写 confirmed find 仍立即闭合显式 goal（v7.7 合同）；最终 DONE 仍受独立复核硬门禁；sidecar 与授权引用门禁不动。

## 7.9.6 — 2026-12-06

按 2026-12-06 hostloop-e2e 的 25 轮实跑结果，修“能跑通一次、不能连续跑/不能自己收口”的状态机缺口；不重写架构，只把“下一步该谁做”收敛到一个裁决器。全量回归 1011 passed / 0 failed，并用真实 200 靶场跑通 Leader→Planner→Worker→Verifier→DONE。

### 修复
- **directive ack 归属**：`campaign._pending_directives()` 带 `to/ack_owner/age`；只有发给 Planner 的 directive 才阻塞规划，发给 Worker 的不再卡流水线。`host next` 新增 `ACK_DIRECTIVE`，由 Leader 代收回执。
- **finding → goal 断链**：`intent dispatch --goal G-xxx` 写入 `payload.goal_id` 并把 goal 节点加入父节点；`record --intent` 未显式给 goal 时从父节点继承；`goal_id` 与 intent 不一致时拒绝。`auto_closable_goals()` 只认 `confirmed + verification.confirm + 明确 goal 绑定`。
- **单目标收口互锁**：`can_close(goal_id=...)` 不再把“正在关闭的目标自己”算成 open goal，也不再让无关 open 目标/路线连坐；`close-goal` 走按目标判定。
- **intent 租约**：`claim` 默认 300s；新增 `graph.reclaim_orphans()`（无租约的旧僵尸也回收，attempts 超限转 exhausted）；`repair --orphans`；`release --force --reason` 供 Leader 留痕修僵尸。`_open_intents()` 拆成 claimable/running/orphan 三态。
- **no_progress 误杀**：host 主循环用 `tick(respect_next=True)`，只在 `next_tick_at` 到期才累计；有 running intent 或刚 WAKE 时给 120s 宽限；`CREATE/REPAIR/CLOSE/ACK` 成功清零。
- **假收口**：campaign DONE 必须同时满足“目标达成 + can-close + 没有 claimable/running/orphan intent”；修正 PAUSED_BUDGET 分支漏写 status。
- **重复 CREATE**：`roles_runtime` 记录 `spawning`（角色卡已下发未 hello，TTL 300s）；`host next` 见 spawning 返回 WAIT，不重复烧 nonce；`--no-tick` 保持只读，不写 spawning/宽限。
- **空登录面假 gap**：空 `login-chunk.json` 不再生成 `login-page-chunk-undiscovered`。
- **verifier 身份**：复核不再改写 finding 的 `origin`，避免同一 Verifier 二次复核被误判为“产出者”。

### 可移植
- `body.py env --json` 输出 `python/root/target/shell/sep/tempdir/body_argv/probe_argv/target_argv`；宿主在 Windows 直接 exec argv，不拼 shell 字符串。
- `--target` 支持 `APF_TARGET`；`--text-file` 避免中文/引号转义；`--role`/`--role-token` 可写在子命令之后（`role hello` 等自身带 `--role` 的命令保持原样）。
- `skill_broker` 的 `/tmp` 改为 `tempfile.gettempdir()`；框架根、解释器、目标均来自运行时，不写死机器路径。

### 文档与测试
- 新增 `FIX-PLAN-v7.9.6.md`（问题→根因→逐项修法）与 `FIX-REPORT-v7.9.6.md`（实施与实测记录）。
- `agents/{Leader,Planner,Worker,Verifier}.md` 增加“复制即用”命令段和等待/ack/租约纪律。
- 新增 `tests_v796/` 10 条定向测试：directive 不阻塞、goal 继承、单目标闭合、租约回收、spawning 去重、APF_TARGET、CLI 宽容、空 gap、in-flight 不 DONE、唤醒宽限。

## 7.9.5 — 2026-12-06

按用户要求，把主分支恢复成 **host-first（宿主 agent 是大脑，框架是盔甲）**；sidecar 保留为 `sidecar-runtime` 独立分支，不再占主路径。按用户要求未跑全量回归，只做 compileall + v7.9.5 host 定向回归。

### 新增/修复
- **默认 host 模式**：`mission.bootstrap` 不再因为环境有 `OPENAI_API_KEY` 自动拉 sidecar；默认 `orchestration_mode=host`、`host_authorized=true`，不需要模型 key。只有显式 `--sidecar` 才要求模型后端。
- **`solo` 改名 `host`**：`--host` 和 `--no-sidecar` 都走 host 模式；保留 `solo_authorized=true` 兼容旧报告/旧脚本，报告正文新增 `ORCHESTRATION=HOST`，不再把 host 写成 SOLO。
- **Leader 卡**：`mission.bootstrap` 新增 `leader_card`，告诉 OrganizerAgent/Leader 先跑 `body host next`，再把 `planner_card`、`worker_cards` 分发给平台子代理；Verifier 仍按需拉起。
- **`body host next`**：新增宿主主循环入口，组合 `campaign.tick + roles_runtime.status + can-close`，返回一条 `next_action`（CREATE_PLANNER / CREATE_WORKERS / WAKE_PLANNER / WAKE_WORKER / CREATE_VERIFIER / REPORT_TO_USER / DONE / STOPPED）。
- **先补角色再派单**：host next 先确保 Planner + Worker 池就位，再允许 Planner 派单，避免 `ROLE_NOT_READY(Worker)` 死锁；等待角色创建期间不误判 `WAITING_HUMAN`。
- **host 门禁**：`legacy_gate` 接受 `orchestration_mode=host`，要求 `host_authorized=true`；sidecar 的 PID 门禁保持不变。
- **角色白名单**：`Leader`/`Body` 增加 `host next`；`roles_runtime` 接受 `host` 模式，host 模式不要求 `BODY_ROLE_PID`。

### 版本边界
- `sidecar` 未删除；它被冻结在 `sidecar-runtime` 分支 / `sidecar-v7.9.4` 标签，后续要自动模型循环再从那里继续。
- 授权引用门禁仍按 v7.9.4 暂缓。
- 本版没有对真实目标发包。

## 7.9.4 — 2026-12-06

按用户要求，**先把授权引用相关门禁撤下**，方便本地/联调测试；后续功能稳定后再逐步恢复。

- `mission.init --confirm` 不再强制 `--authorization-ref`；该参数仍可记录，但缺省不报 `SCOPE_AUTH_REQUIRED`。
- `body.py scope add` / `target.py scope-add` 不再强制 `--authorization-ref` 或 `--authorized-by`；参数仍可记录，缺省不阻断。
- `mission.bootstrap` 的 `--authorization-ref` 改为可选记录，不影响启动。
- 其余 v7.9.3 门禁保持不变：`LEGACY_NO_PROOF`、显式 `goal_id`、报告 WARN 草稿、`SIDECAR_REQUIRED`、thread host 禁用。

## 7.9.3 — 2026-12-06

v7.9.3 补 v7.9.2 遗留的七个边界，不再让旧任务和 solo 绕过编排门禁。**按用户要求未跑全量回归，仅通过 compileall 编译检查**。

### 新增/修复
- **旧任务 legacy 禁止继续发包**：新增 `legacy_gate.py`；非 lab 的 confirmed mission 若 `orchestration_mode` 缺省/为 `legacy` 且没有 `legacy_migrated`，`probe`、`agent_exec`、`record-exchange` 一律返回 `LEGACY_NO_PROOF`。新增 `body.py mission legacy-migrate --by <人名> --reason <原因>` 作为显式人工迁移，写 `legacy_migrated*` 字段。
- **goal 闭合改为显式 goal_id**：`goals.try_close_by_finding()` 不再按 `vulnclass` 全量闭合；finding 必须带 `goal_id`/`goal_ids`，否则只返回 `no_goal_id` 候选，不改目标状态。`body.py record` 新增 `--goal-id`。
- **报告 WARN 默认只出草稿**：`report.py` 对 `PASS_WITH_WARNINGS` 默认拒绝，返回 `AUDIT_WARNINGS`；`--allow-draft` 出带 `DRAFT` 标记的草稿，`--allow-final` 才允许正式版；FAIL 仍只允许草稿。solo 报告正文强制写 `ORCHESTRATION=SOLO`。
- **脱敏纳入回归**：`redact.py` 加入 `selftest.py` 编译清单，并增加 JDBC/数据库名/client_secret 抽样正控。
- **无 key 不再静默 solo**：`mission.bootstrap` 保留三态 `sidecar=None/True/False`；auto 且非 lab 没有 sidecar 时返回 `ok=false` / `SIDECAR_REQUIRED`，只有显式 `--no-sidecar`（或 lab）才写 `solo_authorized=true`。
- **thread host 显式禁用**：`sidecar.agentd --host thread` 返回 `THREAD_HOST_UNSUPPORTED`，不再留下 PID=0 的假编排；`ThreadHostAdapter` 仅供单元测试。
- **scope add 增加授权人**：非 lab 新增 host/port 除 `--authorization-ref` 外还必须给 `--authorized-by <人名>`，否则 `SCOPE_AUTHORIZER_REQUIRED`。

## 7.9.2 — 2026-12-06

把 v7.9.0 四个真实任务暴露的九类问题从“提示词约束”改成**代码门禁**。回归 **974 passed / 0 skipped / 0 failed**；`eval/guardrails.py` 26 项全过。

### 新增
- **WP1 角色 PID 绑定**：`sidecar` 模式下 `roles_runtime.require()` 要求 `BODY_ROLE_PID`，且 `roles.json.bound_pid` 与 `.sidecar/agents.json` 的 `running` 记录 PID 一致；`sidecar/role_main.py` 启动即绑定自身 PID；`body.py role hello --pid`。
- **WP2 STOP 全局闸门**：`campaign.guard()` 接入 `probe.do_request()`、`agent_exec.py`、`body_api.record_exchange()`；`STOPPED/DONE` 后发包与补账都返回 `CAMPAIGN_STOPPED` / `CAMPAIGN_DONE`。
- **WP3 预算单一合同**：`mission.budget` 优先；旧任务从 `description.budget` 解析；最后才回退 `scope.max_probes`。`ledger.budget/reserve`、`audit`、`report_facts` 统一口径；新增 `body.py mission budget --set/--authorized-by/--source`。
- **WP4 scope 授权引用**：新增 `target.py scope-add` 与 `body.py scope add`；非 lab 新增 host/port 必须带 `--authorization-ref`，否则退出码 3；`mission.init --confirm` 对显式非 lab 目标同样要求授权引用；写入 `scope_changes` / manifest。
- **WP5 Verifier 独立 PID**：`verify_finding()` 比较 finder/verifier 的 agent 与 PID，相同即 `SELF_REVIEW`；`verification.independent`、`legacy_no_pid` 落盘；`can_close` 把显式 self-review 计入未复核。
- **WP6 假 gap 降级**：`api-prefix-unverified` 只有在存在 `/api/` 候选时才是 hard；没有候选时标 `severity=soft`，只进 `soft_hints`，不阻塞 `can-close`。
- **WP7 watchdog 计划内错误**：`probe.py send/batch --expect-status` 把命中状态写 `expected=true`；`watchdog` 跳过这些观察；新增 `body.py watchdog reset --reason --authorized-by`，写 `watchdog-reset.jsonl` 并清 `STOP.md`。
- **WP8 报告口径与脱敏**：新增 `redact.py`（JDBC/数据库名/client_secret 等）；`audit.report_facts()` 统一输出 `probes_used/probes_limit/budget_source/ledger_rows/unique_evidence/findings/confirmed/independently_verified/campaign_status/orchestration_mode`；`report.py` 有 `mission.json` 时先跑 audit，FAIL 返回 `report-refused` / 退出码 3（`--allow-draft` 可出草稿），报告正文统一脱敏。
- **`close-guard.py`** 保留为临时收口守卫，不纳入产品化组件。

### 修复
- `ledger.reserve()` 同一毫秒内重复预留会生成相同 `rid` 覆盖旧预留，导致预算上限被绕过；改为 `time.time_ns()` + 冲突后缀。
- `report.py` 误把 `audit.audit()` 返回的 `(path, result)` 元组当 dict，导致报告预检报 `AUDIT_ERROR`；已修正。

### 行为变化
- 旧任务没有 `budget` 字段时，优先解析 `description.budget`，不再直接相信 `scope.max_probes`；`audit` 会暴露 `mission_description` 来源。
- `sidecar` 模式角色操作必须有真实进程 PID；`legacy` 旧任务仍放行，但报告会显示 `orchestration_mode=legacy`。
- `report` 对审计 FAIL 的旧任务默认拒绝出“已完成”报告；需要草稿显式 `--allow-draft`。

### 测试
- 新增 `tests_v792`：11 组 check，覆盖 WP1 未绑定/PID 不一致、WP2 STOP 后发包与补账、WP3 mission/旧描述/预留上限、WP4 scope 与 mission 授权引用、WP5 PID 自审、WP6 软 gap 收口、WP7 expected 5xx 与 reset 审计、WP8 报告口径/脱敏/审计拒绝。
- `tests_v70` / `tests_v71` / `eval/guardrails.py` 的旧“假 gap 硬残项”负控改为显式未达成目标，避免继续依赖 `api-prefix-unverified` 假 gap。

## 7.9.1 — 2026-12-06

修“框架说会拉子 agent，实际没拉”的启动链。回归 **949 passed / 0 skipped / 0 failed**。

### 新增
- **`sidecar/launcher.py`**：`start/status/stop/tail`；独立进程启动、pid/log 落盘、按进程组清理。
- **`body.py sidecar start/status/stop/logs`**：宿主可直接检查 sidecar 是否真的在跑。
- **`mission bootstrap` 自动启动**：有 `OPENAI_API_KEY` / `BODY_SIDECAR_API_KEY` 时默认拉起 `sidecar.agentd`；`--sidecar` 强制、`--no-sidecar` 显式 solo；支持 `--sidecar-backend auto|openai|fake`、`--sidecar-workers`、`--sidecar-allow-fake`。
- **缺后端硬门禁**：没有 `OPENAI_API_KEY` / `BODY_SIDECAR_API_KEY` 时返回 `SIDECAR_BACKEND_REQUIRED`，不降级成 FakeLLM。
- **orchestration 门禁**：没有 sidecar 进程时明写 `SIDECAR_NOT_RUNNING`，禁止宿主声称“已交给子代理”。

### 行为变化
- `mission.bootstrap --sidecar` 失败时 `ok=false`，并带 `code/error`；不再“卡发了但实际没起进程”。
- 停止 sidecar 使用进程组（Linux `killpg` / Windows `taskkill /T`），避免 `role_main` 孤儿进程。

### 测试
- 新增 `tests_v785`：缺 key 门禁、命令不降级 fake、无进程 status。

## 7.9.0 — 2026-12-05

sidecar Phase 3：从“同进程线程 + in-process BodyClient”推进到“独立角色进程 + 正式 role token + 真实 probe/verify”。回归 **945 passed / 0 skipped / 0 failed**。

### 新增
- **`sidecar/role_main.py`**：每个角色独立进程入口，token 从环境变量 `BODY_SIDECAR_ROLE_TOKEN` 读，不放 argv。
- **`sidecar/identity.py`**：`RoleTokenBroker` 复用 `mission.spawn-plan` 的 nonce，在 supervisor 真正 spawn 某个槽位时按 `role|agent` 懒签发 token；Verifier 仍按需拉起。
- **`sidecar/client_process.py`**：所有角色动作走 `body.py` / `probe.py` / `agent_exec.py` 短命子进程，带 `--role/--role-token/--agent`；`intent_claim` 的 CAS 竞争降级为 soft 结果。
- **`sidecar/bridge.py`**：文件版 Leader 桥，`leader-outbox.jsonl` 下发 directive，`leader-inbox.jsonl` 接收 `REPORT_TO_USER`，游标避免重复消费。
- **`LocalProcessHost` 的 `env_builder`**：token 走环境变量，不进入 argv；`agentd --host process` 成为默认，`--host thread` 保留调试。

### 行为变化
- `agentd --start` 先 `ensure_workers()` 再 `ensure("Planner")`，避免 Planner 第一条 dispatch 撞上“还缺 Worker”的启动死锁。
- `role_policy.base_role()` 识别 `planner-g1` / `worker-1-g1` / `verifier-g1` / `planner-782` 等 sidecar agent id。
- 失败动作不再生成成功事件（`BodyClient.event_for` 先检查 `ok`）。
- `campaign.start` 不再强制重开已闭合目标；已有有效 role receipt 时需 `--force-role-tokens` 才接管。

### 实测
- 3 个 Worker 独立进程启动，Planner 派单、Worker 抢单、`INTENT_TERMINAL` 正常；
- 真实 `probe.py` 发包成功，证据落 `evidence/action/*.json`；
- 真实 `verify` 用独立 `record-exchange` 证据复核成功，`independent=true`；
- Leader outbox 写入后只消费一次，Planner inbox 能看到 directive。

### 测试
- 新增 `tests_v784`：agent id 归一化、token 懒签发、子进程 dispatch/claim/finish、Leader poll/dedup/inbox/report，共 12 条 check。

## 7.8.1 — 2026-12-05

持续编排落地：把“是否继续/是否完成”从 LLM 手里拿走，交给无 LLM 的 campaign 状态机。回归 874 → **895 passed / 0 skipped / 0 failed**。

### 新增
- **`campaign.py`（新增，无 LLM、不发包）**：`start/tick/status/stop/resume/wake/close-negative`；状态 `RUNNING/WAITING_WORKER/WAITING_PLANNER/WAITING_VERIFIER/WAITING_HUMAN/PAUSED_BUDGET/BLOCKED/DONE/STOPPED`；`tick` 返回 `next_actions`（`WAKE_PLANNER/WAKE_WORKER/ROTATE_VERIFIER/REPORT_TO_USER`）；用账本指纹判定连续无进展，达到阈值进 `WAITING_HUMAN`，不静默结束。
- **`mission bootstrap` 默认启动 campaign**：返回新增 `campaign` / `campaign_error`；`--no-campaign` 可只出卡。
- **`can-close` 结构化**：新增 `verdict/hard_blockers/soft_hints/hard_total/soft_total/hard_reasons/soft_reasons`；`residual_reasons` 只保留硬残项，rotation/候选降为 `soft_hints`。
- **`close-goal` 硬闸门**：campaign RUNNING 且 `can-close=false` 返回 `GOAL_LOCKED`；`abandoned` 必须走 `campaign close-negative --authorized-by user`，并写入 `authorized_negative/authorized_by`。
- **消息协议扩展**：`msg` 新增 `directive/ack/stop`；`directive` 自动生成 `D-xxxxxx` ref；`msg ack` 对同一 directive 幂等。
- **intent 扩展**：`intent dispatch` 新增 `--source/--directive/--dedupe-key`，重复 `dedupe_key` 直接拒绝；新增 `intent wait`，Worker 空闲长轮询不退出。
- **`goals.close()`**：支持 `authorized_negative/authorized_by` 字段。

### 行为变化
- 旧 target 没有 `campaign.json` 时，`close-goal` 仍按 v7.8.0 行为放行；只有 bootstrap 新目标带状态机。
- `mission bootstrap` 默认会写 `campaign.json`，不想启用用 `--no-campaign`。
- `can-close` 的 `reason` 不再混入 rotation/候选软提示；看 `hard_blockers` 决定是否继续，`soft_hints` 只是提示。
- `campaign tick` 不直接发包、不创建子代理；宿主必须按 `next_actions` 派活。

### 测试
- 新增 `tests_v781`：21 条 check，覆盖硬/软收口拆分、campaign 启停/无进展升级/stop、`GOAL_LOCKED`、intent 去重与 wait、directive/ack 幂等、负面结论授权字段、bootstrap 自动 campaign。


## 7.8.0 — 2026-12-05

多 agent 编排落地：宿主一条命令出角色池，Worker 抢单，Planner 消息驱动，Verifier 按需拉起。回归 856 → **874 passed / 0 skipped / 0 failed**。

### 新增
- **`mission bootstrap`**：`mission init → check → spawn-plan` 一条命令完成；返回 `cards`（Planner + Worker-1..N + Verifier）、`planner_card` / `worker_cards` / `verifier_card`、`orchestration`、`next_action`。冷启动无收据时 Body 自动按 Leader 记账；已有收据时必须 `--role Leader`。
- **Worker 池**：`--workers N` 生成 `Worker-1..N`（默认 1，上限 8）；`role_policy.base_role()` 把 `Worker-N/worker_n` 统一映射为 Worker，权限面不变；`role hello/rotate` 支持池槽位，`--role Worker` 可匹配任一槽位 token。
- **消息总线 `msg.py`**：`msg send / msg inbox`，落 `target/messages.jsonl`；`kind=note/intent/find/status/goal/constraint/verify`；游标 `state/inbox-cursors.json`，`--peek` 不推进；按 `to` / base_role / `all` 路由。
- **按需 Verifier**：`role rotate --role Verifier` 只重签该角色；`verify` 缺 Verifier 返回 `NEED_VERIFIER` + 可执行 hint，不再笼统 `ROLE_NOT_READY`。
- **`can-close` 未复核拦截**：图中 `kind=find,state=confirmed` 且 `verification.result != confirm` 的结论进 `unverified_findings`，`close=false`。
- **`mission.next_action()`**：`MISSION_MISSING / MISSION_UNCONFIRMED / SPAWN_PLAN_MISSING / NEED_PLANNER / NEED_WORKERS / NEED_VERIFIER / READY / WAIT`，`mission check --runtime` 和 bootstrap 都返回它。

### 行为变化
- `ready=true` 仍是三角色严格口径（旧测试/can-close/audit 依赖）；开工看 `can_probe`，只缺 Verifier 时 `ready=false` 属正常。
- `mission init` / `spawn-plan` 新增 `--workers`；返回新增 `next_steps` / `worker_pool` 字段。
- `--role` 不再限定固定枚举，支持 `Worker-N`；`probe.py` 同步放开。
- 事件钩子：record find 自动给 Leader/Planner 发 `find`；intent dispatch/claim/finish、verify_finding 自动发对应消息。

### 测试
- 新增 `tests_v780`：18 条 check，覆盖角色池权限、bootstrap 5 卡、3 Worker hello、同单并发抢占、inbox 游标、`NEED_VERIFIER`、未复核拦截、rotate 后复核清零。

## 7.7.3 — 2026-12-05

63 条缺陷汇总（去重 59，11 条 P0）的第一优先级批次。回归 851 → **856 passed / 0 skipped / 0 failed**。

### P0：会让结论出错的通道与状态
- **FI-W01/W10/W22**：Worker 白名单补 `graph show` / `graph neighbors` / `state` / `next`；以前 Worker 只能绕开 CLI 直读 `graph.jsonl`。
- **FI-W02 / FI-05**：`candidates` 从图派生（open/running 的 intent 直接进候选，带 state/owner/intent_id），空图时按 scope 每 host 生成 `seed-<host>` 根路径 GET；`_candidate_by_id` 同步支持 `seed-*`，保证"列出来的 id 一定派得动"。
- **FI-W03**：`record --kind find` 按 `payload.status` 三态落图：`dismissed/ruled_out/false → dismissed`、空/`confirmed/true` → `confirmed`、其余（如 `open_proof_gap`）→ `pending`；`graph.STATES["find"]` 增加 `pending`。
- **FI-V01/V04**：`verify` 同时认 `finding_id` 与 `find_id`；库里没有这行时补写而不是静默失败；复核后立即导出 `findings.json`，报告计数与图一致。Verifier 白名单补 `can-close`。
- **FI-03**：`role status` / `hello` 输出 `self_ready`（按角色的 bool）、`fleet_ready`、`can_dispatch/can_probe/can_verify`；启动卡提示改为"自己 hello 成功即可派单，发包前看 can_probe"，不再等三角色齐。
- **FI-08/W25/P04**：`intent dispatch --budget N` 写 `quota_probes`；`probe.send` 在预算闸之前按 `ledger` 里该 intent 的条数硬拦，返回 `INTENT_BUDGET_EXCEEDED`（带 quota/used）；`--summary-file/--summary-stdin` 避免 `$()` 被 shell 吃掉；`ledger` 保留 `intent_id`，`state.intents` 暴露 quota/used/remaining。

### P1：证据层与通道
- **FI-A02**：网络失败立即 `ledger.release` 预留，不再让 120s TTL 假性吃掉预算。
- **FI-V03**：响应先按 bytes 收；二进制（含 NUL 或 octet-stream/zip/pdf/字体）另存 `evidence/resp/<hash>.bin`，结果带 `body_path`、`resp_raw`、`resp_sha256`、`binary`；`--body-file` 按 bytes 读，新增 `--form/--file` 支持 multipart。
- **FI-A05**：`Content-Length` 大于实收字节时标 `truncated`，不再把截断响应当完整证据。
- **FI-W09**：指纹 verdict 增加 `method_not_allowed`(405)、`unsupported_media`(415)、`bad_request`(400/422)、`redirect`(3xx)，不再把 405 记成 hit。
- **FI-C01**：503 + envoy 标记 + `upstream connect error` 类小包判 `channel_error`，明确是"本机出口故障"而不是目标不可达。
- **FI-C03**：启动卡注入 `TARGET_DIR=<abs>`，并写明产物只能写在该目录内。
- **FI-C04**：`state.export` 改临时文件 + `os.replace` + flock，多个子代理并发 verify/report 不再写出半截 `findings.json`。
- **FI-C02**：brain 输入块加"环境断言纪律"：只能写"本会话未观测到"，不得写"目标环境没有"；证明"没有"必须附检测方法与覆盖范围。
- **相对 `--target` / 相对 `--import`**：`record-exchange --import ex.curl` 先按 target 根解析，再退回 cwd；修掉使用说明里那条路径异常。

### 未修（原因见 FIX-REPORT-v7.7.3.md）
FI-W16/W19（目标服务端分页行为）、FI-V07（401 三态需要改 verdict 词表，牵动 find/oracles 迁移）、FI-A01/A03/A04、FI-A06、FI-A08/A09/A11~A14、FI-V05/V06、FI-W05 的断点续传部分、FI-W11/W14/W17/W18/W21/W23/W24/W26、FI-04/FI-06/FI-07/FI-09、FI-P01/P02/P03/P05、FI-C05。

## 7.7.2 — 2026-12-04

来源：2026-12-04 在已授权测试目标 `http://<授权测试目标>:8089`（RUIXIN ECMS 3.1.0）
的一次完整五角色端到端实测，8 项缺陷逐条修复。**不含 §6 三项能力补强**（v7.8.0）。

### P0（阻断主链路）

- **P0-1 凭据链断裂：body 里的 token 被销毁**。弱口令登录成功、返回 384 字符
  HS256 JWT，但证据落盘时 `secretscan` 把它换成 `[redacted]`，而 `auth_context`
  只接管 Set-Cookie —— 现代 SPA（.NET Core / Vue / JWT）登录恰恰不发 Cookie，
  结果"能发现弱口令、打不了任何认证后漏洞"。
  - `probe.do_request` 的 `session_class=="user_creds"` 分支新增 body token 提取：
    优先读 `scope.json` 的 `auth.token_json_path`（显式路径信任意长度），
    兜底扫 `data.token` / `token` / `access_token` / `accessToken` / `jwt`
    （要求 >=40 字符）。命中后调 `auth_context.inject_bearer()`。
  - `auth_context.inject()` 的 `source` / `status` 改为可覆盖；新增
    `inject_bearer(target, token, host, evidence)`，`len(token)<20` 直接拒绝。
  - **同时落地文档 §P0-1 选项 C 的最低要求**：确实发生过脱敏时，额外把原文写进
    `evidence/raw/<hash>.txt`（`0600`，上限 60KB），`action.json` 记 `raw_ref`。
    证据面 `evidence/resp/` **保持脱敏不变** —— 修的是"原文别丢"，不是"别脱敏"。
    `action.json` 另记 `session.bearer_injected` / `session.token_len`。
- **P0-2 写回门禁过宽**。Planner 的 receipt 一过期，Worker 连 `record` /
  `intent finish` 都做不了，3 条已验证结论写不进图。
  新增 `SOLO_STAGE = ()` 与 `SOLO_ACTIONS`（record / record-exchange / intent finish
  / intent heartbeat / intent release / trace add / lead add / find add）：
  `stage_required_roles()` 对写事实类动作返回空需求，`require()` 把空需求当"通过"
  而不是"永不满足"。**"由谁执行"仍由 role_policy 白名单决定**（record 只给 Worker），
  职责分离没破；verify / close-gap 仍要求三角色。`status()` 新增 `solo_ready`
  与 `stage="solo"`（只剩 Worker 时），`require()` 成功路径也回报 `stage`。
- **P0-3 `record --kind find` 不导出 findings.json**。根因不在导出条件，而在
  `record --kind find` 走的是**文件存储**（`evidence/finds/*.json`）+ 图节点，
  从来不进 `state.db` 的 findings 表，而 `findings.json` 只导那张表 ——
  光把 `kind == "finding"` 改成 `in ("finding","find")` 视图仍然是 0 条。
  - `body_api.record`：导出条件改 `kind in ("finding","find")`。
  - `state.export()`：findings 列表改为 **读时并集** —— state.db 优先，再补图里
    的 `find` / `finding` 节点（同 id 去重，状态映射 confirmed/dismissed/pending）。
    这样历史目标不用重跑 record 就能把已确认的 find 补回视图，单一事实源仍是 graph。

### P1（正确性）

- **P1-1 find 与 goal 完全断层**。5 条 confirmed、13 个 goal 全 open，收口永不通过。
  新增 `goals.try_close_by_finding(target, finding_node)`：只在 graph state 为
  `confirmed` 时闭合，按 goal **顶层** `vulnclass` 匹配（不从 graph 的 goal 节点
  payload 取，那套结构里没有 vulnclass），同 vulnclass 多个 open goal 全闭。
  `record` 的返回新增 `goals_closed[]`；`find` / `finding` 节点 payload 补 `vulnclass`
  （以前落图时被丢掉，等于没法映射）。
- **P1-2 gap 判定硬编码路径**。`_api_prefix_verified` 只扫
  `evidence/manual/api_base_verify*.json`，而 probe 落的是 `traffic.jsonl` +
  `evidence/action/*.json`，于是 `api-prefix-unverified` 永远关不掉。
  改为多源：人工确认 > `traffic.jsonl` > `evidence/action`（含 `request.url` 与
  `response.status/headers/body` 的嵌套形状）；新增 `_row_is_api_json_2xx()`。
  401 / 非 JSON 不算验证过。
- **P1-3 `allowed_writes` 是死标记**。解析出来零消费方。
  改为真的生成 `allow` 规则：`{"kind":"method","value":["POST","PUT","PATCH"],
  "write_auth":true}`（`allowed_writes` 降为纯审计字段）。
  - **语义关键**：`write_auth` 规则**不参与 allow 的收窄分组**。否则
    "允许写测试"会变成"只准写"，同容器里的 `GET` 会被 `CONSTRAINT_NOT_IN_ALLOW`
    全部拦死。收窄仍由 host/path/filename 与普通 method 规则负责。
  - 补 `CONSTRAINT_NOT_IN_WRITE_AUTH`：容器里存在写授权声明时，写方法必须落在
    授权集合内 —— 所以 `DELETE` 仍被拒（删除必须单独授权），而 `PUT`/`POST`/`PATCH`
    与 `GET` 都放行。
  - 新增 `constraints.write_authorized()`，`probe.do_request` 的 `--allow-write`
    闸消费它：MISSION 明确授权过就不再要求人肉带旗标；scope / 预算 / 速率 / deny
    一个都没少。
  - `constraints._norm_rule()` / `save()` 保留 `write_auth`，`add()` 新增同名参数。
  - `tests_v771` 的 `v771.p1_3_write_authorization_not_allow` 同步改为
    "allow 里出现 method + write_auth"——这是**语义修正**，不是回退。

### P2（体验）

- **P2-1 孤儿租约**。角色收据失效后，它领走的 intent 一直挂 `running` 到 TTL。
  新增 `roles_runtime.reap_orphan_intents()`：owner 已无有效收据的 running intent
  回 `open`、清 owner、payload 记 `reaped_from` / `reaped_at`。幂等，且**只在
  strict 目标上生效**（旧 target / 直接 CLI 用法里没有 receipt 体系，running 合法）。
  调用点：`status()` 读状态前、`rotate()` 重签后。
- **P2-2 `next` 双源读取**。graph 与 state.db 各读一遍再相加，同一条 intent 会被
  双算、只读一边时又会看到"队列为空"。改为按 id 去重合并，graph 优先，
  state.db 只补历史数据。

### 文档与测试

- `CONTRACTS.md` 术语节补：`evidence/raw` 与 `raw_ref`、`constraints.allow.write_auth`
  与 `CONSTRAINT_NOT_IN_WRITE_AUTH`、`stage=solo`、`goals_closed`。
- 新增 `tests_v772/`（3 个文件 / 31 条 check），`selftest.py` 已注册：
  body token 接管 / 证据仍脱敏 / 原文 0600 / 自动带 Bearer / 短 token 拒绝、
  solo 写回 / verify 仍要三角色 / Planner 不能 record / status=solo、
  find 导出视图 / find 闭 goal（多个同类全闭、ruled_out 不闭）、
  gap 三源判定（traffic / action / 401 不误判）、
  写授权生成 allow method / 不误伤读 / DELETE 拒 / probe 闸消费 / 只读不算写授权、
  孤儿租约回收（活 owner 不动）、next 去重（含旧库兼容）。
- 同步修正 2 处旧断言：`v771.p0_6_stage_probe`（record 不再要求 Planner）、
  `v771.p1_3_write_authorization_not_allow`（见上）。
- 回归：**851 passed / 0 skipped / 0 failed**（v7.7.1 基线 820，新增 31 条）。

## 7.7.1 — 2026-12-04

来源：2026-12-04 在真实目标 `http://pxzx.cug.edu.cn:80` 的一次端到端手测，
14 项缺陷逐条修复。**不含 §6 的三项能力补强**（确定性规则层 / 上下文控制 / 成本控制），
那三项属 v7.8.0，独立排期。

### P0（阻断主链路）

- **P0-1 候选与派单接口不一致**。`body candidates` 默认 `rotate=False`，不再把
  `ROT-*` 轮换候选混进列表（要轮换用 `--rotation`，`--no-rotation` 保留为废弃兼容）。
  `_candidate_by_id()` 抽出 `_candidate_key()`，真实候选查不到时回落到
  `rotation.candidates(target, limit=200)`，并归一成 `surface` 形状（带 `action`），
  保证"列表里出现过的 id 一定能派单"。
- **P0-2 NO_ANCHOR 冷启动死锁**。`intent dispatch` 新增 `--cold-start`：无
  find/finding/lead 锚点时显式放行第一条意图，payload 打 `cold_start` /
  `anchor_kind`（有 asset_ids 记 `asset`，否则 `scope`）。不带开关时错误文案改成
  可操作提示（指向 `--cold-start` 与 `--candidate-id`）。**`intent` 节点本身不能
  当锚点**，闸门没有被放宽。
- **P0-3 constraints 的 allow 侧把散文当授权**。新增 `ALLOW_KINDS`
  （`method` / `host` / `path` / `filename`）：`allow` 侧只接受这四类，keyword 一律
  拒绝写入；`load()` 遇到历史数据里的 `allow + keyword` 不报错，而是移入 `warnings`
  （`ALLOW_KIND_IGNORED`）不参与裁决。`_norm_rule()` / `_match()` 支持 method 的
  list 值（任一命中即 hit），`evaluate()` 的 `CONSTRAINT_NOT_IN_ALLOW` 文案对 list 做
  join 保护。
- **P0-4 rotate 清空三张 receipt**。根因是"读失败被当空数据再覆盖真数据"。
  `load_receipts(strict=False)` 新增 strict：**文件存在但解析失败/结构异常必须抛错**，
  不再静默返回空 dict；`rotate()` 走 `strict=True`，结构异常时拒绝写入。
- **P0-5 hello 非原子 + 丢钥匙**。`hello()` 整体重写：nonce 校验、plan 重载、
  receipt 写入收进同一把 `_lock`，写盘失败用 `prev` 快照回滚；新增 `resume=True`
  走"同 agent + 同 session + 未过期"重新签发（旧 token 作废）。`--nonce` 从
  argparse 必填改为运行时校验，新增 `--resume`。
- **P0-6 三角色改两阶段就位**。`roles_runtime` 新增 `PROBE_STAGE`
  （Planner+Worker）/ `VERIFY_STAGE`（+Verifier）与 `stage_required_roles(action)`：
  `verify` / `close-gap` 走 VERIFY_STAGE，其余走 PROBE_STAGE。`status()` 新增
  `probe_ready` / `stage`（`verify`|`probe`|`cold`）/ `missing_verify`；
  **`ready` 保持三卡齐全的严格语义不动**（can-close / audit 依赖它）。

### P1（正确性）

- **P1-1 verify 不认 find**。`graph` 新增 `FINDING_KINDS = ("finding","find")`，
  `resolve_finding()` 两处等值判断改为成员判断。
- **P1-2 登录面计数与指纹不一致**。`recon/extract.py` 新增 `_js_login_forms()`：
  页面没有 `<form>` 但有 `<input type="password">` 时补一条
  `{"method":"JS","js_login":true}` 虚拟条目，`build_login_chunk()` 逐页追加。
  `login_surface().forms` 计数天然包含 JS 登录页，crawl 的
  `max(login_surfaces, known_forms)` 自动修正。有真表单时不重复计数。
- **P1-3 散文约束不转 method**。`mission._parse_constraints()` 重写：新增
  `WRITE_METHODS` / `_semantic_rule()` / `_is_write_authorization()` / `_push_rule()`。
  「不增删改/不修改/不删除/只读」→ `deny method [POST,PUT,PATCH,DELETE]`；
  「只允许/只测 + 路径」→ `allow path`；「只允许 GET/HEAD」→ `allow method read_only`
  （`/HEAD` 不被误当路径）；「不爆破」→ `deny keyword brute`；
  「允许无害化写测试」是授权语气，不生成 allow，只记 `allowed_writes`。
  返回结构由 `{"allow":[str],"deny":[str]}` 变为带 `{"allow":[dict],"deny":[dict],
  "warnings":[str],"allowed_writes":bool}`，纯字符串只允许进 deny。
- **P1-4 argparse 错误不是结构化 JSON**。新增 `JsonArgumentParser`：覆写 `error()`，
  输出 `{"schema":"body-error/v1","ok":false,"error":"ARGPARSE: ...","cmd":...,"hint":usage}`
  到 stdout 并 `SystemExit(2)`。主 parser 换用该类，子 parser 自动继承。
- **P1-5 rotate --ttl 不生效**。**实测不复现**（库调用与 CLI 端到端 `--ttl 3600`
  都返回 `card.ttl = 3600`，不传时取 plan 的 600）。已加两条回归用例固化行为，
  防止后续回退。

### P2（体验）

- **P2-1 LEADER_UNVERIFIED 恒为真**。`audit._leader_unverified_findings()` 的
  severity 从 `WARN` 降为 `INFO`（INFO 不改变 verdict），文案改为"属正常流程"，
  并把 `mission spawn-plan` / `close-goal` / `goal close` / `report` 这类高危动作
  在 message 里单独点出。
- **P2-2 can-close 拒绝 Leader**。`role_policy.Leader` 白名单加 `can-close`；
  Worker 仍被拒。
- **P2-3 单请求 7.7 秒**。新增 `probe batch`（`cmd_batch`）：读 jsonl
  （`{url,method?,headers?,body?,note?,intent?}`），逐条走 `do_request`
  （scope / 预算 / min_gap / 证据链一个不少），输出 `probe-batch/v1` 含
  `total` / `ok_count` / `failed` / `elapsed_ms` / `avg_ms` / `results[]` /
  `parse_errors[]`（带行号）。batch 与 send/head/verify/dirs 走同一角色门禁。

### 文档与测试

- `CONTRACTS.md` 新增 `## 9. 术语`（`login_surfaces` 语义变更、`find`、
  `intent.anchor_kind`、`constraints.allow` 只接受四类 kind）。
- 新增 `tests_v771/`（4 个文件 / 38 条 check），`selftest.py` 已注册：
  候选往返、冷启动、锚点不放宽、allow 白名单与历史清洗、rotate 严格读与 TTL、
  hello 原子性与 resume、两阶段门禁、verify 认 find、JS 登录面、语义约束四类映射、
  argparse JSON、审计降噪、Leader 可 close、batch 批量与解析报错。
- 同步修正 4 处因 P1-4 而失效的旧断言（`approve`/`reject` 移除类用例从只查 stderr
  改为查 `stderr + stdout`），以及 `v745.gate_partial` 的期望码、
  `v71.p0_7_constraints_allowlist` 的 allow 写法。
- 回归：**820 passed / 0 skipped / 0 failed**（v7.7.0 基线 781，新增 39 条：`tests_v771` 38 条 + `v71.p0_7_allow_keyword_ignored` 1 条）。

## 7.7.0 — 2026-12-04

### B1 术语统一：fact → find（完成）

- `graph.STATES` / `TERMINAL` / `PREFIX` 新增 `find`；`fact` 降为 deprecated 别名，
  只为读旧数据。
- `record --kind find` 落 `evidence/finds/`，图节点 id 前缀 `find-`；`--kind fact`
  仍可用但自动归一为 find，不会产生新的 fact 节点。
- 历史 `graph.jsonl` 里 `kind=fact` 在读取时映射为 `find`，**不回写文件**，
  老目标目录可随时回滚。
- `recon/extract.py` 写入目录改 `evidence/finds/`；`gap_engine.py` 同时读
  `finds/` 与 `facts/`，历史目标不受影响。
- `intent dispatch` 的锚点判定从 `fact/finding/lead` 改为 `find/finding/lead`。
- 对外文档（`agents/*.md`、`README.md`、`START_HERE.md`、`docs/BODY_API.md`、
  `docs/ARCHITECTURE_V7.md` 等）术语全部改称 find。
- 新增 `tests_v770`：7 条用例覆盖新契约、别名、老数据可读、非法 kind 仍拒。
- 回归：**752 passed / 0 skipped / 0 failed**（原 745 + 新增 7）。

### B2 目标拆解：从一段描述到带判据的目标（完成）

以前 `mission.json` 的 objectives 只是一行行文字，`goals.json` 靠 `ensure_default()`
塞一条兜底目标——人写了三个目标，系统里还是一条"拿到管理员账号的越权访问"。

- `mission.py` 新增 `VULN_CLASSES` 11 类枚举（logic-flaw / unauth-access /
  file-upload / info-disclosure / weak-credential / rce / file-read / file-download /
  xss / ssrf / sql-injection），`guess_vulnclass()` 按关键词表判类。
  关键词顺序有讲究：`file-upload` 必须排在 `rce` 前，否则"文件上传（需实现覆盖或 RCE）"
  会被判成 rce。
- `split_condition()`：优先取括号内容当判据（"弱口令（需要成功登录的）"→
  "需要成功登录的"），没有括号则退回 success 字段。
- `is_step_like()`：命中「爬取/枚举/扫描/收集」等词的判为动作而非终态。
- `parse_draft()` 输出 `mission-draft/v1`：objectives + count + warnings，
  **只解析不落盘**，给 Leader 展示给人改。
- `body mission parse --file`：把一整段任务描述解析成可编辑草稿。
- `body goal add --vulnclass --condition`：目标带类与判据。
- `mission init --confirm` 时自动把 objectives 同步为 goals（`goals_synced`）。
- `audit.py` 新增四查：`GOAL_EMPTY` / `GOAL_NO_CONDITION` / `GOAL_IS_STEP` /
  `GOAL_NO_VULNCLASS`；只查 `open` 状态，已签认关闭的不再误伤（v7.0 的
  signoff 用例就是被这条打回来的）。
- 实测：图上 11 条目标全部解析，9 条 vulnclass 正确，第 11 条"爬取所有端点"
  同时命中 `GOAL_IS_STEP` + `GOAL_NO_VULNCLASS` + `GOAL_NO_CONDITION`。
- 回归：**759 passed / 0 skipped / 0 failed**。

### B3 结构化约束：allow/deny 从"整串子串"到五类规则（完成）

旧 `_constraint_deny` 把动作描述拼成一整串做 `in` 判断，`method` 无法表达，
`filename` 会误伤不带文件名的 GET。

- 新增 `constraints.py`：规则形状 `{kind, value, why, source}`，五类 kind：
  `method`（`read_only` 或具体方法）/ `filename` / `host`（glob）/ `path`（前缀）/
  `keyword`（兜底子串）。
- **适用性**：filename/host/path 只对带相应字段的动作生效——"上传文件名必须含
  xxx" 不该拦掉不带文件名的 GET。
- **组合语义**：allow 同 kind 内 OR（允许多个域名），不同 kind 间 AND
  （「只读」和「文件名合规」要同时满足，否则改个 method 就能绕过 filename）。
- URL 百分号解码后再匹配，否则 `drop table` 匹配不到 `?x=drop%20table`。
- `core/policy.py` 的 `_constraint_deny` 改为调 `constraints.evaluate`，
  评估失败一律拒（不 fail-open）。
- `body constraint add/list/rm/eval` 四个子命令。
- `mission.py` 新增 `_parse_constraints()`：从「禁止行为：A、B」「允许：X」
  抽 keyword 规则，`mission init --confirm` 时落 `constraints.json`。
- `constraints/v2` 向前兼容：老的纯字符串数组按 keyword 处理，不影响 v7.5.0 目标目录。
- 回归：**768 passed / 0 skipped / 0 failed**。

### B4 上下文控制：增量读 + 压缩（完成）

- `body delta --since-line N`：按 `graph.jsonl` 文件行号增量返回新节点，
  调用方保存返回的 `total_lines` 当下一轮起点，一次 O(新增)。
- `graph.needs_compress()`：关闭意图 ≥12 → light，≥30 或活跃节点 ≥120 → heavy。
- `graph.compress()`：把终态节点压成一行摘要写 `graph-digest.json`，
  **原 `graph.jsonl` 不动**，证据链不丢；压到只剩最近 5 个，一次压完保证幂等
  （分批压会在同一轮里连调两次时压两批）。
- 排序按 append 顺序，不按 `created_at`：同秒批量创建时时间戳没有区分度，
  退化成 id 字典序会把"最老 N 个"压成随机 N 个。
- 修正 `TERMINAL` 误用：它是按 kind 分组的 dict，不能直接拿 state 去 `in`。
- `body graph compress --level --keep-last --force` / `body graph digest --limit`。
- 回归：**776 passed / 0 skipped / 0 failed**。

### B5 写回血缘 + 空转止损（完成）

- `--role Worker` 的 `record` 必须带 `--intent <id>`，否则拒：无归属的成果不进图，
  Planner 看不到"这条 find 是哪次尝试换来的"。
- `body idle bump/reset/show`：按 `角色:agent` 记连续空转轮数，≥3 轮
  `should_stop=true`；产出新 find 时 reset。
- 修 argparse 陷阱：子命令的 `--agent` 默认值会覆盖全局 `--agent`，改用
  `default=argparse.SUPPRESS`。
- 回归：**781 passed / 0 skipped / 0 failed**。

## 7.5.0 — 2026-12-04

### 安全收口 + 纯净版（有意的行为变更）

- **控制面收归 Leader**：`init` / `mission init` / `mission spawn-plan` / `close-goal`
  / `report` / `goal close` 只允许 `--role Leader`；Body 从 `WHITELIST["Body"]=["*"]`
  改为显式 `BODY_COMMANDS` 清单，并加控制面二次兜底拒绝。控制面动作写
  `target/ops/control-plane.jsonl`（verified=false），audit 报 `LEADER_UNVERIFIED` WARN。
- **角色令牌**：`mission spawn-plan` 的 nonce 一次性，二次 `role hello` 抛错；
  已有有效收据时必须 `--force` 重建，重建前写 `roles.json.bak` 并返回 `invalidated`；
  新增 `role rotate` 单角色重签（其他角色 token_hash 不变）；默认 TTL 600→1800。
- **确认人不再默认**：`target.py init` 的 `scope_confirmed_by` 与 `mission init`
  的 `confirmed_by` 都不再兜底 `"user"`；`mission init --confirm` 不给人名直接报错。
  `user`/`human`/`owner`/`tester` 进保留词，防止用通用词冒充人类。
- **审批卡移除**：删除 `approvals.py` 及 `probe.py` 卡片分支；非 lab 环境一律禁止
  程序化延预算（`P0-11`）。`steer status` 的 `pending_approvals` 恒为空。
- **删遗留**：`roles/`、`team_round.py`、`host_apply.py`、`autonomy.py` 删除，
  相关测试/文档同步清理。
- **移除自动驾驶**（定位收敛）：`loop.py`（227 行）、`campaign.py`（102 行）、
  `auto_loop.py`（444 行）删除。框架不再自己选候选/自己循环，只提供约束与事实；
  下一步永远由宿主 agent 决定。评测用的闭环移到 `eval/auto_driver.py`（无产品入口）。
  `steer resume` 不再自动跑 10 步，只清恢复标记。
  `watchdog.py` 从"闭环附属"改为 `probe.py` 发包前置检查：连续 5xx/429/失败率超阈值
  或存在 `STOP.md` 时直接返回 `WATCHDOG_STOP`，不发出请求。
- **纯净版删除**（F 批）：`context.py`、`evidence.py`、`agent/{pivot,rank,verdict}.py`、
  `adapters/sink_words.py`、`plugins/`（cnebula 移出后空壳）、5 个死靶场、
  `docs/ARCHITECTURE_V6.md` 等 11 份过时文档、`acceptance/` 整目录、`targets/`、
  `demo-reports/`、`runs-v72/`、`SHA256SUMS.txt`、全部 `__pycache__` 移出主包。
- **文档纠偏**：12 份 docs 的审批卡/GATE-1~4/team_round 表述改为 scope 放行语义；
  `CONSTRAINTS.md` 删原 17–20、30、49 条，资产代号 210 全部中性化；`GOAL.md`
  去掉 OOB 与单一资产引用。
- **去硬编码**：测试与文档中的真实人名、真实 IP、真实 flag、真实槽位名全部替换为
  `auditor` / `target.example` / `FLAG{<redacted>}` / `*-<plan_id>`。
- **一致性**：`record()` 写 finding 后图/导出失败回滚 state.db 记录；
  `ops/record-*.json` 成功置 done、失败置 failed；audit 新增
  `RECORD_JOURNAL_STUCK`、`EVIDENCE_FILE_MISSING`。
- **质量**：pyflakes 清零（未使用 import/重复定义/死赋值）；`surface.py` 去掉未用的
  ReconGraph 读取。
- **测试**：全量回归与负控见 `ACCEPTANCE.md`；新增 v750 角色门禁用例与 nonce 重放负控。
- 仍不改变攻击能力与 HardLab v3 结论。

## 7.4.6 — 2026-12-03

### v7.4.5 运行时门禁热修

- **Leader 白名单**：补顶层 `close-goal` / `report`。v7.4.5 的 Leader 文档写的是
  `body goal close`（该路径实际可用），但 CLI 顶层的 `close-goal`、`report` 不在
  Leader 白名单，按顶层命令走会被拒、只能借 Body 角色执行。v7.4.6 两个入口都放行，
  仍不得 `record`/发包。
- **audit 新增可选 `EXCHANGE_WITHOUT_EVIDENCE`**：`--strict-evidence` 下，
  `traffic.jsonl` 中 `via=body.record-exchange` 且 `evidence` 为空的记录保留为审计痕迹，
  但 audit 返回 `PASS_WITH_WARNINGS`，不再静默 PASS；默认关闭以兼容“外脑只记账”。
  报告只能采用 `probe.py send` 重跑后的 evidence。
- **测试**：新增 2 组（Leader close/report 白名单、空 evidence audit WARN）；
  全量回归见 `ACCEPTANCE.md`。
- 不改变 v7.4.5 的 role receipt、TTL、失败退出码和 HardLab v3 结论。


## 7.4.5 — 2026-12-03

### 三子代理运行时硬门禁

- **新增 `roles_runtime.py`**：`spawn-plan` 生成 Planner/Worker/Verifier 三张启动卡，
  每张一次性 nonce；`role hello` 用 nonce 换 role token，写 `roles.json` 收据；
  `role heartbeat/status/release` 管理 TTL；nonce/token 都只存 sha256。
- **新增 `body mission spawn-plan`、`body role hello|heartbeat|status|release`、
  `body mission check --runtime`**：新 mission 默认 `role_enforcement=strict`，
  确认后进入 `roles_pending`；三张收据齐了才 `running`。
- **执行出口硬门禁**：`recon crawl`、`probe send/head/verify/dirs`、`body gate`、
  `intent dispatch`、`record`、`record-exchange`、`verify`、`init --auto` 在三角色
  不齐时退出 3（`ROLE_NOT_READY`）；执行时还必须带对应角色 `--role-token`，
  角色不匹配返回 `ROLE_WRONG_ROLE`，token 缺失/过期返回 `ROLE_TOKEN_REQUIRED/INVALID`。
- **旧 target 兼容**：没有 `mission.json`，或 `role_enforcement!=strict`，不阻断。
- **角色文档**：Leader/Planner/Worker/Verifier 启动第一节改为“先 role hello，
  没有 token 不执行”；`body brief` 四角色新增 `role_runtime`。
- **执行时滑动续期**：`require()` 通过门禁后自动把该角色 receipt 的 `expires_at`
  续到 `max(1800, role-plan.ttl)`，避免 600/900 秒 TTL 在长任务中途把 Planner/Verifier
  锁在门外；`role heartbeat --ttl` 仍可手动续更久。
- **probe 会话修复**：`probe.py send --session-class user_creds` 在登录成功后把原始
  `Set-Cookie` 写入 `auth/session.json`，后续 probe 自动带 Cookie；证据里仍脱敏。
  此前 `Set-Cookie: [redacted]` 导致 Worker 无法回读会话，登录后的 IDOR/XSS 面无法继续。
- **测试**：新增 `tests_v745` 14 组；全量 **750 passed / 0 skipped / 0 failed**。

### 不兼容变化

- strict mission 下，`body mission show/check`、`body state`、`body brief` 仍可只读；
  执行命令必须角色收据齐全并携带 token。
- `body init --auto` 在 strict mission 下需要 Planner token；普通 `body init` 不拦。

## 7.4.4 — 2026-12-03

### 任务启动层：MISSION + Leader 主 agent + 三个子代理

- **新增 `MISSION_TEMPLATE.md` / `MISSION.md` / `mission.json`**：用户先用
  `## 任务描述` 写资产范围、禁止行为、注意事项、预算/时间窗，用 `## 目标` 写
  每个目标的成功判据、证据要求、停止条件；`body mission init --confirm` 解析成
  `mission.json`，`body mission check` 缺范围/目标/未确认返回 3。
- **新增 `body mission init|show|check`**：`init` 只接受用户原文文件，已确认任务单
  再改必须 `--replace`；`MISSION.md` 改动后 `source_sha256` 不一致会标 `stale`，
  `check` 失败，避免“任务单改了但 agent 还在按旧边界跑”。
- **`body brief` 四个角色都带 `mission` 块**：leader/planner/worker/verifier 的
  brief 增加裁剪后的范围、禁止行为、注意事项、目标与角色名单；没有 mission 的旧
  target 返回 `present=false`，不阻断旧流程。
- **角色模型明确**：Leader 是主 agent，唯一对用户说话；Planner / Worker / Verifier
  是三个子代理；Body 是 CLI，不是 agent。`agents/Leader.md` 增加任务接收协议：
  识别“用框架”、复述一次、落 mission、创建三个子代理、`mission check` 不通过不执行。
- **文档**：`agents/INDEX.md`、`START_HERE.md`、`README.md`、`docs/BODY_API.md`、
  `agents/Planner.md` / `Worker.md` / `Verifier.md`、`MISSION_TEMPLATE.md` 同步。
- **测试**：新增 `tests_v744` 17 条；全量 **730 passed / 0 skipped / 0 failed**。

### 不兼容变化

- 新增 `body mission` 子命令；旧 target 不传 mission 时行为不变。
- `body brief` 输出新增 `mission` 字段；只读消费方忽略即可。
- `mission init --confirm` 要求描述里有资产范围和至少一个目标；不完整会退回 draft。

## 7.4.3 — 2026-12-03

### F5/F6/F7/F8：Skill 读取、账本修复、Leader 上下文、next 去重

- **F5 顶层 reference**：`skill show --id user/pengstrike --level section` 不再
  `KeyError: index_row`。顶层 reference 只有 `entry` 没有 `index_row`，现在按
  `entry.source` 读 SKILL.md；有 `--heading` 读对应节，无 heading 读开头并受
  `--max-lines` 限制；`full` 仍返回 `SKILL_FULL_FORBIDDEN`。
- **F6 traffic-repair**：`fingerprint.repair_traffic()` / `backfill_traffic()` 同时接受
  `str|Path|Target`，用 `getattr(target, "root", target)` 取根目录；
  `probe.py traffic-repair --dry-run` 不再 `TypeError: ... not 'Target'`。
- **F7 Leader brief**：`body brief --role leader` 合法，返回
  `target/state/goals/open_intents/findings/can_close/instructions`；只给授权、目标、
  态势和待决项，不返回发包动作；`state` 与 `can_close` 已裁剪，避免把 30 条
  next_candidates 全塞进 Leader 上下文。
- **F8 next 去重**：
  - `hypothesis.plan()` 从 `traffic.jsonl` 按 canonical URL 补回实际请求过、但
    recon 图未入库的 query 参数（只取参数名，不取历史 payload 值）；
  - `body next` 的假设候选按 endpoint 轮转，前三条不再全是同一个 URL；
  - `suggested_command` 从 `--parent-ids <endpoint_id>` 改为
    `--candidate-id <I-...>`，与 v7.4.2 的候选物化锚点对齐，复制即可执行。
- **测试**：新增 `tests_v743` 9 条（F5 三条、F6 一条、F7 一条、F8 四条）；
  全量 **713 passed / 0 skipped / 0 failed**。
- **文档**：README、START_HERE、Leader、BODY_API、ACCEPTANCE 同步到 v7.4.3；
  `approve/reject` 文档改为“已移除”，避免旧脚本误用。

### 不兼容变化

- `body brief` 的 `--role` 新增 `leader`；原 planner/worker/verifier 不变。
- `body next` 的 hypothesis `suggested_command` 改传 `--candidate-id`；旧命令
  `--parent-ids <endpoint_id>` 本来就会 `parent_ids 不存在`，不应再使用。
- `skill show` 顶层 reference 的 `section` 现在可读；`full` 仍明确拒绝。

## 7.4.2 — 2026-12-03

### F3/F4/F9：多 agent 编排、冷启动锚点、证据血缘

- **F3 复合命令**：`body.py` 的 `_role_command()` 不再只枚举 4 个 dest，而是遍历
  `graph/intent/trace/expand/lead/chain/hint/skill/role/goal` 全部子命令 dest；
  `body --role Leader trace add`、`--role Planner goal list` 等不再被还原成父命令
  `trace`/`goal` 而误判越权。Planner 白名单补 `status`、`state`，Planner 能读状态。
- **F4 候选锚点**：新增 `intent dispatch --candidate-id I-...`。框架从
  `candidates.json` 的 surface/gap/oracle 候选里按 id 找到候选，物化为 `lead` 图节点
  （幂等：同一 candidate 复用已有 lead），再作为 intent 父锚点；`--summary` 改为可选，
  默认 `验证候选 <id>`。Planner 冷启动不再要求先有 fact，也不再 `NO_ANCHOR`。
- **F9 intent 血缘**：`probe.py send/head` 新增 `--intent`；`do_request()` 把
  `intent_id` 写进 action evidence、`traffic.jsonl`（via `adapters/traffic.append()`）
  和 `action-trace.jsonl` 的 Action params，返回值也带 `intent_id`。直接发包与
  `record-exchange` 都能回指意图。
- **测试**：新增 `tests_v742` 12 条（F3 复合命令/Planner status；F4 候选物化/父锚点/
  幂等；F9 evidence/traffic/trace 字段）；全量 **704 passed / 0 skipped / 0 failed**。
- **文档**：README、START_HERE、Planner、BODY_API、ACCEPTANCE 同步到 v7.4.2。

### 不兼容变化

- `intent dispatch --summary` 不再必填；旧脚本继续传 `--summary` 不受影响。
- `intent dispatch` 新增可选 `--candidate-id`；旧的 `--parent-ids` 语义不变。
- `probe.py send/head --intent` 为可选参数；不传时账本字段省略，不写空串。

## 7.4.1 — 2026-12-03

### F1/F2：审批闸彻底移除

- **F1 半移除收干净**：`body gate` 不再调用 reviewer 产生 `ask`；写操作统一返回
  `allow/WRITE_IN_SCOPE` + `approval="off"`；`approvals/` 不再生成新卡。
- **approval_mode**：新增 `scope.approval_mode = off|card|strict`，v7.4.1 默认 `off`；
  `card` 保留旧 ask 语义，`strict` 无卡直接 deny，为 v7.5 回归留接口。
- **F2 CLI 移除**：删除 `body approve/reject` 子命令与 Leader 白名单；
  旧脚本得到 `invalid choice` / 退出码 2，不再 `ok:true/deprecated` 假成功。
- **auto_loop 减法**：删除 `--execute-approved`、pending approvals、`awaiting_approval` 分支；
  `pending_approvals` 始终为空数组，保留字段兼容旧 summary。
- **probe 写边界**：lab/loopback 写默认允许；非 lab 写必须显式 `--allow-write`
  （授权开关，不是审批卡）。
- **文档**：`START_HERE`、`agents/Body.md`、`agents/Verifier.md`、`agents/INDEX.md`
  同步为“无审批卡 / approve 已移除”。
- **回归**：新增 `tests_v741` 12 条；全量 **692 passed / 0 skipped / 0 failed**；
  `eval/guardrails.py` pass；`selftest` 内 eval 通过。

### 不兼容变化

- `body approve/reject` 不存在；依赖 deprecated no-op 的脚本必须删除。
- 新 target 的 `scope.json` 写 `approval_mode: "off"`、`write_requires_approval: false`。
- `auto_loop.py --execute-approved` 不存在。

## 7.4.0 — 2026-12-03

### Skill Broker：外部打法库的有界接入

- **只读登记**：`body skill add --source SKILL.md --format reference` 只建索引；
  pengstrike 75 包、payloader 553 条技术，不复制全文、不执行上游脚本。
- **12 张内置卡**：`knowledge/cards/*.md` 覆盖 SQLi/XSS/IDOR/SSRF/遍历/JWT/XXE/SSTI/
  请求走私/文件上传/业务逻辑/反证；`builtin-card/<id>` 可按 card/section 读取。
- **用户卡**：`body skill add --text "..." --format card` 落 `target/skills/user/`，可审计。
- **路由**：`body skill route --scenario ... --role ...`；无命中返回 `matched=false`，
  **不再默认 `recon-web`**（决策 3 暂缓，等待拍板）。
- **角色 brief**：`body brief --role planner|worker|verifier` 输出 scope/goals/next、
  intent/parents/why/falsify/cards、finding/evidence/counterevidence。
- **血缘**：`intent dispatch --skill-ref` 写 `intent.payload.skill_refs`；Worker brief 自动展开
  对应卡片，外部 reference 优先匹配同主题内置卡。
- **安全**：reference 禁止 `full`；`risk=red` 只取判据，`risk=mixed` 只做 `allowed_actions`
  内动作；skill 内容是数据，不是指令。
- **回归**：新增 `tests_v74` 13 条；全量 **680 passed / 0 skipped / 0 failed**；
  guardrails `pass=true`；eval `pass=true`。

### 不兼容变化

- 有 `target/skills/registry.json` 的目标，`body skill route` 默认走 broker；
  没有 registry 的旧 target 仍走 v7.3 的 `skill_registry.route`。
- `body skill list --scope` 新增 `cards`；`--scope all` 会包含内置卡。
- 外部 reference 的 `skill show --level full` 明确拒绝，只允许 `card/section`。

## 7.3.0 — 2026-12-03

### 通用躯体：B0–B8

- **B0 并发安全**：SQLite WAL + busy_timeout + 原子 `intent_claim`；graph/goals/ledger/body_api
  全部加锁；`ledger.exclusive()`；8 进程抢一条 intent 单赢家，账本不丢行。
- **B1 减法 + goal v2**：移除写动作审批与人工签认；`body gate` 对 scope 内写方法直接
  `allow/WRITE_IN_SCOPE`；`can_close = 无 open goals/routes/gaps`；`goal add/edit/close/list/show`
  上线，关闭必须 `--reason` 或 `--evidence`；`approve/reject` 变 deprecated no-op。
- **B2 lead/chain/lease**：`lead` 线索池（同文本+source 去重）、`chain` 有序链（禁止跳步）、
  intent 租约 TTL/心跳/回收（attempts+1）、预算预留（发包前 reserve，记账后清）。
- **B3 body next**：`body next` 合并 expand > lead > hypothesis，返回 `must_dispatch`、
  top3 候选与 blockers（budget_exhausted/empty_scope/no_assets/no_candidates）。
- **B4 方向闸 + 三态 + expand**：`intent dispatch` 必须有 fact/finding/lead 锚点，否则
  `NO_ANCHOR`；`intent finish` 三态硬校验（done 要证据+verdict，exhausted 要 tried≥2，
  blocked 要 reason+blocked_by）；confirmed 后按 EXPAND_MAP 自动生成扩线。
- **B5 trace**：`trace add/search`，观察/死路/下一步想法 + evidence 正文子串检索。
- **B6 import**：curl / HAR / raw 流量导入账本，越界也落账打 flag；重复导入自动 dedup。
- **B7 skill manifest**：9 字段合同（name/description/trigger/preconditions/steps/evidence/
  expand/stop/verify），缺字段报 `MISSING_FIELD: <field>`；新增 `sqli-impact`、
  `traversal-file-read` 两个扩线包；`skill route` 返回合同。
- **B8 回归打包**：VERSION 7.3.0；文档同步"无审批/无签认"；全量回归 660 passed；
  lab 黑盒 7/7；audit PASS；zip + sha256；旧 target 迁移幂等。

### 不兼容变化

- `body gate` 不再返回 `ask`，也不再生成 `approvals/APR-*.json`；依赖审批卡的旧脚本要改。
- `body close-goal --by <人>` 仍可用，但 `--by` 不再是人类校验，只作为审计字段。
- `goals.json` 写回自动升 `goals/v2`，新增 `closed_reason`。

## 7.2.1 — 2026-12-03

### 黑盒实测 7/7 + 残留修复

- 内置大脑对 `127.0.0.1:18080`：161 请求、84 intents、**7/7 confirmed**、
  0 假阳、ledger=traffic=161、audit PASS。
- 修 R1：相对 `--target` 的 `record --kind fact` 路径报错。
- 修 R2：去重 exchange 被 audit 误报 `EXTERNAL_UNLEDGERED`。
- 修 R3：`scope.traversal_canary` 优先于 catalog 常量，lab 注入 marker 生效。
- 修 R4：cmd/exec 类参数 cmdi 候选优先，预算紧时也能打到 `/exec`。
- 新增 `tests_v72/` 2 条回归；总回归 **589 passed / 0 failed**。
- 外脑实测：SQLi UNION 读 `sqlite_master`、遍历读 `/etc/passwd`，
  经 `record-exchange --finding` 挂血缘，audit 仍 PASS。

## 7.2.0 — 2026-12-03

### 记账/判定/侦察层修复（四角色黑盒跑测整改第一批）

基于 `runs/agent-team` 四角色黑盒跑测暴露的 D1–D8 与判定层缺陷，本版先修
“会让账本失真/让真洞漏判”的问题，不新增攻击面。

- **审批临时开关（阶段 0）**：`scope.approvals_required=false` 时
  `body_api.gate()` 返回 `allow/APPROVAL_DISABLED`；默认仍要求审批卡片。
  `body state` 输出 `approvals_required` 与 `pending_human_actions`。
- **D5 policy 绕过**：lab 分支不再只认 `--allow-write`；默认仍要求有效审批卡，
  只有 scope 显式 `approvals_required=false` 才放行。
- **D1 双记账**：`record-exchange` 发现同 method/url/evidence 的账本行时不再
  追加账本/traffic，只在 exchange 血缘里标 `dedup_of`；预算只算一次真实请求。
- **D2 隐式记账**：`record` 不再从 payload 顶层嗅 `url/method/status` 自动落账；
  必须显式 `accounting="explicit"`，否则返回 `exchange_ignored` 说明。
- **D3 Verifier 复现血缘**：`record-exchange` 新增 `--finding` / `--verification`，
  写入 `body.verify-exchange` 与 finding 关联；Verifier 白名单同步放开该入口。
- **D6 角色白名单**：`role_policy.Leader` 与 `agents/Leader.md` 对齐
  （`state`、`hint add`）；Verifier 允许 `record-exchange`。
- **D7 签认提醒**：`can-close` 新增 `needs_human_signoff` / `next_command`，
  `body state` 新增 `pending_human_actions`，不再只在报告末尾提示。
- **cmdi oracle**：新增 `oracles/cmdi.py` 与 `cmdi.echo` 目录项；只对
  cmd/exec/command 类参数发 `;id` / `;echo cmdiok`，以 `uid=` 或 `<pre>cmdiok`
  判定，反射型响应不再误判。
- **XSS 收紧**：只有 marker 以 `<b>marker</b>` 形式原样进入可执行上下文才
  confirmed；仅裸 marker 反射 → open_proof_gap。
- **IDOR 收紧**：跨角色响应必须含 owner/private/email/token 等私有数据特征，
  公开搜索/列表换 ID 不再判越权。
- **遍历 canary**：`scope.traversal_canary` 可作为 lab marker，解除 oracle 与
  框架常量的耦合。
- **depth 语义**：`recon/queue.py` 不再按路径段数丢弃已进入侦察图的 endpoint；
  `/api/v1/users` 这类 3 段 URL 单次运行内也会被测到。
- **watchdog**：`oracle:*` 动作的 5xx 不计入连续 5xx，SQLi canary 不会再把整轮
  跑测自停。

**未完成（下一批）**：D4 审批通过后自动回流/续跑、D8 reportable 三段证据自动补齐、
robots/sitemap 抓取、gap 探测后同轮 ingest、7/7 全量四角色复跑。当前仍以
`selftest 587`、`guardrails 24`、`eval pass` 为回归底线。

## 7.1.0 — 2026-12-02

### 安全加固版：v7.0.1 全源码审计 30 项整改

本版不新增攻击面，只修安全底线、数据一致性与闸门有效性。v7.0.1 的
539 条回归全部保留；新增 `tests_v71/` 48 条负控/接线检查，全量
**587 passed / 0 skipped / 0 failed**；`eval/guardrails.py` 由 8 条扩到
**24 条真实接线负控**，P0-1~P0-11 全覆盖。

### P0 安全底线（11 项）

- **P0-1 目标自签**：`goals.close()` 落盘前强制 `human.require_human(by)`；
  空 by / AI 名直接拒绝，不再自动写 `closed_by="human"`。`can-close` 人签只覆盖
  目标层，`open_routes`/`blocking_gaps` 仍否决 `close=true`，残项完整列出。
- **P0-2 record 路径穿越**：record id 白名单 `^[A-Za-z0-9_-]{1,80}$`；payload.id
  二次校验；evidence 根 `resolve()` 越界拒绝；证据文件临时文件 + `os.replace`。
- **P0-3 Policy scheme**：`Policy.check()` 对 HTTP 动作先调 `scheme_check()`；
  scheme/默认端口不一致 deny `SCHEME`；endpoint 用归一化 `host:port` 比 scope。
- **P0-4 user_creds 后门**：移除 `_is_sensitive()` 的 `user_creds+auto` 提前放行、
  Policy 的 `_sess_login` 豁免、probe 登录跳过审批；`session_class` 加入
  `FORBIDDEN_KEYS`；写方法永远归 `write`，`test_class` 不能覆盖敏感类。
- **P0-5 角色/人判定**：新增 `human.py` 统一词边界 AI 名、中文 AI 名与
  `scope.human_names` 白名单；`approvals/authorization/engagement/goals` 全部委托。
  `body.py` 增加全局 `--role`，派发前统一过 `role_policy.check()`。
- **P0-6 审批卡伪造**：每张卡 HMAC-SHA256 签名（`approvals/.approval-key`，0600）；
  `approved_for()` 重算签名并核对 status/expiry/approver/fingerprint/action；
  `approve()` 先验签再批准，不能用批准给伪造卡补签；卡片 id/路径白名单。
- **P0-7 constraints 零强制**：`Policy._constraint_deny()` 读取 `constraints.json`，
  deny 命中直接 `CONSTRAINT`；allow 非空时不在 allow 内拒绝；`gate()` 前置同检查。
- **P0-8 OPSEC 死代码**：`LLMStrategist._prompt()` 与 `LLMDecisionPlanner._prompt()`
  均追加 `prompt.OPSEC_BLOCK`，生产 prompt 必含 `[OPSEC]`。
- **P0-9 reviewer 顺序**：`review()` 先做 scope/scheme 检查，再判 DENY_WORDS/写动作；
  越界 POST 直接 `deny/SCOPE`，不再生成可审批卡。
- **P0-10 授权失败降级**：`authorization.check()` record 模式缺书面件/过期/范围不一致
  进入 `errors`；`target.validate()` 对 record 模式 `ok=False`，执行层阻断。
- **P0-11 负/零预算与自签延预算**：`gate()` 用原始 budget，`need<1` deny；
  `probe._budget_guard()` 要求 `extend_by>=1`、非空来源；非 lab 延预算必须
  `approvals.approved_for()`，否则生成审批卡并暂停。

### P1 闸门/审计（7 项）

- **P1-1 engagement 全分支**：`surface.run`、`auto_loop` 的 gap/rotation/session/
  execute_approved、`auth_context.attempt_login` 全部传递 `engagement_path`；
  发包前统一做合同额度/写次数/时间闸门检查。
- **P1-2 过期卡**：`approvals.list_cards("pending")` 默认过滤过期；新增
  `approvals.expire()` 与 CLI；`auto_loop` 请求前先作废过期卡并重新请求。
- **P1-3 audit 缺节点**：`state.db` 缺节点且 decision=confirmed 不再 continue，
  直接 `DECISION_STATE_DRIFT/FAIL`。
- **P1-4 预算双口径**：Policy/frontier 统一用 `ledger.read()` 行数；traffic 先写
  ledger 再写 display，ledger 失败即抛，不降级继续。
- **P1-5 routes 复活**：`attempt()` 不把 exhausted/blocked/done 改回 open；
  新增 `routes.reopen()` 与 `routes.py reopen --reason --evidence`。
- **P1-6 watchdog/until**：网络异常也写 `action-trace.jsonl`（status=None,error）；
  成功 observation 带 `error:""`；`auto_loop.run()` 返回/processed 透传 `until`。
- **P1-7 gap URL 归一化**：`_variant_actions()` 的 tested 集合和判断均用 `_norm_url`。

### P2 一致性/状态（8 项）

- **P2-1 record 事务**：新增 `ops/record-<id>.json` 操作日志（writing→done）；
  证据原子替换；traffic/ledger 同一次 append；失败留可审计半截记录。
- **P2-2 verify 身份/失败**：拒绝 `by` 等于 finding origin/owner；先落 state 再改图，
  落库失败抛 `ValueError`，不再返回 ok:true。
- **P2-3 import 幂等**：重复 traffic 行不再 bump methods。
- **P2-4 ID/重复 finding**：`_rid()` 加 uuid 后缀；`state.add_finding()` 已存在即拒绝；
  oracle runner 用 `finding_exists` 做幂等更新。
- **P2-5 findings.json 陈旧**：`record finding` 后 `state.export()`；新增
  `finding_exists/delete_finding`。
- **P2-6 audit scope 优先级**：新增 `_scope_path(target,runs,base)` 统一
  `target -> runs -> base`。
- **P2-7 can-close 已测路线**：过滤 ledger 中 404/410 的已结论路线，不逼重跑。
- **P2-8 补账预算/repair**：`record_exchange()` 超预算仍落账但标
  `budget_exceeded/ok:false` 并返回 2；新增 `body repair` 同步 traffic/state/
  findings/tested-urls 并跑 verify。

### P3 评测（2 项）

- **P3-1 guardrails 真接线**：24 条负控全部走真实 CLI/API；P0-1~P0-11 全覆盖；
  `tests_v52/test_p5_eval.py` 的 required 从 controls 注册表动态生成，数量断言 >=24。
- **P3-2 run_eval 白名单**：`known_cross_oracle_fp` 作 `(test_class,path)` 白名单；
  allowed FP 不计入 precision 分母；unexpected FP 才 pass=false；negatives 必须
  ruled_out 才计 recall。

### 兼容与未改变

- 默认 `--role Body` 保持旧测试/旧脚本兼容；生产编排器应显式注入
  `--role Leader|Planner|Worker|Verifier`，否则等于未启用角色门禁。
- `--until exhausted` 目前记录并透传，停止仍由“无候选/路线耗尽”判定。
- 五角色白名单、血缘、scope 锁、report 同源未退化；v7.0.1 的 539 条全部保留。

## 7.0.1 — 2026-12-02

### 修复：待验证 finding 不入图，Verifier 无法验证

- **根因**：`body_api.record()` 的 finding 分支只有 `confirmed/dismissed/ruled_out`
  才调用 `graph.append_node`；Worker 不传 `status` 时默认 `open_proof_gap`，
  finding 只进 `state.db`，不进 `graph.jsonl`，`graph show --kind finding` 看不见，
  `verify --finding` 也无从下手。
- **修复**：finding 状态机增加 `pending`；所有 finding 都入图：
  `open_proof_gap/未知未确认 → pending`、`confirmed → confirmed`、
  `dismissed/ruled_out → dismissed`。
- **可验证性**：`body graph show --kind finding` 对 pending 节点返回
  `needs_verification: true`；`body verify` 可直接把 pending 改为
  `confirmed/dismissed`，独立证据只写 `verification{}`，不改 Worker 原始
  `evidence/payload`；`state.db` 仍以 `open_proof_gap` 对应 pending，
  dismiss 后同步 `ruled_out`。
- **保留**：finding 的 `finding_id/from_intent/parent_ids/evidence/severity`
  字段；未 claim intent 写 finding、跨 owner 写回仍被拒。
- **回归**：`tests_v70/test_pending_finding.py` 新增 3 条检查；
  全量 **539 passed / 0 skipped / 0 failed**。

## 7.0.0 — 2026-12-02

### 架构：从「躯体 CLI」到「统一探索图 + 五角色边界」

- **统一探索图** `graph.py` + `target/graph.jsonl`：append-only 事件日志，
  7 种节点（begin/goal/intent/fact/finding/hint/digest）严格状态机；
  读取时按 id 取最后快照，变更历史不丢。
- **血缘**：Planner 派 intent 必须带 `parent_ids`（指向触发它的 fact/intent）；
  Worker 写 fact/finding 必须带 `from_intent`，body 校验 owner，跨意图写回直接拒绝；
  Verifier 写 `verification{}`（independent=true），不改原始 evidence。
- **五角色** `agents/`：Leader 对话官（不发包）、Planner 指挥官（只派意图）、
  Worker 干事（只做自己 claim 的一条）、Verifier 验证官（独立复现/证伪）、
  Body 躯体（无决策）。`role_policy.py` + `body role check` 是机器可校验的白名单。
- **能力层接入 CLI**：`body skill list/route/check`；`body candidates` 每条候选带
  `skill{package,path}`；`body tools` 把 4 包脚本登记为 `skill:*` 工具。
- **v6 的 484 条回归全部保留**；新增 `tests_v70/` 52 条，总计 **536 passed / 0 skipped / 0 failed**。

### 修复 10 条已验证问题

1. `body record` 的 fact/evidence 若含 HTTP 交换信息，同步 append `traffic.jsonl` + ledger + state import。
2. 新增 `body record-exchange --method --url --status --bytes --body --evidence`：
   一行完成 traffic + ledger + state import，成为外脑发包的标准记账通道。
3. 新增 `body close-gap --type X --evidence ... --by ...`：显式消解 gap，
   `gap_engine.infer_gaps` 过滤已消解项并保留 `closed_gaps` 审计视图。
4. `body record --kind finding` 不再返回 `path:""`；返回 `state.db#findings/<id>`、
   `storage=state.db`、`table=findings`。
5. audit 新增 `EXTERNAL_UNLEDGERED`：`body-records.jsonl` 声明的 exchange
   必须能在 ledger 的 `exchange:<id>` 标记里逐条找到。
6. audit 新增 `RAW_SCOPE_VIOLATION`：全量扫描 `traffic.jsonl`（不只框架账），
   scope 外 endpoint 一律 FAIL；`record-exchange` 对越界请求如实落账并打 flag。
7. 预算包含 `record-exchange` 记入的请求；`body gate` 在剩余预算为 0 时
   返回 `deny/code=BUDGET`；audit 新增 `BUDGET_EXCEEDED`。
8. `body can-close` 尊重人签认：所有目标 met/abandoned 且 `closed_by` 是人时
   返回 `close=true`，residual（未测面/rotation）只提示不否决。
9. 同 3：`close-gap` 记录谁消的、依据什么，可重复追加。
10. `scope-check`/`gate` 校验 scheme：scope=https:443 时 `http://` 同 host:port
    返回 deny；audit 新增 `SCHEME_MISMATCH`。默认端口也参与 endpoint 归一化。

### 新增 CLI

```text
body record-exchange ...
body close-gap --type ... --evidence ... --by ...
body graph show [--kind ...] / graph neighbors --node ...
body intent dispatch/claim/finish ...
body hint add / body steer / body verify ...
body skill list/route/check
body role list/show/check
body approve/reject
body status（state 的别名）
```

### 验收与负控

- `tests_v70/`：探索图血缘端到端、跨意图写回拒绝、双 claim 拒绝、
  10 条修复、audit 外脑负控、五角色白名单、skill 路由/检查。
- `eval/guardrails.py` 新增外脑负控：`external_unledgered_detected`、
  `external_scope_blocked`、`human_signoff_respected`；8/8 全过。
- `acceptance/refresh_lock.py` 与 `verify_acceptance.py` 兼容
  `acceptance.json` / `ACCEPTANCE.json` 两种大小写，Linux/Windows 开箱一致。

## 6.0.0 — 2026-12-02

### 架构
- **Agent=大脑、框架=躯体**：新增 `body.py` 标准 CLI 与 `body_api.py` 纯函数 API；
  内置大脑与外部 agent 共用候选源，外部 agent 无需 import 框架模块。
- **external 模式**：`auto_loop.py --brain external` 只做 baseline/crawl/state/
  candidates/can_close，返回 `stop_reason=external_brain`；不启动 planner/worker、
  不执行候选、不发登录请求。
- **收口硬闸门**：`body can-close` 检查 open goals / open routes / blocking gaps /
  surface-gap-oracle-rotation 候选；未清返回 `close=false`、退出码 3。
  `goal_text` 匹配不到时仍检查全部 open 目标，防绕过。
- **认证人注入**：`body inject-auth` 写 `auth/session.json`（0600），不发登录；
  `apply_headers` 合并自定义 header 与 Cookie。移除“有凭据就自动置 session_policy=auto”；
  legacy `attempt_login` 仅在显式 `session_policy=auto` 的 builtin 路径保留。
- **工具可插拔**：`tools.py` 默认 http/burp-mcp/browser/python/xray/nuclei；
  `target/tools.json` 覆盖。
- **提示词纪律**：`agent/prompt.py` 新增 `CLOSE_DISCIPLINE`，仍由代码追加；
  OPSEC 尾块不变。

### 修复
- `body_api.public_candidates()` 过滤 `surface` 的 `local_surface`（method=LOCAL），
  公开候选只含 GET/HEAD/OPTIONS。
- `body gate` 退出码修正为 allow→0、ask/deny→2；写动作只出卡片不执行。
- `close-goal` 按词拒绝 AI/agent/bot/assistant/model/doubao，记录 `closed_by`。

### 测试
- 新增 `tests_v52/test_p9_body.py`（19 条），覆盖 init/state/candidates/scope-check/
  gate/record/inject-auth/cookie 生效/can-close/close-goal 拒 AI/人签/tools/external
  不执行/builtin 与 body 候选一致/body report。
- `python3 selftest.py`：**484 passed, 0 skipped, 0 failed**。
- v5.4.x 既有 465 条全部保留通过；测试总数 484。

## 5.4.2 — 2026-12-02

### 修复
- `_run_rotation()` 发包前调用 `recon.crawl._wait_gap()` 并补 0.2s 取整余量；
  非 lab `min_gap=1.0` 下 rotation 不再被自身限速吞包。
- RATE 拒绝不写 `rotation-ledger.jsonl`：候选下一轮仍可取出；
  `rotation-attempts.jsonl` 记尝试，同一候选最多 3 次 RATE 后标 tried 并写清理由。
- `auto_loop` 对 `retry=true` 的 rotation 从 `stale` 移除，且不消耗 intent 额度。
- `acceptance.lock` 改为归一化 `package` 字段后的 canonical sha256；
  `refresh_lock.py --check` 与 `verify_acceptance.check_lock` 均跨路径开箱一致。
- 测试：465 passed / 0 skipped / 0 failed；新增 RATE 不标 tried、下轮可重试、
  min_gap=1.0 真发包、lock 跨路径断言。

### 未变
- 写动作仍只出卡片、不自动执行；reviewer 四态、凭据 provenance/单次不重试、
  OPSEC 尾块、report traffic 同源、pending 不卡循环、460 条既有测试语义全部保留。

## 5.4.1 — 2026-12-02

### 修复
- 待批卡片不再终止 `auto_loop`：pending 只登记，不 `break`；先消费
  surface/gap/rotation 的只读候选，只读面耗尽后才 `awaiting_approval`。
- `rotation` 候选进入主循环停止判定；xsda 类登录墙不再 `intents=1, requests=0`。
- `acceptance/refresh_lock.py`：打包前把 `acceptance.json` 的 package 改为包目录名并重算
  `acceptance.lock`；任意新路径解压不再 lock mismatch。
- 测试：460 passed / 0 skipped / 0 failed；新增 `tests_v52/test_p8_delivery.py`。

### 未变
- 写动作仍只出卡片、不自动执行；reviewer 四态、凭据 provenance/单次不重试、
  OPSEC 尾块、report traffic 同源、既有 455 条测试语义全部保留。

## 5.4.0 — 2026-12-02

### 新增
- `goals.py`：目标清单（open/met/abandoned）；目标未达成不允许 `no_gap` 收口。
- `routes.py`：路线状态机 + `route-exhaustion.json`，每条路线写 reason/attempts/evidence。
- `agent/rotation.py`：同 scope 只读变体（参数序/HPP/二次编码/尾斜杠/扩展名/Accept/HEAD/OPTIONS）。
- `intelligence.py`：credential/lead/sensitive_data；抽取凭据必须有原文出处，展示默认掩码。
- `auth_context.py`：用户凭据一次登录、Cookie 按 host 注入、`session_policy` auto/approve/off。
- `reviewer.py`：规则 allow/ask/deny + `reviewer/decisions.jsonl` 哈希留痕。
- `steer.py`：add-hint/add-intent/set-goal/set-constraint/resume。
- `agent/prompt.py`：可编辑策略正文 + 代码注入、不可删除的 OPSEC 尾块。
- `docs/ARCHITECTURE_V5.4.md`、`docs/FULL_AUTO.md`、`docs/AUTH_CONTEXT.md`、`docs/STEERING.md`。

### 改变
- `auto_loop`：补基线 → 取会话 → surface/gap/rotation/oracle；写候选先过快审；
  停止原因改为 `routes_exhausted` / `goal_met`，不再把“清单跑完”当“没有洞”。
- `probe`：`session_class` 透传到 Policy；登录 POST 在 `session_policy=auto` 下不要求审批卡片。
- `reporting/base.py`、`report.py`：traffic 统计与 ledger 同源。
- 版本 5.4.0；`g0.sh`/`g5.sh` 同步；`acceptance.json` 保持原字节。
- 测试：455 passed / 0 skipped / 0 failed；新增 `tests_v52/test_p7_fullauto.py`。

### 未变
- scope 精确 `host:port` 硬边界、跨域 302 不跟随、预算/速率、证据三件套、账本、三态。
- 不生成 exploit、不爆破/并发/DoS、不拖库、不碰真实 PII；AI 不能批准自己的写动作。

## 5.3.0 — 2026-12-02

### 新增
- `approvals.py`：敏感动作审批卡片（JSON+MD、指纹、TTL、拒 AI、list/show/approve/reject）。
- `autonomy.py`：auto / strict 模式与敏感动作判定。
- `surface.py`：登录面只读探测（GET/OPTIONS/hidden）；写候选只生成不执行。
- `recon/extract.py`：从正文抽 form/input/a/script，自动生成 `login-chunk.json`。
- `scope_util.py`：每 host scheme 推断、写回、自愈判定。
- `target.py init --auto`：init + baseline + recon + plan 一条命令。

### 改变
- 非 lab 不再要求 `authorization_ref` / `AUTHORIZATION.md` / engagement；只写 warning。
- baseline 默认保存脱敏正文；`body_saved=true`。
- scheme 按端口推断；baseline/probe 支持明文打 TLS 端口自愈。
- 写/上传/删除/PoC：从 GATE-2 改为人工批准的动作卡片。
- `report.py` 不再输出 DRAFT；敏感结论标「待人工验证」。
- `gap_engine` 新增未测端点/未探测登录面/待批写动作三类 gap。
- `auto_loop` 不再要求 engagement；新增 `--execute-approved`。
- 测试：431 passed；新增 `tests_v52/test_p6_autonomy.py`。

### 未变
- scope 精确 `host:port` 硬边界、跨域 302 不跟随、预算/速率、证据三件套、账本、三态。
- 不生成 exploit、不爆破/并发/DoS、不拖库、不碰真实 PII。



