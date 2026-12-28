<p align="center">
  <img src="docs/assets/logo.svg" width="120" height="120" alt="dsh-armament logo">
</p>

<h1 align="center">dsh-armament · DeepSeek Harness 插件</h1>

<p align="center">
  <b>把 Armament 渗透测试编排装进 DeepSeek Harness。</b><br>
  <sub>DSH 专用插件：会话级项目隔离 · Router / Worker 子代理 · Portable 统一执行 · 全局代理池 · 评分手册与 AI 评级 · 实时控制台 · 单包安装 · 面板内检查与一键更新</sub>
</p>

<p align="center">
  <img alt="DSH plugin" src="https://img.shields.io/badge/DSH%20%E6%8F%92%E4%BB%B6-0.10.0-7C3AED?style=flat-square">
  <img alt="single package" src="https://img.shields.io/badge/%E5%AE%89%E8%A3%85-%E5%8D%95%E5%8C%85%E5%8D%B3%E7%94%A8-0EA5E9?style=flat-square">
  <img alt="python" src="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&amp;logo=python&amp;logoColor=white">
  <img alt="update" src="https://img.shields.io/badge/%E6%9B%B4%E6%96%B0-%E9%9D%A2%E6%9D%BF%E4%B8%80%E9%94%AE%E5%8D%87%E7%BA%A7-22C55E?style=flat-square">
  <img alt="dashboard" src="https://img.shields.io/badge/dashboard-127.0.0.1%3A8799-0EA5E9?style=flat-square">
</p>

<p align="center">
  <a href="#免责声明"><b>免责声明</b></a> ·
  <a href="#这是什么dsh-专用版"><b>项目介绍</b></a> ·
  <a href="#dsh-专门优化了什么"><b>DSH 优化</b></a> ·
  <a href="#安装"><b>安装</b></a> ·
  <a href="#快速使用流程"><b>快速使用</b></a> ·
  <a href="#可视化控制台"><b>控制台</b></a> ·
  <a href="#面板内检查与一键更新"><b>一键更新</b></a> ·
  <a href="docs/DSH_PLUGIN.md"><b>完整插件文档</b></a> ·
  <a href="CHANGELOG.md"><b>更新日志</b></a>
</p>

---

> **项目状态**：`dsh-armament` **0.10.0**（内置 Armament `v8.4.6` 运行文件）。
> **0.10.0 更新**：finding 写入后自动 AI 评级并覆盖正式定级；自动派单默认开启，队列为空但仍有空闲槽位时也会触发 `planner_review` 让 Planner 持续分析线索并派单；并发上限 16 并与 `worker_add` 同步；Planner/Worker 提示词强化线索转化、反水洞与渗透思维。本仓库 `dami-rice/Armament-dsh` 是 **DeepSeek Harness（DSH）专用插件仓库**；Armament 纯框架运行时文件已随本插件单包内置，无需另外安装。

## 免责声明

> **⚠️ 仅限合法授权的安全测试**
>
> 本项目（包括 `dsh-armament` 插件、内置 Armament 框架及相关文档、脚本、示例）**仅允许用于已获得明确授权的安全测试、漏洞复现、防御研究、教学靶场与合规评估**。
>
> **严禁**将本项目用于任何未授权的扫描、探测、入侵、攻击、权限提升、数据窃取、篡改、破坏或其他违法违规用途。
>
> 使用者应自行确认测试目标已获得书面或明确授权，并确保自身行为符合所在地法律法规及目标系统的相关规定。因违规使用、越权测试、滥用或不当配置造成的一切法律、经济及连带后果，均由使用者自行承担（**违规后果自负**）；项目作者与贡献者不承担任何责任。

---

## 这是什么（DSH 专用版）

`dsh-armament` 是面向 **DeepSeek Harness（DSH）** 开发的 Armament 插件与 Agent 预设集合。它把 Armament 的项目、意图、Worker、证据、发现和覆盖度数据接入 DSH 会话，让你在 DSH 里用自然语言和子代理完成授权安全测试的编排、执行、回写与复核。

它不是把 Armament 纯框架的说明原样搬进 DSH：**DSH 版本围绕 DSH 的会话模型、Agent 预设、子代理、权限、原生确认弹窗、Schedule 任务和插件面板做了专门适配与优化**。安装这一个插件包即可使用，不需要单独 clone 纯框架，也不需要手工维护 `frameworkDir` / 仪表盘路径。

## DSH 专门优化了什么

| 优化点 | DSH 版本的实际行为 |
|---|---|
| **一对话一项目隔离** | 每个 DSH 会话通过 `conversation.view` 的 `sessionId` 绑定独立 Armament 项目，映射保存在 `~/.dsh/armament/session-bindings.json`。新对话默认未绑定，不继承全局 current 或旧项目；创建项目只绑定当前对话。 |
| **Router / Worker 原生预设** | 插件自带 `armament-router`（Armament 指挥台）和 `armament-worker`（Armament Worker）两个 Agent 预设。Router 负责建项目、建初始意图、派发 Worker、复核发现；Worker 负责领取意图、执行测试、记录证据与收尾。 |
| **DSH 工具链闭环** | 提供 `armament_health`、`armament_targets`、`armament_status`、`armament_project_create`、`armament_intent_create`、`armament_intent_brief`、`armament_worker_run`、`armament_assignment_requeue`、`armament_autodispatch`、`armament_action`、`armament_preflight`、`armament_finding_record`、`armament_finding_verify`、`armament_standard` 等工具，以及 Worker 专用回写工具 `armament_attach`（绑定 Planner 派单；`armament_claim` 已禁用）/ `armament_record` / `armament_heartbeat` / `armament_finish`。 |
| **Portable 统一执行** | Worker 统一通过 `armament_exec` 在便携 POSIX bash 中执行脚本，不再要求 WSL / Kali / Docker / 全局 Python（见 [docs/PORTABLE.md](docs/PORTABLE.md)）。执行器校验目标作用域，按全局代理池注入 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` 与 `NO_PROXY`（默认代理出口，显式 `proxy="direct"` 直连），直接发包，不再经过 mproxy 流量录制或租约头。 |
| **全局共享代理池** | 面板可添加/编辑/删除/测试代理（http/https/socks5/socks5h/socks4）并设默认出口（含「直连」）；所有项目/会话共享，存储于 `<dataDir>/proxy-pool.json`。Worker 可在 `armament_exec(proxy=...)` 临时选择代理或直连。 |
| **AI 主动继续确认** | Worker 判断可能无法继续突破（但不过度保守）时调用 `armament_ask_continue`，面板弹窗让用户选择「继续执行 / 换方向 / 停止」；超时或未选择默认停止，结果写入审计。 |
| **DSH 漏洞标准与自定义** | 默认使用平台无关的「Armament DSH 通用漏洞标准 v1.0」：confirmed 需独立复核，entry / controllability / sink 三段证据齐全、证据文件真实存在且等级不低于 low 才标记可报告；不再默认套用 EDUSRC 水洞词表。用户可在对话中让 Router 用 `armament_standard` 校验、设置或重置目标级 `<target>/vuln-standard.json`，未写字段继承 DSH 默认并留审计；详见 [VULN_STANDARD.md](VULN_STANDARD.md)。 |
| **评分手册（仅本机数据目录）** | 面板「评分手册」卡片可查看、新建、编辑、复制、删除、导入/导出 JSON 并设为默认；手册包含 `code/title/criteria/score_min/score_max/severity` 与单选/多选模式，保存于 `<dataDir>/rubrics.json`。手册不随 git 仓库或 npm 包分发；EDUSRC 手册仅预置在本机数据目录，可通过 JSON 导入/导出备份。 |
| **AI 评级（DSH 自身模型）** | 漏洞详情新增「AI 评级」按钮，经 `POST /api/armament/grade` 独立识别：优先使用 DSH 当前默认模型（`agentDefaultModel.currentSelection()`），若宿主提供可调用的共享辅助模型解析则优先用辅助模型，否则回退 DSH 已配置模型目录，不新增插件级 LLM/API Key 配置。服务端严格校验未知/重复 code、分数区间、单选模式最多命中 1 条（EDUSRC 不累加）、总分与严重度一致；校验通过后写入 finding 的 `rubric_grade`，并将 AI 定级覆盖正式 `severity`/`severity_final`（同时锁定，避免自动规则回写）。 |
| **Worker 回写与发现入账** | DSH Worker 的结果通过回环 HTTP 路由写入 Armament 官方 `body_api`（`/api/dsh/claim`、`/record`、`/heartbeat`、`/finish`、`/release`），不依赖 Worker 直接改状态文件；服务端对候选/确认发现按指纹做幂等去重，并支持 `related_intent_id` 归因；finding 的三段证据随 `segments` 持久化到 gate 判定中。 |
| **人工确认与审计** | Scope 变更、写操作等继续由工具 `armament_action` 经 DSH 原生确认弹窗或插件面板弹窗取得用户确认；不再签发一次性 `actionRef`/Scope Grant 令牌，确认后直接执行并记录审计。 |
| **宿主侧自动派单（默认开启）** | `AutoDispatchManager` 默认随项目创建/同步开启，通过 DSH Schedule 条件投递唤醒 Router；仅当用户在对话中明确要求关闭时持久化 `disabled_by_user`，之后不会被自动重开。 |
| **单包安装与零路径配置** | 仓库根目录即单包根：`package.json` 同时打包 JS 插件与运行所需的 Python 框架。`frameworkDir` 默认基于 `import.meta.url` 定位；Python 3.8+ 自动发现；`autoStartDashboard` 首次请求时探测已有健康仪表盘并复用，否则用内置 Python 拉起本地仪表盘（默认 `127.0.0.1:8799`，只监听本机；端口占用自动换空闲端口）。便携运行时只需执行一次 `scripts/install-portable-runtime.ps1` 链接 Git for Windows 与 Python 便携运行时（不再需要 mitmproxy）。 |
| **会话内 Armament 控制台** | 在 DSH 会话页签注册「Armament」视图：按「概览 / 发现 / 任务 / 配置」四个功能标签切换，避免所有模块平铺一页；覆盖绑定项目、Worker 状态、意图队列、代理池、评分手册、确认发现详情与时间线；待决定弹窗处理 AI 的继续确认；已移除配额/预算、覆盖率、流量录制与 Planner 提醒显示。 |
| **面板内检查与一键更新** | 控制台标题右侧显示「当前 vX → 最新 vY」；检查时先把远端引用解析并钉死为 40 位 commit SHA（GitHub API 不可用/未认证限流时自动回退 Git smart HTTP `info/refs` 与 `git ls-remote`，不接受浮动分支下载）；有更新时弹窗展示更新摘要，点击「立即升级」从 GitHub 下载并校验 tarball，自动备份当前版本并精确镜像覆盖安装（跳过 `tests/` 等开发文件），完成后提示重启 DSH 生效。仓库公开，匿名可检查；私有 fork 或限流场景可配置 Token。 |
| **凭据与数据裁剪** | GitHub Token 只存在于进程内存，不写入状态文件、日志或 API 响应；桥接快照按白名单裁剪，返回前移除证据路径、角色 token 等内部字段；仪表盘只监听回环地址。 |

> 说明：插件包内保留了 Armament 纯框架运行时文件与部分框架文档（用于本地执行、约束、证据与仪表盘）；面向其他通用宿主的适配说明不适用于 DSH 插件本身，DSH 使用请以本 README 与 [docs/DSH_PLUGIN.md](docs/DSH_PLUGIN.md) 为准。

---

## 安装

要求：DSH Desktop；控制面与仪表盘需要本机 Python **3.8+**（也可用 `pythonPath` 或环境变量 `ARMAMENT_PYTHON` 指定）；Worker 的 `armament_exec` 便携运行时需要一次脚本安装（Git for Windows 的便携 bash/curl + 已装 PyYAML 的 venv，脚本会自动探测/创建，不再需要 mitmproxy）；能访问 GitHub；系统 `tar`（Windows 10+ 自带 `bsdtar`，供一键更新解压使用）。当前正式支持路径为 **Windows 10/11 x64**（PowerShell / pwsh）；POSIX 分支尚未作为发行物验收。

1. 先**完全退出 DSH Desktop**。
2. 在终端安装插件（任选一种）：

```powershell
# 方式 A：从公开仓库目录安装
git clone https://github.com/dami-rice/Armament-dsh.git
dsh plugin --profile desktop add D:\path\to\Armament-dsh

# 方式 B：使用 npm pack 产物或发布 tarball
npm pack                              # 产出 dsh-armament-0.10.0.tgz，不含 tests/缓存/运行数据
dsh plugin --profile desktop add D:\path\to\dsh-armament-0.10.0.tgz
```

3. 在插件仓库根目录安装便携运行时（只需一次，不需要管理员权限，不改系统 PATH/PAC/注册表）：

```powershell
pwsh -NoProfile -File .\scripts\install-portable-runtime.ps1
# 可选参数：-GitRoot / -PythonRoot / -PythonExe / -Mode junction|copy / -Force
```

默认安装到 `%USERPROFILE%\.dsh\armament\runtime\win32-x64`，详情见 [docs/PORTABLE.md](docs/PORTABLE.md)。

4. 重启 DSH Desktop，新建对话并选择 **「Armament 指挥台」** 预设；需要 Worker 执行具体测试时，将输入框底部访问模式切换为 **「完全权限」**。
5. 打开会话中的「Armament」页签，即可查看控制台和版本更新入口。

---

## 快速使用流程

1. 在绑定了「Armament 指挥台」预设的 DSH 会话中，给出**已获授权**的目标、scope、测试目标与限制。
2. Router 会自动按顺序调用：
   - `armament_project_create`：为当前对话创建独立 Armament 项目并只绑定当前会话；
   - `armament_intent_create`：创建可被领取的初始意图（中文摘要、详细方向与验收）；
   - `armament_worker_run`（必须传 `intent_id`）：先在服务端原子占用该意图并移出待领取池，再派生 `armament-worker` 子代理执行；自动派单默认开启，仅当用户明确要求关闭时才调用 `armament_autodispatch(action="disable")` 永久关闭。
3. Worker 子代理先用 `armament_exec` 做本地自检并调用 `armament_preflight`，再用任务上下文里的 `intent_id` + `assignment_id` 调用 `armament_attach` 绑定 Planner 派单（禁止自行 `armament_claim`/抢单）；之后所有 shell 命令与目标请求都经 `armament_exec` 直接发包（默认按全局代理池走代理出口，`proxy="direct"` 可直连），在范围内测试并用 `armament_record` 写入证据/候选发现，觉得可能无法继续突破时用 `armament_ask_continue` 请求用户决定，最后用 `armament_finish` 结构化收尾。已派单 Worker 异常/取消/失联/attach 超时会进入隔离（quarantined），不会自动回待领取池；确认旧 Worker 停止后由 Planner 调用 `armament_assignment_requeue(intent_id, reason, confirm=true)` 显式重派。
4. Router 用 `armament_finding_record` / `armament_finding_verify` 登记与独立复核发现（按 DSH 漏洞标准补齐 entry / controllability / sink 三段证据）；需要自定义本项目标准时，用 `armament_standard` 校验/设置/重置；Worker 收尾后自动派单会唤醒 Router 复核并派发下一批待领取意图。
5. 在会话「Armament」页签或本地仪表盘（默认 `http://127.0.0.1:8799`）查看实时态势。

---

## 可视化控制台

- **页签位置**：DSH 会话内「Armament」页签，由 `client.js` 注册到 `conversation.view` 插槽。
- **展示内容**：控制台分为四个功能标签——**概览**（状态横幅、Campaign 时间盒、待处理事项、统计、Worker 状态）、**发现**（确认发现与严重度筛选、AI 评级详情）、**任务**（今日 DSH 测试记录、意图队列、目标、近期时间线）、**配置**（全局代理池、评分手册管理与编辑/导入导出）；标签上带待处理/已确认/意图数量徽标，AI 请求继续时独立弹出「继续执行 / 换方向 / 停止」确认框。
- **已移除的噪音显示**：配额/预算、覆盖率与盲区、流量录制徽标、Planner 提醒相关面板项；后台仍照常执行自动派单，但不在面板提醒。
- **面板交互**：代理池管理、评分手册管理、漏洞 AI 评级和继续确认在面板内直接完成；其余控制动作（暂停意图、增加 Worker、修改任务书等）仍通过对话中的 `armament_action` 经原生确认弹窗执行，确认后直接生效并写审计。
- **本地仪表盘**：插件默认自动探测/复用或拉起内置仪表盘，仅监听 `127.0.0.1`；退出 DSH 时只停止插件自己拉起的子进程，不会杀掉外部已有仪表盘。

---

## 面板内检查与一键更新

- 控制台标题右侧显示版本区域：`当前 vX → 最新 vY`。
- 进入面板时若检查缓存超过 TTL（默认 6 小时）会自动检查一次；自动检查不会弹出打扰，已是最新时显示「检查更新」，发现新版本显示蓝色「查看更新」；同版本有新提交也会提示确认后更新。
- 点击「检查更新」后会弹出**升级确认弹窗**：
  1. 先把远端引用（默认 `main`）解析为 40 位 commit SHA：优先 GitHub API `commits/<ref>`；未认证 API 限流（HTTP 403）或不可用时自动回退到 Git smart HTTP `info/refs?service=git-upload-pack`（不占 API 限额、不依赖本机 git），再回退本机 `git ls-remote`；仍只接受精确引用匹配，拒绝按浮动分支下载，全部失败时报错会带出各类通道的具体原因；
  2. 通过 commit SHA 读取 `package.json` 版本（GitHub API contents，不可用时回退 `raw.githubusercontent.com`）并比较 semver；
  3. 若发现新版本，弹窗展示 `当前版本 → 最新版本`、发布日期、**本次更新内容**（读取仓库 `CHANGELOG.md` 对应版本章节并列出要点，附完整日志链接）以及**升级说明**（下载校验、自动备份与回滚、保留项目数据、需重启 DSH 生效）；
  4. 由你选择「暂不升级」或「立即升级」；暂不升级不会下载或改动任何文件，之后可随时点「查看更新」再次打开弹窗；
  5. 点击「立即升级」后弹窗切换为升级进度，实时显示下载、校验备份、安装阶段与百分比；升级过程中不可误关闭弹窗；
  6. 安装完成后弹窗提示「新版本已安装，重启 DSH 后生效」；失败时展示中文原因并可点击「重试升级」。重启 DSH 后加载新版本 Host/Client 代码。
- 更新实际执行步骤：
  1. 优先从 GitHub API 下载该 commit SHA 的 tarball（失败时回退 codeload），到临时目录用系统 `tar` 解压并校验包名、版本与必要文件；
  2. 将当前插件目录备份到 `~/.dsh/armament/updates/backup`（原子备份与回滚，失败可恢复）；
  3. 精确镜像覆盖安装新版本文件（删除旧版残留文件，跳过 `tests/`、`__pycache__/`、`.git`、`.gitignore` 等开发文件，保护 `dataDir`）；本地受管文件被改动时拒绝覆盖并提示；
  4. 记录 `applied_commit_sha`，提示「重启 DSH 后生效」。
- **公开仓库默认可用**：`dami-rice/Armament-dsh` 已公开，检查与下载无需配置 Token；如果 fork 为私有仓库或遇到 GitHub API 限流，可配置 `githubToken`（或环境变量 `ARMAMENT_GITHUB_TOKEN` / `GITHUB_TOKEN` / `GH_TOKEN`），未配置时也会尝试读取本机 Git 凭据（PATH 中没有 git 时可配置 `gitPath`）。
- **开发目录保护**：如果插件目录存在 `.git`（直接从 Git 源码仓库运行），会拒绝在线覆盖更新，避免破坏开发工作树；请改用 `git pull` 后重启 DSH。
- 更新缓存：`~/.dsh/armament/plugin-update.json`，只保存最新版本号、检查时间、来源、仓库名、更新摘要与 commit SHA，不保存 Token。

---

## 架构

```text
用户 ⇄ DSH 会话（Armament 指挥台 Router）
          │  armament_project_create / intent_create / worker_run / action
          │  原生确认弹窗 · 会话绑定 · 发现复核
          ▼
   dsh-armament Host 服务（index.js / service.js）
          ├─ /api/armament/* 回环桥接（认证、白名单快照、控制动作审批）
          ├─ armament_exec（portable_exec.js / portable_runtime.js）
          │      → 便携 POSIX bash + 直接发包（按全局代理池注入 HTTP(S)_PROXY / NO_PROXY）
          ├─ proxy_pool.js      → 全局共享代理池（默认出口/直连切换、连通性测试）
          ├─ rubric_store.js    → 本机评分手册库（<dataDir>/rubrics.json，导入/导出/默认）
          ├─ llm_grader.js      → DSH 模型 AI 评级（默认模型优先、兼容辅助模型、Prompt、严格校验）
          ├─ dashboard_host.js → 内置 Python 仪表盘 127.0.0.1:8799
          │      └─ 只读态势快照（无流量录制、无 mproxy 看门狗；finding 透传 rubric_grade）
          ├─ autodispatch.js   → DSH Schedule 条件唤醒 Router（默认开启）
          └─ updater.js        → GitHub commit SHA 解析（API/限流回退）、校验、备份与一键更新
          ▼
   Armament 框架运行时（单包内置：项目 / 意图 / 证据 / 发现 / 覆盖度 / 约束与采集）
          ▲
   DSH Worker 子代理（armament-worker 预设）
     armament_worker_run（Planner 原子派单）→ Worker: armament_preflight → armament_attach → armament_exec 执行测试 → armament_record → armament_finish
```

---

## 配置

零配置即可在桌面 DSH 中使用；在 `~/.dsh/profiles/<profile>/cordis.patch.yml` 中按需覆盖：

```yaml
- id: armament
  name: dsh-armament
  config:
    autoStartDashboard: true        # 首次请求自动探测/拉起本地仪表盘
    requestTimeoutMs: 5000
    cacheMs: 1200
    allowControl: true
    projectTimeoutMs: 45000
    # dashboardPort: 8799           # 默认端口；被占用时自动换空闲端口
    # dashboardUrl: http://127.0.0.1:8799  # 指定外部已有仪表盘；健康时复用且退出不杀它
    # workspace: /path/to/workspace # 默认 ~/.dsh/armament/workspace
    # dataDir: /path/to/data        # 默认 ~/.dsh/armament（审计/绑定/自动派单/更新缓存）
    # pythonPath: C:\Python312\python.exe
    # frameworkDir: /path/to/Armament-dsh  # 默认插件包根目录
    # gitPath: C:\Program Files\Git\cmd\git.exe  # PATH 无 git 时，用于读取本机 Git 凭据/回退 ls-remote
    # tarPath: C:\Windows\System32\tar.exe
    # updateRepo: https://github.com/dami-rice/Armament-dsh.git # 默认取 package.json.repository
    # updateRef: main
    # githubToken: ...              # 私有 fork 或 API 限流时可选；公开仓库不需要
    # updateCheckTtlMs: 21600000    # 版本检查缓存 6 小时
```

环境变量覆盖：`ARMAMENT_PYTHON`、`ARMAMENT_FRAMEWORK_DIR`、`ARMAMENT_WORKSPACE`、`ARMAMENT_HOME`、`ARMAMENT_DASHBOARD_URL`、`ARMAMENT_GITHUB_TOKEN`（或 `GITHUB_TOKEN` / `GH_TOKEN`）、`ARMAMENT_GIT`、`ARMAMENT_TAR`。`armament_exec` 会按全局代理池注入/清理代理环境变量，Worker 不需要手动 `source` 任何代理脚本。

---

## 目录结构（DSH 视角）

```text
Armament-dsh/
├── package.json              # DSH 单包定义（插件 + 内置框架文件白名单）
├── index.js                  # DSH Host 插件：/api/armament/* 路由、服务注册
├── service.js                # 桥接服务：目标/会话/工具/控制动作/快照裁剪/任务执行
├── portable_exec.js          # armament_exec 执行器：便携 bash、代理 env 注入、直接发包
├── proxy_pool.js             # 全局共享代理池（默认出口/直连/测试）
├── rubric_store.js           # 本机评分手册存储（<dataDir>/rubrics.json，不随包分发手册数据）
├── llm_grader.js             # DSH 宿主模型 AI 评级与严格输出校验
├── portable_runtime.js       # 便携运行时发现与 curlrc（无 mitmproxy 依赖）
├── dashboard_host.js         # 内置仪表盘托管：Python 发现与进程生命周期
├── updater.js                # 版本检查（commit SHA 钉死/回退）、下载校验、备份与一键更新
├── autodispatch.js           # 宿主侧条件自动派单（DSH Schedule，默认开启）
├── tools.js                  # Router / Worker 工具注册与提示词
├── worker_prompt.js          # Worker 提示词单一事实源
├── client.js                 # 会话「Armament」页签与面板视图（代理池、评分手册、AI 评级、继续确认弹窗）
├── cordis.patch.yml          # 插件 bundle 配置与 Agent 预设
├── scripts/                  # sync-version / build_prompts / install-portable-runtime.ps1 等
├── docs/                     # DSH_PLUGIN.md / PORTABLE.md / PROMPT_MAP.md 等
├── body.py / dashboard/ ...  # 单包内置的 Armament Python 运行时
└── ...                       # 约束、证据、采集、侦察、报告等框架运行模块
```

> 仓库通过 `package.json` 的 `files` 白名单打包发布：`npm pack` 产物不携带 `tests*`、`eval/`、`__pycache__/` 等测试与缓存文件；运行时依赖的 `proto/` 与 `archive/legacy/sidecar` 随包携带。仓库源码目录中的 `tests/` 仅用于本地回归，不进入发行包。

---

## 校验

```powershell
node --check index.js; node --check service.js; node --check updater.js; node --check dashboard_host.js; node --check autodispatch.js; node --check proxy_pool.js; node --check rubric_store.js; node --check llm_grader.js; node --check tools.js; node --check client.js
npm pack --dry-run --json    # 确认包内只有运行文件与文档，不含 tests/eval/缓存
```

---

## 安全边界与使用红线

- **仅限授权目标**：只对用户明确授权且写入 `scope.hosts` 的精确 `host:port` 行动；不猜子域、不扩 CIDR、不跟跨 host 302。
- **默认只读、显式放行写操作**：目标初始化默认只允许 GET/HEAD/OPTIONS；写/上传/状态变更与扩大 hosts/方法必须经人工确认（工具原生确认弹窗或面板弹窗），确认后直接执行并记入审计日志。
- **出站直接发包 + 全局代理池**：Worker 所有目标请求经 `armament_exec` 发出的进程环境变量决定出口：默认走代理池中设为默认的代理，可显式 `proxy="direct"` 直连；代理池全局共享，不依赖 mproxy 流量录制或网络层硬拦截。
- **AI 评级覆盖正式定级**：评分手册保存在本机数据目录，不随仓库或安装包分发；AI 评级在严格校验通过后，除写入 `rubric_grade` 外还会用评级结果覆盖 finding 的正式 `severity`/`severity_final` 并置 `severity_locked=1`，旧定级与操作记录保留在审计中。
- **证据门槛**：候选发现需经证据与独立复核才能成为确认发现；401/403/500、静态无泄露、本地闸门 403 不计为漏洞。
- **本地回环**：仪表盘只监听 `127.0.0.1`；桥接路由要求已认证 peer；控制动作必须经 DSH 原生确认。
- **不代签批准**：AI 不能代替用户签署授权或关闭目标；`close=true` 仅表示当前打法走完。
- **合规责任**：使用本项目即表示你已阅读并同意顶部 [免责声明](#免责声明)，对测试授权与使用行为自行承担全部责任。

---

## 文档导航

| 文档 | 说明 |
|---|---|
| [docs/DSH_PLUGIN.md](docs/DSH_PLUGIN.md) | DSH 插件完整文档：版本历史、路由、配置、安装与更新细节 |
| [docs/PORTABLE.md](docs/PORTABLE.md) | Portable 执行层 `armament_exec`：安装、运行时布局、全局代理池出口选择、错误码与排障 |
| [VULN_STANDARD.md](VULN_STANDARD.md) | DSH 默认漏洞标准、三段证据、定级与可报告门槛、用户自定义标准方法 |
| [docs/vuln-standard.schema.json](docs/vuln-standard.schema.json) | 自定义漏洞标准 JSON Schema |
| [CHANGELOG.md](CHANGELOG.md) | 版本变更历史（含 DSH 各版本） |
| [CONSTRAINTS.md](CONSTRAINTS.md) | 安全边界与约束红线 |
| [使用说明.md](使用说明.md) | Armament 框架完整操作手册（底层命令与状态语义参考；DSH 0.9+ 出站差异见顶部同步说明） |
| [docs/BODY_API.md](docs/BODY_API.md) | Armament 控制面与状态 API 参考 |
| [docs/R7-CAPTURE-LOOP.md](docs/R7-CAPTURE-LOOP.md) | 框架历史流量采集与覆盖度契约（DSH 0.9+ 已移除 mproxy/流量录制） |
| 内置 Armament 运行时 | 已随插件单包分发；底层框架语义可参考 [使用说明.md](使用说明.md) 与 `docs/` |

---

<p align="center">
  <sub>dsh-armament 0.10.0 · DeepSeek Harness 专用插件 · 仅限已获授权的安全测试与防御研究</sub>
</p>