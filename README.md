<p align="center">
  <img src="docs/assets/logo.svg" width="120" height="120" alt="dsh-armament logo">
</p>

<h1 align="center">dsh-armament · DeepSeek Harness 插件</h1>

<p align="center">
  <b>把 Armament 渗透测试编排装进 DeepSeek Harness。</b><br>
  <sub>DSH 专用插件：会话级项目隔离 · Router / Worker 子代理 · 实时控制台 · 单包安装 · 面板内检查与一键更新</sub>
</p>

<p align="center">
  <img alt="DSH plugin" src="https://img.shields.io/badge/DSH%20%E6%8F%92%E4%BB%B6-0.7.8-7C3AED?style=flat-square">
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

> **项目状态**：`dsh-armament` **0.7.8**（内置 Armament `v8.4.6` 运行文件）。本仓库 `dami-rice/Armament-dsh` 是 **DeepSeek Harness（DSH）专用插件仓库**；Armament 纯框架运行时文件已随本插件单包内置，无需另外安装。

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
| **DSH 漏洞标准与自定义** | 默认使用平台无关的「Armament DSH 通用漏洞标准 v1.0」：confirmed 需独立复核，entry / controllability / sink 三段证据齐全、证据文件真实存在且等级不低于 low 才标记可报告；不再默认套用 EDUSRC 水洞词表。用户可在对话中让 Router 用 `armament_standard` 校验、设置或重置目标级 `<target>/vuln-standard.json`，未写字段继承 DSH 默认并留审计；详见 [VULN_STANDARD.md](VULN_STANDARD.md)。 |
| **Worker 回写与发现入账** | DSH Worker 的结果通过回环 HTTP 路由写入 Armament 官方 `body_api`（`/api/dsh/claim`、`/record`、`/heartbeat`、`/finish`、`/release`），不依赖 Worker 直接改状态文件；服务端对候选/确认发现按指纹做幂等去重，并支持 `related_intent_id` 归因；finding 的三段证据随 `segments` 持久化到 gate 判定中。 |
| **原生审批与权限预检** | `armament_action` 只允许白名单动作，并通过 DSH 原生确认弹窗取得用户同意后才签发一次性 `action_ref`；派发 Worker 前校验当前对话访问模式，Worker 启动后用 `armament_preflight` 自检，避免无命令权限的 Worker 静默空跑。 |
| **宿主侧自动派单** | `AutoDispatchManager` 通过 DSH Schedule 任务与宿主条件投递唤醒 Router：只在存在“待领取”意图且并发未满，或 Worker 收尾时投递观测，队列为空不消耗模型回合；底层 Schedule 任务被删除时自动停用本地自动派单。 |
| **单包安装与零路径配置** | 仓库根目录即单包根：`package.json` 同时打包 JS 插件与运行所需的 Python 框架。`frameworkDir` 默认基于 `import.meta.url` 定位；Python 3.8+ 自动发现；`autoStartDashboard` 首次请求时探测已有健康仪表盘并复用，否则用内置 Python 拉起本地仪表盘（默认 `127.0.0.1:8799`，只监听本机；端口占用自动换空闲端口）。 |
| **会话内 Armament 控制台** | 在 DSH 会话页签注册「Armament」视图：展示当前对话绑定项目、今日 DSH 测试记录、Worker 状态、意图队列、确认发现详情、覆盖与盲区、时间线；未绑定项目时有独立空状态；页面以只读观测为主，写操作统一回对话走确认。 |
| **面板内检查与一键更新** | 控制台标题右侧显示「当前 vX → 最新 vY」；有更新时点击「一键更新」从 GitHub 下载并校验 tarball，自动备份当前版本并覆盖安装（跳过 `tests/` 等开发文件），完成后提示重启 DSH 生效。仓库公开，匿名可检查；私有 fork 或限流场景可配置 Token。 |
| **凭据与数据裁剪** | GitHub Token 只存在于进程内存，不写入状态文件、日志或 API 响应；桥接快照按白名单裁剪，返回前移除证据路径、角色 token 等内部字段；仪表盘只监听回环地址。 |

> 说明：插件包内保留了 Armament 纯框架运行时文件与部分框架文档（用于本地执行、约束、证据与仪表盘）；面向其他通用宿主的适配说明不适用于 DSH 插件本身，DSH 使用请以本 README 与 [docs/DSH_PLUGIN.md](docs/DSH_PLUGIN.md) 为准。

---

## 安装

要求：DSH Desktop；本机 Python **3.8+**（也可用 `pythonPath` 或环境变量 `ARMAMENT_PYTHON` 指定）；能访问 GitHub；系统 `tar`（Windows 10+ 自带 `bsdtar`，供一键更新解压使用）。当前正式支持路径为 **Windows（PowerShell / pwsh）**；POSIX（bash / `proxy.env`）分支已提供但尚未正式验收。

1. 先**完全退出 DSH Desktop**。
2. 在终端安装插件（任选一种）：

```powershell
# 方式 A：从公开仓库目录安装
git clone https://github.com/dami-rice/Armament-dsh.git
dsh plugin --profile desktop add D:\path\to\Armament-dsh

# 方式 B：使用 npm pack 产物或发布 tarball
npm pack                              # 产出 dsh-armament-0.7.8.tgz，不含 tests/缓存/运行数据
dsh plugin --profile desktop add D:\path\to\dsh-armament-0.7.8.tgz
```

3. 重启 DSH Desktop，新建对话并选择 **「Armament 指挥台」** 预设；需要 Worker 执行具体测试时，将输入框底部访问模式切换为 **「完全权限」**。
4. 打开会话中的「Armament」页签，即可查看控制台和版本更新入口。

---

## 快速使用流程

1. 在绑定了「Armament 指挥台」预设的 DSH 会话中，给出**已获授权**的目标、scope、测试目标与限制。
2. Router 会自动按顺序调用：
   - `armament_project_create`：为当前对话创建独立 Armament 项目并只绑定当前会话；
   - `armament_intent_create`：创建可被领取的初始意图（中文摘要、详细方向、验收与预算）；
   - `armament_worker_run`（必须传 `intent_id`）：先在服务端原子占用该意图并移出待领取池，再派生 `armament-worker` 子代理执行；或在你明确要求并确认后开启 `armament_autodispatch`。
3. Worker 子代理先调用 `armament_preflight` 自检，再用任务上下文里的 `intent_id` + `assignment_id` 调用 `armament_attach` 绑定 Planner 派单并取得本次尝试的三头凭据（禁止自行 `armament_claim`/抢单），执行范围内的测试、用 `armament_record` 写入证据/候选发现，最后用 `armament_finish` 结构化收尾。已派单 Worker 异常/取消/失联/attach 超时会进入隔离（quarantined），不会自动回待领取池；确认旧 Worker 停止后由 Planner 调用 `armament_assignment_requeue(intent_id, reason, confirm=true)` 显式重派。
4. Router 用 `armament_finding_record` / `armament_finding_verify` 登记与独立复核发现（按 DSH 漏洞标准补齐 entry / controllability / sink 三段证据）；需要自定义本项目标准时，用 `armament_standard` 校验/设置/重置；Worker 收尾后自动派单会唤醒 Router 复核并派发下一批待领取意图。
5. 在会话「Armament」页签或本地仪表盘（默认 `http://127.0.0.1:8799`）查看实时态势。

---

## 可视化控制台

- **页签位置**：DSH 会话内「Armament」页签，由 `client.js` 注册到 `conversation.view` 插槽。
- **展示内容**：当前绑定项目、项目状态与更新时间、DSH Worker 运行状态、今日 DSH 测试记录（可点击查看事件详情）、意图队列、确认发现详情、当前生效漏洞标准、覆盖度与盲区、近期时间线、自动派单状态。
- **只读原则**：页签不提供直接写操作；追加预算、暂停意图、增加 Worker、提醒 Planner、修改任务书等通过对话中的 `armament_action` 并经 DSH 原生确认弹窗执行。
- **本地仪表盘**：插件默认自动探测/复用或拉起内置仪表盘，仅监听 `127.0.0.1`；退出 DSH 时只停止插件自己拉起的子进程，不会杀掉外部已有仪表盘。

---

## 面板内检查与一键更新

- 控制台标题右侧显示版本区域：`当前 v0.7.8 → 最新 vX.Y.Z`。
- 进入面板时若检查缓存超过 TTL（默认 6 小时）会自动检查一次；自动检查不会弹出打扰，已是最新时显示「检查更新」，发现新版本时显示蓝色「查看更新」。
- 点击「检查更新」后会弹出**升级确认弹窗**：
  1. 正在从 GitHub 检查最新版本（优先 API，不可用时回退 raw）；
  2. 若发现新版本，弹窗展示 `当前版本 → 最新版本`、发布日期、**本次更新内容**（读取仓库 `CHANGELOG.md` 对应版本章节并列出要点，附完整日志链接）以及**升级说明**（下载校验、自动备份与回滚、保留项目数据、需重启 DSH 生效）；
  3. 由你选择「暂不升级」或「立即升级」；暂不升级不会下载或改动任何文件，之后可随时点「查看更新」再次打开弹窗；
  4. 点击「立即升级」后弹窗切换为升级进度，实时显示下载、校验备份、安装阶段与百分比；升级过程中不可误关闭弹窗；
  5. 安装完成后弹窗提示「新版本已安装，重启 DSH 后生效」；失败时展示中文原因并可点击「重试升级」。重启 DSH 后加载新版本 Host/Client 代码。
- 更新实际执行步骤：
  1. 优先通过 GitHub API（不可用时回退 raw）读取仓库 `updateRef`（默认 `main`）的 `package.json` 版本并做 semver 比较；
  2. 优先从 GitHub API 下载仓库 tarball（失败时回退 codeload）到临时目录，用系统 `tar` 解压并校验包名、版本与必要文件；
  3. 将当前插件目录备份到 `~/.dsh/armament/updates/backup`；
  4. 覆盖安装新版本文件（跳过 `tests/`、`__pycache__/`、`.git`、`.gitignore` 等开发文件）；
  5. 提示「重启 DSH 后生效」。
- **公开仓库默认可用**：`dami-rice/Armament-dsh` 已公开，检查与下载无需配置 Token；如果 fork 为私有仓库或遇到 GitHub API 限流，可配置 `githubToken`（或环境变量 `ARMAMENT_GITHUB_TOKEN` / `GITHUB_TOKEN` / `GH_TOKEN`），未配置时也会尝试读取本机 Git 凭据（PATH 中没有 git 时可配置 `gitPath`）。
- **开发目录保护**：如果插件目录存在 `.git`（直接从 Git 源码仓库运行），会拒绝在线覆盖更新，避免破坏开发工作树；请改用 `git pull` 后重启 DSH。
- 更新缓存：`~/.dsh/armament/plugin-update.json`，只保存最新版本号、检查时间、来源、仓库名与更新摘要，不保存 Token。

---

## 架构

```text
用户 ⇄ DSH 会话（Armament 指挥台 Router）
          │  armament_project_create / intent_create / worker_run / action
          │  原生确认弹窗 · 会话绑定 · 发现复核
          ▼
   dsh-armament Host 服务（index.js / service.js）
          ├─ /api/armament/* 回环桥接（认证、白名单快照、控制动作审批）
          ├─ dashboard_host.js → 内置 Python 仪表盘 127.0.0.1:8799
          ├─ autodispatch.js   → DSH Schedule 条件唤醒 Router
          └─ updater.js        → GitHub 版本检查、备份与一键更新
          ▼
   Armament 框架运行时（单包内置：项目 / 意图 / 证据 / 发现 / 覆盖度 / 约束与采集）
          ▲
   DSH Worker 子代理（armament-worker 预设）
     armament_worker_run（Planner 原子派单）→ Worker: armament_preflight → armament_attach → 执行测试 → armament_record → armament_finish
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
    # gitPath: C:\Program Files\Git\cmd\git.exe  # PATH 无 git 时，用于读取本机 Git 凭据
    # tarPath: C:\Windows\System32\tar.exe
    # updateRepo: https://github.com/dami-rice/Armament-dsh.git # 默认取 package.json.repository
    # updateRef: main
    # githubToken: ...              # 私有 fork 或 API 限流时可选；公开仓库不需要
    # updateCheckTtlMs: 21600000    # 版本检查缓存 6 小时
```

环境变量覆盖：`ARMAMENT_PYTHON`、`ARMAMENT_FRAMEWORK_DIR`、`ARMAMENT_WORKSPACE`、`ARMAMENT_HOME`、`ARMAMENT_DASHBOARD_URL`、`ARMAMENT_GITHUB_TOKEN`（或 `GITHUB_TOKEN` / `GH_TOKEN`）、`ARMAMENT_GIT`、`ARMAMENT_TAR`。

---

## 目录结构（DSH 视角）

```text
Armament-dsh/
├── package.json              # DSH 单包定义（插件 + 内置框架文件白名单）
├── index.js                  # DSH Host 插件：/api/armament/* 路由、服务注册
├── service.js                # 桥接服务：目标/会话/工具/控制动作/快照裁剪
├── dashboard_host.js         # 内置仪表盘托管：Python 发现与进程生命周期
├── updater.js                # 版本检查、GitHub 下载校验、备份与一键更新
├── autodispatch.js           # 宿主侧条件自动派单（DSH Schedule）
├── tools.js                  # Router / Worker 工具注册
├── client.js                 # 会话「Armament」页签与面板视图
├── cordis.patch.yml          # 插件 bundle 配置与 Agent 预设
├── icon.svg / locale/        # 插件图标与中英文元信息
├── docs/DSH_PLUGIN.md        # DSH 插件详细文档与版本变更
├── body.py / dashboard/ ...  # 单包内置的 Armament Python 运行时
└── ...                       # 约束、证据、采集、侦察、报告等框架运行模块
```

> 仓库通过 `package.json` 的 `files` 白名单打包发布：npm 包不携带 `tests*`、`eval/`、`__pycache__/` 等测试、评测与缓存文件；运行时依赖的 `proto/` 与 `archive/legacy/sidecar` 随包携带。本仓库为纯净发布版，不包含测试文件、评测靶场或开发门禁脚本。

---

## 校验

```powershell
node --check index.js; node --check service.js; node --check updater.js; node --check dashboard_host.js; node --check autodispatch.js; node --check outbound_policy.js; node --check tools.js; node --check client.js
npm pack --dry-run --json    # 确认包内只有运行文件与文档，不含 tests/eval/缓存
```

---

## 安全边界与使用红线

- **仅限授权目标**：只对用户明确授权且写入 `scope.hosts` 的精确 `host:port` 行动；不猜子域、不扩 CIDR、不跟跨 host 302。
- **默认只读、显式放行写操作**：目标初始化默认只允许 GET/HEAD/OPTIONS；写/上传/状态变更等需要项目授权与 `--allow-write` / 任务书约束显式放行。
- **证据门槛**：候选发现需经证据与独立复核才能成为确认发现；401/403/500、静态无泄露、本地闸门 403 不计为漏洞。
- **本地回环**：仪表盘只监听 `127.0.0.1`；桥接路由要求已认证 peer；控制动作必须经 DSH 原生确认。
- **不代签批准**：AI 不能代替用户签署授权或关闭目标；`close=true` 仅表示当前打法走完。
- **合规责任**：使用本项目即表示你已阅读并同意顶部 [免责声明](#免责声明)，对测试授权与使用行为自行承担全部责任。

---

## 文档导航

| 文档 | 说明 |
|---|---|
| [docs/DSH_PLUGIN.md](docs/DSH_PLUGIN.md) | DSH 插件完整文档：版本历史、路由、配置、安装与更新细节 |
| [VULN_STANDARD.md](VULN_STANDARD.md) | DSH 默认漏洞标准、三段证据、定级与可报告门槛、用户自定义标准方法 |
| [docs/vuln-standard.schema.json](docs/vuln-standard.schema.json) | 自定义漏洞标准 JSON Schema |
| [CHANGELOG.md](CHANGELOG.md) | 版本变更历史（含 DSH 各版本） |
| [CONSTRAINTS.md](CONSTRAINTS.md) | 安全边界与约束红线 |
| [使用说明.md](使用说明.md) | Armament 框架完整操作手册（底层命令与状态语义参考） |
| [docs/BODY_API.md](docs/BODY_API.md) | Armament 控制面与状态 API 参考 |
| [docs/R7-CAPTURE-LOOP.md](docs/R7-CAPTURE-LOOP.md) | 流量采集、覆盖度与 host next 契约 |
| 内置 Armament 运行时 | 已随插件单包分发；底层框架语义可参考 [使用说明.md](使用说明.md) 与 `docs/` |

---

<p align="center">
  <sub>dsh-armament 0.7.8 · DeepSeek Harness 专用插件 · 仅限已获授权的安全测试与防御研究</sub>
</p>