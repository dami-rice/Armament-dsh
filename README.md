<p align="center">
  <img src="docs/assets/logo.svg" width="120" height="120" alt="Armament logo">
</p>

<h1 align="center">Armament · dsh-armament</h1>

<p align="center">
  <b>宿主是大脑，框架是盔甲。</b><br>
  <sub>DeepSeek Harness 插件 + 内置 Armament Python 框架 · 面向授权渗透测试的约束层与事实层</sub>
</p>

<p align="center">
  <img alt="version" src="https://img.shields.io/badge/version-v8.4.6-2563EB?style=flat-square">
  <img alt="DSH plugin" src="https://img.shields.io/badge/DSH%20%E6%8F%92%E4%BB%B6-0.6.0-7C3AED?style=flat-square">
  <img alt="single package" src="https://img.shields.io/badge/%E5%AE%89%E8%A3%85-%E5%8D%95%E5%8C%85%E5%8D%B3%E7%94%A8-0EA5E9?style=flat-square">
  <img alt="python" src="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&amp;logo=python&amp;logoColor=white">
  <img alt="zero dependencies" src="https://img.shields.io/badge/dependencies-zero-F59E0B?style=flat-square">
  <img alt="dashboard" src="https://img.shields.io/badge/dashboard-127.0.0.1%3A8799-0EA5E9?style=flat-square">
</p>

<p align="center">
  <a href="#快速开始"><b>快速开始</b></a> ·
  <a href="#dsh-插件单包安装"><b>DSH 插件</b></a> ·
  <a href="#核心能力"><b>核心能力</b></a> ·
  <a href="#架构"><b>架构</b></a> ·
  <a href="#可视化控制台"><b>控制台</b></a> ·
  <a href="使用说明.md"><b>使用说明</b></a> ·
  <a href="docs/DSH_PLUGIN.md"><b>插件文档</b></a> ·
  <a href="ACCEPTANCE.md"><b>验收报告</b></a> ·
  <a href="docs/"><b>文档目录</b></a>
</p>

---

> **项目状态**：Armament `v8.4.6` + DSH 插件 `0.6.0`（单包安装、内置 Python 框架、自动拉起本地仪表盘、面板内版本检查与一键更新）。主仓库：`dami-rice/Armament-dsh`。
> 仅用于**已获得明确授权**的安全测试、漏洞复现与防御研究；使用者需自行确认目标授权与法律合规。

## 这是什么

**Armament** 是一套面向**合法授权渗透测试**的 host-first 多角色协作框架（底层名 `ai-pentest-framework` / APF）。

它不替代你的判断，也不是一键扫描器。它把 Agent 的每一步动作放进可验证的轨道里：

- **Agent 负责思考**：下一步打哪里、验证什么假设、如何证明；
- **框架负责记、拦、证**：精确 scope 锁、mproxy 旁路硬闸（scope/限速/预算）、证据封签、结论血缘、预算账本、收口闸门；`probe.py` 保留为历史兼容出口
- **状态机负责推进**：`host next` 返回下一步动作；目标未达成、证据不足或账本不一致时，不能空口收口。

---

## DSH 插件（单包安装）

`dsh-armament` 0.6.0 在 DSH 插件仓库 `Armament-dsh` 内直接合并了内置 Armament Python 框架，仓库根目录即**同一个仓库、同一个安装包**：根 `package.json` 同时打包 DSH 插件 JS 文件与运行所需的 Python 框架；安装这一个 DSH 插件包即可直接使用。

- **零本机路径配置**：插件默认定位包内的 `body.py` 与 `dashboard/`（基于 `import.meta.url`，不依赖当前工作目录），Python 3.8+ 自动发现（`pythonPath` / `ARMAMENT_PYTHON` 可覆盖）。
- **自动拉起仪表盘**：首次工具调用或打开页签时探测已有仪表盘，健康则复用；否则用内置 Python 自动拉起本地仪表盘（默认 `127.0.0.1:8799`，端口被占用时自动换空闲端口；默认工作区 `~/.dsh/armament/workspace`）。插件停用时只停止自己拉起的子进程，不影响外部已有仪表盘。
- **面板内检查与一键更新**：Armament 控制台标题右侧显示「当前 vX → 最新 vY」，有更新时可点击「一键更新」直接从 GitHub 拉取并安装新版本（自动备份当前版本，完成重启 DSH 生效）；私有仓库通过插件配置 `githubToken` 或本机 Git 凭据读取，不会持久化 Token。详细配置见 [docs/DSH_PLUGIN.md](docs/DSH_PLUGIN.md)。
- **安装方式**：先完全退出 DSH Desktop，在终端执行 `dsh plugin --profile desktop add <npm 包名或本地绝对路径>`（或安装本地 `.tgz`），也可在 DSH 插件页面安装；重启 DSH 后选择「Armament 指挥台」预设即可。

```powershell
# 本地开发目录安装示例（DSH Desktop 需先完全退出）
dsh plugin --profile desktop add D:\path\to\Armament-dsh
# tarball 安装示例
npm pack                              # 产出 dsh-armament-0.6.0.tgz，不含 tests_v*/缓存/运行数据
dsh plugin --profile desktop add D:\path\to\dsh-armament-0.6.0.tgz
```

详细说明见 [docs/DSH_PLUGIN.md](docs/DSH_PLUGIN.md)。

---

## 核心能力

| 能力 | 说明 |
|---|---|
| **Host-first 四角色协作** | Leader 负责定界与编排；Planner 只派单、Worker 只执行、Verifier 独立复核。每个角色独立 agent 与 role token，一次性 nonce，禁止同进程换 token 冒充。 |
| **事件驱动常驻调度** | v8.4 内置本地事件总线 `state/events.jsonl`：`watch-event` 长轮询 + 态势快照，Worker `intent finish` 后毫秒级唤醒 Planner；空闲 Worker 用 `intent claim-next --timeout` 阻塞抢单。 |
| **旁路硬闸与自动记账** | mproxy 旁路为主路径：curl / Python / 浏览器等任意工具经代理访问目标，`capture/guard.py` 在代理层执行 campaign/Policy/限速/intent 配额硬闸（越界返回 `403` + `X-APF-Guard`），成功响应自动写入 `flows.jsonl` 与 `probe-ledger.jsonl`；`probe.py` 仅作历史兼容。 |
| **精确范围与约束** | 唯一硬边界是 `scope.hosts` 的精确 `host:port`；不猜子域、不扩 CIDR、不跟跨 host 302。支持 `kind=http` 的 method+path 联合放行与 `constraint lint` 体检。 |
| **按意图配额预算** | 每个 intent 有独立 `quota_probes`（默认 200、硬下限 100），整个任务没有全局请求数上限；接近突破可 `intent budget --extend`，低收益可 `pause` / 止损。 |
| **可复算证据与收口** | `confirmed` 要求 sink / entry / controllability 三段证据与独立复核；`can-close` 检查 open goals、覆盖缺口、账本对账与 campaign 状态；报告统一脱敏。 |
| **侦察采集与覆盖度** | 支持 mproxy/mitmproxy 代理与 HAR 回退采集，`recon ingest` 入图；覆盖度区分 observed / tested / verified，并支持 `expected-surface.json` 外部期望面。 |
| **全中文可视化控制台** | Dashboard V3 提供项目中心、角色与任务、漏洞成果、覆盖度、时间线与存储四象限；SSE 实时刷新，只监听 `127.0.0.1`，不输出 token/nonce。 |
| **提示词单一信源** | `prompts/*.md` 生成角色卡与 `agents/*.md`，`PROMPT_REV` 哈希校验；`prompt_lint.py` 检查文档同步、命令可用性与角色白名单。 |
| **TTL 无感化** | 默认本地长驻模式（约 30 天，随合法调用自动续期）；需要严格短 TTL 时设置 `APF_ROLE_TTL_MODE=strict`。 |
| **宿主适配器** | 内置 ZCode / WorkBuddy / 豆包工作等宿主配方，`host next --json` 附带 `host_adapter`（怎么建角色、怎么续跑、怎么唤醒），支持 `apf.py host import-probe` 导入能力探测档案。 |

### v8.4.0 更新亮点

- **事件总线 + `watch-event`**：事件类型覆盖派单、完成、预算阈值、角色过期、directive 等；返回前合并 goals / queue / idle_workers / pending_findings / inbox_unread 态势快照。
- **角色卡 v2**：`prompts/{core,planner,worker,verifier}.md` 单一信源；提示词规则由 `prompt_lint` 自动核对；旧卡由 `role status.prompt_stale` 检出。
- **任务书精简且可执行**：`intent dispatch` 要求 `details` ≥20 字、`directions` 1–3 条、`acceptance` ≥8 字，不再强迫凑满 3 条重复方向。
- **反馈闭环**：Worker `brief` 直接给出可复制 `commands` 与 checkpoint 提示；Prompt A/B 基线与本地 Lab 端到端基准可一键复跑。
- **Dashboard 与后端性能修复**：无 `?t=` 时优先服务端 current target；SSE 检测客户端断开；账本/图/覆盖度/技能注册表按文件状态缓存，项目切换明显加速。
- **凭据与日志审计**：事件、审计、checkpoint、host-watch 与控制台快照均不包含 token / nonce / hash / fingerprint。

---

## 推荐宿主 Agent

**推荐使用（一级）：ZCode、WorkBuddy、豆包工作。** 框架的共享项目库让同一个项目可被多个 agent 共同管理；宿主适配器负责把“怎么创建独立角色、怎么唤醒同一子代理”翻译成每个平台的原生操作。

| 宿主 | 推荐级别 | 2026-12-18 能力探测 / 结论 | 适配要点 |
|---|---|---|---|
| **ZCode** | **推荐（一级）** | 4/4 并发、`SendMessage` 同 agentId 续跑、75 秒长命令、finalize 后后台存活 69.3 秒、CronCreate 可用 | 单条消息内并行派 4 个独立子代理；用 `SendMessage` 续跑原 agentId；后台完成自动唤起宿主 |
| **WorkBuddy** | **推荐（一级）** | 4/4 具名团队成员、`SendMessage`/`Agent resume` 同 agent_id 续跑、75 秒长命令、后台存活 73.1 秒、automation 支持 once+rrule | 成员名/标题用角色卡 `agent_slot`；按名 `SendMessage` 或 `Agent(resume=agent_id)` |
| **豆包工作** | **推荐（一级）** | 既有四角色 host-first 编排流程（可按需导入 host_probe 实测档案） | `create_agent(OrganizerAgent)`；配额受限时先建 1 个 organizer 由其内部派生；`scripts/check_roles.py` 必须退出 0 |
| **Trae Code** | 条件支持（非首选） | 并发/续跑/后台均可用，但回合结束后不会自行开启新回合 | 需 Schedule 或外部消息唤醒；不做专门优化 |
| **千问 Go** | 不推荐 | 回合制一次性子任务，常驻 host 循环与角色唤醒不足 | 仅适合单步辅助或回合制外部 driver |

```bash
python apf.py host list            # 列出内置宿主与能力分级
python apf.py host current --json  # 当前解析到的宿主 + spawn/resume/wake 配方
python apf.py host set workbuddy   # 设置默认宿主（APF_HOST 环境变量优先）
python apf.py host import-probe <report.json>   # 导入 apf-agent-probe 能力档案
```

`host next --json` 顶层带 `host_adapter` 摘要；`CREATE_*` / `WAKE_*` / `ROTATE_*` 前先按其中的 `spawn_howto` / `resume_howto` 操作。详细说明见 [docs/HOST_ADAPTERS.md](docs/HOST_ADAPTERS.md)。

---

## 架构

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Armament 架构图" width="100%">
</p>

一条典型的执行链路：

```text
用户 / 宿主 Agent（Leader）
        │  mission bootstrap · host next --json
        ▼
   Planner ──intent dispatch──▶ Worker ──mproxy 旁路（curl/Python/浏览器）──▶ 授权目标
      ▲                         │
      │  watch-event / 事件总线   │ record / finish
      └─────────────────────────┘
                                │ confirmed finding
                                ▼
                            Verifier（独立复核）
                                │
                                ▼
                   can-close / audit / report / Dashboard
```

**稳定契约只有三条**：

1. `host next --json` 返回 `next_action.code`，宿主按 code 执行；
2. 流量默认经 mproxy 旁路自动采集与硬闸（`probe.py` 仅历史兼容，不再是唯一出口）；
3. `can-close` 的 `close=true` 只代表当前打法走完，不等于目标无洞或可直接交付。

---

## 快速开始

### 环境要求

- Python **3.8+**（本项目在 3.13 上完整回归通过）
- 主路径**零第三方依赖**，只需要标准库
- Windows 必须先设置 UTF-8，否则中文输出可能解码失败：

```powershell
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"
```

**三条命令启动**（不需要先 preflight / apf setup / Dashboard）：

```bash
python body.py --target ./eng mission bootstrap --scope 127.0.0.1:8000 --lab --brief
python body.py --target ./eng host next --brief --json
```

`mission bootstrap` 省略 `--file` 时会复用 `./eng/MISSION.md`，没有则按 scope 自动生成最小任务单（默认 2 个 Worker）。有自定义目标/禁测项时先写 MISSION.md 再 bootstrap。

### 可选：共享项目库（跨 agent / 跨机器）

所有 agent 默认共用同一套项目库和同一个仪表盘（代码/数据/仪表盘三层分离）：

```bash
python apf.py setup                  # 幂等：~/.apf/config.json + 共享库（默认 ~/.apf/workspace）
python apf.py status                 # 查看配置、共享库、项目与仪表盘状态
python body.py --project demo --role Leader init --scope 127.0.0.1:8000 --lab
python apf.py dashboard --open       # 全局单实例；同端口同 workspace 自动复用
```

- 配置：`~/.apf/config.json`（`APF_CONFIG` 可覆盖），字段 `workspace` / `app_home` /
  `dashboard_port` / `default_project`；旧 `~/.apf-dashboard.json` 自动兼容采纳。
- 路径来自 `Path.home()`、环境变量与配置，不写死盘符/用户名；换电脑复制 skill 后跑一次
  `apf.py setup` 即可。
- `--project <slug>` 解析到共享库下并自动登记进 `<workspace>/projects.json`；
  `--target <绝对/相对路径>` 保持旧语义。`apf.py where --project <slug>` 可取绝对路径。
- 配置 `app_home` 可把框架代码也固定到共享目录：其它副本的 `body/target/probe/report/apf`
  入口启动时自动透明切到该目录的同名脚本执行（`APF_HOME` / `APF_NO_HOME_REDIRECT=1` 可覆盖）。

```bash
export PYTHONUTF8=1
export PYTHONIOENCODING=utf-8
```

### 1. 获取代码

```bash
git clone https://github.com/dami-rice/Armament-dsh.git
cd Armament-dsh
```

> **作为 Skill 使用**：发布包解压后为 `Armament-dsh/`（包含 `SKILL.md`、`references/`、`scripts/` 等）。把整个目录放进你的技能目录；仓库根目录则是框架源码与 DSH 插件的单包视图，可直接运行下面的命令。技能包内的 `scripts/preflight.py` 与 `scripts/selftest_gate.py` 提供环境自检与门禁快检。

### 2. 建 target 与任务单

```bash
# 1) 建 target 与精确 scope（本地靶场示例；冷启动可省略 --role Leader）
python3 body.py --target ./eng init --scope 127.0.0.1:8000 --lab

# 2) 可选：写 ./eng/MISSION.md 自定义目标/禁测项；不写则下一步自动生成最小任务单
# 3) 校验并启动：生成 Leader/Planner/Worker/Verifier 角色卡与 campaign，默认 2 Worker
python3 body.py --target ./eng mission bootstrap --brief
```

### 3. 进入 host 主循环

```bash
# Leader 每轮只做 host next 指定的一件事
python3 body.py --target ./eng --role Leader host next --json
```

`mission bootstrap` 返回的每张角色卡都带有：

- `must_run`：该角色上岗命令（一次性 nonce，执行 `role hello` 换取 token）；
- `prompt`：原样交给对应独立子代理的角色指令；
- `agent_slot`：与当前版本匹配的角色名（v8.4.0 为 `planner-840` 等）。

角色就绪后：

```bash
# Planner：派单并等待事件
python3 body.py --target ./eng --role Planner --role-token "$PLANNER_TOKEN" \
  intent dispatch --cold-start --summary "只读验证登录接口差异" \
  --details "对比登录接口在正常与异常输入下的响应差异，定位可验证的认证缺陷" \
  --directions "空参数与错误类型参数差异" "未授权访问返回码差异" --acceptance "给出请求响应证据与结论" \
  --test-class auth --why "入口优先" --falsify "无差异" --budget 200

python3 body.py --target ./eng --role Planner --role-token "$PLANNER_TOKEN" \
  watch-event --after 0 --timeout 240

# Worker：领单并执行
python3 body.py --target ./eng --role Worker-1 --role-token "$WORKER1_TOKEN" \
  intent claim-next --agent worker-1-840 --timeout 30

python3 probe.py --target ./eng --role Worker-1 --role-token "$WORKER1_TOKEN" \
  send --url http://127.0.0.1:8000/api/login --intent <intent-id>
```

> 角色派生是硬门禁：Planner / Worker / Verifier 必须各有独立会话与可核验 `agent_id`，不能用同一个上下文轮流换 token。技能包内可用 `python scripts/check_roles.py <target>` 验收。

### 4. 收口与交付

```bash
python3 body.py --target ./eng --role Leader can-close
python3 body.py --target ./eng --role Leader state
python3 body.py --target ./eng --role Leader report --format generic-markdown --out ./report.md
python3 audit.py --target ./eng
```

硬残项未清时 `can-close` 返回退出码 3；按 `hard_reasons` 补测、补证据或由人确认后关闭目标，不要绕过闸门。

---

## 可视化控制台

<p align="center">
  <img src="docs/assets/dashboard.png" alt="Armament Dashboard V3" width="900">
</p>

在 framework 目录（或已克隆的仓库根目录）启动（默认端口 `8799`，只监听本机）：

```bash
python apf.py dashboard --open                     # 自动用共享库根 + 复用同实例
python -m dashboard.server --project demo --open   # 底层入口；缺省取 default_project/最近项目
```

Windows / Linux / macOS 启动器：

```powershell
.\scripts\start_dashboard.ps1 -Port 8799
```

```sh
sh scripts/start_dashboard.sh --open
```

启动器统一读取 `~/.apf/config.json`（旧 `~/.apf-dashboard.json` 自动兼容），`--workspace` 固定为共享
项目库根；同端口已有同 workspace 实例就复用，不同 workspace 会报 `DASHBOARD_WORKSPACE_CONFLICT`
而不是混用两个项目库。

控制台提供：

- **项目中心**：多 target 卡片切换、LAB 标记、中文状态、漏洞摘要、预算进度；
- **角色与任务**：Planner / Worker / Verifier 在线状态、当前意图、队列水位与配额进度；
- **漏洞成果**：筛选、搜索、证据抽屉与三段证据完整性；
- **覆盖度**：observed / tested / verified 三层、盲区与按类缺口；
- **时间线与存储**：最近动作、事件流与存储占用；
- **管理动作**：项目名称可原地改名（回车确认，写 `display_name` 别名）；项目目录支持回收站软删除 /
  恢复，回收站内可彻底删除或清空（写审计）；Leader 可追加预算、增加 Worker、编辑任务、重签角色。

Dashboard 仅用于**观测与有限的调度管理**；真正的推进仍必须走 `body.py ... host next --json`。

---

## 目录结构

```text
Armament-dsh/
├── package.json              # DSH 单包定义（插件 + 内置框架文件白名单）
├── index.js / service.js     # DSH Host 插件与桥接服务
├── dashboard_host.js         # 托管本地仪表盘（Python 发现与进程生命周期）
├── client.js / tools.js      # DSH 页签与 Router / Worker 工具
├── autodispatch.js / cordis.patch.yml / icon.svg / locale/
├── SKILL.md                  # 技能入口与角色编排铁律
├── README.md                 # 项目介绍（本文件）
├── 使用说明.md               # 完整操作手册
├── START_HERE.md             # 快速入口
├── ACCEPTANCE.md / .json     # 当前版本验收与回归记录
├── CHANGELOG.md              # 历史版本变更
├── MISSION_TEMPLATE.md       # 任务单模板
├── body.py                   # 控制面 CLI（init / mission / role / intent / host ...）
├── probe.py                  # 历史兼容发包出口（主路径已迁 mproxy 旁路）
├── recon.py / capture.py     # 侦察图与流量采集（mproxy / HAR）
├── campaign.py / host_watch.py
├── roles_runtime.py / role_cards.py / role_policy.py
├── prompts/                  # 角色提示词单一信源
├── agents/                   # 自动生成的角色文档
├── dashboard/                # Dashboard V3 后端与静态前端（含空工作区启动）
├── docs/                     # 详细设计与专题文档（含 DSH_PLUGIN.md）
├── tests/bridge.test.mjs     # DSH 桥接回归测试（npm test）
└── ...                       # 其余顶层 Python 模块与运行时目录
```

> 纯净仓库按 `package.json` 的 `files` 白名单发布：`tests_v*`、`tests_archive/`、`archive/`、`artifacts/`、`eval/`、`lab/` 等本地测试与历史归档不进入本仓库或 npm 包。

---

## 测试与验收

本纯净仓库携带 DSH 桥接回归测试与当前版本的验收记录；完整历史回归套件与本地评测数据不随仓库分发。

```bash
# DSH 桥接测试（16 项）
npm test

# 框架入口与文档快检
python3 body.py --help
python3 prompt_lint.py
```

> 完整框架验收记录见 [ACCEPTANCE.md](ACCEPTANCE.md) / [ACCEPTANCE.json](ACCEPTANCE.json)；技能包内另有 `scripts/preflight.py`（环境自检）与 `scripts/selftest_gate.py`（门禁快检 + 可选 `--full` 全量 selftest）。

---

## 安全边界与设计红线

- **授权与范围**：只对用户明确授权且写入 `scope.hosts` 的精确 `host:port` 行动；越界直接拒绝。
- **方法与写操作**：GET/HEAD/OPTIONS 与 scope 内写/上传/状态变更/验证动作按 MISSION 授权与 `constraints` 放行，越界拒绝，无额外模糊审批层；方法不设限，遇目标 WAF/拦截可在速率与配额约束内换编码、参数、方法与入口继续验证。
- **框架边界**：范围锁、预算/配额、速率、证据链是硬边界；读/写/上传/删除/PoC/exploit/爆破/并发/横向/影响面扩线在 scope 与 constraints 允许时均可做，WAF/拦截换编码/参数/方法/入口继续，不设只读式自我限制。
- **证据门槛**：`confirmed` 必须有 sink / entry / controllability 三段证据，并由独立 Verifier 复核；可达、401/403/500、静态无泄露不算漏洞。
- **AI 不是批准人**：AI 不能代签人工批准或关闭目标；`close=true` 只表示当前打法走完。
- **本地优先**：Dashboard 只监听 `127.0.0.1`；本地靶场默认使用 `--lab --min-gap 0`，真实目标必须保留限速。

---

## 文档导航

| 文档 | 内容 |
|---|---|
| [使用说明.md](使用说明.md) | 完整操作手册：启动、角色、任务单、主循环、约束、证据、收口、排错与命令速查 |
| [START_HERE.md](START_HERE.md) | 最小上手路径与环境自检 |
| [MISSION_TEMPLATE.md](MISSION_TEMPLATE.md) | `MISSION.md` 标准模板 |
| [CONSTRAINTS.md](CONSTRAINTS.md) | 不可随版本变化的红线全文 |
| [CONTRACTS.md](CONTRACTS.md) | 字段、术语与写入口径 |
| [docs/BODY_API.md](docs/BODY_API.md) | `body.py` 子命令、JSON schema 与退出码 |
| [docs/ARCHITECTURE_V7.md](docs/ARCHITECTURE_V7.md) | 统一探索图与角色边界 |
| [docs/R7-CAPTURE-LOOP.md](docs/R7-CAPTURE-LOOP.md) | 流量采集、覆盖度三层与 host next 契约 |
| [docs/HOST_ADAPTERS.md](docs/HOST_ADAPTERS.md) | 推荐宿主、各平台创建/续跑/唤醒配方与能力探测档案 |
| [docs/ORACLES.md](docs/ORACLES.md) | 测试目录与判定器 |
| [ACCEPTANCE.md](ACCEPTANCE.md) | v8.4.0 验收与全量回归结果 |
| [CHANGELOG.md](CHANGELOG.md) | 版本变更历史 |

---

<p align="center">
  <sub>Armament v8.4.6 · dsh-armament 0.6.0 · 约束层 + 事实层 · 为合法授权的安全测试而设计</sub>
</p>