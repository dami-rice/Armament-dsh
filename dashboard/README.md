# APF Dashboard V3（共享项目中心 · 打开即全权限）

外挂式本地 Web 仪表盘：读取 target 目录中的落盘文件，调用框架自身的 `can_close` /
`roles.status` / `host next(tick=False)` / `coverage` / `edusrc.enrich_findings` /
`forking.budget_total` 业务函数，不重算结论、不改 target 数据。V3 在 V2 基础上新增：

- **多项目发现增强**：`--workspace` + `<workspace>/projects.json` 清单 + 多 root 扫描；项目项带
  `size_bytes` / `last_active` / `in_trash` 等字段；当前项目优先，其余按最近活跃排序。
- **项目区 UI**：顶部「项目中心 ▾」卡片弹窗显示名称/LAB/当前标记/主机/中文状态/最近活跃/
  漏洞摘要/意图预算（已用/已分配），单击卡片切换项目，卡片内可移到回收站；顶部常显「回收站」「刷新」。
- **软删除到回收站**：打开即全权限（没有 `--allow-manage` 之类开关），一次轻确认（显示名称、路径、
  占用大小）后把整个项目目录 `shutil.move` 到回收站，可恢复、写审计日志。
- **回收站彻底删除/清空**：回收站面板支持对单条项目「彻底删除」或「清空回收站」，物理删除只允许
  回收站内一层项目目录（并保留 `audit.jsonl`）；活动项目与 workspace 外路径始终拒绝。
- **回收站与恢复**：回收站面板列出被移走的项目，一键恢复到原路径；原路径已存在时返回 409
  `TARGET_EXISTS` 且绝不覆盖；恢复后原项目内不残留 `.trash-meta.json`。
- **项目名称自定义**：点击顶部项目下拉中的项目名称即可原地编辑，回车确认；只写入 `target.json`
  的 `display_name` 显示别名，不改目录名和逻辑 `name`，列表/顶部标题/回收站统一显示别名。

## 启动（先看多项目三前提）

> **统一共享项目库（跨 agent / 跨机器）**：
> 所有 agent 默认共用 `~/.apf/config.json` 指定的同一个项目库（默认 `~/.apf/workspace`，
> `APF_WORKSPACE` 可覆盖；旧 `~/.apf-dashboard.json` 的 `workspaces` 会自动兼容采纳）。
> 代码、数据、仪表盘三层分离；路径全部来自 `Path.home()`/环境变量/配置，不写死盘符或用户名。
> 换电脑复制 skill 后直接运行 `python apf.py setup` 即可创建默认配置，旧数据可继续用 legacy 配置
> 或 `apf.py register <目录>` 登记。配置 `app_home` 指向共享框架目录后，其它副本的
> `body/target/probe/report/apf` 入口会自动透明切到共享代码执行（`APF_HOME` 或
> `APF_NO_HOME_REDIRECT=1` 可关闭），实现代码与数据双共享。
>
> **首选启动方式（全局单实例）**：
>
> ```bash
> python apf.py dashboard --open                 # 自动选 default_project / 最近活跃项目
> python apf.py dashboard --project <slug> --open
> python apf.py dashboard --project <slug> --background   # 后台启动并写 ~/.apf/run/dashboard.json
> ```
>
> `apf.py dashboard` 自动带 `--workspace <共享库根>`；若目标端口已有 `apf-dashboard` 且 workspace
> 一致则复用并打开页面；若端口被另一个 workspace 占用则返回 `DASHBOARD_WORKSPACE_CONFLICT`
> （退出码 3），不会混用两个项目库。Windows 快捷方式使用 `scripts/start_dashboard.ps1`，
> Linux/macOS 可用 `scripts/start_dashboard.sh`。
>
> **看不到其它项目时，先检查这三条**：
> 1. 所有项目放在**同一个共享项目库根**下（默认 `~/.apf/workspace`，只扫描该根自身 + 一层子目录）；
> 2. **每个项目目录都含 `target.json`**（用 `target.py init --project <slug>` / `body.py --project <slug> init`
>    创建会自动登记到 `<workspace>/projects.json`）；
> 3. 启动时带上 **`--workspace <共享项目库根>`**（`apf.py dashboard` 与启动器已自动传入）。
>
> 项目散落在不同目录时，可在 `<workspace>/projects.json` 登记额外项目根目录（见下），
> 或用 `python apf.py register <目录>` 原子写入。

直接启动底层服务（跨平台）：

```powershell
python -m dashboard.server --project <slug> [--workspace <共享库根>] [--trash-dir <回收站目录>] [--port 8799] [--open]
```

也可以传 `--target <target目录>`；两者都不传时按 `default_project` / 共享库最近活跃项目选择。
不传 `--workspace` 且 target 位于共享库内时会自动使用共享库根，否则退回 target 父目录保持旧行为。
打开 <http://127.0.0.1:8799/>，`Ctrl+C` 停止。

可选参数：
- `--target`：target 目录或共享库项目 slug（缺省取配置 `default_project` / 最近活跃项目）。
- `--project`：共享项目库项目 slug（解析到共享库下；优先于 `default_project`）。
- `--workspace`：可选，共享项目库根目录；扫描该目录自身及直接子目录中含 `target.json` 的项目，并读取
  该目录下的 `projects.json`。带 `--workspace` 时页面显示其它项目下拉；不带时仍可单项目观测与
  项目管理（管理白名单为默认 target；回收站默认在 target 父目录的 `_trash/`）。
- `--trash-dir`：可选，回收站目录；**必须在 workspace 内且不能等于 workspace**（不带时
  workspace 为 `--workspace`，未传则退回共享库根或 target 父目录；默认 `<workspace>/_trash/`）。越界会在启动时
  直接报错退出（`SystemExit`），不会创建目录。
- `--port`：本地端口，默认取配置 `dashboard_port`（未配置为 `8799`，只绑定 `127.0.0.1`）。
- `--open`：启动后自动打开系统默认浏览器。

### `projects.json`（共享项目登记清单）

放在共享项目库根目录（`<workspace>/projects.json`），由 `apf.py setup/register` 与项目初始化命令
在跨进程文件锁下原子更新，用于登记项目路径与名称索引：

```json
{
  "schema": "apf-projects/v1",
  "roots": ["D:\\work\\proj-school", "E:\\lab\\proj-bank"],
  "projects": [
    {"name": "proj-school", "path": "D:\\work\\proj-school"}
  ]
}
```

`roots` 中相对路径按 workspace 解析；每个 root 同样只扫描 root 自身 + 一层子目录，且目录含
`target.json` 才算项目。文件不存在、JSON 损坏或 `roots` 不是列表时会被容错忽略，不影响 workspace 扫描。
多 agent 共享同一项目时，写入协调仍走 `body.py role`/role token 与 intent claim；删除/恢复只由唯一
仪表盘服务执行。

## 页面内容（2026-12-16 全中文 + 2×2 四象限）

1. 顶部「项目中心 ▾」：卡片弹窗展示项目名称/LAB/当前标记、主机首行、中文状态、最近活跃、
   漏洞摘要（确认 N · 可报 N）、按意图配额汇总的预算进度（已用 / 已分配；无全局限额不再显示旧 max 80 口径）；
   单击切换项目、卡片内「移到回收站」；顶部保留「回收站」与「刷新」；支持 `role="dialog"` / Esc / 焦点可达。
2. 收口状态条（合并原 summary/verdict/next）：左侧中文裁决（可收口/需继续推进），中间硬阻塞 N /
   软提示 N / 未达成目标 N，右侧下一步中文动作名 + 原 code；「展开详情」默认收起，内含收口说明、
   下一步原因/post_check/可折叠可复制命令、阻塞列表（按 kind + 原因模板聚合并显示 ×N，硬阻塞组默认展开、
   软提示组默认折叠）。
3. 四象限 2×2：
   - **角色与任务**：角色 tab（Planner / Worker / Verifier 状态、租约、当前意图、最近动作）与
     任务 tab（意图状态统计、每条意图中文摘要、状态、配额已用/配额/剩余进度条、暂停原因）。
   - **漏洞成果**：状态统计、评级分布、状态/评级筛选、关键词搜索；点击漏洞卡片打开右侧证据抽屉
     （三段证据存在性与脱敏摘要、缺失段、判定原因、白名单证据路径）。
   - **覆盖度**：端点已发现/已测试/参数已测试/已复核漏洞、端点与参数进度条、已观察/已测试/已复核三层、
     按测试类覆盖与缺口、盲区、覆盖缺口，底部一行效率指标（探针总数/每确认漏洞探针数/排除占比/速度/平均意图耗时）。
   - **时间线与存储**：时间线 tab（全部来源/探索图/探针/动作/轨迹/调度过滤）与存储 tab
     （各目录大小与文件数；隐藏 0 字节分类；`inventory/proxy-logs` 标“可清理项”，仅提示不删文件）。
4. 全中文映射：状态 RUNNING/STALE/WAITING_WORKER/DONE/STOPPED、漏洞状态与结论、评级、动态计数标签等；
   英文原值只作为小字 code 或数据值保留。所有动态文本通过 `textContent` 写入，不拼 HTML。

## 项目区与回收站（V3 新增）

### 打开即全权限

V3 **没有只读模式，也没有 `--allow-manage` / `--manage` 开关**：正常启动即启用项目管理，
`/api/health` 返回 `{"ok":true,"service":"apf-dashboard","version":"0.3.0","readonly":false,"manage":true,"workspace":"<共享库根>","target":"<当前项目>","pid":1234}`，
页面“刷新列表 / 移到回收站 / 回收站”按钮始终可见，`POST` 管理接口直接可用。

全权限不等于可乱来，以下硬底线始终生效：
- **先软删除，再按需彻底清理**：项目区删除 = `shutil.move(项目目录, 回收站目录)`；只有回收站内的
  单条项目支持「彻底删除」，以及「清空回收站」，物理删除使用 `shutil.rmtree`（Windows 去只读重试），
  清空时保留 `audit.jsonl`。活动项目、workspace 自身/外部路径永远不能直接彻底删除。
- **路径白名单**：`POST` 只允许默认 target 或 `list_targets()` 扫描出的项目目录（workspace 自身/一层
  子目录 + `projects.json` roots）；`C:\Windows`、workspace 外路径、非项目目录、workspace 自身、
  回收站目录内路径一律 `403`。彻底删除/清空只接受回收站目录内一层项目目录。
- **防误伤**：目标必须含 `target.json`；回收站内项目不再处理；回收站目录必须是 workspace 的子目录
  且不能等于 workspace；重名回收目录自动追加时间戳与 `_2` 后缀，不覆盖；恢复/删除均拒绝符号链接。
- **恢复不覆盖**：原路径已存在时返回 `409 TARGET_EXISTS`（“原位置已存在同名项目”）。
- **项目名别名**：改名只写 `target.json` 的 `display_name`（上限 80 字符、拒绝控制字符）；不改目录名、
  不改逻辑 `name`，回填原名时清除 `display_name`。
- **写审计**：删除 / 恢复 / 彻底删除 / 清空 / 改名向 `<回收站>/audit.jsonl` **追加**一行 JSON，字段
  含 `{ts, op, name, from/to 或 path, bytes, by: "dashboard-user"}`，不记录凭据。
- **POST 保护**：`Content-Length` ≤ 8KB（超限 413、缺少 411）、合法 JSON 对象（错误 400）。
- 只监听 `127.0.0.1`；响应头延续 `nosniff` / CSP / `no-store`；管理动作只移动/删除回收站项目、
  写项目名称别名与回收站元数据/审计日志，不修改 target 内部证据文件。

### 回收站位置与恢复

- 默认回收站：`<workspace>/_trash/`（未传 `--workspace` 时为 target 父目录下的 `_trash/`）；
  可用 `--trash-dir` 指定，但必须在 workspace 内。
- 删除时项目目录被整体移动到 `<回收站>/<安全name>_<YYYYmmdd-HHMMSS>/`，并在其中写入
  `.trash-meta.json`（`origin` / `trashed_at` / `name` / `bytes`）记录原路径与时间；
  回收站列表展示原路径、回收站路径、删除时间与占用大小。
- 恢复时把项目目录移回 `origin`，并先把 `.trash-meta.json` 移到回收站旁的
  `<回收站>/<回收项名>.trash-meta.json` 旁路文件，**不会把元数据文件留在恢复后的项目里**；
  移动失败会回滚元数据。恢复目标 `origin` 必须是绝对路径、位于允许的项目根目录内且不在回收站内。
- **删错了**：打开顶部“回收站”面板，点对应项目的“恢复”即可回到原位置；若原位置已有同名项目，
  会提示“原位置已存在同名项目”，请先处理占位目录再重试（V3 不覆盖）。
- **彻底清理**：回收站面板每条项目有「彻底删除」，底部有「清空回收站」，都会先弹确认框说明
  “不可恢复”；确认后物理删除回收站内项目目录（旁路 `.trash-meta.json` 一并清理），仅保留审计日志
  `audit.jsonl`。删除失败会返回错误且不影响其他项目。
- 删除当前正在查看的项目后，前端自动切到列表里第一个可用项目并重建 SSE，不白屏；若没有可用
  项目则进入空态提示，不报错。

## 实时推送（SSE）与列表刷新

- 页面打开后建立 `GET /api/stream?t=<path>` 的 `EventSource` 连接，后端每 ~2s 只读构建一次
  快照，仅在数据指纹变化时推送 `data: <apf-dashboard/v1 JSON>`；无变化时每 15s 发
  `: heartbeat` 注释保活。
- SSE 连接失败/断开时，`EventSource` 自动重连，页面保留上一帧数据并在顶部显示连接中断提示条；
  也可点击「刷新」手动拉取一次 `/api/snapshot` 与 `/api/targets`。
- 切换 / 删除 / 恢复项目后会重新拉取 `/api/targets` 并重建新 target 的 SSE（先关闭旧连接），
  刷新存储面板；项目中心每次打开都会刷新列表。
- `GET /api/stream` 与其它接口共用同一 target 白名单校验，非法 `t` 返回 403 JSON。

## 接口与安全边界

- `GET /`、`GET /static/*`：静态页面。
- `GET /api/targets`：返回
  `{ok, targets, workspace, has_workspace, trash_dir, project_roots}`；每个项目含
  `name / path / lab / status / current / size_bytes / last_active / in_trash`。排序为
  `current` 优先，其余按 `last_active` 降序（最近活跃可标“最近”）。只统计白名单内且不在回收站的项目。
- `GET /api/snapshot?t=<path>`：`apf-dashboard/v1` 快照（V1 字段只增不减）。
- `GET /api/stream?t=<path>`：SSE 实时快照流（`text/event-stream`，`Cache-Control: no-cache`）。
- `GET /api/storage?t=<path>`：`apf-dashboard-storage/v1` 存储统计（只读）。
- `GET /api/trash`：返回 `{ok, trash_dir, workspace, has_workspace, items, targets, count}`；
  `items`（同 `targets`）为回收站一层项目，含 `in_trash:true`、`origin`、`trashed_at`、`bytes` 等字段。
- `POST /api/project/trash`：body `{"path":"<项目绝对路径>"}`；成功返回
  `{ok:true, from, to, name, bytes, trashed_at}`；白名单外/非项目/越界 403，请求体错误 400/411/413。
- `POST /api/project/restore`：body `{"path":"<回收站项目绝对路径>"}`；成功返回
  `{ok:true, from, to, name, bytes}`；不在回收站/越界 403，原路径已存在 409 `TARGET_EXISTS`。
- `POST /api/project/purge`：body `{"path":"<回收站项目绝对路径>"}`；成功返回
  `{ok:true, path, name, bytes, purged_at}`；只允许回收站一层项目，越界/活动项目 403。
- `POST /api/trash/empty`：body `{}`；清空回收站内项目目录与旁路元数据，返回
  `{ok:true, removed, bytes, failed, items, emptied_at}`，保留 `audit.jsonl`。
- `POST /api/project/rename`：body `{"path":"<项目绝对路径>","name":"<显示名称>"}`；成功返回
  `{ok:true, path, name, base_name, display_name, renamed_at}`；空名/超 80 字/控制字符 400，
  白名单外 403；只写 `target.json` 的 `display_name`。
- `GET /api/health`：健康检查，返回 `{ok, service:"apf-dashboard", version, readonly:false, manage:true,
  workspace, target, pid}`，供 `apf.py dashboard` 与其它 agent 核对是否同一共享项目库实例。

`?t=` 只允许默认 target 或白名单内的 target；静态资源做了路径穿越校验；CSP 禁止外部脚本与内联
脚本；DAL 不输出 token 明文/token_hash/cookie/`evidence/raw`；`roles.json` 仅显示 12 位 token
指纹；findings 的 `evidence_paths` 仅输出 target 内白名单相对路径（`evidence/`、`recon/`、
`inventory/` 前缀，排除 `evidence/raw`、绝对路径、越界与 URL），三段摘要脱敏
token/password/cookie/authorization/bearer 等字段；SQLite 以只读方式打开（存在 WAL 时用
`mode=ro`，否则 `mode=ro&immutable=1`）。观测路径不写 target 文件；只有项目改名会写
`target.json` 的 `display_name`，移动/恢复/彻底删除/清空管理动作会操作项目目录并写回收站元数据
与审计日志。

## 文件

- `dashboard/__init__.py`（版本 0.3.0）
- `dashboard/dal.py`：`build_snapshot()` / `collect_storage()` / `list_targets()` / `list_trash()`，
  只读聚合与项目/回收站枚举。
- `dashboard/server.py`：标准库 `ThreadingHTTPServer` 本地服务，含 SSE、多 target 白名单、
  `/api/trash`、`POST /api/project/trash`、`POST /api/project/restore`、`POST /api/project/purge`、
  `POST /api/trash/empty`、`POST /api/project/rename` 与审计。
- `dashboard/static/index.html`、`style.css`、`app.js`：零第三方依赖深色前端（项目区、回收站面板、
  删除确认框、证据抽屉与 SSE；新文案全部 `textContent` / DOM 节点，无 `innerHTML`）。
- `dashboard/README.md`：本文件。