# Worker 提示词与工具契约（PROMPT MAP）

本文件说明 DSH 版 Armament 的提示词分层与唯一维护位置，避免把规则改到不再生效的旧角色卡里。

## 分层与唯一事实源（0.8.1 起）

**执行规则与角色正文唯一编辑源为 `prompts/source/` 目录**（`common_exec.md`、`worker_role.md`、`planner_role.md`、`verifier_role.md`、`errors_playbook.md`）。修改后运行 `python scripts/build_prompts.py` 生成并运行 `--check` 校验；不要在生成文件或标记块内手改。

| 内容 | 唯一维护位置 / 生成方式 | 消费者 | 说明 |
|---|---|---|---|
| 公共执行规则 + 错误处置表 | `prompts/source/common_exec.md` + `prompts/source/errors_playbook.md` | `prompts/core.md`、`worker_prompt.js` / `tools.js` / `cordis.patch.yml` / 参考文档 `AUTO-GEN:EXEC_RULES` 标记块 | 由 `scripts/build_prompts.py` 统一写入标记块并嵌入整文件 SHA256，篡改即检出 |
| Worker / Planner / Verifier 角色正文 | `prompts/source/{worker_role,planner_role,verifier_role}.md` | `prompts/{worker,planner,verifier}.md`、`agents/{Worker,Planner,Verifier}.md` | 由 `scripts/build_prompts.py` 与 `role_cards.py` 同源生成；外部 frontmatter 原样保留并绑定哈希 |
| 本次任务的动态上下文 | `worker_prompt.js` → `buildWorkerTaskPrompt()` | `tools.js` 的 `armament_worker_run` 启动 prompt | 目标、目标目录、代理路径、intent/assignment、权限预检、必读技能、Router 任务说明（动态部分） |
| Worker 启动/自检/attach/回写/收尾工具定义 | `tools.js`（`role === 'worker'` 区块） | DSH Worker 工具列表 | 静态执行规则由 `AUTO-GEN:EXEC_RULES` 标记块注入，与 `prompts/source/` 一致 |
| 同步到外部 skill 目录 | `scripts/sync_armament_skill.ps1` | `.zcode` / `.user_skills` / `.dsh` 等外部 armament skill 目录 | 默认只预览；加 `-Apply` 先备份再镜像受管范围，不覆盖 `framework/` 等非受管目录 |

## 托管 Worker 的目标作用域

- Worker 会话（子 Session）**不绑定** Router 的 `session-bindings`；它的目标由本次派单记录 `run.target / run.targetPath` 决定。
- 所有 Worker 工具调用都经过 `service.js::resolveCallerTarget()`：
  - 省略 `target`：自动使用 `run.targetPath`；
  - 显式 `target` 解析到同一路径：允许（名称、base name、路径均可）；
  - 显式 `target` 解析到其他目标：拒绝并返回 `TARGET_SCOPE_MISMATCH`；
  - Router / 非托管调用：保持原会话绑定逻辑不变。
- 涉及方法：`snapshot`、`intentBrief`、`dshAttach`、`dshHeartbeat`、`dshRecord`、`dshFinish`。

## 技能合同

- 技能内容不会自动注入；Worker 必须通过 `skill` 工具按需加载。
- Router 调用 `armament_worker_run` 时可通过 `skills` 参数（逗号或换行分隔）列出必读技能，例如：

  ```json
  { "skills": "payloader-web-attack-manual,pengstrike" }
  ```

- `buildWorkerTaskPrompt()` 会渲染为「必读技能（开始测试前必须逐个调用 skill 工具加载）」；Worker persona 同步要求先加载再测试。

## 执行契约（0.8.0+）

- Worker 不直接使用宿主 `pwsh`/`bash`；所有 shell 命令通过 `armament_exec` 执行。
- `armament_exec` 运行在 portable POSIX bash 中，自动注入当前项目 mproxy 代理、CA 与三个租约请求头；
  Worker 提示词与工具说明必须保持一致：不要求手动 `source proxy-env`，禁止 `curl -q`、`--noproxy`、
  `-NoProxy`、`NO_PROXY=*` 或清空代理变量。
- 细节见 `docs/PORTABLE.md`。

## 平台支持

- **Windows 10/11 x64 为当前正式支持平台**：控制面运行在宿主；Worker 通过 `armament_exec` 使用 Git for Windows/MSYS2 便携 bash。
- macOS/Linux 的 portable 运行时尚未作为发行物提供；控制面与 Worker 仍可通过显式 `ARMAMENT_PORTABLE_RUNTIME` 指向本机 POSIX runtime 做开发验证。
- 修改平台相关逻辑时保持 `portable_runtime.js` 的 `platform`/`arch` 参数纯函数可测试。

## 修改提示词时的检查清单

1. 稳定规则改 `cordis.patch.yml` 的 persona；动态任务信息改 `worker_prompt.js`。
2. 不要在 `prompts/` 或 `agents/` 里改 DSH 规则；它们只服务旧 CLI/host 模式。
3. 如果新增 Worker 工具，确认是否属于 `role === 'worker'` 区块，并让 `tools.js` 传入 `workerAgentKey(exec)`。
4. 运行：

   ```powershell
   node --test tests/*.test.mjs
   python -m unittest discover -s tests -p "test_*.py"
   ```

5. 更新 `CHANGELOG.md` 与版本号（`package.json` / `service.js` / `docs/DSH_PLUGIN.md`）。