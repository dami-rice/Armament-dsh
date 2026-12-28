# Portable 模式（armament_exec）

从 **0.8.0** 起，DSH Armament Worker 不再要求机器安装 WSL、Kali、Docker 或全局 Python，而是统一通过 `armament_exec` 在便携 POSIX bash 中执行脚本。

从 **0.9.0** 起，执行层已**移除 mproxy 与流量录制链路**：`armament_exec` 直接发包，按**全局共享代理池**自动注入代理环境变量（默认走默认代理，可显式 `proxy="direct"` 直连），不再需要 CA 证书、租约请求头或网络层硬闸。

> 当前正式支持 Windows 10/11 x64；macOS/Linux 的 portable 运行时尚未作为发行物提供。  
> 不要求管理员权限，也不会改系统 PATH、注册表、PAC、系统证书或全局 Python site-packages。

## 1. 工作链路

```text
Planner / Router
      │  armament_worker_run(id, target, skills)
      ▼
DSH Worker 子代理
      │  armament_exec(本地自检) → armament_preflight(ok=true)
      │  armament_attach(intent_id, assignment_id)
      ▼
armament_exec（Node，service.js::dshExec）
      │  · 校验当前托管 Worker 派单与目标目录（防跨目标/旧派单）
      │  · 解析全局代理池：默认出口、显式 proxy=<id/名称> 或 proxy="direct"
      │  · 注入 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY（直连时 NO_PROXY=* 并清空代理变量）
      │  · 在私有临时目录写入 run.sh，并用便携 bash 执行；日志/输出中的代理凭据脱敏
      ▼
便携 bash（Git for Windows / MSYS2）
  ├─ curl / wget / 常见命令行工具 → 按进程代理环境变量出站
  ├─ python / python3 → 同样读取代理环境变量
  └─ 其他 POSIX 命令（sed/awk/grep/jq/…）
      ▼
全局代理出口（或显式直连）
      ▼
目标服务（需在授权 scope 内）
```

## 2. 安装便携运行时

安装脚本位置：`scripts/install-portable-runtime.ps1`（在插件仓库根目录执行）。

```powershell
# 最简：自动探测本机 Git for Windows 与可用 Python
pwsh -NoProfile -File .\scripts\install-portable-runtime.ps1

# 指定现成 Python venv 和链接模式（默认 junction，不复制大文件）
pwsh -NoProfile -File .\scripts\install-portable-runtime.ps1 `
  -PythonRoot "D:\venvs\base"

# 强制重建 / 复制而不是链接
pwsh -NoProfile -File .\scripts\install-portable-runtime.ps1 -Force
pwsh -NoProfile -File .\scripts\install-portable-runtime.ps1 -Mode copy
```

默认安装目录：`%USERPROFILE%\.dsh\armament\runtime\win32-x64`。

运行时要求：

1. **Git for Windows**：需存在 `bin\bash.exe`（或 `usr\bin\bash.exe`）和 `mingw64\bin\curl.exe`；优先 `-GitRoot` / `ARMAMENT_GIT_ROOT`，其次常见 Git 安装路径。
2. **Python**：便携 bash 内可用的 `python` / `python3`（安装脚本会探测/创建 venv；`armament_exec` 自身不依赖 mitmproxy）。
3. **校验**：实际运行便携 bash、curl 与 Python 检查，通过后写入 `runtime.json` 清单。

目录布局：

```text
%USERPROFILE%\.dsh\armament\runtime\win32-x64\
├── git\          → Git for Windows（junction 或副本）
│   ├── bin\bash.exe
│   ├── usr\bin\curl.exe / sed.exe / awk.exe / ...
│   └── mingw64\bin\curl.exe
├── python\       → Python / venv（junction 或副本）
│   └── Scripts\python.exe
└── runtime.json  # 安装清单与版本自检结果
```

运行时发现顺序（`portable_runtime.js::runtimeRoots`）：

1. 环境变量 `ARMAMENT_PORTABLE_RUNTIME` / `ARMAMENT_RUNTIME_DIR`
2. `<插件包>/runtime/<platform>-<arch>/`
3. `<dataDir>/runtime/<platform>-<arch>/`（默认 `~/.dsh/armament/runtime/win32-x64`）
4. Windows 兜底：标准 Git for Windows / PATH 中的 Git 根目录，或 `ARMAMENT_PORTABLE_BASH` 显式指定

## 3. Worker 怎么用

Worker preset 已移除原生 `tool-pwsh` / `tool-bash`，**所有 shell 命令统一走 `armament_exec`**，工作目录默认为本次派单的目标目录。

### 3.1 启动自检（attach 之前）

```bash
# 经 armament_exec 执行本地临时文件读写自检
P=$(mktemp "${TMPDIR:-/tmp}/apf-pf.XXXXXX") && printf ok > "$P" && cat "$P" && rm -f "$P"
```

成功调用 `armament_preflight(ok=true)`；失败传 `ok=false, detail="报错摘要"` 并结束，不要 attach。

便携 bash 启动时带 `__selfcheck` 标记做运行环境检查；默认不装系统钩子、不修改系统代理/PAC，仅按进程内 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` 环境变量出口。

### 3.2 绑定派单

调用 `armament_attach(intent_id=..., assignment_id=...)` 绑定 Planner 派单（禁止自行 `armament_claim`/抢单）。托管 Worker 可省略工具 `target` 参数，自动使用派单目标；显式传入不同目标会返回 `403 TARGET_SCOPE_MISMATCH`。

### 3.3 常用脚本示例

```bash
# 1) 普通 curl：执行器已按代理池注入环境变量，无需手写 proxy 参数
curl -sS http://target.example/api/login

# 2) 带 Cookie 的二次请求
curl -sS -c /tmp/c.txt -b /tmp/c.txt http://target.example/me

# 3) Python 脚本
python3 - <<'PY'
import requests
r = requests.get('http://target.example/', timeout=10)
print(r.status_code, len(r.text))
PY

# 4) 把证据写入目标目录（最终用 armament_record 登记）
mkdir -p evidence/resp && curl -sS -D evidence/resp/headers.txt -o evidence/resp/body.txt http://target.example/
```

参数说明（`armament_exec`）：

- `script`：要执行的 POSIX bash 脚本（必填）。
- `cwd`：可选，脚本工作目录；默认目标目录。
- `timeout_ms`：可选，执行超时，默认 120000 ms。
- `target`：可选；托管 Worker 省略即可，显式传入必须与派单目标一致。
- `proxy`：可选；省略走全局代理池默认出口；传代理 id/名称临时换出口；传 `"direct"`（或中文“直连”）本次直连；显式指定不存在的代理报 `PROXY_INVALID`。

出口选择与提示：

- 全局代理池保存在 `<dataDir>/proxy-pool.json`，所有项目/会话共享；面板可添加/编辑/删除/测试并设默认（含「直连」）。
- 代理池为空或默认代理失效时执行器回退直连，并在输出的 `proxy.warning` / `note` 中提示。
- 不要在脚本里硬编码 `HTTP_PROXY` / `--proxy` 覆盖执行器注入；需要换出口时用 `proxy` 参数。

### 3.4 输出与日志

- 返回命令 `stdout` / `stderr` / 退出码、目标、绑定的 `intent_id`、是否已 attach 以及本次 `proxy` 解析信息。
- 代理 URL 中的 `user:pass@` 凭据会在输出与日志中自动脱敏。
- 目标 HTTP 4xx/5xx 是测试观察结果，不是插件错误码。

### 3.5 常见错误码（直接发包模式）

| code | 含义与处理 |
| --- | --- |
| `WORKER_NOT_FOUND` | 当前会话没有运行中的托管 Worker 派单；确认先由 Planner 派发。 |
| `ASSIGNMENT_STALE` | 当前派单已关闭/隔离/重派，旧派单不能再执行；停止请求并等 Planner 重新派单。 |
| `TARGET_NOT_FOUND` | 派单记录的目标目录不存在；报告 Planner 核对目标。 |
| `TARGET_SCOPE_MISMATCH` | 显式 target 与派单目标不一致；省略 target 或改为一致。 |
| `PROXY_INVALID` | 显式 `proxy` 不存在/已禁用/地址非法；省略 `proxy` 用默认出口或改用 `direct`。 |
| `PORTABLE_RUNTIME_INCOMPLETE` | 便携运行时缺少 bash/python；运行 `scripts/install-portable-runtime.ps1` 或报告 Planner。 |
| `INVALID_PARAMS` | 参数缺失或不合法（如 `script` 为空）。 |
| `CONTINUE_NOT_FOUND` | `armament_ask_continue` 请求已处理/过期。 |
| `CONTROL_DISABLED` | `allowControl=false`，只读执行并报告 Planner。 |

## 4. 继续确认与收尾

- 认真尝试主要方向、连续无进展、判断可能无法突破（但不过度保守）时，调用 `armament_ask_continue(reason, progress)`：面板弹窗让用户选择「继续 / 换方向 / 停止」，超时默认停止。
- 收到 `stop` 后停止发新请求，整理证据并 `armament_finish`；`redirect` 后换方向；`continue` 后换思路继续。
- 收尾调用 `armament_finish` 结构化写明结论与证据。

## 5. 安全边界

1. **授权范围不因直连放宽**：`proxy="direct"` 只是出口选择，不代表可以超出 `scope.hosts` 或未经授权执行写/上传/删除/状态变更。写操作与扩权仍需先获用户确认。
2. **跨目标隔离**：托管 Worker 绑定派单目标；`armament_exec` 拒绝执行到其他目标。
3. **不保存明文凭据**：代理凭据只在代理池配置与执行进程环境中使用，输出/日志自动脱敏；AI 评级等模型凭据使用 DSH 自身配置，不由插件另存 API Key。
4. **控制面本机回环**：插件桥接路由要求已认证 Peer，控制动作写审计；评分手册与 AI 评级结果仅作参考，不自动覆盖正式漏洞等级。

## 6. 排障

```powershell
# 1) 查看运行时是否完整
pwsh -NoProfile -File .\scripts\install-portable-runtime.ps1

# 2) 单独验证便携 bash 与 Python
& "$env:USERPROFILE\.dsh\armament\runtime\win32-x64\git\bin\bash.exe" -lc "command -v curl; python3 --version"

# 3) 查看代理池配置
Get-Content "$env:USERPROFILE\.dsh\armament\proxy-pool.json"
```

- **`PORTABLE_RUNTIME_INCOMPLETE`**：按提示重跑安装脚本，或用 `-GitRoot` / `-PythonRoot` 指定路径。
- **`PROXY_INVALID`**：在面板「代理池」核对 id/名称、启用状态与 URL 格式。
- **代理测试显示连接失败**：代理池测试是 TCP 连通性探测（约 2.5 秒超时）；先确认本机可访问该代理地址/端口。
- **执行器回退直连并提示**：代理池为空或默认代理失效；在面板选择可用默认代理，或显式传 `proxy`。