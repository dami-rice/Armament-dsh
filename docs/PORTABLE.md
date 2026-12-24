# Portable 模式（armament_exec）

从 **0.8.0** 起，DSH Armament Worker 不再要求机器安装 WSL、Kali、Docker 或全局 Python，
而是统一通过 `armament_exec` 在一个便携 POSIX bash 中执行脚本。控制面（插件、Dashboard、
mproxy 编排）仍运行在宿主系统上。

> 当前正式支持 Windows 10/11 x64；macOS/Linux 的 portable 运行时尚未作为发行物提供。
> 不要求管理员权限，也不会改系统 PATH、注册表、PAC、系统证书或全局 Python site-packages。

## 1. 为什么需要 portable 模式

旧模式有三个痛点：

1. **宿主 shell 不统一**：Windows 只有 PowerShell，POSIX 写法和 Windows 写法混在 Worker 提示词里，
   容易被引号、路径、UTF-8 编码坑到。
2. **手工代理配置易错**：Worker 必须自己 `source proxy-env`、用 `curl -q -K curlrc`、手写三个
   `X-APF-*` 租约头；漏一个就 409，或者贪方便 `--noproxy '*'` 绕过 mproxy。
3. **依赖个人环境**：`python`/`python3` 可能在 PATH 里缺失，或者没有 `mitmproxy`；
   没有 WSL Kali 的同事无法顺畅使用 mproxy 出站。

`armament_exec` 把这三件事收口到一个工具：

```
Planner / Router
      │  armament_worker_run(派单, target, skills)
      ▼
DSH Worker 子代理
      │  armament_preflight → armament_attach → armament_exec(script)
      ▼
armament_exec（Node，service.js::dshExec）
      │  · 解析当前 Worker 派单与目标目录
      │  · 拒绝 --noproxy / 清空代理等绕过写法
      │  · 确保 mproxy 已启动（capture.py ensure --no-system-hooks）
      │  · 生成一次性 HTTP_PROXY / SSL_CERT_FILE / curlrc / sitecustomize
      │  · 在临时目录写入 run.sh 并用便携 bash 执行
      ▼
便携 bash（Git for Windows / MSYS2）
  ├─ curl  → 读取一次性 curlrc：代理 + CA + 三个租约头
  ├─ python requests → sitecustomize 自动合并三个租约头
  └─ 其他 POSIX 命令（sed/awk/grep/jq/…）
      ▼
项目 mproxy（127.0.0.1:<port>）
  · 校验 intent/fencing/campaign/scope/限速/配额
  · 转发前剥离 X-APF-Fencing，不把令牌带给目标
  · 旁路记录 flows.jsonl 与实际请求账本 probe-ledger.jsonl
      ▼
目标服务
```

## 2. 安装便携运行时

安装脚本位置：`scripts/install-portable-runtime.ps1`（在插件仓库根目录执行）。

```powershell
# 最简：自动探测本机 Git for Windows 与已有带 mitmproxy 的 venv
pwsh -NoProfile -File .\scripts\install-portable-runtime.ps1

# 指定现成 venv 和链接模式（不复制几 GB 文件，默认就是 junction）
pwsh -NoProfile -File .\scripts\install-portable-runtime.ps1 `
  -PythonRoot "D:\venvs\base"

# 强制重建
pwsh -NoProfile -File .\scripts\install-portable-runtime.ps1 -Force

# 复制而不是链接（目标盘符不支持 junction 时使用；占用空间较大）
pwsh -NoProfile -File .\scripts\install-portable-runtime.ps1 -Mode copy
```

默认安装目录：`%USERPROFILE%\.dsh\armament\runtime\win32-x64`。

脚本行为：

1. **Git / bash / curl**：优先 `-GitRoot`，其次 `ARMAMENT_GIT_ROOT`、`%USERPROFILE%\.qoder-cn\bin\git`、
   `C:\Program Files\Git`、PATH 里的 `git.exe`。要求存在 `bin\bash.exe`（或 `usr\bin\bash.exe`）
   和 `mingw64\bin\curl.exe`。找不到时直接报错，不会静默降级到 `C:\Windows\System32\bash.exe`
   （那是 WSL 启动器）。
2. **Python / mitmdump**：优先 `-PythonRoot` / `ARMAMENT_PYTHON_ROOT` / `-PythonExe` 所在 venv，
   其次常见 venv 位置。要求 `python.exe` 能 `import yaml, mitmproxy` 且存在 `mitmdump.exe`。
   都没有时才会用系统 `python` 在目标目录新建 venv 并 `pip install PyYAML mitmproxy`（需要联网）。
3. **校验**：实际运行便携 bash、curl、Python import、`mitmdump --version`，全部通过才写入
   `runtime.json` 清单。

安装完成后的目录布局：

```
%USERPROFILE%\.dsh\armament\runtime\win32-x64\
├── git\          → C:\...\Git for Windows（junction 或副本）
│   ├── bin\bash.exe
│   ├── usr\bin\curl.exe / sed.exe / awk.exe / ...
│   └── mingw64\bin\curl.exe
├── python\       → 某个 venv（junction 或副本）
│   └── Scripts\{python.exe, mitmdump.exe}
└── runtime.json  # 安装清单与版本自检结果
```

运行时位置发现顺序（`portable_runtime.js::runtimeRoots`）：

1. 环境变量 `ARMAMENT_PORTABLE_RUNTIME` / `ARMAMENT_RUNTIME_DIR`
2. `<插件包>/runtime/<platform>-<arch>/`（随包分发）
3. `<dataDir>/runtime/<platform>-<arch>/`（默认 `~/.dsh/armament/runtime/win32-x64`）
4. Windows 兜底：标准 Git for Windows / PATH 中的 Git 根目录；以及 `ARMAMENT_PORTABLE_BASH` 显式指定

## 3. Worker 怎么用

Worker preset 已移除原生 `tool-pwsh` / `tool-bash`，**所有 shell 命令统一走 `armament_exec`**。
这样 Worker 不需要记住平台差异，也无法绕过代理直接发目标请求。

### 3.1 启动自检（attach 之前）

```text
调用 armament_exec(script="printf ok > /tmp/arm-preflight.txt && cat /tmp/arm-preflight.txt && rm -f /tmp/arm-preflight.txt")
```

`armament_exec` 在未 attach 时仍会注入 mproxy 代理（防止直连），但不注入三个租约头；
此时发往目标的 HTTP 会被 mproxy 以 `409 FENCING_REQUIRED` 拒绝，只适合本地文件/`command -v` 等自检。

### 3.2 绑定派单

```text
armament_preflight(ok=true)
armament_attach(intent_id="intent-...", assignment_id="asg-...")
```

`armament_attach` 返回本次派单的 `attempt_id` 与 `fencing_token`，插件只把它们保存在进程内存里，
不写入 `dsh-workers.json`。之后所有 `armament_exec` 调用自动注入：

- `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` → `http://127.0.0.1:<目标 mproxy 端口>`
- `NO_PROXY` / `no_proxy` → 空（**不再豁免 localhost / 127.0.0.1**）
- `REQUESTS_CA_BUNDLE` / `SSL_CERT_FILE` / `CURL_CA_BUNDLE` → 本项目 mproxy CA
- `X-APF-Intent` / `X-APF-Attempt` / `X-APF-Fencing`：
  - curl：写入本次命令专用的临时 `.curlrc` / `_curlrc`，通过 `CURL_HOME` 隔离，命令结束即删除；
  - Python `requests`：通过临时 `PYTHONPATH/sitecustomize.py` 给 `Session.request` 自动合并请求头。

### 3.3 常用脚本示例

```bash
# 1) 普通 curl：不需要 source proxy-env、不需要 -q、不需要手写 -H
curl -sS -D /tmp/headers.txt "http://target.example/login" -o /tmp/login.html
cat /tmp/headers.txt

# 2) 带 Cookie 的二次请求
curl -sS -c /tmp/cookies.txt "http://target.example/login" -o /dev/null
curl -sS -b /tmp/cookies.txt "http://target.example/user/profile"

# 3) Python requests
python - <<'PY'
import requests
r = requests.get("http://target.example/api/user?id=1", timeout=10)
print(r.status_code, len(r.text))
print(r.text[:500])
PY

# 4) 把证据写入目标目录
mkdir -p inventory/evidence
curl -sS "http://target.example/api/user?id=1" -o inventory/evidence/user-1.json
```

注意事项：

- **不要**写 `curl -q`（首参数会跳过临时 curlrc，导致丢失租约头/CA 配置）、`curl --noproxy '*'`、
  `-NoProxy`、`unset HTTP_PROXY`、`NO_PROXY=*`、`HTTP_PROXY= curl ...`、`--proxy ""`。
  `service.js::dshExec` 与 `outbound_policy.js::hasProxyBypass` 会直接返回
  `400 PROXY_BYPASS_DENIED`，脚本不会执行。
- 不要用原生 `web_fetch` 访问目标范围 URL：它不经过 mproxy，会被插件出站闸门拒绝。
- 每个 `armament_exec` 是一次独立 bash 进程，变量/工作目录不跨调用保留；需要持久化的文件请写到
  `/tmp` 或目标目录，或在同一次脚本里完成多步操作。
- 默认工作目录是当前目标目录；`cwd` 只允许目标目录内的相对子目录，禁止 `..` 跳出。
- 单次脚本上限 256KB，超时 1–600 秒（默认 120 秒）。超时由便携 bash 内的 GNU `timeout -k 2`
  向命令进程组发 TERM/KILL；Node 侧另有 `timeout + 2.5s` 兜底 `taskkill /T /F`。

### 3.4 输出与日志

`armament_exec` 返回 `exit_code`、`timed_out`、`duration_ms` 与 stdout/stderr 摘要；
完整日志落在目标目录：

```
<target>/inventory/exec-logs/<UTC时间戳>-<6位随机>/
├── stdout.log
├── stderr.log
└── meta.json   # backend/exit_code/timed_out/duration_ms/cwd/script_sha256/timeout_ms 等
```

- 超过 8MB 的 stdout/stderr 会被截断（`stdout_truncated` / `stderr_truncated` 为 true）。
- 返回给模型/写入日志前，会把 `X-APF-Fencing` 等敏感头值替换为 `***`；
  `meta.json` 只记录脚本 sha256，不记录脚本正文和令牌。
- mproxy 转发上游前会剥离 `X-APF-Fencing`，目标服务看不到租约令牌。

### 3.5 409 与常见返回

| 现象 | 含义 | 处理 |
| --- | --- | --- |
| `409 FENCING_REQUIRED` | 未 attach，或请求缺 `X-APF-*` 头；或意图不存在 | 先 `armament_attach`；检查是否脚本里用了 `curl -q` / 清空代理 |
| `409 STALE_LEASE` | `fencing_token` / `attempt_id` 与当前租约不一致（旧派单或已隔离） | 停止重试，向 Planner 报告并等待显式 requeue 重派；不要自行 `armament_claim` |
| `409 LEASE_EXPIRED` | 租约过期 | 等 Planner 续租/重派 |
| `[] PROXY_BYPASS_DENIED` | 脚本里含 `--noproxy` / `-NoProxy` / `NO_PROXY=` / 清空代理变量等 | 删除绕过写法，直接用 `curl`/`python` 默认环境 |
| `[] PORTABLE_RUNTIME_INCOMPLETE` | 便携运行时缺 bash/python/mitmdump | 运行 `scripts/install-portable-runtime.ps1` 后重载插件 |
| `[] MPROXY_UNAVAILABLE` | 当前目标 mproxy 拉起失败 | 看 `capture.py --target <T> doctor`、`inventory/proxy-logs/mitm.log` |
| `[] FENCING_TOKEN_UNAVAILABLE` | 插件重启后内存里的令牌丢了（本地记录仍 attached） | 重新 `armament_attach` 取回凭据，或由 Planner 重派 |
| `[] WORKER_NOT_FOUND` | 当前调用方不是运行中的托管 Worker | 只能由 Router 派发的 Worker 调用 `armament_exec` |

## 4. 安全边界

portable 模式不改变 Armament 的既有硬约束，只把执行入口统一：

1. **出站仍必须走 mproxy**：`armament_exec` 强制覆盖 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`，
   清空 `NO_PROXY`，并提供一次性 CA；`--no-system-hooks` 保证不修改系统 PAC/证书。
2. **租约令牌只在内存与一次性临时文件**：`fencing_token` 存在 `service.js` 的 Worker run 对象内存中，
   `_saveDshWorkers()` 持久化前剔除；进程重启后旧 run 会进入隔离/需要重新 attach。
3. **绕不过 guard**：即使脚本用别的 HTTP 客户端，只要经 mproxy 就会被 guard 做 fencing/campaign/policy/
   限速/配额校验；不经 mproxy 的直接连接在学生/办公网一般也不可达，且插件侧拒绝已知绕过写法。
4. **目标目录约束**：脚本 `cwd` 不能跳出目标目录；日志只写目标目录 `inventory/exec-logs`。
5. **Worker 不再拥有原生 shell**：移除 `tool-pwsh`/`tool-bash` 后，Worker 无法借口“原生 shell 更顺手”
   绕过 `armament_exec`；技能与文件工具仍保留。

## 5. 排障

```powershell
# 1) 看运行时是否完整
node -e "import('./portable_exec.js').then(async m => console.log(JSON.stringify(await m.inspectPortableRuntime({dataDir: process.env.USERPROFILE + '/.dsh/armament', frameworkDir: process.cwd()}), null, 2)))"

# 2) 单独跑便携 bash
& "$env:USERPROFILE\.dsh\armament\runtime\win32-x64\git\bin\bash.exe" --login -c "bash --version | head -n1; curl --version | head -n1; command -v python"

# 3) 检查 Python/mitmdump
& "$env:USERPROFILE\.dsh\armament\runtime\win32-x64\python\Scripts\python.exe" -c "import yaml, mitmproxy; print('ok')"
& "$env:USERPROFILE\.dsh\armament\runtime\win32-x64\python\Scripts\mitmdump.exe" --version

# 4) 查看目标 mproxy 状态
python capture.py --target <目标目录> status
python capture.py --target <目标目录> doctor
```

常见问题：

- **`bash` 指向了 `C:\Windows\System32\bash.exe`**：那是 WSL 启动器。脚本与运行时会避开它；
  如之前手工设置过 `ARMAMENT_PORTABLE_BASH`，改成 `...\runtime\win32-x64\git\bin\bash.exe`。
- **`python` 找不到 `mitmproxy`**：用 `-PythonRoot` 指向已安装 mitmproxy 的 venv，或让安装脚本新建 venv
  并联网安装。
- **路径含中文用户名**：便携 bash 使用 MSYS 路径（`/c/Users/肖/...`），`armament_exec` 已自动转换；
  脚本里引用Windows 绝对路径时建议用 `$ARMAMENT_TARGET_DIR` 或正斜杠路径。
- **脚本里用了 PowerShell 语法**：Worker 应改写为 POSIX bash（`sed/grep/awk/curl/python`）；
  `armament_exec` 不再提供 pwsh。
- **端口冲突**：mproxy 默认端口 `18080`，若被占用 `capture/recorder.py` 会按 `health` 状态报错；
  先 `capture.py --target <T> stop` 或检查同一项目是否已启动 recorder。

## 6. 验证记录（开发期，不随纯净仓库发布）

- JS 语法检查：全部根目录 `*.js` 通过 `node --check`。
- Python 编译：`capture/` 通过 `python -m compileall -q capture`。
- 本地回归：`node --test tests/*.test.mjs` 12/12；`python tests/test_dsh_actions.py` 3/3。
- portable 冒烟（`tests/portable_smoke.mjs`）：真实 Git Bash + venv Python；
  校验代理/CA/租约头写入 curlrc、Python `requests` 自动加头、stdout/stderr 脱敏、`cwd` 子目录、
  超时 `timeout -k 2` 杀进程树后无残留 `sleep.exe`。
- 端到端（`tests/portable_e2e.mjs`）：真实启动项目 mproxy + 本地 mock HTTP 服务；
  校验 curl 与 Python requests 均经 mproxy、`flows.jsonl` / `probe-ledger.jsonl` 记录 actual 行、
  `X-APF-Fencing` 在转发上游前被剥离且日志不含令牌、`--noproxy` 在 service 层被拒绝、
  未 attach 时目标请求被 `409 FENCING_REQUIRED` 拦截。