# R5 证据与安全运维（v8.3.0 工作副本，VERSION 未升）

> 适用对象：`armament/framework`，`VERSION` 仍为 `8.3.0`（待拍板）。
> R5 覆盖规划中的 **PV-4 ~ PV-7** 与 **SO-1 ~ SO-5**：证据脱敏/封签/PII/清理、角色 token 指纹、子进程 argv 白名单、target 归属边界、state/graph schema 版本、fork 账本归属、trace 轮转与陈旧临时文件清理。

## 1. 证据统一写入层（PV-4 / PV-6）

新增 `evidence_store.py`：

- **`sanitize_text` / `sanitize_obj`**：调用 `secretscan` 替换密钥值（如 `Authorization`、`Cookie`、`Set-Cookie` 等敏感头以及常见 token/key/密码模式），落盘为 `[redacted]`。
- **`write_text_file(path, text, sanitize=True)`**：统一文本原子写，默认先脱敏；已逐项脱敏的 header 行文件可传 `sanitize=False` 避免 `[redacted]` 被二次包覆。
- **`seal_json` / `verify_json`**：证据 JSON 顶层写入
  - `producer = {intent_id, role, agent, ts, target}`（`PRODUCER_KEYS` 要求 `intent_id/role/agent/ts` 四键存在，`role/agent/ts` 非空，`producer.target` 等于当前 target 目录名）；
  - `sha256`：去掉 `sha256` 字段后规范化 JSON 的 SHA-256，`verify_json` 用 `hmac.compare_digest` 校验。
- **`write_json_file`**：先脱敏、再 `seal_json`、再原子写。
- **`verify_evidence(target, rel)`**：路径先过 `target_paths.safe_rel`；`.json` 文件必须可解析为 dict 并通过 `verify_json`，其他文本证据文件存在即通过。`body_api._evidence_ok` 已委托此函数。

已接入封签/脱敏的写入点：

| 写入点 | 文件 | 说明 |
|---|---|---|
| 交换证据 | `evidence/exchanges/<rid>.body` / `.headers.txt` / `.meta.json` | `record_exchange` 新增 `request_headers/response_headers` 参数；请求头、响应头逐项脱敏落盘；meta 记录 `producer/sha256/pii` |
| 证据记录 | `evidence/body/*.json`、`evidence/finds/*.json` | `body_api.record` 走 `write_json_file`，并扫描 payload 中的 body/PII |
| 探针证据 | `evidence/action/<h>.json`、`.req` / `.resp` | `probe._write_evidence` 封签+脱敏；`_write_raw` 也脱敏，不再保留明文原文 |
| 验证证据 | `evidence/verify/verify-*.json` | 探针 `cmd_verify` 写入封签 |
| oracle | `oracles/runner.py` callback JSON、`oracles/oast.py` OAST log JSON | 走 `evidence_store.write_json_file` |
| 证据卡 | `evidence/card/<id>.json` | `evidence_card.write_card` 改为封签 JSON |
| 输入/基线 | `evidence/intake/intake.json`、`evidence/baseline/baseline.jsonl` | intake 封签；baseline 行文本经 `sanitize_text` 脱敏 |

HAR/curl/raw 导入：`importer.py` 的 `parse_har` 增加 `response_headers`，`parse_raw` 解析请求/响应头字典，`parse_curl` 补 `response_headers:{}`；`import_exchanges` 把解析出的头传给 `record_exchange`。测试验证 HAR/curl 中的 `Authorization/Cookie/Set-Cookie` 落盘为 `[redacted]`，且原始密钥不出现在 `evidence/exchanges/*` 任何文件。

## 2. PII 扫描（PV-5）

新增 `pii_scan.py`：按正则识别 `email` / `phone_cn` / `id_card_cn` / `bank_card`，只返回 `{kind, count}`，不回显原值。

- `record_exchange` 对响应体扫描：返回与 meta/账本记录增加 `pii`（bool）与 `pii_hits`；ledger 字段白名单加入 `pii/pii_hits`。
- `body_api.record` 对 payload 中的 `body/response_body/raw_body/content/html` 及 `response/http/exchange/request_response/traffic` 下的 body 做 PII 扫描；命中时 payload 与输出带 `pii=True`、`pii_hits`。
- `evidence_ops.audit_pii(target)` 扫描 `evidence/` 下文本文件，返回 `audit-pii/v1`：`count/files/hits[{path,kinds,counts,pii}]/scanned`。
- CLI：`python body.py audit pii --target <TARGET> [--json]`；`audit.py` 增加委托函数 `audit_pii`；`role_policy.py` 将该命令加入 Body/Leader/Worker/Verifier 等角色白名单（只读）。

## 3. 证据 GC、陈旧临时文件与 trace 轮转（PV-5 / SO-5）

新增 `evidence_ops.py`：

- `parse_duration(text)`：支持 `s/m/h/d/w` 后缀。
- `gc(target, older_than="30d", keep_hash=True, dry_run=False, clean_temp=False)`：
  - 按 mtime 清理 `evidence/` 下早于阈值的文件；
  - 默认在 `target/evidence-gc-log.jsonl` 追加清单，每行 `{ts, path, size, mtime, dry_run, sha256, action}`（`keep_hash=True` 时写入 sha256）；
  - 返回 `schema=evidence-gc/v1`：`scanned/candidates/deleted/bytes_freed/manifest/entries/keep_hash/temp_cleaned/errors`；
  - `clean_temp=True` 时同时调用 `clean_stale` 清理 target 内陈旧 `*.tmp*`。
- `clean_stale(target, older_than="1d", dry_run=False)`：清理 target 目录下陈旧 `*.tmp*`，返回 `removed/errors`。
- `audit_pii` 见上节。
- `rotate_trace(target, max_bytes=None, keep_lines=500)`：`action-trace.jsonl` 超过阈值（默认 5MB，可用环境变量 `APF_TRACE_MAX_BYTES` 覆盖）时，旧文件 `os.replace` 为 `action-trace.jsonl.1`，当前文件仅保留尾部 `keep_lines` 行（原子替换）。
- `probe._trace` 在追加前调用 `rotate_trace`，长期运行不会无限膨胀。

CLI：

```bash
python body.py evidence gc --target <TARGET> --older-than 30d [--keep-hash] [--dry-run] [--clean-temp]
python body.py audit pii --target <TARGET> [--json]
```

`role_policy.py` 将 `evidence gc` 加入 Body/Leader 白名单。

## 4. 角色 token 指纹（SO-1）

- `roles_runtime.hello(..., show_token=True)`：返回字段同时包含 `token_hash` 与 `token_fingerprint = sha256(token)[:12]`。
- `show_token=False` 时输出移除明文 `token` 并改写 warning；Python API 默认 `show_token=True` 以兼容既有调用与旧测试。
- CLI 默认安全：`python body.py role hello ...` 默认不返回明文 token；需要明文时显式加 `--show-token`。
- 测试验证：默认输出无 `token` 且 `token_fingerprint` 为 12 位；`--show-token` 返回 `rt_` 明文且 `token_hash` 以指纹开头。

## 5. 子进程 argv 白名单与 target 边界（SO-2 / SO-3）

- 新增 `process_guard.py`：`ArgvNotAllowed(ValueError)` 与 `validate_argv(argv, root=None)`：
  - 要求 `argv[0]` 为 Python（`runtime_env.PYTHON` / `sys.executable` / PATH 中的 `python*`）；
  - 禁止 `-c` / `-e` / `--command` / `-`；拒绝 NUL 与换行；
  - 只允许 `-m <module>`（模块文件须在 framework 根内）或 framework 根内存放的 `.py` 脚本，并规范化为绝对路径。
- `sidecar/host.py` 的 `LocalProcessHost.spawn` 与 `sidecar/launcher.py` 的 `build_command/start` 均调用 `validate_argv`；非法 argv 直接抛 `ArgvNotAllowed`，不启动进程。
- `runtime_env.py` 新增 `workspace_roots()` / `workspace_root()`：显式 `APF_WORKSPACE`（支持 `os.pathsep` 多根）优先，否则默认 `Path.home()`、`tempfile.gettempdir()`、cwd、`ROOT`。
- `target_paths.target_dir` 先 resolve 并断言位于允许根下，越界抛 `ValueError`，错误信息含 `TARGET_OUTSIDE_WORKSPACE`。
- target 归属标记：新增 `OWNER=".apf-owner"`、`owner_path(target)`、`ensure_owner(target)`，写入 `{"schema":"apf-owner/v1","target":...,"root":...,"framework":"armament","pid":...,"created_at":...}`；`state.init/connect` 成功后调用 `ensure_owner`。

## 6. Schema 版本与迁移备份（SO-4）

- `state.py`：`SCHEMA="state/v2"`、`SCHEMA_VERSION=2`；新增 `SchemaVersionError(code="SCHEMA_VERSION_TOO_HIGH")`。
- `_schema_version` 取 `PRAGMA user_version`、`meta.schema_version`、`meta.schema` 中 `state/vN` 的最大值；高于当前版本直接拒绝打开并提示“高于当前框架支持…拒绝打开”。
- 旧库（版本 < 2）迁移前执行 `VACUUM INTO state.db.bak-<old>`（已存在则加序号）备份；`_stamp_version` 写入 `meta.schema=state/v2`、`meta.schema_version=2`、`PRAGMA user_version=2`。
- `init` 遇到已有库转调 `connect`，不绕过版本保护。
- `graph.py`：新增 `GRAPH_SCHEMA="graph/v1"`；新建/空 `graph.jsonl` 首行写 `{"schema":"graph/v1","kind":"header","ts":...}`；`read_events/load/delta` 自动跳过 header，`delta.total_lines` 仍与物理行数一致。

## 7. Fork 账本归属（SO-7）

- `ledger.py` `stats` 新增 `by_fork`：`fork_id` 为空记 `"root"`；`record_exchange` 从 `target.json` 读取 `fork_id` 写入 ledger 记录与 body-records data。
- `forking.py` 原有 `fork()` 已为副本独立 `mission.set_budget` 与 `roles_runtime.spawn_plan`；本轮补 e2e 测试验证：
  - fork `budget.max=2` vs root `max=5`；
  - fork `role_plan_id` 不同于 root，`role-plan.json/roles.json` 存在；
  - root 记录归 `by_fork["root"]`，fork 记录归 `by_fork["f1"]`；
  - `budget_total(root).forks==1`、`total_used==2`。

## 8. 验收结果（2026-12-16）

| 套件 | 结果 |
|---|---|
| `tests_v842`（R5 定向） | **46 passed / 0 failed** |
| `tests_v841` | 35 / 0 |
| `tests_v833` | 53 / 0 |
| `tests_v832` | 52 / 0 |
| `tests_v831` | 43 / 0 |
| `tests_v830` | 29 / 0 |
| `tests_v52` | 342 / 0 |

已知限制：

- `VERSION` 仍 `8.3.0`（待拍板）；全量 `selftest.py` 按用户豁免未跑。
- 旧 `tests_v743/v744/v745` 若直接解析 CLI `role hello` 明文 token，会因默认不返回明文而需改用 `--show-token`；不属于当前活跃回归基线。
- 历史既有失败 `tests_v745` / `tests_v796` / `tests_v811` 未纳入本轮范围。
- `scope.oast_provider` 与 `scope.traversal_canary` 仍未写入 `scope.schema.json`（沿用 R4 说明，schema 未禁止即通过）。
- baseline.jsonl 每行做了文本脱敏但未逐行封签（JSONL 流式记录）；后续如需逐行校验可升级为带 producer/sha256 的行。