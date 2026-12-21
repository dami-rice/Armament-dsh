# R4 配置与 not_applicable 说明（v8.3.0 工作副本，VERSION 未升）

> 适用对象：`armament/framework`，`VERSION` 仍为 `8.3.0`（待拍板）。
> R4 的核心原则：**缺前置配置不发探针、不生成假候选**。`oracles.py run` 与
> `agent.hypothesis.plan` 对该类返回 `not_applicable`，并带
> `missing`（缺什么）、`config`（配置示例）、`fix`（怎么配）。`not_applicable`
> 不是阴性结论，不计入 `ruled_out` 与覆盖率。

## 1. idor-roles.json（IDOR 双账号双对象）

### 生成模板

```bash
python oracles.py idor-template --target <TARGET_DIR> --write
```

命令只写占位符，不包含真实会话；文件已存在时默认拒绝覆盖，确认后加 `--force`。
`not_applicable.fix` 也会提示这条命令。

### 文件格式（schema: idor-roles/v1）

```json
{
  "schema": "idor-roles/v1",
  "roles": {
    "role_a": {"headers": {"Cookie": "<role-a-session>"}},
    "role_b": {"headers": {"Cookie": "<role-b-session>"}}
  },
  "object_a": "1001",
  "object_b": "1002"
}
```

也兼容旧格式（`{"roles": {...}, "object_a", "object_b"}`）与平铺
`{"role_a": {"headers": ...}, "role_b": {"headers": ...}, "object_a": "1", "object_b": "2"}`。
要求：两个角色各自有非空 `headers`（Cookie / Authorization / X-Test-Role 等），
`object_a` 属 role_a、`object_b` 属 role_b；不枚举对象 ID。

### 判定与中文关键词

- `role_a` 访问 `object_b` 的响应与 `role_b` 授权响应一致、且区别于 `object_a` 自身响应
  → `confirmed`；跨角色 401/403 → `ruled_out`；差异不足 → `open_proof_gap`。
- `privateish` 关键词已补中文：私有/私密/个人/邮箱/手机号/电话/账号/账户/余额/订单/
  身份证/姓名/住址/地址/角色/权限（同时保留英文 owner/private/email/token 等）。

## 2. scope.traversal_canary（路径遍历）

lab 环境使用 catalog 内置 harmless marker（`marker.txt` / `public.txt`），无需额外配置。
**真实目标**必须显式在 `scope.json` 写对照，不猜路径、不读系统文件：

```json
{
  "traversal_canary": {
    "marker": "受控对照文件中才会出现的独特字符串",
    "baseline": "public.txt",
    "canary": "../marker.txt"
  }
}
```

- `baseline` 必须是参数可访问的正常文件（200 且非空），否则结论无效；
- `canary` 是相对路径/编码变体，只在授权目标确认过的路径上使用；
- 缺 `marker`（非 lab）→ `not_applicable`，`missing=["scope.traversal_canary.marker"]`。

## 3. scope.oast_provider（真实目标 SSRF 带外回连）

lab 环境继续用本地 callback listener（127.0.0.1，无需配置）。真实目标禁止本地 callback，
必须先授权并配置 `scope.oast_provider`：

### interactsh / 远程 OAST

```json
{
  "oast_provider": {
    "type": "interactsh",
    "domain": "<your-oast-domain>",
    "api_url": "https://<provider-api>/poll",
    "token": "<provider-api-key>",
    "timeout": 3.0
  }
}
```

每次执行生成唯一子域 `<token>.<domain>`（token 12 位 hex），请求后调用 `api_url?token=<token>`
读取交互（GET，返回 `{"interactions": [...]}`，可带 Bearer token）；交互日志写入
`evidence/oracle/oast-<token>.json`（`oracle-oast/v1`）。无交互时结论是
`open_proof_gap` 且带 `conclusion="inconclusive"`，**永不判 `ruled_out`**。

### 本地日志 / 自建日志服务（测试与离线）

```json
{"oast_provider": {"type": "log_file", "domain": "oast.local",
                   "log_path": "/path/to/oast.jsonl"}}
```

或：

```json
{"oast_provider": {"type": "http_log", "domain": "oast.local",
                   "api_url": "http://127.0.0.1:<port>/poll"}}
```

`log_path` 每行一个 JSON（包含 token/subdomain/query 等）；`http_log` 与 interactsh 相同
调用 `api_url?token=<token>`。未配置 `oast_provider` 时真实目标 ssrf 返回
`not_applicable`（`missing=["scope.oast_provider"]`）。

## 4. sqli body_template 前置

body 参数（`location="body"`）必须带可解析的 `param.body_template` 与
`body_format` / `content_type`（JSON 必须是含该字段的 JSON 对象；form 必须包含该字段）。
缺失或残缺时：

- `SqliOracle.prepare()` 直接返回 `[]`，不再发残缺 body；
- `runner.run_test` 返回 `not_applicable`，`missing=["param.body_template"]`，不产
  生请求与 `ruled_out`；
- 补法：重新 `recon.py ingest` 提取真实请求体，或人工补齐参数模板。

## 5. manual-only 卡片与 open_redirect

- 无 oracle 的 6 张卡片显式标 `manual_only: true`：`jwt`、`ssti`、`xxe`、
  `file-upload`、`request-smuggling`、`business-logic`。能力矩阵仍为 6 oracle /
  6 manual-only；`manual_only` 字段在 `builtin_cards()` 与 `capability_matrix()` 可见。
- `open_redirect` 原本只有 payload 登记、无 oracle；R4 按规划删除其 payload 登记，
  避免无判据的候选误导 Planner/Worker。