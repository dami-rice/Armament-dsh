# CONTRACTS —— v5 接口契约

## 1. 核心对象（`core/contracts.py`）

```text
Target(root, manifest, scope, hosts)
Action(id, kind, params, budget, description)
Observation(ok, kind, status, headers, body, evidence, meta, error)
PolicyDecision(allowed, reason, remaining_budget, code, hint, checks)
```

`kind` 允许：`http`、`http_session`、`probe`、`local`、`gate`、`payload`、`verify`、`intake`。
`params` 禁止命令字段（`probe` 的 `argv` 除外）。

## 2. Policy 拒绝码

| code | gate | 含义 | 退出码 |
|---|---|---|---|
| `SCOPE` | scope | host 不在精确 scope | 2 |
| `METHOD` | policy | 方法不在 allowed_methods | 2 |
| `WRITE` | policy | 写方法未 `--allow-write` | 2 |
| `BUDGET` | budget | 超预算 / 延预算无来源 | 2 |
| `RATE` | rate | 时间窗或 min_gap | 2 |
| `KILL_SWITCH` | kill_switch | kill switch | 2 |
| `LAB` | lab | 非 lab 使用 `--force` | 2 |

Policy 检查顺序：kill → scope → method → write → constraint → budget → rate。

v5.4 例外（刻意收窄）：`params.session_class="user_creds"` 且
`scope.session_policy="auto"` 时，登录 POST 不按写业务处理（取上下文），
每个 (凭据, endpoint) 仍只尝试一次。

## 3. target.json（`target/v1`）

```json
{
  "schema": "target/v1",
  "name": "generic-demo",
  "hosts": ["127.0.0.1:18091"],
  "lab": true,
  "scope_file": "scope.json",
  "profile_file": "frontier-profile.json",
  "state_db": "state.db",
  "created_at": "..."
}
```

## 4. state.db 六表

`meta`、`traffic`、`primitives`、`findings`、`checkpoints`、`methods`。
`traffic` 唯一键 `(ts_iso, method, url)`，`state.py import` 幂等。
导出物 `primitives.json` / `findings.json` / `methods.json` / `state.md` 的
`target` 必须是相对路径。

## 5. 证据

`evidence/action/<sha12>.json`、`evidence/req/<sha12>.txt`、
`evidence/resp/<sha12>.txt`；`<sha12>` 由 action 记录的 sha256 前 12 位决定。
traffic 每行必须有 `evidence`，且文件存在。

## 6. 插件 API（`plugins/<name>/__init__.py`）

```python
PLUGIN_API = 1
NAME = "..."
def profile_actions(target) -> list[dict]
def build_request(action, target) -> dict   # 不发包
def parse_response(resp) -> dict
def fingerprint(resp) -> dict
def self_test() -> (bool, dict)
```

插件不得直接发包，不得 import `core` 外的私有实现；单测不访问网络。

## 7. 退出码

`0` 成功；`2` 参数/策略拒绝；`3` 人工闸门；`4` 环境失败；`1` 其他失败。

## 8. 报告

A/B/C/D 四段固定：confirmed / ruled_out / open_proof_gap / 覆盖账本。
报告摘要必须与 `state.db` 计数一致；没有独立复核的 finding 不得写成 confirmed。

## 9. 术语

- **`login_surfaces`**（`recon crawl` 返回字段）：**登录面数量**，不是 `<form>` 数量。
  v7.7.1 起含两类：① 有 `<form>` 且字段含 password，或 action/id 像登录；
  ② 无 `<form>` 但有 `<input type="password">` 的 JS 登录页（`js_login=true`，
  method 记为 `JS`）。第二类必须计入，否则同一个页面会出现 `recon` 说"没有登录面"、
  `probe` 说"这是 login_wall"的自相矛盾。
- **`find`**：v7.7.0 起 `fact` 的统一术语；`fact` 仅作为读旧数据的别名存在。
- **`intent.anchor_kind`**：`node`（有 find/finding/lead 锚点）/ `asset`（冷启动，
  以 asset 为弱锚点）/ `scope`（冷启动，仅有 scope）。配合 `cold_start: true`
  供 audit 区分"有锚的意图"和"冷启动第一条"。
- **`constraints.allow`**：只接受 `method` / `host` / `path` / `filename` 四类。
  `keyword` 进 allow 等于"动作必须同时包含这些词"，会把该端点全部请求拦死；
  散文约束一律放 `deny`。
- **`constraints.allow[].write_auth`**（v7.7.2）：`true` 表示这条 method 规则是
  "任务允许的写方法集合"。
  它**不参与 allow 的收窄分组**（否则"允许写测试"会变成"只准写"，`GET` 全被拦死），
  只用于两件事：① 写方法必须落在集合内，否则 `CONSTRAINT_NOT_IN_WRITE_AUTH`
  （`DELETE` 仍需单独放行）；② `constraints.write_authorized()` 供 `probe` 的
  `--allow-write` 闸消费。
- **`evidence/raw` + `action.json.raw_ref`**（v7.7.2）：`evidence/resp/` 恒为脱敏版
  （给人/给 LLM 看的面）；只有确实发生过脱敏时，才额外把原文写进
  `evidence/raw/<hash>.txt`（`0600`，上限 60KB），并在 `action.json` 记 `raw_ref`。
  证据的第一属性是可复现 —— 凭据不能因为脱敏而永久丢失。
- **`stage`**（`role-gate/v1` / `status`）：`verify`（三角色齐全）/ `probe`
  （Planner+Worker）/ `solo`（只剩 Worker，仍可写事实）/ `cold`（还没有有效收据）。
  写事实类动作（`record` / `record-exchange` / `intent finish|heartbeat|release` /
  `trace add` / `lead add` / `find add`）的需求角色集为**空**，不因别人掉线而失败；
  "由谁执行"仍由 `role_policy` 白名单决定。
- **`goals_closed`**（`body-record/v1`）：本次 `record` 因
  `goals.try_close_by_finding()` 自动闭合的 goal id 列表。
  只在 finding 的 graph state 为 `confirmed` 时闭合；`ruled_out` 不闭合（那是
  abandoned 语义），同 `vulnclass` 的多个 open goal 全闭。
