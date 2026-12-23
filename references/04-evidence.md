# 证据与收口：什么算证明

这套框架最核心的主张是：**`confirmed` 不是"打过"，是"有可复算证据且经独立复核"**。
判据写错，整份报告就是假的。

## 三层账本

每个请求都会在三个地方留痕，缺一不可：

| 文件 | 记什么 | 谁来写 |
|---|---|---|
| `traffic.jsonl` | 旧探针流量：method、url、status、耗时、指纹 | mproxy 旁路 / runtime_http |
| `inventory/proxy-logs/flows.jsonl` | 旁路流量：每次 HTTP 交换一行（flow_id、脱敏头、正文 sha、参数、状态） | mproxy 自动采集 |
| `inventory/proxy-logs/blobs/` | 旁路正文（脱敏后按 sha256 去重）、`bindings.jsonl` 发现-流量绑定 | capture.py |
| `probe-ledger.jsonl` | 预算占坑：每条请求一行；按 `intent_id` 统计该意图配额（非取证探针消耗，静态取证 `evidence_fetch` 不消耗攻击配额）。2026-12-21 起行带 `usage_kind`：只有 `actual`（mproxy/真实发包）扣配额 `used_actual`；DSH 估算 `reported` 只记 `used_reported` 作对照与异常提示 | mproxy 旁路自动记账 / `runtime_http` 生成 action evidence |
| `state.db` | 结构化事实：intent、finding、goal、route | `body.py record` 等 |

自己写 HTTP 客户端直接打目标，会让前两者对不上，**审计直接失去意义**。
这就是 `eval/no_direct_http.py` 存在的原因。

## 四种结论状态

| 状态 | 含义 | 产生方式 |
|---|---|---|
| `confirmed` | 有可复算证据，独立复核确认 | `verify --result confirm` |
| `ruled_out` | 已证伪 | `verify --result dismiss`（**必须给 `--note`**） |
| `open_proof_gap` | 证据不足，未收口 | `verify --result inconclusive` |
| `pending` | 刚记录，未复核 | `record` 后的初始状态 |

`inconclusive` 是关键设计：勉强 confirm 会制造误报，dismiss 会把真洞判死，
所以留第三种状态。**它不会自动消失**——会在 `can-close` 里升级成硬残项
（`有 N 条结论证据不足（inconclusive，open_proof_gap）`）。

## 什么算证据

一个 finding 至少要有：

1. **可复算的请求**：method、完整 URL、关键 headers、payload
2. **可复算的响应**：status、关键响应体（脱敏后）
3. **差异对照**：对照组是什么？为什么这个差异说明问题？
4. **独立复核**：另一个 agent 用自己的请求复现过

mproxy 代理请求 会自动落盘：

```
evidence/action/<hash>.json    结构化记录（status/bytes/sha/evidence 路径）
evidence/req/<hash>.txt        原始请求
evidence/resp/<hash>.txt       原始响应
evidence/raw/                  （0600 权限）原始证据
```

`record --kind finding --json '{...}'` 时把 evidence 路径带进去：

```json
{
  "title": "...",
  "vuln_class": "idor",
  "severity": "medium",
  "summary": "...",
  "evidence": ["evidence/action/b778f1486f42.json"],
  "reportable": true
}
```

## 什么不算证据

- **"我试了，没成功"** — 这是 `ruled_out` 的素材，不是 finding
- **只有请求没有响应** — 网络失败、超时，落 `open_proof_gap`
- **403/404 就判死** — 先换参数序、编码、方法、扩展名、入口再判断（框架 `discipline` 明写）
- **Worker 自己复现一次就 confirm** — 没有独立复核，框架会记 `agent_id_only`
- **工具输出截图** — 不是可复算证据

## Verifier 的独立性怎么保证

框架用 role token + 一次性 nonce + PID 绑定。`verify` 时会检查 finding 的
`finder_agent` 与 `finder_pid`：

```python
"agent_id_only" if verifier_agent and verifier_agent != finder_agent else "none"
```

- 真正的独立：另一个进程（不同 PID）用另一个 token 复核
- 退化的独立：同一个 agent 换个名字，只记 `agent_id_only`
- 完全没有：自己复核自己，`none`

**`agent_id_only` 就等于"声称独立但其实没独立"。** 交付时必须说明是哪一种。

实测一条 finding 的字段：

```json
{
  "finder_agent": "worker-1-832",
  "finder_pid": 0,
  ...
}
```

> 注意：`bound_pid=0` 是框架已知的遗留问题（用户已明确搁置）。
> 所以在当前版本下，PID 绑定的强度有限，**agent 标识与进程隔离要你在编排层自己保证**。

## Verifier 复核的正确做法

```bash
# 1) 另起独立进程，用 verifier_card 的 must_run 上岗
# 2) 自己发一次独立请求（不要只看 Worker 的 evidence 文件）
curl -q -K "<T>/inventory/proxy-logs/curlrc" "<同一条 URL>" -X <同一个 method> \
  -H "X-APF-Intent: <iid>" -H "X-APF-Attempt: <aid>" -H "X-APF-Fencing: <token>"

# 3) 对照差异，给判定
python body.py --target <T> --role Verifier verify \
  --finding <fid> --by Verifier \
  --result confirm|dismiss|inconclusive \
  --evidence <你自己那次请求的 evidence> \
  --note "<证伪/证实依据>"
```

`dismiss` 不带 `--note` 会直接报 `DISMISS_NEEDS_REASON`。
这不是刁难——"证伪"同样需要有依据，否则等于随手关掉一条线索。

## 收口判定：can-close

```bash
python body.py --target <T> --role Leader can-close
echo "exit=$?"     # 3 = close:false
```

返回字段：

| 字段 | 含义 |
|---|---|
| `close` | 能否收口 |
| `verdict` | `KEEP_GOING` / 其他 |
| `hard_reasons` | 硬阻塞，必须继续 |
| `soft_reasons` | 提示，不阻塞 |
| `residual_reasons` | 残项 |
| `open_goals` / `open_routes` | 未闭合的目标/路线 |
| `blocking_gaps` / `soft_gaps` | 缺口 |
| `unverified_findings` | 未复核的 finding |
| `rotation_candidates` | 需要换 Verifier 的候选（防固定视角漏检） |
| `needs_human_signoff` | 是否需要人签字 |

### close=true 不等于"目标无洞"

框架自己在 `note` 里写了：

> `close=true` 只表示"当前打法走完"，报告仍需人工验证；不代表目标无洞

这句话必须原样传达给用户。收口是"这一轮打完了"，不是"这个目标安全"。

### 人签只覆盖目标层

`discipline` 里明确：

> 人签目标只覆盖目标层：目标 met/abandoned 且 `closed_by` 是人时，若仍有
> `open_routes` / `blocking_gaps`，close 仍为 false；残项必须原样写进报告。

也就是说：**人能关目标，不能消残项。** 残项要写进报告。

### confirmed 只能由 Verifier 落图（P3）

Worker 直接 `record --kind find/finding --status confirmed` 会被统一降级为 `open_proof_gap`，返回 `downgraded=worker_confirmed_requires_verifier`；confirmed 的 evidence 必须是真实存在且非空的本地产证（缺失降级 `confirmed_evidence_missing`）。真正的 confirmed 由 Verifier 执行 `verify --result confirm --evidence ...` 落图，confirmed find 也才能经 `goals.try_close_by_finding(require_verification=True)` 自动闭合目标。

### 覆盖口径 profile（静态站/单表单）

默认口径是 `web`：有参数但参数判据为 0、或按测试类未全覆盖，都会硬拦收口。
对静态站/单表单登录页这类没有 REST 参数面的目标，可由 Leader 显式设置：

```bash
python body.py --target <T> --role Leader coverage profile --set static --reason "单表单静态站，无 REST 参数面"
python body.py --target <T> --role Leader coverage profile   # 查看当前口径
```

`static` 只把 `params-tested-0` / `class-coverage` 降级为 `coverage_waiver` 软提示（原统计仍如实输出，理由落 `target.json`）；`endpoints-reached-0` 永不豁免。未设置时保持 `web`。

`can-close` 的 `open_goal_list` 会列出每个 open 目标及可执行的 `goal close --id <gid> --status abandoned --reason "..."` / `--status met` 命令提示；框架不会静默自动放弃目标。

### 孤立 gap 不拦口

`can_close` 的注释：「孤立 gap 不拦，否则全局永远收不了口」。
所以单个 `open_proof_gap` 不会让 `close` 永远为 false，但同目标下有多条时会升级成硬残项。

## 交付摘要（默认形态）

除非用户明确要求完整报告，**只给摘要**：

```markdown
## 结论摘要

目标：<一句话>　范围：<host:port>
预算使用：各 intent 已用/配额汇总（全渗透不设总请求数上限）　时间窗：<...>

### 已确认（confirmed）
- [severity] 标题
  复现：<method> <url>（证据 evidence/action/xxx.json）
  复核：独立进程复核 / 仅 agent 标识不同（说明是哪一种）

### 已排除（ruled_out）
- 路线 / 现象 —— 证伪依据：<note 里的理由>

### 证据不足（open_proof_gap）
- 标题 —— 缺什么：<具体缺哪一环>

### 未测面与残余风险
- <哪些没测、为什么、可能藏什么>

### 说明
本摘要未经独立人工验证，不得作为对外结论。
```

## 常见造假模式（自己要防）

| 造假 | 表现 | 正解 |
|---|---|---|
| 假 confirmed | 没独立复核就 confirm | 落 `open_proof_gap` 或起独立 Verifier |
| 假 ruled_out | 一个 403 就标 exhausted | 换参数/编码/方法/入口再判 |
| 假收口 | `close-goal --status met` 无 evidence | `_verified_goal_finding` 会拦：met 必须有绑定该 goal 的 confirmed finding |
| 假独立 | 同会话换名字复核 | 说明是 `agent_id_only` |
| 静默跳过 | 缺的项不写进报告 | 缺失项必须显式列出 |

## 报告生成

完整 A/B/C/D 四段报告用 `framework/report.py`。仅在用户明确要求时用，
且生成后必须人工核对每个结论对应的 evidence 是否真的存在。

```bash
python body.py --target <T> --role Leader report
```

