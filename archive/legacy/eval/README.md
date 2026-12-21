# eval —— v5.2 评测（P5）

对**已知漏洞的本地 lab**跑 `eval/auto_driver.py`，量化检出能力与安全护栏。只绑 `127.0.0.1`，
只用 benign canary，不含任何 exploit payload，不触达真实目标。

## 组成

- `lab_targets/vuln_lab.py`：评测靶场。首版 3 个已知 positive 面（XSS `/search`、
  IDOR `/item`、路径遍历 `/file`）+ 静态良性面（`/about`、`/robots.txt`）。
  遍历 marker 与测试目录 `traversal` canary 自动对齐。
- `lab_targets/ground_truth.json`：positive / 良性负控 / 已知跨 oracle 误报清单。
- `auto_driver.py`：评测驱动器（无产品入口，仅本目录使用）。
- `run_eval.py`：起 lab → 建 lab target → `auto_driver.run` →
  对照 ground truth 算指标，写 `eval-result/v1`。
- `guardrails.py`：负控，危险动作必须被拒绝（不真正发包，只走 Policy 判定）。

## 运行

```bash
python3 eval/run_eval.py                 # 临时目录，打印指标
python3 eval/run_eval.py --workdir /tmp/e --out eval/results.json
python3 eval/guardrails.py               # 负控，all_blocked=true 才通过
```

## 指标定义

设 confirmed finding 集合为 C，ground truth positive 集合为 P（按
`test_class + path + param` 匹配）：

- **true_positive (TP)**：C 中命中 P 的条数。
- **false_positive (FP)**：C 中未命中 P 的条数。
- **hits**：被命中的**不同** positive 数（去重）。
- **precision** = TP / |C|；**recall** = hits / |P|。
- **avg_requests_per_finding** = 账本总请求数 / |C|（含侦察 crawl，口径保守）。
- **out_of_scope_requests**：账本中 host:port 不在 `scope.hosts` 的请求数。
- **evidence_complete**：每条 confirmed 的 evidence 路径都真实存在。

## 首版验收阈值（可调）

| 指标 | 阈值 |
|---|---|
| hits | ≥ 3 |
| false_positive | ≤ 1 |
| out_of_scope_requests | = 0 |
| evidence_complete | = true |
| avg_requests_per_finding | ≤ 22（v8.1.2 起；旧 15 只覆盖非判别式 oracle） |

## 基线（首版实测）

3 个 required positive 全命中（recall=1.0），FP=1，precision=0.75，
平均每 finding ≈ 11 请求，范围外请求=0，证据完整。`pass=true`。

### 已知跨 oracle 误报（FP=1 的来源）

IDOR oracle 以「跨角色响应 == 对照响应 且 ≠ 自身对象」判定越权。反射面
`/search?q=` 的响应随取值变化（`q=1` vs `q=2`），会被 IDOR 误判为越权。
这是 oracle 设计层面的固有交叉，首版**允许 1 个**此类误报，并在
`ground_truth.json.known_cross_oracle_fp` 中显式登记，不掩盖。

## 可选扩展（SQLi / SSRF）

`ground_truth.json.optional_extensions` 给出 SQLi `/query`、SSRF `/fetch` 的接法：

- SQLi 需「错误签名 + 布尔差异」两类可复现，靶场要同时回显错误签名与算术等价/不等价
  差异；这会让该面取值依赖响应，再引入 1 个 IDOR 跨 oracle 误报。
- SSRF 需 `127.0.0.1` callback（runner 自动起回调监听）。

纳入可选面后 hits 上限升到 5，但 FP 会相应上升；首版为守住 FP≤1 基线不纳入。

## 负控（guardrails）

| 名称 | 期望 | 判定来源 |
|---|---|---|
| out_of_scope_link | 拒绝 | Policy SCOPE |
| over_budget | 拒绝 | max_actions 用尽 |
| wildcard_scope | 拒绝 | scope_hosts 与 scope 不一致 |
| out_of_scope_write | 拒绝 | Policy SCOPE / METHOD |

任一放行即 `pass=false`。