# ORACLES —— 测试目录与判定器（P2）

内置 oracle 是**最小判定器/基线 canary**（不内置破坏性 payload、默认不拖数据）；
授权内可基于 findings 与 skill 脚本扩展读/写/PoC、命令/文件/数据/横向影响链验证。每条判定给出 `confirmed / ruled_out / open_proof_gap` 三态。

## 1. 测试目录

`catalog/test-catalog.json`（schema：`schemas/test-catalog.schema.json`）：6 类，11 条（sqli / xss / ssrf / idor / traversal 各 2 条，cmdi 1 条）。

| test_class | 条目 | 判定信号 |
|---|---|---|
| sqli | `sqli.error` / `sqli.boolean` | 错误签名 + 布尔差异，两类可复现且 baseline 稳定 |
| xss | `xss.reflect` / `xss.filtered` | 惰性 marker 原样反射于可执行上下文（html_text/script） |
| ssrf | `ssrf.callback` / `ssrf.no_callback` | 仅 `127.0.0.1` callback 回连命中 |
| idor | `idor.diff` / `idor.same` | 双角色双对象：跨角色响应==对照响应 且 ≠自身对象 |
| traversal | `traversal.marker` / `traversal.normalized` | lab 临时目录内 marker 越界读取 |
| cmdi | `cmdi.echo` | 追加 `;id` 出现 `uid=`，或 `;echo <随机标记>` 出现该标记；两类至少一类可复现 |

每条含 `risk / expected_signal / ruled_out_signal / budget / canary`。
traversal canary marker 与 lab marker 文件内容必须一致（评测 lab 自动对齐）。

## 2. Oracle 接口

`oracles/base.py` 定义 `Oracle`：

- `applicable(endpoint, param, catalog) -> bool`：是否适用（不适用 → open_proof_gap）。
- `prepare(ctx) -> [Action]`：只读 canary 动作序列（baseline + 探测）。
- `judge(ctx, observations) -> verdict`：三态判定；confirmed 附 `finding`。

`oracles/types.py`：`verdict(...)` 与 `finding(...)`（含 `segments` sink/entry/controllability、
`cwe`、`severity`、`repro`、`remediation`）。`oracles/registry.py`：`@register` + 目录加载。

## 3. Runner 与 Verifier 集成

`oracles/runner.py run_test(target, endpoint_id, param_id, test_id, extras)`：

1. 取侦察图端点/参数 + 目录条目；缺则 open_proof_gap。
2. `applicable` 过滤；非 lab 写类 canary 需 scope 允许，否则 open_proof_gap（不执行）。
3. 每个 Action 过 `Policy(scope)` → `core.Executor` 发包 → 写 `evidence/req·resp`。
4. ssrf lab 自动起 `127.0.0.1` callback 监听，命中写 `evidence/oracle/callback-*.json`。
5. `judge` → 追加 `verdicts.jsonl`；confirmed 才 `state.add_finding` + `set_finding_gate`。

账本行数 = 实际 HTTP 交换数；Policy 拒绝即停并记 open_proof_gap。

## 4. CLI 与 lab

```bash
python3 oracles.py list                          # 打印目录
python3 oracles.py run --target T --endpoint E --param P --test sqli.error \
python3 lab/oracle_demo.py --port 18093          # P2 验收靶场（仅 127.0.0.1）
```

`lab/oracle_demo.py` 模拟 5 类可判定差异 + 5 个良性负控面（`*-safe`），
marker 只在进程临时目录内，不实现真实漏洞利用。

## 5. 定级与 CWE

`findings.py` 只映射 CWE（sqli→89、xss→79、ssrf→918、idor→639、traversal→22），**不猜 CVE**。
severity 走规则表（影响面 × 利用条件 × 认证要求）；需认证/条件苛刻时下调。