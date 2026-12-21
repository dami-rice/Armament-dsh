# R6 收口、测试与清理（CL-1 ~ CL-10、PL-7）

> 工作副本：`armament/framework`；`VERSION` 仍为 `8.3.0`（是否升版待用户拍板）。

## 1. CL-1 reportable 单一真相

- `reporting/edusrc.py` 重构：`evaluate(target, f)` 纯函数实时判定（evidence 存在/安全、三段证据、水洞、PII 阶梯、定级、conclusion）；
  `enrich_findings(target, rows)` 供导出与报告共用；`gate(...)` 写库并调用 `state.export`。
- `state.export_views` 在合并 graph/state 的 findings 后调用 `enrich_findings`，把 `reportable / severity / severity_auto / severity_final / conclusion / gate_json / missing_segments_json` 回写 state.db，再导出 `findings.json`；导出与现算一致，篡改旧字段会在下一次导出被纠正。
- `reporting/base.collect` 也对合并后的 findings 做实时 enrich，`report.py` 不再直接读陈旧 DB 字段。

## 2. CL-2 / CL-3 定级与结论

- 新增 `severity_auto`、`severity_final` 两列（`state` schema 升 `state/v3`，旧库迁移会 `ALTER TABLE` 补列并保留 R5 的 VACUUM 备份机制）。
- `severity_auto` 永不为空（category→severity 映射 + PII bulk 上调一档）；`severity_final` 在可报时取 auto，在不可报时保留原值或回退 auto，不再空串；legacy `severity` 与 `severity_final` 同步。
- `conclusion ∈ vuln | ruled_out | inconclusive`，与 `status` 正交：
  - `ruled_out` → `ruled_out`；
  - `confirmed` 且证据通过 → `vuln`，证据未过 → `inconclusive`；
  - `open_proof_gap` → `inconclusive`。
- `findings.json`、`reporting/generic.py` 的 A 段视图/JSON 均输出 `conclusion / severity_auto / severity_final / missing_segments / reportable_reasons`。

## 3. CL-4 `record --append-evidence`

- `body_api.append_finding_evidence(target, finding_id, items, segments, note, agent)`：
  - `--append-evidence` 值可为 `sink=...` / `entry=...` / `controllability=...`（或 `sink: ...`），合并进 `gate_json.segments`；
  - 也可为 target 内已存在的证据相对路径（经 `target_paths.safe_rel` 校验，去重追加到 `evidence_json`）；
  - `--segment` 可显式补三段之一；追加后调用 `edusrc.gate(write_state=True)` 重算并导出。
- CLI：`body.py --target T record --kind finding --id <fid> --append-evidence ... [--segment ...]`；`--target` 支持后置。
- `reportable=0` 的 finding 在 `findings.json`/`gate`/报告里给出 `missing_segments`、`reportable_reasons`、`missing_fix`，直接说明缺哪一段与怎么补。

## 4. CL-5 `can_close` 新闸门

`body_api.can_close` 在既有硬闸门外新增：

| 阻塞 kind/id | 触发条件 | 解除 |
|---|---|---|
| `campaign` / `campaign-frozen` | `campaign.json.status` 为 `STOPPED`/`DONE` | 恢复 campaign 后重跑 |
| `campaign` / `campaign-stale` | `campaign.status` 判定 `stale` 或 `effective_status=STALE` | tick/reconcile 恢复 |
| `attribution` / `unattributed` | `ledger.stats.unattributed > 0`（探针 attribution=none） | 补 `--intent` / `record-exchange --intent` / `manual` 归属 |
| `coverage` / `class-coverage` | 有 expected test_class 且 `class_gap > 0`（未全部得到 confirmed/ruled_out 判据） | 对 `untested_classes` 补判据 |
| `severity` / `severity-empty` | confirmed finding 的 `severity_final` 仍为空（防御旧行/异常行） | 重跑 `gate`/导出 |

返回值新增 `class_coverage`（`expected_classes/tested_classes/tested_classes_bitmap/classes_total/classes_tested/class_gap/untested_classes/blocked`）、`campaign_blocked`、`campaign_state`、`attribution_blocked`、`severity_blocked`。

## 5. PL-7 按类覆盖位图

- `recon/coverage.py` 新增 `_class_rows(target)`：从 `verdicts.jsonl`（缺 `test_class` 时用 `test_id` 前缀）与 `graph.jsonl` 的 intent payload 统计：
  - `expected_classes`、`tested_classes`、`tested_classes_bitmap`、`class_rows`、`classes_total`、`classes_tested`、`class_gap = 1 - tested/expected`；
  - `confirmed/ruled_out` 计为 tested；`not_applicable`/`open_proof_gap` 不计。
- `oracles/runner.py` 的 verdict 记录补写 `test_class`，保证位图统计不依赖旧日志。
- `recon.py coverage` 输出上述字段；`can_close` 使用同一模块结果。

## 6. CL-6 测试收敛与不变量

- 保留 `tests_v52` + 最近三轮 `tests_v841`（R4）、`tests_v842`（R5）、`tests_v843`（R6）；其余 38 个历史测试包移入 `tests_archive/`。
- `run_suite.py` 自动把 `tests_archive/` 加入 `sys.path`，旧包仍可统一入口运行。
- 新增 `tests_v843/test_sixth_round.py`（24 项）：reportable/severity/conclusion 单一真相、append-evidence、can_close 新闸门、recon/coverage 位图、以及收口不变量（空图→`GRAPH_EMPTY`、证据越界、body 参数进图、graph/recon show 统一、reconcile 拒绝、归档与收敛）。

## 7. CL-7 归档

- `eval/` → `archive/legacy/eval/`；`sidecar/` → `archive/legacy/sidecar/`。顶层保留兼容 shim（`__init__.py` 将 `__path__` 指向归档目录）与 `DEPRECATED.md`；归档脚本的 ROOT 定位改为向上查找 `runtime_env.py`，`run_eval` ground truth、checker 自跳过路径同步兼容归档位置。
- `proto/` 保留但标记 `DEPRECATED.md`（按验收允许“移出或标 DEPRECATED”）。
- `process_guard.validate_argv` 对 `-m` 模块同时识别 framework 根与 `archive/legacy/` 下的模块（保证归档后的 `sidecar.agentd` 仍可启动且仍拒绝外部模块）。

## 8. CL-8 / CL-9 / CL-10

- **CL-8 文档**：`README.md` 增补 R1–R6 变更与测试入口（含归档说明）；`使用说明.md` 新增“17. v8.3.0 工作副本 R1–R6 增补速查”；`SKILL.md` 主循环加入 recon/ingest 入口步骤、`record --append-evidence` 与 `can-close` 新硬闸门说明。
- **CL-9 统一 show**：`recon show` 输出 `unified=true`、`exploration_graph` 摘要与 `source_of`；`body graph show` 输出 `unified=true`、`recon` 摘要与 `source_of`。
- **CL-10 全局参数/selftest_gate**：`_normalize_global_options` 增加 `--target`（子命令后置也可）；`selftest_gate.py` 门禁与 `*_check.py` 发现同时兼容 `eval/` 和 `archive/legacy/eval/`。

## 9. 验收结果（2026-12-16）

| 套件 | 结果 |
|---|---|
| `tests_v843`（R6 定向） | **24 passed / 0 failed** |
| `tests_v842`（R5） | 46 / 0 |
| `tests_v841`（R4） | 35 / 0 |
| `tests_v52`（基础回归） | 342 / 0 |
| `tests_v831/v832/v833/v830`（归档旧包，统一入口复跑） | 43 / 52 / 53 / 29，全 0 failed |
| `scripts/selftest_gate.py` | guardrails / no_direct_http / docs_check / win_file_check / encoding_check 全 OK |

已知限制：

- `VERSION` 仍为 `8.3.0`（待用户拍板）；全量 `selftest.py` 延续用户豁免未跑。
- `proto/` 仍留顶层（仅标 DEPRECATED，未物理移出；旧 `can_close` 的 gate_blockers 仍读 `proto.bridge`，后续大版本再迁）。
- `can_close` 的 `severity-empty` 作为防御性闸门存在；正常导出的 confirmed finding 已被 `severity_auto/severity_final` 兜底非空。
- 旧 `tests_v743/v744/v745` 的 CLI `role hello` 明文 token 断言仍不在活跃基线内。