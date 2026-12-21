# R7：灵巧框架 —— 宿主工具采集、覆盖三层与 host next 契约

> v8.4.4 工作副本 R7。目标：**框架瘦成“规则 + 记账 + 闸门”，工具还给宿主 agent。**

## 1. 设计边界

- agent 用宿主指定的工具；未指定时可用 curl、浏览器、DevTools、Kali 等本机可用工具做侦察。
- 框架不要求 agent 一定用 `recon.py crawl`；crawl 降级为可选 bootstrap/兜底。
- **侦察流量**（浏览器/curl/HAR）只作观察面输入，不是正式 finding 证据。
- **验证流量**（用于坐实漏洞、写 finding）默认经 mproxy 旁路（运行时 `probe` 工具走 `proxy_http`，任意 curl/Python/浏览器经代理）或 `body.py record-exchange`；正式证据必须经 ledger + evidence 封签 + verify（`probe.py send/batch` 仅历史兼容）。

```
宿主 agent（浏览器 / curl / Kali / 自选工具）
        │
        ├─ 侦察流量 → capture.py（mproxy / HAR）
        │                → inventory/proxy-logs/{flows,params}
        │                → recon.py ingest
        │                → recon/graph.json（source=capture/*, tags=capture-observed）
        │                → recon.py coverage（observed 层）
        │
        └─ 验证流量 → mproxy 旁路 / probe 工具 / body.py record-exchange
                         → traffic + probe-ledger + evidence 封签
                         → coverage（tested / verified 层）
```

## 2. 流量采集：mproxy（mitmproxy）接入主路径

`capture/` 是原 `proto/recorder.py` 的升级主路径实现；`proto/recorder.py` 仅保留兼容 shim。

### 2.1 启动代理抓浏览器/curl

```bash
python capture.py --target T start --port 18080
python capture.py --target T status
# 浏览器/curl 指向 http://127.0.0.1:18080；localhost 需显式绕过设置
# Chrome: --proxy-server="http://127.0.0.1:18080" --proxy-bypass-list="<-loopback>"
python capture.py --target T stop
python recon.py ingest --target T
python recon.py coverage --target T
```

- HTTPS 首次需要信任 `inventory/proxy-logs/mitm-conf/mitmproxy-ca-cert.cer`。
- 依赖 `mitmdump`（mitmproxy 安装后可用）；没有 mitmproxy 时用 HAR 回退。
- 落盘：`flows.jsonl`、`url_index.jsonl`、`failed_index.jsonl`、`params/{URLID}.json`、`requests/{URLID}.log`。
- 红线：不落 cookie / authorization / token / body 原文；响应只留前 200B 且过 `redact.py`；参数样例脱敏。

### 2.2 HAR 回退

```bash
python capture.py --target T ingest --har flow.har
# 默认随后自动 recon.py ingest；--no-recon 只导入 capture 日志
```

DevTools 导出 HAR、curl/代理导出 HAR 都可以走同一入口；也可兼容旧 `python -m proto.cli --target T recorder ingest --har flow.har`。

### 2.3 capture → recon 合并规则

`recon.ingest` 读取 `inventory/proxy-logs/flows.jsonl`（缺失时回退 `url_index.jsonl` + `failed_index.jsonl`）：

- 只接收 `scope.hosts` 内的 URL；范围外进 `out_of_scope_refs`；
- 404 不生成假 endpoint；
- endpoint `source=capture/har` 或 `capture/mproxy`，tag `capture-observed`；
- 参数按 `params/{URLID}.json` 的 `source` 映射：`query→query`，`form/json/multipart→body` 并写 `body_format/content_type`；
- 采集到的 body 参数没有 `body_template`，oracle 会按 not_applicable 处理，不冒充已测；需要测试时由 Worker 用 `probe.py` 重放真实请求 / `record-exchange` 补证。

## 3. 覆盖度三层 + 外部期望面

`recon.py coverage` 保留原 `endpoints_*/params_*` 字段，并新增：

- `layers.observed`：侦察图已发现/入库的端点与参数（含 `ledger_reached`，不代表测过）；
- `layers.tested`：至少一个参数有 `confirmed/ruled_out` 判据的端点/参数/测试类；
- `layers.verified`：`graph.jsonl` 中 `verification.result=confirm` 的 finding 覆盖；
- `expected_source`：`expected_classes` 来自 `planned`（intent.test_class）、`verdicts`、`external`；
- `blind_spots`：例如未提供外部期望面、参数无判据等提示。

外部期望面文件（可选，人工/指纹/任务书提供）：

```json
{"schema": "expected-surface/v1", "expected_classes": ["sqli", "xss", "ssrf"]}
```

放在 `target/expected-surface.json` 或 `target/recon/expected-surface.json`。`class_gap` 的分母 = planned ∪ verdicts ∪ external，避免 Planner 没想到的类不进分母。

## 4. host next 契约与按需执行

- `host next` 仍然是唯一调度入口：返回一条 `next_action`，宿主执行 `command_argv` / `msg_argv` 后再下一轮。
- 每条动作附 `post_check`：`expect` + `snapshot_before`（endpoints/params/roles/campaign_tick/can_close）。
- 每次 `host next` 写 `.host-actions.jsonl` 收据、`.host-action-state.json` 同态计数；同一动作连续同态达到阈值时，动作带 `stalled=true`、`stalled_reason=ACTION_NOT_TAKEN`（阈值可用 `APF_HOST_STALL_N` 覆盖；`WAIT/REPORT_TO_USER/DONE/STOPPED` 不参与停滞标记）。
- 候选增加 `suggested_intent` 结构（`candidate_id/summary/test_class/why/command`）；`WAKE_PLANNER` 带 `candidates_preview` 与 `suggested_dispatch`，降低漏派/乱派。

### 按需触发，但触发后必须可验证

| 阶段 | 触发条件 | 必须产物/后置 |
|---|---|---|
| 建 target / mission | 新任务 | scope/mission/goals/constraints 落盘 |
| 角色 / bootstrap | `host next` 给 CREATE_* / WAIT | 角色收据就位 |
| recon capture/ingest | 空图、`NO_CANDIDATES` 或新流量 | graph endpoints/params 变化 |
| Planner dispatch | open goals/候选可用 | open/running intent |
| Worker claim / probe | open intent | ledger/traffic/evidence 账本行 |
| record / append-evidence | 有结论、缺三段证据 | findings + reportable/severity/conclusion |
| Verifier | confirmed finding | 独立复核证据与结论 |
| can_close / report | 准备收口 | 硬闸门通过或 residual 报告 |

不是全部机械化执行；但该执行时跳过，会在下一轮 `post_check`/`ACTION_NOT_TAKEN` 或 `can_close` 硬阻塞里被点名。

## 5. 不改的东西

- mproxy 旁路（`capture/guard.py` 硬闸）是默认发包/记账路径；`record-exchange` 继续作为外部请求标准补账入口；`probe.py` 仅历史兼容；
- 录制流量不是正式 finding 证据；
- `VERSION` 仍按约定不擅自升版。