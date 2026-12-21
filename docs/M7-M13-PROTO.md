# M1 + M7–M13 能力说明（已并入 skill 8.1.0 本体）

本 skill 框架在 `proto/` 下实现 M1 recorder 与 M7–M13 及其补充约束 6–8；默认发包/记账路径为 mproxy 旁路（`capture/guard.py` 硬闸），`probe.py` 仅历史兼容，不改 8.0.7 主路径语义。v8.1.0 已补 M3 浏览器走查（`browser/runner.py` + `browser/bib_bridge.py`）、M4 权限矩阵（`permission.py` / `proto/permission.py`）、M5 三闸新增检查项、M6 can-close 合并三闸；授权引用/七问核查、业务链正确性判定、长时自主运行仍不做。

M1 recorder 是 inventory/旁路账本的输入：运行时 `probe` 工具经 mproxy 旁路生成正式证据；历史 `probe.py` 路径仍走 ledger + verify。

## 启动

先造一个不联网的 demo target：

```bash
python -m proto.demo_target --target D:\Temp\proto-demo
python -m proto.cli --target D:\Temp\proto-demo gate check --gate breadth --actor Worker
python -m proto.cli --target D:\Temp\proto-demo report build
```

真实 target 的启动：

```bash
python -m proto.cli --target T bootstrap
python -m proto.cli --target T gate check --gate breadth --actor Worker
python -m proto.cli --target T queue next --limit 1
python -m proto.cli --target T role health
python -m proto.cli --target T role heartbeat --token <lease-token>
python -m proto.cli --target T mission resume
python -m proto.cli --target T report build
```

`T` 是 target 目录。所有命令输出 JSON；`proto` 是旁路 CLI，不经过 `body.py` 的 role token 闸门，因此适合先在 skill 本体里测能力，再决定是否接主路径。

## M1 recorder

```bash
python -m proto.cli --target T recorder start --port 18080
python -m proto.cli --target T recorder status
# 浏览器代理指到 127.0.0.1:18080，把 8081 点一遍
python -m proto.cli --target T recorder stop
python -m proto.cli --target T inventory build
python -m proto.cli --target T queue build
```

本机 Chrome/Edge 走 localhost 时默认绕过系统代理，需要显式把 loopback 也代理进去：

```powershell
chrome.exe --proxy-server="http://127.0.0.1:18080" --proxy-bypass-list="<-loopback>" --user-data-dir="$env:TEMP\apf-rec"
```

首次 HTTPS 需要信任 target 目录下的 `inventory/proxy-logs/mitm-conf/mitmproxy-ca-cert.cer`（HTTP 不需要）。`recorder status` 的 `flows`/`unique_urls` 增长后，再 `inventory build`；`url_index.jsonl` 是 recorder 的原生产物，`inventory build` 会合并去重。

没有代理环境时可用浏览器 DevTools 导出 HAR，再 `recorder ingest --har file.har` 回放进 inventory（只做采集，不是正式证据）。

## 文件地图

| 模块 | 能力 | 关键落盘 |
|---|---|---|
| `proto/recorder.py` | M1：mitmproxy 子进程 start/stop/status、HAR 回退导入 | `inventory/proxy-logs/recorder.json`、`mitm.log` |
| `proto/mitm_addon.py` | M1：只记流量元数据，不落 cookie/header/body | `inventory/proxy-logs/url_index.jsonl`、`flows.jsonl` |
| `proto/inventory.py` | M2 轻量版：代理日志/流量/图 → URL 清单 | `inventory/url-inventory.json`、`inventory/mining-scope.json` |
| `proto/queue.py` | M7/M10：URL×参数 intent、优先级、≤3 原子领取、三元组 record | `intent-queue.json`、`intent-records.jsonl`、`tmp/{url_id}-{intent_id}` |
| `proto/roles.py` | M8：角色定义落盘、lease/TTL 20% 续租、respawn、health | `roles/{slot}.json`、`roles/leases.json` |
| `proto/gates.py` | M9 + 约束 6/7：三闸 check、ack、Leader sign | `gates.json` |
| `proto/bypass.py` | M11：filtered 分组、≤5 URL/批、手法复用、2 批无突破转 residual | `bypass-list.json`、`bypass-techniques.json`、`bypass-records.jsonl` |
| `proto/mission_ext.py` | M12：work_guidelines、security_level、phase | `mission.json` |
| `proto/report.py` | M13：真实门禁退出态 + 残余缺口 + 修复建议 | `reports/final-report.md/.html` |

## 输入契约

- `inventory/proxy-logs/url_index.jsonl`：每行至少 `url`；可选 `methods/category/content_types/params/param_names/request_count`。没有代理日志时回退 `traffic.jsonl` / `graph.jsonl`。
- `threats.jsonl`：`url` 或 `related_objects[].url` 用于 threat_linked 优先；`verification_status` 用于收敛闸。
- `auth/sessions.json`：list 或 `{sessions:[...]}`；槽位名以 `admin`、`merchant` 开头，`session_valid`/`valid`/`status` 任一表示有效性。
- `evidence/permission/{url_id}.json` 或 `evidence/permission-matrix.json`：page/api 的权限矩阵覆盖。
- `vuln-matrix/{url_id}.json`：`entries[]`，每行 `url_id/param/status/test_class`；`status=filtered` 进入 bypass。
- `graph.jsonl`：`kind=finding` 节点，`payload.verification.result` 用于 verifier 覆盖。
- `mission.json`：`budget_limit`（或 `max_probes`）用于预算 60% 和 bypass 20% 池。

## 关键语义

1. **M7 优先级**：threat_linked → 有参数（每批≤5 URL）→ 无参数（每批≤15 URL）；intent 从 inventory 派生，不从 finding 派生。`chain_hint` 只含 URL/参数和“不要读结论”的提示，不含 finding 文本。
2. **约束 8**：`record_result` 校验 `(intent_id,url_id,param)` 必须属于该批次和该 URL 的参数集合；重复三元组直接拒绝。
3. **M8**：`maybe_refresh` 在剩余 TTL≤20% 时换新 lease；`respawn` 从 `roles/{slot}.json` 的 prompt/policy 重建，不依赖实体 id。
4. **M9**：`gate check` 任何 actor 可跑；`sign` 只接受 `Leader*`，前置为三闸 `blocking_count==0`、role health ok、verifier 覆盖、预算≥60%。`SESSION_GAP` 可 `precondition_unmet`；矩阵/字段/格式类不可 ack。
5. **M10**：claim 用 `queue.lock` 的 O_EXCL 文件锁；worker 只能是 `worker-1..3`；同一 worker 同时只持一个 URL；tmp 文件名 `{url_id}-{intent_id}`。
6. **M11**：bypass 预算默认取 `mission.budget_limit * 0.20`；`result=filtered` 必须带 `evidence`；成功手法写入 `bypass-techniques.json`，后续同类型批次可读；连续 2 批无突破的剩余批次转 `accepted_residual`。
7. **M12**：`mission.json` 存 `work_guidelines` 原文、`security_level`、`phase` 和 `phase_history`；`advance` 只能顺序推进并校验前置门禁；`resume` 给下一步。
8. **M13**：报告状态只来自 `gates.json` 的真实 `status/blocking_count`；未检查完为 `INCOMPLETE`，有 blocking 为 `BLOCKED`，有残余为 `PASS_WITH_RESIDUAL`，全绿才 `PASS`。

## 定向测试

```bash
python -m proto.test_proto
python -m proto.test_recorder
```

当前 8 项 M7–M13 定向测试 + 3 项 recorder 单元测试（HAR 元数据、HAR→inventory、未启动 status）。mitmproxy 实机启动与代理抓流另做手工冒烟，不作为单元测试。

## 已知边界

- M1 recorder 已实现（mitmproxy + HAR 回退），但 M3 浏览器走查、M4 完整权限探测、M5 原始三闸采集未实现；本 skill 用文件输入契约代替，不冒充已实现。
- M1 只记录 URL/method/status/参数/大小，不落 cookie/header/body；录制流量不是正式证据，正式 finding 仍要走 `probe.py` + ledger + verify。
- `proto` 是旁路 CLI，不经过 `body.py` 的 role token/角色白名单；接入主路径前不要把它当生产入口。
- 报告 HTML 是纯标准库字符串渲染，不依赖前端模板。
- `proto` 是旁路，不会因测试通过自动进入主路径；是否提交/替换由用户决定。
