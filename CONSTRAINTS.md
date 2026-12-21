# 红线（每轮开工必读，不复读不许动手）

## 范围
1. 只打 `targets/<slug>/scope.json` 里 listed 的 host。不在范围 = 不打，一个包都不许发。
2. 靶场（`lab/` 与 XBEN 本地容器）可任意打；真实资产必须由用户明确给出精确范围。
3. 射程边界：不假设同 IP/同厂商/同域名自动在范围内。

## 动作
4. **方法不设限**：GET / 枚举 / 下载 JS / 指纹 / 假数据差分可直接打；mission/constraints 允许的写方法、状态变更、上传/删除与 PoC 变体同样可测，不要只打读方法，授权内其他方法与变体同样可测。
5. **动作边界按授权**：任何增/删/改、上传、状态变更、数据读取/PII，只要在 MISSION 允许的方法集合与 constraints 内就直接做；集合外/未授权才拒绝。不要等人工审批，不要因为动作敏感而自我放弃，按探针工具（probe，经 mproxy 旁路硬闸）与证据链执行（历史 probe.py 仅兼容）。
6. **目标导向收口**：按任务目标与验收标准推进，不因第一次命中就自我停止；授权内可扩线验证利用链与影响面（批量枚举、子集采样、多路径/多方法/横向）。只保留证明所需的最小数据并脱敏，不做与目标无关的无边界破坏。
7. **速率与配额**：速率、并发与配额按 scope/rate_limit/constraints 与框架出口执行（这是硬边界，不在框架外压测或绕框架限速）；在此范围内可并发、批量、连续多方法，不自我限制为单线程。目标侧 WAF/规则拦截可在速率与配额内通过换编码、参数位置、HTTP 方法、路径规范化、请求头与入口绕过测试，不要因一次拦截判死路。
8. **认证与枚举不预设禁令**：弱口令、口令/验证码/账号枚举、目录与参数字典按 mission/constraints 授权执行；可先做判据，也可在配额内做实际验证，不整类放弃，未授权才停。

## 证据
9. 所有 HTTP 请求**必须经 mproxy 旁路硬闸**（curl/Python/浏览器经代理，或运行时 `probe` 工具走 `proxy_http`）；禁止绕过代理直连目标。绕行即视为证据链断裂。`probe.py` 仅作历史兼容出口。
10. 每个 finding 必须有可复现的 req/resp 快照，绑定到 traffic 表。
11. **三态收口**：confirmed / ruled_out / open_proof_gap。`ruled_out` 必须能说清"控制点在何处、在 sink 之前、每条可达路径都生效"；说不全就是 open_proof_gap，不许写成没洞。
12. 版本命中、CVE 匹配、参数"看起来可注入"、代码 diff 推断，**都不算 finding**。

## 收尾
13. 禁用"全部测完 / 确定没洞 / 榨干了"。结尾交覆盖账本三段：测过什么 / 没测什么及原因 / 射程边界。
14. 报告与结论只写入用户指定的目标目录；默认不对外发送。

## 上报
15. 任何 finding 在写"可报/定级"前，必须先跑 `gate.py`（范围→红线→水洞→PII 阶梯→定级）；没有 gate 的 `verdict` 不许说"可上报"。

## 收口门槛
16. 宣布"打不动/无洞"前，尽量覆盖 6 个面（RPC / 认证 / 目录 / HTTP 方法 / 静态备份 / 参数输入），写清测过什么、未测面与原因；不要把未测面写成“无洞”。若目标已达成/预算受限可按覆盖账本收口，不被“必须 6 面”卡死。

## 工具纪律（v0.10）

> v7.5.0：cnebula / EJson 私有协议条目（原 17–20、30）随插件移出主包，已删除；
> 需要时把插件放回同级目录，并用 `probe.py es`（现在固定返回 PLUGIN_NOT_INSTALLED）。

21. **每 20 探针写断点**：`checkpoint.py --target <dir> write --note ... --hypothesis ... --next ...`；上下文压缩后先读同目录 `RESUME.md`/`NEXT.md`，禁止重测 `do_not_retry`。
22. **敏感信息先脱敏**：证据里的 Cookie/Token/Secret 看 `redacted_evidence`；报告只用 `.redacted.txt`，原始 evidence 不分享、不截图、不进对话。
23. **收口前先看原语图**：`primitives.py --target <dir> show`；到 sink 还有路径就是 `open_proof_gap`，不是 `ruled_out`。缺哪条边，就打哪条边。

v0.11 新增（每条对应 2026-11-30 在 target.example 上实测踩到的坑）：

24. **规则层给的动作也要过硬闸**：`hypothesis.py` 产出的 `cmd` 走探针/mproxy 旁路（历史为 `probe.py` 调用）；不得直接给绕过 scope/证据链的 `curl`。
25. **200 ≠ 命中**。任何 200 先看 `fingerprint.wall`（登录页 / 404 模板 / 错误页）。`/probe.jsp`、`/scas/<id>/probe.jsp`、`/.;/probe.jsp`、`/probe.jsp;.css` 在真实目标上全是 200，全是同一张登录页——旧判据把它们当成 12 个落点。`probe verify` / `oracle` 已内置剔墙；肉眼判断前先看 `verdict`，不是 `status`。没登记过的墙用 `probe wall --register` 登记进基线。
26. **账本是记忆，只能由框架出口写**（mproxy 旁路自动记账或兼容 `probe.py`）。`traffic.jsonl` 的追加已改为 `flock + 单次 write`；不要用 `>>` 或别的脚本手工追加——两个进程并发写会粘出 `}{"method"...` 这样的行（2026-11-30 第 652 行）。发现粘连先 `traffic-repair`，再 `fp-backfill` 补指纹，不要静默丢行。
27. **预算是按 intent 分配的硬闸，在出口处强制**（2026-12-16 R9 修正；2026-12-21 记账口径修正）。每个 intent 有独立 `quota_probes`（默认 200，**硬下限 100**；常规侦察 100–150，利用/验证 150–300，利用链 300+），旁路流量与兼容 `probe.py` 出口都按该 intent 的已用+预留检查配额；低于 100 报 `INTENT_BUDGET_TOO_SMALL`。2026-12-21 起配额只扣 mproxy/真实发包的 `usage_kind=actual` 行（`used_actual`）；DSH 原生工具估算与人工补记写 `usage_kind=reported`（`used_reported`），仅用于对照和异常提示，不扣配额。整个渗透测试没有总请求数上限，旧 `scope.max_probes` / `total_probe_ceiling` / `evidence_fetch_max` 仅兼容展示，不再作为全局闸门。`intent dispatch` 强制 `details`≥20 字、`directions`≥3 条、`acceptance`≥8 字，缺一报 `INTENT_TASKBOOK_INCOMPLETE`。接近突破用 `body.py intent budget --id <iid> --extend 100 --reason "<原因>"` 追加；低收益用 `intent pause` / `intent resume`。队列水位目标 `running+claimable >= 在线Worker数+2`；宿主只在有空闲 Worker 或队列覆盖不了在线 Worker 数时唤醒 Planner 补单，全部在忙且队列缓冲足够时返回 `WAIT_WORKER`；有 claimable 且有 idle Worker 只优先唤醒空闲 Worker。`--force` 只给靶场。
28. **不要相信 Bash 回显里的 URL**。工具回显会把 `%XX` 当格式动词打烂（`%3A` → `%!A(MISSING)`），看着像账本坏了，其实文件是好的。判断流量内容一律在 Python 里 `json.loads` 后打印安全字段；文件是否真坏，用 `traffic-repair --dry-run` 的 `unrecoverable` 说话。
29. **先建方法台账再动手**。`primitives.py --target <dir> methods` 列出每个 `服务.方法` 的匿名调用次数与状态分布；`all_400` 里的方法别再盲试，`reachable_200` 里的才是可达面。旧对话在 `loginByCredential_1` 上打了 31 次全 400，就是因为没有这张表。

v0.12/0.13 新增（历史真实目标 RCE 与复测反哺）：

31. **`InstantiationException` = 类存在，不是类不存在**。`class-probe` 必须把 `InstantiationException` 归为 `exists=True/shape_accepted=False`；否则会把 `TiedMapEntry`/`LazyMap`/`InvokerTransformer` 这些真 gadget 类误杀。
32. **配置/状态写按任务目标**。改 `saveConfig` 之类配置前尽量 `getConfig` 留 baseline；能恢复则写后回写原值并 `getConfig` 回读；不能恢复则留证据与说明并在报告中标注。授权内写操作直接做，红线按第 5 条。
33. **非 RCE finding 也进账本**。`FINDINGS.md` 只放技术确认/负结果；报告前仍要 `gate.py`，不要把“接口可达”写成“可利用”。
34. **RCE 证明深度按任务**。可以只证明到 `id`/`whoami`，也可按授权继续做命令执行、文件读写、持久化/横向/权限提升等影响链验证；保留证据，清理/回滚按任务或变更计划执行，不必因“证明即止”自我设限。
35. **源码/文件复核按需要取数**。目标范围内优先确认原始 `.java` 是否存在；没有可按需反编译/读取相关 class、插件 JAR、配置与业务文件来证明 sink 和影响链，敏感值脱敏留证。反编译结果必须标注“CFR 反编译、非原始源码”，保留 class 与反编译文件；源码结论写关键调用链和修复建议。服务器审计日志不删除、不篡改（保证据可信）。
36. **上传原语先看存储后端**。`addAttachment`/文件上传拿到 ID 只证明“可写”，不等于“可落到 webroot”。GridFS、数据库 BLOB、对象存储都不应只靠猜 JSP 路径；从源码确认写入实现和可达 URL 后再用路径证据收口；没有文件系统写入证据时，JSP 执行写 `ruled_out` 或 `open_proof_gap`，也可以继续找其他利用路径（反序列化、配置注入、引用解析等），不能靠字典 0 hit 反推可利用。
37. **调用 `SessionContext.getSession()` 不等于鉴权**。必须检查返回值是否真的用于判断用户/角色/归属；`AttachDownload` 只调用不校验，导致 `/scas/attach` 匿名 IDOR。对象下载/读取可测“无会话 + 低权 + 高权会话”，并可按任务授权抽样/枚举对象；优先自有测试对象，敏感数据只留证明所需并脱敏，不搬走无关附件/PII。
38. **“能读”不能推导“能改”，但可以实测**。IDOR 读面收口后，在 scope/constraints 授权内可继续验证删除、覆盖、替换、状态变更等写面与影响链；可控/自有测试对象优先，破坏性动作留 baseline/恢复方案或证据说明，读面与写面都验证清楚，不要停在读面也不要靠推断。

v0.15 新增（历史真实目标第二入口与嵌套 sink 反哺）：

39. **同一 sink 可能被多个服务接口暴露**。`ILoginService.updateUser_1` 可达，不等于只有它；必须枚举 `I*Service.update*/save*/add*` 和同名方法，按 `NoSuchMethodException` 做负判据。本轮第二个入口是 `IUserManageService.updateUser_1`，请求不带 Cookie 仍进入 `readObject`；默认匿名可达。
40. **嵌套实体 sink 不是“没触发”**。`UMPrincipal.organization.extAttributeData` 走 `Organization.setExtAttributeData`；外层 `extAttributeData` 必须先合法，否则外层 sink 的 `EOFException` 会遮住内层。验证嵌套 sink 时，外层用正常序列化 map，内层放 payload，单独看堆栈落到哪个实体。
41. **服务方法名先收敛，不要盲试**。本轮 `updateOrganization_1` / `updateOrganization` 都是 `NoSuchMethodException`；`updateUser_1` 才命中。一个服务最多试 2–3 个高分候选，后续用源码/接口字符串确认；不要把 `NoSuchMethod` 当成“服务不可达”。
42. **执行证据与回连证据分开记**。`UNIXProcess cannot be cast to Comparable` 只证明 `Runtime.exec` 被调用；webhook 没收到不等于没执行，不能反向写“未利用”。反过来，只有回连没有堆栈也不能证明新入口的 sink 路径。

v0.16 新增（状态真相源与闸门）：

43. **`state.db` 是唯一真相源**。`primitives.json` / `methods.json` / `checkpoint.json` / `state.md` 是导出视图；不要手工改导出物来“修状态”。改状态走 `state.py` 或 `primitives.py` / `checkpoint.py` 的出口，再 `state export`。
44. **报告前先 `state verify`**。它会抓“报告 confirmed、原语图仍 open”“methods 计数不一致”“证据路径不存在”。`verify` 非 0 时不得写“已完成”。
45. **gate 必须能读到 finding**。用 `gate.py --target <dir> --finding-id <id>` 从 `state.db` 读字段并回写 `reportable/severity/gate_json`；手工贴参数只用于临时试算，不作为最终口径。
46. **历史 POST 的方法名从请求证据补**。`traffic.jsonl` 没有 `es_method` 时，`primitives.py sync` 读 `evidence/req/<digest>.txt` 的 EJson `method:"..."`；没有请求证据的旧行记 `?`，不猜。

47. **frontier 只摆候选，不替人判断**。`frontier.py` 默认只读 `state.db`，候选必须带假设、预期信号、预算、停止条件；probe 候选的 budget 不得超过 scope 剩余，写/PoC/批量候选按 scope/constraints 标记授权（scope 内不默认 blocked），`do_not_retry` 命中即不输出。payload 与关键判断由宿主 agent 自主选择，不把整类方法预设为禁止。

48. **核心没有自动发包；sidecar 是可选运行时**。v7.5.0 移除 `loop.py` / `auto_loop.py`；v7.8.1 的 `campaign.py` 是无 LLM 状态机，只维护 run 状态、判定 `DONE/STOPPED/WAITING_*`、输出 `next_actions`，不得直接发包或创建子代理。
    v7.9.1 起的 `sidecar/` 是独立可选运行时：它可以拥有 Planner/Worker/Verifier 循环并调用模型，但**不得直接发 HTTP**；所有执行仍必须经 mproxy 旁路硬闸 / 运行时 `probe` 工具（历史 `probe.py` / `agent_exec.py` 兼容），所有状态仍写 graph/ledger/goals。`campaign.py` 本身仍不调模型、不发包。宿主可以不启用 sidecar，继续用外部 agent 驱动。

    v7.9.2 起，sidecar 模式下的角色 token 必须绑定真实进程 PID；campaign STOPPED/DONE 后禁止发包与补账；mission 预算是唯一合同；非 lab 扩 scope 只按用户明确给出的新范围记录；Verifier 必须与 finder 不同 PID；报告 audit FAIL 默认拒绝出“已完成”版本。

50. **frontier 引擎不认目标节点名**。节点到下一跳的映射只能写在目标目录的 `frontier-profile.json`；`frontier.py` 只生成通用候选类型。没有 profile 的 open 节点走 `review-open:<node>`，不得猜具体利用。
51. **profile 不能变成命令执行面**。`probe-verify` 必须有正预算，探针命令必须走 mproxy 旁路 / 兼容 `probe.py`，`frontier_profile.py` 只做 schema 校验和模板渲染；target pack 写错命令时 frontier 应 blocked，而不是执行。

52. **core 不认目标、不认协议、不认 SRC**。`core/` 只允许 `Target / Action / Observation / PolicyDecision / Executor`；`cnebula`、`easyservice`、`edusrc`、`target.example`、`jsp_exec` 等只能出现在 `adapters/`、`reporting/`、目标数据包或测试夹具里。
53. **EDUSRC 不是框架默认闸门**。`gate.py` 只是兼容入口，真正的定级逻辑在 `reporting/edusrc.py`；换报告平台时换 `reporting/` 插件，不改 `frontier`/`core`。

54. **agent 只提案，不执行**。`agent/` 只能输出 `Proposal`；模型输出的 Action 必须经 `validate_action()`，非法 kind/命令字段丢弃并回落 `RulePlanner`；执行只走 `core.Executor` + adapter。
55. **新目标必须走 target manifest**。新增目标只允许加 `target.json` / `scope.json` / `frontier-profile.json` / adapter / reporting；不允许为此改 `core`、`agent`、`frontier`。
56. **证据落盘前脱敏**。HTTP adapter 写 evidence 时，`Set-Cookie` / `Cookie` / `Authorization` / `X-Api-Key` 等头必须替换为 `[redacted]`；cookie 只记 name，不记 value。
57. **报告插件不回流 core**。generic-json/generic-markdown 与 EDUSRC 都是 `reporting/` 插件；`core`/`agent` 不引用任何平台定级口径。
58. **真实目标只做快照回归**。任何具体目标的节点、payload、报告结论只允许出现在 target pack / evidence / 回归夹具；不允许作为新功能的默认路径。

59. **HTTP 速率闸默认生效**。`Policy` 读取 `scope.rate_limit.min_interval_seconds` 或 `scope.min_gap`，最近 `action-trace.jsonl` 的 HTTP 动作间隔不足时拒绝下一个请求；不能用“重启进程”绕过。
