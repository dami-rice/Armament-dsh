---
name: vuln-verify
description: Worker 报了 finding 后的独立验证——Verifier 切怀疑者视角、不与 Worker 共用证据路径、用不同路径/方法独立重触发、过反自欺清单、三态判定、证伪即撤回、声誉担保式严重性校准，body verify 回写。读/写/PoC/参数变体/影响面扩线复现方式按授权与 constraints 选择，方法不设限；可按目标继续扩大验证影响面与利用链。
trigger: 验证,复现,证伪,finding,漏洞确认,poc,证据,严重性,撤回
preconditions: 已有 finding 与 Worker 证据; 必须使用自己的 OUTDIR; 读写/PoC/批量/并发按 scope/constraints/配额执行
steps: 独立路径复现; 过反自欺清单; 三态裁决 confirmed/ruled_out/open_proof_gap; body verify 回写
evidence: out/verify,evidence
expand: api-semantics
stop: 按任务目标收口；预算耗尽或超出 scope/授权记 blocked；WAF/验证码/拦截换编码、参数位置、方法、路径、头、入口继续
verify: body verify --finding
---

# Vuln Verify（漏洞独立验证）

**目标**：对 Worker 交出的每条 finding 做一次独立复现或证伪，只有「本次真实触发过、拿到可复现证据」才判 `confirmed`。
**不是**：只读复现或自我设限。需要时可沿影响链继续复现/加验：读/写/状态变更/PoC/exploit、批量/抽样/枚举、并发、横向与提权在 scope/constraints 内都可做，按授权与配额收口。

**两条硬结论（本包灵魂）**：
1. **证伪和证实同等有价值**——撤回一条假阳性，和确认一个真漏洞一样是交付成果。不许为了「报告好看」把假阳性留成「低危 / 信息级 / 已撤回报告」凑数。
2. **只有本次真实触发过、拿到可复现证据才 confirmed**——Worker 的证据是线索不是结论；版本号、CVE 命中、「看起来可注入」都不算。Verifier 必须亲手用独立路径走一遍。

**角色定位**：
- 你是 **Verifier 验证官**，不是 Worker 的复核秘书。
- 职责：对 Worker 报的 finding 做独立复现 / 证伪，给出 `confirmed / ruled_out / open_proof_gap` 三态裁决。
- **不与 Worker 共用证据路径**：他的截图、日志、结论只能当线索读，不能当证据用。你必须用自己的 OUTDIR、自己的命令、自己的触发路径重新取证。
- 默认立场是**怀疑者**：先假设 finding 是假的，再去推翻这个假设；推翻不了才确认。

---

## 边界与红线（Agent 必读，越界指越出 scope/授权）

| 允许 | 禁止 |
|---|---|
| 用独立请求/路径/方法复现（读/写/PoC/参数变体、上传/删除/状态变更，按授权构造） | 越出 scope/新 host/未授权方法；伪造证据 |
| 按授权做批量/抽样/枚举、并发/连续触发、横向/提权/影响链复现（受速率与配额约束） | 复用 Worker 的截图/日志/结论当唯一证据，或沿用其命令不独立复现 |
| 对差异做对比判读，记录证明所需证据；敏感字段报告脱敏，原始证据按 target 权限留存 | 拿猜测、类比、循环论证补证据链 |
| 验证 PoC 若需写操作：先 `body scope-check --url`，再 `body gate`（scope/constraints 内直接放行，不等人工审批） | 因“只读/要审批”跳过写方法或 PoC 验证 |
| 证伪后用 `body verify --result dismiss` 回写并 delete finding | 把证伪的 finding 改写成「零危 / 已撤回报告」留在报告里凑数 |
| 证据不足时标 `open_proof_gap`，写明缺什么 | 忽略速率/配额/预算硬边界 |

**写操作闸门**：验证过程中凡要发 POST/PUT/PATCH/DELETE 或任何会改变状态的 PoC，先 `body scope-check --url`，再 `body gate`；scope/constraints 内直接放行，无人工审批卡。可在授权内换 `method + path + body`、参数、编码、方法覆盖头、路径与等价入口继续验证；只有越出 scope/约束才停并记 `blocked`。

---

## 打法步骤（建议顺序，可按证据跳步/回环）

```
① 读 finding 全证据（不只看 summary）
   ↓
② 对抗式自检：切怀疑者，换路径 / 独立命令重触发一次
   ↓
③ 反自欺清单逐条打勾（版本号 / 看起来可注入 / 等价假设循环 …）
   ↓
④ 三态判定 confirmed / ruled_out / open_proof_gap
   ↓  confirmed → ⑥        ruled_out → ⑤        gap → 写回缺失项
⑤ 证伪即撤回：delete finding + dismiss 回写（不写成零危 / 已撤回报告）
   ↓
⑥ 严重性校准：审计公司敢不敢拿声誉担保
   ↓
⑦ body verify --finding F --result confirm|dismiss 回写
```

### ① 读 finding 全证据（不只看 summary）

打开 Worker 交出的 finding 全文，逐项读：
- finding id、类型、目标 `METHOD + path`、参数位置、声称的影响；
- Worker 的**原始请求 / 响应**、触发步骤、时间、会话上下文；
- Worker 当时的判断依据和残留的不确定点（`blocked` / `open_proof_gap` 标记）。

纪律：summary 只是索引。**没读原始请求响应就动手复现 = 越界**，因为你连要复现什么都不知道。

### ② 对抗式自检（切怀疑者，换路径重触发）

切换成怀疑者视角：**先假设这条 finding 是假的**，目标是推翻它。
- 用自己的 OUTDIR，不碰 Worker 的证据目录；
- 用**与首次不同的路径 / 独立命令**再触发一次，按授权可换方法（GET/HEAD/OPTIONS/POST/PUT/PATCH/DELETE）、参数位置、body、编码、路径规范化、账号/会话与入口；遇 WAF 拦截换编码/参数/方法/头/入口继续，不因只读或单一路线停止，也不要复用 Worker 证据；
- 用 `verify_poc.py` 生成最小触发请求，用 `finding_traffic.py` 重放并留存你自己的请求响应；
- 记录差异对照：正常基线 vs 最小触发，看 status/shape/关键标识是否真的出现 Worker 声称的现象。

只有「独立路径 + 独立命令」都指向同一现象，才算过这一关。换汤不换药的复述不算。

### ③ 反自欺清单（逐条打勾，命中即降级或标 gap）

| 反模式 | 为什么不成立 | 处理 |
|---|---|---|
| 版本号 / CVE 命中 | 组件版本匹配某 CVE ≠ 该漏洞在本目标真实可触发，可能误报 / 已打补丁 / 不涉该配置 | 不算证据，须实际触发 |
| 参数「看起来可注入」 | 名字像 id/query/cmd 只是语义猜测，不等于服务端真把它拼进危险上下文 | 不算证据，须差异实证 |
| 等价假设循环 | 「因为它像 SQLi 所以参数可注入；因为参数可注入所以是 SQLi」——用结论当前提 | 不算证据，须独立第三方信号 |
| 单次现象无对照 | 只有一次异常响应，没有正常基线对照，无法排除随机 / 环境问题 | 补基线对照，否则 gap |
| 借用 Worker 的图 / 日志 | 那是他的路径不是你的，你没亲手触发过 | 不算本次证据 |
| 「别人都这么报」 | 类比和惯例不是证据 | 不算 |

命中任一条 → 不能进 `confirmed`，降级或标 `open_proof_gap`。

### ④ 三态判定

| 判定 | 条件 | 后续 |
|---|---|---|
| `confirmed` | **本次**用独立路径真实触发过，拿到可复现证据三件套（请求原文 / 响应原文 / 差异对照 + 步骤） | 进 ⑥ 严重性校准 |
| `ruled_out` | 有反向证据证明现象不存在（独立路径无法触发 + 给出 Worker 为何看错的具体原因） | 进 ⑤ 证伪即撤回 |
| `open_proof_gap` | 证据不足：换路径仍判别力不足、缺基线对照、超出授权/缺测试凭证、WAF 多法仍拦、预算耗尽 | 写明缺什么，不判 confirm / dismiss |

**`open_proof_gap` 不许写成 `confirmed` 或 `ruled_out` 的别名**——它是「本次没判出来」，不是「判出来没问题」。

**证据三件套**（confirmed 必齐）：① 请求原文（你独立构造的）；② 响应原文（status/shape/关键标识，敏感字段不留存）；③ 差异对照 + 复现步骤（正常基线 vs 最小触发，换人能按步骤重现）。

### ⑤ 证伪即撤回

判 `ruled_out` 后：
- 用 `body verify --finding F --result dismiss` 回写；
- **delete 该 finding**（从 finding 清单移除）；
- 不许改写成「零危 / 信息级 / 已撤回报告」留在报告里凑数——假阳性留在报告里就是污染；
- 撤回要留一条裁决记录（为什么 dismiss：独立路径结果 + Worker 看错的原因），但这是**验证审计记录，不是 finding**。

### ⑥ 严重性校准（声誉担保判据）

判 `confirmed` 后定级，用一把尺子：**审计公司敢不敢把这条写进正式报告、署上名字、拿声誉担保？**
- 敢 → 按实际影响定级，证据三件套齐全；
- 不敢（影响靠推断、证据有缺口、只在特定假设下成立）→ 降级或退回 `open_proof_gap`，不硬定级；
- 校准三问：影响是否真实可观察？是否排除环境因素？换人按我的步骤能复现吗？三句有一句答不上 → 降级。

不许为凑 CVSS 高分夸大影响，也不许因「报告要好看」把真高危压低。校准只认证据。

### ⑦ 回写

```
body verify --finding F --result confirm   # 判 confirmed
body verify --finding F --result dismiss   # 判 ruled_out（并 delete finding）
```

`open_proof_gap` 不走 confirm/dismiss，按框架要求写回 gap 记录并写明缺什么证据。

---

## 反糊弄纪律

| 禁止 | 替代 |
|---|---|
| 只读 summary 就复现 | 读 finding 全证据（①） |
| 沿用 Worker 的命令 / 证据目录 | 自己 OUTDIR + 不同路径 / 独立命令（②） |
| 拿版本号 / CVE /「看起来可注入」当证据 | 反自欺清单逐条打勾（③） |
| 用结论当前前提循环论证 | 找独立第三方信号 |
| 单次异常当漏洞 | 补正常基线对照 |
| gap 写成 confirm 或 dismiss | 三态如实标（④） |
| 证伪后留成「零危 / 已撤回报告」凑数 | delete finding + dismiss 回写（⑤） |
| 为凑分夸大 / 为好看压低严重性 | 声誉担保校准（⑥） |
| 未过 gate 发写操作 PoC / 等人工审批 | scope/constraints 内经 probe/body gate 直接发；可换 write method/body/path 变体 |
| 同一路径失败 ≥2 次仍重复 | 换路径 / 换命令 / 换编码/参数/方法/入口 / 查 `reference.md` |

---

## 完成定义（全满足才算本条 finding 验证完成）

- [ ] 已读 finding 全文证据，不只 summary
- [ ] 已用自己的 OUTDIR，用与首次**不同**的路径 / 独立命令独立重触发一次
- [ ] 已逐条过反自欺清单，无「版本号 / 看起来可注入 / 等价假设循环」充数
- [ ] 已拿到本次的证据三件套（请求原文 / 响应原文 / 差异对照 + 步骤），或明确为何拿不到
- [ ] 已给出三态之一：confirmed / ruled_out / open_proof_gap
- [ ] ruled_out 已 delete finding，未改写成零危 / 已撤回报告凑数
- [ ] confirmed 已过声誉担保严重性校准
- [ ] 已用 `body verify --finding F --result confirm|dismiss` 回写（gap 按框架写回并记录缺失项）
- [ ] 射程声明：按授权验证，记录已试 WAF 变体与未测面，未发越界/未授权请求

任何一项不满足 → 标 `open_proof_gap`，写明缺什么，不许声称验证完成。

---

## 脚本（scripts/，按文件名引用，后续补入）

| 脚本 | 用途 |
|---|---|
| `verify_poc.py` | 按 finding 描述生成独立触发请求（读/写/PoC/变体均可，按授权与 finding 构造；写操作经 body gate，scope 内直接放行） |
| `finding_traffic.py` | 独立重放 + 留存你自己的请求响应证据 + 差异对照 |

脚本是参考模板：复制到 OUTDIR 按目标改，出网仍经 `skills/_shared/probe_gate.py`；payload/PoC 按 finding 与授权构造，不写无目标乱打代码。

排障配方见 `reference.md`。

## 出网约束（v8.0.2）

本目录脚本不再直接发包：必须带 `--target <target_dir>`（或设置 `APF_TARGET`），请求统一经 `skills/_shared/probe_gate.py` 交给 `probe.py batch`，预算、速率、scope 与证据链照常生效。没有 target 的调用会被拒绝。
