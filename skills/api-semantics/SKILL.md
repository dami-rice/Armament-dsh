---
name: api-semantics
description: 对已发现的 API 端点做语义与认证/授权边界测试——端点基线、未文档化兄弟方法、剥 token/重放/构造 token、内容协商、两账号差分、写方法/枚举/影响面验证与覆盖账本。读/写方法在 scope/constraints 内放行，不设只读/爆破/exploit 禁令；WAF 拦截换变体继续。
trigger: api,接口,语义,兄弟方法,content negotiation,认证边界,参数,openapi,swagger
preconditions: 已有 recon-web 交出的端点清单; 两账号差分可用用户提供或授权内测试账号; 读写/批量/枚举按 scope/constraints/配额执行
steps: 端点基线; 未文档化兄弟方法与写方法; 剥 token/重放/构造测试 token; Accept 内容协商; 两账号差分; 参数/资源枚举与覆盖账本
evidence: out/api-semantic.json,out/authz-diff.json
expand: vuln-verify,auth-bypass
stop: 预算耗尽或越出 scope/授权才 blocked; WAF/403/429/拦截换编码、参数位置、方法、路径、头、入口继续
verify: body skill check --package api-semantics
---

# API Semantics（API 语义与边界测试）

**目标**：把 recon-web / auth-bypass 交出的每个 `METHOD + path` 画成语义画像——接受什么、认谁、返回什么形状、边界在哪；发现写/越权/参数处理差异后，按授权继续验证到可利用或影响面收口。

**不是**：只读观察或自我设限。本包可做注入、认证/授权绕过、写方法/状态变更、批量枚举、两账号差分、PoC 与影响面扩线；按 scope/constraints/预算/速率执行，不预设爆破/exploit/拖数据禁令。

**两条硬结论（本包灵魂）**：
1. **spec 未文档化的写方法也要实测**——接口文档只是线索，不是边界；`Allow` 头、405、框架默认路由可能暴露文档没写的方法，scope/constraints 内直接验证，不等人工审批。
2. **两账号差分是授权漏洞的黄金判据**——同一资源 id 换账号拿到同样数据，比“看起来可越权”的猜测硬；用户提供或授权内测试账号都可自动做，没有差分证据就不许报 BOLA/IDOR。

---

## 边界与红线（Agent 必读，越界指越出 scope/授权）

| 允许 | 禁止 |
|---|---|
| GET/HEAD/OPTIONS 与 scope/constraints 内的 POST/PUT/PATCH/DELETE、上传、删除、状态变更与 PoC 直接经 probe/body gate 执行 | 越出 scope/新 host/未授权方法；等人工审批或因“只读”跳过写方法 |
| 目录/参数/资源 id 枚举、批量/抽样、并发测试按配额与速率执行；WAF 拦截换编码/参数/方法/入口 | 把猜测/失败基线写成 confirmed 漏洞；伪造证据 |
| 剥 token/重放/替换/构造测试 token，测过期/签名/角色/作用域 | 用无授权的第三方真实账号/数据 |
| 改 `Accept` 头/Content-Type/参数位置做差分；按目标保存证明所需证据，敏感字段脱敏 | 忽略速率/配额/预算硬边界 |
| 用用户提供或授权内自建 A/B 测试账号自动做两账号差分，对指定或可控资源抽样/枚举 | 没差分证据就声称授权边界测完 |
| 用 `body record --intent N` 把结论写回探索图 | 无证据就声称“测完” |

**写方法闸门**：先 `body scope-check --url`，再 `body gate` 过 body gate。scope/constraints 内直接放行（无人工审批卡），按授权可换 `method + path + body` 与兄弟端点继续验证；越出 scope/约束才停。遇到需要写方法才能确认的情形，直接做，不要记 blocked。

---

## 打法步骤（建议顺序，可按证据跳步/回环）

```
Phase 1  端点基线 → 每个 METHOD+path 的 status/shape/auth 要求
   ↓
Phase 2  未文档化兄弟方法与写方法 → HEAD/OPTIONS/Allow/405 + scope 内写方法实测
   ↓
Phase 3  剥 token/重放/替换/构造测试 token → 判认证缺失/绕过/签名或角色校验缺口
   ↓
Phase 4  内容协商与参数变体 → Accept/Content-Type/参数位置/编码/HTTP 方法差分
   ↓
Phase 5  两账号差分 → 用户提供或授权内测试账号，判 BOLA/IDOR；授权内可枚举/抽样
   ↓
Phase 6  影响面与覆盖账本 → 写/枚举/注入/PoC 扩线；逐 METHOD+path 标 tested/blocked/gap + 三段式
```

### Phase 1 · 端点基线（baseline）

对每个端点发正常请求（优先文档方法，未知用 GET）：
- status/shape/auth 要求（带 token vs 不带 token）
- headers：Content-Type、Server、WWW-Authenticate、Allow、Set-Cookie
- 方法语义与参数候选

纪律：记录证明所需字段，敏感值脱敏；可以并发/批量，但受 scope.rate_limit 与配额约束。

### Phase 2 · 未文档化兄弟方法与写方法实测

1. **HEAD**：看 200/Content-Length 与 GET 一致 → 框架默认支持 HEAD。
2. **OPTIONS**：看 `Allow` / `Access-Control-Allow-Methods` → 方法白名单。
3. **405 的 Allow 头**：对可疑方法发请求，405 的 `Allow` 反推路由支持的方法。
4. **写方法实测**：凡从 Allow/405/框架默认/源码/参数 clues 推出的 POST/PUT/PATCH/DELETE，在 scope/constraints 内经 `body scope-check` + `body gate` 直接发并比对响应；可换 `method + path + body`、参数位置、Content-Type、方法覆盖头与兄弟端点。
5. **WAF/403/406/429**：换 URL/双重/Unicode/大小写编码、query/body/header/cookie 参数位置、路径规范化、请求头、等价入口继续，多种变体仍被拦才记 blocked_by=waf。

判读：方法返回 400/401/403（而非 404/405）→ 路由有映射，只是参数/权限/格式不满足，继续换变体与参数找可利用点。

### Phase 3 · token 边界（读/写方法都可测）

- 原样重放基线请求，剥掉 `Authorization`/`Cookie`/session 头看认证缺失；
- 重放/替换/构造测试 token：改角色字段、过期、签名、大小写、空 token、双 token、Header 位置；
- 对比 status/shape/关键字段：200 与基线一致 → 认证缺失候选；401/403 → 认证在位或权限差异；302 登录页 → 前端/网关门；200 空/脱敏 → 记 `open_proof_gap` 或继续深挖；
- 有测试 token/账号可反复换变体与编码，按速率/配额控制，不因第一次 401/403 停止。

### Phase 4 · 内容协商与参数/方法变体

- 轮换 `Accept`：application/json vs xml、vendor 版本、text/html、`*/*` 看 status/shape/header 差异；
- Content-Type：form/json/multipart/text 交叉，参数位置 query/body/header/cookie；
- HTTP 方法：GET/POST/PUT/PATCH/DELETE/方法覆盖头 `X-HTTP-Method-Override`；
- 差异只说明服务端分路；拿到可复现版本/格式/组件/数据证据才升级 finding。

### Phase 5 · 两账号差分与资源枚举判 IDOR/BOLA

**前置**：用户提供 A/B 测试凭据，或授权内自建/使用两个测试账号并指定可控资源 id。Agent 可直接自动做。

对每个指定或可控 id：A 带自己凭证请求一次，B 带自己凭证请求同一 id 一次，对比 status 与关键字段：
- 200 且关键字段与 A 一致 → BOLA/IDOR 候选 finding，附两份请求响应证据；
- 403/404 → 授权边界在位；
- 200 但字段子集 → 部分授权/字段级差异，记为线索继续扩线。

授权内可批量/抽样枚举 id 与对象；优先自有测试对象，敏感数据只留证明所需并脱敏，不搬走无关数据。无测试账号/凭证才记 `blocked`（`blocked_by=auth`）。

### Phase 6 · 覆盖账本

每个 `METHOD + path` 落到三态之一：
- `tested`：完成判别，有证据；
- `blocked`：被 scope/约束/预算/多法 WAF 挡住，写明卡在哪、已试什么；
- `open_proof_gap`：发了请求但判别力不足，写明缺什么证据。

结尾按三段式交账：**测过什么 / 没测什么+为什么 / 射程边界**。禁用“确定没洞”式空话。

---

## 反糊弄纪律

| 禁止 | 替代 |
|---|---|
| 拿 spec 当边界，声称没写的方法不存在 | HEAD/OPTIONS/405 Allow + scope 内写方法实测 |
| 一次 401 就认定认证完备 | 剥 token/重放/构造测试 token + 兄弟方法交叉验证 |
| "参数看起来像 id"就报 IDOR | 两账号差分实证；无差分标 `open_proof_gap` |
| 等人工审批/只读导致写方法 PoC 不发 | scope/constraints 内经 probe/body gate 直接发、换变体 |
| 把 Accept/200 差异本身当漏洞 | 只记线索，拿到版本/组件/数据/越权证据再升级 |
| 同一命令失败 ≥2 次仍重复 | 换策略：读响应头/换编码/换参数/换入口/查 reference.md |
| 没差分证据就声称授权边界测完 | 按完成定义补证或标 `open_proof_gap` |

---

## 完成定义（全满足才算本包完成）

- [ ] 基线：每个 `METHOD + path` 都有 status/shape/auth 要求记录
- [ ] 兄弟方法：HEAD/OPTIONS/Allow 已跑；spec 外写方法已在 scope/constraints 内实测或写明遮蔽原因
- [ ] token：剥除/重放/构造测试 token 完成，认证“在位/缺失/判别力不足”三态已定
- [ ] 内容协商与参数/方法变体：Accept/Content-Type/参数位置/方法差异已测并记证据
- [ ] 两账号差分：用户提供或授权内测试账号已做；缺凭证标 `blocked_by=auth`
- [ ] WAF/403/429/拦截已尝试多方法变体并记录
- [ ] 覆盖账本：每个 `METHOD + path` 标 `tested`/`blocked`/`open_proof_gap`，三段式已输出
- [ ] 证据回写：所有结论用 `body record --intent N` 写回，带归属和血缘

任何一项不满足 → 标 `open_proof_gap` 或 `blocked` 并写明缺什么，不许声称完成。

---

## 脚本（scripts/，按文件名引用）

| 脚本 | 用途 |
|---|---|
| `api_probe.py` | Phase 1-4 模板：端点基线、兄弟方法、剥 token 重放、Accept/参数差分（可按目标扩展写方法/PoC 变体） |
| `baseline_diff.py` | Phase 5-6：两账号差分比对 + 覆盖账本三态标记 |

脚本是参考模板：复制到 OUTDIR 按目标改，出网仍经 `skills/_shared/probe_gate.py`；payload/PoC 按授权与 finding 构造，不写无目标乱打代码。

排障配方见 `reference.md`。

## 出网约束（v8.0.2）

本目录脚本不再直接发包：必须带 `--target <target_dir>`（或设置 `APF_TARGET`），请求统一经 `skills/_shared/probe_gate.py` 交给 `probe.py batch`，预算、速率、scope 与证据链照常生效。没有 target 的调用会被拒绝。