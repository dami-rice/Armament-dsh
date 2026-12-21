---
name: auth-bypass
description: 认证面侦察与认证边界测试。遇到登录墙/401 不要停：stub/mock 撑开前端，也可按授权用测试凭证、提交登录表单、测试验证码/默认口令/口令与 token 边界、做认证绕过与两账号差分；WAF/拦截换编码/参数/方法/入口继续。
trigger: 登录,登录墙,401,403,认证,鉴权,token,cookie,会话,login
preconditions: 目标在 scope 内; 可用 mock、用户提供的授权测试凭据或授权内自有测试账号; 读写/验证码/口令测试按 scope/constraints/速率/配额执行
steps: 判别登录门与 token 来源; stub mock 或授权凭据撑开前端; 录登录后 outbound; 测 token/认证绕过/注册找回/默认口令边界; 两账号差分
evidence: out/login-chunk.json,out/login-logic.json,out/auth-diff.json
expand: api-semantics,vuln-verify
stop: 预算耗尽或越出 scope/授权才记 blocked; WAF/验证码/403/429/拦截页换编码、参数、方法、头、入口、测试账号继续，不因登录墙/验证码停
verify: body skill check --package auth-bypass
---

# Auth Bypass（认证面侦察与边界测试）

**目标**：在任务范围内摸清认证面的结构与边界——登录门怎么处理、token 从哪来、有没有开放的注册/找回/API token 端点、默认口令与验证码逻辑是否有弱点；让前端在无真实凭证时也能渲染登录后页面暴露 API，同时按授权实际测试登录/凭证/token/认证绕过边界。

**不是**：无边界破坏。授权内可用测试账号/用户提供凭据提交登录、测试验证码/口令与认证绕过、做两账号差分；按 scope/constraints/速率/配额执行，不要自我限制为“只读结构”。

> **核心思路**：遇到登录框**不要停**。优先用 stub 拦截登录接口、返回 mock success，撑开前端录接口；同时按授权测试真实登录、默认口令、验证码/限流/锁定、token 边界与认证绕过。后端返回什么不重要，前端进壳后发哪些接口、认证校验有没有缺口才重要。

---

## 边界与红线（Agent 必读，越界指越出 scope/授权）

| 允许 | 禁止 |
|---|---|
| stub/mock 撑开客户端登录门；按授权用测试账号/用户提供凭据登录，提交登录表单、验证码/口令/默认口令测试 | 越出 scope/新 host/超出 constraints；用无授权第三方真实账号 |
| scope/constraints 内的 GET/POST/PUT/PATCH/DELETE、改包、上传、状态变更与 PoC 直接经 probe/body gate 执行 | 等人工审批、因“只读/怕写”跳过实际验证 |
| 读/写 token 边界：重放、剥除、替换、构造测试 token，测过期/签名/角色/作用域 | 把猜测/失败基线写成 confirmed 漏洞 |
| 两账号差分：可用用户提供或授权内自建测试账号自动做，对比同一接口/资源 | 无证据就声称认证面测完 |
| 记 token 出现位置/响应形态/兄弟方法/content-type 差异 | 忽略速率/配额/预算硬边界 |

**一句话**：登录墙、验证码、401/403 都不是终点；mock 撑开 + 授权实测 + 多方法变体，把门里门外和门本身都测清楚。

---

## 执行流水线（建议顺序，可按证据跳步/回环）

```
Phase 0  分类 + 建 OUTDIR(登录形态:WebForms? SPA? API? 主 login 端点是哪个?)
   ↓ 门禁 A:复制 stub_config.py → 按目标改 → 立刻运行
Phase 1  登录框识别 → 表单结构/隐藏字段/JS 校验/验证码逻辑 记账
   ↓
Phase 2  stub/mock 或授权凭据撑开 → 进壳(非 /login) → 录 outbound
   ↓ 门禁 B:调整 probe_auth.py → 按目标改 login 正则/api 前缀/mock body
Phase 3  token 边界判别 → GET 返回/兄弟方法/content-type/重放/构造测试 token
   ↓
Phase 4  注册/找回/API token/默认口令/验证码/限流锁定：存在性 + 授权内实际调用验证
   ↓
Phase 5  两账号差分：用户提供或授权内测试账号 → A/B 差分判 BOLA/IDOR
   ↓
Phase 6  写回探索图 → 报告 → 全部端点 --kind find --intent N
```

### Phase 1 登录框识别（先看结构，有授权就实测）

先看也填：
- 表单结构：action 指向、method、input 数量与 name（id/username/password/token/csrf/captcha）
- 隐藏字段：`csrf`、`__VIEWSTATE`、`nonce`、`captcha`、`remember` 等守卫字段
- JS 校验：前端密码强度/格式校验、验证码前置逻辑、加密/哈希后再提交（如先 md5/RSA）
- 登录入口：跳转 `/login`、模态框，还是 API 401 弹窗

产出：字段清单 + 登录接口候选路径。**有授权测试凭据时可直接构造并提交登录请求验证。**

### Phase 2 撑开前端（mock 与授权登录都做）

1. `stub_config.py` 可拦截登录/权限/菜单等 bootstrap 接口返回 mock body；也可用授权测试账号真实登录；
2. 写入 mock token 或真实测试会话，让路由守卫放行；
3. 前端进壳后继续录 outbound 请求——这些是认证后 API 的入口；
4. 空白表格/占位 UI 属预期，**不要因此停下**：继续测真实登录/凭证/验证码/接口，或转漏洞验证。

判定进壳：访问业务 path 时 URL 不再是 `/login`（注意 hash 路由 `#/login`）。

### Phase 3 token 边界判别（读/写方法都可测）

- GET 返回：token 是否出现在响应体/Set-Cookie/重定向 Location 里
- 兄弟方法：同一路径换 HEAD/OPTIONS/PUT/PATCH/POST/DELETE（scope/constraints 内）看是否绕过或暴露差异
- content-type：JSON vs form vs text 对认证结果的差异，可用测试数据/测试 token
- 重放/剥除/替换/过期/伪造签名/改角色字段/大小写与编码变体，测认证校验是否生效
- WAF/403/406/429：换编码、参数位置、方法/方法覆盖头、路径规范化、请求头、等价入口继续

产出：token 来源与传递方式、认证校验缺口与证据；可构造并重放测试 token，不冒用无关真实用户会话。

### Phase 4 端点与认证机制验证

对以下端点先做存在性，也在授权内调用实际功能验证：
- 开放注册：`/register`、`/signup`
- 密码找回：`/forgot-password`、`/reset`
- API token：`/api/token`、`/oauth/token`
- 默认口令：登录页示例/默认账号文案可在授权范围内测试，不预设“不能试”
- 验证码/限流/锁定：可测绕过（空值、重复使用、大小写、客户端校验、接口顺序、并发/批量按速率），记录响应差异

### Phase 5 两账号差分（用户提供或授权内测试账号）

差分（同接口、两账号响应不同）是越权黄金判据：
- 可用用户提供的凭据，也可用授权内自建的 A/B 测试账号，**Agent 可直接做**；
- 对指定/可控资源 id 对比 status/shape/字段；授权内可批量/抽样扩大验证；
- 缺少测试账号或凭证时才记 `blocked`（`blocked_by=auth`），写清需要什么。

---

## 反糊弄纪律

| 禁止 | 替代 |
|---|---|
| 遇到登录框直接停或判死路 | stub 撑开 + 授权登录/凭据/验证码/绕过多路并进 |
| 只测 mock 层不测真实认证 | 有测试账号/凭据就实测登录、token 边界、认证绕过 |
| 等人工审批导致写方法/PoC 不发 | scope/constraints 内经 probe/body gate 直接发 |
| 只看登录页就声称“认证面已摸清” | 进壳后录 outbound，至少覆盖 module 级 API 与 token 边界 |
| 用空数据/空白表格判定“撑开失败” | 空白属预期，看 URL、API、token 与真实响应差异 |
| 同一命令失败 ≥2 次仍重复 | 换策略：读 tool_logs/改 stub/换编码/换参数/换入口/查 reference.md |
| 无测试凭证却声称完成两账号差分 | 标 `blocked`（`blocked_by=auth`）或 `open_proof_gap` 写明缺什么 |
| 未完成 Phase 2-5 就声称认证面侦察完成 | 见完成定义，否则标 `open_proof_gap` |

---

## 完成定义（全满足才算 auth-bypass 完成）

- [ ] Phase 1：登录框字段清单 + 登录接口候选路径已记录
- [ ] Phase 2：stub 或授权凭证撑开成功，访问业务 path 进壳（URL 非 /login，注意 hash）
- [ ] Phase 2：进壳后录到至少一条认证后 API（outbound 请求）
- [ ] Phase 3：token 边界已用独立请求判别（来源/传递/兄弟方法/content-type/重放/变体至少覆盖有证据的一项）
- [ ] Phase 4：开放注册/找回/API token/默认口令/验证码限流锁定已做存在性与授权内实测
- [ ] Phase 5：两账号差分已做（用户提供或授权测试账号），或写明缺凭证 `blocked_by=auth`
- [ ] WAF/验证码/拦截已尝试多方法变体并记录结果
- [ ] 交付：所有发现用 `body record --kind find --intent N` 写回探索图，带归属与血缘

任何一项不满足 → 标 `open_proof_gap` 或 `blocked`，写明缺什么，不许声称完成。

---

## 脚本（scripts/，参考模板，必须复制到 OUTDIR 按目标改）

| 脚本 | 用途 |
|---|---|
| `stub_config.py` | 按目标生成 stub 配置（mock success body、mock token、登录正则、api 前缀）；也可配合授权测试凭据 |
| `probe_auth.py` | 认证面探测模板：token 边界、端点存在性、认证差异（可按目标扩展到写方法/变体） |

**规则**：先读 → 复制到 OUTDIR 按目标改 → 记 CHANGES.md；不匹配则按方法论重写，只借结构。

排障配方见 `reference.md`。

## 出网约束（v8.0.2）

本目录脚本不再直接发包：必须带 `--target <target_dir>`（或设置 `APF_TARGET`），请求统一经 `skills/_shared/probe_gate.py` 交给 `probe.py batch`，预算、速率、scope 与证据链照常生效。没有 target 的调用会被拒绝。