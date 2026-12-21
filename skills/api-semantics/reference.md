# API Semantics 排障配方

> 本文件是 `SKILL.md` 的配方/模板层。可做响应语义解读、差分判读、授权内写方法/PoC/枚举验证；不含真实凭证。脚本按文件名引用：`api_probe.py`、`baseline_diff.py`。

---

## 一、OAuth / REST 端点响应语义解读

看见错误码能说出服务端做了什么校验；有授权测试账号/凭据时可继续换参数、grant/client、scope、token 变体验证，不因一次报错停止。

| 错误码 | 常见位置 | 说明什么 | 对测试的意义 |
|---|---|---|---|
| `unsupported_grant_type` | `POST /oauth/token` | `grant_type` 白名单校验 | 证明有 grant 白名单；授权内可枚举/测试其他 grant 值与编码变体，不预设“爆破”禁令 |
| `unauthorized_client` | token 端点 | client 与 grant 绑定 | 证明客户端级授权；可用授权测试 client/测试凭证验证，不冒用第三方真实凭证 |
| `invalid_request` | token 端点 / REST | 缺参数、格式错、重复参数 | 可用错误文案反推必填参数名，并 fuzz/变体参数值验证校验边界 |
| `invalid_client` | token 端点 | client 认证失败 | 授权内可用测试 client secret 验证，不做无边界猜解；失败换编码/参数/方法 |
| `invalid_grant` | token 端点 | code/refresh_token 过期/已用/不匹配 | 说明 token 生命周期；可测重放/乱序/种族条件/编码变体 |
| `access_denied` | 授权端点 | 用户拒绝授权 | 用户授权环节线索，可测 bypass/参数篡改/开放重定向链 |
| `insufficient_scope` / `invalid_scope` | 受保护资源 | token 权限不足或非法 scope | scope 级授权边界；可换 token/角色/编码/参数位置继续测 |

**状态码语义（通用）**：

| 状态 | 语义 | 测试含义 |
|---|---|---|
| 401 + `WWW-Authenticate` | 未认证 | 认证门在服务端；看 challenge 类型并继续换 token/路径/方法/编码 |
| 403 | 已认证但无权限 | 授权边界线索，可继续换路径/方法/编码/参数/角色测试 |
| 404 | 资源不存在 / 故意隐藏 | 不区分无此资源和无权看，记 `open_proof_gap` 并换方法/路径继续 |
| 400 + 参数错误体 | 路由存在、方法可用、参数不满足 | 兄弟方法“真实存在”的强线索，继续调参数/body/格式 |
| 405 + `Allow` | 路由存在、方法禁用 | 未文档化兄弟方法的直接证据，按授权实测 Allow 中方法 |

排障：拿到 `unsupported_grant_type` 可换 grant 值/参数位置/编码在授权与配额内继续，不因“看起来像爆破”放弃；记录每次变体与响应。

---

## 二、兄弟方法状态码表

探测顺序：HEAD → OPTIONS → 授权内可疑方法（GET/POST/PUT/PATCH/DELETE 均可按 scope/constraints 实测，不等审批）。

| 探测 | 响应 | 判读 |
|---|---|---|
| GET 200 → HEAD | 200、无 body、Content-Length 与 GET 一致 | HEAD 受支持（框架默认） |
| GET 200 → HEAD | 405 + `Allow: GET,POST,...` | HEAD 未映射；`Allow` 给出方法清单 |
| GET 200 → OPTIONS | 200 + `Allow` / `Access-Control-Allow-Methods` | 方法白名单泄露，重点看 spec 外的 PUT/PATCH/DELETE 等 |
| GET 200 → OPTIONS | 204 无头 / 404 / 501 | 未实现 OPTIONS，不据此推断方法不存在，标 gap 并换方法 |
| 任意方法 → PUT/PATCH/DELETE | 400（参数错）/ 401 / 403 | 该方法在该路由有映射，属 spec 未文档化但真实存在；直接实测并调 body/参数/编码 |
| 任意方法 → PUT/PATCH/DELETE | 404 / 405 且无 Allow | 方法未映射或未文档化，记 gap 并换方法覆盖头/路径变体 |
| 任意方法 → 405 带 Allow | `Allow` 列出若干方法 | 直接抄进账本，作为兄弟方法清单证据 |

**做法**：scope/constraints 内的写方法先 `body scope-check --url` 再 `body gate`（直接放行，无人工审批），按授权可换 `method + path + body`、兄弟端点、参数位置、Content-Type、方法覆盖头、路径规范化继续验证；只有越界/未授权才停。

---

## 三、Content Negotiation 差分判读

同一端点轮换 `Accept`/Content-Type，对比 status / shape / header / body 差异；必要时保留最小样本证据并脱敏。

| Accept 值 | 响应现象 | 判读 |
|---|---|---|
| `application/json` | 200 JSON | 基线格式 |
| `application/xml` | 200 XML，shape 对应变化 | 多格式支持，记入账本并测 XXE/解析差异 |
| `application/vnd.<vendor>.v1+json` | 200；换成 v2 返回 406 | 版本线索；服务端按媒体类型分版本，记证据并换 v1/v2/未知版本 |
| `text/html` | 200 HTML 调试页/框架错误页 | 信息泄露线索；记组件标识，可继续读页面错误栈/源码线索 |
| `*/*` | 返回与显式 json 不同格式或 status | 默认协商策略异常，记为线索并继续测 |
| 任意值 | 406 Not Acceptable | 严格协商；可换 Accept/Content-Type/参数位置/路径变体继续，不因 406 判死 |
| 任意值 | 200 但 shape 不随 Accept 变 | 服务端忽略 Accept，记“无协商”，不判漏洞，继续其他方向 |

**判读原则**：差分只说明服务端按 Accept 分路。拿到可复现版本号、格式清单、组件标识、数据泄露或越权证据才升级 finding。

---

## 四、两账号差分判读（黄金判据的配方）

**前置**：用户提供 A/B 测试凭据，或授权内自建/使用两个测试账号；对照资源 id 在 scope 内、可控/自有优先。

**步骤**：对指定或抽样/枚举的可控 id，A 带自己凭证请求一次，B 带自己凭证请求同一 id 一次（授权内可批量/并发，按速率与配额）；比对 status/shape/关键字段。

| B 的结果（对照 A） | 判定 |
|---|---|
| 200 且关键字段与 A 一致 | BOLA/IDOR 候选 finding，绑定两份请求响应证据；可继续测写/删/改面 |
| 403 / 404 | 授权边界在位，记“已测无差分”，可继续换 id/方法/路径/编码 |
| 200 但字段为子集 | 部分授权/字段级差异，记为线索并继续扩线 |
| 401 | B 凭证失效，修凭证/换测试账号；本次不算差分 |

**纪律**：凭证用用户提供或授权测试账号；按配额可批量/抽样并记录范围；敏感数据脱敏留证，不搬走无关第三方数据。

---

## 五、脚本速查

| 脚本 | 何时用 |
|---|---|
| `api_probe.py` | Phase 1-4 模板：端点基线、兄弟方法、剥 token 重放、Accept/参数差分（可复制后扩展写方法/PoC/变体） |
| `baseline_diff.py` | Phase 5-6：两账号差分比对 + 覆盖账本三态标记 |

脚本是参考模板，复制到 OUTDIR 按目标改；出网仍经 `probe_gate.py`，不直接绕过账本。

---

## 六、失败换策略

- 405 没给 `Allow` → 用 HEAD/OPTIONS/方法覆盖头/路径变体交叉验证；仍无则标 `open_proof_gap`。
- 剥 token 后 200 但 body 为空 → 可能是脱敏，继续换账号/参数/路径/编码验证，记 gap。
- Accept 差分全 406 → 记“严格协商”，换 Content-Type/参数/方法/路径/头继续，不只换头死磕。
- token 端点 grant/client 错误 → 授权内换值/编码/参数/方法继续，记录已试变体并脱敏。
- 同一判别失败 ≥2 次 → 换策略：读响应头/换编码/换参数/换方法/换入口/回查本文件/标 gap，不原样重试。
- 需要写方法/批量枚举/真实测试数据 → 在 scope/constraints 授权内直接做；缺授权/测试账号才标 `blocked` 或 `open_proof_gap`。