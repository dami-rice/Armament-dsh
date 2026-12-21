# Auth Bypass 排障配方

> 本文件是 `SKILL.md` 的配方/模板层。支持 mock stub 撑开前端，也支持按授权用测试账号/凭据真实登录、验证码/口令/认证绕过测试；读写方法按 scope/constraints 执行。脚本按文件名引用：`stub_config.py`、`probe_auth.py`。

---

## 一、三种登录形态的 stub 配置示例

mock body 用于让前端“以为登录成功、继续渲染”，数据可为空/占位；也可按授权切换真实测试账号登录。按目标在 OUTDIR 的 `stub_config.py` 里改。

### 1. SPA（JSON API 登录，最常见）

特征：前端 `fetch('/api/login')` 或 axios，后端返回 JSON token，路由守卫读 localStorage/Cookie。

stub 要点：
- 拦截登录接口 `POST /api/login`、`POST /api/auth/login` → 返回 `{"code":0,"msg":"ok","data":{"token":"mock-token","userId":"mock-user","roles":["user"]}}`
- 业务码成功值按目标改（`code:0`、`code:200`、`success:true`、`status:"ok"`）
- 写登录态：localStorage 键写 `mock-token`；Cookie 键写占位值；有授权测试 token 时可直接替换为测试 token
- 拦截 bootstrap `/api/user/info`、`/api/menu`、`/api/permissions` 返回结构正确、数组为空的 mock
- api 前缀、登录正则按目标改

判定：进壳后录到 `/api/user/info` 之外的业务 API（如 `/api/order/list`）即成功；再按授权继续测 token/认证绕过/越权。

### 2. WebForms（表单 POST + 重定向，如 ASP.NET WebForms）

特征：form POST，含隐藏字段 `__VIEWSTATE`、`__EVENTVALIDATION`；成功 302 到主页，失败 200 回登录页并显示错误。

stub/实测要点：
- 无凭据时拦截登录 POST 响应改 302 到业务首页；有授权测试凭据时可直接提交表单实测登录、VIEWSTATE/事件校验、验证码与锁定策略
- 隐藏字段可保持原值或按授权构造/篡改验证是否存在校验缺口
- 设置会话 Cookie 占位或真实测试会话
- 前端依赖 `__VIEWSTATE` 时 stub 占位让页面渲染，也可用测试会话获取可解析值

判定：302 后落到非 login 页，后续请求带会话；出现模块级 aspx/ashx 请求即成功。

### 3. API-first（纯接口，返回 token，前端存 Bearer）

特征：登录是独立 API，返回 `access_token`/`token`，后续带 `Authorization: Bearer xxx`。

stub/实测要点：
- 拦截登录 API 返回 mock token；或用授权测试账号实际登录拿测试 token
- Header 注入 mock/测试 Bearer；无 token/错 token/过期 token/改角色字段均可对照测试
- 拦截 `/api/me`、`/api/profile` 返回空 profile mock；有测试账号时用真实响应对照
- CORS/预检：OPTIONS 返回允许头；按授权可测跨域/接口顺序/验证码绕过

判定：后续业务请求头带 mock/测试 Bearer 且响应出现差异，说明撑开或认证边界验证成立。

---

## 二、错误响应识别词（判断登录成功/失败状态）

这些词用于识别当前页面/响应是不是登录失败态；有授权时可直接提交测试请求验证。

| 类别 | 常见词 | 用途 |
|---|---|---|
| 英文 | `invalid`、`incorrect`、`unauthorized`、`authentication failed`、`bad credentials`、`login failed` | 识别失败态响应 |
| 中文 | `失败`、`错误`、`用户名或密码错误`、`账号或密码不正确`、`登录已过期`、`请先登录` | 识别失败态响应 |
| 状态码 | `401`、`403`、302 回 `/login`、200 但 body 含上述词 | 判定是否仍卡在登录门 |
| 成功态 | `code:0`、`success:true`、`200` + token 字段、`Set-Cookie` 新增会话 | 判定进壳 |

排障用法：
- stub 后仍含失败词 → 修 `stub_config.py` 的 URL 正则
- 302 回 `/login` → mock 登录态没写进 Cookie/localStorage，补键名；或换真实测试账号登录
- 进壳后接口全 401 → Bearer/Cookie 注入没生效；测 token 格式/位置/编码变体

---

## 三、如何判断“进壳”成功

同时满足以下信号才算进壳：
1. **URL 变了**：访问业务 path 不再是 `/login`、`/signin`、`/auth/login`；hash 路由 `#/login` 消失；
2. **DOM 变了**：出现登录后导航/菜单/用户名占位；
3. **请求变了**：录到 module 级业务 API（如 `/api/order/list`、`/api/user/profile`），非仅 locale/bootstrap/静态资源；
4. **状态对了**：响应不再含失败/未登录词，状态码不是 401/302→login。

只满足 1+2 没录到业务 API → 壳开了但模块没挂，按权限树思路补 mock 菜单/权限或换授权测试账号，再重跑。

常见假象（不算进壳）：
- 只跳到空壳首页，表格全空、无业务请求 → 模块没挂载
- 404 页面带登录布局 → 路由没配好
- 401 被前端 catch 显示“网络错误” → 登录态没注入

---

## 四、脚本速查

| 脚本 | 何时用 |
|---|---|
| `stub_config.py` | Phase 2 前：复制 → 按目标改 mock body/登录正则/api 前缀 → 生成 stub；也可配合授权测试凭据 |
| `probe_auth.py` | Phase 3-4 模板：token 边界、端点存在性、认证差异（可复制扩展写方法/验证码/变体） |

脚本是参考模板，复制到 OUTDIR 按目标改；出网仍经 `probe_gate.py`，不绕过账本。

---

## 五、失败换策略

- 登录接口拦不住 → 读 `tool_logs` 确认实际 URL，修正则；也可换真实授权测试账号
- stub 后仍 401 → 查 Cookie/localStorage 键名与 header 注入；换 token/编码/方法变体
- 同一调整失败 ≥2 次 → 换形态分类（SPA/WebForms/API）或换编码/参数/方法/入口继续，不原样重试
- 遇到验证码/限流/锁定 → 测空值/重复使用/大小写/客户端校验/接口顺序/换入口等变体；速率与配额按 scope/constraints
- 缺真实测试凭证且 mock 不足以验证 → 标 `blocked_by=auth` / `open_proof_gap` 写明缺什么，不冒用第三方账号