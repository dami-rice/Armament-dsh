# AUTH_CONTEXT —— 登录框是上下文入口（v5.4）

## 1. 数据

```
target/auth/
  credentials.json   用户手写凭据（0600 建议）
  session.json       按 host 存 Cookie（0600，脚本创建时 chmod）
  attempts.jsonl     每次尝试的 endpoint/credential/status/evidence（不含口令）
```

`scope.json` 增加 `session_policy`：`auto | approve | off`（默认 `approve`）。

## 2. 凭据从哪来

1. `auth/credentials.json`（推荐）：
   ```json
   {"credentials":[{"id":"CRED-1","label":"测试账号","username":"alice","password":"***","endpoint":"https://app/login"}]}
   ```
2. `intelligence.py add --kind credential --source user`。
3. LLM/正文抽取：必须带 `source_text`，字段值要在原文出现，否则 `ValueError`；
   这类凭据默认不用于自动登录。

浏览器已登录态：只读导出 Cookie 放入 `auth/session.json` 的 `sessions[host].cookies`，
或让 `auth_context.apply_headers` 注入；不做浏览器自动化登录。

## 3. 一次登录

```
GET 登录页（刷新 hidden：__VIEWSTATE / csrf）
  ↓
填表单已有字段 + 用户名/口令（不构造额外参数）
  ↓
POST 一次（session_class=user_creds；Policy 视为取上下文，不是写业务）
  ↓
200/302/303 且无失败词且有 Set-Cookie → 保存会话、凭据 verified
否则 → 凭据 invalid、open_proof_gap、继续未认证面；不重试
```

`probe` 把原始 `Set-Cookie` 以 0600 暂存 `auth/.pending_cookie`，
`auth_context` 读取后立即删除；证据里的 Cookie 仍被脱敏。

## 4. 跨 intent 继承

`runtime_http` / 通用 HTTP adapter 请求前统一调用 `auth_context.apply_headers()`：
同 host 有会话就注入 `Cookie`，已有 `Cookie` 头不覆盖。
因此登录成功后 crawl/probe/rotation/oracle 都自动带上下文，不需要每个模块自己处理。

## 5. 情报写回

- 成功登录：`intelligence.mark(credential, "verified")`；
- 失败：`invalid`；
- 登录成功但无 Cookie：记 `lead`（需人工确认会话机制）；
- 响应中 email/phone/id_card 只存掩码 + 证据路径，不存原文。

## 6. 失败不整体停

登录失败只写 open_proof_gap，宿主 agent 继续测未认证面；
写动作在 scope 内直接放行；路线走完才 `routes_exhausted`。
