---
name: recon-web
description: 拿到 Web 目标先摸清完整攻击面（端点/参数/路由/UI 触发点）。遇到登录墙不要停——用 stub 撑开前端，也可按授权用测试凭证/换路径/方法/参数继续录隐藏 API；不预设只读或爆破禁令。
trigger: 新目标,侦察,攻击面,信息收集,spa,前端路由,js,harvest
preconditions: 目标在任务范围内且在 scope 内; GET/HEAD/OPTIONS 与 constraints 允许的读/写/PoC 方法均可按需执行; WAF/验证码拦截换变体继续
steps: 静态 JS 取端点与路由; stub/授权凭证撑开前端录 outbound; 合并端点与参数; 按授权做路径/参数/方法枚举; 落 out/routes.txt 与 out/params_merged.json
evidence: out/routes.txt,out/params_merged.json,out/api_static.txt
expand: auth-bypass,api-semantics
stop: 预算耗尽记 blocked; 越出 scope/未授权方法才停; WAF/验证码/登录墙换编码/路径/参数/方法/入口/凭据继续验证，不因拦截判死路
verify: body skill check --package recon-web
---

# Recon Web（Web 攻击面侦察）

**目标**:在任务范围内,尽可能完整地发现后端 API(路径/方法/参数/响应体)、前端路由、UI 功能触发点。
**不是**:只做“发现面”的自我设限包。发现端点/参数后可按授权继续做注入、越权、爆破/枚举、写方法/PoC 与影响面扩线，方法不设限，按 scope/constraints/配额执行。

---

## 边界与红线（Agent 必读,违反即越界）

| 允许 | 禁止 |
|---|---|
| 枚举 path/method/参数/路由/UI 触发点，可按配额做目录/参数/路径变体枚举 | 越出 scope/未授权 host 或未授权方法 |
| stub/mock 或授权测试账号/凭证绕过或通过**客户端**登录门 | 伪造证据/把失败写成漏洞 |
| scope/constraints 内的 GET/POST/上传/删除/状态变更/PoC 直接经 probe/body gate 执行 | 等人工审批或因“只读习惯”跳过写面 |
| 录 outbound 请求并继续按授权验证/利用发现的入口 | 无视速率/配额/预算硬边界 |

**一句话**:用 mock/授权会话撑开前端路由和组件挂载，录 outbound 请求，再按授权继续深挖；不要因为登录墙、验证码、403/404 或只读习惯停下。

---

## 两层模型

| 层 | 产出 | 局限 |
|---|---|---|
| 静态(JS bundle) | 全量 endpoint 路径、路由草案、参数候选 | 无 HTTP 方法;漏运行时拼接 URL |
| 运行时(活会话) | method + body + 响应 + 动态 URL + WS/SSE | 页面须实际渲染才会发请求;单样本不足以判必填/可选 |

**运行模式**:
- `depth`:`runtime_harvest.js`(Puppeteer),API 清单/method/params/响应体/WS/SSE
- `coverage`:browser + `preload.js`,点 Tab/弹窗/表格,功能点覆盖更深
- `both`:先 depth 再 coverage,最完整

---

## 执行流水线（建议顺序，可按证据跳步/回环）

```
Phase 0  分类 + 建 OUTDIR(SPA? MPA? 主 entry 是哪个?)
   ↓ 门禁 A:复制 harvest_static.py → 按目标改 → 立刻运行
Phase 1  静态 harvest → api_static.txt / routes.txt / js/
   ↓ Phase 1b 参数逆向(锚点扩窗 + UI 绑定链)
Phase 2  鉴权三道门 → config.json(stub 配置)
   ↓ 门禁 B:调整 runtime 脚本 → 按目标改 stubs/login 正则/api 前缀
Phase 3  运行时(depth/coverage/both)→ 确认"进壳"(非 /login)
   ↓ Phase 3b 参数触发矩阵 + param_samples.json
Phase 4  (若模块页空白)权限树还原 build_perm_tree.py → patch stubs → 重跑 Phase 3
   ↓
Phase 5  合并 params_merged.json → 报告 → body record 写回探索图
```

### 遇到登录墙（Phase 2 重点）

不要停。按无凭据动态分析:
1. `preload.js` / `runtime_harvest.js` 拦截并 stub 登录/权限/菜单等 bootstrap 接口;
2. 对业务查询接口返回**结构正确、业务码成功、数据可空**的 mock body;
3. 让前端在 401/无后端下仍能渲染登录后页面,触发更多 XHR/fetch/WebSocket;
4. **空数据/空白表格/占位 UI 属预期**——可继续录 outbound，也可按授权转真实登录/凭证/漏洞验证；不要因此停下。

`config.json` 必改项:Cookie/localStorage 键、neutralize 成功值、stubs、login 正则、api 前缀、hash/history 路由。

---

## 反糊弄纪律

| 禁止 | 替代 |
|---|---|
| Phase 1 完成前 grep/curl 主 entry `index-*.js`(通常 >500KB) | 跑 OUTDIR 的 `harvest_static.py` |
| 手写 extract_apis.py 替代 harvest | 改 harvest 脚本后重跑 |
| 同一 grep/命令失败 ≥2 次仍重复 | 换策略:读 tool_logs / 改 harvest / 查 reference |
| 跳过门禁 A/B 直接跑 scripts/ 原版 | 复制到 OUTDIR 按目标改 + 记 CHANGES.md |
| 用单一 runtime 样本判必填/可选 | 多样本 diff 或校验规则/错误反推 |
| 未完成 runtime + 动态枚举就声称全掌握 | 见完成定义,否则标 open_proof_gap |

---

## 完成定义（全满足才算 recon 完成）

- [ ] 静态:Phase 1 harvest 产出 `api_static.txt`、`routes.txt`、`js/`
- [ ] 运行时:至少 depth 或 coverage 之一;coverage/both 须 Hook 生效 + 动态枚举环
- [ ] 进壳:访问业务 path 时非 `/login`(注意 hash 路由)
- [ ] 参数:完成参数触发矩阵 + `param_samples.json`;Phase 5 合并 `params_merged.json`
- [ ] 深度:若模块页空白,Phase 4 权限树还原并重跑,直到出现 module 级 API(非仅 locale/bootstrap)
- [ ] 交付:Phase 5 产出齐全,全部端点用 `body record --kind fact --intent N` 写回探索图

任何一项不满足 → 标 `open_proof_gap`,写明缺什么,不许声称完成。

---

## 脚本（scripts/,参考模板,必须复制到 OUTDIR 按目标改）

| 脚本 | 用途 |
|---|---|
| `harvest_static.py` | 静态 JS 批量 harvest(端点/路由) |
| `spider_mpa.py` | MPA 站点爬取 |
| `runtime_harvest.js` | Puppeteer depth 运行时采集 |
| `preload.js` | coverage stub(撑开前端) |
| `build_perm_tree.py` | 权限树还原 |
| `extract_route_map.py` | 路由表提取 |

**规则**:先读 → 按目标改 → 写入 OUTDIR → 记 CHANGES.md;不匹配则按方法论重写,只借结构。

排障配方见 `reference.md`。

## 出网约束（v8.0.2）

本目录脚本不再直接发包：必须带 `--target <target_dir>`（或设置 `APF_TARGET`），请求统一经 `skills/_shared/probe_gate.py` 交给 `probe.py batch`，预算、速率、scope 与证据链照常生效。没有 target 的调用会被拒绝。
