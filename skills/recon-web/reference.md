# Recon Web 排障配方（reference）

> SKILL.md 只放主流程;详细配方/模板/排障在这里,按需查,不要 inline 进对话。

## A. SPA vs MPA 判定

| 信号 | SPA | MPA |
|---|---|---|
| 主 entry | `index-*.js`(大 bundle) | 多个 `.aspx`/`.jsp` 页面 |
| 路由 | hash(`#/xxx`)或 history pushState | 真实 URL 跳转 |
| 静态 harvest | `harvest_static.py` | `spider_mpa.py` |
| 运行时 stub | 必须(前端路由靠 JS 渲染) | 可选(页面本身就是 HTML) |

**本项目目标 xsda.shisu.edu.cn 是 ASP.NET WebForms MPA**,登录页无 `<a>` 链接、Common.js 纯工具函数——
`harvest_static` 实测 apis=0/routes=2 是**正确结果**,不是脚本失败,不要因此反复重跑。

## B. 参数方法论(无通用脚本,靠配方)

- **锚点扩窗**:找到参数名出现处,前后扩 20-40 行看绑定关系
- **UI 绑定链**:`v-model` / `ng-model` / `onclick` → 表单字段 → 提交函数
- **多样本 diff**:同一接口在不同 UI 触发下,比较必填/可选字段差异
- **错误反推**:缺参时的错误响应反推必填参数

## C. 门禁 A/B 必改项

门禁 A(静态):endpoint 正则、webpack/Vite `publicPath`、MPA exclude/cookie
门禁 B(运行时):Cookie/localStorage 键、neutralize 成功值、stubs、login 正则、api 前缀、hash/history

## D. 常见失败与换策略

| 失败 | 换策略 |
|---|---|
| harvest 出 0 个 API | 查是否 MPA→改跑 spider_mpa;或 JS 用动态拼接→进 Phase 3 运行时 |
| 运行时不进壳 | 查 stub 是否命中登录接口;改 success code / 字段名;看 hook 日志 |
| 页面空白 | Phase 4 权限树还原,patch stubs 后重跑 Phase 3 |
| 同一 grep 失败 2 次 | 停,换策略:读 tool_logs / 改脚本 / 查本 reference |

## E. 上下文纪律

>100KB 的 JS 禁 Read/grep 进对话,只落盘 + 脚本批处理。
grep 输出必须 `| head -20` 或 `-m 5`;对话只留路径摘要,不贴 bundle 片段。
