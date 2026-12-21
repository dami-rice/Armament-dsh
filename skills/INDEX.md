# skills/ —— 框架能力层（打法包）

> 框架只管编排/证据/闸门;**具体怎么打,写在 skill 包里**。
> 任何 agent(WorkBuddy / zcode / 其它)套上本框架后,先读本索引按场景选包,
> 再读对应 `SKILL.md` 全文——不要凭印象打。

## 路由表

| 场景 | 加载哪个包 | 核心能力 |
|---|---|---|
| 拿到一个新 Web 目标,要先摸清攻击面 | `recon-web` | SPA/MPA 分类、静态 harvest、运行时 stub 撑开前端、参数矩阵、完成定义 |
| 遇到登录墙/401，不要停 | `auth-bypass` | stub 撑开登录后路由、token 边界、授权登录/验证码/口令测试、开放注册/找回 |
| 发现了 API 端点,要判语义与认证边界 | `api-semantics` | 兄弟方法、content negotiation、剥 token 重放、两账号差分（可用授权测试账号） |
| Worker 报了 finding,要独立验证 | `vuln-verify` | 不同路径复现/证伪、证据三件套、撤回机制、严重性校准 |
| SQLi 已确认,要判影响面 | `sqli-impact` | 库类型/当前库/表列清单、限量样例、影响边界 |
| 路径穿越已确认,要判读取范围 | `traversal-file-read` | 固定文件取证、配置结构、目录单层列举、边界 |

## 包结构契约（每个包必须齐，`body skill list` 会校验）

frontmatter 必填 9 字段:`name / description / trigger / preconditions / steps / evidence / expand / stop / verify`;
缺任一字段直接报 `MISSING_FIELD: <field>`，不允许"能列出来但跑不起来"的包。

```
skills/<包名>/
  SKILL.md          # frontmatter 合同(9 字段) + 边界红线 + 打法步骤 + 完成定义
  reference.md      # 配方/模板/排障（详细内容，不 inline 进 SKILL.md）
  scripts/          # 专用脚本（参考模板：先复制到 OUTDIR 按目标改，不直接跑原版）
```

## 通用铁律（所有包共用）

1. **方法不设限**:GET/HEAD/OPTIONS 与 POST/上传/删除/PoC 均在 scope 与 constraints 内放行,越界一律拒(无确认卡);不要只打读方法,遇 WAF/拦截换编码、参数、方法、入口继续验证。
2. **范围锁**:所有请求前 `body scope-check --url`,越界(子域/CIDR/通配/跨 host 3xx)一律拒。
3. **大文件禁入上下文**:>100KB 的 JS 用脚本批处理,不 Read/grep 进对话。
4. **失败换策略**:同一命令失败 ≥2 次必须换方法,不许"再试一次说不定行"。
5. **完成定义**:每个包有 checklist,不满足不得声称"测完了",标 `open_proof_gap`。
6. **证据回写**:所有发现用 `body record --intent N` 写回统一探索图,带归属和血缘。
7. **方法与数据按授权**：读/写/上传/删除/状态变更/PoC/exploit、口令与目录枚举、并发/批量、影响面扩线都在 scope 与 constraints 内允许；stub 可用 mock，也可用授权测试账号/凭证登录或提交表单；敏感数据脱敏留证，不预设整类禁令。
