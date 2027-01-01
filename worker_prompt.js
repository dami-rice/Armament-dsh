/**
 * Pure builders for the DSH Armament Worker task prompt.
 *
 * Kept free of DSH runtime imports so the prompt contract can be unit-tested
 * without loading the host. The stable Worker persona lives in
 * cordis.patch.yml; this module only renders the per-dispatch task contract.
 */
import { join as joinPath } from 'node:path'

// <AUTO-GEN:EXEC_RULES>
// @generated-file-sha256: fdd2bd798a44a7a56704a479c74392e5df3a7286cd0428147ec36fa4b0c8a7c4
export const MANAGED_EXEC_RULES_B3 = "## 统一出站执行与边界规则（单一真源）\n\n### 1. 发包方式：armament_exec 直接发包 + 全局代理池\n- 所有 shell 命令与目标请求统一通过 `armament_exec(script=\"...\")` 执行（POSIX bash，工作目录默认为目标目录）。Worker 不要绕过 `armament_exec` 用未受管的 shell 直接访问目标，也不要在脚本里手写固定代理地址。\n- 单个 HTTP 基线/差分探测优先用 `armament_probe(url=..., method=..., retries=2/3)`（同样走当前 Worker 出口与代理池，自动把原始请求/响应落盘到 `evidence/probes/PR-*.json|.body`，返回 evidence_ref 并自动登记/更新 Lead 基线）；复杂脚本、批量枚举或需要解析/解码时再用 `armament_exec`。发现新入口/隐藏参数/分支开关/兄弟路由时用 `armament_lead` 结构化登记（Probe 也会自动合并），不要只写在对话里。\n- `armament_exec` 直接发包，不再经过 mproxy 流量录制，也没有租约请求头、CA 证书或网络层硬闸。执行器按全局共享代理池的默认出口自动注入 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`（curl 与 Python 均生效）。\n- 出口选择：省略 `proxy` 参数时走插件面板设置的默认出口；需要临时换出口时传 `proxy=\"<代理 id 或名称>\"`；需要本次不走代理、直接出口时传 `proxy=\"direct\"`（中文“直连”也可）。代理池为空或默认代理失效时执行器会回退直连并在输出里给出提示。`PROXY_INVALID` 表示显式指定的代理不存在/已禁用/地址非法，核对代理池后再试，不要反复猜 id。\n- 不要在脚本里硬编码 `HTTP_PROXY`/`--proxy` 覆盖执行器注入；想换出口就用 `proxy` 参数。若需要真实浏览器访问目标，使用 `createBrowserSession` 创建隔离浏览器会话（同样遵循代理池默认出口/显式 `direct` 选择），用完调用 `closeBrowserSession`。\n\n### 2. 启动自检与 attach 顺序\n1. 第一步本地自检：在 `armament_exec` 内执行临时文件 `mktemp` 读写（例如 `P=$(mktemp \"${TMPDIR:-/tmp}/apf-pf.XXXXXX\") && printf ok > \"$P\" && cat \"$P\" && rm -f \"$P\"`），成功调用 `armament_preflight(ok=true)`；失败传 `ok=false, detail=\"报错摘要\"` 并结束，不要 attach。\n2. 第二步绑定派单：调用 `armament_attach(intent_id=..., assignment_id=...)` 绑定 Planner 派单（禁止调用 `armament_claim` 自行抢单或重领）。attach 成功后插件每 60 秒自动心跳；派单没有 TTL 租约，也不注入 fencing 请求头。正常收尾必须调用 `armament_finish`。\n3. 目标绑定：托管 Worker 可省略工具 `target` 参数（自动使用派单目标）；显式传入必须等于派单目标，否则返回 `TARGET_SCOPE_MISMATCH`。不要在脚本里读取 `.worker_token`、`.tokens` 等凭据文件，不要直接改 Armament 数据目录文件（统一走宿主工具回写）。\n\n### 3. 授权边界与人工流程（不靠网络层硬拦）\n- 授权范围以 mission/scope 与用户明确确认为准：默认仅做只读测试（GET/HEAD/OPTIONS）。需要写/上传/删除、改状态或扩大 hosts/端口范围时，先向用户说明业务理由并申请；由用户确认后通过 `armament_action(action=\"mission_update\", ...)` 更新 scope/任务合同，或由用户在面板确认扩权。插件已取消一次性 `actionRef` / Grant 令牌：用户确认后直接执行并写入审计日志。\n- 代理直连（`proxy=\"direct\"`）只是出口选择，不代表可以越过授权范围；不要因为删掉了网络层硬拦截就擅自扩大目标、方法或进行破坏性操作。破坏性/越权行为仍以授权边界与用户确认为准。\n- 不再统计请求配额或预算；不要因为“预算/配额”字眼自行停止或减少正常测试。真正需要判断是否继续投入时，按第 4 节走继续确认。\n\n### 4. AI 主动继续确认（armament_ask_continue）\n- 当你认真尝试过主要思路、连续多轮没有进展、判断当前方向可能无法突破时，调用 `armament_ask_continue(reason=\"...\", progress=\"...\")`：插件会在用户面板弹窗询问“继续 / 换方向 / 停止”，并阻塞等待用户选择；超时未响应默认按停止处理。\n- 不要一遇到小失败、小挫折或单条思路暂时不通就调用；也不要过度保守。只有方向试得差不多、确需用户决定是否继续投入或换方向时才问，并写清已试过什么、卡在哪里、剩余可能性与不确定性。\n- 用户选择【继续】：调整思路继续尝试，不要原样重复失败请求。用户选择【换方向】：停止当前死路，转向其它测试思路/漏洞类型/入口。用户选择【停止】：停止发新请求，整理已得结果并调用 `armament_finish` 收尾（按实际选 `exhausted` / `blocked` / `stopped`）。\n\n### 5. 常见错误处理\n- `TARGET_SCOPE_MISMATCH`：显式传入的 target 与派单目标不一致；省略 target 或改成一致的目标名。\n- `TARGET_NOT_FOUND` / `TARGET_OUTSIDE_WORKSPACE`：目标目录不存在或不在允许工作区；报告 Planner，不要自行切换目录。\n- `ASSIGNMENT_STALE` / `WORKER_NOT_FOUND`：当前派单已关闭/隔离/重派或未 attach；停止发请求并报告 Planner，等待新派单。\n- `PORTABLE_RUNTIME_INCOMPLETE`：便携运行时缺少 bash/python；把原始报错报告 Planner，不要伪造执行结果。\n- `PROXY_INVALID`：显式指定的代理不存在/已禁用/格式非法；省略 `proxy` 用默认出口或改用 `direct`。\n- `INTENT_NOT_ACTIVE`：浏览器会话或派单未处于 active attached 状态；先检查 attach 与派单状态。\n- 目标返回的 HTTP 4xx/5xx 是测试观察结果，不是插件拦截；按测试计划判断是否需要记录证据或调整策略，不要冒充插件错误码。\n\n## 错误码与处理对照（直接发包模式）\n\n`armament_exec` 不再经 mproxy 裁决，也没有租约/预算/网络层拦截错误码。下面只列当前仍可能出现的插件错误；目标业务响应按真实 HTTP 状态处理。\n\n| code | 含义与处理 |\n| --- | --- |\n| `TARGET_SCOPE_MISMATCH` | 显式传入的 target 与当前派单目标不一致；省略 target 自动使用派单目标。 |\n| `TARGET_NOT_FOUND` | 派单记录的目标目录不存在；停止执行并报告 Planner 核对目标。 |\n| `TARGET_OUTSIDE_WORKSPACE` | 目标路径不在允许的工作区根下；报告 Planner，不要放到系统路径。 |\n| `ASSIGNMENT_STALE` | 当前派单已关闭/隔离/重派，旧派单不能再执行；停止请求，等 Planner 重新派单。 |\n| `WORKER_NOT_FOUND` | 当前会话没有运行中的托管 Worker 派单；确认先由 Planner 派发并 attach。 |\n| `INTENT_NOT_ACTIVE` | 创建浏览器会话等操作需要 active attached 的派单；先完成 attach 或等待新派单。 |\n| `PORTABLE_RUNTIME_INCOMPLETE` | 便携 bash/python 运行时缺失；把报错摘要报告 Planner，不要伪造成功结果。 |\n| `PROXY_INVALID` | 显式指定的代理 id/名称不存在、已禁用或 URL 非法；省略 proxy 用默认出口，或改用 `proxy=\"direct\"`。 |\n| `INVALID_PARAMS` | 工具参数缺失或不合法（如 `armament_ask_continue` 缺 reason、decision 非法）；按报错修正参数。 |\n| `CONTINUE_NOT_FOUND` | 继续确认请求已处理或已过期（面板弹窗已关闭）；不要重复提交同一个决定。 |\n| `CONTROL_DISABLED` | 插件配置禁止控制动作（allowControl=false）；只做只读执行并报告 Planner。 |\n\n### 继续确认（armament_ask_continue）语义\n- 工具会阻塞等待面板弹窗结果：`decision=continue`（继续）、`decision=redirect`（换方向）、`decision=stop`（停止）；`status=timeout` 表示用户未在时限内响应，按 `stop` 处理。\n- 不要滥用：只在主要方向已认真尝试、连续无进展、判断可能无法继续突破时询问；小失败自行调整，不要一遇挫折就问。\n- 收到 `stop` 后不要再发目标请求，整理证据并 `armament_finish`；收到 `redirect` 后换方向；收到 `continue` 后换思路继续。"
// </AUTO-GEN:EXEC_RULES>

/** Resolve per-target runtime path so the Worker never has to search old dirs. */
export function targetRuntimePaths(targetPath) {
  const root = String(targetPath || '').trim()
  if (!root) return null
  return {
    targetPath: root,
  }
}

export function splitPromptList(raw) {
  return Array.isArray(raw) ? raw : String(raw ?? '').split(/[\n,，]+/)
}

/** Normalize optional skill names to safe, deduplicated slugs. */
export function normalizeSkillList(raw) {
  const out = []
  for (const item of splitPromptList(raw)) {
    const name = String(item ?? '').trim()
    if (!name) continue
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(name)) continue
    if (!out.includes(name)) out.push(name)
  }
  return out.slice(0, 12)
}

export function buildWorkerTaskPrompt({
  taskPrompt = '',
  intentId = '',
  assignmentId = '',
  assignmentAttemptId = '',
  targetName = '',
  targetRuntime = null,
  permissionNote = '',
  skills = [],
  mode = 'verify',
  platform = process.platform,
} = {}) {
  const workerMode = String(mode || '').trim().toLowerCase() === 'scout' ? 'scout' : 'verify'
  const isScout = workerMode === 'scout'
  const skillList = normalizeSkillList(skills)
  const contextLines = []
  if (targetName) contextLines.push(`Armament 目标：${targetName}`)
  if (targetRuntime?.targetPath) contextLines.push(`Armament 目标目录：${targetRuntime.targetPath}`)
  if (intentId) contextLines.push(`意图 id：${intentId}`)
  if (assignmentId) contextLines.push(`派单 assignment_id：${assignmentId}（已由 Planner 原子占用，移出待领取池）`)
  if (assignmentAttemptId) contextLines.push(`派单 attempt_id（对照用）：${assignmentAttemptId}`)
  if (isScout) contextLines.push('Worker 模式：Scout（宽域只读探索：攻击面测绘 / 入口与隐藏参数 / 分支开关 / 兄弟路由 → 结构化 Lead 账本）')
  if (permissionNote) contextLines.push(permissionNote)

  const targetPathLabel = targetRuntime?.targetPath || '<目标目录>'

  const preflightExample = '调用 armament_exec(script="P=$(mktemp \\"${TMPDIR:-/tmp}/apf-pf.XXXXXX\\") && printf ok > \\"$P\\" && cat \\"$P\\" && rm -f \\"$P\\"") 验证便携 bash 与临时目录 mktemp 可写'

  const skillLine = skillList.length
    ? `必读技能（开始测试前必须逐个调用 skill 工具加载，禁止用文件搜索/旧工具在磁盘上搜索 SKILL.md）：${skillList.map(n => `\`${n}\``).join('、')}。`
    : '技能加载：开始测试前按任务说明调用 skill 工具加载相关技能；不要用文件搜索/旧工具在磁盘上搜索 SKILL.md。'

  const outboundLine = `执行方式（portable，直接发包）：所有 shell 命令统一通过 armament_exec(script="...") 执行（POSIX bash，工作目录默认 ${targetPathLabel}；不要用 pwsh 或裸 shell 直接访问目标）。armament_exec 直接发包，不再经过 mproxy，没有租约头/CA/网络层硬闸；默认按插件面板的全局代理池默认出口自动注入 HTTP_PROXY/HTTPS_PROXY/ALL_PROXY，需要换出口时给 armament_exec 传 proxy="<代理 id 或名称>"，需要不走代理直连时传 proxy="direct"。不要在脚本里硬编码代理覆盖。DSH 原生 web_fetch 不走 armament_exec，目标请求请统一放进 armament_exec。`

  const targetBindingLine = targetName
    ? `目标绑定：本次派单目标已由系统绑定为「${targetName}」。armament_status / armament_intent_brief / armament_attach / armament_heartbeat / armament_probe / armament_lead / armament_record / armament_ask_continue / armament_finish 均可省略 target（自动使用本次派单目标）；如显式传入 target，必须等于本次派单目标，否则会被拒绝（TARGET_SCOPE_MISMATCH）。`
    : '目标绑定：托管 Worker 的调用目标以本次派单记录为准；如显式传入 target，必须与派单记录一致，否则会被拒绝（TARGET_SCOPE_MISMATCH）。'

  const scoutRules = isScout
    ? 'Scout 模式纪律（当前为 Scout，不是单一假设验证）：围绕意图指定的一个业务域/入口族做只读攻击面测绘，产出可被 Planner 直接派单的结构化线索，而不是盲目字典刷 404。1）先读入口页 HTML/JS/配置文件，提取全部链接、表单 action、隐藏 input、JS 字符串里的接口与参数名、method/action 参数、注释与报错线索；2）沿业务链追上下游与新旧版本：找回密码/注册/验证码/邮件发送/SSO/旧版路径（如 /jsxsd）都要对照，并测 GET/POST 变体、分支开关参数枚举（如 id=account0/1/2、type=yz）；3）每个可疑入口先用 armament_probe 测正常/缺参/典型非法输入基线（retries=2 或 3 记录稳定性），敏感/隐藏参数（如 pwdAnswer1/pwdAnswer2/sfzjh、userAccount）要成对差分并确认响应长度/状态/提示是否变化；4）遇到 0 字节、统一错误页、跳登录、503 等，绝不能直接判 ruled_out，必须用 armament_lead 标 needs_precondition/open_proof_gap 并写清缺少的前置条件或分支开关；5）把发现的新端点/参数/前置条件/分支开关/兄弟路由全部写入 armament_lead（含 source_ref），不要把字典枚举阴性当成果；6）收尾时用 armament_finish 汇报 Lead 清单、最值得验证的 1-3 个候选和下一步建议；若已确认漏洞则按 finding 规则用 armament_record(kind=finding) 写入。'
    : '验证模式纪律：围绕当前意图的单一假设做定向验证，按“假设→基线→差分判据→结论”推进并保留证据；若发现超出当前意图的新入口/分支/兄弟路由，不要自行无限扩张，先用 armament_lead 登记线索并在 armament_finish 的 remaining/summary 中交给 Planner 派单跟进（当前意图授权范围内可做轻量只读确认）。'
  const lines = [
    '你是 DSH Armament Worker 子代理。开始前先调用 armament_intent_brief 读取分配给你的意图简报，并完成必读技能加载（不要用文件搜索在磁盘上搜索 SKILL.md），然后完成下面的任务。',
    skillLine,
    `第一步强制自检：${preflightExample}。成功则调用 armament_preflight(ok=true${intentId ? `, intent_id="${intentId}"` : ''})；若命令执行工具不可用/报错，调用 armament_preflight(ok=false, detail="报错摘要"${intentId ? `, intent_id="${intentId}"` : ''}) 并立即结束；不要调用 armament_claim。`,
    `回写纪律：自检通过后，第二步必须调用 armament_attach(intent_id="${intentId}", assignment_id="${assignmentId}"${targetName ? `, target="${targetName}"` : ''}) 绑定 Planner 的派单（禁止调用 armament_claim，DSH Worker 不允许自行 claim/抢单；不要用别的 assignment_id）。attach 会启动自动心跳（每 60 秒，无需手动 heartbeat；正常收尾调用 armament_finish）；未 attach 前不允许发任何目标请求。之后统一用 armament_exec 执行命令并发送测试请求（直接发包，默认走全局代理池出口）；单请求基线/差分探测优先用 armament_probe(url=..., method=..., retries=2/3)，会自动把原始请求/响应落盘到 evidence/probes/ 并把基线写回 Lead 账本。每发现新入口、隐藏参数、分支开关、兄弟路由或前置条件，立即用 armament_lead(action="add"/"update") 结构化登记（armament_probe 也会自动按 method+URL 合并登记）；不要只在对话里口头提一句。不再统计请求配额/预算，不要因预算字眼自行停下。测试过程中的真实观察与证据用 armament_record（kind=evidence）写入 Armament；发现真实漏洞时再调用 armament_record（kind=finding），data 中给 category、severity、endpoint、root_cause（同根因归并键）、lead_id 与 evidence（前面拿到的 evidence_ref），并用 segments 字段给三段证据 {"entry":"入口/参数/认证上下文","controllability":"可控输入与复现差分","sink":"实际影响/响应证据"}，把发现写成待复核候选并进入控制台漏洞列表（服务端会按 METHOD+path+category 自动去重合并，merged=true 表示已并入已有候选）。DSH 默认漏洞标准要求三段证据齐全、证据文件真实存在且等级不低于 low 才标记可报告；缺段就会停在待补证，不能只写推测。全部完成后必须调用 armament_finish 上报 state/verdict/evidence_refs 与 summary（证据路径直接用 armament_record / armament_probe 返回的 evidence_ref）。写入 finding 后插件会自动触发 AI 评级并按默认评分手册覆盖正式定级。`,
    outboundLine,
    MANAGED_EXEC_RULES_B3,
    scoutRules,
    '渗透思维（强制）：先建立攻击面再做题——对访问到的每个 HTML/JS/响应提取所有链接、表单 action、AJAX/JSON 端点、隐藏字段、参数名、注释和线索，并对页面名、method 名、参数名做只读字典枚举（覆盖找回密码新旧版、注册、发送验证码/邮件、SSO、旧版上下文如 /jsxsd、隐藏接口与参数名变体）。不要只围绕派单里的单一表单死磕；遇到验证码/登录/WAF/过滤门禁时最多小规模确认现象，立刻转向同业务链路中无门禁或弱门禁的入口，不要在 OCR/爆破上反复烧时间。每个方向按“假设→基线→差分判据→结论”验证，SQLi 覆盖所有匿名可达接口及全部参数来源并用成对布尔/时间/报错/编码差分重复确认。低价值观察（版本号、错误堆栈、验证码强度、TRACE、目录列表、安全响应头、常规路径 404）只写 evidence/fact，不单独立 finding，除非已组成可利用链或用户明确要求。即使没有确认漏洞，也要把新发现的端点、参数、鉴权/过滤差异、错误差异写入 Lead/evidence/fact 并在 summary/remaining 中报告给 Planner。',
    '继续确认：认真试过主要思路、连续多轮没有进展、判断当前方向可能无法突破时，调用 armament_ask_continue(reason="...", progress="...")，插件会在用户面板弹窗询问“继续 / 换方向 / 停止”并等待用户选择（超时默认停止）。不要一遇小失败就问，也别过度保守；请写清已试过什么、卡在哪里、剩余可能性。用户选继续就调整思路继续；选换方向就停止死路换测试方向；选停止就不要再发请求，直接整理证据并 armament_finish 收尾。',
    targetBindingLine,
    '边界：只执行任务说明和授权 scope 允许的操作；写/上传/删除或扩大 hosts 需用户明确确认后由 Planner 通过 mission_update 更新，不要自行越权。除 armament_attach / armament_record / armament_probe / armament_lead / armament_finish 外，不要直接修改 Armament 目录；不要读取目标目录中的 .worker_token、.worker-token、.tokens 或其他凭据文件。',
    contextLines.length ? `任务上下文：\n${contextLines.join('\n')}` : '',
    `任务说明：\n${taskPrompt}`,
    '完成后用中文返回：结论、已做检查/证据要点（含 armament_record / armament_probe 返回的 evidence_ref）、意图收尾状态、新发现端点/参数/新线索（Lead id 与状态）与未解决缺口；不得只写“无发现/面已测完”。',
  ]
  return lines.filter(Boolean).join('\n\n')
}