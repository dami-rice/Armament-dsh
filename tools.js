/**
 * Preset-scoped Armament tools. Mounted by the armament-router and
 * armament-worker presets via the `dsh-armament/tools` subpath export.
 */
import { readFile } from 'node:fs/promises'
import { resolve as resolvePath } from 'node:path'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { formatAutoDispatchText } from './autodispatch.js'
import { evaluateOutboundToolCall } from './outbound_policy.js'
import { buildWorkerTaskPrompt, targetRuntimePaths } from './worker_prompt.js'
import { guidanceForGuardBlock, guidanceFromText } from './worker_guidance.js'
import {
  BridgeError,
  formatHealthText,
  formatIntentBriefText,
  formatSnapshotText,
  formatTargetsText,
  workerPermissionCheck,
} from './service.js'

// <AUTO-GEN:EXEC_RULES>
// @generated-file-sha256: c89a0d399690efba9397624598047045686a07edc4a60996b884466be736e952
const MANAGED_EXEC_RULES_B3 = "## 统一出站执行与边界规则（B3 单一真源）\n\n### 1. 唯一发包通道：armament_exec 与 mproxy\n- 所有 shell 命令与目标请求统一通过 `armament_exec(script=\"...\")` 执行（POSIX bash，工作目录默认为目标目录）。不要直接用宿主 pwsh、原生 PowerShell 或未注入代理的 shell 访问目标；DSH 原生 `web_fetch` 无法走 mproxy，访问目标范围 URL 会被出站闸门拒绝。\n- 出站默认走当前项目 mproxy（进程内 `HTTP_PROXY` / `HTTPS_PROXY` / `http_proxy` 与 `CURL_HOME` 指向的临时 curlrc 已由执行器自动注入），默认不安装系统代理/PAC 钩子。禁止手动 source 代理环境脚本（禁止加载 `proxy-env.ps1`）、禁止使用 `--noproxy` / `-NoProxy` / `NO_PROXY=*` / 清空 `HTTP_PROXY` 或跳过配置注入的参数绕过代理。\n- 租约三头（`X-APF-Intent` / `X-APF-Attempt` / `X-APF-Fencing`）由执行器自动注入（curl 走临时 curlrc，Python `requests` / `urllib` / `httpx` 走 `http_lease` 自动合并）；正常 curl 直接写 `curl -sS http://...` 即可，无需手写 `-H` 三头。手动调用脚本时也不要覆盖或伪造这三头。\n\n### 2. 启动自检与 attach 顺序\n1. 第一步本地自检（attach 前目标请求会被 mproxy 以 409 拒绝，属预期）：在 `armament_exec` 内执行临时文件 `mktemp` 读写（例如 `P=$(mktemp \"${TMPDIR:-/tmp}/apf-pf.XXXXXX\") && printf ok > \"$P\" && cat \"$P\" && rm -f \"$P\"`），并可用 `curl -sS -m 8 http://apf-control.internal/__selfcheck` 检查 mproxy 是否为本目标实例（自检响应不含上游流量、不计配额）。自检成功调用 `armament_preflight(ok=true)`，失败调用 `armament_preflight(ok=false, detail=\"报错摘要\")` 并结束。\n2. 第二步绑定派单：调用 `armament_attach(intent_id=..., assignment_id=...)` 绑定 Planner 派单（禁止调用 `armament_claim` 自行抢单或重领）。attach 返回 `attempt_id` 与 `fencing_token`（由工具内部自动持有注入，Worker 不要打印、落盘证据或外传）。派单无 TTL 租约，插件每 60 秒自动心跳，正常收尾必须调用 `armament_finish`。\n3. 目标绑定：托管 Worker 可省略工具 `target` 参数（自动使用派单目标）；显式传入必须等于派单目标，否则返回 `TARGET_SCOPE_MISMATCH`。不要在脚本里读取 `.worker_token`、`.tokens` 等凭据文件，不要直接改 Armament 数据目录文件（统一走宿主工具回写）。\n\n### 3. 方法、Scope 与预算边界（与 Scope Grant 机制对齐）\n- 默认仅允许只读 GET/HEAD/OPTIONS；写/上传/删除与扩大 hosts 需 Scope Grant 授权。不要把「面板自动派发」理解为默认可写；是否放行以 mproxy `guard` 实时裁决与当前有效 Scope Grant 为准。\n- 需要扩大 hosts/端口、增加写方法或突破预算时：说明业务理由并申请 Grant（需要人工审批的在面板确认），获批后使用返回的一次性 `actionRef` 凭据执行对应动作（注意正确拼写为 `actionRef`，不是下划线变体），`actionRef` 不得写进证据正文或跨动作复用。\n- 计量口径：`used_actual` 以 mproxy 旁路捕获的实际目标流量为准（唯一扣减配额口径）；`used_reported` 是插件按可见工具调用估算的对照值，不扣配额。脚本内部批量请求同样经 mproxy 自动按实际请求数计量。\n\n### 4. 拦截与错误码处理通则\n遇到拦截先看响应 JSON 的 `code`、`action`、`retry_after` 字段与 `X-APF-Guard` 头（`armament_exec` 也会附带处理指引），严格按 `code` 对应动作执行，禁止绕过代理直连或盲目重试：\n- 配额类（如 `INTENT_BUDGET_EXCEEDED`）：立即停止一切目标请求，调用 `armament_finish`（或向 Planner 报告）申请追加预算，不要换工具或换路径继续打。\n- Scope / 方法类（如 `SCOPE_POLICY_DENIED`、`SCOPE` 越界、`METHOD_DENIED` / `METHOD` 不允许）：停止该 host 或该方法测试；确需继续先申请对应 Scope Grant，不得换编码/改头伪造绕过授权边界。\n- 租约与栅栏类（`LEASE_EXPIRED`、`MISSING_LEASE_HEADERS`）：重新 `armament_attach` 核对当前有效派单；`FENCING_REQUIRED` 按 `action` 提示处理（未 attach 先 attach）；`STALE_LEASE` / `FENCING_MISMATCH` 说明派单已换代或隔离，必须停止旧 token 请求并报告 Planner 等待显式 requeue。\n- 速率/并发类（`BUDGET_BUSY` 等）：按 `retry_after` 秒数退避后重试，不并发硬冲。\n- 浏览器场景票据：需要真实浏览器访问目标时，通过服务接口 `createBrowserSession` 创建带一次性会话票据的隔离浏览器（票据自动注入扩展，URL 不携带令牌，mproxy 兑换票据后按当前实时租约与 scope 裁决；票据过期返回票据失效码，不直接放行也不写污染账本）。\n\n## 常见错误码与标准处理表（action 机读对照）\n\n拦截响应与 `armament_exec` 输出中的 `code`、`action`、`retry_after` 以本表为第一解释口径（与 mproxy `guard` 实时裁决一致）。允许 `action` 枚举仅 5 个：`none`（无需专门处理）、`reattach`（重新 attach 或核对当前派单绑定）、`backoff`（按 `retry_after` 退避后重试）、`request_budget`（停止发包并申请追加预算/Grant）、`stop`（停止该方向并报告，禁止自行绕过或重试旧凭据）。\n\n| code | action | retry_after 建议 | 说明与操作要点 |\n| --- | --- | --- | --- |\n| INTENT_BUDGET_EXCEEDED | request_budget | 0 | 意图实际流量配额耗尽；立即停止一切目标请求，向 Planner/面板申请追加预算，收尾调用 `armament_finish` |\n| BUDGET_BUSY | backoff | 5 | 意图或目标配额并发结算忙/速率窗口排队；按 `retry_after` 秒退避，勿并发重刷 |\n| SCOPE_POLICY_DENIED | stop | 0 | 目标 host/端口/路径超出当前 scope 策略；停止该地址，核对简报，确需测试先申请 Scope Grant（需人工确认的在面板操作） |\n| SCOPE_INVALID | stop | 0 | scope 参数或结构不合法；核对 target 与 scope 定义，不要尝试编码变形绕过 |\n| SCOPE_MISSING | stop | 0 | 缺少有效 scope；先确认项目 scope 已初始化并绑定正确 target |\n| SCOPE_CHANGE_NEEDS_GRANT | request_budget | 0 | 修改/扩大 scope（hosts 或方法）需要有效 Scope Grant；走审批后携带一次性 `actionRef` 执行 |\n| METHOD_DENIED | stop | 0 | HTTP 方法不被当前 scope 允许（默认仅 GET/HEAD/OPTIONS）；不要换方法绕过，写方法须 Scope Grant 授权 |\n| CONNECT_METHOD_DENIED | stop | 0 | CONNECT 隧道目标或方法被拦截；仅允许策略内隧道，勿尝试非授权 CONNECT 直连 |\n| LEASE_EXPIRED | reattach | 0 | 当前租约已过期；重新调用 `armament_attach` 绑定有效派单后再经 `armament_exec` 发包 |\n| LEASE_REVOKED | stop | 0 | 租约/派单已被撤销；停止该派单所有目标流量并报告 Planner，等待新派单 |\n| MISSING_LEASE_HEADERS | reattach | 0 | 请求缺少有效租约头；检查是否绕过 `armament_exec` 或手动破坏了自动注入，重新 attach 并统一走 `armament_exec` |\n| FENCING_REQUIRED | reattach | 0 | 当前请求缺 fencing 凭据（常见于 attach 前访问目标）；先完成 `armament_attach`，自检请用 `apf-control.internal/__selfcheck` |\n| FENCING_MISMATCH | stop | 0 | fencing token 与当前派单代次不符（旧派单）；禁止重试旧 token，报告 Planner 等待显式 requeue |\n| STALE_LEASE | stop | 0 | 过期/陈旧派单租约；旧派单不得继续发请求，等 Planner requeue 生成新代次后再绑定 |\n| FENCING_TOKEN_UNAVAILABLE | reattach | 0 | 本地租约凭据暂不可用；先重新 attach 恢复绑定状态，仍失败则报告 Planner |\n| INTENT_PAUSED | backoff | 15 | 意图处于暂停状态；暂停目标请求，按 `retry_after` 或 Planner 通知恢复后再继续 |\n| PAUSED_CHANNEL | backoff | 15 | 目标通道/项目临时暂停；不要绕开暂停直连，按恢复通知或退避后继续 |\n| TARGET_SCOPE_MISMATCH | stop | 0 | 工具显式传入的 target 与本次派单绑定目标不一致；省略 target 自动用派单目标，或改成完全一致的目标名 |\n| TARGET_OUTSIDE_WORKSPACE | stop | 0 | target 路径不在允许工作区根下；使用项目库内合法目标目录，不要把目录放到系统路径 |\n\n补充说明：`SCOPE` 与 `METHOD` 在 `guard` 响应里可能作为策略阶段标识（`X-APF-Guard` 头/阶段字段）或上述具体 `code` 前缀出现；判断处理方式时以 JSON `code` 列精确匹配上表，查不到精确 `code` 时按对应 `SCOPE*`/`METHOD*` 的 `stop` 原则先停手并核对授权。浏览器会话票据相关失败（如票据过期/被撤销导致的非 2xx）不会写入目标流量账本；需通过服务重新签发会话票据（不要改用 curl 绕开浏览器会话限制）。"
// </AUTO-GEN:EXEC_RULES>

export const name = 'armament-tools'
export const inject = ['tools', 'armament']

function errorText(error) {
  if (error instanceof BridgeError) {
    const details = error.details === undefined ? '' : ` ${JSON.stringify(error.details)}`
    return `[${error.code}] ${error.message}${details}`
  }
  return String(error?.message ?? error)
}

function parseJsonObject(raw) {
  if (raw === undefined || raw === null) return {}
  if (typeof raw === 'object' && !Array.isArray(raw)) return raw
  const text = String(raw).trim()
  if (!text) return {}
  let parsed
  try {
    parsed = JSON.parse(text)
  } catch {
    throw new BridgeError('INVALID_PARAMS', 'params 不是合法 JSON 对象', 400)
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new BridgeError('INVALID_PARAMS', 'params 必须是 JSON 对象', 400)
  }
  return parsed
}

const STANDARD_SEGMENT_KEYS = ['entry', 'controllability', 'sink']

/** Parse the three evidence segments (object or JSON string); returns null when absent. */
function parseSegmentsInput(raw) {
  if (raw === undefined || raw === null || raw === '') return null
  let value = raw
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value)
    } catch {
      throw new BridgeError('INVALID_PARAMS', 'segments 不是合法 JSON 对象；格式：{"entry":"...","controllability":"...","sink":"..."}', 400)
    }
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new BridgeError('INVALID_PARAMS', 'segments 必须是 JSON 对象（entry/controllability/sink）', 400)
  }
  const out = {}
  for (const [k, v] of Object.entries(value)) {
    const key = String(k || '').trim().toLowerCase()
    if (!STANDARD_SEGMENT_KEYS.includes(key)) {
      throw new BridgeError('INVALID_PARAMS', `segments 含未知字段 ${k}（允许：${STANDARD_SEGMENT_KEYS.join('/')}）`, 400)
    }
    const textValue = String(v ?? '').trim()
    if (textValue) out[key] = textValue.slice(0, 2000)
  }
  return Object.keys(out).length ? out : null
}

function mergeSegments(payload, raw) {
  const extra = {}
  if (payload && typeof payload.segments === 'object' && payload.segments && !Array.isArray(payload.segments)) {
    Object.assign(extra, parseSegmentsInput(payload.segments) || {})
  }
  const parsed = parseSegmentsInput(raw)
  if (parsed) Object.assign(extra, parsed)
  if (Object.keys(extra).length) payload.segments = extra
  return payload
}

function formatStandardText(out) {
  const s = out?.standard || {}
  const source = s.source === 'custom' ? '用户自定义（vuln-standard.json）'
    : s.source === 'builtin-fallback' ? '自定义文件无效，已回退内置 DSH 标准'
      : '内置 DSH 默认标准'
  const lines = [
    `当前漏洞标准：${s.name || '未知'} v${s.version || '-'}（id=${s.id || '-'}，来源：${source}）`,
    ...(s.description ? [`说明：${s.description}`] : []),
    ...(s.error ? [`⚠ ${s.error}`] : []),
    `必填证据段：${(s.required_segments || []).join(' / ') || '无'}`,
    `可报告最低等级：${(s.reportable || {}).min_severity || '-'}；要求证据：${(s.reportable || {}).require_evidence !== false ? '是' : '否'}；要求三段：${(s.reportable || {}).require_segments !== false ? '是' : '否'}`,
    `排除词：${((s.reportable || {}).exclude_keywords || []).join('、') || '无'}`,
    `等级：${Object.entries(s.levels || {}).map(([k, v]) => `${k}=${v?.label || k}`).join('，')}`,
    ...(s.guidance ? [`判定口径：${s.guidance}`] : []),
  ]
  if (out?.action === 'validate') {
    if (out.valid) return `标准校验通过：结构与字段合法，可继续用 action="set" 保存。\n${lines.join('\n')}`
    return `标准校验未通过：${(out.errors || []).join('；') || '未知错误'}`
  }
  if (out?.removed !== undefined) lines.unshift(out.removed ? '已删除目标级自定义标准，恢复内置 DSH 默认。' : '目标没有自定义标准，当前已是内置 DSH 默认。')
  if (out?.action === 'set') lines.unshift('已保存目标级自定义漏洞标准，并已按新标准重新计算 finding。')
  return lines.join('\n')
}

/** DSH conversation/session id of the calling agent, used for per-conversation project binding. */
export function sessionIdOf(exec) {
  const agent = exec?.agent ?? {}
  return String(agent.session?.id ?? agent.sessionId ?? exec?.sessionId ?? '').trim()
}

/** Derive a stable, non-secret owner string for the calling DSH Worker.
 *
 * P1-1：真实 DSH 的 `exec.agent.id` 与 `exec.agent.session.id` 都是子代理的
 * SessionId（即 `startActivation()` 返回的 `childId`），且 Agent 本身没有
 * `name` 字段。这里优先直接用 `agent.id`，使 Worker 身份键固定为
 * `dsh:<childId>`，才能与派单 run 中记录的子代理身份做强绑定校验；
 * 仅在缺少 `id` 的旧测试/兼容上下文里才退回 name+session 形式。
 */
export function workerAgentKey(exec) {
  const agent = exec?.agent ?? {}
  const clean = (v, max) => String(v ?? '').trim().replace(/[^A-Za-z0-9_.-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, max)
  const id = clean(agent.id ?? agent.agentId, 80)
  const name = clean(agent.name, 44)
  const sid = clean(agent.sessionId ?? agent.session?.id, 80)
  if (!id && !name && !sid) throw new BridgeError('NO_AGENT_CONTEXT', '缺少调用代理上下文（exec.agent 为空），无法回写 Armament', 400)
  if (id) return `dsh:${id}`.slice(0, 118)
  const base = name && sid ? `${name}-${sid.slice(0, 8)}` : (name || sid)
  return `dsh:${base}`.slice(0, 118)
}

/** Safe agent key for common read tools: no agent context should never block status/brief. */
function agentKeyOf(exec) {
  try { return workerAgentKey(exec) } catch { return '' }
}

function splitList(raw) {
  return Array.isArray(raw) ? raw : String(raw ?? '').split(/[\n,，]+/)
}

const HTTP_CLIENT_RE = /\b(?:curl(?:\.exe)?|wget(?:\.exe)?|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b|requests\.(?:get|post|put|patch|delete|head|options|request)\s*\(|httpx\.(?:get|post|put|patch|delete|head|options|request)\s*\(|urllib\.request\.urlopen\s*\(|urlopen\s*\(|aiohttp\.|axios\.(?:get|post|put|patch|delete|request)\s*\(|\bfetch\s*\(|https?\.request\s*\(/gi
const HTTP_URL_RE = /https?:\/\/[^\s"'`<>)\]]+/gi
const SCRIPT_RUN_RE = /(?:^|[\s;|&])(?:python\d?|py|node|pwsh|powershell|bash|sh)\b[^\n]*\.(?:py|js|mjs|cjs|ps1|sh)\b/i
// P2 估算去噪：代理地址本身不是目标请求，不能和真实目标 URL 一起计入请求条数。
const PROXY_URL_PATTERNS = [
  /(?:^|[\s"'`])(?:--proxy(?:-server)?|--preproxy|--socks5(?:-hostname)?|-Proxy|-x)\s*(?:=\s*)?["']?(?:(?:https?|socks5h?):\/\/)?[^\s"'`<>),;]+["']?/gi,
  /(?:^|[\s;({,\[])(?:\$env:)?["']?(?:https?_proxy|all_proxy|socks_proxy|no_proxy|proxy|proxy_url|proxyUrl|proxy_server|proxyServer)["']?\s*\]?\s*[:=]\s*["']?(?:(?:https?|socks5h?):\/\/)?[^\s"'`;,)}\]>]+["']?/gi,
  /\bproxies\s*[:=]\s*\{[^}]*\}/gi,
]
function stripProxyUrls(text) {
  let out = String(text || '')
  for (const re of PROXY_URL_PATTERNS) out = out.replace(re, ' ')
  return out
}

function countRegex(text, re) {
  const hits = String(text || '').match(re)
  return hits ? hits.length : 0
}

function inferMethod(text) {
  const m = /\b(POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/i.exec(String(text || ''))
  return m ? m[1].toUpperCase() : 'GET'
}

/**
 * 从 DSH tools/result 观察到的调用估算 HTTP 请求次数（只作对照，可能低估）。
 * DSH Worker 用原生 web_fetch / pwsh / cua_run_code / 浏览器工具发包时，
 * 插件在 tools/result 钩子里把估算数记入账本的 reported 口径；
 * 2026-12-21 起 DSH 估算只写 used_reported、不扣配额，配额唯一扣减来源
 * 是 mproxy 旁路写入的 actual 流量（used_actual）。
 */
export function inferDshHttpUsage(toolName, args, result) {
  const name = String(toolName || '').trim()
  const a = args && typeof args === 'object' ? args : {}
  const value = result && result.value && typeof result.value === 'object' ? result.value : {}
  if (!name || name.startsWith('armament_')) return null
  if (name === 'web_fetch') {
    const url = String(a.url || value.url || '').trim()
    if (!url) return null
    return {
      count: 1,
      method: 'GET',
      url,
      status: Number.isFinite(Number(value.statusCode)) ? Number(value.statusCode) : null,
      note: 'DSH web_fetch 自动记账',
    }
  }
  if (name === 'pwsh' || name === 'bash' || name === 'shell' || name === 'terminal') {
    const command = String(a.command ?? a.cmd ?? a.script ?? '')
    if (!command) return null
    const targetCommand = stripProxyUrls(command)
    const clientHits = countRegex(command, HTTP_CLIENT_RE)
    const urlHits = countRegex(targetCommand, HTTP_URL_RE)
    const scriptHits = SCRIPT_RUN_RE.test(command) ? 1 : 0
    const count = Math.min(50, Math.max(clientHits, urlHits, scriptHits))
    if (count <= 0) return null
    const urlMatch = targetCommand.match(HTTP_URL_RE)
    return {
      count,
      method: inferMethod(command),
      url: urlMatch ? urlMatch[0] : '',
      status: null,
      note: `DSH ${name} 发包估算（客户端调用 ${clientHits}，URL ${urlHits}${scriptHits ? '，脚本执行 1' : ''}；已排除代理地址）`,
    }
  }
  if (name === 'cua_run_code') {
    const code = String(a.code ?? a.program ?? a.script ?? a.input ?? '')
    if (!code) return null
    const targetCode = stripProxyUrls(code)
    const clientHits = countRegex(code, HTTP_CLIENT_RE)
    const urlHits = countRegex(targetCode, HTTP_URL_RE)
    const browserHits = countRegex(code, /(?:page\.)?(?:goto|navigate|click|fill|press)\s*\(/gi)
    const count = Math.min(50, Math.max(clientHits, urlHits, browserHits))
    if (count <= 0) return null
    const urlMatch = targetCode.match(HTTP_URL_RE)
    return {
      count,
      method: inferMethod(code),
      url: urlMatch ? urlMatch[0] : '',
      status: null,
      note: `DSH cua_run_code 发包/浏览器动作估算（网络客户端 ${clientHits}，URL ${urlHits}，页面动作 ${browserHits}；已排除代理地址）`,
    }
  }
  if (/^(?:browser|playwright|chromium)[_-]/i.test(name)) {
    const url = String(a.url || value.url || '').trim()
    const count = result?.isError ? 0 : 1
    if (!count) return null
    return { count: 1, method: 'GET', url, status: null, note: `DSH 浏览器工具 ${name} 自动记账` }
  }
  return null
}

export function apply(ctx, config = {}) {
  const svc = ctx.get('armament') ?? ctx.armament
  if (!svc) throw new Error('dsh-armament/tools: armament Host 服务不可用')
  const role = config.role === 'router' ? 'router' : 'worker'
  const registered = []

  const add = (definition) => {
    registered.push(definition.name)
    if (typeof ctx.effect === 'function') {
      ctx.effect(() => ctx.tools.register(defineTool(definition)))
    } else {
      ctx.tools.register(defineTool(definition))
    }
  }

  add({
    name: 'armament_health',
    host: 'independent',
    description: '检查 DSH Armament 插件与本地 Armament 仪表盘的连接状态、版本和控制开关。返回中文摘要。',
    parameters: {},
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute() {
      const health = await svc.health()
      return formatHealthText(health)
    },
  })

  add({
    name: 'armament_targets',
    host: 'independent',
    description: '列出 Armament 工作区中的目标项目及其状态、发现数量与意图预算。',
    parameters: {},
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute() {
      try {
        return formatTargetsText(await svc.targets({ fresh: true }))
      } catch (error) {
        throw new Error(errorText(error))
      }
    },
  })

  add({
    name: 'armament_status',
    host: 'independent',
    description: '读取 Armament 目标的中文态势摘要：横幅、角色在线状态、Worker、发现计数、意图、覆盖、阻塞与下一步提示。默认选择本对话绑定的项目。',
    parameters: {
      target: { type: 'string', description: '目标名称；省略时 Router 使用本对话绑定的项目，托管 Worker 自动使用本次派单目标。' },
      fresh: { type: 'boolean', description: '是否跳过插件 1.2 秒缓存直接读取仪表盘。' },
    },
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute(args, exec) {
      try {
        const snapshot = await svc.snapshot(args.target, { fresh: args.fresh === true, sessionId: sessionIdOf(exec), agent: agentKeyOf(exec) })
        return formatSnapshotText(snapshot)
      } catch (error) {
        throw new Error(errorText(error))
      }
    },
  })

  add({
    name: 'armament_intent_brief',
    host: 'independent',
    description: '读取指定意图的完整中文简报：摘要、实际配额消耗（used_actual）、估算对照（used_reported）、为什么做、证伪条件、验收标准与详细说明。供 Worker 执行前获取上下文。',
    parameters: {
      intent_id: { type: 'string', required: true, description: '意图 id（支持前缀匹配）。' },
      target: { type: 'string', description: '目标名称；省略时 Router 使用本对话绑定的项目，托管 Worker 自动使用本次派单目标。' },
    },
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute(args, exec) {
      try {
        const brief = await svc.intentBrief(args.intent_id, args.target, sessionIdOf(exec), agentKeyOf(exec))
        return formatIntentBriefText(brief)
      } catch (error) {
        throw new Error(errorText(error))
      }
    },
  })

  if (role === 'worker') {
    add({
      name: 'armament_preflight',
      host: 'independent',
      description: 'Worker 启动自检上报（必须在 armament_attach 之前调用）：先用 armament_exec 执行本地临时文件 mktemp 读写自检（例如 P=$(mktemp "${TMPDIR:-/tmp}/apf-pf.XXXXXX") && printf ok > "$P" && cat "$P" && rm -f "$P"），并可用 curl -sS -m 8 http://apf-control.internal/__selfcheck 确认 mproxy 可达（attach 前无有效租约时返回 409 selfcheck=false 属预期，不要访问目标业务 URL）；mktemp 读写成功即传 ok=true，失败/armament_exec 不可用传 ok=false 与 detail 报错摘要，随后不要 attach（也不要尝试 claim，claim 已禁用），直接结束并由插件把未 attach 的派单退回待领取。',
      parameters: {
        ok: { type: 'boolean', required: true, description: '自检是否通过：命令工具可运行且临时文件读写成功为 true；否则 false。' },
        detail: { type: 'string', description: '自检说明或失败报错摘要（ok=false 时必填）。' },
        intent_id: { type: 'string', description: '可选：本次被派发的意图 id，用于失败时归因与释放保护。' },
        target: { type: 'string', description: '目标名称；托管 Worker 可省略，自动使用本次派单目标。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const ok = args.ok === true || String(args.ok ?? '').trim().toLowerCase() === 'true'
          const out = await svc.dshPreflight({
            target: args.target,
            agent,
            ok,
            detail: args.detail ?? '',
            intentId: args.intent_id ?? '',
            sessionId: sessionIdOf(exec),
          })
          if (!out.ok) {
            return `Worker 启动自检失败已上报（status=${out.status}）：${out.detail || '环境不可用'}。不要 attach，立即结束并说明失败原因。`
          }
          const mismatchNote = out.intent_mismatch ? '（提示：传入的 intent_id 与本地派单归属不一致，已忽略并以派单意图为准）' : ''
          return `Worker 启动自检已通过并登记（status=${out.status}，intent_id=${out.intent_id || '未记录'}）${mismatchNote}。请使用派单返回的 assignment_id 调用 armament_attach 绑定后开始工作。`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_exec',
      host: 'independent',
      description: 'Worker 统一命令执行工具（portable POSIX bash）。传入 script（bash 脚本内容）在目标目录执行；runner 自动注入 mproxy 代理、CA 证书和当前派单的 X-APF-Intent/X-APF-Attempt/X-APF-Fencing 请求头，并自动生成临时 curlrc 与 Python requests 租约头注入。因此 curl 可直接写 `curl -sS http://...`，不需要手动 source 代理环境脚本或手写 -H；禁止在脚本里使用跳过配置注入的 -q 参数、--noproxy、-NoProxy、unset HTTP_PROXY、NO_PROXY=* 等绕过/跳过注入的写法。attach 前仅允许本地自检（目标请求会被 mproxy 以 409 拒绝）。返回 exit code 与输出摘要，完整 stdout/stderr/meta 落盘到目标目录 inventory/exec-logs/<id>/。',
      parameters: {
        script: { type: 'string', required: true, description: '要执行的 POSIX bash 脚本内容（UTF-8）；例如 curl -sS http://target/login -o /tmp/login.html && cat /tmp/login.html。脚本工作目录默认为目标目录。' },
        cwd: { type: 'string', description: '可选：相对目标目录的子目录，默认目标根目录；不允许跳出目标目录。' },
        timeout_ms: { type: 'integer', description: '可选：超时毫秒，默认 120000，范围 1000-600000。' },
        target: { type: 'string', description: '可选：目标名称；托管 Worker 省略即可，自动使用本次派单目标；显式传入必须与派单目标一致。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const out = await svc.dshExec({
            target: args.target || '',
            sessionId: sessionIdOf(exec),
            agent,
            script: args.script ?? '',
            cwd: args.cwd ?? '',
            timeoutMs: args.timeout_ms,
          })
          const clip = (value, max = 6000) => {
            const s = String(value ?? '')
            if (s.length <= max) return s
            const head = Math.floor(max * 0.65)
            const tail = max - head
            return `${s.slice(0, head)}\n…（中间省略 ${s.length - max} 字符）…\n${s.slice(-tail)}`
          }
          const lines = [
            `armament_exec 执行完成（backend=${out.backend}，exit=${out.exit_code}，耗时 ${out.duration_ms}ms${out.timed_out ? '，已超时终止' : ''}${out.ok ? '' : '，失败'}）。`,
          ]
          if (out.note) lines.push(out.note)
          if (out.stdout) lines.push(`stdout:\n${clip(out.stdout)}`)
          if (out.stderr) lines.push(`stderr:\n${clip(out.stderr)}`)
          if (out.stdout_truncated || out.stderr_truncated) lines.push('注意：输出超过 8MB 上限，返回与日志中仅保留前 8MB 内容。')
          lines.push(`完整日志：${out.log_dir}（stdout.log / stderr.log / meta.json）`)
          const guardGuide = guidanceFromText(`${String(out.stdout || '')}\n${String(out.stderr || '')}`)
          if (guardGuide) lines.push(`【mproxy/硬闸处理指引】${guardGuide}`)
          return lines.join('\n')
        } catch (error) {
          const baseMsg = errorText(error)
          let guide = guidanceFromText(`${baseMsg}\n${String(error?.stdout || '')}\n${String(error?.stderr || '')}`)
          if (!guide && error && typeof error.code === 'string' && /^[A-Z][A-Z0-9_]{2,48}$/.test(error.code)) {
            guide = guidanceForGuardBlock({ code: error.code })
          }
          throw new Error(guide ? `${baseMsg}\n【处理指引】${guide}` : baseMsg)
        }
      },
    })

    add({
      name: 'armament_claim',
      host: 'independent',
      description: '已禁用：DSH Worker 不允许自行 claim/抢单。意图由 Planner 通过 armament_worker_run 原子派发，Worker 启动后只能调用 armament_attach 使用派单返回的 assignment_id 绑定。此工具仅为旧模式兼容入口，调用会返回错误提示。',
      parameters: {
        intent_id: { type: 'string', description: '要领取的 Armament 意图 id（已禁用，请改用 armament_attach）。' },
        target: { type: 'string', description: '目标名称（已禁用）。' },
        ttl: { type: 'integer', description: '已禁用。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute() {
        throw new Error('DSH Worker 禁止自行 claim 抢单：Planner 已通过 armament_worker_run 原子派单，请改为调用 armament_attach(intent_id, assignment_id) 绑定本次派单（target 可省略，自动使用派单目标）；assignment_id 在任务说明里。若没有 assignment_id，立即结束并报告 Planner 未派单。')
      },
    })

    add({
      name: 'armament_attach',
      host: 'independent',
      description: '绑定 Planner 的派单（替代旧 armament_claim）：必须用任务说明里的 intent_id 与 assignment_id 调用。成功后会返回本次派单的 attempt_id 与 fencing_token，并开始自动心跳。绑定后统一用 armament_exec 执行命令：代理、CA 与三个租约请求头由 armament_exec 自动注入，无需手动 source proxy-env 或手写 -H。Worker 不得自行 claim/抢单，也不能用别的 assignment_id。',
      parameters: {
        intent_id: { type: 'string', required: true, description: 'Planner 派发的 Armament 意图 id。' },
        assignment_id: { type: 'string', required: true, description: 'armament_worker_run 派单产生的 assignment_id（在任务说明中）。' },
        target: { type: 'string', description: '目标名称；托管 Worker 可省略，自动使用本次派单目标；如显式传入必须与派单目标一致。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const out = await svc.dshAttach({
            target: args.target || '',
            intentId: args.intent_id,
            assignmentId: args.assignment_id,
            agent,
            sessionId: sessionIdOf(exec),
          })
          const fenceText = out.fencing_token
            ? `网关派单凭据：attempt_id=${out.attempt_id}，fencing_token=${out.fencing_token}。后续统一用 armament_exec 执行命令，它会自动为每条请求注入 X-APF-Intent: ${out.intent_id}、X-APF-Attempt: ${out.attempt_id}、X-APF-Fencing 三个租约头；如果改用原生 shell 手工发包，则必须自行带这三个请求头（curl 用 -H "..."；Python requests 用 headers 字典），缺头或旧派单 token 会被 mproxy 以 409 FENCING_REQUIRED / STALE_LEASE 拒绝。fencing_token 不得写进证据或外传。`
            : ''
          const runtimeLines = []
          if (out.target_path) runtimeLines.push(`目标目录：${out.target_path}`)
          if (out.proxy_env_ps1) runtimeLines.push(`本目标代理环境（PowerShell）：${out.proxy_env_ps1}`)
          if (out.proxy_env_sh) runtimeLines.push(`本目标代理环境（POSIX）：${out.proxy_env_sh}`)
          if (out.curlrc) runtimeLines.push(`本目标 curlrc：${out.curlrc}`)
          if (out.capture_script) runtimeLines.push(`capture.py：${out.capture_script}`)
          const runtimeText = runtimeLines.length
            ? `\n运行路径与执行方式（直接使用，勿搜索旧目录）：\n${runtimeLines.map(line => `- ${line}`).join('\n')}\n- 所有命令统一通过 armament_exec 执行（portable POSIX bash）：代理、CA 和本次派单的 X-APF-Intent/X-APF-Attempt/X-APF-Fencing 三头由执行器自动注入，无需手动 source 代理环境脚本、无需跳过配置的参数或手写三头 -H；直接写 curl -sS http://target/... 即可。上面列出的代理环境与 curlrc 路径仅供排查诊断参考，正常发包不要手动加载。`
            : ''
          return `已绑定 Planner 派单：意图 ${out.intent_id}（目标 ${out.target}，负责人 ${out.owner}，状态 ${out.state}，assignment_id=${out.assignment_id}；实际已用 ${out.used_actual ?? 0}/${out.quota ?? '-'}，估算对照 ${out.used_reported ?? 0} 条不扣配额）。本派单不使用可过期重领的租约；失联/异常会转隔离待确认，需 Planner 显式重派。${fenceText ? `\n${fenceText}` : ''}${runtimeText}`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_heartbeat',
      host: 'independent',
      description: '为已绑定的意图刷新心跳时间。Planner 派单没有租约 TTL，心跳只记录最后一次存活（不会续租或阻止隔离）；DSH 插件默认每 60 秒自动心跳，通常无需手动调用。',
      parameters: {
        intent_id: { type: 'string', required: true, description: '已由你 attach 绑定的意图 id。' },
        target: { type: 'string', description: '目标名称；托管 Worker 可省略，自动使用本次派单目标；如显式传入必须与派单目标一致。' },
        ttl: { type: 'integer', description: '旧模式兼容字段；Planner 派单会忽略 TTL，不会延长租约。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const out = await svc.dshHeartbeat({ target: args.target, intentId: args.intent_id, agent, ttl: args.ttl, sessionId: sessionIdOf(exec) })
          return `已刷新意图 ${out.intent_id} 心跳（负责人 ${out.owner}；Planner 派单无 TTL，${out.lease_until ? `当前租约至 ${out.lease_until}` : '不依赖租约续期'}）。`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_note_usage',
      host: 'independent',
      description: '补记 DSH 估算对照数（不扣配额）：仅用于把插件没看到的脚本/浏览器批量请求估算补进 used_reported，供仪表盘异常提示与对账；配额唯一扣减来源是 mproxy 实际流量（used_actual），不要用本工具替代旁路代理。',
      parameters: {
        count: { type: 'integer', required: true, description: '本次补记的估算请求条数（1-50，只进 used_reported，不扣配额）。' },
        intent_id: { type: 'string', description: '意图 id；省略则使用你当前已绑定的意图。' },
        method: { type: 'string', description: '主要请求方法（GET/POST/PUT/PATCH/DELETE 等，默认 GET）。' },
        url: { type: 'string', description: '主要 URL（可选）。' },
        note: { type: 'string', description: '补记说明（可选）。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const out = await svc.noteDshUsage({
            agent,
            sessionId: sessionIdOf(exec),
            tool: 'dsh:manual',
            count: args.count,
            method: args.method || 'GET',
            url: args.url || '',
            note: args.note || 'Worker 手动补记估算对照',
          })
          if (out && out.skipped) return `未补记估算对照：${out.skipped}（请确认已先 armament_attach 绑定 Planner 派单）。`
          const b = out?.budget || {}
          return `已补记 ${out?.recorded ?? 0} 条估算对照（不扣配额；实际扣配额仍以 mproxy 流量为准）：${b.intent_id || args.intent_id || '当前意图'} 实际已用 ${b.used_actual ?? b.used ?? '-'} / 配额 ${b.quota ?? '-'}，估算累计 ${b.used_reported ?? '-'} 条。`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_record',
      host: 'independent',
      description: '把你在测试中得到的观察/证据正式写入 Armament 证据库（kind=evidence）、事实记录（kind=fact）或漏洞候选（kind=finding，进入待复核，由 Verifier 独立复核后转为已确认）。必须由已通过 armament_attach 绑定该意图的 DSH Worker 调用；只写真实做过的测试与结果，不写推测或未执行内容。按 DSH 漏洞标准，finding 候选需在 segments 中给出 entry（入口与可控输入）/controllability（可控性与复现差分）/sink（影响汇聚与后果证明）三段，否则只能停在待补证、不计入可报告漏洞。',
      parameters: {
        intent_id: { type: 'string', required: true, description: '你已 attach 绑定的意图 id。' },
        title: { type: 'string', required: true, description: '标题（简短中文，如「支付签名可伪造」或「I22 时间盲注确认首字符」）。' },
        summary: { type: 'string', required: true, description: '摘要：测试请求、参数、判定阈值、观察结果与结论，尽量附可复核数据。' },
        kind: { type: 'string', description: 'evidence（默认，落证据文件）、fact（仅事实观察，不进结论账本）或 finding（漏洞候选，status 固定为 open_proof_gap，待 Verifier 复核确认）。' },
        segments: { type: 'string', description: '可选（kind=finding 时强烈建议）：JSON 对象字符串，三段证据 {"entry":"入口/参数/认证上下文","controllability":"可控输入/复现差分","sink":"实际影响/响应证据"}。也可在 data.segments 中传。' },
        data: { type: 'string', description: '可选 JSON 对象字符串，补充结构化字段：url/endpoint、method、param、payload、observation、verdict、affected_points；kind=finding 时建议给 category、severity（critical/high/medium/low/info）、endpoint、evidence（证据 ref 数组）、segments 与可选 auth_required/conditional/pii_level。不要放 Cookie/Token/密码。' },
        force_new_finding: { type: 'boolean', description: '可选：仅 kind=finding 且确需绕过服务端去重时传 true（会记录 dedupe_overridden_by 审计字段）。' },
        target: { type: 'string', description: '目标名称；托管 Worker 可省略，自动使用本次派单目标；如显式传入必须与派单目标一致。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const extra = parseJsonObject(args.data)
          const payload = mergeSegments({ ...extra, title: args.title, summary: args.summary }, args.segments)
          const out = await svc.dshRecord({
            target: args.target, intentId: args.intent_id, agent,
            kind: args.kind ?? 'evidence', payload,
            forceNewFinding: Boolean(args.force_new_finding),
            sessionId: sessionIdOf(exec),
          })
          if (out.kind === 'finding') {
            const mergeNote = out.merged ? `（已按指纹合并到已有候选 finding_id=${out.duplicate_of || out.finding_id}，未新增重复行）` : ''
            const segCount = Object.keys(payload.segments || {}).length
            const segNote = segCount ? `｜三段证据 ${segCount}/3` : '｜⚠ 未提交三段证据，确认后仍会停在报告不可收录（待补证）'
            return `已写入 Armament 漏洞候选：intent=${out.intent_id}｜kind=finding｜finding_id=${out.finding_id}${mergeNote}｜状态=待复核(open_proof_gap)｜证据数 ${parseJsonObject(args.data).evidence?.length ?? 0}${segNote}。该发现已进入漏洞列表，但“已确认发现”计数需要 Router/Verifier 独立复核（armament_finding_verify）后才增加；可报告状态还取决于 DSH 漏洞标准（三段证据、证据文件、等级门槛），可由 Router 用 armament_standard 查看。`
          }
          return `已写入 Armament 证据：intent=${out.intent_id}｜kind=${out.kind}｜evidence_id=${out.evidence_id}｜evidence_ref=${out.evidence_ref}。收尾时把 evidence_ref 传给 armament_finish 的 evidence_refs；若是漏洞发现，请再用 armament_record(kind="finding", data 里带 evidence=["证据 ref"]、segments={entry/controllability/sink}) 写入漏洞候选。`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_finish',
      host: 'independent',
      description: '结束你已绑定（attach）的 Armament 意图并上报结论：state=done 时必须给 verdict 和至少一条 evidence_refs（由 armament_record 返回）；state=blocked 时必须给 reason 与 blocked_by；state=exhausted 时给 tried 或 remaining。调用后仪表盘意图状态与时间线会立即更新。',
      parameters: {
        intent_id: { type: 'string', required: true, description: '你已 attach 绑定的意图 id。' },
        state: { type: 'string', required: true, description: 'done | exhausted | blocked | stopped。' },
        verdict: { type: 'string', description: 'state=done 时必填：confirmed | ruled_out | open_proof_gap。' },
        reason: { type: 'string', description: '结论或原因摘要（中文，建议包含关键证据数据）。' },
        evidence_refs: { type: 'string', description: '证据引用，多个用换行或英文逗号分隔（复制 armament_record 返回的 evidence_ref）。' },
        tried: { type: 'string', description: '已尝试方向/检查，多个用换行分隔（exhausted 时建议至少 2 条）。' },
        remaining: { type: 'string', description: '未解决缺口或后续建议。' },
        blocked_by: { type: 'string', description: 'state=blocked 时的阻塞原因分类或说明。' },
        summary: { type: 'string', description: '可选结构化收尾摘要（中文，概括本意图产出/结论/未决点）；省略时服务端会自动按本意图的证据文件与图节点生成摘要。' },
        coverage_refs: { type: 'string', description: '可选：覆盖引用（意图/端点的已测记录），多个用换行或逗号分隔；A2 覆盖账落地前仅登记请求值，返回 coverage_unavailable。' },
        target: { type: 'string', description: '目标名称；托管 Worker 可省略，自动使用本次派单目标；如显式传入必须与派单目标一致。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const out = await svc.dshFinish({
            target: args.target,
            intentId: args.intent_id,
            agent,
            state: args.state,
            verdict: args.verdict,
            reason: args.reason,
            evidence: splitList(args.evidence_refs),
            tried: splitList(args.tried),
            remaining: args.remaining,
            blockedBy: args.blocked_by,
            summary: args.summary,
            coverageRefs: splitList(args.coverage_refs),
            sessionId: sessionIdOf(exec),
          })
          const wakeText = out.router_wake?.delivered
            ? '已立即唤醒 Router 继续复核/调度（不必等其他 Worker）。'
            : (out.router_wake?.queued
              ? 'Router 当前回合正忙，收尾唤醒已排队，回合结束后会立即继续。'
              : '')
          const summaryText = out.summary ? `｜摘要(${out.summary_source || 'auto'})：${String(out.summary).slice(0, 180)}` : ''
          return `已在 Armament 结束意图 ${out.intent_id}（目标 ${out.target}，状态 ${out.state}，结论 ${out.verdict || '无'}，证据数 ${out.evidence_count}）${summaryText}。仪表盘会显示本次收尾与证据。${wakeText}`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    // 适配 DSH Worker 的原生发包方式：不强迫使用某个本地脚本，而是观察 tools/result，
    // 把 web_fetch / pwsh / cua_run_code / 浏览器发出的请求自动写进 Armament 预算账本。
    if (typeof ctx.on === 'function') {
      ctx.on('tools/result', (exec, result) => {
        try {
          if (!exec || !exec.name || String(exec.name).startsWith('armament_')) return
          const usage = inferDshHttpUsage(exec.name, exec.arguments || {}, result)
          if (!usage || !(usage.count > 0)) return
          let agent
          try { agent = workerAgentKey(exec) } catch { return }
          void svc.noteDshUsage({
            agent,
            sessionId: sessionIdOf(exec),
            tool: `dsh:${exec.name}`,
            count: usage.count,
            method: usage.method,
            url: usage.url,
            status: usage.status,
            note: usage.note,
          }).catch((error) => {
            svc.logger?.warn?.(`dsh-armament: 原生工具预算记账失败：${errorText(error)}`)
          })
        } catch {
          // 观察者失败不能影响 Worker 工具本身的执行结果。
        }
      })

      // 出站唯一通道硬闸（WP-1）：Worker 在调用 pwsh/bash/cua_run_code/web_fetch 前
      // 先做内联 HTTP 检测；目标范围直连或显式绕过代理一律拒绝。仅在 worker preset 生效，
      // 不影响 Router 自己的工具调用。
      if (role === 'worker') {
        ctx.on('tools/pre-execute', async (exec, next) => {
          try {
            if (!exec || !exec.name || String(exec.name).startsWith('armament_')) return next()
            let octx = null
            try {
              octx = svc.outboundContext?.({
                sessionId: sessionIdOf(exec),
                agent: workerAgentKey(exec),
              }) || null
            } catch {
              octx = null
            }
            if (!octx) return next()
            const decision = evaluateOutboundToolCall({
              toolName: exec.name,
              args: exec.arguments || {},
              scopeHosts: octx.scopeHosts || [],
              activeProxyPort: octx.activeProxyPort || 0,
            })
            if (decision?.allowed) return next()
            const code = String(decision?.code || 'OUTBOUND_DENIED')
            const reason = String(decision?.reason || '出站策略拒绝')
            const fix = String(decision?.fix || '')
            svc.logger?.warn?.(`dsh-armament: 出站闸门拒绝 ${exec.name}（${code}）：${reason}`)
            return {
              kind: 'deny',
              reason: `[Armament 出站闸门 ${code}] ${reason}${fix ? ` 修复：${fix}` : ''}`,
              info: { name: 'ArmamentOutboundPolicy', code, reason },
            }
          } catch {
            return next()
          }
        })
      }
    }
  }

  if (role === 'router') {
    add({
      name: 'armament_worker_run',
      host: 'independent',
      description: '派生一个 Armament Worker 子代理（preset=armament-worker）执行指定意图。Planner 必须先在参数里给出 intent_id：本工具会在 spawn 前通过 /api/dsh/assign 原子占用该意图（只成功一次、随即移出待领取池），再派生 Worker；Worker 启动后凭任务里的 assignment_id 调用 armament_attach 绑定，不允许自行 claim/抢单。子代理在独立上下文中运行，完成后结果自动回送当前会话。',
      parameters: {
        description: { type: 'string', required: true, description: '3-8 个中文字的任务短标题，用于界面展示。' },
        prompt: { type: 'string', required: true, description: '完整自足的任务说明：目标、允许的动作边界、证据要求与交付格式。子代理看不到当前对话，必须写清楚。' },
        skills: { type: 'string', description: '可选：本次任务要求 Worker 必读的技能名，多个用逗号或换行分隔（如 payloader-web-attack-manual,pengstrike）；会写入任务提示，Worker 必须先调用 skill 工具加载。' },
        name: { type: 'string', description: '可选子代理名：1-32 位小写字母、数字、连字符，字母开头，不能是 lead。' },
        target: { type: 'string', description: '可选 Armament 目标名称，会写入任务提示。' },
        intent_id: { type: 'string', required: true, description: '要派发的意图 id（必须是待领取意图）；工具会原子占用它再 spawn Worker。' },
        budget_override: { type: 'boolean', description: '仅当用户明确确认“已超全局预算软顶仍继续派单”时传 true；省略时超软顶会拒绝派发。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        const subagents = ctx.get('subagents') ?? ctx.subagents
        if (!subagents || typeof subagents.startActivation !== 'function') {
          return '启动失败：当前 DSH 组合没有可用的 subagents 服务，无法派生 Worker。'
        }
        const parent = exec?.agent
        if (!parent) return '启动失败：缺少调用代理上下文（exec.agent 为空），无法建立父子关系。'
        let permissionPresets
        let sandboxPolicy
        try { permissionPresets = ctx.get('permissionPresets') ?? ctx.permissionPresets } catch {}
        try { sandboxPolicy = ctx.get('sandboxPolicy') ?? ctx.sandboxPolicy } catch {}
        const perm = workerPermissionCheck(permissionPresets, sandboxPolicy, parent)
        if (perm.checked && !perm.ok) {
          if (perm.auto_review) {
            return `未派发：当前对话的访问模式是「${perm.label}」。该实验模式会在每次工具调用前额外请求一次模型审查，Worker 子代理的审批策略固定为 never，审查失败、超时、输出不合法或拒审都会导致工具体不执行（历史会话因此出现大量 AUTO_REVIEW_FAILED），且每个调用多耗一次模型请求，无法稳定运行。请先把输入框底部的访问模式切换为「完全权限」再调用本工具；切换后新派发的 Worker 会自动继承完全权限。`
          }
          return `未派发：当前对话的访问模式是「${perm.label}」，而 DSH 子代理启动时会固定继承当前权限、之后无法在子代理内提升。Windows 工作区写沙箱在此机器会因 ACL 授权失败（Win32 5）导致 Worker 的 pwsh / cua_run_code 全部无法启动、web_fetch 又只能 GET，Worker 将无法执行 POST 登录和业务逻辑测试。请先把输入框底部的访问模式切换为「完全权限」再调用本工具；切换后新派发的 Worker 会自动继承完全权限。`
        }
        const permissionNote = perm.status === 'unverified_host_service_missing'
          ? '权限预检：宿主权限服务不可用，未能预验证父会话访问模式；Worker 开始前必须用 armament_preflight 做 pwsh/临时文件自检并以自检结果为准。'
          : `权限预检：${perm.label}（${perm.status}）。`
        const sessionId = sessionIdOf(exec)
        let resolvedTarget = null
        try {
          resolvedTarget = await svc.resolveTarget(args.target, { sessionId })
        } catch {
          resolvedTarget = null
        }
        const targetName = resolvedTarget?.name || args.target || ''
        let intentId = String(args.intent_id || '').trim()
        if (!intentId) {
          return '未派发：Planner 必须显式传入待领取意图的 intent_id。本模式不允许 Worker 自行 claim 抢单，也不能派生没有意图的 Worker；请先用 armament_status 查看待领取意图后再调用。'
        }
        let assignmentId = ''
        let assignmentState = ''
        let assignmentAttemptId = ''
        let assignedTargetPath = String(resolvedTarget?.path || '')
        let assignedTargetHosts = Array.isArray(resolvedTarget?.hosts) ? resolvedTarget.hosts : []
        let pendingRunId = ''
        if (intentId) {
          const running = (svc.listDshWorkers?.(targetName, sessionId) || []).filter(w => w.status === 'running')
          const duplicate = running.find(w => w.intent_id && (
            w.intent_id === intentId || w.intent_id.startsWith(intentId) || intentId.startsWith(w.intent_id)
          ))
          if (duplicate) {
            return `跳过重复派发：意图 ${intentId} 已有运行中的 DSH Worker（${duplicate.name || duplicate.id}）。`
          }
          let snapshot = null
          try {
            snapshot = await svc.snapshot(targetName, { fresh: true, sessionId })
          } catch (error) {
            // fail-closed：态势读取失败时无法确认意图是否已被领取/重复派发，宁停勿重。
            return `未派发：无法读取目标 ${targetName || args.target || '当前目标'} 的最新态势（${errorText(error)}）。为防止重复派发，已暂停启动 Worker；请稍后重试先确认 armament_status。`
          }
          if (!snapshot) {
            return `未派发：目标 ${targetName || args.target || '当前目标'} 的态势为空，无法确认意图状态；为防止重复派发，已暂停启动 Worker。`
          }
          const gcap = snapshot.budget_global || {}
          if (gcap.exceeded && args.budget_override !== true) {
            return `未派发：全局预算软顶已超限（实际 active+未归因发包 ${gcap.used_actual ?? '-'} / 软顶 ${gcap.soft_cap ?? '-'}，当前 running 意图配额 ${gcap.running_quota ?? '-'} × ${gcap.factor ?? 1.5}）。自动派单与新派发已暂停；请先由用户确认：追加预算/暂停意图，或明确要求“超软顶继续”后带 budget_override=true 再派发。`
          }
          const found = (snapshot.intents || []).find(i => i.id === intentId || i.id.startsWith(intentId) || intentId.startsWith(i.id))
          if (!found) return `未派发：目标 ${snapshot.target_name || targetName || '当前目标'} 中找不到意图 ${intentId}。`
          if (String(found.status || '').toLowerCase() === 'quarantined') {
            return `未派发：意图 ${found.id} 已隔离待确认（quarantine），不会自动回到待领取池；请确认旧 Worker 已停止后调用 armament_assignment_requeue(intent_id="${found.id}", confirm=true, reason="...") 显式重派。`
          }
          const claimable = ['proposed', 'open', 'pending', 'claimable'].includes(String(found.status || '').toLowerCase()) || found.status_cn === '待领取'
          if (!claimable) {
            return `未派发：意图 ${found.id} 当前状态为「${found.status_cn || found.status || '未知'}」，只有“待领取”意图可以派发（已派出的意图已移出待领取池，不会也不能被重复派发）。`
          }
          intentId = found.id
          // P0-3：稳定 request_id：同一工具调用内网络错误重试幂等复用，避免响应丢失后重复派单。
          const requestId = `dsh-${String(sessionId || 'session').replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 32) || 'session'}-${intentId}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`
          let assigned = null
          let assignErr = null
          for (let attempt = 0; attempt < 2; attempt += 1) {
            try {
              assigned = await svc.dshAssign({
                target: targetName || args.target,
                intentId,
                planner: `dsh:planner-${String(sessionId || 'session').replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 40) || 'session'}`,
                requestId,
                workerHint: args.name || args.description || '',
                sessionId,
              })
              assignErr = null
              break
            } catch (error) {
              assignErr = error
              const status = Number(error?.status || 0)
              if (status >= 400 && status < 500) break
              if (attempt === 0) await new Promise(resolve => setTimeout(resolve, 250))
            }
          }
          if (assignErr) {
            const assignStatus = Number(assignErr?.status || 0)
            // 4xx 是服务端明确拒绝（意图已被其他 Planner 占用、状态不符等）：本次请求未占用成功，
            // 绝不能刷新后把别人刚成功建立的 running 派单当“响应丢失”去隔离。
            if (assignStatus >= 400 && assignStatus < 500) {
              return `未派发：意图 ${intentId} 被服务端明确拒绝（${errorText(assignErr)}）。该意图可能已被其他 Planner/进程占用或状态已变化；本次未改动任何现有派单，请刷新态势后处理。`
            }
            // 仅网络错误/5xx 才可能是“请求已提交但响应丢失”。刷新态势后还必须用本次
            // request_id 与 assignment_request_id 对上，才允许隔离对应 assignment，
            // 防止两个 Planner 并发争抢时误隔离成功者的活跃派单。
            try {
              const after = await svc.snapshot?.(targetName || args.target || '', { fresh: true, sessionId })
              const rowAfter = (after?.intents || []).find(i => i.id === intentId || i.id.startsWith(intentId) || intentId.startsWith(i.id))
              if (rowAfter && String(rowAfter.status || '').toLowerCase() === 'running') {
                const rowAid = String(rowAfter.assignment_id || '').trim()
                const rowReqId = String(rowAfter.assignment_request_id || '').trim()
                if (rowReqId && rowReqId === requestId && rowAid) {
                  try {
                    await svc.dshCloseAssignment?.({
                      target: targetName || args.target,
                      intentId,
                      assignmentId: rowAid,
                      mode: 'quarantined',
                      reason: `assign 响应丢失（${errorText(assignErr)}），刷新态势确认本次 request_id 已提交但本地无 run 可接管，转隔离待确认`,
                      actor: 'dsh-armament',
                      sessionId,
                    })
                  } catch (closeError) {
                    return `未派发：意图 ${intentId} 的 assign 请求响应丢失（${errorText(assignErr)}）；刷新态势确认本次派单 ${rowAid} 已提交（request_id 匹配），但转隔离失败（${errorText(closeError)}）。请立即人工确认并收口该意图，不要重复派同一意图。`
                  }
                  return `未派发：意图 ${intentId} 的 assign 请求响应丢失（${errorText(assignErr)}；同 request_id 已重试一次）；刷新态势确认本次派单 ${rowAid} 已提交（request_id 匹配），因本地无法登记占位 run 已转隔离待确认（不会自动重派）；请确认后由 Planner 调用 armament_assignment_requeue 显式重派。`
                }
                return `未派发：意图 ${intentId} 原子占用请求失败（${errorText(assignErr)}；同 request_id 已重试一次）。刷新态势发现其当前为运行中（assignment_id=${rowAid || '未知'}），但 request_id 与本次派发不匹配，无法确认是本请求产生；为防误伤其他 Planner 的活跃派单，未执行隔离。请刷新态势确认后人工处理。`
              }
            } catch { /* 态势刷新失败时回退到普通失败提示 */ }
            return `未派发：意图 ${intentId} 原子占用失败（${errorText(assignErr)}；同 request_id 已重试一次）。请刷新态势确认；如果该意图已显示运行中派发，请等待其进入隔离后用 armament_assignment_requeue 显式重派，不要重复派同一意图。`
          }
          if (assigned?.ok === false || !assigned?.assignment_id) {
            return `未派发：意图 ${intentId} 原子占用失败（可能已被其他 Planner/进程抢先派发）。请刷新态势后再决定下一条意图，不要重复派同一意图。`
          }
          assignmentId = assigned.assignment_id
          assignmentState = assigned.assignment_state || 'dispatching'
          assignmentAttemptId = assigned.attempt_id || ''
          if (assigned.target_path) assignedTargetPath = String(assigned.target_path)
          if (assigned.target) targetName = String(assigned.target)
          // P0-3：assign 成功立刻登记占位 run 并启动 attach watchdog，覆盖 spawn 挂起窗口。
          try {
            const reserved = svc.reserveDshAssignment?.({
              assignmentId,
              intentId,
              name: args.name || args.description || intentId,
              label: args.description,
              target: targetName || args.target || '',
              targetPath: assignedTargetPath,
              scopeHosts: assignedTargetHosts,
              sessionId,
            })
            if (!reserved?.id) throw new Error('服务未返回占位 run id')
            pendingRunId = reserved.id
            // 先把占位 run 落盘，确保 spawn 期间插件崩溃后重启仍能收口该派单。
            await svc._saveDshWorkers?.()
          } catch (error) {
            try {
              await svc.dshCloseAssignment?.({
                target: targetName || args.target, intentId, assignmentId,
                mode: 'quarantined', reason: `派单占位登记失败：${errorText(error)}`,
                actor: 'dsh-armament', sessionId,
              })
            } catch { /* 由服务端隔离态兜底 */ }
            return `未派发：意图 ${intentId} 已被占用（assignment_id=${assignmentId}），但本地派单登记失败（${errorText(error)}），派单已转隔离待确认；请确认后由 Planner 显式 requeue。`
          }
        }
        const targetRuntime = targetRuntimePaths(assignedTargetPath, svc.frameworkDir)
        const prompt = buildWorkerTaskPrompt({
          taskPrompt: args.prompt,
          intentId,
          assignmentId,
          assignmentAttemptId,
          targetName,
          targetRuntime,
          permissionNote,
          skills: args.skills || '',
        })
        const spawnTimeoutMs = Math.max(200, Number(svc.attachTimeoutMs) || 180000)
        let spawnTimer = null
        try {
          const activationPromise = subagents.startActivation({
            provider: 'spawn',
            label: args.description,
            ...(args.name ? { name: args.name } : {}),
            prompt: [{ type: 'text', text: prompt }],
            parent,
            agentPreset: 'armament-worker',
            maxDepth: 1,
            signal: exec.signal,
            delivery: 'parent',
          })
          const timeoutPromise = new Promise((_, reject) => {
            spawnTimer = setTimeout(() => {
              const err = new Error(`等待宿主创建子代理超过 ${Math.round(spawnTimeoutMs / 1000)} 秒`)
              err.code = 'SPAWN_TIMEOUT'
              reject(err)
            }, spawnTimeoutMs)
          })
          let started
          try {
            started = await Promise.race([activationPromise, timeoutPromise])
          } catch (error) {
            if (error?.code === 'SPAWN_TIMEOUT' && activationPromise && typeof activationPromise.then === 'function') {
              // 超时后宿主若迟到创建了子代理，尽力回收，避免孤儿 Worker 继续运行
              activationPromise.then((late) => {
                try { if (late && typeof late.dispose === 'function') void Promise.resolve(late.dispose()).catch(() => {}) } catch { /* ignore */ }
                try {
                  const subsLate = ctx.get('subagents') ?? ctx.subagents
                  if (late?.childId && subsLate && typeof subsLate.interrupt === 'function') {
                    void Promise.resolve(subsLate.interrupt(late.childId, { kind: 'ancestor', agent: parent })).catch(() => {})
                  }
                } catch { /* ignore */ }
              }, () => {})
            }
            throw error
          } finally {
            if (spawnTimer) {
              clearTimeout(spawnTimer)
              spawnTimer = null
            }
          }
          const runId = String(started.childId || started.name || '')
          if (!runId) {
            // 宿主没有返回 childId：无法确认 Worker 是否已启动，按隔离处理，等待显式重派。
            if (pendingRunId) {
              svc.settleDshWorker?.(pendingRunId, {
                status: 'lost', stopReason: 'spawn_no_child_id',
                closeMode: assignmentId ? 'quarantined' : '',
              })
            } else if (assignmentId) {
              void svc.dshCloseAssignment?.({
                target: targetName || args.target,
                intentId,
                assignmentId,
                mode: 'quarantined',
                reason: 'spawn 未返回 childId，无法确认 Worker 是否启动',
                actor: 'dsh-armament',
                sessionId,
              })
            }
            return `启动未完成：宿主 startActivation 未返回 childId/name，无法确认 Worker 是否启动；意图 ${intentId} 的派单已转隔离待确认（assignment_id=${assignmentId}），不会自动重派，请确认后由 Planner 调用 armament_assignment_requeue 显式重派。`
          }
          const subs = ctx.get('subagents') ?? ctx.subagents
          const handle = {
            result: started.result,
            ...(typeof started.dispose === 'function' ? { dispose: () => started.dispose() } : {}),
            ...(subs && typeof subs.interrupt === 'function' && started.childId ? {
              interrupt: () => subs.interrupt(started.childId, { kind: 'ancestor', agent: parent }),
            } : {}),
          }
          let bound = null
          if (pendingRunId && typeof svc.bindDshWorkerChild === 'function') {
            bound = svc.bindDshWorkerChild(pendingRunId, {
              childId: runId,
              name: started.name || args.name || runId,
              handle,
            })
          } else {
            const registered = svc.registerDshWorker?.({
              childId: runId,
              pendingId: pendingRunId,
              name: started.name || args.name || runId,
              label: args.description,
              target: targetName,
              targetPath: assignedTargetPath,
              scopeHosts: assignedTargetHosts,
              intentId,
              assignmentId,
              assignmentState: assignmentState || 'dispatching',
              sessionId,
              handle,
            })
            bound = registered ? { ok: true } : { ok: false, error: 'register_failed' }
          }
          if (bound && bound.ok === false) {
            // 占位 run 已因 attach 超时被 watchdog 转隔离：回收迟到的宿主子代理，不把它登记为运行中。
            try { if (typeof started.dispose === 'function') await Promise.resolve(started.dispose()) } catch { /* best effort */ }
            try {
              if (started.childId && subs && typeof subs.interrupt === 'function') {
                await Promise.resolve(subs.interrupt(started.childId, { kind: 'ancestor', agent: parent }))
              }
            } catch { /* best effort */ }
            return `启动未完成：派单占位 run 在 spawn 返回前已进入终态（${bound.status || bound.stopReason || bound.error || 'lost'}，assignment_id=${assignmentId}）；已尽力回收迟到的子代理，意图不会自动重派，请确认后用 armament_assignment_requeue 显式重派。`
          }
          if (started.result && typeof started.result.then === 'function') {
            started.result.then(
              (result) => {
                const stopReason = String(result?.stopReason || '')
                const cancelled = /abort|cancel|interrupt/i.test(stopReason)
                svc.settleDshWorker?.(runId, {
                  status: cancelled ? 'cancelled' : 'done',
                  stopReason: stopReason || (cancelled ? 'cancelled' : 'done'),
                })
              },
              (error) => svc.settleDshWorker?.(runId, {
                status: 'failed',
                stopReason: String(error?.code || error?.name || 'error').slice(0, 60),
              }),
            )
          }
          return `已由 Planner 原子派发并启动 Armament Worker 子代理：${started.name}（childId=${started.childId}，intent=${intentId}，assignment_id=${assignmentId}）。该意图已移出待领取池，Worker 启动后会调用 armament_attach 绑定；完成时结果自动回送当前会话。如需中止，可调用 armament_worker_cancel（child_id 或 intent_id）。`
        } catch (error) {
          const code = error?.code ?? error?.name ?? ''
          const message = error?.message ?? String(error)
          const limit = code === 'ACTIVATION_LIMIT_REACHED' || /ACTIVATION_LIMIT_REACHED|capacity|容量|上限/i.test(message)
          // P1-2：只有明确“未启动”（并发容量满）才安全回 open；超时/未知异常无法确认是否
          // 已创建子代理，一律转 quarantined，等待确认后显式 requeue，避免二次派发双 Worker。
          const ambiguous = Boolean(assignmentId) && !limit
          const closeMode = ambiguous ? 'quarantined' : 'open'
          const why = `spawn 失败（${code || 'ERROR'}）：${String(message).slice(0, 200)}`
          if (assignmentId) {
            if (pendingRunId) {
              svc.settleDshWorker?.(pendingRunId, {
                status: code === 'SPAWN_TIMEOUT' ? 'lost' : 'failed',
                stopReason: String(code || 'spawn_failed').slice(0, 60),
                closeMode,
              })
            } else if (typeof svc._releaseDshRunIntent === 'function') {
              void svc._releaseDshRunIntent({
                targetPath: resolvedTarget?.path || '',
                target: targetName || args.target || '',
                scopeHosts: Array.isArray(resolvedTarget?.hosts) ? resolvedTarget.hosts : [],
                intentId,
                assignmentId,
                assignmentState,
                agent: '',
                conversationId: sessionId,
              }, why, closeMode)
            } else {
              try {
                await svc.dshCloseAssignment?.({
                  target: targetName || args.target,
                  intentId,
                  assignmentId,
                  mode: closeMode,
                  reason: why,
                  actor: 'dsh-armament',
                  sessionId,
                })
              } catch { /* 由重试/隔离态兜底 */ }
            }
          }
          if (limit) {
            return `启动失败：子代理并发容量已满（ACTIVATION_LIMIT_REACHED），意图 ${intentId} 的派单已退回待领取（未 spawn Worker）。请等待现有子代理完成或减少并行 Worker 后重试。详情：${message}`
          }
          if (code === 'SPAWN_TIMEOUT') {
            return `启动超时（SPAWN_TIMEOUT）：${message}。无法确认宿主是否已创建 Worker，意图 ${intentId} 的派单已转入隔离待确认（不会自动重派）；请确认 Worker 状态后由 Planner 调用 armament_assignment_requeue 显式重派。`
          }
          if (ambiguous) {
            return `启动失败（${code || 'ERROR'}）：${message}。由于无法确认 Worker 是否已启动，意图 ${intentId} 的派单已转入隔离待确认（不会自动重派）；请确认 Worker 已停止后由 Planner 调用 armament_assignment_requeue 显式重派。`
          }
          return `启动失败（${code || 'ERROR'}）：${message}。意图 ${intentId} 的派单已尝试退回待领取（未 spawn Worker）；如状态异常请刷新 armament_status 确认。`
        }
      },
    })

    add({
      name: 'armament_worker_cancel',
      host: 'independent',
      description: '取消当前会话里一个运行中的 Armament Worker 子代理（按 child_id 或 intent_id），调用宿主 dispose()/interrupt() 并收口其意图：尚未 attach 的派单确认没发包，退回待领取；已 attach 的派单转入隔离（quarantined），不会自动回到待领取池，确认旧 Worker 已停后需用 armament_assignment_requeue 显式重派。仅在需要中止跑偏、重复或超时的 Worker 时使用；无法获得宿主确认时会如实返回未确认，不会伪装已取消。',
      parameters: {
        child_id: { type: 'string', description: 'armament_worker_run 返回的 childId；与 intent_id 至少给一个。' },
        intent_id: { type: 'string', description: 'Worker 正在执行的意图 id；与 child_id 至少给一个。' },
        reason: { type: 'string', description: '可选取消原因，写入审计与 Worker 停止说明。' },
        target: { type: 'string', description: '可选目标名称（仅用于界面提示；归属仍按当前会话校验）。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        const childId = String(args.child_id || '').trim()
        const intentId = String(args.intent_id || '').trim()
        if (!childId && !intentId) return '取消失败：至少提供 child_id 或 intent_id。'
        try {
          const out = await svc.cancelDshWorker({
            childId,
            intentId,
            sessionId: sessionIdOf(exec),
            reason: args.reason || 'router',
          })
          if (out.skipped === 'not_running') return `无需取消：${out.message}`
          return out.ok
            ? `已取消 Armament Worker：${out.name || out.child_id}（childId=${out.child_id}，意图=${out.intent_id || '-'}，方式=${out.mode}，状态=${out.status}）。`
            : `未确认取消 Armament Worker：${out.message}`
        } catch (error) {
          return `取消失败：${errorText(error)}`
        }
      },
    })

    add({
      name: 'armament_assignment_requeue',
      host: 'independent',
      description: '显式重派/重新打开：把 Planner 派单后失败/超时/取消而隔离（quarantined）的意图，或 Worker 已收口为 blocked（例如遭遇 PAUSED_CHANNEL 等本地故障、修复后需重跑）的意图，放回待领取池；保留此前 attempts 历史并记录原因。隔离/阻塞不会自动回 open，防止不确定旧 Worker 是否还在跑时重复派发；调用前请确认旧 Worker 已停止/已取消且阻塞原因已解除。必须显式传 confirm=true，否则不执行。仅 Planner/Router 可调用。',
      parameters: {
        intent_id: { type: 'string', required: true, description: '已隔离（quarantined）或已阻塞（blocked）、需要重派/重新打开的意图 id。' },
        reason: { type: 'string', required: true, description: '重派原因：说明已确认旧 Worker 停止/为何可安全重派，会写入隔离与重派审计。' },
        confirm: { type: 'boolean', description: '必须为 true 才执行重派；表示已确认旧 Worker 停止且接受旧派单凭据彻底作废。' },
        target: { type: 'string', description: '可选目标名称；省略使用当前目标或隔离记录所属目标。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        const intentId = String(args.intent_id || '').trim()
        if (!intentId) return '重派失败：缺少 intent_id。'
        if (args.confirm !== true) {
          return `未重派：显式重派必须传 confirm=true（表示已确认旧 Worker 已停止、旧派单凭据作废），意图 ${intentId} 保持隔离待确认。`
        }
        const reason = String(args.reason || '').trim()
        if (!reason) return `未重派：缺少 reason，请说明已确认旧 Worker 停止的依据；意图 ${intentId} 保持隔离。`
        try {
          const out = await svc.dshCloseAssignment({
            target: args.target || '',
            intentId,
            mode: 'requeue',
            reason,
            actor: workerAgentKey(exec),
            sessionId: sessionIdOf(exec),
          })
          return `已显式重派：意图 ${out.intent_id}（目标 ${out.target}）现状态=${out.state || 'open'}，assignment_state=${out.assignment_state || '-'}。请刷新态势后重新用 armament_worker_run(intent_id="${out.intent_id}") 派发新 Worker；旧 assignment_id/token 已作废，不能复用。`
        } catch (error) {
          return `重派失败：${errorText(error)}`
        }
      },
    })

    add({
      name: 'armament_project_create',
      host: 'independent',
      description: '为当前对话创建一个全新的独立 Armament 项目（mission bootstrap），并只把当前对话绑定到该项目；不会复用或修改其他对话的项目。当用户在本对话给出新的测试目标、或 armament_status 返回 NO_SESSION_PROJECT 时，第一步调用本工具。',
      parameters: {
        name: { type: 'string', required: true, description: '项目 slug：2-60 位小写英文/数字/连字符/下划线，如 demo-app-20261220。' },
        display_name: { type: 'string', description: '可选中文展示名，如「示例应用黑盒测试」。' },
        scope: { type: 'string', required: true, description: '测试范围：推荐直接写完整 URL（如 https://example.com 或 http://127.0.0.1:8080），多个用逗号或换行分隔；只写 host:port 时按端口/objective 推断协议并返回提醒。' },
        objective: { type: 'string', required: true, description: '本次测试的目标、账号规则、允许的操作与禁止边界（中文，越具体越好）。' },
        lab: { type: 'boolean', description: '是否靶场/实验模式；全为 localhost/127.0.0.1 时默认 true，非回环地址不能设为 true。' },
        allow_write: { type: 'boolean', description: '是否允许修改类操作（POST/PUT/PATCH/DELETE 等）；用户明确授权时传 true。' },
        scheme: { type: 'string', description: '默认协议 http 或 https，默认 http。' },
        workers: { type: 'integer', description: '项目初始 Worker 槽位数，1..5，默认 2。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const out = await svc.createProject({
            sessionId: sessionIdOf(exec),
            name: args.name,
            displayName: args.display_name ?? '',
            scope: args.scope,
            objective: args.objective,
            lab: args.lab,
            allowWrite: args.allow_write,
            scheme: args.scheme,
            workers: args.workers,
          })
          return [
            `已创建并绑定当前对话的独立 Armament 项目「${out.target}」。`,
            `- 路径：${out.path}`,
            `- 范围：${out.scope.join(', ')}（${out.scheme}）`,
            ...(out.scope_warnings?.length ? out.scope_warnings.map(w => `- ⚠ 范围推断提醒：${w}`) : []),
            `- 模式：${out.lab ? '靶场 lab' : '常规'}；${out.allow_write ? '允许写操作（POST/PUT/PATCH/DELETE）' : '仅只读测试'}；Worker 槽位 ${out.workers}`,
            `- mproxy 旁路：${out.capture?.ok ? `已就绪（${out.capture.started ? '本次启动' : '已在运行'}，监听 ${out.capture.listen || '未知'}）` : `⚠ 未启动（${out.capture?.error || '未知原因'}）；Worker 发包前需先在目标目录执行 capture.py ensure`}`,
            '- 绑定：仅当前对话，不影响其他对话；项目中尚无历史发现与意图。',
            '- 漏洞标准：默认使用内置「Armament DSH 通用漏洞标准 v1.0」；查看/自定义用 armament_standard(action="show" / "set")，用户提供自己的标准 JSON 时再修改。',
            '下一步：调用 armament_intent_create 为本项目创建初始意图，然后用 armament_worker_run 派发（或开启 armament_autodispatch 自动派单）。',
          ].join('\n')
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_intent_create',
      host: 'independent',
      description: '在当前对话绑定的 Armament 项目中创建一个可被 Worker 领取的意图（intent）。必须带具体 URL/端点、执行步骤、验收标准与探测预算；创建后状态为待领取，可由 armament_worker_run 或自动派单派发。',
      parameters: {
        summary: { type: 'string', required: true, description: '中文任务摘要（一句话，如「初始侦察：枚举本地靶场入口与页面」）。' },
        details: { type: 'string', required: true, description: '完整可执行说明：目标 URL/端点、账号与操作边界、执行步骤、证据要求。这个意图会交给看不到当前对话的 Worker，必须自足。' },
        directions: { type: 'string', description: '多方向列表（最多 3 个，用换行或逗号分隔），如「首页与 robots 枚举」「常见目录与入口探测」。' },
        acceptance: { type: 'string', description: '验收标准：什么产出算完成。' },
        why: { type: 'string', description: '为什么做这个意图、与总目标的关系。' },
        falsify: { type: 'string', description: '什么结果说明该方向无效或应转方向。' },
        test_class: { type: 'string', description: '测试分类，如 recon-web、api-semantics、auth-bypass、sqli-impact、traversal-file-read、vuln-verify。' },
        priority: { type: 'integer', description: '优先级 0..10，默认 5。' },
        budget: { type: 'integer', description: '该意图的探测请求预算（100..5000），请按任务实际需要给足，默认 200。' },
        target: { type: 'string', description: '可选项目名；省略则使用当前对话绑定的项目。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const out = await svc.createIntent({
            sessionId: sessionIdOf(exec),
            summary: args.summary,
            details: args.details,
            directions: args.directions,
            acceptance: args.acceptance,
            why: args.why,
            falsify: args.falsify,
            testClass: args.test_class,
            priority: args.priority,
            budget: args.budget,
            target: args.target,
          })
          const clampNote = out.budget_clamped
            ? `预算说明：请求值 ${out.budget_requested} 不在合法范围 100..5000，已调整为 ${out.budget} 次探测（低于 100 按 100 计，高于 5000 按 5000 计）。`
            : ''
          return [
            `已创建意图 ${out.id}（项目 ${out.target}，状态 ${out.state === 'open' ? '待领取/open' : out.state}，预算 ${out.budget} 次探测，优先级 ${out.priority}${out.test_class ? `，分类 ${out.test_class}` : ''}）。`,
            `摘要：${out.summary}`,
            ...(clampNote ? [clampNote] : []),
            `下一步：调用 armament_worker_run(intent_id="${out.id}", description="...", prompt="...") 派发 Worker；或开启 armament_autodispatch 自动派单。`,
          ].join('\n')
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_autodispatch',
      host: 'independent',
      description: '管理当前对话的 Armament 自动派单：status 查看状态；enable 在用户确认后开启（宿主定期检查待领取意图，有空闲并发时自动唤醒本对话派发 Worker）；disable 关闭并删除宿主定时任务。开启/关闭只在用户明确要求时调用。',
      parameters: {
        action: { type: 'string', required: true, description: 'status | enable | disable' },
        target: { type: 'string', description: '目标名称；省略则使用当前对话绑定的项目。' },
        interval_seconds: { type: 'integer', description: '两次自动唤醒之间的最短秒数，60..3600，默认 60。' },
        max_workers: { type: 'integer', description: '自动派发的并发 DSH Worker 上限，1..6，默认 2。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        const manager = svc.autoDispatch
        if (!manager) return '当前插件没有加载自动派单调度器（autoDispatch 不可用）。'
        const action = String(args.action || '').trim().toLowerCase()
        if (!['status', 'enable', 'disable'].includes(action)) {
          throw new Error(errorText(new BridgeError('INVALID_PARAMS', 'action 只允许 status / enable / disable', 400)))
        }
        const sessionId = sessionIdOf(exec)
        if (!sessionId) throw new Error(errorText(new BridgeError('NO_SESSION', '缺少当前对话 id，无法管理自动派单', 400)))
        const intervalSeconds = Number.isFinite(Number(args.interval_seconds))
          ? Math.max(60, Math.min(3600, Math.floor(Number(args.interval_seconds))))
          : 60
        const maxWorkers = Number.isFinite(Number(args.max_workers))
          ? Math.max(1, Math.min(6, Math.floor(Number(args.max_workers))))
          : 2
        try {
          if (action === 'status') {
            const status = await manager.status(sessionId, { withState: true })
            return formatAutoDispatchText(status)
          }
          if (action === 'disable') {
            const status = await manager.disable(sessionId)
            return `已关闭自动派单。\n${formatAutoDispatchText(status)}`
          }
          let targetLabel = args.target || '当前对话绑定的项目'
          try {
            const resolved = await svc.resolveTarget(args.target, { sessionId })
            targetLabel = resolved.name
          } catch {
            // manager.enable() will report the precise resolution error after confirmation.
          }
          const userQuestions = ctx.get('userQuestions') ?? ctx.userQuestions
          if (!userQuestions || typeof userQuestions.ask !== 'function') {
            return '无法发起确认：当前 DSH 没有可用的原生 userQuestions 服务，自动派单未开启。'
          }
          const allowLabel = '开启自动派单'
          const result = await userQuestions.ask({
            questions: [{
              id: 'armament-autodispatch-confirm',
              header: '开启 Armament 自动派单',
              question: `将为当前对话的项目「${targetLabel}」开启自动派单：宿主发现“待领取”意图且并发未满时，会自动唤醒本对话并派生最多 ${maxWorkers} 个 DSH Worker（两次唤醒至少间隔 ${intervalSeconds} 秒）。是否开启？`,
              options: [
                { label: allowLabel, description: '仅对当前对话生效；可随时在对话里要求关闭。' },
                { label: '取消', description: '不创建自动派单任务，不自动派发 Worker。' },
              ],
              multiSelect: false,
            }],
            ...(exec?.agent ? { agent: exec.agent } : {}),
            signal: exec.signal,
          })
          const answer = result?.answers?.find(item => item.id === 'armament-autodispatch-confirm')
          const approved = Array.isArray(answer?.selected) && answer.selected.includes(allowLabel)
          if (!approved) return '用户未批准，未开启自动派单。'
          const status = await manager.enable(sessionId, { target: args.target, intervalSeconds, maxWorkers })
          return `已开启自动派单。\n${formatAutoDispatchText(status)}`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_finding_record',
      host: 'independent',
      description: '由 Router 把实测确认或待复核的漏洞写入 Armament 漏洞列表（finding 候选，状态固定为待复核 open_proof_gap）。不需要领取 Worker 意图；可附已有证据 refs。写入后控制台漏洞列表可见，但“已确认发现”计数要再调用 armament_finding_verify 经 Verifier 独立复核确认后才增加。按 DSH 漏洞标准，默认需要 entry/controllability/sink 三段证据才会标记 reportable；若未传三段，可用 armament_record 追加证据或按当前标准调整要求。',
      parameters: {
        title: { type: 'string', required: true, description: '漏洞标题（中文，简短明确，如「充值回调签名可伪造导致任意金额入账」）。' },
        summary: { type: 'string', required: true, description: '漏洞详情：端点、请求/响应、实测复现步骤、影响与修复建议。只写真实做过的测试结果。' },
        category: { type: 'string', description: '漏洞分类，如 auth-bypass、idor、business-logic、info-disclosure、sqli、xss 等。' },
        severity: { type: 'string', description: '初评等级：critical | high | medium | low | info。' },
        endpoint: { type: 'string', description: '漏洞端点，如 POST /api/pay/payments。' },
        evidence_refs: { type: 'string', description: '已有证据引用，多个用换行或逗号分隔（来自 armament_record 返回的 evidence_ref）。' },
        segments: { type: 'string', description: '可选：三段证据 JSON 对象字符串 {"entry":"入口/参数/认证上下文","controllability":"可控输入/复现差分","sink":"实际影响/响应证据"}。DSH 默认标准要求三段齐全才可报告。' },
        data: { type: 'string', description: '可选 JSON 对象字符串，补充 param、payload、observation、verdict、cwe、auth_required、conditional、pii_level、segments 等字段。' },
        related_intent_id: { type: 'string', description: '可选来源意图 id（纯归因：只读继承 goal/写来源链，不做 owner 校验，也不改 owner）。' },
        intent_id: { type: 'string', description: '旧字段别名，等价 related_intent_id（Router 归因用，不再走 owner 锁）。' },
        force_new_finding: { type: 'boolean', description: '可选：确需绕过服务端幂等去重时传 true（记录 dedupe_overridden_by）。' },
        target: { type: 'string', description: '目标名称；省略则使用当前对话绑定的项目。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const extra = parseJsonObject(args.data)
          const refs = splitList(args.evidence_refs).map(v => String(v).trim()).filter(Boolean)
          const existingRefs = Array.isArray(extra.evidence) ? extra.evidence.map(v => String(v).trim()).filter(Boolean) : []
          const payload = mergeSegments({
            ...extra,
            title: args.title,
            summary: args.summary,
            ...(args.category ? { category: args.category } : {}),
            ...(args.severity ? { severity: args.severity } : {}),
            ...(args.endpoint ? { endpoint: args.endpoint } : {}),
            evidence: [...new Set([...refs, ...existingRefs])],
          }, args.segments)
          const relatedId = args.related_intent_id || args.intent_id || ''
          const out = await svc.dshRecord({
            target: args.target,
            intentId: '',
            relatedIntentId: relatedId,
            routerWrite: true,
            forceNewFinding: Boolean(args.force_new_finding),
            agent,
            kind: 'finding',
            payload,
            sessionId: sessionIdOf(exec),
          })
          const mergeNote = out.merged ? `｜去重合并=已合并到 ${out.duplicate_of || out.finding_id}（未新增重复行）` : ''
          const segCount = Object.keys(payload.segments || {}).length
          const segNote = segCount ? `｜三段证据 ${segCount}/3` : '｜⚠ 未传三段证据（entry/controllability/sink），复核确认后仍会停在报告不可收录（待补证）'
          return `已写入 Armament 漏洞候选：finding_id=${out.finding_id}${mergeNote}｜状态=待复核(open_proof_gap)｜证据引用 ${payload.evidence.length} 条${segNote}${out.related_intent_id ? `｜归因意图=${out.related_intent_id}` : ''}。下一步：Router 独立复核后调用 armament_finding_verify(result="confirm", repro_summary="...") 才会进入“已确认发现”计数；可报告状态按当前 DSH 漏洞标准（armament_standard 查看）。`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_finding_verify',
      host: 'independent',
      description: '由 Router 调用框架的 Verifier 角色对 finding 候选做独立复核：result=confirm 后该发现进入“已确认发现”计数；dismiss 需给证伪说明；inconclusive 保持待复核。推荐且通常应只填写 repro_summary（独立复现记录：复核用的请求/响应/关键数据/判定依据），Router 会自动落成一份新的 Verifier 独立证据文件再复核；严禁把 Worker 原始证据路径填进 evidence_refs（会被 Verifier 拒绝，报“Verifier 不得共用 Worker 证据路径”）。',
      parameters: {
        finding_id: { type: 'string', required: true, description: '要复核的 finding id（来自 armament_finding_record 或漏洞列表）。' },
        result: { type: 'string', required: true, description: 'confirm（证实）| dismiss（证伪，需 note）| inconclusive（证据不足，保持待复核）。' },
        repro_summary: { type: 'string', description: '独立复现记录：复核用的请求、响应、关键数据与判定依据。提供后会自动写成一份新的 Verifier 证据文件并作为复核证据；推荐 confirm/inconclusive 时填写。' },
        evidence_refs: { type: 'string', description: '通常留空不要传！仅当确实有 Verifier 自己名下/独立路径的证据时才填；Worker 证据路径会被服务端拒绝。请改用 repro_summary 让工具自动生成独立复核证据。' },
        note: { type: 'string', description: '复核结论说明；dismiss 时必须填写证伪依据。' },
        severity: { type: 'string', description: '可选复核定级：critical | high | medium | low | info。' },
        related_intent_id: { type: 'string', description: '可选来源意图 id（纯归因写入 verification.related_intent_id，不做 owner 校验）。' },
        by: { type: 'string', description: '可选复核人标识，默认使用 Verifier 角色代理名。' },
        target: { type: 'string', description: '目标名称；省略则使用当前对话绑定的项目。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const sessionId = sessionIdOf(exec)
          const refs = splitList(args.evidence_refs).map(v => String(v).trim()).filter(Boolean)
          const repro = String(args.repro_summary ?? '').trim()
          if (repro) {
            const ev = await svc.dshRecord({
              target: args.target,
              intentId: '',
              relatedIntentId: args.related_intent_id || '',
              routerWrite: true,
              agent,
              kind: 'evidence',
              payload: {
                title: `独立复核证据：${String(args.finding_id).slice(0, 120)}`,
                summary: repro,
                role: 'Verifier',
                evidence_for: args.finding_id,
                verdict: args.result,
              },
              sessionId,
            })
            if (ev.evidence_ref) refs.push(ev.evidence_ref)
          }
          if (!refs.length) {
            return '未复核：需要提供 repro_summary（独立复现记录，会自动落成 Verifier 证据文件）或至少一条 evidence_refs。'
          }
          const out = await svc.dshVerifyFinding({
            target: args.target,
            findingId: args.finding_id,
            by: args.by,
            result: args.result,
            evidence: refs,
            note: args.note ?? '',
            severity: args.severity,
            relatedIntentId: args.related_intent_id || '',
            sessionId,
          })
          const statusCn = { confirm: '已确认', dismiss: '已证伪', inconclusive: '证据不足/保持待复核' }[out.result] || out.result
          return `Verifier 复核完成：finding=${out.finding_id}｜结果=${out.result}（${statusCn}）｜db_status=${out.db_status || '未变'}｜复核证据 ${refs.length} 条｜独立性=${out.verification_proof || 'agent_id_only'}${out.goals_closed?.length ? `｜自动闭合目标 ${out.goals_closed.join(', ')}` : ''}。控制台发现计数已更新。`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_standard',
      host: 'independent',
      description: '查看/校验/设置/重置当前项目的漏洞认定与定级标准。默认使用内置「Armament DSH 通用漏洞标准 v1.0」；用户明确要求自定义标准时，可把标准 JSON 传入 standard 或本地 JSON 文件路径传入 standard_file（覆盖层，未写字段继承 DSH 默认），set 会写入目标目录 vuln-standard.json 并按新标准重算 finding；reset 恢复默认。修改标准前先向用户复述将改变哪些等级/门槛，仅按用户明确要求执行 set/reset。',
      parameters: {
        action: { type: 'string', required: true, description: 'show（查看当前生效标准）| validate（只校验不保存）| set（保存用户自定义标准）| reset（删除自定义，恢复 DSH 默认）' },
        standard: { type: 'string', description: '可选：标准 JSON 字符串（或对象字符串）。仅 validate/set 需要；结构见 VULN_STANDARD.md，支持 schema/id/name/version/required_segments/segment_labels/levels/grading/reportable/guidance。' },
        standard_file: { type: 'string', description: '可选（与 standard 二选一）：本机 JSON 标准文件路径；读取后作为标准内容。' },
        by: { type: 'string', description: '可选：操作者标识（默认 user），写入审计。' },
        target: { type: 'string', description: '目标名称；省略则使用当前对话绑定的项目。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const action = String(args.action || 'show').trim().toLowerCase()
          let standard
          if (action === 'validate' || action === 'set') {
            const hasInline = args.standard !== undefined && args.standard !== null && String(args.standard).trim() !== ''
            const hasFile = args.standard_file !== undefined && args.standard_file !== null && String(args.standard_file).trim() !== ''
            if (hasInline && hasFile) {
              throw new BridgeError('INVALID_PARAMS', 'standard 与 standard_file 只能二选一', 400)
            }
            if (hasFile) {
              const p = resolvePath(String(args.standard_file).trim())
              let raw
              try {
                raw = await readFile(p, 'utf8')
              } catch (error) {
                throw new BridgeError('INVALID_PARAMS', `读取标准文件失败：${p}（${error?.message || error}）`, 400)
              }
              try {
                standard = JSON.parse(raw)
              } catch {
                throw new BridgeError('INVALID_STANDARD', `标准文件不是合法 JSON：${p}`, 400)
              }
            } else if (hasInline) {
              const raw = args.standard
              standard = typeof raw === 'string' ? raw : raw
            } else {
              throw new BridgeError('INVALID_PARAMS', `${action} 需要提供 standard（JSON 字符串）或 standard_file（JSON 文件路径）`, 400)
            }
          }
          const out = await svc.dshStandard({
            target: args.target,
            action,
            standard,
            by: args.by || 'user',
            sessionId: sessionIdOf(exec),
          })
          return formatStandardText(out)
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_action',
      host: 'independent',
      description: '在用户明确批准后执行一次 Armament 控制动作。动作白名单：intent_budget（追加意图预算）、intent_pause（暂停意图）、worker_add（增加 Worker）、planner_remind（提醒 Planner）、mission_update（更新任务合同）、campaign_start（启用可选时间盒）、campaign_resume（恢复/续期 campaign）、campaign_stop（停止 campaign）、campaign_extend（续期运行中时间盒）。调用时会通过 DSH 原生提问向用户确认，用户拒绝则不执行任何更改。',
      parameters: {
        action: { type: 'string', required: true, description: '白名单动作之一：intent_budget | intent_pause | worker_add | planner_remind | mission_update | campaign_start | campaign_resume | campaign_stop | campaign_extend。' },
        target: { type: 'string', description: '目标名称；省略则使用当前目标。' },
        params: { type: 'string', description: 'JSON 对象字符串。intent_budget 需要 intent_id、extend(1..10000)、可选 reason/resume；intent_pause 需要 intent_id；worker_add 可给 n(1..10)；planner_remind 可给 message；mission_update 给 mission 对象：goals（对象或字符串数组）、scope: { hosts: [...], allow_methods: [...] }（也可把 hosts/allow_methods 直接放顶层；allow_methods 为完整替换列表，如 ["GET","HEAD","OPTIONS","POST"]；只给 allowed_writes:true 时等价于只读方法+POST）、forbidden、notes。注意 scope.hosts 要写精确 host:port 或 URL，不支持通配子域名。campaign_start 可给 max_minutes(1..10080，默认 120)、force(重开 DONE)；campaign_resume 可给 extend_minutes(0..10080，PAUSED_TIME 续期并恢复，不填则重开一轮完整时间盒)；campaign_stop 无需参数；campaign_extend 给 minutes(1..10080，运行中追加时间盒上限；PAUSED_TIME 请改用 campaign_resume)。' },
        reason: { type: 'string', description: '可选操作原因，会写入确认说明和审计日志。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        let prepared
        try {
          const params = parseJsonObject(args.params)
          prepared = await svc.prepareAction({
            target: args.target,
            action: args.action,
            params,
            actor: exec?.agent?.name ?? 'armament-router',
            reason: args.reason ?? '',
            sessionId: sessionIdOf(exec),
          })
        } catch (error) {
          throw new Error(errorText(error))
        }
        const userQuestions = ctx.get('userQuestions') ?? ctx.userQuestions
        if (!userQuestions || typeof userQuestions.ask !== 'function') {
          svc.discardActionRef?.(prepared.ref)
          return '无法发起确认：当前 DSH 没有可用的原生 userQuestions 服务，操作未执行。'
        }
        const allowLabel = '允许执行一次'
        const cancelLabel = '取消'
        let answer
        try {
          const result = await userQuestions.ask({
            questions: [{
              id: 'armament-confirm',
              header: '确认 Armament 控制操作',
              question: `将对目标「${prepared.target}」执行：${prepared.summary}。是否允许执行这一次？`,
              options: [
                { label: allowLabel, description: '仅本次调用有效；执行结果会写入插件审计日志。' },
                { label: cancelLabel, description: '不向 Armament 仪表盘发送任何写请求。' },
              ],
              multiSelect: false,
            }],
            ...(exec?.agent ? { agent: exec.agent } : {}),
            signal: exec.signal,
          })
          answer = result?.answers?.find(item => item.id === 'armament-confirm')
        } catch (error) {
          svc.discardActionRef?.(prepared.ref)
          const message = error?.message ?? String(error)
          return `未能向用户发起确认（${message}），操作未执行。提示：原生提问不可用于子代理会话，请由 Router 主会话发起。`
        }
        const approved = Array.isArray(answer?.selected) && answer.selected.includes(allowLabel)
        if (!approved) {
          svc.discardActionRef?.(prepared.ref)
          return `用户未批准，已取消：${prepared.summary}。未向 Armament 发送任何写请求。`
        }
        try {
          const outcome = await svc.executeActionRef(prepared.ref)
          const payload = JSON.stringify(outcome.result ?? {}).slice(0, 1200)
          return `已执行：${prepared.summary}\nArmament 返回：${payload}`
        } catch (error) {
          return `已获批准但执行失败：${errorText(error)}`
        }
      },
    })
  }

  svc.noteTools?.(role, registered)
}