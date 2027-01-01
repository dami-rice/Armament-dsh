/**
 * Preset-scoped Armament tools. Mounted by the armament-router and
 * armament-worker presets via the `dsh-armament/tools` subpath export.
 */
import { readFile } from 'node:fs/promises'
import { resolve as resolvePath } from 'node:path'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { formatAutoDispatchText } from './autodispatch.js'
import { LEAD_STATES, LEAD_STATE_CN } from './lead_store.js'
import { buildWorkerTaskPrompt, targetRuntimePaths } from './worker_prompt.js'
import {
  BridgeError,
  formatHealthText,
  formatIntentBriefText,
  formatSnapshotText,
  formatTargetsText,
  workerPermissionCheck,
} from './service.js'

// <AUTO-GEN:EXEC_RULES>
// @generated-file-sha256: 79582f9d13f11d227bc7163aaac701617a4d135fd825e827def98ca28252f981
const MANAGED_EXEC_RULES_B3 = "## 统一出站执行与边界规则（单一真源）\n\n### 1. 发包方式：armament_exec 直接发包 + 全局代理池\n- 所有 shell 命令与目标请求统一通过 `armament_exec(script=\"...\")` 执行（POSIX bash，工作目录默认为目标目录）。Worker 不要绕过 `armament_exec` 用未受管的 shell 直接访问目标，也不要在脚本里手写固定代理地址。\n- 单个 HTTP 基线/差分探测优先用 `armament_probe(url=..., method=..., retries=2/3)`（同样走当前 Worker 出口与代理池，自动把原始请求/响应落盘到 `evidence/probes/PR-*.json|.body`，返回 evidence_ref 并自动登记/更新 Lead 基线）；复杂脚本、批量枚举或需要解析/解码时再用 `armament_exec`。发现新入口/隐藏参数/分支开关/兄弟路由时用 `armament_lead` 结构化登记（Probe 也会自动合并），不要只写在对话里。\n- `armament_exec` 直接发包，不再经过 mproxy 流量录制，也没有租约请求头、CA 证书或网络层硬闸。执行器按全局共享代理池的默认出口自动注入 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`（curl 与 Python 均生效）。\n- 出口选择：省略 `proxy` 参数时走插件面板设置的默认出口；需要临时换出口时传 `proxy=\"<代理 id 或名称>\"`；需要本次不走代理、直接出口时传 `proxy=\"direct\"`（中文“直连”也可）。代理池为空或默认代理失效时执行器会回退直连并在输出里给出提示。`PROXY_INVALID` 表示显式指定的代理不存在/已禁用/地址非法，核对代理池后再试，不要反复猜 id。\n- 不要在脚本里硬编码 `HTTP_PROXY`/`--proxy` 覆盖执行器注入；想换出口就用 `proxy` 参数。若需要真实浏览器访问目标，使用 `createBrowserSession` 创建隔离浏览器会话（同样遵循代理池默认出口/显式 `direct` 选择），用完调用 `closeBrowserSession`。\n\n### 2. 启动自检与 attach 顺序\n1. 第一步本地自检：在 `armament_exec` 内执行临时文件 `mktemp` 读写（例如 `P=$(mktemp \"${TMPDIR:-/tmp}/apf-pf.XXXXXX\") && printf ok > \"$P\" && cat \"$P\" && rm -f \"$P\"`），成功调用 `armament_preflight(ok=true)`；失败传 `ok=false, detail=\"报错摘要\"` 并结束，不要 attach。\n2. 第二步绑定派单：调用 `armament_attach(intent_id=..., assignment_id=...)` 绑定 Planner 派单（禁止调用 `armament_claim` 自行抢单或重领）。attach 成功后插件每 60 秒自动心跳；派单没有 TTL 租约，也不注入 fencing 请求头。正常收尾必须调用 `armament_finish`。\n3. 目标绑定：托管 Worker 可省略工具 `target` 参数（自动使用派单目标）；显式传入必须等于派单目标，否则返回 `TARGET_SCOPE_MISMATCH`。不要在脚本里读取 `.worker_token`、`.tokens` 等凭据文件，不要直接改 Armament 数据目录文件（统一走宿主工具回写）。\n\n### 3. 授权边界与人工流程（不靠网络层硬拦）\n- 授权范围以 mission/scope 与用户明确确认为准：默认仅做只读测试（GET/HEAD/OPTIONS）。需要写/上传/删除、改状态或扩大 hosts/端口范围时，先向用户说明业务理由并申请；由用户确认后通过 `armament_action(action=\"mission_update\", ...)` 更新 scope/任务合同，或由用户在面板确认扩权。插件已取消一次性 `actionRef` / Grant 令牌：用户确认后直接执行并写入审计日志。\n- 代理直连（`proxy=\"direct\"`）只是出口选择，不代表可以越过授权范围；不要因为删掉了网络层硬拦截就擅自扩大目标、方法或进行破坏性操作。破坏性/越权行为仍以授权边界与用户确认为准。\n- 不再统计请求配额或预算；不要因为“预算/配额”字眼自行停止或减少正常测试。真正需要判断是否继续投入时，按第 4 节走继续确认。\n\n### 4. AI 主动继续确认（armament_ask_continue）\n- 当你认真尝试过主要思路、连续多轮没有进展、判断当前方向可能无法突破时，调用 `armament_ask_continue(reason=\"...\", progress=\"...\")`：插件会在用户面板弹窗询问“继续 / 换方向 / 停止”，并阻塞等待用户选择；超时未响应默认按停止处理。\n- 不要一遇到小失败、小挫折或单条思路暂时不通就调用；也不要过度保守。只有方向试得差不多、确需用户决定是否继续投入或换方向时才问，并写清已试过什么、卡在哪里、剩余可能性与不确定性。\n- 用户选择【继续】：调整思路继续尝试，不要原样重复失败请求。用户选择【换方向】：停止当前死路，转向其它测试思路/漏洞类型/入口。用户选择【停止】：停止发新请求，整理已得结果并调用 `armament_finish` 收尾（按实际选 `exhausted` / `blocked` / `stopped`）。\n\n### 5. 常见错误处理\n- `TARGET_SCOPE_MISMATCH`：显式传入的 target 与派单目标不一致；省略 target 或改成一致的目标名。\n- `TARGET_NOT_FOUND` / `TARGET_OUTSIDE_WORKSPACE`：目标目录不存在或不在允许工作区；报告 Planner，不要自行切换目录。\n- `ASSIGNMENT_STALE` / `WORKER_NOT_FOUND`：当前派单已关闭/隔离/重派或未 attach；停止发请求并报告 Planner，等待新派单。\n- `PORTABLE_RUNTIME_INCOMPLETE`：便携运行时缺少 bash/python；把原始报错报告 Planner，不要伪造执行结果。\n- `PROXY_INVALID`：显式指定的代理不存在/已禁用/格式非法；省略 `proxy` 用默认出口或改用 `direct`。\n- `INTENT_NOT_ACTIVE`：浏览器会话或派单未处于 active attached 状态；先检查 attach 与派单状态。\n- 目标返回的 HTTP 4xx/5xx 是测试观察结果，不是插件拦截；按测试计划判断是否需要记录证据或调整策略，不要冒充插件错误码。\n\n## 错误码与处理对照（直接发包模式）\n\n`armament_exec` 不再经 mproxy 裁决，也没有租约/预算/网络层拦截错误码。下面只列当前仍可能出现的插件错误；目标业务响应按真实 HTTP 状态处理。\n\n| code | 含义与处理 |\n| --- | --- |\n| `TARGET_SCOPE_MISMATCH` | 显式传入的 target 与当前派单目标不一致；省略 target 自动使用派单目标。 |\n| `TARGET_NOT_FOUND` | 派单记录的目标目录不存在；停止执行并报告 Planner 核对目标。 |\n| `TARGET_OUTSIDE_WORKSPACE` | 目标路径不在允许的工作区根下；报告 Planner，不要放到系统路径。 |\n| `ASSIGNMENT_STALE` | 当前派单已关闭/隔离/重派，旧派单不能再执行；停止请求，等 Planner 重新派单。 |\n| `WORKER_NOT_FOUND` | 当前会话没有运行中的托管 Worker 派单；确认先由 Planner 派发并 attach。 |\n| `INTENT_NOT_ACTIVE` | 创建浏览器会话等操作需要 active attached 的派单；先完成 attach 或等待新派单。 |\n| `PORTABLE_RUNTIME_INCOMPLETE` | 便携 bash/python 运行时缺失；把报错摘要报告 Planner，不要伪造成功结果。 |\n| `PROXY_INVALID` | 显式指定的代理 id/名称不存在、已禁用或 URL 非法；省略 proxy 用默认出口，或改用 `proxy=\"direct\"`。 |\n| `INVALID_PARAMS` | 工具参数缺失或不合法（如 `armament_ask_continue` 缺 reason、decision 非法）；按报错修正参数。 |\n| `CONTINUE_NOT_FOUND` | 继续确认请求已处理或已过期（面板弹窗已关闭）；不要重复提交同一个决定。 |\n| `CONTROL_DISABLED` | 插件配置禁止控制动作（allowControl=false）；只做只读执行并报告 Planner。 |\n\n### 继续确认（armament_ask_continue）语义\n- 工具会阻塞等待面板弹窗结果：`decision=continue`（继续）、`decision=redirect`（换方向）、`decision=stop`（停止）；`status=timeout` 表示用户未在时限内响应，按 `stop` 处理。\n- 不要滥用：只在主要方向已认真尝试、连续无进展、判断可能无法继续突破时询问；小失败自行调整，不要一遇挫折就问。\n- 收到 `stop` 后不要再发目标请求，整理证据并 `armament_finish`；收到 `redirect` 后换方向；收到 `continue` 后换思路继续。"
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

function formatLeadLine(l) {
  const parts = [
    `${l.id}｜${LEAD_STATE_CN[l.state] || l.state}｜${l.method} ${l.url}`,
    l.params?.length ? `参数:${l.params.join(',')}` : '',
    l.preconditions?.length ? `前置:${l.preconditions.join('；')}` : '',
    l.branch_switches?.length ? `分支开关:${l.branch_switches.join('；')}` : '',
    l.sibling_routes?.length ? `兄弟入口:${l.sibling_routes.join('；')}` : '',
    l.baseline?.status !== undefined ? `基线 ${l.baseline.status}/${l.baseline.length}B` : '',
    l.intent_id ? `意图 ${l.intent_id}` : '',
    l.notes ? `备注:${String(l.notes).slice(0, 160)}` : '',
  ]
  return parts.filter(Boolean).join('｜')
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
    description: '列出 Armament 工作区中的目标项目及其状态与发现数量。',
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
    description: '读取指定意图的完整中文简报：摘要、为什么做、证伪条件、验收标准与详细说明。供 Worker 执行前获取上下文。',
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

  add({
    name: 'armament_lead',
    host: 'independent',
    description: '维护目标级「攻击面 Lead 线索账本」（Router 与 Worker 均可使用）：把发现的入口/接口、隐藏参数、分支开关、前置条件、兄弟入口和响应基线结构化登记，避免只在一句话里丢失线索。action=add 新增/按 method+路径合并同一接口；action=update 更新线索状态/前置条件/备注；action=list 按状态查看线索。state 取值：new/exploring/needs_precondition/candidate/confirmed_vuln/ruled_out/dead。重要：0 字节/统一错误页/跳登录/503 不能直接标 ruled_out，应标 needs_precondition 或保持 new，并在 notes 写清未到达分支的证明缺口。',
    parameters: {
      action: { type: 'string', required: true, description: 'add | update | list。' },
      lead_id: { type: 'string', description: 'update 时必填线索 id（add 可省略，由方法+URL 自动生成/合并）。' },
      url: { type: 'string', description: 'add 时必填的完整 URL（含关键查询参数名；可带示例值）。' },
      method: { type: 'string', description: 'HTTP 方法，默认 GET。' },
      params: { type: 'string', description: '参数名列表，逗号或换行分隔（如 account,pwdAnswer1,pwdAnswer2,sfzjh）。' },
      source: { type: 'string', description: '线索来源（如 page_js / form_action / response_header / js_api / worker_note）。' },
      source_ref: { type: 'string', description: '来源引用（页面 URL、evidence_ref 或文件路径）。' },
      auth: { type: 'string', description: '认证上下文（anonymous / authenticated / admin 等）。' },
      preconditions: { type: 'string', description: '到达业务分支所需的前置条件/隐藏参数，逗号或换行分隔。' },
      branch_switches: { type: 'string', description: '分支切换参数或枚举说明（如 id=account2 回显密码问题；type=yz 进入重置分支），逗号或换行分隔。' },
      sibling_routes: { type: 'string', description: '兄弟入口/新旧版本路由（如旧版 /jsxsd 找回密码页、GET/POST 变体），逗号或换行分隔。' },
      state: { type: 'string', description: '线索状态：new / exploring / needs_precondition / candidate / confirmed_vuln / ruled_out / dead。' },
      notes: { type: 'string', description: '观察结论、差分数据、下一步建议；不要把未验证推测写成结论。' },
      baseline: { type: 'string', description: '可选 JSON 对象字符串：{"status":200,"length":0,"hash":"...","snippet":"..."}（一般由 armament_probe 自动写入，也可手工登记）。' },
      target: { type: 'string', description: '目标名称；省略时 Router 使用本对话绑定项目，托管 Worker 自动使用派单目标。' },
    },
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute(args, exec) {
      try {
        const action = String(args.action || '').trim().toLowerCase()
        const sid = sessionIdOf(exec)
        const agent = agentKeyOf(exec)
        if (action === 'list') {
          const out = await svc.listLeads(args.target, { state: args.state || '', limit: 50, sessionId: sid, agent })
          if (!out.leads?.length) return `目标 ${out.target} 的线索账本暂无匹配线索（state=${args.state || '全部'}）。`
          return [`目标 ${out.target} 线索（${out.leads.length} 条）：`, ...out.leads.map(l => `- ${formatLeadLine(l)}`)].join('\n')
        }
        const state = String(args.state || '').trim().toLowerCase()
        if (state && !LEAD_STATES.includes(state)) {
          throw new BridgeError('INVALID_PARAMS', `state 只允许 ${LEAD_STATES.join('/')}`, 400)
        }
        const baseline = args.baseline ? parseJsonObject(args.baseline) : undefined
        if (action === 'update') {
          if (!args.lead_id) throw new BridgeError('INVALID_PARAMS', 'action=update 需要 lead_id', 400)
          const out = await svc.updateLead(args.target, args.lead_id, {
            state: state || undefined,
            params: args.params !== undefined ? splitList(args.params) : undefined,
            auth: args.auth, source: args.source, source_ref: args.source_ref,
            preconditions: args.preconditions !== undefined ? splitList(args.preconditions) : undefined,
            branch_switches: args.branch_switches !== undefined ? splitList(args.branch_switches) : undefined,
            sibling_routes: args.sibling_routes !== undefined ? splitList(args.sibling_routes) : undefined,
            notes: args.notes !== undefined ? args.notes : undefined,
            baseline,
          }, { sessionId: sid, agent })
          return `已更新线索：${formatLeadLine(out.lead)}`
        }
        if (action === 'add') {
          if (!args.url) throw new BridgeError('INVALID_PARAMS', 'action=add 需要 url', 400)
          const out = await svc.addLead(args.target, {
            url: args.url, method: args.method || 'GET',
            params: splitList(args.params || ''),
            source: args.source || 'manual', source_ref: args.source_ref || '',
            auth: args.auth || '', preconditions: splitList(args.preconditions || ''),
            branch_switches: splitList(args.branch_switches || ''),
            sibling_routes: splitList(args.sibling_routes || ''),
            state: state || undefined, notes: args.notes || '', baseline,
          }, { sessionId: sid, agent })
          return `${out.merged ? '已合并到已有线索' : '已登记新线索'}：${formatLeadLine(out.lead)}`
        }
        throw new BridgeError('INVALID_PARAMS', 'action 只允许 add / update / list', 400)
      } catch (error) {
        throw new Error(errorText(error))
      }
    },
  })

  if (role === 'worker') {
    add({
      name: 'armament_preflight',
      host: 'independent',
      description: 'Worker 启动自检上报（必须在 armament_attach 之前调用）：先用 armament_exec 执行本地临时文件 mktemp 读写自检（例如 P=$(mktemp "${TMPDIR:-/tmp}/apf-pf.XXXXXX") && printf ok > "$P" && cat "$P" && rm -f "$P"）；mktemp 读写成功即传 ok=true，失败/armament_exec 不可用传 ok=false 与 detail 报错摘要，随后不要 attach（也不要尝试 claim，claim 已禁用），直接结束并由插件把未 attach 的派单退回待领取。',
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
      description: 'Worker 统一命令执行工具（portable POSIX bash，直接发包，不再经 mproxy 录制）。传入 script（bash 脚本内容）在目标目录执行；执行器会按全局代理池的默认出口自动注入 HTTP_PROXY/HTTPS_PROXY/ALL_PROXY（也可用 proxy 参数显式指定代理或 "direct" 直连）。返回 exit code 与输出摘要，完整 stdout/stderr/meta 落盘到目标目录 inventory/exec-logs/<id>/。',
      parameters: {
        script: { type: 'string', required: true, description: '要执行的 POSIX bash 脚本内容（UTF-8）；例如 curl -sS http://target/login -o /tmp/login.html && cat /tmp/login.html。脚本工作目录默认为目标目录。' },
        cwd: { type: 'string', description: '可选：相对目标目录的子目录，默认目标根目录；不允许跳出目标目录。' },
        timeout_ms: { type: 'integer', description: '可选：超时毫秒，默认 120000，范围 1000-600000。' },
        proxy: { type: 'string', description: '可选：出口选择。省略=用插件面板设置的全局默认出口；填 "direct"/"直连"=本次不走代理直连；也可填代理池中的代理 id 或名称。' },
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
            proxy: args.proxy,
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
          if (out.proxy) lines.push(`本次出口：${out.proxy.mode === 'direct' ? '直连（未走代理）' : `${out.proxy.label || out.proxy.id || '代理'}`}`)
          if (out.note) lines.push(out.note)
          if (out.stdout) lines.push(`stdout:\n${clip(out.stdout)}`)
          if (out.stderr) lines.push(`stderr:\n${clip(out.stderr)}`)
          if (out.stdout_truncated || out.stderr_truncated) lines.push('注意：输出超过 8MB 上限，返回与日志中仅保留前 8MB 内容。')
          lines.push(`完整日志：${out.log_dir}（stdout.log / stderr.log / meta.json）`)
          return lines.join('\n')
        } catch (error) {
          throw new Error(errorText(error))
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
      description: '绑定 Planner 的派单（替代旧 armament_claim）：必须用任务说明里的 intent_id 与 assignment_id 调用。成功后会绑定当前托管 Worker 并开始自动心跳；之后统一用 armament_exec 执行命令（默认走全局代理池出口，直接发包）。Worker 不得自行 claim/抢单，也不能用别的 assignment_id。',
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
          const runtimeLines = []
          if (out.target_path) runtimeLines.push(`目标目录：${out.target_path}`)
          const runtimeText = runtimeLines.length
            ? `\n运行路径：\n${runtimeLines.map(line => `- ${line}`).join('\n')}\n- 所有命令统一通过 armament_exec 执行（portable POSIX bash，直接发包）；默认走插件面板设置的全局代理池出口，需要直连或换出口时给 armament_exec 传 proxy="direct" 或代理 id。`
            : ''
          return `已绑定 Planner 派单：意图 ${out.intent_id}（目标 ${out.target}，负责人 ${out.owner}，状态 ${out.state}，assignment_id=${out.assignment_id}）。本派单不使用可过期重领的租约；失联/异常会转隔离待确认，需 Planner 显式重派。${runtimeText}`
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
      name: 'armament_probe',
      host: 'independent',
      description: '统一 HTTP 探测采集工具（仅 Worker）：用当前派单出口（默认代理池/可指定 direct 或代理 id）发送单个 HTTP 请求，自动把请求/响应原始证据落盘到 evidence/probes/PR-*.json|.body，返回状态/长度/哈希/耗时/摘要，并自动登记/更新 Lead 基线。支持 retries 重复验证稳定性；0 字节、503 网关错误、跳登录等会给出「未进入分支/环境噪声」提示并自动将 0 字节 Lead 标为 needs_precondition，避免误判 ruled_out。复杂发包/批量脚本仍用 armament_exec。',
      parameters: {
        url: { type: 'string', required: true, description: '完整 URL（http/https，含查询参数）。' },
        method: { type: 'string', description: 'HTTP 方法，默认 GET。' },
        headers: { type: 'string', description: '可选 JSON 对象字符串，如 {"Cookie":"...","X-Requested-With":"XMLHttpRequest"}；Cookie/Token 不落盘明文。' },
        body: { type: 'string', description: '可选请求体（字符串；POST 表单/JSON 均可）。' },
        timeout_ms: { type: 'integer', description: '单次请求超时毫秒，默认 15000。' },
        retries: { type: 'integer', description: '重复次数（1-5，默认 1）；≥2 时判断状态/长度/哈希是否稳定。' },
        follow_redirects: { type: 'boolean', description: '是否跟随重定向，默认 false（便于识别跳登录）。' },
        proxy: { type: 'string', description: '可选出口：省略=全局默认出口；"direct"/"直连"=直连；或代理池 id/名称。' },
        lead_id: { type: 'string', description: '可选：关联已有 Lead id；省略时按 method+URL 自动生成并合并。' },
        params: { type: 'string', description: '可选：请求参数名列表（逗号/换行分隔），写入/更新 Lead。' },
        source: { type: 'string', description: '可选：线索来源（page_js / form_action / worker_note 等）。' },
        preconditions: { type: 'string', description: '可选：该请求到达业务分支所需前置条件，逗号/换行分隔。' },
        branch_switches: { type: 'string', description: '可选：分支开关参数/枚举值说明，逗号/换行分隔。' },
        sibling_routes: { type: 'string', description: '可选：兄弟入口/新旧版本路由，逗号/换行分隔。' },
        state: { type: 'string', description: '可选：显式设置 Lead 状态（new/exploring/needs_precondition/candidate/confirmed_vuln/ruled_out/dead）；不传时 0 字节自动标 needs_precondition。' },
        note: { type: 'string', description: '可选：本轮测试说明/差分结论，写入 Lead 备注。' },
        attempt_note: { type: 'string', description: '可选：写入本次 attempt 的短说明。' },
        record_lead: { type: 'boolean', description: '是否自动登记/更新 Lead，默认 true。' },
        target: { type: 'string', description: '可选：目标名称；托管 Worker 省略即可。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const out = await svc.probeHttp({
            target: args.target || '', sessionId: sessionIdOf(exec), agent,
            url: args.url, method: args.method, headers: args.headers,
            body: args.body, timeoutMs: args.timeout_ms, retries: args.retries,
            proxy: args.proxy, followRedirects: args.follow_redirects === true,
            recordLead: args.record_lead !== false,
            leadId: args.lead_id || '', params: args.params || '',
            source: args.source || 'armament_probe', preconditions: args.preconditions || '',
            branchSwitches: args.branch_switches || '', siblingRoutes: args.sibling_routes || '',
            state: args.state || '', note: args.note || '', attemptNote: args.attempt_note || '',
          })
          const lines = [
            `armament_probe 完成（${out.classification || 'normal'}）：${out.method} ${out.url}`,
            `响应：status=${out.status ?? 0}｜length=${out.length ?? 0}B｜hash=${String(out.hash || '').slice(0, 12) || '-'}｜耗时 ${out.ts_ms ?? 0}ms${out.stable ? '｜多次结果稳定' : ''}${out.content_type ? `｜type=${out.content_type}` : ''}`,
          ]
          if (out.error) lines.push(`错误：${out.error}`)
          if (out.hint) lines.push(`判定提示：${out.hint}`)
          if (out.evidence_ref) lines.push(`证据：${out.evidence_ref}${out.body_ref ? `（原始响应 ${out.body_ref}${out.body_truncated ? '，已截断至 1MB' : ''}）` : ''}`)
          if (out.lead_id) lines.push(`Lead：${out.lead_id}｜状态 ${LEAD_STATE_CN[out.lead_state] || out.lead_state || '-'}${out.lead_merged ? '（已合并已有线索）' : ''}`)
          if (out.body_snippet) lines.push(`响应摘要：${String(out.body_snippet).slice(0, 500).replace(/\s+/g, ' ')}`)
          return lines.join('\n')
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_record',
      host: 'independent',
      description: '把你在测试中得到的观察/证据正式写入 Armament 证据库（kind=evidence）、事实记录（kind=fact）或漏洞候选（kind=finding，进入待复核，由 Verifier 独立复核后转为已确认），写入 finding 后自动触发 AI 评级并覆盖正式定级。必须由已通过 armament_attach 绑定该意图的 DSH Worker 调用；只写真实做过的测试与结果，不写推测或未执行内容。按 DSH 漏洞标准，finding 候选需在 segments 中给出 entry（入口与可控输入）/controllability（可控性与复现差分）/sink（影响汇聚与后果证明）三段，否则只能停在待补证、不计入可报告漏洞。低价值观察（版本号/堆栈/验证码强度/TRACE/目录列表/通用头信息等）不要单独立 finding，记为 evidence/fact，除非已组成可利用链或用户明确要求。',
      parameters: {
        intent_id: { type: 'string', required: true, description: '你已 attach 绑定的意图 id。' },
        title: { type: 'string', required: true, description: '标题（简短中文，如「支付签名可伪造」或「I22 时间盲注确认首字符」）。' },
        summary: { type: 'string', required: true, description: '摘要：测试请求、参数、判定阈值、观察结果与结论，尽量附可复核数据。' },
        kind: { type: 'string', description: 'evidence（默认，落证据文件）、fact（仅事实观察，不进结论账本）或 finding（漏洞候选，status 固定为 open_proof_gap，待 Verifier 复核确认）。' },
        segments: { type: 'string', description: '可选（kind=finding 时强烈建议）：JSON 对象字符串，三段证据 {"entry":"入口/参数/认证上下文","controllability":"可控输入/复现差分","sink":"实际影响/响应证据"}。也可在 data.segments 中传。' },
        data: { type: 'string', description: '可选 JSON 对象字符串，补充结构化字段：url/endpoint、method、param、payload、observation、verdict、affected_points；kind=finding 时建议给 category、severity、endpoint、evidence（证据 ref 数组）、segments、root_cause（同根因归并键）、lead_id 与可选 auth_required/conditional/pii_level。不要放 Cookie/Token/密码。' },
        lead_id: { type: 'string', description: '可选：关联 Lead 线索 id；写入 finding 后自动把该 Lead 标为 candidate（候选漏洞）。' },
        force_new_finding: { type: 'boolean', description: '可选：仅 kind=finding 且确需绕过服务端去重时传 true（会记录 dedupe_overridden_by 审计字段）。' },
        target: { type: 'string', description: '目标名称；托管 Worker 可省略，自动使用本次派单目标；如显式传入必须与派单目标一致。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const extra = parseJsonObject(args.data)
          const payload = mergeSegments({ ...extra, title: args.title, summary: args.summary }, args.segments)
          const leadId = String(args.lead_id || extra.lead_id || '').trim()
          if (leadId) payload.lead_id = leadId
          const out = await svc.dshRecord({
            target: args.target, intentId: args.intent_id, agent,
            kind: args.kind ?? 'evidence', payload,
            forceNewFinding: Boolean(args.force_new_finding),
            sessionId: sessionIdOf(exec),
          })
          if (out.kind === 'finding' && leadId) {
            try { await svc.updateLead(args.target, leadId, { state: 'candidate' }, { sessionId: sessionIdOf(exec), agent }) } catch {}
          }
          if (out.kind === 'finding') {
            const mergeNote = out.merged ? `（已按指纹合并到已有候选 finding_id=${out.duplicate_of || out.finding_id}，未新增重复行）` : ''
            const segCount = Object.keys(payload.segments || {}).length
            const segNote = segCount ? `｜三段证据 ${segCount}/3` : '｜⚠ 未提交三段证据，确认后仍会停在报告不可收录（待补证）'
            const autoGradeNote = out.auto_grade === 'queued' ? '｜已触发 AI 自动评级（后台完成，结果自动覆盖正式定级）' : ''
            return `已写入 Armament 漏洞候选：intent=${out.intent_id}｜kind=finding｜finding_id=${out.finding_id}${mergeNote}｜状态=待复核(open_proof_gap)｜证据数 ${parseJsonObject(args.data).evidence?.length ?? 0}${segNote}${autoGradeNote}。该发现已进入漏洞列表，但“已确认发现”计数需要 Router/Verifier 独立复核（armament_finding_verify）后才增加；可报告状态还取决于 DSH 漏洞标准（三段证据、证据文件、等级门槛），可由 Router 用 armament_standard 查看。`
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

    add({
      name: 'armament_ask_continue',
      host: 'independent',
      description: '当你已经认真尝试过主要思路、连续多轮没有进展、判断当前方向可能无法继续突破时调用：插件会在用户面板弹窗询问“继续 / 换方向 / 停止”，并阻塞等待用户选择（超时未响应默认按停止处理）。不要一遇到小失败就调用；提示词/原理上已确认走不通、方向试得差不多、或需要用户决定是否继续投入时才问。',
      parameters: {
        reason: { type: 'string', required: true, description: '为什么觉得可能无法继续突破：已经试过什么、卡在哪里、剩余可能性与不确定性（中文，具体简洁）。' },
        progress: { type: 'string', description: '可选：当前已取得的进展/证据摘要，便于用户判断是否继续。' },
        timeout_ms: { type: 'integer', description: '可选：等待用户答复的毫秒数，30000-1800000，默认 600000（10 分钟）；超时自动按停止处理。' },
        target: { type: 'string', description: '可选：目标名称；托管 Worker 省略，自动使用本次派单目标。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const out = await svc.askContinue({
            sessionId: sessionIdOf(exec),
            actor: workerAgentKey(exec),
            target: args.target || '',
            reason: args.reason,
            progress: args.progress || '',
            timeoutMs: args.timeout_ms,
          })
          const note = out.note ? `｜备注：${out.note}` : ''
          if (out.decision === 'continue') {
            return `用户选择【继续】${note}。请调整思路继续尝试，不要原样重复已失败的请求；有新进展或确实穷尽后再收尾。`
          }
          if (out.decision === 'redirect') {
            return `用户选择【换方向】${note}。请停止当前方向，转向其它测试思路/漏洞类型/入口重新分析；不要继续在当前死路上消耗。`
          }
          const timeoutNote = out.status === 'timeout' ? '（等待超时，默认停止）' : ''
          return `用户选择【停止】${timeoutNote}${note}。请不要再发新的目标请求；整理已确认的结果/证据，调用 armament_finish 收尾（按实际情况选 exhausted / blocked / stopped 并写明原因与已获证据）。`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })
  }

  if (role === 'router') {
    add({
      name: 'armament_worker_run',
      host: 'independent',
      description: '派生一个 Armament Worker 子代理（preset=armament-worker）执行指定意图。Planner 必须先在参数里给出 intent_id：本工具会在 spawn 前通过 /api/dsh/assign 原子占用该意图（只成功一次、随即移出待领取池），再派生 Worker；Worker 启动后凭任务里的 assignment_id 调用 armament_attach 绑定，不允许自行 claim/抢单。子代理在独立上下文中运行，完成后结果自动回送当前会话。mode=scout 用于宽域只读探索（攻击面测绘/线索发现，产出 Lead 账本），默认 mode=verify 用于定向验证单一假设。',
      parameters: {
        description: { type: 'string', required: true, description: '3-8 个中文字的任务短标题，用于界面展示。' },
        prompt: { type: 'string', required: true, description: '完整自足的任务说明：目标、允许的动作边界、证据要求与交付格式。子代理看不到当前对话，必须写清楚。' },
        skills: { type: 'string', description: '可选：本次任务要求 Worker 必读的技能名，多个用逗号或换行分隔（如 payloader-web-attack-manual,pengstrike）；会写入任务提示，Worker 必须先调用 skill 工具加载。' },
        name: { type: 'string', description: '可选子代理名：1-32 位小写字母、数字、连字符，字母开头，不能是 lead。' },
        target: { type: 'string', description: '可选 Armament 目标名称，会写入任务提示。' },
        intent_id: { type: 'string', required: true, description: '要派发的意图 id（必须是待领取意图）；工具会原子占用它再 spawn Worker。' },
        mode: { type: 'string', description: '可选：verify（默认，定向验证单一假设）或 scout（宽域只读探索，围绕一个业务域找入口/隐藏参数/分支开关/兄弟入口并写入 Lead 账本）。' },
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
        const workerMode = String(args.mode || '').trim().toLowerCase() === 'scout' ? 'scout' : 'verify'
        let resolvedTarget = null
        try {
          resolvedTarget = await svc.resolveTarget(args.target, { sessionId })
        } catch {
          resolvedTarget = null
        }
        let targetName = resolvedTarget?.name || args.target || ''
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
              mode: workerMode,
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
          mode: workerMode,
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
              mode: workerMode,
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
          return `已由 Planner 原子派发并启动 Armament Worker 子代理：${started.name}（childId=${started.childId}，intent=${intentId}，assignment_id=${assignmentId}，mode=${workerMode}）。该意图已移出待领取池，Worker 启动后会调用 armament_attach 绑定；完成时结果自动回送当前会话。如需中止，可调用 armament_worker_cancel（child_id 或 intent_id）。`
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
            '- 发包方式：Worker 通过 armament_exec 直接发包，默认走全局代理池的默认出口（可在插件面板管理代理池或显式直连）。',
            '- 绑定：仅当前对话，不影响其他对话；项目中尚无历史发现与意图。',
            '- 漏洞标准：默认使用内置「Armament DSH 通用漏洞标准 v1.0」；查看/自定义用 armament_standard(action="show" / "set")，用户提供自己的标准 JSON 时再修改。',
            '下一步：调用 armament_intent_create 为本项目创建初始意图；自动派单默认开启，会按待领取意图自动派发 Worker（也可直接调用 armament_worker_run 手动派发）。',
          ].join('\n')
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_intent_create',
      host: 'independent',
      description: '在当前对话绑定的 Armament 项目中创建一个可被 Worker 领取的意图（intent）。必须带具体 URL/端点、执行步骤、验收标准；创建后状态为待领取，由自动派单（默认开启）或 armament_worker_run 派发。',
      parameters: {
        summary: { type: 'string', required: true, description: '中文任务摘要（一句话，如「初始侦察：枚举本地靶场入口与页面」）。' },
        details: { type: 'string', required: true, description: '完整可执行说明：目标 URL/端点、账号与操作边界、执行步骤、证据要求。这个意图会交给看不到当前对话的 Worker，必须自足。' },
        directions: { type: 'string', required: true, description: '1–3 个参考假设/起点（用换行、逗号或分号分隔，最多 3 个），如「首页与 robots 枚举」「常见目录与入口探测」。' },
        acceptance: { type: 'string', required: true, description: '验收标准：什么产出算完成（至少 8 个字符）；写清三态结论与请求/响应证据要求。' },
        why: { type: 'string', description: '为什么做这个意图、与总目标的关系。' },
        falsify: { type: 'string', description: '什么结果说明该方向无效或应转方向。' },
        test_class: { type: 'string', description: '测试分类，如 recon-web、api-semantics、auth-bypass、sqli-impact、traversal-file-read、vuln-verify。' },
        priority: { type: 'integer', description: '优先级 0..10，默认 5。' },
        lead_id: { type: 'string', description: '可选：关联 Lead 账本中的线索 id（会写入 details 并把该 Lead 标记 exploring）。' },
        preconditions: { type: 'string', description: '可选：到达业务分支的前置条件/隐藏参数（逐项验证，未满足只能记 open_proof_gap/needs_precondition）。' },
        branch_switches: { type: 'string', description: '可选：分支切换参数/枚举值说明（如 id=account2 回显密码保护问题）。' },
        sibling_routes: { type: 'string', description: '可选：兄弟入口/新旧版本路由对照（如旧版 /jsxsd 找回密码页、GET/POST 变体）。' },
        baseline: { type: 'string', description: '可选：响应基线与差分判据（如正常/缺参/注入对照长度与 3 次稳定要求）。' },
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
            leadId: args.lead_id,
            preconditions: args.preconditions,
            branchSwitches: args.branch_switches,
            siblingRoutes: args.sibling_routes,
            baseline: args.baseline,
            target: args.target,
          })
          return [
            `已创建意图 ${out.id}（项目 ${out.target}，状态 ${out.state === 'open' ? '待领取/open' : out.state}，优先级 ${out.priority}${out.test_class ? `，分类 ${out.test_class}` : ''}${out.lead_id ? `，关联线索 ${out.lead_id}` : ''}）。`,
            `摘要：${out.summary}`,
            `下一步：自动派单默认开启，会按待领取意图自动派发 Worker；也可直接调用 armament_worker_run(intent_id="${out.id}", description="...", prompt="...") 手动派发。`,
          ].join('\n')
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_autodispatch',
      host: 'independent',
      description: '管理当前对话的 Armament 自动派单（默认开启，无需手动 enable）：status 查看状态；只有当用户在对话里明确要求“关闭自动派单/别再自动派单”时才调用 disable（会持久化保持关闭，插件重载或切换目标不会自动重开）；用户后来明确要求重新开启时再调用 enable。开启/关闭只在用户明确要求时调用。',
      parameters: {
        action: { type: 'string', required: true, description: 'status | enable | disable' },
        target: { type: 'string', description: '目标名称；省略则使用当前对话绑定的项目。' },
        interval_seconds: { type: 'integer', description: '两次自动唤醒之间的最短秒数，60..3600，默认 60。' },
        max_workers: { type: 'integer', description: '自动派发的并发 DSH Worker 上限，1..16，默认 2；用户要求开放更多并发时随之调整。' },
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
          ? Math.max(1, Math.min(16, Math.floor(Number(args.max_workers))))
          : 2
        try {
          if (action === 'status') {
            const status = await manager.status(sessionId, { withState: true })
            return formatAutoDispatchText(status)
          }
          if (action === 'disable') {
            const status = await manager.disable(sessionId, { byUser: true })
            return `已按用户要求关闭自动派单（重载/切换目标不会自动重开；用户要求重新开启时再调用 enable）。\n${formatAutoDispatchText(status)}`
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
      description: '由 Router 把实测确认或待复核的漏洞写入 Armament 漏洞列表（finding 候选，状态固定为待复核 open_proof_gap），写入后自动触发 AI 评级并覆盖正式定级。不需要领取 Worker 意图；可附已有证据 refs。写入后控制台漏洞列表可见，但“已确认发现”计数要再调用 armament_finding_verify 经 Verifier 独立复核确认后才增加。按 DSH 漏洞标准，默认需要 entry/controllability/sink 三段证据才会标记 reportable；若未传三段，可用 armament_record 追加证据或按当前标准调整要求。低价值观察（版本号/堆栈/验证码强度/TRACE/目录列表/通用头信息等）不要单独立 finding，记为 evidence/fact，除非已组成可利用链或用户明确要求。',
      parameters: {
        title: { type: 'string', required: true, description: '漏洞标题（中文，简短明确，如「充值回调签名可伪造导致任意金额入账」）。' },
        summary: { type: 'string', required: true, description: '漏洞详情：端点、请求/响应、实测复现步骤、影响与修复建议。只写真实做过的测试结果。' },
        category: { type: 'string', description: '漏洞分类，如 auth-bypass、idor、business-logic、info-disclosure、sqli、xss 等。' },
        severity: { type: 'string', description: '初评等级：critical | high | medium | low | info。' },
        endpoint: { type: 'string', description: '漏洞端点，如 POST /api/pay/payments。' },
        root_cause: { type: 'string', description: '可选：根因归并键（同系统同类型同根因只收一次，如「找回密码 Logon.do newSend account SQLi」）。' },
        lead_id: { type: 'string', description: '可选：关联 Lead 线索 id；写入后自动把该 Lead 标为 candidate。' },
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
            ...(args.root_cause ? { root_cause: args.root_cause } : {}),
            ...(args.lead_id ? { lead_id: args.lead_id } : {}),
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
          if (args.lead_id) {
            try { await svc.updateLead(args.target, args.lead_id, { state: 'candidate' }, { sessionId: sessionIdOf(exec), agent }) } catch {}
          }
          const mergeNote = out.merged ? `｜去重合并=已合并到 ${out.duplicate_of || out.finding_id}（未新增重复行）` : ''
          const segCount = Object.keys(payload.segments || {}).length
          const segNote = segCount ? `｜三段证据 ${segCount}/3` : '｜⚠ 未传三段证据（entry/controllability/sink），复核确认后仍会停在报告不可收录（待补证）'
          const autoGradeNote = out.auto_grade === 'queued' ? '｜已触发 AI 自动评级（后台完成，结果自动覆盖正式定级）' : ''
          return `已写入 Armament 漏洞候选：finding_id=${out.finding_id}${mergeNote}｜状态=待复核(open_proof_gap)｜证据引用 ${payload.evidence.length} 条${segNote}${autoGradeNote}${out.related_intent_id ? `｜归因意图=${out.related_intent_id}` : ''}。下一步：Router 独立复核后调用 armament_finding_verify(result="confirm", repro_summary="...") 才会进入“已确认发现”计数；可报告状态按当前 DSH 漏洞标准（armament_standard 查看）。`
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
      description: '在用户明确批准后执行一次 Armament 控制动作。动作白名单：intent_pause（暂停意图）、worker_add（增加 Worker）、mission_update（更新任务合同/scope）、campaign_start（启用可选时间盒）、campaign_resume（恢复/续期 campaign）、campaign_stop（停止 campaign）、campaign_extend（续期运行中时间盒）。调用时会通过 DSH 原生提问向用户确认，用户拒绝则不执行任何更改。已取消一次性 actionRef/Grant 令牌：用户确认后直接执行并记审计。',
      parameters: {
        action: { type: 'string', required: true, description: '白名单动作之一：intent_pause | worker_add | mission_update | campaign_start | campaign_resume | campaign_stop | campaign_extend。' },
        target: { type: 'string', description: '目标名称；省略则使用当前目标。' },
        params: { type: 'string', description: 'JSON 对象字符串。intent_pause 需要 intent_id；worker_add 可给 n(1..10)；mission_update 给 mission 对象：goals（对象或字符串数组）、scope: { hosts: [...], allow_methods: [...] }（也可把 hosts/allow_methods 直接放顶层；allow_methods 为完整替换列表，如 ["GET","HEAD","OPTIONS","POST"]；只给 allowed_writes:true 时等价于只读方法+POST）、forbidden、notes。注意 scope.hosts 要写精确 host:port 或 URL，不支持通配子域名。campaign_start 可给 max_minutes(1..10080，默认 120)、force(重开 DONE)；campaign_resume 可给 extend_minutes(0..10080，PAUSED_TIME 续期并恢复，不填则重开一轮完整时间盒)；campaign_stop 无需参数；campaign_extend 给 minutes(1..10080，运行中追加时间盒上限；PAUSED_TIME 请改用 campaign_resume)。' },
        reason: { type: 'string', description: '可选操作原因，会写入确认说明和审计日志。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        let prepared
        try {
          const params = parseJsonObject(args.params)
          prepared = await svc.previewAction({
            target: args.target,
            action: args.action,
            params,
            sessionId: sessionIdOf(exec),
          })
        } catch (error) {
          throw new Error(errorText(error))
        }
        const userQuestions = ctx.get('userQuestions') ?? ctx.userQuestions
        if (!userQuestions || typeof userQuestions.ask !== 'function') {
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
          const message = error?.message ?? String(error)
          return `未能向用户发起确认（${message}），操作未执行。提示：原生提问不可用于子代理会话，请由 Router 主会话发起。`
        }
        const approved = Array.isArray(answer?.selected) && answer.selected.includes(allowLabel)
        if (!approved) {
          return `用户未批准，已取消：${prepared.summary}。未向 Armament 发送任何写请求。`
        }
        try {
          const outcome = await svc.executeAction({
            target: args.target,
            action: args.action,
            params: parseJsonObject(args.params),
            actor: exec?.agent?.name ?? 'armament-router',
            reason: args.reason ?? '',
            sessionId: sessionIdOf(exec),
          })
          // 项目 Worker 池扩容后同步放大自动派单并发上限，避免池 8 个而自动唤醒仍按 2 个派单。
          if (String(args.action) === 'worker_add') {
            const poolSize = Number(outcome?.result?.worker_pool_size ?? outcome?.result?.data?.worker_pool_size ?? 0)
            if (Number.isFinite(poolSize) && poolSize > 0 && typeof svc.autoDispatch?.setMaxWorkers === 'function') {
              try { await svc.autoDispatch.setMaxWorkers(sessionIdOf(exec), poolSize) } catch {}
            }
          }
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