/**
 * Preset-scoped Armament tools. Mounted by the armament-router and
 * armament-worker presets via the `dsh-armament/tools` subpath export.
 */
import { readFile } from 'node:fs/promises'
import { resolve as resolvePath } from 'node:path'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { formatAutoDispatchText } from './autodispatch.js'
import { evaluateOutboundToolCall } from './outbound_policy.js'
import {
  BridgeError,
  formatHealthText,
  formatIntentBriefText,
  formatSnapshotText,
  formatTargetsText,
  workerPermissionCheck,
} from './service.js'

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

/** Derive a stable, non-secret owner string for the calling DSH Worker. */
export function workerAgentKey(exec) {
  const agent = exec?.agent ?? {}
  const clean = (v, max) => String(v ?? '').trim().replace(/[^A-Za-z0-9_.-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, max)
  const name = clean(agent.name, 44)
  const id = clean(agent.id ?? agent.agentId ?? agent.sessionId, 80)
  if (!name && !id) throw new BridgeError('NO_AGENT_CONTEXT', '缺少调用代理上下文（exec.agent 为空），无法回写 Armament', 400)
  const base = name && id ? `${name}-${id.slice(0, 8)}` : (name || id)
  return `dsh:${base}`.slice(0, 118)
}

function splitList(raw) {
  return Array.isArray(raw) ? raw : String(raw ?? '').split(/[\n,，]+/)
}

const HTTP_CLIENT_RE = /\b(?:curl(?:\.exe)?|wget(?:\.exe)?|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b|requests\.(?:get|post|put|patch|delete|head|options|request)\s*\(|httpx\.(?:get|post|put|patch|delete|head|options|request)\s*\(|urllib\.request\.urlopen\s*\(|urlopen\s*\(|aiohttp\.|axios\.(?:get|post|put|patch|delete|request)\s*\(|\bfetch\s*\(|https?\.request\s*\(/gi
const HTTP_URL_RE = /https?:\/\/[^\s"'`<>)\]]+/gi
const SCRIPT_RUN_RE = /(?:^|[\s;|&])(?:python\d?|py|node|pwsh|powershell|bash|sh)\b[^\n]*\.(?:py|js|mjs|cjs|ps1|sh)\b/i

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
    const clientHits = countRegex(command, HTTP_CLIENT_RE)
    const urlHits = countRegex(command, HTTP_URL_RE)
    const scriptHits = SCRIPT_RUN_RE.test(command) ? 1 : 0
    const count = Math.min(50, Math.max(clientHits, urlHits, scriptHits))
    if (count <= 0) return null
    const urlMatch = String(command).match(HTTP_URL_RE)
    return {
      count,
      method: inferMethod(command),
      url: urlMatch ? urlMatch[0] : '',
      status: null,
      note: `DSH ${name} 发包估算（客户端调用 ${clientHits}，URL ${urlHits}${scriptHits ? '，脚本执行 1' : ''}）`,
    }
  }
  if (name === 'cua_run_code') {
    const code = String(a.code ?? a.program ?? a.script ?? a.input ?? '')
    const clientHits = countRegex(code, HTTP_CLIENT_RE)
    const urlHits = countRegex(code, HTTP_URL_RE)
    const browserHits = countRegex(code, /(?:page\.)?(?:goto|navigate|click|fill|press)\s*\(/gi)
    const count = Math.min(50, Math.max(clientHits, urlHits, browserHits))
    if (count <= 0) return null
    const urlMatch = code.match(HTTP_URL_RE)
    return {
      count,
      method: inferMethod(code),
      url: urlMatch ? urlMatch[0] : '',
      status: null,
      note: `DSH cua_run_code 发包/浏览器动作估算（网络客户端 ${clientHits}，URL ${urlHits}，页面动作 ${browserHits}）`,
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
      target: { type: 'string', description: '目标名称（如 demo-app-20261219），省略则使用本对话绑定的项目。' },
      fresh: { type: 'boolean', description: '是否跳过插件 1.2 秒缓存直接读取仪表盘。' },
    },
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute(args, exec) {
      try {
        const snapshot = await svc.snapshot(args.target, { fresh: args.fresh === true, sessionId: sessionIdOf(exec) })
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
      target: { type: 'string', description: '目标名称；省略则使用当前目标。' },
    },
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute(args, exec) {
      try {
        const brief = await svc.intentBrief(args.intent_id, args.target, sessionIdOf(exec))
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
      description: 'Worker 启动自检上报（必须在 armament_claim 之前调用）：先用你自己的命令执行工具验证 pwsh 可运行并能读写临时文件；成功传 ok=true，失败/命令工具不可用传 ok=false 与 detail 报错摘要，随后不要 claim 意图并结束。',
      parameters: {
        ok: { type: 'boolean', required: true, description: '自检是否通过：pwsh 可运行且临时文件读写成功为 true；否则 false。' },
        detail: { type: 'string', description: '自检说明或失败报错摘要（ok=false 时必填）。' },
        intent_id: { type: 'string', description: '可选：本次被派发的意图 id，用于失败时归因与释放保护。' },
        target: { type: 'string', description: '目标名称；省略则使用当前目标。' },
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
            return `Worker 启动自检失败已上报（status=${out.status}）：${out.detail || '环境不可用'}。不要 claim 意图，立即结束并说明失败原因。`
          }
          return `Worker 启动自检已通过并登记（status=${out.status}）。可以继续读取意图简报并按流程 claim。`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_claim',
      host: 'independent',
      description: '由 DSH 宿主代你在 Armament 中原子领取指定意图（intent），使仪表盘的意图状态、负责人与时间线显示你正在执行，并返回本次租约的 attempt_id 与 fencing_token（发往目标的请求必须带 X-APF-Intent/X-APF-Attempt/X-APF-Fencing 请求头）。任务带有 intent_id 时必须先完成 armament_preflight 自检，再调用本工具；默认获得 600 秒租约，由插件每 60 秒自动心跳续租，Worker 正常收尾或崩溃后意图不会永久锁死。',
      parameters: {
        intent_id: { type: 'string', required: true, description: '要领取的 Armament 意图 id（如 intent-d52748193a）。' },
        target: { type: 'string', description: '目标名称（如 demo-app-20261219）；省略则使用当前目标。' },
        ttl: { type: 'integer', description: '可选租约秒数（60-7200，默认 600）；省略或 <=0 使用默认 600 秒，由插件自动心跳续租。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const out = await svc.dshClaim({ target: args.target, intentId: args.intent_id, agent, ttl: args.ttl, sessionId: sessionIdOf(exec) })
          const fenceText = out.fencing_token
            ? `网关租约凭据：attempt_id=${out.attempt_id}，fencing_token=${out.fencing_token}。之后每条发往目标的 HTTP 请求都必须带请求头 X-APF-Intent: ${out.intent_id}、X-APF-Attempt: ${out.attempt_id}、X-APF-Fencing: ${out.fencing_token}（curl 用 -H "..."；Python requests 用 headers 字典）；缺头或使用旧租约 token 会被 mproxy 以 409 FENCING_REQUIRED / STALE_LEASE 拒绝。`
            : ''
          return `已在 Armament 领取意图 ${out.intent_id}（目标 ${out.target}，负责人 ${out.owner}，状态 ${out.state}，租约 ${out.ttl || 600} 秒${out.lease_until ? `，至 ${out.lease_until}` : ''}；实际已用 ${out.used_actual ?? out.used ?? 0}/${out.quota ?? '-'}，估算对照 ${out.used_reported ?? 0} 条不扣配额）。插件会自动心跳续租；仪表盘现在会显示你在执行该意图。${fenceText ? `\n${fenceText}` : ''}`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_heartbeat',
      host: 'independent',
      description: '为已领取的意图立即续租。DSH 插件默认每 60 秒自动心跳，通常无需手动调用；仅在特殊情况下需要立即确认/刷新租约时使用。',
      parameters: {
        intent_id: { type: 'string', required: true, description: '已由你领取的意图 id。' },
        target: { type: 'string', description: '目标名称；省略则使用当前目标。' },
        ttl: { type: 'integer', description: '可选租约秒数（60-7200，默认 600）。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const out = await svc.dshHeartbeat({ target: args.target, intentId: args.intent_id, agent, ttl: args.ttl, sessionId: sessionIdOf(exec) })
          return `已为意图 ${out.intent_id} 续租（负责人 ${out.owner}，租约 ${out.ttl || 600} 秒${out.lease_until ? `，至 ${out.lease_until}` : ''}）。`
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
        intent_id: { type: 'string', description: '意图 id；省略则使用你当前已领取的意图。' },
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
          if (out && out.skipped) return `未补记估算对照：${out.skipped}（请确认已先 armament_claim 领取意图）。`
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
      description: '把你在测试中得到的观察/证据正式写入 Armament 证据库（kind=evidence）、事实记录（kind=fact）或漏洞候选（kind=finding，进入待复核，由 Verifier 独立复核后转为已确认）。必须由已领取该意图的 DSH Worker 调用；只写真实做过的测试与结果，不写推测或未执行内容。按 DSH 漏洞标准，finding 候选需在 segments 中给出 entry（入口与可控输入）/controllability（可控性与复现差分）/sink（影响汇聚与后果证明）三段，否则只能停在待补证、不计入可报告漏洞。',
      parameters: {
        intent_id: { type: 'string', required: true, description: '你已领取的意图 id。' },
        title: { type: 'string', required: true, description: '标题（简短中文，如「支付签名可伪造」或「I22 时间盲注确认首字符」）。' },
        summary: { type: 'string', required: true, description: '摘要：测试请求、参数、判定阈值、观察结果与结论，尽量附可复核数据。' },
        kind: { type: 'string', description: 'evidence（默认，落证据文件）、fact（仅事实观察，不进结论账本）或 finding（漏洞候选，status 固定为 open_proof_gap，待 Verifier 复核确认）。' },
        segments: { type: 'string', description: '可选（kind=finding 时强烈建议）：JSON 对象字符串，三段证据 {"entry":"入口/参数/认证上下文","controllability":"可控输入/复现差分","sink":"实际影响/响应证据"}。也可在 data.segments 中传。' },
        data: { type: 'string', description: '可选 JSON 对象字符串，补充结构化字段：url/endpoint、method、param、payload、observation、verdict、affected_points；kind=finding 时建议给 category、severity（critical/high/medium/low/info）、endpoint、evidence（证据 ref 数组）、segments 与可选 auth_required/conditional/pii_level。不要放 Cookie/Token/密码。' },
        force_new_finding: { type: 'boolean', description: '可选：仅 kind=finding 且确需绕过服务端去重时传 true（会记录 dedupe_overridden_by 审计字段）。' },
        target: { type: 'string', description: '目标名称；省略则使用当前目标。' },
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
      description: '结束你已领取的 Armament 意图并上报结论：state=done 时必须给 verdict 和至少一条 evidence_refs（由 armament_record 返回）；state=blocked 时必须给 reason 与 blocked_by；state=exhausted 时给 tried 或 remaining。调用后仪表盘意图状态与时间线会立即更新。',
      parameters: {
        intent_id: { type: 'string', required: true, description: '你已领取的意图 id。' },
        state: { type: 'string', required: true, description: 'done | exhausted | blocked | stopped。' },
        verdict: { type: 'string', description: 'state=done 时必填：confirmed | ruled_out | open_proof_gap。' },
        reason: { type: 'string', description: '结论或原因摘要（中文，建议包含关键证据数据）。' },
        evidence_refs: { type: 'string', description: '证据引用，多个用换行或英文逗号分隔（复制 armament_record 返回的 evidence_ref）。' },
        tried: { type: 'string', description: '已尝试方向/检查，多个用换行分隔（exhausted 时建议至少 2 条）。' },
        remaining: { type: 'string', description: '未解决缺口或后续建议。' },
        blocked_by: { type: 'string', description: 'state=blocked 时的阻塞原因分类或说明。' },
        summary: { type: 'string', description: '可选结构化收尾摘要（中文，概括本意图产出/结论/未决点）；省略时服务端会自动按本意图的证据文件与图节点生成摘要。' },
        coverage_refs: { type: 'string', description: '可选：覆盖引用（意图/端点的已测记录），多个用换行或逗号分隔；A2 覆盖账落地前仅登记请求值，返回 coverage_unavailable。' },
        target: { type: 'string', description: '目标名称；省略则使用当前目标。' },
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

    // 适配 DSH Worker 的原生发包方式：不强迫使用 probe.py，而是观察 tools/result，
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
      description: '派生一个 Armament Worker 子代理（preset=armament-worker）执行指定的侦察/分析任务。子代理在独立上下文中运行，完成后其最终结果会自动回送到当前会话。并发容量不足时会返回 ACTIVATION_LIMIT_REACHED 说明。',
      parameters: {
        description: { type: 'string', required: true, description: '3-8 个中文字的任务短标题，用于界面展示。' },
        prompt: { type: 'string', required: true, description: '完整自足的任务说明：目标、意图 id（如有）、允许的动作边界、证据要求与交付格式。子代理看不到当前对话，必须写清楚。' },
        name: { type: 'string', description: '可选子代理名：1-32 位小写字母、数字、连字符，字母开头，不能是 lead。' },
        target: { type: 'string', description: '可选 Armament 目标名称，会写入任务提示。' },
        intent_id: { type: 'string', description: '可选意图 id，会写入任务提示。' },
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
        if (perm.status === 'denied') {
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
          const claimable = ['proposed', 'open', 'pending', 'claimable'].includes(String(found.status || '').toLowerCase()) || found.status_cn === '待领取'
          if (!claimable) {
            return `未派发：意图 ${found.id} 当前状态为「${found.status_cn || found.status || '未知'}」，只有“待领取”意图可以派发；如确需重跑，请先在 Armament 侧恢复或新建意图。`
          }
          intentId = found.id
        }
        const contextLines = []
        if (targetName) contextLines.push(`Armament 目标：${targetName}`)
        if (intentId) contextLines.push(`意图 id：${intentId}`)
        contextLines.push(permissionNote)
        const prompt = [
          '你是 DSH Armament Worker 子代理。开始前先用 armament_intent_brief 读取指定意图简报（如未指定意图，先用 armament_status 了解态势），然后完成下面的任务。',
          `第一步强制自检：先用你的命令执行工具运行一条 pwsh 临时文件读写检查，例如：pwsh -NoProfile -Command "Set-Content -Path (Join-Path $env:TEMP 'arm-preflight.txt') -Value ok; Get-Content (Join-Path $env:TEMP 'arm-preflight.txt'); Remove-Item (Join-Path $env:TEMP 'arm-preflight.txt') -Force"。成功则调用 armament_preflight(ok=true${intentId ? `, intent_id="${intentId}"` : ''})；若命令执行工具不可用/报错，调用 armament_preflight(ok=false, detail="报错摘要"${intentId ? `, intent_id="${intentId}"` : ''}) 并立即结束，不要 claim 意图。`,
          '回写纪律：自检通过且任务给了 intent_id 时，第一步必须调用 armament_claim 领取该意图（默认获得 600 秒租约，插件每 60 秒自动 heartbeat 续租；无需手动 heartbeat，正常收尾调用 armament_finish）。测试时先用 armament_intent_brief / 已加载技能确认本任务要求的代理与发包规则；配额唯一扣减来源是 mproxy 旁路记录的实际流量（used_actual），必须确保发包请求走 mproxy 并带 X-APF-Intent；插件按可见工具调用自动估算的请求数只记入 used_reported（不扣配额，仅作对照和漏记提示），可用 armament_note_usage 补记脚本估算但不要用它替代旁路。测试过程中的真实观察与证据用 armament_record（kind=evidence）写入 Armament；发现真实漏洞时再调用 armament_record（kind=finding），data 中给 category、severity、endpoint 与 evidence（前面拿到的 evidence_ref），并用 segments 字段给三段证据 {"entry":"入口/参数/认证上下文","controllability":"可控输入与复现差分","sink":"实际影响/响应证据"}，把发现写成待复核候选并进入控制台漏洞列表（服务端会按 METHOD+path+category 自动去重合并，merged=true 表示已并入已有候选）。DSH 默认漏洞标准要求三段证据齐全、证据文件真实存在且等级不低于 low 才标记可报告；缺段就会停在待补证，不能只写推测。全部完成后必须调用 armament_finish 上报 state/verdict/evidence_refs 与 summary（证据路径直接用 armament_record 返回的 evidence_ref）。这样 Armament 仪表盘才能看到本次 DSH 测试。',
          '出站硬规则（WP-1）：所有发往目标的 HTTP 必须经 mproxy，且每条请求带 X-APF-Intent、X-APF-Attempt、X-APF-Fencing 三个请求头（armament_claim 返回 attempt_id 与 fencing_token）。每条 pwsh 命令内先加载目标目录 inventory/proxy-logs/proxy-env.ps1（`. .\\proxy-env.ps1`）或统一用 `python capture.py --target <T> run -- <命令>`；禁止 --noproxy '* / -NoProxy / 清空代理变量。DSH 原生 web_fetch 无法走 mproxy，访问目标范围 URL 会被插件出站闸门直接拒绝；目标请求请用 pwsh + proxy-env / capture.py run 发送。被 mproxy 返回 409 FENCING_REQUIRED/STALE_LEASE 时不要重试旧请求，先检查是否仍持有当前租约/headers。',
          targetName ? `目标绑定：调用 armament_intent_brief / armament_claim / armament_record / armament_finish 时请显式传入 target="${targetName}"，不要依赖默认目标。` : '',
          '边界：只执行任务说明允许的操作；除 armament_claim / armament_record / armament_finish 外，不要直接修改 Armament 目录；不要读取目标目录中的 .worker_token、.worker-token、.tokens 或其他凭据文件。',
          contextLines.length ? `任务上下文：\n${contextLines.join('\n')}` : '',
          `任务说明：\n${args.prompt}`,
          '完成后用中文返回：结论、已做检查/证据要点（含 armament_record 返回的 evidence_ref）、意图收尾状态与未解决缺口。',
        ].filter(Boolean).join('\n\n')
        try {
          const started = await subagents.startActivation({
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
          const runId = String(started.childId || started.name || '')
          if (runId) {
            const subs = ctx.get('subagents') ?? ctx.subagents
            const handle = {
              result: started.result,
              ...(typeof started.dispose === 'function' ? { dispose: () => started.dispose() } : {}),
              ...(subs && typeof subs.interrupt === 'function' && started.childId ? {
                interrupt: () => subs.interrupt(started.childId, { kind: 'ancestor', agent: parent }),
              } : {}),
            }
            svc.registerDshWorker?.({
              childId: runId,
              name: started.name || args.name || runId,
              label: args.description,
              target: targetName,
              targetPath: resolvedTarget?.path || '',
              scopeHosts: Array.isArray(resolvedTarget?.hosts) ? resolvedTarget.hosts : [],
              intentId,
              sessionId,
              handle,
            })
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
          }
          return `已启动 Armament Worker 子代理：${started.name}（childId=${started.childId}）。它完成时结果会自动回送到当前会话；如需中止，可调用 armament_worker_cancel（child_id 或 intent_id）。`
        } catch (error) {
          const code = error?.code ?? error?.name ?? ''
          const message = error?.message ?? String(error)
          if (code === 'ACTIVATION_LIMIT_REACHED' || /ACTIVATION_LIMIT_REACHED|capacity|容量|上限/i.test(message)) {
            return `启动失败：子代理并发容量已满（ACTIVATION_LIMIT_REACHED）。请等待现有子代理完成或减少并行 Worker 后重试。详情：${message}`
          }
          return `启动失败（${code || 'ERROR'}）：${message}`
        }
      },
    })

    add({
      name: 'armament_worker_cancel',
      host: 'independent',
      description: '取消当前会话里一个运行中的 Armament Worker 子代理（按 child_id 或 intent_id），调用宿主 dispose()/interrupt() 并释放其 running 意图。仅在需要中止跑偏、重复或超时的 Worker 时使用；无法获得宿主确认时会如实返回未确认，不会伪装已取消。',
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
      name: 'armament_project_create',
      host: 'independent',
      description: '为当前对话创建一个全新的独立 Armament 项目（mission bootstrap），并只把当前对话绑定到该项目；不会复用或修改其他对话的项目。当用户在本对话给出新的测试目标、或 armament_status 返回 NO_SESSION_PROJECT 时，第一步调用本工具。',
      parameters: {
        name: { type: 'string', required: true, description: '项目 slug：2-60 位小写英文/数字/连字符/下划线，如 demo-app-20261220。' },
        display_name: { type: 'string', description: '可选中文展示名，如「示例应用黑盒测试」。' },
        scope: { type: 'string', required: true, description: '测试范围：host:port 或 URL，多个用逗号或换行分隔（如 localhost:8080）。' },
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
            `- 模式：${out.lab ? '靶场 lab' : '常规'}；${out.allow_write ? '允许写操作（POST/PUT/PATCH/DELETE）' : '仅只读测试'}；Worker 槽位 ${out.workers}`,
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
          return [
            `已创建意图 ${out.id}（项目 ${out.target}，状态 ${out.state === 'open' ? '待领取/open' : out.state}，预算 ${out.budget} 次探测，优先级 ${out.priority}${out.test_class ? `，分类 ${out.test_class}` : ''}）。`,
            `摘要：${out.summary}`,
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
      description: '由 Router 调用框架的 Verifier 角色对 finding 候选做独立复核：result=confirm 后该发现进入“已确认发现”计数；dismiss 需给证伪说明；inconclusive 保持待复核。可用 repro_summary 写入一份新的独立复核证据（推荐），或传已有 evidence_refs。',
      parameters: {
        finding_id: { type: 'string', required: true, description: '要复核的 finding id（来自 armament_finding_record 或漏洞列表）。' },
        result: { type: 'string', required: true, description: 'confirm（证实）| dismiss（证伪，需 note）| inconclusive（证据不足，保持待复核）。' },
        repro_summary: { type: 'string', description: '独立复现记录：复核用的请求、响应、关键数据与判定依据。提供后会自动写成一份新的 Verifier 证据文件并作为复核证据；推荐 confirm/inconclusive 时填写。' },
        evidence_refs: { type: 'string', description: '可选：已有独立证据 refs，多个用换行或逗号分隔；与 repro_summary 可同时给。' },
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
      description: '在用户明确批准后执行一次 Armament 控制动作。动作白名单：intent_budget（追加意图预算）、intent_pause（暂停意图）、worker_add（增加 Worker）、planner_remind（提醒 Planner）、mission_update（更新任务合同）。调用时会通过 DSH 原生提问向用户确认，用户拒绝则不执行任何更改。',
      parameters: {
        action: { type: 'string', required: true, description: '白名单动作之一：intent_budget | intent_pause | worker_add | planner_remind | mission_update。' },
        target: { type: 'string', description: '目标名称；省略则使用当前目标。' },
        params: { type: 'string', description: 'JSON 对象字符串。intent_budget 需要 intent_id、extend(1..10000)、可选 reason/resume；intent_pause 需要 intent_id；worker_add 可给 n(1..10)；planner_remind 可给 message；mission_update 给 mission 对象（goals/scope/forbidden/notes）。' },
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