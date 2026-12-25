/**
 * dsh-armament Host service.
 *
 * Only talks to the Armament dashboard HTTP API on loopback and never reads
 * target directories or token files directly. All payloads returned to the
 * browser or model pass through a field whitelist so evidence paths, tokens and
 * runtime configuration cannot leak.
 */
import { execFile, spawn } from 'node:child_process'
import { createHash, randomBytes, X509Certificate } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { access, appendFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import http from 'node:http'
import net from 'node:net'
import { dirname, join, resolve } from 'node:path'
import { homedir, tmpdir } from 'node:os'
import { promisify } from 'node:util'

import { DashboardHost, DashboardHostError, PACKAGE_ROOT, defaultArmamentDataDir, resolvePython } from './dashboard_host.js'
import { executePortableScript, inspectPortableRuntime, killPortableProcessTreeSync, PortableExecError } from './portable_exec.js'
import { hasProxyBypass } from './outbound_policy.js'
import { normalizeScope as normalizeScopeV4 } from './scope_v4.js'

const execFileAsync = promisify(execFile)
// 运行中 dshExec 子进程句柄（按 run 对象索引，不挂到 run 上以保持 _saveDshWorkers JSON 可序列化）。
const ACTIVE_DSH_EXEC_HANDLES = new Map()

function _readPluginVersion() {
  try {
    const pkg = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'))
    return String(pkg.version || '0.0.0')
  } catch {
    return '0.0.0'
  }
}
export const PLUGIN_VERSION = _readPluginVersion()
export const NORMALIZED_SCHEMA = 'dsh-armament/v1'

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1'])
const DEFAULT_TIMEOUT_MS = 15000
const DEFAULT_CACHE_MS = 1200
const ACTION_REF_TTL_MS = 600_000
const MAX_TEXT = 2000
const MAX_DETAIL = 12000
const MAX_DSH_WORKER_RUNS = 32
const DSH_WORKER_KEEP_MS = 120_000
const DSH_ATTACH_TIMEOUT_MS = 180_000
const DSH_WATCHDOG_INTERVAL_MS = 15_000
export const DSH_DEFAULT_LEASE_TTL = 600
export const DSH_MIN_LEASE_TTL = 60
export const DSH_MAX_LEASE_TTL = 7200
const DSH_WORKER_STATUSES = new Set(['running', 'done', 'failed', 'cancelled', 'lost'])

function normalizeDshLeaseTtl(raw) {
  const n = Number(raw)
  const base = Number.isFinite(n) && n > 0 ? n : DSH_DEFAULT_LEASE_TTL
  return Math.max(DSH_MIN_LEASE_TTL, Math.min(DSH_MAX_LEASE_TTL, Math.floor(base)))
}

function normalizeScopeHosts(raw) {
  const list = Array.isArray(raw) ? raw : String(raw || '').split(/[\s,，]+/)
  const out = []
  for (const item of list) {
    const value = item && typeof item === 'object' ? (item.host ?? item.endpoint ?? item.url ?? '') : item
    const cleaned = text(value, 200).trim()
    if (cleaned && !out.includes(cleaned)) out.push(cleaned)
  }
  return out.slice(0, 32)
}

export class BridgeError extends Error {
  constructor(code, message, status = 502, details) {
    super(message)
    this.name = 'BridgeError'
    this.code = code
    this.status = status
    if (details !== undefined) this.details = details
  }
}

/** Whitelisted dashboard control actions. Role rotation, trash and project mutations are intentionally excluded. */
export const CONTROL_ACTIONS = Object.freeze({
  intent_budget: { path: '/api/intent/budget', label: '为意图追加预算' },
  intent_pause: { path: '/api/intent/pause', label: '暂停意图' },
  worker_add: { path: '/api/worker/add', label: '增加 Worker 槽位' },
  planner_remind: { path: '/api/planner/remind', label: '提醒 Planner' },
  mission_update: { path: '/api/mission/update', label: '更新任务合同' },
  campaign_start: { path: '/api/campaign/start', label: '启用时间盒' },
  campaign_resume: { path: '/api/campaign/resume', label: '恢复/续期 campaign' },
  campaign_stop: { path: '/api/campaign/stop', label: '停止 campaign' },
  campaign_extend: { path: '/api/campaign/extend', label: '续期时间盒' },
})

function text(value, max = MAX_TEXT) {
  if (value === undefined || value === null) return ''
  // 对象/数组不能直接 String()，否则界面会出现 “[object Object]”。
  const out = typeof value === 'string' ? value : (typeof value === 'object' ? '' : String(value))
  return out.length > max ? `${out.slice(0, max)}…` : out
}

function actionRefText(value, max = 240) {
  if (typeof value === 'string') return text(value, max)
  const o = obj(value)
  return text(o.label ?? o.label_cn ?? '', max)
}

function num(value, fallback = 0) {
  const n = Number(value)
  return Number.isFinite(n) ? n : fallback
}

function bool(value) {
  return value === true
}

function arr(value) {
  return Array.isArray(value) ? value : []
}

function obj(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {}
}

export function normalizeBaseUrl(raw) {
  let url
  try {
    url = new URL(String(raw || 'http://127.0.0.1:8799'))
  } catch {
    throw new BridgeError('BAD_CONFIG', 'dashboardUrl 不是合法 URL', 500)
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new BridgeError('BAD_CONFIG', 'dashboardUrl 只允许 http/https', 500)
  }
  if (url.username || url.password) {
    throw new BridgeError('BAD_CONFIG', 'dashboardUrl 不允许内嵌凭据', 500)
  }
  if (!LOOPBACK_HOSTS.has(url.hostname)) {
    throw new BridgeError('BAD_CONFIG', 'dashboardUrl 仅允许本机回环地址', 500)
  }
  url.pathname = '/'
  url.search = ''
  url.hash = ''
  return url.toString().replace(/\/$/, '')
}

/** Normalize a project slug: lowercase ASCII letters, digits, dot, underscore, hyphen. */
export function normalizeProjectSlug(raw) {
  const slug = String(raw ?? '').trim().toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^[-._]+|[-._]+$/g, '')
    .slice(0, 60)
  if (!/^[a-z0-9][a-z0-9._-]{1,59}$/.test(slug)) {
    throw new BridgeError('INVALID_PARAMS', '项目名 name 需为 2-60 位小写英文/数字/连字符/下划线（如 demo-app-20261220），中文标题可放到 display_name', 400)
  }
  return slug
}

function parseScopeEntry(raw, defaultScheme, allowPort443Infer = false) {
  let s = String(raw ?? '').trim()
  if (!s) return null
  // Router 偶尔会把用户原话一起塞进 scope（如 “www.example.com 及其子域名、关联端口”）。
  // 只取空白前的第一个主机/URL token，其余自然语言在 parseProjectScope 里提示用户；
  // 不把中文描述当成主机名，也不擅自扩展通配域名。
  let ignoredSuffix = ''
  const ws = s.search(/[\s\u3400-\u9fff]/)
  if (ws > 0) {
    const first = s.slice(0, ws)
    if (/^(?:https?:\/\/\S+|localhost(?::\d{1,5})?|(?:\[[^\]]+\]|[a-z0-9._-]+)(?::\d{1,5})?)$/i.test(first)) {
      ignoredSuffix = s.slice(ws).trim()
      s = first
    }
  }
  let scheme = defaultScheme
  let explicitScheme = false
  let explicitPort = false
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    let url
    try {
      url = new URL(s)
    } catch {
      throw new BridgeError('INVALID_PARAMS', `无法解析 scope 目标：${s}`, 400)
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new BridgeError('INVALID_PARAMS', `scope 只支持 http/https：${s}`, 400)
    }
    scheme = url.protocol.slice(0, -1)
    explicitScheme = true
    const host = url.hostname
    const port = url.port || (scheme === 'https' ? '443' : '80')
    const bracketed = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host
    return { host: `${bracketed}:${port}`, scheme, loopback: LOOPBACK_HOSTS.has(host.toLowerCase()),
      explicitScheme, explicitPort: Boolean(url.port), ignoredSuffix }
  }
  s = s.replace(/[/?#].*$/, '')
  const m = s.match(/^(\[[^\]]+\]|[^:/\s]+)(?::(\d{1,5}))?$/)
  if (!m) throw new BridgeError('INVALID_PARAMS', `scope 目标格式应为 host:port 或 URL：${raw}`, 400)
  const host = m[1]
  explicitPort = Boolean(m[2])
  const port = m[2] || (scheme === 'https' ? '443' : '80')
  const portNum = Number(port)
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new BridgeError('INVALID_PARAMS', `scope 端口不合法：${raw}`, 400)
  }
  // 只写 host:port 且未指定 scheme 时，按 Web 约定端口推断协议：80→http，443→https，
  // 其余端口沿用默认/objective 推断，避免把 TLS 端口当明文 HTTP 打。
  if (!explicitScheme && explicitPort) {
    if (portNum === 80) scheme = 'http'
    else if (portNum === 443) scheme = 'https'
  }
  return { host: `${host}:${portNum}`, scheme, loopback: LOOPBACK_HOSTS.has(host.toLowerCase()),
    explicitScheme, explicitPort, ignoredSuffix }
}

/** Parse one or more scope targets (URLs or host:port) into exact Armament host:port entries. */
export function parseProjectScope(rawScope, rawScheme = '', rawObjective = '') {
  const schemeInput = String(rawScheme ?? '').trim().toLowerCase()
  if (schemeInput && schemeInput !== 'http' && schemeInput !== 'https') {
    throw new BridgeError('INVALID_PARAMS', 'scheme 只允许 http 或 https', 400)
  }
  const objectiveHint = String(rawObjective ?? '')
  const objectiveHttpsOnly = /\bhttps:\/\//i.test(objectiveHint) && !/\bhttp:\/\//i.test(objectiveHint)
  const inferredScheme = !schemeInput && objectiveHttpsOnly
  const defaultScheme = schemeInput || (objectiveHttpsOnly ? 'https' : 'http')
  const parts = Array.isArray(rawScope) ? rawScope : String(rawScope ?? '').split(/[\n,，;；]+/)
  const hosts = []
  const warnings = []
  let scheme = defaultScheme
  let allLoopback = true
  for (const part of parts) {
    const parsed = parseScopeEntry(part, defaultScheme, inferredScheme)
    if (!parsed) continue
    scheme = parsed.scheme
    if (!hosts.includes(parsed.host)) hosts.push(parsed.host)
    if (!parsed.loopback) allLoopback = false
    if (!parsed.explicitScheme && !parsed.explicitPort) {
      warnings.push(`scope「${String(part).trim()}」未写协议和端口，已按 ${parsed.scheme}://${parsed.host} 推断${inferredScheme ? '（依据 objective 中的 https URL）' : ''}；如与实际不符请显式写 URL，例如 https://${parsed.host.replace(/:(80|443)$/, '')}`)
    } else if (!parsed.explicitScheme) {
      warnings.push(`scope「${String(part).trim()}」只写了 host:port，已按 ${parsed.scheme}://${parsed.host} 推断`)
    }
    if (parsed.ignoredSuffix) {
      warnings.push(`scope「${String(part).trim()}」包含额外描述「${parsed.ignoredSuffix.slice(0, 80)}」，已只采用精确目标 ${parsed.host}；如需覆盖同级子域名，请逐个列出精确 host:port（当前不支持通配自动扩面）`)
    }
  }
  if (!hosts.length) throw new BridgeError('INVALID_PARAMS', '缺少 scope：请提供至少一个 host:port 或 URL', 400)
  if (hosts.length > 20) throw new BridgeError('INVALID_PARAMS', 'scope 目标过多（最多 20 个）', 400)
  return { hosts, scheme, all_loopback: allLoopback, warnings: warnings.slice(0, 10) }
}

function parseJsonLoose(raw) {
  const s = String(raw ?? '').trim()
  if (!s) return null
  try { return JSON.parse(s) } catch {}
  const start = s.indexOf('{')
  const end = s.lastIndexOf('}')
  if (start >= 0 && end > start) {
    try { return JSON.parse(s.slice(start, end + 1)) } catch {}
  }
  return null
}

function redactSecret(message, secret) {
  const s = String(message ?? '')
  if (!secret) return s
  return s.split(String(secret)).join('[REDACTED]')
}

function clampInt(value, min, max, fallback) {
  const n = Number(value)
  if (!Number.isFinite(n)) return fallback
  return Math.max(min, Math.min(max, Math.floor(n)))
}

/**
 * DSH 子代理在派发瞬间固定继承父会话的沙箱/权限预设，之后无法在子代理内提升。
 * Windows workspace-write 的 ACL 授权在部分工作区会失败，导致 Worker 的命令与
 * POST 全部不可用；因此派发前先确认父会话已是 danger-full-access。
 */
export function workerPermissionCheck(permissionPresets, sandboxPolicy, parent) {
  const session = parent?.session
  const missing = { checked: false, ok: true, status: 'unverified_host_service_missing',
    preset: '', sandbox: '', label: '' }
  if (!session) return missing
  let preset = ''
  let sandbox = ''
  try {
    if (typeof permissionPresets?.current === 'function') preset = String(permissionPresets.current(session) ?? '')
  } catch {}
  try {
    if (typeof sandboxPolicy?.overrideOf === 'function') sandbox = String(sandboxPolicy.overrideOf(session) ?? '')
  } catch {}
  if (!preset && !sandbox) return missing
  // 实验性“自动审查”(preset=auto) 会为每次工具调用额外调用一次当前模型评审；
  // Worker 子代理固定 inherit approval=never，评审失败/超时/拒审会直接让工具体不执行。
  // 因此 Auto 即使沙箱值等同于 Full access，也不能视为可派发 Worker 的完全权限。
  const autoReview = preset === 'auto' || preset === 'auto-review' || /^auto(?:[-_]|review|$)/i.test(preset)
  const ok = !autoReview && (preset === 'danger-full-access' || sandbox === 'danger-full-access')
  const label = autoReview
    ? '自动审查（实验）'
    : (ok
      ? '完全权限'
      : (preset === 'workspace-write' || sandbox === 'workspace-write' ? '工作区内修改' : (preset || sandbox || '受限模式')))
  return { checked: true, ok, status: ok ? 'verified_full' : (autoReview ? 'denied_auto_review' : 'denied'),
    preset, sandbox, label, auto_review: autoReview }
}

function normalizeActions(actions) {
  return arr(actions).slice(0, 6).map((action) => {
    if (typeof action === 'string') return { label: text(action, 160) }
    const a = obj(action)
    return {
      label: text(a.label ?? a.label_cn ?? a.title ?? a.action ?? a.command ?? '', 160),
      kind: text(a.kind ?? a.type ?? '', 40),
    }
  }).filter(item => item.label)
}

export function pickTarget(raw) {
  const t = obj(raw)
  const budget = obj(t.intent_budget)
  return {
    name: text(t.name, 120),
    base_name: text(t.base_name ?? t.name, 120),
    path: text(t.path, 500),
    current: bool(t.current),
    status: text(t.status ?? '', 60),
    lab: text(t.lab ?? '', 120),
    size_bytes: num(t.size_bytes),
    last_active: text(t.last_active ?? '', 60),
    hosts: arr(t.hosts).slice(0, 20).map(h => text(h, 120)),
    finding_counts: {
      confirmed: num(obj(t.finding_counts).confirmed),
      reportable: num(obj(t.finding_counts).reportable),
    },
    intent_budget: {
      used: num(budget.used_actual ?? budget.used),
      used_actual: num(budget.used_actual ?? budget.used),
      used_reported: num(budget.used_reported),
      allocated: num(budget.allocated),
      pct: num(budget.pct),
      intent_count: num(budget.intent_count),
    },
  }
}

export function normalizeTargets(payload) {
  const p = obj(payload)
  const targets = arr(p.targets).map(pickTarget).filter(t => t.name && t.path)
  return {
    ok: p.ok !== false && targets.length > 0,
    targets,
    workspace: text(p.workspace, 500),
    has_workspace: bool(p.has_workspace),
    error: p.ok === false ? text(p.error ?? 'dashboard 未返回项目列表', 300) : '',
    targets_count: targets.length,
  }
}

function comparablePath(value) {
  const raw = String(value ?? '').trim()
  if (!raw) return ''
  try {
    return resolve(raw).toLowerCase()
  } catch {
    return raw.toLowerCase()
  }
}

function countList(value) {
  if (Array.isArray(value)) return value.length
  return num(value)
}

function plannerQueue(raw) {
  const q = obj(raw)
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    return {
      open: num(q.open ?? q.claimable ?? q.total),
      running: num(q.running),
      claimable: num(q.claimable ?? q.open),
      paused: num(q.paused),
      blocked: num(q.blocked),
    }
  }
  return { open: num(raw), running: 0, claimable: 0, paused: 0, blocked: 0 }
}

function countBy(list, key) {
  const out = {}
  for (const item of list) {
    const v = text(item?.[key] ?? '未知', 60) || '未知'
    out[v] = (out[v] ?? 0) + 1
  }
  return out
}

export function normalizeSnapshot(snap, meta = {}) {
  const s = obj(snap)
  const projectRaw = obj(s.project)
  const bannerRaw = obj(s.banner)
  const rolesRaw = obj(s.roles)
  const plannerRaw = obj(rolesRaw.planner)
  const plannerQ = plannerQueue(plannerRaw.queue)
  const verifierRaw = obj(rolesRaw.verifier)
  const leaderRaw = obj(rolesRaw.leader_consumer)
  const watchdogRaw = obj(rolesRaw.watchdog)
  const debugRaw = obj(s.debug)

  const findings = arr(s.findings).map((f) => {
    const item = obj(f)
    return {
      id: text(item.id, 80),
      title: text(item.title, 300),
      summary: text(item.summary, 4000),
      severity: text(item.severity, 30),
      severity_cn: text(item.severity_cn ?? item.severity, 30),
      state: text(item.state, 30),
      state_cn: text(item.state_cn ?? item.state, 30),
      reportable: bool(item.reportable),
      category: text(item.category, 60),
      test_class_cn: text(item.test_class_cn, 80),
      cwe: text(item.cwe, 80),
      conclusion: text(item.conclusion, 80),
      grade: text(item.grade, 60),
      endpoint: text(item.endpoint, 300),
      param: text(item.param, 200),
      evidence_count: num(item.evidence_count),
      missing_segments: arr(item.missing_segments).slice(0, 8).map(x => text(x, 400)).filter(Boolean),
      missing_fix: text(item.missing_fix, 1200),
      reportable_reasons: arr(item.reportable_reasons).slice(0, 8).map(x => text(x, 400)).filter(Boolean),
      time: text(item.time, 40),
      updated_at: text(item.updated_at, 40),
    }
  })

  const bySeverity = {}
  for (const f of findings) {
    const key = f.severity_cn || f.severity || '未知'
    bySeverity[key] = (bySeverity[key] ?? 0) + 1
  }
  const findingCounts = {
    total: findings.length,
    confirmed: findings.filter(f => f.state === 'confirmed').length,
    reportable: findings.filter(f => f.reportable).length,
    by_severity: bySeverity,
  }

  const intents = arr(s.intents).map((i) => {
    const item = obj(i)
    return {
      id: text(item.id, 100),
      summary: text(item.summary, 400),
      status: text(item.status, 40),
      status_cn: text(item.status_cn ?? item.status, 40),
      test_class: text(item.test_class, 80),
      priority: num(item.priority),
      owner: text(item.owner, 80),
      budget: num(item.budget ?? item.quota),
      quota: num(item.quota ?? item.budget),
      used: num(item.used_actual ?? item.used),
      used_actual: num(item.used_actual ?? item.used),
      used_reported: num(item.used_reported),
      used_evidence: num(item.used_evidence),
      reconcile_warning: text(item.reconcile_warning, 300),
      assignment_id: text(item.assignment_id, 120),
      assignment_state: text(item.assignment_state, 30),
      assignment_request_id: text(item.assignment_request_id, 120),
      planner_assignment: bool(item.planner_assignment),
      quarantine_reason: text(item.quarantine_reason, 500),
      remaining: num(item.remaining),
      reserved: num(item.reserved),
      attempts: num(item.attempts),
      verdict: text(item.verdict, 80),
      created_at: text(item.created_at, 40),
      updated_at: text(item.updated_at, 40),
      completed_at: text(item.completed_at, 40),
      paused_reason: text(item.paused_reason, 300),
      goal_id: text(item.goal_id, 100),
    }
  })
  const intentCounts = { total: intents.length, by_status: countBy(intents, 'status_cn') }
  const activeIntent = intents.find(i => i.status === 'running' || i.status === 'claimed' || i.status === 'leased') ?? null

  const goals = arr(s.goals).map((g) => {
    const item = obj(g)
    return {
      id: text(item.id, 100),
      text: text(item.text, 300),
      metric: text(item.metric, 500),
      state: text(item.state, 40),
      state_cn: text(item.state_cn ?? item.state, 40),
      linked_findings: num(item.linked_findings),
      running_intents: num(item.running_intents),
    }
  })

  const workers = arr(rolesRaw.workers).map((w, index) => {
    const item = obj(w)
    return {
      slot: num(item.slot, index + 1),
      online: bool(item.online),
      state: text(item.state, 40),
      state_cn: text(item.state_cn ?? item.state, 40),
      current_intent: text(item.current_intent, 300),
      last_seen: text(item.last_seen ?? '', 40),
      last_activity_rel: text(item.last_activity_rel ?? '', 80),
      agent: text(item.agent, 120),
    }
  })

  const roles = {
    planner: {
      online: bool(plannerRaw.online),
      state: text(plannerRaw.state, 40),
      state_cn: text(plannerRaw.state_cn ?? plannerRaw.state, 40),
      queue: plannerQ.open,
      queue_detail: plannerQ,
      idle_workers: countList(plannerRaw.idle_workers),
      online_workers: countList(plannerRaw.online_workers),
      running_workers: countList(plannerRaw.running_workers),
      last_action: text(plannerRaw.last_action, 300),
      last_reminder: text(plannerRaw.last_reminder, 200),
      needs_rotate: bool(plannerRaw.needs_rotate),
      status_hint: text(plannerRaw.status_hint, 300),
    },
    workers,
    verifier: {
      online: bool(verifierRaw.online),
      state: text(verifierRaw.state, 40),
      state_cn: text(verifierRaw.state_cn ?? verifierRaw.state, 40),
      agent: text(verifierRaw.agent, 120),
      last_seen: text(verifierRaw.last_seen, 40),
      last_activity_rel: text(verifierRaw.last_activity_rel, 80),
      recent_action: text(verifierRaw.recent_action, 300),
      status_hint: text(verifierRaw.status_hint, 300),
    },
    leader_consumer: {
      alive: bool(leaderRaw.alive),
      state: text(leaderRaw.state, 40),
      age_seconds: num(leaderRaw.age_seconds),
    },
    watchdog: {
      running: bool(watchdogRaw.running),
      pid: num(watchdogRaw.pid),
      started_at: text(watchdogRaw.started_at, 40),
    },
  }

  const covRaw = obj(s.coverage)
  const coverage = {
    observed: num(covRaw.observed),
    tested: num(covRaw.tested),
    verified: num(covRaw.verified),
    blind_spot_count: num(covRaw.blind_spot_count),
    top_hosts: arr(covRaw.top_hosts).slice(0, 10).map((h) => {
      const item = obj(h)
      return {
        host: text(item.host ?? item.name ?? '', 160),
        observed: num(item.observed),
        tested: num(item.tested),
        verified: num(item.verified),
      }
    }).filter(h => h.host),
    gaps: arr(covRaw.gaps).slice(0, 8).map((g) => {
      const item = obj(g)
      return {
        reason: text(item.reason ?? '', 120),
        ref: text(item.ref ?? item.url ?? item.endpoint ?? '', 300),
        next: text(item.next ?? '', 240),
        host: text(item.host ?? '', 160),
      }
    }),
    blind_spots: arr(covRaw.blind_spots).slice(0, 8).map((b) => {
      if (typeof b === 'string') return { text: text(b, 300) }
      const item = obj(b)
      return {
        text: text(item.reason ?? item.text ?? item.title ?? item.endpoint ?? item.ref ?? JSON.stringify(item), 300),
        ref: text(item.ref ?? item.endpoint ?? item.url ?? '', 300),
      }
    }),
  }

  const blockers = arr(s.blockers).slice(0, 12).map((b) => {
    const item = obj(b)
    return {
      id: text(item.id, 120),
      kind: text(item.kind, 60),
      severity: text(item.severity, 40),
      title: text(item.title, 300),
      detail: text(item.detail, 500),
      actions: normalizeActions(item.actions),
    }
  })

  // Armament 快照的 timeline 是新→旧排序；先取最新 16 条，再转为旧→新，供前端 reverse 后展示最新在前。
  const timeline = arr(s.timeline).slice(0, 16).reverse().map((e) => {
    const item = obj(e)
    return {
      ts: text(item.ts ?? '', 40),
      ts_iso: text(item.ts_iso ?? '', 40),
      text: text(item.text ?? '', 500),
      kind: text(item.kind ?? '', 60),
      actor: text(item.actor ?? '', 60),
    }
  })

  const timeboxRaw = obj(projectRaw.timebox)
  const timeboxRemainingRaw = timeboxRaw.remaining_minutes
  const timeboxRemaining = (timeboxRemainingRaw === null || timeboxRemainingRaw === undefined || timeboxRemainingRaw === '')
    ? null
    : (Number.isFinite(Number(timeboxRemainingRaw)) ? Number(timeboxRemainingRaw) : null)
  const timebox = {
    enabled: timeboxRaw.enabled !== undefined ? bool(timeboxRaw.enabled) : num(timeboxRaw.max_minutes) > 0,
    max_minutes: num(timeboxRaw.max_minutes),
    elapsed_minutes: num(timeboxRaw.elapsed_minutes),
    remaining_minutes: timeboxRemaining,
    expired: bool(timeboxRaw.expired),
    warning: bool(timeboxRaw.warning),
    warning_code: text(timeboxRaw.warning_code ?? '', 80),
    warning_message: text(timeboxRaw.warning_message ?? '', 600),
    warning_threshold_seconds: num(timeboxRaw.warning_threshold_seconds),
  }

  const project = {
    name: text(projectRaw.name ?? meta.target_name ?? '', 160),
    target: text(projectRaw.target ?? meta.target_name ?? '', 160),
    campaign_present: bool(projectRaw.campaign_present),
    campaign_status: text(projectRaw.campaign_status ?? '', 60),
    campaign_status_cn: text(projectRaw.campaign_status_cn ?? projectRaw.campaign_status ?? '', 60),
    status_valid: projectRaw.status_valid !== undefined ? bool(projectRaw.status_valid) : true,
    status_error: text(projectRaw.status_error ?? '', 500),
    guard_ok: projectRaw.guard_ok !== undefined ? bool(projectRaw.guard_ok) : true,
    guard_code: text(projectRaw.guard_code ?? '', 80),
    guard_reason: text(projectRaw.guard_reason ?? '', 500),
    paused_reason: text(projectRaw.paused_reason ?? '', 500),
    timebox,
    updated_at: text(projectRaw.updated_at ?? '', 60),
    is_stale: bool(projectRaw.is_stale),
  }

  const banner = {
    kind: text(bannerRaw.kind ?? 'info', 40),
    title: text(bannerRaw.title ?? '', 300),
    detail: text(bannerRaw.detail ?? '', 800),
    primary: text(bannerRaw.primary ?? '', 240),
    primary_action: actionRefText(bannerRaw.primary_action ?? ''),
  }

  const missionRaw = obj(s.mission)
  const mission = {
    version: num(missionRaw.version),
    updated_at: text(missionRaw.updated_at ?? '', 60),
    goals: arr(missionRaw.goals).slice(0, 16).map(g => text(g, 400)),
    scope: arr(missionRaw.scope).slice(0, 20).map(x => text(x, 300)),
    forbidden: arr(missionRaw.forbidden).slice(0, 20).map(x => text(x, 300)),
    notes: text(missionRaw.notes ?? '', 800),
  }
  const stdRaw = obj(s.vuln_standard)
  const vulnStandard = Object.keys(stdRaw).length
    ? {
        id: text(stdRaw.id, 80),
        name: text(stdRaw.name, 160),
        version: text(stdRaw.version, 40),
        description: text(stdRaw.description ?? '', 2000),
        guidance: text(stdRaw.guidance ?? '', 4000),
        source: text(stdRaw.source ?? 'builtin', 40),
        path: text(stdRaw.path ?? '', 500),
        error: text(stdRaw.error ?? '', 500),
        is_custom: bool(stdRaw.is_custom),
        required_segments: arr(stdRaw.required_segments).slice(0, 8).map(x => text(x, 40)),
        segment_labels: obj(stdRaw.segment_labels),
        levels: obj(stdRaw.levels),
        reportable: obj(stdRaw.reportable),
      }
    : {}

  const budgetRaw = obj(s.budget)
  const globalRaw = obj(budgetRaw.global_soft_cap || s.budget_global)
  const budgetGlobal = {
    factor: num(globalRaw.factor, 1.5),
    running_quota: num(globalRaw.running_quota),
    used_actual: num(globalRaw.used_actual),
    soft_cap: num(globalRaw.soft_cap),
    ratio: num(globalRaw.ratio),
    warn: bool(globalRaw.warn),
    exceeded: bool(globalRaw.exceeded),
    hint: text(globalRaw.hint ?? '', 500),
  }
  const captureRaw = obj(s.capture)
  const capture = {
    active: bool(captureRaw.active),
    proxy_port: num(captureRaw.proxy_port),
    listen: text(captureRaw.listen ?? '', 120),
    target: text(captureRaw.target ?? '', 300),
    budget_source: text(captureRaw.budget_source ?? '', 60),
    budget_source_cn: text(captureRaw.budget_source_cn ?? '', 120),
    detail: text(captureRaw.detail ?? '', 400),
    idle_timeout_sec: num(captureRaw.idle_timeout_sec),
    last_activity_at: text(captureRaw.last_activity_at ?? '', 60),
    busy: bool(captureRaw.busy),
    busy_reason: text(captureRaw.busy_reason ?? '', 60),
  }

  return {
    schema: NORMALIZED_SCHEMA,
    source_schema: text(s.schema ?? '', 60),
    generated_at: text(s.generated_at ?? '', 60),
    target_name: text(meta.target_name ?? project.name, 160),
    target_path: text(meta.target_path ?? '', 500),
    project,
    banner,
    finding_counts: findingCounts,
    findings,
    intent_counts: intentCounts,
    intents,
    active_intent: activeIntent,
    goals,
    roles,
    coverage,
    blockers,
    timeline,
    dsh_workers: [],
    budget_global: budgetGlobal,
    capture,
    mission,
    vuln_standard: vulnStandard,
    debug: {
      next_action: text(debugRaw.next_action ?? '', 500),
      verdict: text(debugRaw.verdict ?? '', 80),
      degraded: debugRaw.degraded ?? false,
      live_activity: text(debugRaw.live_activity ?? '', 500),
      role_summary: text(debugRaw.role_summary ?? '', 500),
      campaign: {
        status: text(obj(debugRaw.campaign).status ?? '', 60),
        effective_status: text(obj(debugRaw.campaign).effective_status ?? '', 60),
        timebox,
      },
    },
  }
}

function validateParams(action, rawParams) {
  const p = obj(rawParams)
  const out = {}
  switch (action) {
    case 'intent_budget': {
      const intentId = text(p.intent_id ?? p.intentId, 120).trim()
      if (!intentId) throw new BridgeError('INVALID_PARAMS', 'intent_budget 需要 intent_id', 400)
      const extend = Math.floor(num(p.extend, 100))
      if (!(extend >= 1 && extend <= 10000)) {
        throw new BridgeError('INVALID_PARAMS', 'extend 必须在 1..10000 之间', 400)
      }
      out.intent_id = intentId
      out.extend = extend
      if (p.reason !== undefined) out.reason = text(p.reason, 400)
      out.resume = bool(p.resume)
      return out
    }
    case 'intent_pause': {
      const intentId = text(p.intent_id ?? p.intentId, 120).trim()
      if (!intentId) throw new BridgeError('INVALID_PARAMS', 'intent_pause 需要 intent_id', 400)
      out.intent_id = intentId
      if (p.reason !== undefined) out.reason = text(p.reason, 400)
      return out
    }
    case 'worker_add': {
      const n = Math.floor(num(p.n, 1))
      if (!(n >= 1 && n <= 10)) throw new BridgeError('INVALID_PARAMS', 'worker_add 的 n 必须在 1..10 之间', 400)
      out.n = n
      if (p.session !== undefined) out.session = text(p.session, 120)
      return out
    }
    case 'planner_remind': {
      if (p.message !== undefined) out.message = text(p.message, 1000)
      if (p.kind !== undefined) out.kind = text(p.kind, 60)
      return out
    }
    case 'mission_update': {
      let missionRaw = p.mission ?? p
      if (typeof missionRaw === 'string') {
        const trimmed = missionRaw.trim()
        if (trimmed.startsWith('{')) {
          try { missionRaw = JSON.parse(trimmed) } catch { missionRaw = { notes: missionRaw } }
        } else {
          missionRaw = { notes: missionRaw }
        }
      }
      const mission = obj(missionRaw)
      const METHOD_SET = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
      const linesOf = (v) => {
        if (Array.isArray(v)) return v.map(g => text(g, 500)).map(s => s.trim()).filter(Boolean)
        if (typeof v === 'string') return v.split(/\r?\n/).map(s => text(s, 500).trim()).filter(Boolean)
        return []
      }
      const methodsOf = (v) => {
        if (v === undefined || v === null) return []
        let raw = []
        if (Array.isArray(v)) raw = v
        else if (typeof v === 'string') raw = v.split(/[\r\n,]+/)
        else throw new BridgeError('INVALID_PARAMS', 'allow_methods 必须是字符串数组或逗号/换行分隔字符串', 400)
        const outMethods = []
        for (const item of raw) {
          const m = text(item, 40).trim().toUpperCase()
          if (!m) continue
          if (!METHOD_SET.has(m)) throw new BridgeError('INVALID_PARAMS', `不支持的 HTTP 方法：${m}`, 400)
          if (!outMethods.includes(m)) outMethods.push(m)
        }
        return outMethods
      }
      const hostsOf = (v) => {
        if (v === undefined || v === null) return []
        let raw = []
        if (Array.isArray(v)) raw = v
        else if (typeof v === 'string') raw = v.split(/[\r\n,]+/)
        else throw new BridgeError('INVALID_PARAMS', 'hosts 必须是字符串数组或逗号/换行分隔字符串', 400)
        const out = []
        for (const item of raw) {
          const s = text(item, 500).trim()
          if (!s) continue
          // 统一成精确 host:port；URL 保留自带协议，裸域名按 Web 习惯 https，回环/内网按 http。
          const defaultScheme = (/^localhost(?::|$)/i.test(s) || /^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(s)) ? 'http' : 'https'
          const parsed = parseScopeEntry(s, defaultScheme)
          if (!parsed) continue
          // 显式写出的 URL 保留 scheme（用于 http↔https 切换）；裸 host:port 仍交给后端按既有端点/端口推断。
          const value = parsed.explicitScheme ? `${parsed.scheme}://${parsed.host}` : parsed.host
          if (!out.includes(value)) out.push(value)
        }
        return out
      }
      const normalizeGoals = (v) => {
        if (v === undefined || v === null) return []
        const raw = Array.isArray(v) ? v : (typeof v === 'string' ? v.split(/\r?\n/) : [])
        const goals = []
        for (const g of raw) {
          if (typeof g === 'string') {
            const tx = text(g, 500).trim()
            if (tx) goals.push({ text: tx })
          } else if (g && typeof g === 'object') {
            const tx = text(g.text ?? g.title ?? '', 500).trim()
            if (!tx) continue
            const item = { text: tx }
            const id = text(g.id ?? '', 80).trim()
            if (id) item.id = id
            const metric = text(g.metric ?? '', 300).trim()
            if (metric) item.metric = metric
            goals.push(item)
          }
        }
        return goals
      }
      const cleaned = {}
      const goals = normalizeGoals(mission.goals)
      if (goals.length) cleaned.goals = goals.slice(0, 20)

      const scopeRaw = mission.scope
      let scopeObj = {}
      const freeHosts = []
      const freeMethods = []
      if (scopeRaw && typeof scopeRaw === 'object' && !Array.isArray(scopeRaw)) {
        scopeObj = scopeRaw
      } else if (scopeRaw !== undefined && scopeRaw !== null) {
        const tokens = Array.isArray(scopeRaw) ? scopeRaw : String(scopeRaw).split(/[\r\n,]+/)
        for (const rawTok of tokens) {
          const tok = text(rawTok, 500).trim()
          if (!tok) continue
          const up = tok.toUpperCase()
          if (METHOD_SET.has(up)) freeMethods.push(up)
          else if (/^https?:\/\//i.test(tok) || tok.includes('.') || tok.includes(':') || tok === 'localhost') freeHosts.push(tok)
          else throw new BridgeError('INVALID_PARAMS', `scope 条目无法识别：${tok}。请改用 scope: { hosts: [...], allow_methods: [...] }`, 400)
        }
      }
      const hosts = hostsOf(mission.hosts !== undefined ? mission.hosts : (scopeObj.hosts !== undefined ? scopeObj.hosts : freeHosts))
      const methodsSrc = mission.allow_methods !== undefined ? mission.allow_methods
        : (mission.allowed_methods !== undefined ? mission.allowed_methods
          : (mission.methods !== undefined ? mission.methods
            : (scopeObj.allow_methods !== undefined ? scopeObj.allow_methods
              : (scopeObj.allowed_methods !== undefined ? scopeObj.allowed_methods
                : (scopeObj.methods !== undefined ? scopeObj.methods
                  : (freeMethods.length ? freeMethods : undefined))))))
      let allowMethods = methodsOf(methodsSrc)
      if (!allowMethods.length) {
        const writeHint = typeof mission.allowed_writes === 'boolean' ? mission.allowed_writes
          : (typeof scopeObj.allowed_writes === 'boolean' ? scopeObj.allowed_writes : null)
        if (writeHint === true) allowMethods = ['GET', 'HEAD', 'OPTIONS', 'POST']
        else if (writeHint === false) allowMethods = ['GET', 'HEAD', 'OPTIONS']
      }
      if (hosts.length) cleaned.hosts = hosts.slice(0, 30)
      if (allowMethods.length) cleaned.allow_methods = allowMethods

      const forbidden = linesOf(mission.forbidden)
      if (forbidden.length) cleaned.forbidden = forbidden.slice(0, 30)
      if (typeof mission.notes === 'string') cleaned.notes = text(mission.notes, 2000)
      else if (Array.isArray(mission.notes)) cleaned.notes = text(mission.notes.join('\n'), 2000)
      if (Object.keys(cleaned).length === 0) {
        throw new BridgeError('INVALID_PARAMS', 'mission_update 需要 goals/hosts/allow_methods/forbidden/notes 中至少一项；scope 可用对象 {hosts, allow_methods}', 400)
      }
      out.mission = cleaned
      return out
    }
    case 'campaign_start': {
      const maxMinutes = Math.floor(num(p.max_minutes ?? p.maxMinutes ?? 120, 120))
      if (!(maxMinutes >= 1 && maxMinutes <= 10080)) {
        throw new BridgeError('INVALID_PARAMS', 'campaign_start 的 max_minutes 必须在 1..10080 之间', 400)
      }
      out.max_minutes = maxMinutes
      if (bool(p.force)) out.force = true
      return out
    }
    case 'campaign_resume': {
      const ext = Math.floor(num(p.extend_minutes ?? p.extendMinutes ?? p.extend ?? 0, 0))
      if (!(ext >= 0 && ext <= 10080)) {
        throw new BridgeError('INVALID_PARAMS', 'campaign_resume 的 extend_minutes 必须在 0..10080 之间', 400)
      }
      if (ext > 0) out.extend_minutes = ext
      return out
    }
    case 'campaign_stop':
      return out
    case 'campaign_extend': {
      const minutes = Math.floor(num(p.minutes ?? p.extend_minutes ?? p.extend ?? 60, 60))
      if (!(minutes >= 1 && minutes <= 10080)) {
        throw new BridgeError('INVALID_PARAMS', 'campaign_extend 的 minutes 必须在 1..10080 之间', 400)
      }
      out.minutes = minutes
      return out
    }
    default:
      throw new BridgeError('ACTION_NOT_ALLOWED', `不允许的控制动作：${text(action, 80)}`, 403)
  }
}

/** Validate a control action against the allowlist and build its dashboard payload. */
export function buildControlRequest(targetPath, action, rawParams) {
  const def = CONTROL_ACTIONS[action]
  if (!def) throw new BridgeError('ACTION_NOT_ALLOWED', `不允许的控制动作：${text(action, 80)}`, 403)
  const path = text(targetPath, 500)
  if (!path) throw new BridgeError('TARGET_REQUIRED', '缺少目标项目路径', 400)
  const params = validateParams(action, rawParams)
  return { endpoint: def.path, body: { target: path, ...params } }
}

function formatActionSummary(action, targetName, params) {
  switch (action) {
    case 'intent_budget':
      return `为 ${targetName} 的意图 ${params.intent_id} 追加预算 ${params.extend}${params.resume ? '（并恢复）' : ''}`
    case 'intent_pause':
      return `暂停 ${targetName} 的意图 ${params.intent_id}`
    case 'worker_add':
      return `为 ${targetName} 增加 ${params.n} 个 Worker`
    case 'planner_remind':
      return `提醒 ${targetName} 的 Planner`
    case 'mission_update':
      return `更新 ${targetName} 的任务合同`
    case 'campaign_start':
      return `为 ${targetName} 启用 ${params.max_minutes} 分钟时间盒${params.force ? '（强制重开）' : ''}`
    case 'campaign_resume':
      return `恢复 ${targetName} 的 campaign${params.extend_minutes ? `并续期 ${params.extend_minutes} 分钟` : ''}`
    case 'campaign_stop':
      return `停止 ${targetName} 的 campaign（将拦截全部目标请求）`
    case 'campaign_extend':
      return `为 ${targetName} 的 campaign 时间盒续期 ${params.minutes} 分钟`
    default:
      return `${action} @ ${targetName}`
  }
}

export class ArmamentService {
  constructor(options = {}) {
    const explicitDashboardUrl = String(options.dashboardUrl || process.env.ARMAMENT_DASHBOARD_URL || '').trim()
    this.baseUrl = normalizeBaseUrl(explicitDashboardUrl || 'http://127.0.0.1:8799')
    this.timeoutMs = num(options.requestTimeoutMs, DEFAULT_TIMEOUT_MS)
    this.cacheMs = num(options.cacheMs, DEFAULT_CACHE_MS)
    this.allowControl = options.allowControl !== false
    const dataDirRaw = String(options.dataDir || defaultArmamentDataDir()).trim()
    this.dataDir = resolve(dataDirRaw)
    this.auditFile = options.auditFile || join(this.dataDir, 'audit.jsonl')
    this.bindingsFile = options.bindingsFile || join(this.dataDir, 'session-bindings.json')
    this.workersFile = options.workersFile || join(this.dataDir, 'dsh-workers.json')
    // 默认使用包内 framework（body.py 与本文件同级）；仍允许显式覆盖，兼容独立开发目录。
    this.frameworkDir = String(options.frameworkDir || process.env.ARMAMENT_FRAMEWORK_DIR || PACKAGE_ROOT).trim()
    this.pythonPath = String(options.pythonPath || process.env.ARMAMENT_PYTHON || '').trim()
    // 单测可用 Node 充当假 Python；生产默认校验真实 Python 3.8+。
    this.verifyPythonVersion = options.verifyPythonVersion !== false
    const workspaceRaw = String(options.workspace || options.workspaceDir || process.env.ARMAMENT_WORKSPACE || join(this.dataDir, 'workspace')).trim()
    this.workspaceDir = resolve(workspaceRaw)
    this.projectTimeoutMs = num(options.projectTimeoutMs, 45000)
    // 由插件 entry 默认开启；直接 new ArmamentService 的单测默认关闭，避免意外拉起进程。
    this.autoStartDashboard = options.autoStartDashboard === true
    this.dashboardHost = options.dashboardHost || new DashboardHost({
      baseUrl: this.baseUrl,
      autoStart: this.autoStartDashboard,
      frameworkDir: this.frameworkDir,
      dataDir: this.dataDir,
      pythonPath: this.pythonPath,
      workspace: this.workspaceDir,
      port: options.dashboardPort,
      startTimeoutMs: num(options.dashboardStartTimeoutMs, 15000),
      logger: options.logger,
    })
    this.autoDispatch = null
    this.logger = options.logger
    this._preparedRoleTargets = new Set()
    this._verifierSessions = new Map()
    this._toolingCache = null
    this._portableCache = null
    this._targetsCache = { at: 0, value: undefined }
    this._snapshotCache = new Map()
    this._actionRefs = new Map()
    this._channels = {}
    this._dshWorkers = new Map()
    this._dshWorkerHandles = new Map()
    this._dshWorkersSave = Promise.resolve()
    this._dshHeartbeatTimer = null
    this._dshHeartbeatBusy = false
    this._dshWatchdogTimer = null
    this._dshCloseQueue = new Map()
    this._dshCloseFlushPromise = null
    this._dshCloseRetryTimer = null
    this._dshCloseTimerDueAt = 0
    this.attachTimeoutMs = Math.max(5000, num(options.attachTimeoutMs, DSH_ATTACH_TIMEOUT_MS))
    // 先完成全部内存状态初始化，再读盘/启动恢复任务，避免异步恢复访问未初始化字段。
    this._sessionBindings = new Map()
    this._bindingsLoaded = false
    this._inflightTargets = undefined
    this._inflightSnapshots = new Map()
    this._loadDshWorkers()
    // P0-2：启动时把上次崩溃/重启遗留的未收口派单（含未绑定 childId 的占位 run）
    // 立即转 quarantined，并启动带退避的关闭重试队列，避免永久卡 running。
    void this._reconcileStaleDshRuns()
  }

  async _loadBindings() {
    if (this._bindingsLoaded) return
    this._bindingsLoaded = true
    try {
      const raw = JSON.parse(await readFile(this.bindingsFile, 'utf8'))
      const map = obj(raw.bindings ?? raw)
      for (const [key, value] of Object.entries(map)) {
        const sessionId = text(key, 200).trim()
        const target = text(value, 160).trim()
        if (sessionId && target) this._sessionBindings.set(sessionId, target)
      }
    } catch (error) {
      if (error?.code !== 'ENOENT') this.logger?.warn?.(`dsh-armament: 读取会话绑定失败：${error?.message ?? error}`)
    }
  }

  async _saveBindings() {
    try {
      await mkdir(dirname(this.bindingsFile), { recursive: true })
      const payload = { version: 1, bindings: Object.fromEntries(this._sessionBindings) }
      await writeFile(this.bindingsFile, JSON.stringify(payload, null, 2), 'utf8')
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 保存会话绑定失败：${error?.message ?? error}`)
    }
  }

  /** Get the Armament target bound to one DSH session/conversation. */
  async getSessionBinding(sessionId) {
    const sid = text(sessionId, 200).trim()
    if (!sid) return ''
    await this._loadBindings()
    return this._sessionBindings.get(sid) || ''
  }

  /**
   * Return the project bound to one conversation. A new conversation starts
   * UNBOUND: it is never silently attached to the global/old project. The
   * Router creates a fresh project with armament_project_create, or the user
   * picks an existing project in the UI.
   */
  async sessionInfo(sessionId) {
    const sid = text(sessionId, 200).trim()
    if (!sid) throw new BridgeError('NO_SESSION', '缺少会话 id', 400)
    await this._loadBindings()
    const bound = this._sessionBindings.get(sid) || ''
    if (!bound) {
      return { session_id: sid, target: '', target_info: null, bound: false, unbound: true, auto_bound: false }
    }
    const list = await this.targets()
    const target = list.targets.find(t => t.name === bound || t.base_name === bound)
    if (!target) {
      return {
        session_id: sid, target: '', target_info: null, bound: false, unbound: true, auto_bound: false,
        stale_binding: bound,
      }
    }
    return { session_id: sid, target: target.name, target_info: pickTarget(target), bound: true, unbound: false, auto_bound: false }
  }

  /** Switch one conversation's project without affecting other conversations. */
  async bindSession(sessionId, rawTarget) {
    const sid = text(sessionId, 200).trim()
    if (!sid) throw new BridgeError('NO_SESSION', '缺少会话 id', 400)
    const target = await this.resolveTarget(rawTarget)
    await this._loadBindings()
    this._sessionBindings.set(sid, target.name)
    await this._saveBindings()
    return { session_id: sid, target: target.name, target_info: pickTarget(target) }
  }

  async _stopProjectCapture(targetPath) {
    const path = text(targetPath, 1000).trim()
    if (!path) return false
    try {
      const { bodyPath, python } = await this._resolveTooling('')
      const capturePath = join(dirname(bodyPath), 'capture.py')
      await access(capturePath)
      await this._runTool(python, [capturePath, '--target', path, 'stop'], 20000, {
        cwd: dirname(bodyPath),
        code: 'CAPTURE_STOP_FAILED',
        label: '停止项目 mproxy 录制器失败',
      })
      return true
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 删除项目前停止 mproxy 未完成（继续尝试删除）：${error?.message || error}`)
      return false
    }
  }

  /**
   * 软删除目标项目：始终按目标名在最新目标列表中解析真实路径，再交给 dashboard
   * `/api/project/trash` 移入回收站；同时清理指向它的会话绑定、自动派单与本插件缓存。
   * 不接受浏览器直接传任意 path，且存在运行中的 DSH Worker 时拒绝删除。
   */
  async deleteTarget(rawTarget) {
    if (!this.allowControl) {
      throw new BridgeError('CONTROL_DISABLED', '当前插件配置 allowControl=false，项目删除已禁用', 403)
    }
    const wanted = text(rawTarget, 200).trim()
    if (!wanted) throw new BridgeError('INVALID_PARAMS', '缺少 target', 400)
    const list = await this.targets({ fresh: true })
    const target = list.targets.find(t => t.name === wanted || t.base_name === wanted)
    if (!target) {
      throw new BridgeError('TARGET_UNKNOWN', `未知的 Armament 目标：${wanted}`, 404)
    }
    const targetPathKey = comparablePath(target.path)
    const busy = [...this._dshWorkers.values()].filter((run) => {
      if (!run || run.status !== 'running') return false
      if (run.target === target.name || run.target === target.base_name) return true
      return Boolean(targetPathKey) && comparablePath(run.targetPath) === targetPathKey
    })
    if (busy.length) {
      throw new BridgeError('TARGET_BUSY', `项目「${target.name}」仍有 ${busy.length} 个 DSH Worker 在执行，请等待完成或停止后再删除。`, 409)
    }

    // Windows 下目标项目里的 mproxy 录制器会持续持有 inventory/proxy-logs/mitm.log；
    // 软删除移动目录前必须先停止它，避免 WinError 32 导致 dashboard 移动失败。
    await this._stopProjectCapture(target.path)

    let result
    try {
      result = obj(await this._requestJson('/api/project/trash', {
        method: 'POST',
        body: { path: target.path },
      }))
    } catch (error) {
      await this._audit({ kind: 'project_delete', ok: false, target: target.name, error: text(error?.message ?? error, 300) })
      throw error
    }
    if (result.ok === false) {
      throw new BridgeError('DASHBOARD_ERROR', `删除项目失败：${text(result.error || result.message || 'dashboard 未确认', 300)}`, 502)
    }

    this._targetsCache = { at: 0, value: undefined }
    this._snapshotCache.delete(target.path)
    await this._loadBindings()
    const affectedSessions = []
    for (const [sid, bound] of [...this._sessionBindings.entries()]) {
      if (bound === target.name || bound === target.base_name) {
        this._sessionBindings.delete(sid)
        affectedSessions.push(sid)
      }
    }
    if (affectedSessions.length) await this._saveBindings()
    for (const sid of affectedSessions) {
      if (!this.autoDispatch?.disable) continue
      try {
        await this.autoDispatch.disable(sid)
      } catch {}
    }

    const trashedName = text(result.name, 160) || target.name
    await this._audit({
      kind: 'project_delete',
      ok: true,
      target: target.name,
      trashed_name: trashedName,
      trashed_at: text(result.trashed_at, 60),
      affected_sessions: affectedSessions.length,
    })
    return {
      ok: true,
      target: target.name,
      name: trashedName,
      trashed: true,
      trashed_at: text(result.trashed_at, 60),
      affected_sessions: affectedSessions.length,
    }
  }

  /** 清理历史 run：先删过期终态，再优先淘汰最早结束的 run，避免误删仍在运行的 Worker。 */
  _pruneDshWorkers() {
    const now = Date.now()
    for (const [key, run] of this._dshWorkers) {
      if (run.status !== 'running' && now - run.settledAt > DSH_WORKER_KEEP_MS) {
        this._dshWorkers.delete(key)
        this._dshWorkerHandles.delete(key)
      }
    }
    while (this._dshWorkers.size >= MAX_DSH_WORKER_RUNS) {
      const entries = [...this._dshWorkers.entries()].sort((a, b) => {
        const aRun = a[1].status === 'running' ? 1 : 0
        const bRun = b[1].status === 'running' ? 1 : 0
        return aRun - bRun || num(a[1].settledAt || a[1].startedAt) - num(b[1].settledAt || b[1].startedAt)
      })
      const oldest = entries[0]
      if (!oldest) break
      this._dshWorkers.delete(oldest[0])
      this._dshWorkerHandles.delete(oldest[0])
    }
  }

  /**
   * P0-3：Planner assign 成功后、宿主 startActivation 返回前，立刻登记占位 run 并启动
   * attach watchdog。占位 run 使用 pending:<assignment_id> 作为临时 childId，并持久化到
   * dsh-workers.json，确保插件在 spawn 挂起/崩溃时重启也能收口该派单。
   */
  reserveDshAssignment({ assignmentId, intentId, name, label, target, targetPath, scopeHosts, sessionId } = {}) {
    const aid = text(assignmentId, 120).trim()
    if (!aid) return null
    const id = `pending:${aid}`
    const now = Date.now()
    this._pruneDshWorkers()
    const existing = this._dshWorkers.get(id)
    if (existing && existing.status === 'running') return { id, pending_id: id, ...this._publicDshWorker(existing) }
    const run = {
      childId: id,
      pendingId: id,
      name: text(name || aid, 80),
      label: text(label, 300),
      target: text(target, 160),
      targetPath: text(targetPath, 500),
      scopeHosts: normalizeScopeHosts(scopeHosts),
      intentId: text(intentId, 120),
      attemptId: '',
      assignmentId: aid,
      assignmentState: 'dispatching',
      spawnDeadline: now + this.attachTimeoutMs,
      agent: '',
      conversationId: text(sessionId, 200).trim(),
      status: 'running',
      claimed: false,
      cancelRequested: false,
      startedAt: now,
      settledAt: 0,
      stopReason: '',
      assignmentClosed: false,
    }
    this._dshWorkers.set(id, run)
    this._startDshWatchdogTimer()
    void this._saveDshWorkers()
    return { id, pending_id: id, ...this._publicDshWorker(run) }
  }

  /** P0-3：宿主返回 childId 后，把占位 run 迁移到真实 childId（保留已经发生的 attach 状态）。 */
  bindDshWorkerChild(pendingId, { childId, name, handle } = {}) {
    const pid = text(pendingId, 120).trim()
    const cid = text(childId, 120).trim()
    const run = this._dshWorkers.get(pid)
    if (!run) return { ok: false, error: 'pending_not_found' }
    if (!cid) return { ok: false, error: 'missing_child_id', status: run.status }
    if (run.status !== 'running') {
      return { ok: false, stale: true, status: run.status, stopReason: run.stopReason }
    }
    if (pid !== cid) {
      this._dshWorkers.delete(pid)
      this._dshWorkerHandles.delete(pid)
      run.pendingId = pid
      run.childId = cid
      this._dshWorkers.set(cid, run)
    }
    if (name) run.name = text(name, 80)
    if (handle && typeof handle === 'object') this._dshWorkerHandles.set(cid, handle)
    void this._saveDshWorkers()
    return { ok: true, worker: this._publicDshWorker(run) }
  }

  /** Track one DSH Worker subagent spawned by armament_worker_run while it is alive. */
  registerDshWorker({ childId, pendingId, name, label, target, targetPath, scopeHosts, intentId, agent, sessionId, handle, assignmentId, assignmentState, spawnDeadline } = {}) {
    const id = text(childId, 120).trim()
    if (!id) return null
    const now = Date.now()
    this._pruneDshWorkers()
    const run = {
      childId: id,
      pendingId: text(pendingId, 140),
      name: text(name, 80),
      label: text(label, 300),
      target: text(target, 160),
      targetPath: text(targetPath, 500),
      scopeHosts: normalizeScopeHosts(scopeHosts),
      intentId: text(intentId, 120),
      attemptId: '',
      assignmentId: text(assignmentId, 120),
      assignmentState: text(assignmentState || (assignmentId ? 'dispatching' : ''), 30),
      spawnDeadline: num(spawnDeadline, assignmentId ? now + this.attachTimeoutMs : 0),
      agent: text(agent, 130),
      conversationId: text(sessionId, 200).trim(),
      status: 'running',
      claimed: false,
      cancelRequested: false,
      startedAt: now,
      settledAt: 0,
      stopReason: '',
      assignmentClosed: false,
    }
    this._dshWorkers.set(id, run)
    if (handle && typeof handle === 'object') this._dshWorkerHandles.set(id, handle)
    if (run.assignmentId) this._startDshWatchdogTimer()
    void this._saveDshWorkers()
    return this._publicDshWorker(run)
  }

  settleDshWorker(childId, { status = 'done', stopReason = '', release = true, closeMode = '' } = {}) {
    const id = text(childId, 120).trim()
    const run = this._dshWorkers.get(id)
    if (!run) return
    if (run.status !== 'running') return
    const nextStatus = DSH_WORKER_STATUSES.has(status) && status !== 'running' ? status : 'done'
    run.status = nextStatus
    run.stopReason = text(stopReason, 80)
    run.settledAt = Date.now()
    run.fencingToken = ''
    this._dshWorkerHandles.delete(id)
    void this._saveDshWorkers()
    // A1：Worker 结束/异常死亡后若意图仍停在 running，自动放回 open，避免 owner 锁死。
    if (release !== false && run.intentId) {
      const whyMap = {
        failed: `DSH Worker 异常结束（${run.stopReason || 'error'}），未 finish 的意图不再自动回到待领取池`,
        cancelled: `DSH Worker 已取消（${run.stopReason || 'cancelled'}），释放派单占用`,
        lost: `DSH Worker 状态丢失（${run.stopReason || 'lost'}），未 finish 的意图需确认后重派`,
        done: `DSH Worker 已结束但未 finish（${run.stopReason || 'done'}），未 finish 的意图需确认`,
      }
      // Planner 单写者派单：已 attach 的异常/失联进 quarantined（显式 requeue 才回 open）；
      // 尚未 attach 的失败（如 spawn/preflight 失败）确认没有发包，可安全回 open。
      // P1-2：调用方可显式传 closeMode（不明 spawn 结果强制 quarantined）。
      const mode = closeMode || (run.assignmentId ? ((run.claimed || run.attachAmbiguous) ? 'quarantined' : 'open') : '')
      void this._releaseDshRunIntent(run, whyMap[run.status] || whyMap.done, mode)
    }
  }

  /** Cancel a live DSH Worker through host dispose()/interrupt(); never claims success without confirmation. */
  async cancelDshWorker({ childId, intentId, sessionId, reason = '' } = {}) {
    const cid = text(childId, 120).trim()
    const iid = text(intentId, 120).trim()
    const sid = text(sessionId, 200).trim()
    const matchIntent = (run) => iid && run.intentId && (
      run.intentId === iid || run.intentId.startsWith(iid) || iid.startsWith(run.intentId)
    )
    let run = cid ? this._dshWorkers.get(cid) : null
    if (!run && iid) {
      const matches = [...this._dshWorkers.values()].filter(r => r.status === 'running' && matchIntent(r))
      run = matches.find(r => !sid || !r.conversationId || r.conversationId === sid) || matches[0] || null
    }
    if (!run && (cid || iid)) {
      run = [...this._dshWorkers.values()].find(r => (cid && r.childId === cid) || matchIntent(r)) || null
    }
    if (!run) throw new BridgeError('WORKER_NOT_FOUND', '未找到匹配的 DSH Worker 运行记录', 404)
    if (run.status !== 'running') {
      return {
        ok: true, confirmed: false, skipped: 'not_running', status: run.status,
        child_id: run.childId, name: run.name, intent_id: run.intentId,
        message: `Worker ${run.name || run.childId} 当前状态为 ${run.status}，无需取消。`,
      }
    }
    if (sid && run.conversationId && sid !== run.conversationId) {
      throw new BridgeError('WORKER_SESSION_MISMATCH', '该 Worker 不属于当前会话，拒绝跨会话取消', 409)
    }
    const handle = this._dshWorkerHandles.get(run.childId) || null
    run.cancelRequested = true
    let confirmed = false
    let mode = 'none'
    let lastError = ''
    const attempts = []
    if (handle && typeof handle.dispose === 'function') attempts.push(['dispose', handle.dispose])
    if (handle && typeof handle.interrupt === 'function') attempts.push(['interrupt', handle.interrupt])
    for (const [name, fn] of attempts) {
      try {
        await Promise.resolve(fn.call(handle))
        confirmed = true
        mode = name
        break
      } catch (error) {
        lastError = text(error?.message ?? error, 300)
      }
    }
    if (confirmed) {
      this.settleDshWorker(run.childId, {
        status: 'cancelled',
        stopReason: `cancelled:${text(reason || 'router', 80)}`,
        release: true,
      })
    } else {
      if (!lastError) lastError = '宿主未提供 dispose/interrupt 句柄，仅记录取消请求'
      run.stopReason = text(`cancel_requested:${reason || ''}`, 120)
      void this._saveDshWorkers()
    }
    await this._audit({
      kind: 'dsh_worker_cancel',
      ok: confirmed,
      child_id: run.childId,
      intent_id: run.intentId,
      mode,
      error: confirmed ? '' : lastError,
    })
    return {
      ok: confirmed,
      confirmed,
      child_id: run.childId,
      name: run.name,
      intent_id: run.intentId,
      status: run.status,
      mode,
      message: confirmed
        ? `已取消 Worker ${run.name || run.childId}（${mode}），状态 ${run.status}。`
        : `取消请求未获宿主确认：${lastError}`,
    }
  }

  _loadDshWorkers() {
    try {
      if (!existsSync(this.workersFile)) return
      const raw = JSON.parse(readFileSync(this.workersFile, 'utf8'))
      const items = Array.isArray(raw?.workers) ? raw.workers : []
      for (const item of items.slice(-MAX_DSH_WORKER_RUNS)) {
        const pendingRaw = text(item?.pendingId, 140).trim()
        const childRaw = text(item?.childId, 120).trim()
        const childId = childRaw || pendingRaw || (item?.assignmentId ? `pending:${text(item.assignmentId, 120).trim()}` : '')
        if (!childId) continue
        const statusRaw = text(item.status, 20).trim()
        const stale = statusRaw === 'running' || !DSH_WORKER_STATUSES.has(statusRaw)
        this._dshWorkers.set(childId, {
          childId,
          pendingId: pendingRaw || (childId.startsWith('pending:') ? childId : ''),
          name: text(item.name || childId, 80),
          label: text(item.label, 300),
          target: text(item.target, 160),
          targetPath: text(item.targetPath, 500),
          scopeHosts: normalizeScopeHosts(item.scopeHosts),
          intentId: text(item.intentId, 120),
          attemptId: text(item.attemptId, 160),
          assignmentId: text(item.assignmentId, 120),
          assignmentState: text(item.assignmentState, 30),
          spawnDeadline: num(item.spawnDeadline, 0),
          agent: text(item.agent, 130),
          conversationId: text(item.conversationId, 200).trim(),
          status: stale ? 'lost' : statusRaw,
          claimed: item.claimed === true,
          cancelRequested: item.cancelRequested === true,
          startedAt: num(item.startedAt, Date.now()),
          settledAt: stale ? Date.now() : num(item.settledAt, 0),
          stopReason: stale ? 'plugin_restart' : text(item.stopReason, 80),
          assignmentClosed: item.assignmentClosed === true,
        })
      }
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 读取 DSH Worker 记录失败：${text(error?.message ?? error, 300)}`)
    }
  }

  /** P0-2：启动时收口上次进程遗留的未关闭派单（running 已标 lost，或终态但关闭未确认）。 */
  _reconcileStaleDshRuns() {
    if (!this.allowControl) return Promise.resolve()
    const pending = []
    for (const run of this._dshWorkers.values()) {
      const aid = text(run?.assignmentId ?? '', 120).trim()
      if (!aid || run.assignmentClosed === true) continue
      const astate = text(run?.assignmentState ?? '', 30).trim().toLowerCase()
      // 即使本地已记录 open/requeue/quarantined，只要服务端关闭未确认就补发一次；
      // 关闭接口本身对同名 assignment 幂等，不会重复改变状态。
      const closeMode = (astate === 'open' || astate === 'requeue') ? 'open' : 'quarantined'
      const why = run.stopReason === 'plugin_restart'
        ? '插件重启/宿主关闭：上次运行中的 DSH Worker 已丢失，派单转入隔离待确认'
        : '上次关闭派单未获服务端确认，启动后补发隔离收口'
      pending.push(this._enqueueDshClose(run, closeMode, why))
    }
    return pending.length ? Promise.allSettled(pending) : Promise.resolve()
  }

  _saveDshWorkers() {
    // 串行化写盘，避免 register/settle/cancel 几乎同时触发时旧快照覆盖新快照。
    // fencingToken 仅保存在内存中供 armament_exec 注入，绝不写入 dsh-workers.json。
    const payload = JSON.stringify({
      version: 1,
      workers: [...this._dshWorkers.values()].slice(-MAX_DSH_WORKER_RUNS).map((run) => {
        const { fencingToken, ...safe } = run || {}
        return safe
      }),
    }, null, 2)
    const next = this._dshWorkersSave.catch(() => {}).then(async () => {
      try {
        await mkdir(dirname(this.workersFile), { recursive: true })
        await writeFile(this.workersFile, payload, 'utf8')
      } catch (error) {
        this.logger?.warn?.(`dsh-armament: 保存 DSH Worker 记录失败：${text(error?.message ?? error, 300)}`)
      }
    })
    this._dshWorkersSave = next
    return next
  }

  /** 把 Planner 派单关闭/隔离请求放入带退避的重试队列；返回首次投递的 Promise（不抛错）。 */
  _enqueueDshClose(run, mode = 'quarantined', reason = '') {
    const assignmentId = text(run?.assignmentId ?? '', 120).trim()
    const iid = text(run?.intentId ?? '', 120).trim()
    const target = text(run?.target ?? '', 160).trim()
    const targetPath = text(run?.targetPath ?? '', 500).trim()
    if (!assignmentId || !iid || (!target && !targetPath)) return Promise.resolve({ ok: false, skipped: 'missing_assignment_fields' })
    const modeS = ['open', 'quarantined', 'requeue'].includes(String(mode || '').toLowerCase())
      ? String(mode).toLowerCase()
      : (run?.claimed ? 'quarantined' : 'open')
    let task = this._dshCloseQueue.get(assignmentId)
    if (!task) {
      task = {
        assignmentId,
        intentId: iid,
        target,
        targetPath,
        sessionId: text(run?.conversationId ?? '', 200).trim(),
        mode: modeS,
        reason: text(reason, 500),
        attempts: 0,
        nextAt: 0,
        generation: 1,
        createdAt: Date.now(),
      }
      this._dshCloseQueue.set(assignmentId, task)
    } else {
      // 同一派单的关闭指令被更新（如 open → quarantined）：递增 generation，
      // 让仍在途的旧请求结果作废，避免旧请求 4xx 把新任务从队列里删掉。
      task.mode = modeS
      task.reason = text(reason, 500)
      task.nextAt = 0
      task.attempts = 0
      task.generation = num(task.generation, 0) + 1
    }
    if (!this.allowControl) {
      return Promise.resolve({ ok: false, skipped: 'control_disabled' })
    }
    return this._flushDshPendingCloses()
  }

  _nextDshCloseDelay(fallbackMs = 2000) {
    const now = Date.now()
    let earliest = Infinity
    for (const task of this._dshCloseQueue.values()) {
      const at = num(task.nextAt, 0)
      if (at <= 0) return 200
      earliest = Math.min(earliest, at)
    }
    return Number.isFinite(earliest) ? Math.max(200, earliest - now) : fallbackMs
  }

  _scheduleDshCloseFlush(delayMs = 2000) {
    if (!this._dshCloseQueue.size) return
    const delay = Math.max(200, num(delayMs, 2000))
    const dueAt = Date.now() + delay
    if (this._dshCloseRetryTimer) {
      if (dueAt >= num(this._dshCloseTimerDueAt, 0)) return
      clearTimeout(this._dshCloseRetryTimer)
      this._dshCloseRetryTimer = null
    }
    this._dshCloseTimerDueAt = dueAt
    this._dshCloseRetryTimer = setTimeout(() => {
      this._dshCloseRetryTimer = null
      this._dshCloseTimerDueAt = 0
      if (this._dshCloseQueue.size) void this._flushDshPendingCloses()
    }, delay)
    if (typeof this._dshCloseRetryTimer.unref === 'function') this._dshCloseRetryTimer.unref()
  }

  _flushDshPendingCloses() {
    if (this._dshCloseFlushPromise) {
      return this._dshCloseFlushPromise.then(() => this._flushDshPendingCloses())
    }
    this._dshCloseFlushPromise = (async () => {
      const now = Date.now()
      for (const task of [...this._dshCloseQueue.values()]) {
        if (task.nextAt && task.nextAt > now) continue
        const gen = num(task.generation, 0)
        const req = {
          assignmentId: task.assignmentId,
          intentId: task.intentId,
          target: task.target,
          targetPath: task.targetPath,
          mode: task.mode,
          reason: text(task.reason, 500),
        }
        const isCurrent = () => this._dshCloseQueue.get(req.assignmentId) === task && num(task.generation, 0) === gen
        try {
          let targetPath = req.targetPath
          if (!targetPath) {
            const resolved = await this.resolveTarget(req.target, { sessionId: task.sessionId })
            targetPath = resolved.path
            if (isCurrent()) task.targetPath = targetPath
          }
          await this._dshWrite(targetPath, '/api/dsh/assignment', {
            target: targetPath,
            intent_id: req.intentId,
            assignment_id: req.assignmentId,
            mode: req.mode,
            reason: text(req.reason, 500),
            actor: 'dsh-armament',
          }, { target: req.target || '', action: 'dsh_assignment_close', intent_id: req.intentId,
               assignment_id: req.assignmentId, mode: req.mode })
          if (!isCurrent()) {
            // 请求期间任务已被新指令覆盖：保留新任务，稍后立即补发。
            task.nextAt = 0
            continue
          }
          this._dshCloseQueue.delete(req.assignmentId)
          const run = [...this._dshWorkers.values()].find(r => r.assignmentId === req.assignmentId)
          if (run) {
            run.assignmentState = req.mode
            run.assignmentClosed = true
            void this._saveDshWorkers()
          }
        } catch (error) {
          if (!isCurrent()) {
            task.nextAt = 0
            continue
          }
          const status = num(error?.status, 0)
          // P0-4：404（dashboard 尚未就绪/目标暂不可见）、408/425/429 属于可重试的 4xx；
          // 只有明确的语义拒绝（如 400 不匹配/已是终态、403、410 等）才停止重试。
          const retryable4xx = status === 404 || status === 408 || status === 425 || status === 429
          if (status >= 400 && status < 500 && !retryable4xx) {
            // 4xx 表示服务端已确认语义拒绝（如派单已被处理/不匹配），重试不会成功；停止并留审计。
            this._dshCloseQueue.delete(req.assignmentId)
            const droppedRun = [...this._dshWorkers.values()].find(r => r.assignmentId === req.assignmentId)
            if (droppedRun) {
              droppedRun.assignmentState = req.mode
              droppedRun.assignmentClosed = true
              void this._saveDshWorkers()
            }
            this.logger?.warn?.(`dsh-armament: 关闭派单 ${req.assignmentId} 被服务端拒绝（HTTP ${status}），停止重试：${text(error?.message ?? error, 300)}`)
            try {
              await this._audit({
                kind: 'dsh_assignment_close_failed', ok: false,
                target: req.target || '', intent_id: req.intentId,
                assignment_id: req.assignmentId, mode: req.mode,
                http_status: status, error: text(error?.message ?? error, 300),
              })
            } catch { /* ignore audit failure */ }
            continue
          }
          task.attempts += 1
          const delay = Math.min(60000, 2000 * Math.pow(2, Math.min(5, task.attempts - 1)))
          task.nextAt = Date.now() + delay
          task.lastError = text(error?.message ?? error, 300)
          this.logger?.warn?.(`dsh-armament: 关闭派单 ${req.assignmentId} 失败（第 ${task.attempts} 次），${Math.round(delay / 1000)}s 后重试：${task.lastError}`)
        }
      }
      if (this._dshCloseQueue.size) this._scheduleDshCloseFlush(this._nextDshCloseDelay())
      return { ok: true, pending: this._dshCloseQueue.size }
    })().finally(() => { this._dshCloseFlushPromise = null })
    return this._dshCloseFlushPromise
  }

  async _releaseDshRunIntent(run, reason = '', mode = '') {
    const iid = text(run?.intentId ?? '', 120).trim()
    if (!iid) return
    let targetPath = text(run?.targetPath ?? '', 500).trim()
    if (!targetPath && !text(run?.target ?? '', 160).trim()) return
    const assignmentId = text(run?.assignmentId ?? '', 120).trim()
    if (assignmentId) {
      const closeMode = mode || (run.claimed ? 'quarantined' : 'open')
      return this._enqueueDshClose(run, closeMode, reason)
    }
    try {
      if (!targetPath) {
        const resolved = await this.resolveTarget(run.target, { sessionId: run.conversationId })
        targetPath = resolved.path
      }
      await this._dshWrite(targetPath, '/api/dsh/release', {
        target: targetPath,
        intent_id: iid,
        agent: text(run?.agent ?? '', 130).trim(),
        reason: text(reason, 500),
      }, { target: run?.target || '', action: 'dsh_release', intent_id: iid, agent: text(run?.agent ?? '', 130).trim() })
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 自动释放意图 ${iid} 失败：${text(error?.message ?? error, 300)}`)
    }
  }

  /** Worker 启动自检上报（pwsh + 临时文件由 Worker 自身执行；失败则结算槽位并通知 Router）。 */
  async dshPreflight({ target, agent, ok = true, detail = '', intentId = '', sessionId } = {}) {
    const worker = this.cleanDshAgent(agent)
    const run = this._findDshWorkerRun({ sessionId, agent: worker })
    const claimedIid = text(intentId ?? '', 120).trim()
    const runIid = text(run?.intentId ?? '', 120).trim()
    // 审计加固：run.intentId 是本地派单归属的唯一权威，Worker 传入的 intent_id
    // 只可用于空值回填，不能覆盖另一个意图（否则 preflight 失败会关错单、真单卡死）。
    const intentMismatch = Boolean(run && runIid && claimedIid && claimedIid !== runIid)
    const iid = run ? (runIid || claimedIid) : claimedIid
    const why = text(detail ?? '', 500)
    await this._audit({
      kind: 'worker_preflight', ok: Boolean(ok), actor: 'armament-worker',
      target: run?.target || text(target ?? '', 160),
      agent: worker, intent_id: iid,
      status: ok ? 'verified_full' : 'failed_preflight', detail: why,
      ...(intentMismatch ? { intent_mismatch: true, claimed_intent_id: claimedIid } : {}),
    })
    if (!ok) {
      if (run) {
        if (!run.agent) run.agent = worker
        if (!run.intentId && claimedIid) run.intentId = claimedIid
        const publicIntentId = run.intentId || iid
        this.settleDshWorker(run.childId, { status: 'failed', stopReason: 'failed_preflight' })
        if (run.conversationId && typeof this.autoDispatch?.notifyWorkerFinished === 'function') {
          try {
            await this.autoDispatch.notifyWorkerFinished({
              sessionId: run.conversationId,
              target: run.target,
              worker: {
                name: run.name || run.childId,
                child_id: run.childId,
                intent_id: publicIntentId,
                state: 'failed_preflight',
                verdict: '',
                reason: why || 'Worker 启动自检失败（pwsh/临时文件不可用）',
                summary: '',
                evidence_count: 0,
              },
            })
          } catch (error) {
            this.logger?.warn?.(`dsh-armament: 上报 failed_preflight 失败：${text(error?.message ?? error, 300)}`)
          }
        }
      }
      return { ok: false, status: 'failed_preflight', intent_id: run ? (run.intentId || iid) : iid, detail: why,
               ...(intentMismatch ? { intent_mismatch: true } : {}) }
    }
    return { ok: true, status: 'verified_full', intent_id: iid,
             ...(intentMismatch ? { intent_mismatch: true } : {}) }
  }

  _findDshWorkerRun({ sessionId, agent, assignmentId } = {}) {
    const sid = text(sessionId, 120).trim()
    const key = text(agent, 120).trim()
    const aid = text(assignmentId, 120).trim()
    const runs = Array.from(this._dshWorkers.values())
    if (aid) {
      const hit = runs.find(r => String(r?.assignmentId || '') === aid)
      if (hit) return hit
    }
    if (sid) {
      if (this._dshWorkers.has(sid)) {
        const direct = this._dshWorkers.get(sid)
        if (direct && (String(direct.sessionId || '') === sid || String(direct.childId || '') === sid)) return direct
      }
      const bySid = runs.find(r => String(r?.sessionId || '') === sid || String(r?.childId || '') === sid)
      if (bySid) return bySid
    }
    if (key) {
      const byAgent = runs.find(r => {
        const fullChild = r?.childId ? String(r.childId) : ''
        return (r?.agent && String(r.agent) === key)
          || (r?.name && String(r.name) === key)
          || (fullChild && (key === fullChild || key === `dsh:${fullChild}`))
      })
      if (byAgent) return byAgent
    }
    return null
  }

  /**
   * WP-1：给 tools/pre-execute 出站闸门提供当前 Worker 作用域与 mproxy 端口。
   * 只读取 ~/.apf/active-proxy.json 这一份代理元数据，不读取任何目标文件内容。
   */
  _outboundProxyInfo(targetPath) {
    if (!targetPath) return { activeProxyPort: 0, activeProxyTarget: '', activeProxyForTarget: false }
    try {
      const abs = resolve(String(targetPath))
      const norm = process.platform === 'win32' ? abs.toLowerCase() : abs
      const key = createHash('sha1').update(norm).digest('hex').slice(0, 16)
      const regPath = join(homedir(), '.apf', 'active-proxies', `${key}.json`)
      let active = null
      try {
        active = JSON.parse(readFileSync(regPath, 'utf8'))
      } catch {}
      if (!active || !active.target) {
        // 回退：目标自己的 recorder.json（多项目并行即使注册表未写也能识别）
        try {
          const rec = JSON.parse(readFileSync(join(abs, 'inventory', 'proxy-logs', 'recorder.json'), 'utf8'))
          if (rec && rec.status === 'running' && Number(rec.port) > 0) {
            active = { target: rec.target || abs, port: Math.floor(Number(rec.port)) }
          }
        } catch {}
      }
      if (!active || !active.target) {
        return { activeProxyPort: 0, activeProxyTarget: '', activeProxyForTarget: false }
      }
      const activeTarget = resolve(String(active.target))
      const sameTarget = process.platform === 'win32'
        ? activeTarget.toLowerCase() === abs.toLowerCase()
        : activeTarget === abs
      const port = Math.floor(Number(active.port || 0))
      return {
        activeProxyPort: sameTarget && port > 0 && port < 65536 ? port : 0,
        activeProxyTarget: text(active?.target || '', 500),
        activeProxyForTarget: sameTarget,
      }
    } catch {
      return { activeProxyPort: 0, activeProxyTarget: '', activeProxyForTarget: false }
    }
  }

  /** Return endpoint/scope context for a live DSH Worker tool call; null when not managed. */
  outboundContext({ sessionId, agent } = {}) {
    const run = this._findDshWorkerRun({ sessionId, agent })
    if (!run || run.status !== 'running') return null
    let scopeHosts = normalizeScopeHosts(run.scopeHosts)
    if (!scopeHosts.length) {
      const cached = this._targetsCache?.value
      const target = Array.isArray(cached?.targets)
        ? cached.targets.find(t => t && (t.name === run.target || resolve(String(t.path || '')) === resolve(String(run.targetPath || ''))))
        : null
      if (target?.hosts) scopeHosts = normalizeScopeHosts(target.hosts)
    }
    const proxy = this._outboundProxyInfo(run.targetPath)
    return {
      target: run.target,
      targetPath: run.targetPath,
      intentId: run.intentId,
      scopeHosts,
      activeProxyPort: proxy.activeProxyPort,
      activeProxyForTarget: proxy.activeProxyForTarget,
    }
  }

  _publicDshWorker(run) {
    const now = Date.now()
    const end = run.status === 'running' ? now : (run.settledAt || now)
    const statusCn = {
      running: '执行中',
      done: '已完成',
      failed: '异常结束',
      cancelled: '已取消',
      lost: '状态丢失',
    }
    // P2-1：lost 不再统一显示“插件重启”，按真实 stopReason 区分展示，避免排查误导。
    if (run.status === 'lost') {
      const whyRaw = String(run.stopReason || '').trim()
      const why = whyRaw.toLowerCase()
      if (why === 'plugin_restart') statusCn.lost = '状态丢失（插件重启）'
      else if (why === 'spawn_attach_timeout') statusCn.lost = '状态丢失（启动后超时未绑定）'
      else if (why === 'spawn_no_child_id') statusCn.lost = '状态丢失（宿主未返回子代理 ID）'
      else if (why.includes('timeout')) statusCn.lost = '状态丢失（启动超时）'
      else if (whyRaw) statusCn.lost = `状态丢失（${whyRaw}）`
    }
    return {
      id: run.childId,
      name: run.name || run.childId,
      label: run.label,
      target: run.target,
      intent_id: run.intentId,
      assignment_id: run.assignmentId || '',
      assignment_state: run.assignmentState || '',
      status: run.status,
      status_cn: statusCn[run.status] || run.status,
      cancel_requested: Boolean(run.cancelRequested),
      elapsed_seconds: Math.max(0, Math.round((end - run.startedAt) / 1000)),
      started_at: new Date(run.startedAt).toISOString(),
      settled_at: run.settledAt ? new Date(run.settledAt).toISOString() : '',
      stop_reason: run.stopReason,
    }
  }

  listDshWorkers(targetName, sessionId) {
    const wanted = text(targetName, 160)
    const wantedSession = text(sessionId, 200).trim()
    const now = Date.now()
    for (const [key, run] of this._dshWorkers) {
      if (run.status !== 'running' && now - run.settledAt > DSH_WORKER_KEEP_MS) {
        this._dshWorkers.delete(key)
        this._dshWorkerHandles.delete(key)
      }
    }
    return [...this._dshWorkers.values()]
      .filter(run => (!wanted || !run.target || run.target === wanted) && (!wantedSession || run.conversationId === wantedSession))
      .map(run => this._publicDshWorker(run))
      .sort((a, b) => Number(b.status === 'running') - Number(a.status === 'running') || String(b.started_at).localeCompare(String(a.started_at)))
  }

  noteTools(role, names) {
    this._channels[role] = Array.from(new Set([...(this._channels[role] ?? []), ...names]))
  }

  channelSummary() {
    return { ...this._channels }
  }

  async _audit(entry) {
    try {
      await mkdir(dirname(this.auditFile), { recursive: true })
      await appendFile(this.auditFile, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + '\n', 'utf8')
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 写审计日志失败：${error?.message ?? error}`)
    }
  }

  async _requestJson(path, { method = 'GET', body, timeoutMs, bridge = false } = {}) {
    if (this.dashboardHost?.ensureStarted) {
      try {
        this.baseUrl = await this.dashboardHost.ensureStarted()
      } catch (error) {
        if (error instanceof BridgeError) throw error
        if (error instanceof DashboardHostError) throw new BridgeError(error.code, error.message, error.status)
        throw new BridgeError('DASHBOARD_START_FAILED', `本地 Armament 仪表盘启动失败：${error?.message ?? error}`, 502)
      }
    }
    const url = `${this.baseUrl}${path.startsWith('/') ? path : `/${path}`}`
    let authHeaders = {}
    if (this.dashboardHost?.getAuthHeaders) {
      authHeaders = this.dashboardHost.getAuthHeaders({ bridge }) || {}
    } else {
      const envToken = String(process.env.ARMAMENT_DASHBOARD_TOKEN || '').trim()
      if (envToken) authHeaders['X-APF-Dashboard-Token'] = envToken
    }
    let response
    try {
      response = await fetch(url, {
        method,
        headers: {
          accept: 'application/json',
          ...authHeaders,
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        signal: AbortSignal.timeout(timeoutMs ?? this.timeoutMs),
      })
    } catch (error) {
      this.dashboardHost?.invalidate?.()
      const reason = error?.name === 'TimeoutError' ? `请求超时（${timeoutMs ?? this.timeoutMs}ms）` : (error?.message ?? String(error))
      throw new BridgeError('DASHBOARD_UNREACHABLE', `无法连接 Armament 仪表盘 ${this.baseUrl}：${reason}`, 502)
    }
    const raw = await response.text()
    let data
    try {
      data = raw ? JSON.parse(raw) : {}
    } catch {
      throw new BridgeError('DASHBOARD_BAD_RESPONSE', `Armament 仪表盘返回非 JSON（HTTP ${response.status}）`, 502)
    }
    if (!response.ok) {
      const message = text(obj(data).error ?? obj(data).message ?? raw, 300)
      // 保留真实 4xx 状态码（404/408/425/429 等重试判定需要；此前统一压成 400 会丢失语义）。
      const mappedStatus = response.status >= 400 && response.status < 500 ? response.status : 502
      throw new BridgeError('DASHBOARD_ERROR', `Armament 仪表盘返回 HTTP ${response.status}：${message || '无错误说明'}`, mappedStatus)
    }
    return data
  }

  async health() {
    try {
      const data = obj(await this._requestJson('/api/health', { timeoutMs: Math.min(this.timeoutMs, 3000) }))
      return {
        ok: data.ok !== false,
        plugin: 'dsh-armament',
        version: PLUGIN_VERSION,
        dashboard_url: this.baseUrl,
        dashboard: {
          ok: data.ok !== false,
          service: text(data.service ?? '', 80),
          version: text(data.version ?? '', 40),
          readonly: bool(data.readonly),
          manage: bool(data.manage),
          pid: num(data.pid),
          managed: this.dashboardHost?.managed === true,
        },
        allow_control: this.allowControl,
        channels: this.channelSummary(),
      }
    } catch (error) {
      return {
        ok: false,
        plugin: 'dsh-armament',
        version: PLUGIN_VERSION,
        dashboard_url: this.baseUrl,
        dashboard: null,
        dashboard_error: error instanceof BridgeError ? error.message : String(error?.message ?? error),
        allow_control: this.allowControl,
        channels: this.channelSummary(),
      }
    }
  }

  async targets({ fresh = false } = {}) {
    const now = Date.now()
    if (!fresh && this._targetsCache.value && now - this._targetsCache.at < Math.max(this.cacheMs, 2500)) {
      return this._targetsCache.value
    }
    if (!this._inflightTargets) {
      this._inflightTargets = this._requestJson('/api/targets')
        .then(normalizeTargets)
        .finally(() => { this._inflightTargets = undefined })
    }
    const result = await this._inflightTargets
    this._targetsCache = { at: Date.now(), value: result }
    return result
  }

  /** 读取当前目标 mproxy 的 recorder.json；只返回运行中的状态。 */
  _readRecorderState(targetPath) {
    try {
      const file = join(resolve(String(targetPath || '')), 'inventory', 'proxy-logs', 'recorder.json')
      const state = JSON.parse(readFileSync(file, 'utf8'))
      if (state && state.status === 'running' && Number(state.port) > 0) return state
    } catch {}
    return null
  }

  /** mproxy 空闲看门狗活动文件：记录 armament_exec 在途/时间与受管浏览器会话数。 */
  _mproxyActivityPath(targetPath) {
    return join(resolve(String(targetPath || '')), 'inventory', 'proxy-logs', 'activity.json')
  }

  _readMproxyActivity(targetPath) {
    try {
      const raw = JSON.parse(readFileSync(this._mproxyActivityPath(targetPath), 'utf8'))
      if (raw && typeof raw === 'object') {
        return {
          exec_last_at: Number(raw.exec_last_at) > 0 ? Number(raw.exec_last_at) : 0,
          exec_inflight: Math.max(0, Math.floor(Number(raw.exec_inflight) || 0)),
          browser_sessions: Math.max(0, Math.floor(Number(raw.browser_sessions) || 0)),
          updated_at: Number(raw.updated_at) > 0 ? Number(raw.updated_at) : 0,
        }
      }
    } catch {}
    return { exec_last_at: 0, exec_inflight: 0, browser_sessions: 0, updated_at: 0 }
  }

  /** 更新活动标记（供 dashboard 空闲看门狗判断 mproxy 是否仍在使用）。写失败静默，不影响执行。 */
  _touchMproxyActivity(targetPath, { execDelta = 0, browserDelta = 0, markExec = false } = {}) {
    try {
      if (!targetPath) return null
      const file = this._mproxyActivityPath(targetPath)
      const cur = this._readMproxyActivity(targetPath)
      const now = Date.now() / 1000
      cur.exec_inflight = Math.max(0, cur.exec_inflight + Number(execDelta || 0))
      cur.browser_sessions = Math.max(0, cur.browser_sessions + Number(browserDelta || 0))
      if (markExec || Number(execDelta || 0) !== 0) cur.exec_last_at = now
      cur.updated_at = now
      mkdirSync(dirname(file), { recursive: true })
      writeFileSync(file, JSON.stringify(cur, null, 2), 'utf8')
      return cur
    } catch {
      return null
    }
  }

  /** 检查并缓存 portable 运行时（bash + python + mitmdump）。 */
  async _portableRuntime({ force = false } = {}) {
    const key = `${this.frameworkDir}|${this.dataDir}|${this.pythonPath || ''}`
    const now = Date.now()
    if (!force && this._portableCache && this._portableCache.key === key && now - this._portableCache.at < 30000) {
      return this._portableCache.value
    }
    let knownPython = ''
    try {
      const tooling = await this._resolveTooling(this.workspaceDir)
      knownPython = tooling.python || ''
    } catch {}
    const value = await inspectPortableRuntime({
      frameworkDir: this.frameworkDir,
      dataDir: this.dataDir,
      pythonPath: this.pythonPath,
      env: process.env,
      knownPython,
      verifyVersion: this.verifyPythonVersion,
    })
    this._portableCache = { key, at: now, value }
    return value
  }

  /** 返回 portable 执行层健康状态（供排查/自检；不启动任何进程）。 */
  async portableStatus() {
    const runtime = await this._portableRuntime({ force: true })
    return {
      ok: runtime.ok,
      backend: 'portable',
      bash: runtime.bash?.path || '',
      bash_kind: runtime.bash?.kind || '',
      bash_source: runtime.bash?.source || '',
      python: runtime.python || '',
      mitmdump: runtime.mitmdump || '',
      missing: runtime.missing || [],
      roots: runtime.roots || [],
      message: runtime.ok
        ? 'portable 运行时完整：便携 bash、Python、mitmdump 均可用。'
        : `portable 运行时不完整，缺少：${(runtime.missing || []).join('、') || '未知'}；请运行 scripts/install-portable-runtime.ps1 或设置 ARMAMENT_PORTABLE_RUNTIME。`,
    }
  }

  /** 目标目录与旁路代理/采集脚本的精确路径，供 Worker 直接加载，避免自行搜索。 */
  _targetRuntimeInfo(target) {
    const root = text(typeof target === 'object' ? target?.path : target, 1000).trim()
    if (!root) return {}
    const proxyDir = join(root, 'inventory', 'proxy-logs')
    return {
      target_path: root,
      proxy_env_ps1: join(proxyDir, 'proxy-env.ps1'),
      proxy_env_sh: join(proxyDir, 'proxy.env'),
      curlrc: join(proxyDir, 'curlrc'),
      capture_script: join(this.frameworkDir, 'capture.py'),
    }
  }

  /** Locate body.py and a working Python interpreter for project/intent provisioning. */
  async _resolveTooling(workspace) {
    const key = `${this.frameworkDir}|${this.pythonPath}|${workspace || ''}`
    if (this._toolingCache && this._toolingCache.key === key) return this._toolingCache
    const bodyCandidates = []
    if (this.frameworkDir) {
      bodyCandidates.push(this.frameworkDir.toLowerCase().endsWith('body.py') ? this.frameworkDir : join(this.frameworkDir, 'body.py'))
    }
    if (workspace) {
      bodyCandidates.push(resolve(workspace, '..', 'Armament', 'body.py'))
      bodyCandidates.push(resolve(workspace, '..', 'armament', 'body.py'))
      bodyCandidates.push(join(workspace, 'body.py'))
    }
    let bodyPath = ''
    for (const cand of [...new Set(bodyCandidates)]) {
      try {
        await access(cand)
        bodyPath = cand
        break
      } catch {}
    }
    if (!bodyPath) {
      throw new BridgeError('PROJECT_TOOLS_MISSING', '找不到 Armament 框架 body.py；请在插件配置 frameworkDir 或环境变量 ARMAMENT_FRAMEWORK_DIR 指定框架目录', 500)
    }
    let python = ''
    try {
      const resolved = await resolvePython({
        pythonPath: this.pythonPath,
        env: process.env,
        frameworkDir: this.frameworkDir,
        dataDir: this.dataDir,
        verifyVersion: this.verifyPythonVersion,
      })
      python = resolved.python
    } catch (error) {
      throw new BridgeError('PROJECT_TOOLS_MISSING', '找不到可用的 Python 解释器；请安装 Python 3 或在插件配置 pythonPath / 环境变量 ARMAMENT_PYTHON 指定', 500)
    }
    this._toolingCache = { key, bodyPath, python }
    return this._toolingCache
  }

  /** DSH 插件退出时收尾：停掉仍在本机运行的各目标 mproxy（避免残留进程/端口/文件锁）。 */
  async _stopAllTargetCaptures() {
    const paths = []
    const seen = new Set()
    const add = (raw) => {
      const value = text(raw, 1000).trim()
      if (!value) return
      let key = value.toLowerCase()
      try { key = resolve(value).toLowerCase() } catch {}
      if (seen.has(key)) return
      seen.add(key)
      paths.push(value)
    }
    try {
      const list = await this.targets()
      for (const item of (list?.targets || [])) add(item?.path)
    } catch {}
    try {
      for (const ent of readdirSync(this.workspaceDir, { withFileTypes: true })) {
        if (ent && typeof ent.isDirectory === 'function' && ent.isDirectory()) {
          add(join(this.workspaceDir, ent.name))
        }
      }
    } catch {}
    const results = []
    for (const p of paths) {
      try {
        if (!this._readRecorderState(p)) continue
        const ok = await this._stopProjectCapture(p)
        results.push({ target: p, ok: Boolean(ok) })
      } catch {}
    }
    return results
  }

  async dispose() {
    if (this._dshHeartbeatTimer) {
      clearInterval(this._dshHeartbeatTimer)
      this._dshHeartbeatTimer = null
    }
    if (this._dshWatchdogTimer) {
      clearInterval(this._dshWatchdogTimer)
      this._dshWatchdogTimer = null
    }
    if (this._dshCloseRetryTimer) {
      clearTimeout(this._dshCloseRetryTimer)
      this._dshCloseRetryTimer = null
    }
    try {
      await this._stopAllTargetCaptures()
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 退出时停止 mproxy 未完成：${error?.message ?? error}`)
    }
    try {
      await this.dashboardHost?.dispose?.()
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 停止本地仪表盘失败：${error?.message ?? error}`)
    }
  }

  /** Run an external Armament helper without ever echoing its argv (may contain tokens). */
  async _runTool(exe, args, timeoutMs, options = {}) {
    try {
      if (typeof options.stdinText === 'string') {
        const { stdout, stderr } = await new Promise((resolvePromise, rejectPromise) => {
          const child = execFile(exe, args, {
            timeout: timeoutMs || this.projectTimeoutMs,
            windowsHide: true,
            maxBuffer: 8 * 1024 * 1024,
            encoding: 'utf8',
            cwd: options.cwd,
            env: { ...process.env, PYTHONUTF8: '1', PYTHONDONTWRITEBYTECODE: '1', ...(options.env || {}) },
          }, (error, stdoutVal, stderrVal) => {
            if (error) {
              error.stdout = stdoutVal
              error.stderr = stderrVal
              rejectPromise(error)
            } else {
              resolvePromise({ stdout: stdoutVal, stderr: stderrVal })
            }
          })
          try {
            child.stdin?.on('error', () => {})
            child.stdin?.write(options.stdinText)
            child.stdin?.end()
          } catch {}
        })
        return { stdout: String(stdout || ''), stderr: String(stderr || '') }
      }
      const { stdout, stderr } = await execFileAsync(exe, args, {
        timeout: timeoutMs || this.projectTimeoutMs,
        windowsHide: true,
        maxBuffer: 8 * 1024 * 1024,
        encoding: 'utf8',
        cwd: options.cwd,
        env: { ...process.env, PYTHONUTF8: '1', PYTHONDONTWRITEBYTECODE: '1', ...(options.env || {}) },
      })
      return { stdout: String(stdout || ''), stderr: String(stderr || '') }
    } catch (error) {
      const stdout = String(error?.stdout || '')
      const stderr = String(error?.stderr || '')
      const detail = (stderr || stdout || error?.message || String(error)).trim().slice(-1500)
      const err = new BridgeError(options.code || 'TOOL_EXEC_FAILED', options.label ? `${options.label}：${detail}` : detail, 500)
      err.stdout = stdout
      err.stderr = stderr
      throw err
    }
  }

  /** 经 capture.py --stdio-keys ensure 确保本项目 mproxy 运行且持有 lease_key（钥匙只经 stdin 传递，不进 argv/env）。 */
  async _ensureCaptureViaTool(targetPath, { python, captureScript, cwd } = {}) {
    let pyExe = python
    let capScript = captureScript
    if (!pyExe || !capScript) {
      const tooling = await this._resolveTooling(this.workspaceDir)
      pyExe = pyExe || tooling.python
      capScript = capScript || join(this.frameworkDir || tooling.frameworkDir || '', 'capture.py')
    }
    const leaseKey = text(this.dashboardHost?.leaseKey || '', 200).trim()
    const bridgeKey = this._bridgeKeyForMproxy()
    const args = [capScript, '--target', String(targetPath), '--stdio-keys', 'ensure', '--no-system-hooks']
    const stdinKeys = {}
    if (leaseKey) stdinKeys.lease_key = leaseKey
    if (bridgeKey) stdinKeys.bridge_key = bridgeKey
    const opts = {
      cwd: cwd || targetPath,
      code: 'CAPTURE_AUTOSTART_FAILED',
      label: 'mproxy 自动启动失败',
      stdinText: JSON.stringify(stdinKeys) + '\n',
    }
    try {
      const run = await this._runTool(pyExe, args, this.projectTimeoutMs, opts)
      const parsed = parseJsonLoose(run.stdout)
      if (parsed && typeof parsed === 'object') {
        const listenStr = text(parsed.listen || (parsed.state && parsed.state.listen) || '', 100)
        return {
          ...parsed,
          ok: parsed.ok === true,
          listen: listenStr,
          started: parsed.started === true,
          already_running: parsed.already_running === true,
          error: parsed.ok === true ? '' : text(parsed.error || parsed.reason || 'capture.py ensure 未返回 ok:true', 400),
        }
      }
      return { ok: false, error: 'capture.py ensure 未返回 JSON', listen: '', started: false, already_running: false }
    } catch (error) {
      return {
        ok: false,
        error: error instanceof BridgeError ? error.message : String(error?.message ?? error),
        listen: '',
        started: false,
        already_running: false,
      }
    }
  }

  async _rotateAndHello(bodyPath, python, projectPath, role) {
    const timeout = this.projectTimeoutMs
    const rotated = await this._runTool(python, [
      bodyPath, '--target', projectPath, '--role', 'Leader', 'role', 'rotate', '--role', role,
    ], timeout, { cwd: projectPath, code: 'ROLE_SETUP_FAILED', label: `获取 ${role} 角色卡失败` })
    const cardResult = parseJsonLoose(rotated.stdout)
    const mustRun = arr(cardResult?.card?.must_run).map(String).filter(Boolean)
    if (!cardResult?.ok || mustRun.length < 2) {
      const reason = cardResult?.reason || cardResult?.message || cardResult?.error || '角色卡返回为空'
      throw new BridgeError('ROLE_SETUP_FAILED', `获取 ${role} 角色卡失败：${reason}`, 500)
    }
    const hello = await this._runTool(mustRun[0], mustRun.slice(1), timeout, {
      cwd: projectPath, code: 'ROLE_SETUP_FAILED', label: `${role} 上岗失败`,
    })
    const helloResult = parseJsonLoose(hello.stdout)
    const token = String(helloResult?.token || '').trim()
    if (!helloResult?.ok || !token) {
      const reason = helloResult?.reason || helloResult?.message || helloResult?.error || '未返回 token'
      throw new BridgeError('ROLE_SETUP_FAILED', `${role} 上岗失败：${reason}`, 500)
    }
    return {
      token,
      agent: String(cardResult?.card?.agent_slot || helloResult?.agent || '').trim(),
      hello: helloResult,
    }
  }

  async _resolveWorkerRole(bodyPath, python, projectPath, timeout) {
    // workers=1 时槽位名是 Worker，workers>=2 时是 Worker-1..N；从 role status 读取真实槽位。
    try {
      const out = await this._runTool(python, [bodyPath, '--target', projectPath, 'role', 'status'], timeout, {
        cwd: projectPath, code: 'ROLE_SETUP_FAILED', label: '读取角色状态失败',
      })
      const parsed = parseJsonLoose(out.stdout)
      const workers = arr(parsed?.workers).map(String).filter(Boolean)
      if (workers.length) return workers[0]
    } catch {}
    return 'Worker-1'
  }

  async _prepareAuxRoles(bodyPath, python, projectPath, timeout) {
    if (this._preparedRoleTargets.has(projectPath)) return
    const workerRole = await this._resolveWorkerRole(bodyPath, python, projectPath, timeout)
    await this._rotateAndHello(bodyPath, python, projectPath, workerRole)
    await this._rotateAndHello(bodyPath, python, projectPath, 'Verifier')
    this._preparedRoleTargets.add(projectPath)
  }

  /**
   * Create a brand-new Armament target for this conversation via the official
   * `mission bootstrap` CLI, then bind ONLY this DSH session to it.
   */
  async createProject(input = {}, _opts = {}) {
    this.ensureWritable()
    const sid = text(input.sessionId, 200).trim()
    const name = normalizeProjectSlug(input.name)
    const objective = text(input.objective, 4000).trim() || '在授权范围内开展安全测试（由用户在确认 Scope 后创建）'
    const scopeInfo = parseProjectScope(input.scope, input.scheme, objective)
    const displayName = text(input.displayName ?? '', 80).replace(/[\r\n\t]+/g, ' ').trim()
    const allowWrite = bool(input.allowWrite)
    const lab = input.lab === undefined || input.lab === null || input.lab === '' ? scopeInfo.all_loopback : bool(input.lab)
    if (lab && !scopeInfo.all_loopback) {
      throw new BridgeError('INVALID_PARAMS', 'scope 包含非回环地址，不能使用 lab 模式', 400)
    }
    const workers = clampInt(input.workers, 1, 5, 2)
    const list = await this.targets({ fresh: true })
    const workspace = text(list.workspace || '', 500).trim() || text(this.workspaceDir || '', 500).trim()
    if (!workspace) throw new BridgeError('NO_WORKSPACE', 'Armament 仪表盘没有配置工作区，无法创建项目', 500)
    const workspaceResolved = resolve(workspace)
    const projectPath = resolve(workspaceResolved, name)
    if (dirname(projectPath) !== workspaceResolved) {
      throw new BridgeError('INVALID_PARAMS', '项目路径越界', 400)
    }
    const existing = (list.targets || []).find(t => t.base_name === name || t.name === name || t.path === projectPath)
    if (existing) {
      throw new BridgeError('TARGET_EXISTS', `项目「${existing.name}」已存在；如需复用请直接绑定，不要重复创建`, 409, { name: existing.name })
    }
    try {
      await access(projectPath)
      throw new BridgeError('TARGET_EXISTS', `目录已存在：${projectPath}`, 409)
    } catch (error) {
      if (error instanceof BridgeError) throw error
    }

    // 在拉 mproxy 之前直接构造规范 scope/v4 文档：
    // 1) URL 输入保留 path 作为 include_paths（不放大成整站 '/'）；
    // 2) allowWrite=true 若无 Grant/actionRef 也不直接给写方法（保持只读默认）。
    const defaultScheme = scopeInfo.scheme || 'http'
    const rawScopeList = Array.isArray(input.scope) ? input.scope : [input.scope]
    const epRaw = []
    for (const item of rawScopeList) {
      const s = String(typeof item === 'string' ? item : (item?.url || item?.host || '')).trim()
      if (!s) continue
      try {
        const u = new URL(s.includes('://') ? s : `${defaultScheme}://${s}`)
        const sch = (u.protocol || 'http:').replace(':', '').toLowerCase() === 'https' ? 'https' : 'http'
        const h = u.hostname.replace(/^\[|\]$/g, '')
        const portNum = u.port ? Number(u.port) : (sch === 'https' ? 443 : 80)
        const p = (u.pathname && u.pathname !== '/') ? u.pathname : ['/']
        epRaw.push({
          scheme: sch,
          host: h,
          port: portNum,
          subdomains: false,
          include_paths: Array.isArray(p) ? p : [p],
          exclude_paths: Array.isArray(item?.exclude_paths) ? item.exclude_paths : [],
          allowed_methods: ['GET', 'HEAD', 'OPTIONS'],
        })
      } catch {}
    }
    if (!epRaw.length) {
      for (const h of scopeInfo.hosts || []) {
        const m = String(h).match(/^(.*):(\d+)$/)
        const hostPart = m ? m[1].replace(/^\[|\]$/g, '') : String(h).replace(/^\[|\]$/g, '')
        const portPart = m ? Number(m[2]) : (defaultScheme === 'https' ? 443 : 80)
        epRaw.push({ scheme: defaultScheme, host: hostPart, port: portPart, subdomains: false, include_paths: ['/'], allowed_methods: ['GET', 'HEAD', 'OPTIONS'] })
      }
    }
    const v4ScopeCore = normalizeScopeV4({
      schema_version: 'scope/v4',
      version: 1,
      allowed_methods: ['GET', 'HEAD', 'OPTIONS'],
      endpoints: epRaw,
    })
    // 附带 legacy hosts/scheme/scheme_by_host 兼容视图：供 bootstrap 内部 ensure_quick_mission 等直接裸读
    // scope.json["hosts"] 的旧模块消费；scope_schema.normalize_scope 计算 scope_mac 时只取规范 v4 字段，
    // 忽略 hosts 等视图键，因此 HMAC 验证与 Target.from_path 合并视图均完全兼容。
    const v4LegacyHosts = []
    const v4SchemeByHost = {}
    for (const ep of v4ScopeCore.endpoints || []) {
      const hstr = String(ep.host || '')
      const key = (hstr.includes(':') ? `[${hstr}]` : hstr) + ':' + Number(ep.port)
      if (!v4LegacyHosts.includes(key)) v4LegacyHosts.push(key)
      if (!v4SchemeByHost[key]) v4SchemeByHost[key] = ep.scheme || defaultScheme
    }
    const v4ScopeDoc = {
      ...v4ScopeCore,
      hosts: v4LegacyHosts,
      scheme: (v4ScopeCore.endpoints && v4ScopeCore.endpoints[0] && v4ScopeCore.endpoints[0].scheme) || defaultScheme,
      scheme_by_host: v4SchemeByHost,
    }

    const { bodyPath, python } = await this._resolveTooling(workspace)
    await mkdir(workspaceResolved, { recursive: true })
    try {
      await mkdir(projectPath)
    } catch (error) {
      if (error?.code === 'EEXIST') throw new BridgeError('TARGET_EXISTS', `项目目录已存在：${name}`, 409)
      throw new BridgeError('PROJECT_CREATE_FAILED', `创建项目目录失败：${error?.message || error}`, 500)
    }
    // 先落盘 v4 scope.json，防止 bootstrap 内部任何预检或拉起 mproxy 时无 scope 或按宽口径放行
    const scopeFilePath = join(projectPath, 'scope.json')
    const writeV4Scope = () => {
      writeFileSync(scopeFilePath, JSON.stringify(v4ScopeDoc, null, 2) + '\n', 'utf8')
    }
    writeV4Scope()

    const args = [bodyPath, '--target', projectPath, 'mission', 'bootstrap']
    for (const host of scopeInfo.hosts) args.push('--scope', host)
    // DSH 默认不自动启用 120 分钟硬时间盒：由插件面板/控制动作按需启用（campaign_start），
    // 避免没有常驻 ticker 的宿主里 worker 在时间盒到点后全被硬闸闷杀。
    args.push('--scheme', scopeInfo.scheme, '--objective', objective, '--workers', String(workers), '--brief', '--no-campaign')
    if (lab) args.push('--lab')
    // 注意：绝不向 bootstrap 传 --allow-write（写方法只能后续凭 Grant 走 scope/v4 version 递增写入）
    try {
      const run = await this._runTool(python, args, this.projectTimeoutMs, {
        cwd: projectPath,
        env: { APF_NO_CAPTURE_AUTOSTART: '1' },
        code: 'PROJECT_CREATE_FAILED',
        label: 'Armament 项目初始化失败',
      })
      const parsed = parseJsonLoose(run.stdout)
      if (!parsed?.ok) {
        const reason = parsed?.reason || parsed?.message || parsed?.error || 'mission bootstrap 未返回 ok'
        throw new Error(reason)
      }
      // bootstrap 会写 legacy scope.json：在启动 mproxy 之前重新覆写为 v4 规范 scope.json
      // 先显式 target.py init 生成 target.json/graph.jsonl（APF_NO_CAPTURE_AUTOSTART=1 禁止此处拉起 mproxy）：
      // body.py bootstrap 仅在 scope.json 不存在时才调 target.py init，若先写 v4 scope.json 会导致 target.json 缺失、项目不进 /api/targets。
      const targetScript = join(dirname(bodyPath), 'target.py')
      const initArgs = [targetScript, 'init', '--target', projectPath]
      for (const h of scopeInfo.hosts) initArgs.push('--host', h)
      if (scopeInfo.scheme) initArgs.push('--scheme', scopeInfo.scheme)
      if (lab) initArgs.push('--lab')
      const initRun = await this._runTool(python, initArgs, this.projectTimeoutMs, {
        cwd: projectPath, code: 'PROJECT_CREATE_FAILED', label: 'Armament target 初始化失败',
        env: { APF_NO_CAPTURE_AUTOSTART: '1' },
      })
      const initParsed = parseJsonLoose(initRun.stdout)
      if (initParsed && initParsed.ok === false) {
        throw new Error(initParsed.error || initParsed.reason || 'target.py init 返回 ok=false')
      }
      await access(join(projectPath, 'target.json'))

      // 再覆写为 scope/v4（只读 + URL path 收敛 include_paths + hosts 兼容视图），此时仍未启动 mproxy
      writeV4Scope()
    } catch (error) {
      await rm(projectPath, { recursive: true, force: true }).catch(() => {})
      if (error instanceof BridgeError && error.code === 'PROJECT_CREATE_FAILED') {
        throw new BridgeError('PROJECT_CREATE_FAILED', error.message, 500)
      }
      throw new BridgeError('PROJECT_CREATE_FAILED', `创建 Armament 项目失败：${error?.message || error}`, 500)
    }

    const captureScript = join(dirname(bodyPath), 'capture.py')
    const captureRaw = await this._ensureCaptureViaTool(projectPath, {
      python, captureScript, cwd: projectPath,
    })

    if (!captureRaw || captureRaw.ok !== true) {
      const capErr = text(captureRaw?.error || 'capture.py ensure 未返回 ok:true', 400)
      // mproxy 启动失败：回滚删除可派单的 scope.json，标记 init_failed，绝不绑定会话
      await rm(scopeFilePath, { force: true }).catch(() => {})
      try {
        const targetFile = join(projectPath, 'target.json')
        let tj = { name, target: scopeInfo.hosts[0] || '' }
        try { tj = { ...tj, ...JSON.parse(await readFile(targetFile, 'utf8')) } } catch {}
        tj.init_status = 'init_failed'
        tj.init_error = capErr
        await writeFile(targetFile, JSON.stringify(tj, null, 2) + '\n', 'utf8')
      } catch {}
      try {
        await mkdir(join(projectPath, 'state'), { recursive: true })
        writeFileSync(join(projectPath, 'state', 'init-state.json'), JSON.stringify({
          status: 'init_failed', reason: capErr, at: new Date().toISOString(),
        }, null, 2) + '\n', 'utf8')
      } catch {}
      await this._audit({
        kind: 'project_create', ok: false, actor: 'armament-router', session_id: sid || '',
        scope: scopeInfo.hosts, error: capErr, init_status: 'init_failed',
      }).catch(() => {})
      throw new BridgeError('INIT_FAILED', `INIT_FAILED: mproxy 自动启动失败（CAPTURE）：${capErr}；已回滚 scope.json 并标记 init_failed`, 500)
    }

    const captureSummary = {
      ok: true,
      started: captureRaw?.started === true,
      already_running: captureRaw?.already_running === true,
      listen: text(captureRaw?.listen || '', 100),
      error: '',
    }
    if (displayName) {
      try {
        const targetFile = join(projectPath, 'target.json')
        const raw = obj(JSON.parse(await readFile(targetFile, 'utf8')))
        raw.display_name = displayName
        await writeFile(targetFile, JSON.stringify(raw, null, 2) + '\n', 'utf8')
      } catch {}
    }
    this._targetsCache = { at: 0, value: undefined }
    const refreshed = await this.targets({ fresh: true })
    const normPath = (p) => String(p || '').replace(/\\/g, '/').toLowerCase()
    const target = (refreshed.targets || []).find(t => normPath(t.path) === normPath(projectPath) || t.base_name === name || t.name === name)
    if (!target) {
      throw new BridgeError('PROJECT_CREATE_FAILED', `项目已初始化但未出现在 Armament 项目列表中：${projectPath}`, 500)
    }
    if (sid) {
      await this.bindSession(sid, target.name)
      await this.autoDispatch?.syncTarget?.(sid, target.name)?.catch?.(() => {})
    }
    await this._audit({
      kind: 'project_create', ok: true, actor: 'armament-router', target: target.name,
      session_id: sid, scope: scopeInfo.hosts, lab, allow_write_requested: allowWrite, allow_write: false, workers,
    })
    return {
      ok: true,
      session_id: sid,
      target: target.name,
      base_name: target.base_name || target.name,
      path: target.path || projectPath,
      project: (() => { try { return pickTarget(target) } catch { return { name: target.name, base_name: target.name || target.name, path: target.path || projectPath } } })(),
      scope: scopeInfo.hosts,
      scheme: scopeInfo.scheme,
      scope_schema: 'scope/v4',
      scope_warnings: scopeInfo.warnings || [],
      lab,
      allow_write: false,
      allow_write_requested: allowWrite,
      workers,
      objective,
      capture: captureSummary,
    }
  }

  /**
   * Create an Armament intent (claimable task) through the framework's own
   * Planner role gate. The short-lived role token is used internally only and
   * never returned, logged, or included in errors.
   */
  async createIntent(input = {}) {
    this.ensureWritable()
    const sid = text(input.sessionId, 200).trim()
    if (!sid) throw new BridgeError('NO_SESSION', '缺少会话 id', 400)
    const summary = text(input.summary, 300).trim()
    const details = text(input.details, 8000).trim()
    if (!summary) throw new BridgeError('INVALID_PARAMS', '缺少 summary（中文任务摘要）', 400)
    if (!details) throw new BridgeError('INVALID_PARAMS', '缺少 details（精确 URL/端点、执行步骤、证据要求）', 400)
    const target = await this.resolveTarget(input.target || '', { sessionId: sid })
    const list = await this.targets()
    const { bodyPath, python } = await this._resolveTooling(list.workspace || '')
    // 未提供预算（undefined/null/空串）应使用默认 200；只有显式数值才做范围判定与提示。
    const budgetProvided = input.budget !== undefined && input.budget !== null && String(input.budget).trim() !== ''
    const budgetArg = budgetProvided ? input.budget : undefined
    const requestedBudgetNum = Number(budgetArg)
    const requestedBudget = budgetProvided && Number.isFinite(requestedBudgetNum) ? Math.floor(requestedBudgetNum) : null
    const budget = clampInt(budgetArg, 100, 5000, 200)
    const budgetClamped = requestedBudget !== null && requestedBudget !== budget
    const budgetNote = budgetClamped
      ? `请求预算 ${requestedBudget} 不在 100..5000 范围内，已调整为 ${budget} 次探测`
      : (budgetProvided && requestedBudget === null ? `预算参数不是有效数字，已使用默认 ${budget} 次探测` : '')
    const priority = clampInt(input.priority, 0, 10, 5)
    const testClass = text(input.testClass ?? '', 80).replace(/[^a-z0-9._-]/gi, '').slice(0, 80)
    const acceptance = text(input.acceptance ?? '', 2000).trim()
    const why = text(input.why ?? '', 2000).trim()
    const falsify = text(input.falsify ?? '', 2000).trim()
    const goalId = text(input.goal ?? '', 100).trim()
    const rawDirections = Array.isArray(input.directions) ? input.directions : String(input.directions ?? '').split(/\r?\n|[,，;；]+/)
    const directions = rawDirections.map(x => text(x, 300).trim()).filter(Boolean)
    if (directions.length > 3) throw new BridgeError('INVALID_PARAMS', 'directions 最多 3 个方向', 400)
    await this._prepareAuxRoles(bodyPath, python, target.path)
    const maxAttempts = 2
    let lastMessage = '创建意图失败'
    for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
      let plannerToken = ''
      try {
        const planner = await this._rotateAndHello(bodyPath, python, target.path, 'Planner')
        plannerToken = planner.token
        const args = [
          bodyPath, '--target', target.path, '--role', 'Planner', '--role-token', plannerToken,
          'intent', 'dispatch', '--summary', summary, '--details', details,
          '--budget', String(budget), '--priority', String(priority), '--by', 'router', '--cold-start',
        ]
        if (testClass) args.push('--test-class', testClass)
        if (directions.length) args.push('--directions', ...directions)
        if (acceptance) args.push('--acceptance', acceptance)
        if (why) args.push('--why', why)
        if (falsify) args.push('--falsify', falsify)
        if (goalId) args.push('--goal', goalId)
        const run = await this._runTool(python, args, this.projectTimeoutMs, {
          cwd: target.path, code: 'INTENT_CREATE_FAILED', label: '创建意图失败',
        })
        const parsed = parseJsonLoose(run.stdout)
        if (!parsed?.ok || !parsed.node?.id) {
          const reason = parsed?.reason || parsed?.message || parsed?.error || 'intent dispatch 未返回 ok'
          const err = new BridgeError('INTENT_CREATE_FAILED', redactSecret(`创建意图失败：${reason}`, plannerToken), 500)
          err.roleNotReady = /ROLE_NOT_READY/.test(String(parsed?.code || '')) || /ROLE_NOT_READY/.test(reason)
          throw err
        }
        await this._audit({
          kind: 'intent_create', ok: true, actor: 'armament-router', target: target.name,
          session_id: sid, intent_id: parsed.node.id, test_class: testClass || '', budget,
          budget_requested: requestedBudget, budget_clamped: budgetClamped,
        })
        return {
          ok: true,
          target: target.name,
          id: parsed.node.id,
          state: parsed.node.state || 'open',
          summary,
          test_class: testClass,
          priority,
          budget,
          budget_requested: requestedBudget,
          budget_clamped: budgetClamped,
          budget_note: budgetNote,
          acceptance,
          why,
          falsify,
        }
      } catch (error) {
        lastMessage = redactSecret(error?.message || String(error), plannerToken)
        const retryable = error?.roleNotReady || /ROLE_NOT_READY|缺 Worker|缺 Verifier/.test(lastMessage)
        if (retryable && attempt + 1 < maxAttempts) {
          this._preparedRoleTargets.delete(target.path)
          try {
            await this._prepareAuxRoles(bodyPath, python, target.path)
            continue
          } catch (prepErr) {
            lastMessage = redactSecret(prepErr?.message || String(prepErr), plannerToken)
          }
        }
        break
      }
    }
    throw new BridgeError('INTENT_CREATE_FAILED', lastMessage, 500)
  }

  async resolveTarget(rawTarget, { sessionId = '' } = {}) {
    const list = await this.targets()
    const wanted = text(rawTarget, 500).trim()
    let item
    if (wanted) {
      item = list.targets.find(t => t.name === wanted || t.base_name === wanted || t.path === wanted)
      if (!item) {
        throw new BridgeError('TARGET_UNKNOWN', `未知的 Armament 目标：${wanted}（可用：${list.targets.map(t => t.name).join('、') || '无'}）`, 404)
      }
    } else {
      const sid = text(sessionId, 200).trim()
      if (sid) {
        await this._loadBindings()
        const bound = this._sessionBindings.get(sid)
        if (!bound) {
          throw new BridgeError('NO_SESSION_PROJECT', '当前对话还没有绑定 Armament 项目。请先调用 armament_project_create 创建本对话的独立项目，或在 Armament 页签下拉选择已有项目并绑定本对话。', 409)
        }
        item = list.targets.find(t => t.name === bound || t.base_name === bound)
        if (!item) {
          throw new BridgeError('NO_SESSION_PROJECT', `当前对话绑定的 Armament 项目「${bound}」已不存在，请重新创建或选择项目。`, 409)
        }
      } else {
        item = list.targets.find(t => t.current) ?? list.targets[0]
        if (!item) throw new BridgeError('NO_TARGETS', 'Armament 工作区里没有可用目标', 404)
      }
    }
    return item
  }

  /**
   * Resolve the target for an Armament tool call.
   *
   * - Managed DSH Worker: the target recorded on its dispatch run is authoritative.
   *   Omit `rawTarget` to use it automatically; an explicit target is allowed only
   *   when it resolves to the same target path, otherwise fail closed.
   * - Router / legacy callers: unchanged session-binding (or current target) resolution.
   */
  async resolveCallerTarget(rawTarget, { sessionId = '', agent = '' } = {}) {
    const wanted = text(rawTarget, 500).trim()
    const workerKey = text(agent, 130).trim()
    const sid = text(sessionId, 200).trim()
    const run = this._findDshWorkerRun({ sessionId: sid, agent: workerKey })
    if (run) {
      const runPath = text(run.targetPath, 1000).trim()
      const runName = text(run.target, 500).trim()
      if (runPath) {
        if (!wanted) return this.resolveTarget(runPath)
        const explicit = await this.resolveTarget(wanted)
        const left = resolve(String(explicit.path || ''))
        const right = resolve(runPath)
        const same = process.platform === 'win32'
          ? left.toLowerCase() === right.toLowerCase()
          : left === right
        if (!same) {
          throw new BridgeError(
            'TARGET_SCOPE_MISMATCH',
            `当前 Worker 只能操作本次派单目标「${runName || runPath}」，不能操作「${explicit.name || wanted}」`,
            403,
          )
        }
        return explicit
      }
      if (wanted) return this.resolveTarget(wanted)
      if (runName) return this.resolveTarget(runName)
    }
    return this.resolveTarget(rawTarget, { sessionId: sid })
  }

  async snapshot(rawTarget, { fresh = false, sessionId = '', agent = '' } = {}) {
    const sid = text(sessionId, 200).trim()
    const target = await this.resolveCallerTarget(rawTarget, { sessionId: sid, agent })
    const attachWorkers = (base) => {
      if (!sid) {
        base.dsh_workers = this.listDshWorkers(target.name)
        return base
      }
      return { ...base, session_id: sid, dsh_workers: this.listDshWorkers(target.name, sid) }
    }
    const now = Date.now()
    const cached = this._snapshotCache.get(target.path)
    if (!fresh && cached && now - cached.at < this.cacheMs) {
      return attachWorkers(cached.value)
    }
    let inflight = this._inflightSnapshots.get(target.path)
    if (!inflight) {
      inflight = this._requestJson(`/api/snapshot?t=${encodeURIComponent(target.path)}`)
        .then(raw => normalizeSnapshot(raw, { target_name: target.name, target_path: target.path }))
        .finally(() => { this._inflightSnapshots.delete(target.path) })
      this._inflightSnapshots.set(target.path, inflight)
    }
    const value = await inflight
    value.dsh_workers = this.listDshWorkers(target.name)
    this._snapshotCache.set(target.path, { at: Date.now(), value })
    return attachWorkers(value)
  }

  async intentBrief(intentId, rawTarget, sessionId = '', agent = '') {
    const id = text(intentId, 120).trim()
    if (!id) throw new BridgeError('INVALID_PARAMS', '缺少 intent_id', 400)
    const target = await this.resolveCallerTarget(rawTarget, { sessionId, agent })
    const raw = obj(await this._requestJson(`/api/snapshot?t=${encodeURIComponent(target.path)}`))
    const found = arr(raw.intents).map(obj).find(i => i.id === id || i.id.startsWith(id))
    if (!found) throw new BridgeError('INTENT_NOT_FOUND', `目标 ${target.name} 中找不到意图 ${id}`, 404)
    return {
      target: target.name,
      id: text(found.id, 100),
      ...this._targetRuntimeInfo(target),
      summary: text(found.summary, 1000),
      status_cn: text(found.status_cn ?? found.status, 40),
      test_class: text(found.test_class, 80),
      priority: num(found.priority),
      owner: text(found.owner, 80),
      budget: num(found.budget ?? found.quota),
      used: num(found.used_actual ?? found.used),
      used_actual: num(found.used_actual ?? found.used),
      used_reported: num(found.used_reported),
      used_evidence: num(found.used_evidence),
      reconcile_warning: text(found.reconcile_warning, 300),
      remaining: num(found.remaining),
      goal_id: text(found.goal_id, 100),
      why: text(found.why, 3000),
      falsify: text(found.falsify, 3000),
      acceptance: text(found.acceptance, 3000),
      details: text(found.details, MAX_DETAIL),
    }
  }

  ensureWritable() {
    if (!this.allowControl) {
      throw new BridgeError('CONTROL_DISABLED', '当前插件配置 allowControl=false，DSH Worker 回写已禁用', 403)
    }
  }

  cleanDshAgent(raw) {
    const agent = text(raw, 130).trim()
    if (!/^dsh:[A-Za-z0-9_.-]{1,112}$/.test(agent)) {
      throw new BridgeError('INVALID_PARAMS', 'agent 必须由 DSH 宿主生成为 dsh:<标识>', 400)
    }
    return agent
  }

  /** P1-1：由宿主返回的 childId（Worker SessionId）推导唯一合法 Worker 身份键。 */
  _dshWorkerKeyForChild(childId) {
    const cid = text(childId, 120).trim()
    if (!cid || cid.startsWith('pending:')) return ''
    const clean = cid.replace(/[^A-Za-z0-9_.-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 80)
    return clean ? `dsh:${clean}`.slice(0, 118) : ''
  }

  cleanDshIntent(raw) {
    const id = text(raw, 120).trim()
    if (!id || /\s/.test(id)) throw new BridgeError('INVALID_PARAMS', '缺少或非法的 intent_id', 400)
    return id
  }

  async _dshWrite(targetPath, endpoint, body, auditEntry) {
    this.ensureWritable()
    const result = obj(await this._requestJson(endpoint, { method: 'POST', body, bridge: true }))
    this._snapshotCache.delete(targetPath)
    this._targetsCache = { at: 0, value: undefined }
    await this._audit({ kind: 'dsh_worker', ok: result.ok !== false, ...auditEntry })
    return result
  }

  /** Planner 单写者派单：spawn Worker 前原子占用 intent（Worker 不再自行 claim）。 */
  async dshAssign({ target, intentId, planner = 'dsh:planner', requestId = '', workerHint = '', sessionId } = {}) {
    const id = this.cleanDshIntent(intentId)
    const plannerKey = this.cleanDshAgent(planner || 'dsh:planner')
    const resolved = await this.resolveTarget(target, { sessionId })
    const result = await this._dshWrite(resolved.path, '/api/dsh/assign', {
      target: resolved.path,
      intent_id: id,
      planner: plannerKey,
      request_id: text(requestId, 160),
      worker_hint: text(workerHint, 120),
    }, { target: resolved.name, action: 'dsh_assign', intent_id: id, planner: plannerKey })
    return {
      ok: result.ok !== false,
      target: resolved.name,
      target_path: resolved.path,
      intent_id: text(result.intent_id ?? id, 120),
      assignment_id: text(result.assignment_id ?? '', 120),
      assignment_state: text(result.assignment_state ?? 'dispatching', 30),
      attempt_id: text(result.attempt_id ?? '', 160),
      owner: text(result.owner ?? '', 130),
      state: text(result.state ?? 'running', 40),
      attempts: num(result.attempts, 0),
      quota: num(result.quota, 0),
      used_actual: num(result.used_actual ?? result.used, 0),
      used_reported: num(result.used_reported, 0),
    }
  }

  /** Worker 启动后绑定 Planner 派单并取得 fencing 凭据（token 只在返回值里，不写盘）。 */
  async dshAttach({ target, intentId, assignmentId, agent, sessionId } = {}) {
    const id = this.cleanDshIntent(intentId)
    const aid = String(assignmentId ?? '').trim()
    if (!/^asg-[A-Za-z0-9-]{4,120}$/.test(aid)) {
      throw new BridgeError('INVALID_PARAMS', '缺少或非法的 assignment_id（应来自 armament_worker_run 派单）', 400)
    }
    const worker = this.cleanDshAgent(agent)
    const sid = text(sessionId, 120).trim()
    // P1-1：只按 assignment_id 查当前插件登记的本地 run；找不到就拒绝，绝不继续调后端 attach。
    let run = null
    for (const candidate of this._dshWorkers.values()) {
      if (candidate.assignmentId === aid) { run = candidate; break }
    }
    if (!run) {
      throw new BridgeError('ASSIGNMENT_RUN_NOT_FOUND',
        `本地找不到 assignment_id=${aid} 对应的派单记录（插件重启、非本插件派单或伪造 assignment_id）；已拒绝 attach，不会调用后端。`, 409)
    }
    if (run.status !== 'running' || run.assignmentClosed) {
      throw new BridgeError('ASSIGNMENT_STALE',
        `派单 ${aid} 的本地 Worker 记录已终止（state=${run.status}${run.stopReason ? `，reason=${run.stopReason}` : ''}），旧 assignment_id 不能再次 attach；请由 Planner 确认后显式 requeue 重派。`, 409)
    }
    if (!run.childId || String(run.childId).startsWith('pending:')) {
      throw new BridgeError('ASSIGNMENT_NOT_BOUND_YET',
        `派单 ${aid} 仍处于 spawn 占位阶段，尚未绑定子代理 SessionId；请稍后重试 attach。`, 409)
    }
    const childId = String(run.childId).trim()
    const expectedWorker = this._dshWorkerKeyForChild(childId)
    if (!expectedWorker) {
      throw new BridgeError('WORKER_IDENTITY_MISMATCH', `派单 ${aid} 的子代理标识无效，拒绝 attach。`, 403)
    }
    if ((run.agent && run.agent !== worker) || worker !== expectedWorker) {
      throw new BridgeError('WORKER_IDENTITY_MISMATCH',
        `调用 Worker 身份 ${worker} 与派单 ${aid} 派出的子代理 ${expectedWorker} 不一致，拒绝 attach。`, 403)
    }
    if (sid && sid !== childId) {
      throw new BridgeError('WORKER_IDENTITY_MISMATCH',
        `调用 Worker 会话 ${sid} 与派单 ${aid} 的子代理会话 ${childId} 不一致，拒绝 attach。`, 403)
    }
    const resolved = await this.resolveCallerTarget(target || '', { sessionId: sid || sessionId, agent: worker })
    let result
    try {
      result = await this._dshWrite(resolved.path, '/api/dsh/attach', {
        target: resolved.path,
        intent_id: id,
        assignment_id: aid,
        agent: worker,
      }, { target: resolved.name, action: 'dsh_attach', intent_id: id, agent: worker, assignment_id: aid })
    } catch (error) {
      const httpStatus = num(error?.status, 0)
      // 4xx 是服务端确定性拒绝（未 attach）；5xx/网络错误结果未知，按可能已 attach 处理，
      // 结算时强制走进隔离而非 open，避免服务端已绑定但本地误退回重派。
      if (!(httpStatus >= 400 && httpStatus < 500)) run.attachAmbiguous = true
      throw error
    }
    if (run.status !== 'running' || run.assignmentClosed) {
      const staleWhy = `attach 返回时派单 ${aid} 已被关闭/超时隔离（state=${run.status}${run.stopReason ? `，reason=${run.stopReason}` : ''}）`
      await this._enqueueDshClose({ ...run, target: resolved.name, targetPath: resolved.path },
        'quarantined', staleWhy).catch(() => {})
      throw new BridgeError('ASSIGNMENT_STALE', `${staleWhy}；本次不会下发 fencing 凭据，请由 Planner 确认后显式 requeue。`, 409)
    }
    run.agent = worker
    run.claimed = true
    run.attachAmbiguous = false
    run.assignmentId = aid
    run.assignmentState = 'attached'
    run.assignmentClosed = false
    run.targetPath = resolved.path
    if (result?.intent_id || id) run.intentId = text(result?.intent_id ?? id, 120)
    run.attemptId = text(result?.attempt_id ?? '', 160)
    run.fencingToken = text(result?.fencing_token ?? '', 200)
    void this._saveDshWorkers()
    this._startDshHeartbeatTimer()
    return {
      ok: result.ok !== false,
      target: resolved.name,
      intent_id: text(result.intent_id ?? id, 120),
      assignment_id: aid,
      ...this._targetRuntimeInfo(resolved),
      assignment_state: text(result.assignment_state ?? 'attached', 30),
      owner: text(result.owner ?? worker, 130),
      state: text(result.state ?? 'running', 40),
      attempt_id: text(result.attempt_id ?? '', 160),
      fencing_token: text(result.fencing_token ?? '', 200),
      fencing_epoch: num(result.fencing_epoch, 0),
      quota: num(result.quota, 0),
      used_actual: num(result.used_actual ?? result.used, 0),
      used_reported: num(result.used_reported, 0),
      reconcile_warning: text(result.reconcile_warning ?? '', 500),
      message: text(result.message ?? '', 300),
    }
  }

  _targetHashFor(targetDir) {
    const abs = resolve(String(targetDir || ''))
    const norm = process.platform === 'win32' ? abs.toLowerCase().replace(/\//g, '\\') : abs
    return createHash('sha256').update(Buffer.from(norm, 'utf8')).digest('hex').slice(0, 12)
  }

  _tcpReachable(host, port, timeoutMs = 600) {
    return new Promise((resolveP) => {
      const p = Number(port || 0)
      if (!(p > 0 && p < 65536)) { resolveP(false); return }
      let settled = false
      let sock = null
      const done = (v) => {
        if (settled) return
        settled = true
        // 已建连 socket 先 end() 走 FIN 优雅关闭，延时兜底 destroy，避免立即 RST 冲击对端 mitmproxy
        try { if (sock && v && sock.writable) sock.end() } catch {}
        const s = sock
        const timer = setTimeout(() => { try { s?.destroy() } catch {} }, v ? 100 : 0)
        if (typeof timer.unref === 'function') timer.unref()
        resolveP(v)
      }
      try {
        sock = net.createConnection({ host: String(host || '127.0.0.1'), port: p })
        sock.setTimeout(Math.max(100, Number(timeoutMs) || 600))
        sock.once('connect', () => done(true))
        sock.once('timeout', () => done(false))
        sock.once('error', () => done(false))
      } catch {
        done(false)
      }
    })
  }

  _mproxyHttpRequest(port, method, absUrl, headers = {}, body = '') {
    return new Promise((resolveP) => {
      const payload = Buffer.isBuffer(body) ? body : Buffer.from(String(body ?? ''), 'utf8')
      const hdrs = { Connection: 'close', ...headers }
      if (payload.length && !Object.keys(hdrs).some(k => k.toLowerCase() === 'content-length')) {
        hdrs['Content-Length'] = payload.length
      }
      const req = http.request({
        hostname: '127.0.0.1',
        port: Number(port),
        method: String(method || 'GET').toUpperCase(),
        path: absUrl || '/',
        headers: hdrs,
        timeout: 2500,
        agent: false,
      }, (res) => {
        const chunks = []
        res.on('data', c => chunks.push(c))
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8')
          let json = null
          try { json = JSON.parse(raw) } catch {}
          resolveP({ status: Number(res.statusCode || 0), json, body: raw, reachable: true })
        })
      })
      req.on('timeout', () => { req.destroy(new Error('timeout')) })
      req.on('error', (err) => {
        resolveP({ status: 0, json: null, body: '', reachable: false, error: String(err?.message || err) })
      })
      if (payload.length && String(method).toUpperCase() !== 'GET') req.write(payload)
      req.end()
    })
  }

  _leaseKeyFingerprint() {
    const leaseKey = text(this.dashboardHost?.leaseKey || '', 200).trim()
    if (!leaseKey) return ''
    return createHash('sha256').update(Buffer.from(leaseKey, 'utf8')).digest('hex').slice(0, 16)
  }

  async _mproxyPing(port) {
    const p = Number(port || 0)
    if (!(p > 0 && p < 65536)) return null
    const r = await this._mproxyHttpRequest(p, 'GET', 'http://apf-control.internal/__ping', { Host: 'apf-control.internal' })
    if (!r.reachable || r.status !== 200 || !r.json || typeof r.json !== 'object') return null
    return r.json
  }

  _mproxyPingLooksLeaseMismatch(ping, targetDir) {
    if (!ping || ping.apf_mproxy !== true) return false
    if (String(ping.target_hash || '') !== this._targetHashFor(targetDir)) return false
    const fp = this._leaseKeyFingerprint()
    if (!fp) return false
    return ping.lease_ready !== true || String(ping.lease_key_fp || '') !== fp
  }

  async _verifyMproxyTarget(targetDir, portOrOpts) {
    let port = 0
    if (typeof portOrOpts === 'number') port = portOrOpts
    else if (portOrOpts && typeof portOrOpts === 'object') port = Number(portOrOpts.port || 0)
    let recorder = null
    try { recorder = typeof this._readRecorderState === 'function' ? this._readRecorderState(targetDir) : null } catch {}
    if (!port) port = Number(recorder?.port || 0)
    if (!(port > 0 && port < 65536)) return false
    if (recorder && Number(recorder.port || 0) > 0 && Number(recorder.port) !== Number(port)) {
      return false
    }
    const ping = await this._mproxyPing(port)
    if (!ping) return false
    if (ping.apf_mproxy !== true || String(ping.target_hash || '') !== this._targetHashFor(targetDir)) return false
    const fp = this._leaseKeyFingerprint()
    if (fp && (ping.lease_ready !== true || String(ping.lease_key_fp || '') !== fp)) return false
    return true
  }

  _bridgeKeyForMproxy() {
    return String(this.dashboardHost?.bridgeKey || this._bridgeKey || '')
  }

  async createBrowserSession(input = {}) {
    const {
      target = '', intentId = '', ttlSeconds = 600, launchBrowser = true,
      spawnImpl = null, browserExe = '',
    } = input
    const cleanIntent = String(intentId || '').trim()
    const runs = this._dshWorkers instanceof Map ? Array.from(this._dshWorkers.values()) : []
    const run = runs.find(r => r
      && (!cleanIntent || String(r.intentId || '') === cleanIntent)
      && r.status === 'running'
      && r.assignmentState === 'attached'
      && !r.assignmentClosed
      && r.fencingToken && r.attemptId)
    if (!run) {
      throw new BridgeError('INTENT_NOT_ACTIVE', '未找到该 intent 当前 active attached 的托管派单（需先 armament_attach 建立有效租约后再申请浏览器会话）。', 409)
    }

    const isWorkerRole = String(input.callerRole || input.caller || '').toLowerCase() === 'worker'
    const limit = isWorkerRole ? 3 : 10
    const windowMs = 60_000
    if (!(this._browserTicketRate instanceof Map)) this._browserTicketRate = new Map()
    const rateKey = `${run.childId || run.sessionId || run.intentId}:${isWorkerRole ? 'worker' : 'planner'}`
    const nowMs = Date.now()
    const stamps = (this._browserTicketRate.get(rateKey) || []).filter(ts => nowMs - ts < windowMs)
    if (stamps.length >= limit) {
      this._browserTicketRate.set(rateKey, stamps)
      throw new BridgeError('BROWSER_TICKET_RATE_LIMIT', `浏览器票据申请过于频繁（60s 内最多 ${limit} 次），请稍后重试。`, 429)
    }
    stamps.push(nowMs)
    this._browserTicketRate.set(rateKey, stamps)

    const targetPath = resolve(String(target || run.targetPath || ''))
    if (!targetPath || !existsSync(targetPath)) {
      throw new BridgeError('TARGET_NOT_FOUND', '目标目录不存在，无法创建受管浏览器会话。', 404)
    }
    const recorder = this._readRecorderState(targetPath)
    const mpPort = Math.floor(Number(recorder?.port || 0))
    if (!recorder || !(mpPort > 0)) {
      throw new BridgeError('MPROXY_UNAVAILABLE', '当前目标 mproxy 未处于运行状态，无法创建受管浏览器会话。', 503)
    }
    if (await this._verifyMproxyTarget(targetPath, mpPort) !== true) {
      throw new BridgeError('MPROXY_VERIFY_FAILED', '目标 mproxy __ping/target_hash 校验未通过，拒绝签发浏览器票据。', 503)
    }

    const ttl = Math.max(30, Math.min(3600, Math.floor(Number(ttlSeconds) || 600)))
    const ticket = `bt_${randomBytes(32).toString('base64url')}`
    const sessionId = `bs_${randomBytes(12).toString('hex')}`
    const bridgeKey = this._bridgeKeyForMproxy()
    if (!bridgeKey) {
      throw new BridgeError('MPROXY_BRIDGE_KEY_MISSING', '未获取到本地 mproxy bridge_key（dashboardHost.bridgeKey），无法安全注册浏览器票据。', 500)
    }

    const scopePath = join(targetPath, 'scope.json')
    let scopeObj = {}
    try { scopeObj = JSON.parse(readFileSync(scopePath, 'utf8')) } catch {}
    const hosts = Array.isArray(scopeObj.hosts) ? scopeObj.hosts : []
    const firstHostPort = String(hosts[0] || '').trim()
    const scheme = String(scopeObj.scheme || 'http').trim() || 'http'
    const targetUrl = firstHostPort ? `${scheme}://${firstHostPort}/` : String(input.url || 'about:blank')
    const targetHostOnly = (firstHostPort.split(':')[0] || '').toLowerCase()

    const regBody = JSON.stringify({
      ticket,
      intent_id: String(run.intentId || cleanIntent),
      attempt_id: String(run.attemptId || ''),
      fencing_token: String(run.fencingToken || ''),
      exp: Date.now() / 1000 + ttl,
    })
    const regRes = await this._mproxyHttpRequest(mpPort, 'POST', 'http://apf-control.internal/__ticket', {
      Host: 'apf-control.internal',
      'Content-Type': 'application/json',
      'X-APF-Bridge-Key': bridgeKey,
    }, regBody)
    if (!regRes.reachable || regRes.status !== 200 || !regRes.json?.ok) {
      throw new BridgeError('BROWSER_TICKET_REGISTER_FAILED', `mproxy 票据注册失败（status=${regRes.status}），已中止会话创建。`, 502)
    }

    const tempDir = await mkdtemp(join(tmpdir(), 'apf-browser-'))
    const userDataDir = join(tempDir, 'profile')
    const extDir = join(tempDir, 'ext')
    await mkdir(userDataDir, { recursive: true })
    await mkdir(extDir, { recursive: true })

    const caPath = recorder.ca_cert && existsSync(recorder.ca_cert)
      ? recorder.ca_cert
      : join(targetPath, 'inventory', 'proxy-logs', 'mitm-conf', 'mitmproxy-ca-cert.pem')
    let spki = ''
    try {
      const cert = new X509Certificate(readFileSync(caPath))
      spki = createHash('sha256').update(cert.publicKey.export({ type: 'spki', format: 'der' })).digest('base64')
    } catch (e) {
      await this._revokeTicketQuietly(mpPort, bridgeKey, ticket)
      await rm(tempDir, { recursive: true, force: true }).catch(() => {})
      throw new BridgeError('MPROXY_CA_UNAVAILABLE', `读取项目 mproxy CA 证书失败，无法做 SPKI 固定：${e?.message || e}`, 500)
    }

    const manifest = {
      manifest_version: 3,
      name: 'APF Armament Ephemeral Ticket',
      version: '1.0.0',
      permissions: ['declarativeNetRequest'],
      host_permissions: targetHostOnly ? [`http://${targetHostOnly}/*`, `https://${targetHostOnly}/*`] : [],
      background: { service_worker: 'background.js' },
    }
    const bgScript = [
      `const TICKET = ${JSON.stringify(ticket)};`,
      `const TARGET_HOST = ${JSON.stringify(targetHostOnly)};`,
      'const RULE_ID = 1;',
      'chrome.declarativeNetRequest.updateSessionRules({',
      '  removeRuleIds: [RULE_ID],',
      '  addRules: [{',
      '    id: RULE_ID,',
      '    priority: 1,',
      '    action: { type: "modifyHeaders", requestHeaders: [{ operation: "set", header: "X-APF-Session-Ticket", value: TICKET }] },',
      '    condition: {',
      '      urlFilter: "||" + TARGET_HOST + "/",',
      '      resourceTypes: ["main_frame", "sub_frame", "xmlhttprequest", "script", "stylesheet", "image", "font", "other"]',
      '    }',
      '  }]',
      '});',
      '',
    ].join('\n')
    await writeFile(join(extDir, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf8')
    await writeFile(join(extDir, 'background.js'), bgScript, 'utf8')

    const args = [
      `--user-data-dir=${userDataDir}`,
      `--proxy-server=http://127.0.0.1:${mpPort}`,
      `--load-extension=${extDir}`,
      `--disable-extensions-except=${extDir}`,
      '--no-first-run',
      '--no-default-browser-check',
      `--ignore-certificate-errors-spki-list=${spki}`,
      targetUrl,
    ]
    let child = null
    if (launchBrowser !== false) {
      const exe = browserExe || String(input.executablePath || '').trim() || 'chrome'
      const spawner = typeof spawnImpl === 'function' ? spawnImpl : spawn
      child = spawner(exe, args, { stdio: 'ignore', windowsHide: true })
    }
    if (!(this._managedBrowsers instanceof Map)) this._managedBrowsers = new Map()
    this._managedBrowsers.set(sessionId, {
      session_id: sessionId, ticket, temp_dir: tempDir, user_data_dir: userDataDir, extension_dir: extDir,
      child, intent_id: String(run.intentId || cleanIntent), target_dir: targetPath, port: mpPort, bridge_key: bridgeKey,
      exp: Date.now() / 1000 + ttl,
    })
    this._touchMproxyActivity(targetPath, { browserDelta: 1 })
    return {
      ok: true,
      session_id: sessionId,
      ticket,
      url: targetUrl,
      ttl_seconds: ttl,
      expires_in: ttl,
      temp_dir: tempDir,
      user_data_dir: userDataDir,
      extension_dir: extDir,
      pid: child?.pid || 0,
    }
  }

  async _revokeTicketQuietly(port, bridgeKey, ticket) {
    try {
      await this._mproxyHttpRequest(port, 'DELETE',
        `http://apf-control.internal/__ticket?ticket=${encodeURIComponent(String(ticket || ''))}`, {
          Host: 'apf-control.internal',
          'X-APF-Bridge-Key': String(bridgeKey || ''),
        })
    } catch {}
  }

  async closeBrowserSession(input = {}) {
    const sid = typeof input === 'string' ? input : String(input?.session_id || input?.id || '')
    const storeMap = this._managedBrowsers
    if (!(storeMap instanceof Map) || !storeMap.has(sid)) {
      return { ok: true, session_id: sid, already_closed: true }
    }
    const entry = storeMap.get(sid)
    await this._revokeTicketQuietly(entry.port, entry.bridge_key || this._bridgeKeyForMproxy(), entry.ticket)
    try {
      if (entry.child && typeof entry.child.kill === 'function') entry.child.kill('SIGKILL')
    } catch {}
    const dirToRemove = entry.temp_dir
    for (let attempt = 0; attempt < 8; attempt += 1) {
      try {
        await rm(dirToRemove, { recursive: true, force: true, maxRetries: 4, retryDelay: 30 })
        if (!existsSync(dirToRemove)) break
      } catch {}
      await new Promise(r => setTimeout(r, 40 * (attempt + 1)))
    }
    storeMap.delete(sid)
    this._touchMproxyActivity(entry.target_dir, { browserDelta: -1 })
    return { ok: true, session_id: sid, removed_temp_dir: !existsSync(dirToRemove) }
  }

  /** 便携 Worker 统一执行入口：自动注入 mproxy 代理、CA 与当前派单租约头。 */
  async dshExec({ target = '', sessionId, agent, script = '', cwd = '', timeoutMs = 120000 } = {}) {
    const worker = this.cleanDshAgent(agent)
    const run = this._findDshWorkerRun({ sessionId, agent: worker })
    if (!run || run.status !== 'running') {
      throw new BridgeError('WORKER_NOT_FOUND', '未找到当前运行中的托管 Worker 派单记录；armament_exec 只能由已派发的 Worker 调用。', 409)
    }
    if (run.assignmentClosed) {
      throw new BridgeError('ASSIGNMENT_STALE', '当前派单已关闭/隔离/重派（assignmentClosed），禁止继续使用旧派单执行脚本；请等待 Planner 重新 attach。', 409)
    }
    let targetPath = text(run.targetPath, 1000).trim()
    if (!targetPath || !existsSync(targetPath)) {
      const triedPath = targetPath || '(空)'
      let healNote = ''
      try {
        const resolved = run.target
          ? await this.resolveTarget(run.target, { sessionId })
          : await this.resolveCallerTarget(target || '', { sessionId, agent: worker })
        if (resolved?.path && existsSync(resolved.path)) {
          run.targetPath = resolved.path
          if (!run.target && resolved.name) run.target = resolved.name
          targetPath = resolved.path
          void this._saveDshWorkers()
        } else {
          healNote = `；重新解析结果仍不存在：${resolved?.path || '(空)'}`
        }
      } catch (healErr) {
        healNote = `；重新解析失败：${String(healErr?.message ?? healErr)}`
      }
      if (!targetPath || !existsSync(targetPath)) {
        throw new BridgeError('TARGET_NOT_FOUND',
          `当前派单目标目录不存在，无法执行 armament_exec（target=${run.target || '未知'}，记录路径=${triedPath}${healNote}）。`, 404)
      }
    }
    run.targetPath = targetPath
    if (String(target || '').trim()) {
      const resolved = await this.resolveCallerTarget(target, { sessionId, agent: worker })
      const same = process.platform === 'win32'
        ? resolve(resolved.path).toLowerCase() === resolve(run.targetPath).toLowerCase()
        : resolve(resolved.path) === resolve(run.targetPath)
      if (!same) {
        throw new BridgeError('TARGET_SCOPE_MISMATCH', `armament_exec 的目标 ${resolved.name} 与当前派单目标 ${run.target} 不一致，拒绝执行。`, 403)
      }
    }
    const scriptText = String(script ?? '')
    if (!scriptText.trim()) {
      throw new BridgeError('INVALID_PARAMS', 'script 不能为空。', 400)
    }
    const attached = run.assignmentState === 'attached'
    if (attached && !(run.fencingToken && run.attemptId && run.intentId)) {
      throw new BridgeError('FENCING_TOKEN_UNAVAILABLE', '当前派单缺少内存中的 fencing 凭据（插件重启或旧版本 attach）；请重新调用 armament_attach 获取凭据后再执行目标请求，或联系 Planner 重派。', 409)
    }

    // 确保 mproxy 可用；先读取当前项目代理地址供 hasProxyBypass 比对 allowedProxyUrl。
    let proxyInfo = this._outboundProxyInfo(run.targetPath)
    let recorder = this._readRecorderState(run.targetPath)
    const initialPort = Math.floor(Number(proxyInfo?.activeProxyPort || recorder?.port || 0))
    const proxyUrl = initialPort > 0
      ? `http://${recorder?.host || '127.0.0.1'}:${initialPort}`
      : ''
    if (hasProxyBypass(scriptText, { allowedProxyUrl: proxyUrl })) {
      throw new BridgeError('PROXY_BYPASS_DENIED', '检测到绕过代理的写法（--noproxy / -NoProxy / 指向非本项目的显式代理 / 清空代理变量 / NO_PROXY 非空豁免 / proxies={}）；armament_exec 已自动注入代理与租约头，删除绕过参数后重试。', 400)
    }
    if (!proxyInfo.activeProxyForTarget || !proxyInfo.activeProxyPort || !recorder) {
      const tooling = await this._resolveTooling(this.workspaceDir)
      const captureScript = join(this.frameworkDir, 'capture.py')
      await this._ensureCaptureViaTool(run.targetPath, {
        python: tooling.python, captureScript, cwd: run.targetPath,
      })
      proxyInfo = this._outboundProxyInfo(run.targetPath)
      recorder = this._readRecorderState(run.targetPath)
      if (!proxyInfo.activeProxyForTarget || !proxyInfo.activeProxyPort || !recorder) {
        throw new BridgeError('MPROXY_UNAVAILABLE', 'mproxy 未处于运行状态，无法执行需要旁路采集的目标命令。', 503)
      }
    }

    // mproxy 真伪校验：activeProxyForTarget 只是元数据，必须通过 __ping magic 与 target_hash 核验（拒绝假 mproxy）。
    const verifyPort = Math.floor(Number(proxyInfo.activeProxyPort || recorder?.port || 0))
    let verifiedMp = verifyPort > 0 ? await this._verifyMproxyTarget(run.targetPath, verifyPort) : false
    if (!verifiedMp) {
      const portMismatch = Boolean(recorder && Number(recorder.port || 0) > 0
        && verifyPort > 0 && Number(recorder.port) !== verifyPort)
      const portBusy = verifyPort > 0 && await this._tcpReachable('127.0.0.1', verifyPort, 600)
      let pingNow = null
      try { pingNow = verifyPort > 0 ? await this._mproxyPing(verifyPort) : null } catch {}
      const leaseMismatch = this._mproxyPingLooksLeaseMismatch(pingNow, run.targetPath)
      if (leaseMismatch || portMismatch || portBusy) {
        let tooling = { python: '', captureScript: join(this.frameworkDir || PACKAGE_ROOT || '', 'capture.py') }
        try { tooling = await this._resolveTooling(this.workspaceDir) } catch {}
        if (leaseMismatch) {
          // 旧实例/无钥匙 mproxy 的 __ping 也会成功，但所有已签名租约会被它 409 拒掉；
          // 先停掉该实例，再交给 ensure 用当前实例的 lease_key 重建。
          try {
            await this._runTool(tooling.python || '', [
              tooling.captureScript || join(this.frameworkDir || PACKAGE_ROOT || '', 'capture.py'),
              '--target', run.targetPath, 'stop',
            ], this.projectTimeoutMs, {
              cwd: run.targetPath, code: 'CAPTURE_RESTART_FAILED', label: '重启 mproxy 失败',
            })
          } catch {}
          await new Promise(resolveP => setTimeout(resolveP, 200))
        }
        try {
          await this._ensureCaptureViaTool(run.targetPath, {
            python: tooling.python || '', captureScript: tooling.captureScript || join(this.frameworkDir || PACKAGE_ROOT || '', 'capture.py'),
            cwd: run.targetPath,
          })
        } catch {}
        proxyInfo = this._outboundProxyInfo(run.targetPath)
        recorder = this._readRecorderState(run.targetPath)
        const retryPort = Math.floor(Number(proxyInfo?.activeProxyPort || 0))
        verifiedMp = retryPort > 0 ? await this._verifyMproxyTarget(run.targetPath, retryPort) : false
        if (!verifiedMp) {
          let pingRetry = null
          try { pingRetry = retryPort > 0 ? await this._mproxyPing(retryPort) : null } catch {}
          if (leaseMismatch || this._mproxyPingLooksLeaseMismatch(pingRetry, run.targetPath)) {
            throw new BridgeError('MPROXY_LEASE_KEY_MISMATCH',
              `当前 mproxy 进程未持有本实例的租约密钥（lease_ready=${pingRetry?.lease_ready === true}，重启后仍不匹配），所有已签名租约会被 409 拒绝；请确认没有其他进程占用端口 ${retryPort} 后重试。`, 503)
          }
          throw new BridgeError('MPROXY_VERIFY_FAILED', '当前端口非本项目真实 mproxy（__ping/target_hash 校验失败），已拒绝下发执行脚本。', 503)
        }
      }
    }

    const runtime = await this._portableRuntime()
    if (!runtime.ok) {
      throw new BridgeError('PORTABLE_RUNTIME_INCOMPLETE', `portable 运行时不可用：缺少 ${(runtime.missing || []).join('、') || 'bash/python/mitmdump'}；请运行 scripts/install-portable-runtime.ps1 安装便携运行时。`, 503)
    }

    const activeProxyUrl = `http://${recorder.host || '127.0.0.1'}:${Math.floor(Number(recorder.port))}`
    const caCert = (recorder.ca_cert_compat && existsSync(recorder.ca_cert_compat))
      ? recorder.ca_cert_compat
      : (recorder.ca_cert && existsSync(recorder.ca_cert) ? recorder.ca_cert : '')
    const headers = attached
      ? {
          'X-APF-Intent': run.intentId,
          'X-APF-Attempt': run.attemptId,
          'X-APF-Fencing': run.fencingToken,
        }
      : {}
    let out
    const execCtl = new AbortController()
    const execHandle = { child: null, controller: execCtl, startedAt: Date.now() }
    let handleSet = ACTIVE_DSH_EXEC_HANDLES.get(run)
    if (!handleSet) {
      handleSet = new Set()
      ACTIVE_DSH_EXEC_HANDLES.set(run, handleSet)
    }
    handleSet.add(execHandle)
    let execActivityMarked = false
    try {
      if (run.assignmentClosed) {
        throw new BridgeError('ASSIGNMENT_STALE', '当前派单在执行前已关闭，拒绝继续下发。', 409)
      }
      // mproxy 空闲看门狗：在途 exec 期间视为忙，避免长命令执行中途被自动停掉。
      this._touchMproxyActivity(run.targetPath, { execDelta: 1, markExec: true })
      execActivityMarked = true
      out = await executePortableScript({
        runtime,
        script: scriptText,
        cwd,
        targetPath: run.targetPath,
        proxy: { proxyUrl: activeProxyUrl, caCert },
        headers,
        timeoutMs,
        frameworkDir: this.frameworkDir,
        env: process.env,
        platform: process.platform,
        onSpawn: (child) => { execHandle.child = child },
        signal: execCtl.signal,
      })
    } catch (error) {
      if (error instanceof PortableExecError) {
        throw new BridgeError(error.code || 'PORTABLE_EXEC_FAILED', error.message, error.status || 400)
      }
      throw error
    } finally {
      if (execActivityMarked) this._touchMproxyActivity(run.targetPath, { execDelta: -1 })
      handleSet.delete(execHandle)
      if (handleSet.size === 0) ACTIVE_DSH_EXEC_HANDLES.delete(run)
    }
    return {
      ...out,
      target: run.target,
      intent_id: run.intentId || '',
      attached,
      note: attached
        ? (run.assignmentClosed ? '派单执行期间已被关闭，本次执行上下文已作废。' : '')
        : '当前派单尚未 attach：已注入 mproxy 代理但未注入租约头，仅适合本地自检命令；发往目标的请求会被 mproxy 拒绝（409 FENCING_REQUIRED）。请先调用 armament_attach。',
    }
  }

  /** 关闭/隔离/requeue Planner 派单；不会自动回到可抢池。 */
  async dshCloseAssignment({ target, intentId, assignmentId = '', mode = 'quarantined',
                              reason = '', actor = 'dsh-armament', sessionId } = {}) {
    const id = this.cleanDshIntent(intentId)
    const modeS = text(mode || 'quarantined', 20).trim().toLowerCase()
    if (!['open', 'quarantined', 'requeue'].includes(modeS)) {
      throw new BridgeError('INVALID_PARAMS', 'mode 只允许 open/quarantined/requeue', 400)
    }
    const aid = text(assignmentId, 120)
    const run = this._findDshWorkerRun({ sessionId, assignmentId: aid })
    const resolved = await this.resolveTarget(target || run?.target || '', { sessionId })
    const result = await this._dshWrite(resolved.path, '/api/dsh/assignment', {
      target: resolved.path,
      intent_id: id,
      assignment_id: aid,
      mode: modeS,
      reason: text(reason, 500),
      actor: text(actor, 120) || 'dsh-armament',
    }, { target: resolved.name, action: 'dsh_assignment_close', intent_id: id,
         assignment_id: aid, mode: modeS })
    if (result.ok !== false) {
      // 关闭/隔离/requeue 成功后，该 assignment 已结束：记录终态并标记 closed，
      // 避免插件重启时把已 requeue（或已退回 open）的旧派单误判为遗留 running 再隔离。
      // requeue 常由 Router 以空 assignment_id 调用，需按 intent_id 同步旧 run。
      const matched = [...this._dshWorkers.values()].filter(candidate => (
        candidate.assignmentId && (aid ? candidate.assignmentId === aid : id && candidate.intentId === id)
      ))
      if (run && run.assignmentId && !matched.includes(run)) matched.push(run)
      for (const candidate of matched) {
        candidate.assignmentState = modeS === 'quarantined' ? 'quarantined' : 'open'
        candidate.assignmentClosed = true
        // 从插件内存抹除旧租约 token；尽力通知宿主 dispose/interrupt 对应子代理（异步不阻塞 close 返回）。
        candidate.fencingToken = ''
        try {
          const subHandle = this._dshWorkerHandles && typeof this._dshWorkerHandles.get === 'function'
            ? this._dshWorkerHandles.get(candidate.childId) : null
          const fn = subHandle && typeof subHandle.dispose === 'function'
            ? subHandle.dispose
            : (subHandle && typeof subHandle.interrupt === 'function' ? subHandle.interrupt : null)
          if (fn) void Promise.resolve(fn.call(subHandle)).catch(() => {})
        } catch {}
      }
      // 联动终止被关闭派单名下仍在执行的 dshExec 子进程树（同步等待回收完成再返回）。
      const targetsToAbort = new Set(matched)
      if (run) targetsToAbort.add(run)
      for (const targetRun of targetsToAbort) {
        const handles = ACTIVE_DSH_EXEC_HANDLES.get(targetRun)
        if (!handles || !handles.size) continue
        for (const handle of [...handles]) {
          try { handle.controller?.abort() } catch {}
          try { if (handle.child) killPortableProcessTreeSync(handle.child, process.platform, true) } catch {}
          handles.delete(handle)
        }
      }
      if (matched.length) void this._saveDshWorkers()
    }
    return {
      ok: result.ok !== false,
      target: resolved.name,
      intent_id: text(result.intent_id ?? id, 120),
      assignment_id: text(result.assignment_id ?? aid ?? '', 120),
      mode: modeS,
      state: text(result.state ?? '', 40),
      assignment_state: text(result.assignment_state ?? '', 30),
    }
  }

  /** Claim an Armament intent for a DSH Worker and bind its owner identity. */
  async dshClaim({ target, intentId, agent, ttl, sessionId } = {}) {
    const id = this.cleanDshIntent(intentId)
    const worker = this.cleanDshAgent(agent)
    // DSH 默认 600 秒正租约，由插件每 60 秒 heartbeat 续租；崩溃后租约自然过期可被接管。
    const lease = normalizeDshLeaseTtl(ttl)
    const resolved = await this.resolveTarget(target, { sessionId })
    const result = await this._dshWrite(resolved.path, '/api/dsh/claim', {
      target: resolved.path, intent_id: id, agent: worker, ttl: lease,
    }, { target: resolved.name, action: 'dsh_claim', intent_id: id, agent: worker })
    const run = this._findDshWorkerRun({ sessionId, agent: worker })
    if (run) {
      run.agent = worker
      run.claimed = true
      run.targetPath = resolved.path
      if (result?.intent_id || id) run.intentId = text(result?.intent_id ?? id, 120)
      run.attemptId = text(result?.attempt_id ?? '', 160)
      void this._saveDshWorkers()
    }
    this._startDshHeartbeatTimer()
    return {
      ok: result.ok !== false,
      target: resolved.name,
      intent_id: text(result.intent_id ?? id, 120),
      owner: text(result.owner ?? worker, 130),
      state: text(result.state ?? 'running', 40),
      summary: text(result.summary ?? '', 800),
      lease_until: text(result.lease_until ?? '', 60),
      ttl: num(result.ttl, lease),
      attempt_id: text(result.attempt_id ?? '', 160),
      fencing_token: text(result.fencing_token ?? '', 200),
      fencing_epoch: num(result.fencing_epoch, 0),
      used_actual: num(result.used_actual ?? result.used, 0),
      used_reported: num(result.used_reported, 0),
      quota: num(result.quota, 0),
      reconcile_warning: text(result.reconcile_warning ?? '', 500),
      message: text(result.message ?? '', 300),
    }
  }

  async dshHeartbeat({ target, intentId, agent, ttl, sessionId } = {}) {
    const id = this.cleanDshIntent(intentId)
    const worker = this.cleanDshAgent(agent)
    const lease = normalizeDshLeaseTtl(ttl)
    const resolved = await this.resolveCallerTarget(target, { sessionId, agent: worker })
    const result = await this._dshWrite(resolved.path, '/api/dsh/heartbeat', {
      target: resolved.path, intent_id: id, agent: worker, ttl: lease,
    }, { target: resolved.name, action: 'dsh_heartbeat', intent_id: id, agent: worker })
    return {
      ok: result.ok !== false,
      target: resolved.name,
      intent_id: text(result.intent_id ?? id, 120),
      owner: text(result.owner ?? worker, 130),
      lease_until: text(result.lease_until ?? '', 60),
      ttl: num(result.ttl, lease),
    }
  }

  /** Record evidence/fact/finding candidate through Armament's official body_api (visible in dashboard). */
  _startDshHeartbeatTimer() {
    if (this._dshHeartbeatTimer) return
    this._dshHeartbeatTimer = setInterval(() => { void this._heartbeatDshWorkers() }, 60_000)
    if (typeof this._dshHeartbeatTimer.unref === 'function') this._dshHeartbeatTimer.unref()
  }

  async _heartbeatDshWorkers() {
    if (!this.allowControl || this._dshHeartbeatBusy) return
    this._dshHeartbeatBusy = true
    try {
      for (const run of this._dshWorkers.values()) {
        if (run.status !== 'running' || !run.claimed || !run.intentId || !run.targetPath || !run.agent) continue
        try {
          await this._requestJson('/api/dsh/heartbeat', {
            method: 'POST',
            bridge: true,
            body: { target: run.targetPath, intent_id: run.intentId, agent: run.agent, ttl: DSH_DEFAULT_LEASE_TTL },
          })
        } catch {
          // 心跳失败不打断 Worker；下一轮或 finish 时再收口。
        }
      }
    } finally {
      this._dshHeartbeatBusy = false
    }
  }

  /** Planner 派单 watchdog：attach 超时不再自动回 open，而是隔离并等待显式 requeue。 */
  _startDshWatchdogTimer() {
    if (this._dshWatchdogTimer) return
    this._dshWatchdogTimer = setInterval(() => {
      void this._checkDshSpawnDeadlines().catch((error) => {
        this.logger?.warn?.(`dsh-armament: 派单 watchdog 失败：${text(error?.message ?? error, 300)}`)
      })
    }, DSH_WATCHDOG_INTERVAL_MS)
    if (typeof this._dshWatchdogTimer.unref === 'function') this._dshWatchdogTimer.unref()
  }

  async _checkDshSpawnDeadlines() {
    if (!this.allowControl) return
    const now = Date.now()
    for (const run of this._dshWorkers.values()) {
      if (run.status !== 'running' || !run.assignmentId || run.claimed) continue
      if (!run.spawnDeadline || now < run.spawnDeadline) continue
      run.status = 'lost'
      run.stopReason = 'spawn_attach_timeout'
      run.settledAt = now
      const handle = this._dshWorkerHandles.get(run.childId)
      this._dshWorkerHandles.delete(run.childId)
      // 不确定 Worker 是否已启动：尽力中断/回收宿主句柄，随后把意图隔离。
      for (const fn of [handle?.dispose, handle?.interrupt]) {
        if (typeof fn !== 'function') continue
        try { await Promise.resolve(fn.call(handle)) } catch { /* best effort */ }
      }
      void this._saveDshWorkers()
      await this._releaseDshRunIntent(
        run, 'Worker 在 attach 截止时间内未绑定派单，转入隔离待确认', 'quarantined')
      try {
        if (run.conversationId && typeof this.autoDispatch?.notifyWorkerFinished === 'function') {
          await this.autoDispatch.notifyWorkerFinished({
            sessionId: run.conversationId,
            target: run.target,
            worker: {
              name: run.name || run.childId,
              child_id: run.childId,
              intent_id: run.intentId,
              state: 'spawn_timeout',
              verdict: '',
              reason: 'Worker 未在截止时间内 attach，意图已隔离；确认后由 Planner 显式 requeue 重派',
              summary: '',
              evidence_count: 0,
            },
          })
        }
      } catch (error) {
        this.logger?.warn?.(`dsh-armament: 上报 spawn_timeout 失败：${text(error?.message ?? error, 300)}`)
      }
    }
  }
  async noteDshUsage({ agent, sessionId, tool, count = 1, method = 'GET', url = '', status, note = '' } = {}) {
    const worker = this.cleanDshAgent(agent)
    const run = this._findDshWorkerRun({ sessionId, agent: worker })
    if (!run || !run.intentId || !run.claimed) return { ok: false, skipped: 'no-claimed-intent' }
    const targetPath = text(run.targetPath || '', 500).trim()
    if (!targetPath) return { ok: false, skipped: 'no-target-path' }
    const owner = text(run.agent || worker, 130).trim()
    const n = Math.max(1, Math.min(50, Math.floor(num(count, 1) || 1)))
    const result = await this._dshWrite(targetPath, '/api/dsh/usage', {
      target: targetPath,
      intent_id: run.intentId,
      agent: owner,
      count: n,
      method: text(method || 'GET', 12).toUpperCase() || 'GET',
      url: text(url || '', 900),
      status: Number.isFinite(Number(status)) ? Number(status) : null,
      via: text(tool || 'dsh', 60) || 'dsh',
      note: text(note || '', 300),
      ...(run.attemptId ? { attempt_id: text(run.attemptId, 160) } : {}),
    }, {
      target: run.target || '',
      action: 'dsh_usage',
      intent_id: run.intentId,
      agent: owner,
      tool: text(tool || 'dsh', 60),
      count: n,
    })
    return result
  }

  async dshRecord({ target, intentId, relatedIntentId, forceNewFinding, agent, kind, payload, sessionId, routerWrite = false } = {}) {
    const rawId = text(intentId ?? '', 120).trim()
    const id = rawId ? this.cleanDshIntent(rawId) : ''
    const rawRel = text(relatedIntentId ?? '', 120).trim()
    const relId = rawRel ? this.cleanDshIntent(rawRel) : ''
    // Worker 回写必须携带自己的 intent_id（服务端仍做 owner 校验）；只有 Router 的
    // finding_record / finding_verify 工具会显式带 routerWrite=true 走无 intent 归因写通道。
    if (!id && !routerWrite) {
      throw new BridgeError('INTENT_REQUIRED', '缺少 intent_id：Worker 回写必须携带已绑定的意图 id', 400)
    }
    const worker = this.cleanDshAgent(agent)
    let k = text(kind ?? 'evidence', 20).trim().toLowerCase()
    if (k === 'find') k = 'finding'
    if (!['evidence', 'fact', 'finding'].includes(k)) {
      throw new BridgeError('INVALID_PARAMS', 'kind 只允许 evidence、fact 或 finding', 400)
    }
    const data = obj(payload)
    const title = text(data.title, 300).trim()
    const summary = text(data.summary ?? data.note, 4000).trim()
    if (!title) throw new BridgeError('INVALID_PARAMS', 'armament_record 需要 title', 400)
    if (!summary) throw new BridgeError('INVALID_PARAMS', 'armament_record 需要 summary', 400)
    const cleanPayload = { ...data, title, summary }
    if (k === 'finding') {
      // 候选阶段只能写 open_proof_gap；确认必须由 Verifier 独立复核（armament_finding_verify）。
      cleanPayload.status = 'open_proof_gap'
      const refs = Array.isArray(cleanPayload.evidence)
        ? cleanPayload.evidence
        : (Array.isArray(cleanPayload.evidence_refs) ? cleanPayload.evidence_refs : [])
      cleanPayload.evidence = refs.map(v => text(v, 300).trim().replace(/\\/g, '/')).filter(Boolean).slice(0, 20)
      delete cleanPayload.evidence_refs
    }
    if (JSON.stringify(cleanPayload).length > 12000) {
      throw new BridgeError('INVALID_PARAMS', 'payload 过大（上限 12000 字符），请精简后再记录', 400)
    }
    const resolved = await this.resolveCallerTarget(target, { sessionId, agent: worker })
    const result = await this._dshWrite(resolved.path, '/api/dsh/record', {
      target: resolved.path, intent_id: id, related_intent_id: relId,
      ...(routerWrite && !id ? { router_write: true } : {}),
      force_new_finding: Boolean(forceNewFinding),
      agent: worker, agent_pid: process.pid, kind: k, payload: cleanPayload,
    }, { target: resolved.name, action: 'dsh_record', intent_id: id, related_intent_id: relId, agent: worker, kind: k })
    return {
      ok: result.ok !== false,
      target: resolved.name,
      intent_id: text(result.intent_id ?? id, 120),
      related_intent_id: text(result.related_intent_id ?? relId, 120),
      kind: text(result.kind ?? k, 20),
      evidence_id: text(result.evidence_id ?? '', 120),
      finding_id: text(result.finding_id ?? (k === 'finding' ? result.evidence_id : '') ?? '', 120),
      duplicate_of: text(result.duplicate_of ?? '', 120),
      merged: Boolean(result.merged),
      evidence_ref: text(result.evidence_ref ?? '', 300),
      graph_state: text(result.graph_state ?? '', 40),
      downgraded: text(result.downgraded ?? '', 80),
    }
  }

  /**
   * View / validate / set / reset the target-level vulnerability standard
   * (`<target>/vuln-standard.json`). Built-in default is the Armament DSH standard;
   * users may supply their own JSON definition (overlay on the default).
   */
  async dshStandard({ target, action = 'show', standard, by = 'user', sessionId } = {}) {
    const act = text(action ?? 'show', 20).trim().toLowerCase()
    if (!['show', 'validate', 'set', 'reset'].includes(act)) {
      throw new BridgeError('INVALID_PARAMS', 'action 只允许 show / validate / set / reset', 400)
    }
    let payload
    if (act === 'validate' || act === 'set') {
      if (standard === undefined || standard === null || standard === '') {
        throw new BridgeError('INVALID_PARAMS', `${act} 需要提供标准 JSON（standard）或 standard_file`, 400)
      }
      if (typeof standard === 'string') {
        try {
          payload = JSON.parse(standard)
        } catch {
          throw new BridgeError('INVALID_STANDARD', '标准 JSON 无法解析，请检查引号/逗号/花括号', 400)
        }
      } else if (typeof standard === 'object' && !Array.isArray(standard)) {
        payload = standard
      } else {
        throw new BridgeError('INVALID_PARAMS', '标准必须是 JSON 对象', 400)
      }
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        throw new BridgeError('INVALID_PARAMS', '标准必须是 JSON 对象', 400)
      }
    }
    const resolved = await this.resolveTarget(target, { sessionId })
    const actor = text(by ?? 'user', 80).trim() || 'user'
    const result = await this._dshWrite(resolved.path, '/api/dsh/standard', {
      target: resolved.path,
      action: act,
      ...(payload !== undefined ? { standard: payload } : {}),
      by: actor,
    }, { target: resolved.name, action: 'dsh_standard', standard_action: act, by: actor })
    return {
      ok: result.ok !== false,
      target: resolved.name,
      action: text(result.action ?? act, 30),
      valid: result.valid !== undefined ? Boolean(result.valid) : undefined,
      errors: arr(result.errors).map(x => text(x, 500)).filter(Boolean),
      removed: result.removed !== undefined ? Boolean(result.removed) : undefined,
      standard: obj(result.standard),
    }
  }

  /**
   * Confirm/dismiss/inconclusive a finding candidate using the framework's
   * Verifier role receipt and body.py verify --evidence flow. Never returns the
   * short-lived role token or prints it in errors.
   */
  async dshVerifyFinding({ target, findingId, by, result, evidence, note, severity, relatedIntentId, sessionId } = {}) {
    const fid = text(findingId, 160).trim()
    const rawRel = text(relatedIntentId ?? '', 120).trim()
    const relId = rawRel ? this.cleanDshIntent(rawRel) : ''
    if (!fid) throw new BridgeError('INVALID_PARAMS', '缺少 finding_id', 400)
    const verdict = text(result, 20).trim().toLowerCase()
    if (!['confirm', 'dismiss', 'inconclusive'].includes(verdict)) {
      throw new BridgeError('INVALID_PARAMS', 'result 只允许 confirm、dismiss 或 inconclusive', 400)
    }
    const refs = (Array.isArray(evidence) ? evidence : (evidence ? [evidence] : []))
      .map(v => text(v, 300).trim().replace(/\\/g, '/'))
      .filter(Boolean)
    if (!refs.length) throw new BridgeError('INVALID_PARAMS', '复核需要至少一条独立证据路径 evidence', 400)
    for (const ref of refs) {
      if (ref.startsWith('/') || ref.split('/').includes('..')) {
        throw new BridgeError('INVALID_PARAMS', 'evidence 必须是目标目录内的相对路径', 400)
      }
    }
    const sev = text(severity ?? '', 20).trim().toLowerCase()
    if (sev && !['critical', 'high', 'medium', 'low', 'info'].includes(sev)) {
      throw new BridgeError('INVALID_PARAMS', 'severity 只允许 critical/high/medium/low/info', 400)
    }
    const resolved = await this.resolveTarget(target, { sessionId })
    const list = await this.targets()
    const { bodyPath, python } = await this._resolveTooling(list.workspace || '')
    let token = ''
    let verifierAgent = ''
    try {
      const cached = this._verifierSessions.get(resolved.path)
      let verifier = cached
      if (!verifier?.token) {
        const fresh = await this._rotateAndHello(bodyPath, python, resolved.path, 'Verifier')
        verifier = { token: fresh.token, agent: fresh.agent || 'Verifier' }
        this._verifierSessions.set(resolved.path, verifier)
      }
      token = verifier.token
      verifierAgent = verifier.agent || 'Verifier'
      const buildArgs = (tok, ag) => {
        const list = [
          bodyPath, '--target', resolved.path, '--role', 'Verifier', '--role-token', tok,
          ...(ag ? ['--agent', ag] : []),
          'verify', '--finding', fid,
          '--by', text(by ?? '', 80).trim() || ag || 'Verifier',
          '--result', verdict,
        ]
        for (const ref of refs) list.push('--evidence', ref)
        if (note) list.push('--note', text(note, 2000))
        if (sev) list.push('--severity', sev)
        if (relId) list.push('--related-intent-id', relId)
        return list
      }
      let run
      try {
        run = await this._runTool(python, buildArgs(token, verifier.agent), this.projectTimeoutMs, {
          cwd: resolved.path, code: 'VERIFY_FAILED', label: 'Verifier 复核失败',
          env: { BODY_ROLE_PID: 'self' },
        })
      } catch (firstError) {
        // 角色收据可能被其他进程重签：丢弃缓存并重新签一次再试。
        if (cached) {
          this._verifierSessions.delete(resolved.path)
          const fresh = await this._rotateAndHello(bodyPath, python, resolved.path, 'Verifier')
          verifier = { token: fresh.token, agent: fresh.agent || 'Verifier' }
          this._verifierSessions.set(resolved.path, verifier)
          token = verifier.token
          verifierAgent = verifier.agent || 'Verifier'
          run = await this._runTool(python, buildArgs(token, verifier.agent), this.projectTimeoutMs, {
            cwd: resolved.path, code: 'VERIFY_FAILED', label: 'Verifier 复核失败',
            env: { BODY_ROLE_PID: 'self' },
          })
        } else {
          throw firstError
        }
      }
      const parsed = parseJsonLoose(run.stdout)
      if (!parsed?.ok) {
        const reason = parsed?.reason || parsed?.error || parsed?.message || 'verify 未返回 ok'
        const hint = /不得共用 Worker 证据路径/.test(reason)
          ? '；请改用 repro_summary 生成 Verifier 独立复核证据，或传 Verifier 自己名下的证据路径，不要复用 Worker 原始证据路径'
          : ''
        throw new BridgeError('VERIFY_FAILED', redactSecret(`Verifier 复核失败：${reason}${hint}`, token), 400)
      }
      await this._audit({
        kind: 'finding_verify', ok: true, actor: 'armament-router', target: resolved.name,
        finding_id: text(parsed.finding_id ?? fid, 160), result: verdict,
        db_status: text(parsed.db_status ?? '', 40), agent: verifierAgent,
        related_intent_id: relId,
      })
      const verification = obj(parsed.verification)
      return {
        ok: true,
        target: resolved.name,
        finding_id: text(parsed.finding_id ?? fid, 160),
        related_intent_id: relId,
        result: verdict,
        db_status: text(parsed.db_status ?? '', 40),
        verification_proof: text(verification.independence_proof ?? '', 40),
        verifier_agent: text(verification.verifier_agent ?? verifierAgent, 80),
        goals_closed: arr(parsed.goals_closed).map(g => text(g, 120)),
      }
    } catch (error) {
      if (error instanceof BridgeError) throw error
      throw new BridgeError('VERIFY_FAILED', redactSecret(`Verifier 复核失败：${error?.message ?? error}`, token), 400)
    }
  }

  async dshFinish({ target, intentId, agent, state, verdict, reason, evidence, tried, remaining, blockedBy, summary, coverageRefs, sessionId } = {}) {
    const id = this.cleanDshIntent(intentId)
    const worker = this.cleanDshAgent(agent)
    const st = text(state ?? 'done', 20).trim().toLowerCase()
    if (!['done', 'exhausted', 'blocked', 'stopped'].includes(st)) {
      throw new BridgeError('INVALID_PARAMS', 'state 只允许 done/exhausted/blocked/stopped', 400)
    }
    const vd = text(verdict ?? '', 40).trim().toLowerCase()
    if (vd && !['confirmed', 'ruled_out', 'open_proof_gap'].includes(vd)) {
      throw new BridgeError('INVALID_PARAMS', 'verdict 只允许 confirmed/ruled_out/open_proof_gap', 400)
    }
    const refs = (Array.isArray(evidence) ? evidence : (evidence ? [evidence] : []))
      .map(v => text(v, 300).trim().replace(/\\/g, '/'))
      .filter(Boolean)
      .slice(0, 20)
    for (const ref of refs) {
      if (ref.startsWith('/') || ref.split('/').includes('..')) {
        throw new BridgeError('INVALID_PARAMS', 'evidence 引用必须是目标目录内的相对路径', 400)
      }
    }
    const triedList = (Array.isArray(tried) ? tried : (tried ? String(tried).split(/[\n,，]+/) : []))
      .map(v => text(v, 300).trim()).filter(Boolean).slice(0, 20)
    const covList = (Array.isArray(coverageRefs) ? coverageRefs : (coverageRefs ? String(coverageRefs).split(/[\n,，]+/) : []))
      .map(v => text(v, 300).trim()).filter(Boolean).slice(0, 50)
    const resolved = await this.resolveCallerTarget(target, { sessionId, agent: worker })
    const result = await this._dshWrite(resolved.path, '/api/dsh/finish', {
      target: resolved.path,
      intent_id: id,
      agent: worker,
      state: st,
      verdict: vd,
      reason: text(reason ?? '', 2000),
      evidence: refs,
      tried: triedList,
      remaining: text(remaining ?? '', 1000),
      blocked_by: text(blockedBy ?? '', 500),
      summary: text(summary ?? '', 4000),
      coverage_refs: covList,
    }, { target: resolved.name, action: 'dsh_finish', intent_id: id, agent: worker, state: st })
    const out = {
      ok: result.ok !== false,
      target: resolved.name,
      intent_id: text(result.intent_id ?? id, 120),
      state: text(result.state ?? st, 40),
      verdict: text(result.verdict ?? vd, 40),
      evidence_count: num(result.evidence_count, refs.length),
      reason: text(result.reason ?? reason ?? '', 500),
      summary: text(result.summary ?? '', 4000),
      summary_source: text(result.summary_source ?? '', 20),
      remaining: text(result.remaining ?? remaining ?? '', 1000),
      coverage_refs: arr(result.coverage_refs).map(v => text(v, 300)),
      coverage_refs_requested: arr(result.coverage_refs_requested).map(v => text(v, 300)),
      coverage_unavailable: text(result.coverage_unavailable ?? '', 300),
      evidence_refs: arr(result.evidence_refs).map(v => text(v, 300)),
      router_wake: null,
    }
    // B4 快速修复：Worker 调 armament_finish 即结算其 DSH Worker 槽位，避免 slots 长期占满。
    try {
      const run = this._findDshWorkerRun({ sessionId, agent: worker })
      if (run) {
        // finish 已成功收口意图，标记派单已关闭，重启时不再把该 run 误当遗留派单补隔离。
        if (out.ok) run.assignmentClosed = true
        this.settleDshWorker(run.childId, { status: 'done', stopReason: st, release: false })
      }
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 结算 DSH Worker 失败：${text(error?.message ?? error, 300)}`)
    }
    // Worker 调 armament_finish 即视为收尾：立刻唤醒 Router 继续复核/派发，不等子代理整轮结束，也不等其它 Worker。
    try {
      const run = this._findDshWorkerRun({ sessionId, agent: worker })
      if (run?.conversationId && typeof this.autoDispatch?.notifyWorkerFinished === 'function') {
        out.router_wake = await this.autoDispatch.notifyWorkerFinished({
          sessionId: run.conversationId,
          target: resolved.name,
          worker: {
            name: run.name || run.childId,
            child_id: run.childId,
            intent_id: out.intent_id || run.intentId,
            state: out.state,
            verdict: out.verdict,
            reason: out.reason,
            summary: out.summary,
            summary_source: out.summary_source,
            coverage_refs: out.coverage_refs || [],
            coverage_unavailable: out.coverage_unavailable || '',
            remaining: out.remaining || '',
            evidence_refs: out.evidence_refs || [],
            evidence_count: out.evidence_count,
          },
        })
      }
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 唤醒 Router 失败：${text(error?.message ?? error, 300)}`)
    }
    return out
  }

  requireControl() {
    if (!this.allowControl) {
      throw new BridgeError('CONTROL_DISABLED', '当前插件配置 allowControl=false，控制动作已禁用', 403)
    }
  }

  /** Validate and reserve a one-time action reference after user approval. */
  async prepareAction({ target, action, params, actor, reason, sessionId }) {
    this.requireControl()
    const resolved = await this.resolveTarget(target, { sessionId })
    const request = buildControlRequest(resolved.path, action, params ?? {})
    const ref = `arm_${randomBytes(18).toString('hex')}`
    const now = Date.now()
    const summary = formatActionSummary(action, resolved.name, request.body)
    const record = {
      ref,
      target_name: resolved.name,
      target_path: resolved.path,
      action,
      endpoint: request.endpoint,
      body: request.body,
      summary,
      actor: text(actor, 160),
      reason: text(reason, 400),
      created_at: now,
      expires_at: now + ACTION_REF_TTL_MS,
    }
    this._actionRefs.set(ref, record)
    for (const [key, value] of this._actionRefs) {
      if (value.expires_at + 300_000 < now) this._actionRefs.delete(key)
    }
    return {
      ref,
      target: resolved.name,
      action,
      action_label: CONTROL_ACTIONS[action]?.label ?? action,
      summary,
      params: request.body,
      expires_at: new Date(record.expires_at).toISOString(),
    }
  }

  peekActionRef(ref) {
    const record = this._actionRefs.get(text(ref, 120))
    if (!record) return undefined
    if (record.expires_at < Date.now()) {
      this._actionRefs.delete(record.ref)
      return undefined
    }
    return record
  }

  discardActionRef(ref) {
    return this._actionRefs.delete(text(ref, 120))
  }

  /** Execute a prepared action exactly once, recording only non-secret audit fields. */
  async executeActionRef(ref) {
    const key = text(ref, 120)
    const record = this._actionRefs.get(key)
    if (!record) throw new BridgeError('ACTION_REF_INVALID', '操作凭据不存在或无效，请重新发起并等待用户确认', 403)
    const now = Date.now()
    if (record.used_at) {
      throw new BridgeError('ACTION_REF_USED', '操作凭据已使用（一次性凭据不能重复执行），请重新发起并等待用户确认', 409)
    }
    if (record.expires_at < now) {
      this._actionRefs.delete(key)
      throw new BridgeError('ACTION_REF_EXPIRED', '操作凭据已过期，请重新发起并等待用户确认', 403)
    }
    // 先标记已使用再执行：即使最后一步网络失败，也禁止同一凭据被重复提交。
    record.used_at = now
    this.requireControl()
    try {
      let sendBody = record.body
      if (record.action === 'intent_budget' && Number(record.body?.extend || 0) > 0) {
        // 用户在 DSH 确认弹窗同意后，桥接侧先凭 bridge_key 铸一次性 actionRef 并向账本换领 budget_extend Grant
        const grantPayload = {
          kind: 'budget_extend',
          intent_id: record.body.intent_id,
          amount: Number(record.body.extend),
        }
        const mint = await this._requestJson('/api/internal/actionref', {
          method: 'POST', bridge: true,
          body: { target: record.body.target, payload: grantPayload, ttl: 120 },
        })
        const mintRef = mint?.actionRef || mint?.action_ref
        const issued = await this._requestJson('/api/grant/issue', {
          method: 'POST', bridge: true,
          body: { target: record.body.target, actionRef: mintRef, payload: grantPayload },
        })
        const gid = issued?.grant_id || issued?.grant?.id || ''
        if (!gid) throw new BridgeError('GRANT_ISSUE_FAILED', '预算 Grant 签发失败（未返回 grant_id）', 502)
        sendBody = { ...record.body, grant_id: gid, confirm: true }
      } else if (record.action === 'mission_update') {
        // 用户在 DSH 确认弹窗批准 mission_update 后，桥接侧用 bridge_key 铸一次性 actionRef；
        // 放宽 scope hosts/方法时 /api/mission/update 必须携带该 actionRef 与同一 payload。
        const mission = (record.body?.mission && typeof record.body.mission === 'object')
          ? record.body.mission : {}
        const hasScopeFields = Array.isArray(mission.hosts) || Array.isArray(mission.allow_methods)
        if (hasScopeFields) {
          const scopePayload = {
            kind: 'scope_relax',
            hosts: Array.isArray(mission.hosts) ? mission.hosts.slice() : [],
            allowed_methods: Array.isArray(mission.allow_methods) ? mission.allow_methods.slice() : [],
          }
          const mint = await this._requestJson('/api/internal/actionref', {
            method: 'POST', bridge: true,
            body: { target: record.body.target, payload: scopePayload, ttl: 120 },
          })
          const mintRef = mint?.actionRef || mint?.action_ref
          if (!mintRef) throw new BridgeError('ACTION_REF_ISSUE_FAILED', '任务合同 Scope Grant 签发失败（未返回 actionRef）', 502)
          sendBody = { ...record.body, actionRef: mintRef, payload: scopePayload, confirm: true }
        }
      }
      const result = await this._requestJson(record.endpoint, { method: 'POST', body: sendBody })
      this._snapshotCache.delete(record.target_path)
      await this._audit({
        kind: 'control_action',
        ok: true,
        actor: record.actor,
        target: record.target_name,
        action: record.action,
        ref_id: record.ref.slice(0, 10),
        reason: record.reason,
      })
      return { ok: result?.ok !== false, target: record.target_name, action: record.action, summary: record.summary, result }
    } catch (error) {
      await this._audit({
        kind: 'control_action',
        ok: false,
        actor: record.actor,
        target: record.target_name,
        action: record.action,
        ref_id: record.ref.slice(0, 10),
        error: text(error?.message ?? error, 300),
      })
      throw error
    }
  }
}

export function formatHealthText(h) {
  const lines = [
    `Armament 插件 dsh-armament v${h.version}`,
    `仪表盘地址：${h.dashboard_url}`,
    h.dashboard
      ? `仪表盘状态：${h.ok ? '在线' : '异常'}（service=${h.dashboard.service || '未知'}，version=${h.dashboard.version || '未知'}，manage=${h.dashboard.manage ? '是' : '否'}，readonly=${h.dashboard.readonly ? '是' : '否'}）`
      : `仪表盘状态：离线（${h.dashboard_error || '原因未知'}）`,
    `控制动作：${h.allow_control ? '已启用（执行前需用户确认）' : '已禁用（allowControl=false）'}`,
  ]
  const channels = Object.entries(h.channels ?? {})
  if (channels.length) {
    lines.push(`已挂载工具通道：${channels.map(([role, names]) => `${role}=${names.join(',')}`).join('；')}`)
  }
  return lines.join('\n')
}

export function formatTargetsText(payload) {
  if (!payload.targets?.length) return `没有找到 Armament 目标${payload.error ? `：${payload.error}` : ''}`
  const lines = [`Armament 目标项目（共 ${payload.targets.length} 个，工作区：${payload.workspace || '未知'}）`]
  for (const t of payload.targets) {
    const budget = t.intent_budget
    lines.push(
      `- ${t.name}${t.current ? '（当前）' : ''}｜状态：${t.status || '未知'}｜已确认发现：${t.finding_counts.confirmed}｜可报告：${t.finding_counts.reportable}｜意图预算(实际)：${budget.used}/${budget.allocated}（${budget.pct}%）${budget.used_reported ? `｜估算对照：${budget.used_reported} 条(不扣配额)` : ''}｜意图数：${budget.intent_count}`,
    )
  }
  return lines.join('\n')
}

export function formatSnapshotText(s) {
  const lines = [
    `【${s.target_name || s.project.name}】${s.project.campaign_status_cn || s.project.campaign_status || '状态未知'}${s.project.is_stale ? '（数据可能已过期）' : ''}｜生成时间 ${s.generated_at || '未知'}`,
    ...(s.project.status_valid === false || s.project.guard_ok === false
      ? [`状态告警：${s.project.status_error || s.project.guard_reason || s.project.guard_code || 'campaign 当前状态不允许发包'}`]
      : []),
    `发现：共 ${s.finding_counts.total} 条，已确认 ${s.finding_counts.confirmed}，可报告 ${s.finding_counts.reportable}（${Object.entries(s.finding_counts.by_severity).map(([k, v]) => `${k} ${v}`).join('，') || '无'}）`,
    `意图：共 ${s.intent_counts.total} 条（${Object.entries(s.intent_counts.by_status).map(([k, v]) => `${k} ${v}`).join('，') || '无'}）`,
    s.active_intent ? `当前执行意图：${s.active_intent.id}｜${s.active_intent.summary}` : '当前执行意图：无',
    `覆盖：观测 ${s.coverage.observed}｜已测 ${s.coverage.tested}｜已验证 ${s.coverage.verified}｜盲区 ${s.coverage.blind_spot_count}`,
  ].filter(Boolean)
  if (s.capture?.budget_source) {
    const capLine = s.capture.budget_source === 'mproxy_actual'
      ? `出站计量：mproxy 实际流量（used_actual 是唯一扣配额来源）${s.capture.proxy_port ? `｜代理端口 ${s.capture.proxy_port}` : ''}`
      : `出站计量：仅 DSH 估算（used_reported 不扣配额；未检测到匹配当前目标的 mproxy）${s.capture.detail ? `｜${s.capture.detail}` : ''}`
    lines.push(capLine)
  }
  const gb = s.budget_global || {}
  if (gb.soft_cap) {
    const pct = Math.round((Number(gb.ratio) || 0) * 100)
    lines.push(`全局预算软顶：实际 ${gb.used_actual}/${gb.soft_cap}（running 配额 ${gb.running_quota} × ${gb.factor}，${pct}%）${gb.exceeded ? '｜已超限，自动派单与新派发暂停' : gb.warn ? '｜接近软顶' : ''}${gb.hint ? `｜${gb.hint}` : ''}`)
  }
  if (s.goals.length) {
    lines.push('目标：')
    for (const g of s.goals.slice(0, 6)) lines.push(`- ${g.id}｜${g.text}｜${g.state_cn}｜关联发现 ${g.linked_findings}｜运行意图 ${g.running_intents}`)
  }
  const dshWorkers = (s.dsh_workers || []).filter(w => w.status === 'running')
  if (dshWorkers.length) {
    lines.push('DSH Worker 子代理：')
    for (const w of dshWorkers) {
      lines.push(`- ${w.name || w.id}${w.label ? `｜${w.label}` : ''}｜执行中 ${w.elapsed_seconds}s｜${w.intent_id ? `意图 ${w.intent_id}` : '手动派单（未领取意图）'}${w.target ? `｜目标 ${w.target}` : ''}`)
    }
  }
  if (s.blockers.length) {
    lines.push('需要处理：')
    for (const b of s.blockers.slice(0, 8)) lines.push(`- [${b.severity || b.kind}] ${b.title}${b.detail ? `（${b.detail}）` : ''}`)
  }
  return lines.join('\n')
}

export function formatIntentBriefText(brief) {
  return [
    `【Worker 任务简报】目标：${brief.target}｜意图：${brief.id}｜状态：${brief.status_cn}｜类别：${brief.test_class}｜优先级：${brief.priority}`,
    brief.target_path ? `目标目录：${brief.target_path}` : '',
    brief.proxy_env_ps1 ? `代理环境（PowerShell）：${brief.proxy_env_ps1}` : '',
    brief.proxy_env_sh ? `代理环境（POSIX）：${brief.proxy_env_sh}` : '',
    brief.curlrc ? `curl 配置：${brief.curlrc}` : '',
    brief.capture_script ? `capture.py：${brief.capture_script}` : '',
    `摘要：${brief.summary}`,
    `预算(实际扣配额)：${brief.used_actual ?? brief.used}/${brief.budget}，剩余 ${brief.remaining} · 估算对照 ${brief.used_reported || 0} 条（不扣配额）｜负责人：${brief.owner || '未领取'}｜关联目标：${brief.goal_id || '无'}`,
    brief.reconcile_warning ? `预算对账提示：${brief.reconcile_warning}` : '',
    brief.why ? `\n为什么做：\n${brief.why}` : '',
    brief.falsify ? `\n证伪条件：\n${brief.falsify}` : '',
    brief.acceptance ? `\n验收标准：\n${brief.acceptance}` : '',
    brief.details ? `\n详细说明：\n${brief.details}` : '',
  ].filter(Boolean).join('\n')
}