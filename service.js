/**
 * dsh-armament Host service.
 *
 * Only talks to the Armament dashboard HTTP API on loopback and never reads
 * target directories or token files directly. All payloads returned to the
 * browser or model pass through a field whitelist so evidence paths, tokens and
 * runtime configuration cannot leak.
 */
import { execFile, spawn } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { access, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import http from 'node:http'
import net from 'node:net'
import { dirname, join, resolve, sep } from 'node:path'
import { tmpdir } from 'node:os'
import { promisify } from 'node:util'

import { DashboardHost, DashboardHostError, PACKAGE_ROOT, defaultArmamentDataDir, resolvePython } from './dashboard_host.js'
import { executePortableScript, inspectPortableRuntime, killPortableProcessTreeSync, PortableExecError } from './portable_exec.js'
import { DIRECT_ID, ProxyPool } from './proxy_pool.js'
import { LeadStore, LEAD_STATE_CN, LEAD_STATES } from './lead_store.js'
import { RubricStore } from './rubric_store.js'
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
  intent_pause: { path: '/api/intent/pause', label: '暂停意图' },
  worker_add: { path: '/api/worker/add', label: '增加 Worker 槽位' },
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

function isDomainHost(host) {
  const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '')
  if (!h || h === 'localhost') return false
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) return false
  if (h.includes(':')) return false
  return h.includes('.')
}

function parseScopeEntry(raw, defaultScheme) {
  let s = String(raw ?? '').trim()
  if (!s) return null
  // 兼容 Router 把用户原话一起塞进 scope（如 “example.edu.cn 及其子域名、全部端口”）。
  // 只取空白前的第一个主机/URL token；域名的“根域 + 全子域 + 全端口”授权在 parseProjectScope 统一展开。
  let ignoredSuffix = ''
  const ws = s.search(/[\s\u3400-\u9fff]/)
  if (ws > 0) {
    const first = s.slice(0, ws)
    if (/^(?:https?:\/\/\S+|\*\.(?:[a-z0-9-]+\.)+[a-z]{2,}\/?|localhost(?::\d{1,5})?|(?:\[[^\]]+\]|[a-z0-9._-]+)(?::\d{1,5})?)$/i.test(first)) {
      ignoredSuffix = s.slice(ws).trim()
      s = first
    }
  }
  let wildcard = false
  if (/^\*\./.test(s)) {
    wildcard = true
    s = s.replace(/^\*\./, '')
  }
  let scheme = defaultScheme
  let explicitScheme = false
  let explicitPort = false
  let includePaths = ['/']
  let hostRaw = ''
  let portNum = 0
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
    hostRaw = url.hostname
    explicitPort = Boolean(url.port)
    portNum = Number(url.port || (scheme === 'https' ? 443 : 80))
    if (url.pathname && url.pathname !== '/') includePaths = [url.pathname]
  } else {
    s = s.replace(/[/?#].*$/, '')
    const m = s.match(/^(\[[^\]]+\]|[^:/\s]+)(?::(\d{1,5}))?$/)
    if (!m) throw new BridgeError('INVALID_PARAMS', `scope 目标格式应为域名、host:port 或 URL：${raw}`, 400)
    hostRaw = m[1]
    explicitPort = Boolean(m[2])
    portNum = Number(m[2] || (scheme === 'https' ? 443 : 80))
  }
  const hostname = String(hostRaw || '').trim().toLowerCase().replace(/^\[|\]$/g, '')
  if (!hostname) throw new BridgeError('INVALID_PARAMS', `scope 目标缺少主机名：${raw}`, 400)
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new BridgeError('INVALID_PARAMS', `scope 端口不合法：${raw}`, 400)
  }
  // 只写 host:port 且未指定 scheme 时，按 Web 约定端口推断协议：80→http，443→https。
  if (!explicitScheme && explicitPort) {
    if (portNum === 80) scheme = 'http'
    else if (portNum === 443) scheme = 'https'
  }
  return {
    hostname,
    port: portNum,
    scheme,
    explicitScheme,
    explicitPort,
    wildcard,
    includePaths,
    loopback: LOOPBACK_HOSTS.has(hostname) || hostname === 'localhost',
    ignoredSuffix,
  }
}

/**
 * 2026-12-31 授权粒度规则（用户确认）：
 * - 裸域名 / *.domain：根域授权，自动覆盖「根域 + 全部子域 + 全部端口」，未显式写协议时同时覆盖 http 与 https；
 * - 显式 URL（如 https://kwxt.jhun.edu.cn）与 host:port：保持精确 scheme + host + port，不自动扩子域/端口；
 * - URL 的 path 仍保留为 include_paths，不自动放大成整站。
 * 这里的“自动扩”只发生在裸域名的授权语义上，不发起任何网络探测；资产清单探测必须另行确认。
 */
export function parseProjectScope(rawScope, rawScheme = '', rawObjective = '') {
  const schemeInput = String(rawScheme ?? '').trim().toLowerCase()
  if (schemeInput && schemeInput !== 'http' && schemeInput !== 'https') {
    throw new BridgeError('INVALID_PARAMS', 'scheme 只允许 http 或 https', 400)
  }
  const objectiveHint = String(rawObjective ?? '')
  const objectiveHttpsOnly = /\bhttps:\/\//i.test(objectiveHint) && !/\bhttp:\/\//i.test(objectiveHint)
  const defaultScheme = schemeInput || (objectiveHttpsOnly ? 'https' : 'http')
  const parts = Array.isArray(rawScope) ? rawScope : String(rawScope ?? '').split(/[\n,，;；]+/)
  const grants = []
  const hosts = []
  const warnings = []
  const seenGrant = new Set()
  let allLoopback = true
  let scheme = defaultScheme
  for (const part of parts) {
    const parsed = parseScopeEntry(part, defaultScheme)
    if (!parsed) continue
    if (parsed.wildcard && !isDomainHost(parsed.hostname)) {
      throw new BridgeError('INVALID_PARAMS', `通配域名写法只能用于域名，不能用于 IP：${part}`, 400)
    }
    if (!parsed.loopback) allLoopback = false
    const isDomain = isDomainHost(parsed.hostname)
    const includePaths = parsed.includePaths.length ? parsed.includePaths : ['/']
    // 仅「裸域名」或显式通配域名触发根域授权；带 scheme 的 URL / 显式 host:port 保持精确目标。
    const expandDomain = isDomain && (parsed.wildcard || (!parsed.explicitScheme && !parsed.explicitPort))
    if (expandDomain) {
      const rootHost = parsed.hostname.replace(/^\*\./, '')
      const schemes = parsed.explicitScheme
        ? [parsed.scheme]
        : (parsed.explicitPort && (parsed.port === 80 || parsed.port === 443) ? [parsed.scheme] : ['http', 'https'])
      const grant = {
        host: rootHost,
        kind: 'root-domain',
        schemes,
        subdomains: true,
        all_ports: true,
        include_paths: includePaths,
        loopback: false,
      }
      const key = `root|${rootHost}|${schemes.join(',')}|${includePaths.join(',')}`
      if (!seenGrant.has(key)) {
        seenGrant.add(key)
        grants.push(grant)
      }
      for (const sch of schemes) {
        const h = `${rootHost}:${sch === 'https' ? 443 : 80}`
        if (!hosts.includes(h)) hosts.push(h)
      }
      if (grants.length === 1 || scheme === defaultScheme) scheme = schemes[0]
      const desc = String(part).trim()
      warnings.push(`scope「${desc}」按根域授权：自动覆盖 ${rootHost} 及其全部子域、全部端口（${schemes.join('/')}）；无需逐个列子域`)
      if (parsed.explicitPort && parsed.port !== 80 && parsed.port !== 443) {
        warnings.push(`scope「${desc}」显式写了 :${parsed.port}，但根域授权覆盖全部端口，已按全端口处理`)
      }
      if (parsed.ignoredSuffix) {
        warnings.push(`scope「${desc}」中的描述「${parsed.ignoredSuffix.slice(0, 80)}」已按根域授权语义吸收；不会自动扩展到其它根域`)
      }
      continue
    }
    // 显式 URL / host:port / IP / localhost：保持精确 host:port，不自动扩子域或端口。
    const grant = {
      host: parsed.hostname,
      kind: 'exact',
      schemes: [parsed.scheme],
      port: parsed.port,
      subdomains: false,
      all_ports: false,
      include_paths: includePaths,
      loopback: parsed.loopback,
    }
    const key = `exact|${parsed.scheme}|${parsed.hostname}|${parsed.port}|${includePaths.join(',')}`
    if (!seenGrant.has(key)) {
      seenGrant.add(key)
      grants.push(grant)
    }
    const endpointStr = parsed.hostname.includes(':')
      ? `[${parsed.hostname}]:${parsed.port}`
      : `${parsed.hostname}:${parsed.port}`
    if (!hosts.includes(endpointStr)) hosts.push(endpointStr)
    scheme = parsed.scheme
    if (!parsed.explicitScheme && !parsed.explicitPort) {
      warnings.push(`scope「${String(part).trim()}」未写协议和端口，已按 ${parsed.scheme}://${endpointStr} 推断`)
    } else if (!parsed.explicitScheme) {
      warnings.push(`scope「${String(part).trim()}」只写了 host:port，已按 ${parsed.scheme}://${endpointStr} 推断`)
    }
    if (parsed.ignoredSuffix) {
      warnings.push(`scope「${String(part).trim()}」包含额外描述「${parsed.ignoredSuffix.slice(0, 80)}」，已只采用精确目标 ${endpointStr}`)
    }
  }
  if (!grants.length) throw new BridgeError('INVALID_PARAMS', '缺少 scope：请提供至少一个域名、host:port 或 URL', 400)
  if (grants.length > 20) throw new BridgeError('INVALID_PARAMS', 'scope 目标过多（最多 20 个）', 400)
  return { hosts, scheme, all_loopback: allLoopback, warnings: warnings.slice(0, 20), grants }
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
      rubric_grade: item.rubric_grade && typeof item.rubric_grade === 'object' && !Array.isArray(item.rubric_grade) ? item.rubric_grade : null,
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

  const rawBlockers = arr(s.blockers).map((b) => {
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
  // 面板不再显示 Planner 提醒/换人/补单类 blocker。
  const blockers = rawBlockers.filter((b) => {
    const hay = `${b.id} ${b.kind} ${b.title} ${b.detail}`.toLowerCase()
    if (/planner|rotate|remind|自动派单|补单|换方向/.test(hay)) return false
    return !b.actions.some(a => a.id === 'rotate')
  }).slice(0, 12)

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

  const bannerRawObj = obj(s.banner)
  const bannerIsPlanner = /planner|rotate|自动派单|补单|重置.*角色/i.test(
    `${bannerRawObj.kind || ''} ${bannerRawObj.title || ''} ${bannerRawObj.detail || ''} ${actionRefText(bannerRawObj.primary_action || '')}`,
  )
  const banner = bannerIsPlanner
    ? { kind: 'info', title: '', detail: '', primary: '', primary_action: '' }
    : {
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
    blockers,
    timeline,
    dsh_workers: [],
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
    case 'intent_pause':
      return `暂停 ${targetName} 的意图 ${params.intent_id}`
    case 'worker_add':
      return `为 ${targetName} 增加 ${params.n} 个 Worker`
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
    this._leadStores = new Map()
    this.proxyPool = new ProxyPool(options.proxyPoolFile || join(this.dataDir, 'proxy-pool.json'))
    this.rubrics = options.rubrics || new RubricStore(options.rubricsFile || join(this.dataDir, 'rubrics.json'))
    this.llmGrader = options.llmGrader || null
    // 发现写入后自动触发 AI 评级（后台单并发队列，按 target+finding 去重）。
    this._autoGradeQueue = []
    this._autoGradeQueued = new Set()
    this._autoGradeTimer = null
    this._autoGradeRunning = false
    this._autoGradeFailures = new Map()
    this._autoGradeSweepTimer = null
    this._autoGradeSweepInterval = null
    this._continueRequests = new Map()
    this._continueWaiters = new Map()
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
    this._startAutoGradeSweeper()
  }

  /**
   * 自动评级补偿扫描：record/verify 时的触发是主路径；若模型调用瞬时失败、
   * 进程在排队期间退出或历史 finding 没赶上触发，这里定期把仍缺 rubric_grade
   * 的 finding 重新排入自动评级队列，避免永远停留在「尚无 AI 评级结果」。
   */
  _startAutoGradeSweeper() {
    if (!this.autoStartDashboard || !this.llmGrader || this._autoGradeSweepTimer || this._autoGradeSweepInterval) return
    const run = () => {
      void this._reconcileUngradedFindings().catch((error) => {
        this.logger?.warn?.(`dsh-armament: 自动评级补偿扫描失败：${error?.message ?? error}`)
      })
    }
    this._autoGradeSweepTimer = setTimeout(run, 5000)
    this._autoGradeSweepTimer.unref?.()
    this._autoGradeSweepInterval = setInterval(run, 180000)
    this._autoGradeSweepInterval.unref?.()
  }

  async _reconcileUngradedFindings() {
    if (!this.llmGrader || typeof this.llmGrader.grade !== 'function') return { queued: 0, scanned: 0 }
    let list
    try {
      list = await this.targets({ fresh: true })
    } catch {
      return { queued: 0, scanned: 0 }
    }
    let queued = 0
    let scanned = 0
    for (const t of arr(list?.targets).map(obj)) {
      if (queued >= 20) break
      const targetName = text(t.name || t.base_name, 160)
      const targetPath = text(t.path, 1000)
      if (!targetName || !targetPath) continue
      let raw
      try {
        raw = obj(await this._requestJson(`/api/snapshot?t=${encodeURIComponent(targetPath)}`, {
          timeoutMs: Math.max(this.timeoutMs, 30000),
        }))
      } catch {
        continue
      }
      const ungraded = arr(raw.findings).map(obj)
        .filter(f => !f.rubric_grade || (typeof f.rubric_grade === 'object' && !Object.keys(f.rubric_grade).length))
        .sort((a, b) => String(b.updated_at || b.time || '').localeCompare(String(a.updated_at || a.time || '')))
      for (const f of ungraded) {
        if (queued >= 20) break
        const fid = text(f.id, 160).trim()
        if (!fid) continue
        scanned += 1
        if (this._scheduleAutoGrade({ target: targetName, findingId: fid, trigger: 'reconcile' })) queued += 1
      }
    }
    return { queued, scanned }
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

  /** List all persisted session→target bindings for host-side scheduler reconciliation. */
  async listSessionBindings() {
    await this._loadBindings()
    return [...this._sessionBindings.entries()].map(([sessionId, target]) => ({ sessionId, target }))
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

  /**
   * 批量软删除项目：逐个复用 deleteTarget（解析真实路径→检查运行中 Worker→移入回收站→清理绑定与自动派单）。
   * 单个项目失败（例如仍有 Worker 在运行、目标已不存在）不会中断其它项目，结果逐项返回供面板展示。
   */
  async deleteTargets(rawTargets) {
    if (!this.allowControl) {
      throw new BridgeError('CONTROL_DISABLED', '当前插件配置 allowControl=false，项目删除已禁用', 403)
    }
    if (!Array.isArray(rawTargets)) {
      throw new BridgeError('INVALID_PARAMS', 'targets 必须是项目名数组', 400)
    }
    const names = [...new Set(rawTargets.map(x => text(x, 200).trim()).filter(Boolean))]
    if (!names.length) throw new BridgeError('INVALID_PARAMS', '缺少 targets（至少一个项目名）', 400)
    if (names.length > 200) throw new BridgeError('INVALID_PARAMS', '一次最多删除 200 个项目', 400)
    const results = []
    let deleted = 0
    let failed = 0
    for (const name of names) {
      try {
        const res = await this.deleteTarget(name)
        deleted += 1
        results.push({
          target: name,
          ok: true,
          name: res.name,
          trashed_at: res.trashed_at,
          affected_sessions: res.affected_sessions,
        })
      } catch (error) {
        failed += 1
        results.push({
          target: name,
          ok: false,
          code: text(error?.code || 'DELETE_FAILED', 80),
          error: text(error?.message ?? error, 300),
        })
      }
    }
    await this._audit({
      kind: 'project_batch_delete',
      ok: failed === 0,
      total: names.length,
      deleted,
      failed,
    })
    return {
      ok: true,
      total: names.length,
      deleted,
      failed,
      results,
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
  reserveDshAssignment({ assignmentId, intentId, name, label, target, targetPath, scopeHosts, sessionId, mode } = {}) {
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
      mode: String(mode || '').trim().toLowerCase() === 'scout' ? 'scout' : 'verify',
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
  registerDshWorker({ childId, pendingId, name, label, target, targetPath, scopeHosts, intentId, agent, sessionId, handle, assignmentId, assignmentState, spawnDeadline, mode } = {}) {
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
      mode: String(mode || '').trim().toLowerCase() === 'scout' ? 'scout' : 'verify',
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
          mode: String(item.mode || '').trim().toLowerCase() === 'scout' ? 'scout' : 'verify',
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
    return {
      target: run.target,
      targetPath: run.targetPath,
      intentId: run.intentId,
      scopeHosts,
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
      mode: run.mode || 'verify',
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
    if (fresh) {
      // 必须绕过仪表盘 5s TTL 头缓存，且不复用旧的非 fresh in-flight 请求：
      // project_create 的校验发生在子进程刚写完工作区之后，不能读到初始化中的旧列表。
      const result = await this._requestJson('/api/targets?fresh=1').then(normalizeTargets)
      this._targetsCache = { at: Date.now(), value: result }
      return result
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

  /** 检查并缓存 portable 运行时（bash + python）。 */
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
      missing: runtime.missing || [],
      roots: runtime.roots || [],
      message: runtime.ok
        ? 'portable 运行时完整：便携 bash 与 Python 可用（直接发包，不启动 mproxy）。'
        : `portable 运行时不完整，缺少：${(runtime.missing || []).join('、') || '未知'}；请运行 scripts/install-portable-runtime.ps1 或设置 ARMAMENT_PORTABLE_RUNTIME。`,
    }
  }

  _targetRuntimeInfo(target) {
    const root = text(typeof target === 'object' ? target?.path : target, 1000).trim()
    if (!root) return {}
    return { target_path: root }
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

  async dispose() {
    if (this._autoGradeSweepTimer) {
      clearTimeout(this._autoGradeSweepTimer)
      this._autoGradeSweepTimer = null
    }
    if (this._autoGradeSweepInterval) {
      clearInterval(this._autoGradeSweepInterval)
      this._autoGradeSweepInterval = null
    }
    if (this._autoGradeTimer) {
      clearTimeout(this._autoGradeTimer)
      this._autoGradeTimer = null
    }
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
    for (const req of this._continueRequests.values()) {
      if (req.status === 'pending') {
        req.status = 'expired'
        req.decision = 'stop'
        const waiters = this._continueWaiters.get(req.id) || []
        for (const fn of waiters) { try { fn(req) } catch {} }
        this._continueWaiters.delete(req.id)
      }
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
      const stdout = String(error?.stdout || '').trim()
      const stderr = String(error?.stderr || '').trim()
      // 先展示 stdout（body.py 的结构化错误 JSON 在这里），stderr 作为补充；
      // 避免 APF 警告等 stderr 噪声把真正的错误原因覆盖掉。
      const detail = [
        stdout ? `stdout: ${stdout}` : '',
        stderr ? `stderr: ${stderr}` : '',
        !stdout && !stderr ? `error: ${error?.message || String(error)}` : '',
      ].filter(Boolean).join('\n').slice(-2400)
      const err = new BridgeError(options.code || 'TOOL_EXEC_FAILED', options.label ? `${options.label}：${detail}` : detail, 500)
      err.stdout = stdout
      err.stderr = stderr
      throw err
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

    // 直接构造规范 scope/v4 文档（默认只读）：
    // 1) 域名输入按根域授权：subdomains + all_ports，同时覆盖 http/https（显式写协议则只覆盖该协议）；
    // 2) URL 输入保留 path 作为 include_paths（不放大成整站 '/'）；
    // 3) allowWrite 请求不会绕过人工确认，写方法须后续通过 armament_action(mission_update) 经用户确认后更新。
    const defaultScheme = scopeInfo.scheme || 'http'
    const epRaw = []
    for (const grant of scopeInfo.grants || []) {
      for (const sch of grant.schemes || [defaultScheme]) {
        const portNum = grant.all_ports
          ? (sch === 'https' ? 443 : 80)
          : Number(grant.port || (sch === 'https' ? 443 : 80))
        epRaw.push({
          scheme: sch,
          host: grant.host,
          port: portNum,
          subdomains: Boolean(grant.subdomains),
          ...(grant.all_ports ? { all_ports: true } : {}),
          include_paths: Array.isArray(grant.include_paths) && grant.include_paths.length ? grant.include_paths : ['/'],
          exclude_paths: [],
          allowed_methods: ['GET', 'HEAD', 'OPTIONS'],
        })
      }
    }
    const v4ScopeCore = normalizeScopeV4({
      schema_version: 'scope/v4',
      version: 1,
      allowed_methods: ['GET', 'HEAD', 'OPTIONS'],
      endpoints: epRaw,
    })
    // 附带 legacy hosts/scheme/scheme_by_host 兼容视图：供 bootstrap 内部 ensure_quick_mission 等直接裸读
    // scope.json["hosts"] 的旧模块消费。通配端点显示为 *.domain:*，避免 Planner/Worker 误以为只授权单端口。
    const v4LegacyHosts = []
    const v4SchemeByHost = {}
    for (const ep of v4ScopeCore.endpoints || []) {
      const hstr = String(ep.host || '')
      const bracketed = hstr.includes(':') ? `[${hstr}]` : hstr
      const hostView = ep.subdomains ? `*.${bracketed}` : bracketed
      const key = `${hostView}:${ep.all_ports ? '*' : Number(ep.port)}`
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
    // 先落盘 v4 scope.json，保证 bootstrap/target 初始化阶段读到一致范围
    const scopeFilePath = join(projectPath, 'scope.json')
    const writeV4Scope = () => {
      writeFileSync(scopeFilePath, JSON.stringify(v4ScopeDoc, null, 2) + '\n', 'utf8')
    }
    writeV4Scope()

    const args = [bodyPath, '--target', projectPath, 'mission', 'bootstrap']
    for (const host of scopeInfo.hosts) args.push('--scope', host)
    // DSH 默认不自动启用 120 分钟硬时间盒：由插件面板/控制动作按需启用（campaign_start）。
    args.push('--scheme', scopeInfo.scheme, '--objective', objective, '--workers', String(workers), '--brief', '--no-campaign')
    if (lab) args.push('--lab')
    // 保持只读默认：写方法须通过 armament_action(mission_update) 经用户确认后更新 scope。
    try {
      const run = await this._runTool(python, args, this.projectTimeoutMs, {
        cwd: projectPath,
        code: 'PROJECT_CREATE_FAILED',
        label: 'Armament 项目初始化失败',
      })
      const parsed = parseJsonLoose(run.stdout)
      if (!parsed?.ok) {
        const reason = parsed?.reason || parsed?.message || parsed?.error || 'mission bootstrap 未返回 ok'
        throw new Error(reason)
      }
      // body.py bootstrap 仅在 scope.json 不存在时才调 target.py init，先写 v4 scope.json 会导致 target.json 缺失；
      // 这里显式执行 target.py init 生成 target.json/graph.jsonl，再覆写为规范 scope/v4。
      const targetScript = join(dirname(bodyPath), 'target.py')
      const initArgs = [targetScript, 'init', '--target', projectPath]
      for (const h of scopeInfo.hosts) initArgs.push('--host', h)
      if (scopeInfo.scheme) initArgs.push('--scheme', scopeInfo.scheme)
      if (lab) initArgs.push('--lab')
      const initRun = await this._runTool(python, initArgs, this.projectTimeoutMs, {
        cwd: projectPath, code: 'PROJECT_CREATE_FAILED', label: 'Armament target 初始化失败',
      })
      const initParsed = parseJsonLoose(initRun.stdout)
      if (initParsed && initParsed.ok === false) {
        throw new Error(initParsed.error || initParsed.reason || 'target.py init 返回 ok=false')
      }
      await access(join(projectPath, 'target.json'))
      writeV4Scope()
    } catch (error) {
      await rm(projectPath, { recursive: true, force: true }).catch(() => {})
      if (error instanceof BridgeError && error.code === 'PROJECT_CREATE_FAILED') {
        throw new BridgeError('PROJECT_CREATE_FAILED', error.message, 500)
      }
      throw new BridgeError('PROJECT_CREATE_FAILED', `创建 Armament 项目失败：${error?.message || error}`, 500)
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
      session_id: sid, scope: scopeInfo.hosts, scope_grants: scopeInfo.grants || [], lab,
      allow_write_requested: allowWrite, allow_write: false, workers,
    })
    return {
      ok: true,
      session_id: sid,
      target: target.name,
      base_name: target.base_name || target.name,
      path: target.path || projectPath,
      project: (() => { try { return pickTarget(target) } catch { return { name: target.name, base_name: target.name || target.name, path: target.path || projectPath } } })(),
      scope: scopeInfo.hosts,
      scope_grants: (scopeInfo.grants || []).map(g => ({
        host: g.host, kind: g.kind, schemes: g.schemes || [],
        subdomains: Boolean(g.subdomains), all_ports: Boolean(g.all_ports),
        include_paths: g.include_paths || ['/'], ...(g.port ? { port: g.port } : {}),
      })),
      scheme: scopeInfo.scheme,
      scope_schema: 'scope/v4',
      scope_warnings: scopeInfo.warnings || [],
      lab,
      allow_write: false,
      allow_write_requested: allowWrite,
      workers,
      objective,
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
    const rawDetails = text(input.details, 8000).trim()
    if (!summary) throw new BridgeError('INVALID_PARAMS', '缺少 summary（中文任务摘要）', 400)
    if (!rawDetails) throw new BridgeError('INVALID_PARAMS', '缺少 details（精确 URL/端点、执行步骤、证据要求）', 400)
    const target = await this.resolveTarget(input.target || '', { sessionId: sid })
    const list = await this.targets()
    const leadId = text(input.leadId ?? input.lead_id ?? '', 40).trim()
    const preconditions = text(input.preconditions ?? '', 2000).trim()
    const branchSwitches = text(input.branchSwitches ?? input.branch_switches ?? '', 1200).trim()
    const siblingRoutes = text(input.siblingRoutes ?? input.sibling_routes ?? '', 1600).trim()
    const baseline = text(input.baseline ?? '', 1200).trim()
    const leadStore = this._leadStoreFor(target.path)
    const linkedLead = leadId ? await leadStore.get(leadId) : null
    if (leadId && !linkedLead) throw new BridgeError('LEAD_NOT_FOUND', `目标 ${target.name} 中找不到线索 ${leadId}`, 404)
    const templateParts = []
    if (leadId) templateParts.push(`【关联 Lead】${leadId}（${linkedLead.method} ${linkedLead.url}）`)
    if (preconditions) templateParts.push(`【前置条件（必须逐项证明已满足；未到达业务分支时只能记 open_proof_gap/needs_precondition，不得判 ruled_out）】\n${preconditions}`)
    if (branchSwitches) templateParts.push(`【分支切换参数 / 枚举说明】\n${branchSwitches}`)
    if (siblingRoutes) templateParts.push(`【兄弟入口 / 新旧版本对照】\n${siblingRoutes}`)
    if (baseline) templateParts.push(`【响应基线与差分判据】\n${baseline}`)
    const details = [rawDetails, ...templateParts].filter(Boolean).join('\n\n').slice(0, 12000)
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
    // body.py 的任务书闸门（INTENT_TASKBOOK_INCOMPLETE）硬性要求 details>=20、directions 1..3、acceptance>=8。
    // 工具 schema 允许模型省略 directions/acceptance，这里补齐最小可用默认值，避免创建意图因缺字段直接 500。
    let acceptance = text(input.acceptance ?? '', 2000).trim()
    if (!acceptance) acceptance = '产出：对每个验证点给出三态结论（confirmed/ruled_out/open_proof_gap）和可复核的请求/响应证据（状态码、长度、hash、时间戳）。'
    let why = text(input.why ?? '', 2000).trim()
    if (!why) why = `推进当前目标：${summary}`.slice(0, 2000)
    const falsify = text(input.falsify ?? '', 2000).trim()
    const goalId = text(input.goal ?? '', 100).trim()
    const rawDirections = Array.isArray(input.directions) ? input.directions : String(input.directions ?? '').split(/\r?\n|[,，;；]+/)
    let directions = rawDirections.map(x => text(x, 300).trim()).filter(Boolean)
    if (!directions.length) directions = [`围绕「${summary.slice(0, 80)}」执行并记录三态证据`.slice(0, 300)]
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
          lead_id: leadId,
        })
        if (leadId && linkedLead) {
          try {
            const patch = { intent_id: parsed.node.id }
            if (linkedLead.state === 'new' || linkedLead.state === 'needs_precondition') patch.state = 'exploring'
            await leadStore.update(leadId, patch)
          } catch (error) {
            this.logger?.warn?.(`dsh-armament: 关联 Lead 更新失败：${text(error?.message ?? error, 200)}`)
          }
        }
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
          lead_id: leadId,
          preconditions,
          branch_switches: branchSwitches,
          sibling_routes: siblingRoutes,
          baseline,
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

  /** 目标级攻击面 Lead 账本（leads.json，插件进程串行写）。 */
  _leadStoreFor(targetPath) {
    const key = resolve(String(targetPath || ''))
    let store = this._leadStores.get(key)
    if (!store) {
      store = new LeadStore(join(key, 'leads.json'))
      this._leadStores.set(key, store)
    }
    return store
  }

  async leadSummary(rawTarget, { sessionId = '', agent = '', top = 8 } = {}) {
    const target = await this.resolveCallerTarget(rawTarget, { sessionId, agent })
    const summary = await this._leadStoreFor(target.path).summary({ top })
    return { target: target.name, ...summary }
  }

  async listLeads(rawTarget, { state = '', limit = 100, sessionId = '', agent = '' } = {}) {
    const target = await this.resolveCallerTarget(rawTarget, { sessionId, agent })
    const leads = await this._leadStoreFor(target.path).list({ state, limit })
    return { target: target.name, total: leads.length, leads }
  }

  async addLead(rawTarget, input = {}, { sessionId = '', agent = '' } = {}) {
    this.ensureWritable()
    const target = await this.resolveCallerTarget(rawTarget, { sessionId, agent })
    const out = await this._leadStoreFor(target.path).add(input)
    await this._audit({
      kind: 'lead_add', ok: true, target: target.name, lead_id: out.lead.id,
      state: out.lead.state, merged: out.merged, session_id: sessionId,
    })
    return { target: target.name, ...out }
  }

  async updateLead(rawTarget, leadId, patch = {}, { sessionId = '', agent = '' } = {}) {
    this.ensureWritable()
    const target = await this.resolveCallerTarget(rawTarget, { sessionId, agent })
    const out = await this._leadStoreFor(target.path).update(leadId, patch)
    if (!out) throw new BridgeError('LEAD_NOT_FOUND', `目标 ${target.name} 中找不到线索 ${leadId}`, 404)
    await this._audit({
      kind: 'lead_update', ok: true, target: target.name, lead_id: out.lead.id,
      state: out.lead.state, session_id: sessionId,
    })
    return { target: target.name, ...out }
  }

  async snapshot(rawTarget, { fresh = false, sessionId = '', agent = '' } = {}) {
    const sid = text(sessionId, 200).trim()
    const target = await this.resolveCallerTarget(rawTarget, { sessionId: sid, agent })
    const attachWorkers = async (base) => {
      const proxyPool = await this.proxyPool.snapshot()
      const pending = this.pendingContinue(sid)
      let leadSummary = null
      try {
        leadSummary = await this._leadStoreFor(target.path).summary({ top: 8 })
      } catch {}
      const extra = { proxy_pool: proxyPool, pending_continue: pending, ...(leadSummary ? { leads_summary: leadSummary } : {}) }
      if (!sid) {
        return { ...base, ...extra, dsh_workers: this.listDshWorkers(target.name) }
      }
      return { ...base, ...extra, session_id: sid, dsh_workers: this.listDshWorkers(target.name, sid) }
    }
    const now = Date.now()
    const cached = this._snapshotCache.get(target.path)
    if (!fresh && cached && now - cached.at < this.cacheMs) {
      return await attachWorkers(cached.value)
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
    return await attachWorkers(value)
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

  async _probeProxyJson(entry, method = 'GET', absUrl = '/') {
    // 仅用于面板“测试”按钮：通过代理发起一次 HTTP 请求探测代理是否可用。
    return await new Promise((resolveP) => {
      const proxyUrl = entry?.proxy_url || ''
      if (!proxyUrl) { resolveP({ ok: false, status: 0, error: 'direct' }); return }
      let u
      try { u = new URL(proxyUrl) } catch { resolveP({ ok: false, status: 0, error: 'bad_proxy_url' }); return }
      const req = http.request({
        host: u.hostname,
        port: Number(u.port) || 80,
        method,
        path: absUrl,
        headers: { Host: u.hostname, Connection: 'close' },
        timeout: 3000,
      }, (res) => {
        res.resume()
        resolveP({ ok: Number(res.statusCode) > 0, status: Number(res.statusCode), error: '' })
      })
      req.on('timeout', () => req.destroy(new Error('timeout')))
      req.on('error', (err) => resolveP({ ok: false, status: 0, error: String(err?.message || err).slice(0, 200) }))
      req.end()
    })
  }

  async createBrowserSession(input = {}) {
    const {
      target = '', intentId = '', ttlSeconds = 600, launchBrowser = true,
      spawnImpl = null, browserExe = '', proxy = undefined,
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
      throw new BridgeError('INTENT_NOT_ACTIVE', '未找到该 intent 当前 active attached 的托管派单（需先 armament_attach）。', 409)
    }
    const targetPath = resolve(String(target || run.targetPath || ''))
    if (!targetPath || !existsSync(targetPath)) {
      throw new BridgeError('TARGET_NOT_FOUND', '目标目录不存在，无法创建受管浏览器会话。', 404)
    }
    const ttl = Math.max(30, Math.min(3600, Math.floor(Number(ttlSeconds) || 600)))
    const sessionId = `bs_${randomBytes(12).toString('hex')}`
    const scopePath = join(targetPath, 'scope.json')
    let scopeObj = {}
    try { scopeObj = JSON.parse(readFileSync(scopePath, 'utf8')) } catch {}
    const hosts = Array.isArray(scopeObj.hosts) ? scopeObj.hosts : []
    const firstHostPort = String(hosts[0] || '').trim()
    const scheme = String(scopeObj.scheme || 'http').trim() || 'http'
    const targetUrl = firstHostPort ? `${scheme}://${firstHostPort}/` : String(input.url || 'about:blank')

    let egress
    try {
      egress = await this.proxyPool.resolve(proxy)
    } catch (error) {
      throw new BridgeError('PROXY_INVALID', String(error?.message || error), 400)
    }
    const tempDir = await mkdtemp(join(tmpdir(), 'armament-browser-'))
    const userDataDir = join(tempDir, 'profile')
    await mkdir(userDataDir, { recursive: true })
    const args = [
      `--user-data-dir=${userDataDir}`,
      '--no-first-run',
      '--no-default-browser-check',
      targetUrl,
    ]
    if (egress.browser_proxy) args.splice(1, 0, `--proxy-server=${egress.browser_proxy}`)
    let child = null
    if (launchBrowser !== false) {
      const exe = browserExe || String(input.executablePath || '').trim() || 'chrome'
      const spawner = typeof spawnImpl === 'function' ? spawnImpl : spawn
      child = spawner(exe, args, { stdio: 'ignore', windowsHide: true })
    }
    if (!(this._managedBrowsers instanceof Map)) this._managedBrowsers = new Map()
    this._managedBrowsers.set(sessionId, {
      session_id: sessionId, temp_dir: tempDir, user_data_dir: userDataDir,
      child, intent_id: String(run.intentId || cleanIntent), target_dir: targetPath,
      proxy_id: egress.id, proxy_label: egress.label,
      exp: Date.now() / 1000 + ttl,
    })
    return {
      ok: true,
      session_id: sessionId,
      url: targetUrl,
      ttl_seconds: ttl,
      expires_in: ttl,
      temp_dir: tempDir,
      user_data_dir: userDataDir,
      proxy: { mode: egress.mode, id: egress.id, label: egress.label, warning: egress.warning || '' },
      pid: child?.pid || 0,
    }
  }

  async closeBrowserSession(input = {}) {
    const sid = typeof input === 'string' ? input : String(input?.session_id || input?.id || '')
    const storeMap = this._managedBrowsers
    if (!(storeMap instanceof Map) || !storeMap.has(sid)) {
      return { ok: true, session_id: sid, already_closed: true }
    }
    const entry = storeMap.get(sid)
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
    return { ok: true, session_id: sid, removed_temp_dir: !existsSync(dirToRemove) }
  }

  async proxyPoolSnapshot() {
    return await this.proxyPool.snapshot()
  }

  async proxyPoolAdd(input = {}) {
    try {
      return { ok: true, proxy: await this.proxyPool.add(input), pool: await this.proxyPool.snapshot() }
    } catch (error) {
      throw new BridgeError('PROXY_INVALID', String(error?.message || error), 400)
    }
  }

  async proxyPoolUpdate(id, patch = {}) {
    try {
      return { ok: true, proxy: await this.proxyPool.update(id, patch), pool: await this.proxyPool.snapshot() }
    } catch (error) {
      throw new BridgeError('PROXY_INVALID', String(error?.message || error), 400)
    }
  }

  async proxyPoolDelete(id) {
    try {
      return { ok: true, ...(await this.proxyPool.remove(id)), pool: await this.proxyPool.snapshot() }
    } catch (error) {
      throw new BridgeError('PROXY_INVALID', String(error?.message || error), 400)
    }
  }

  async proxyPoolSetDefault(id) {
    try {
      return { ok: true, ...(await this.proxyPool.setDefault(id)), pool: await this.proxyPool.snapshot() }
    } catch (error) {
      throw new BridgeError('PROXY_INVALID', String(error?.message || error), 400)
    }
  }

  async proxyPoolTest(id) {
    try {
      return { ok: true, proxy: await this.proxyPool.test(id), pool: await this.proxyPool.snapshot() }
    } catch (error) {
      throw new BridgeError('PROXY_INVALID', String(error?.message || error), 400)
    }
  }

  async _rubricCall(fn) {
    try {
      return await fn()
    } catch (error) {
      if (error instanceof BridgeError) throw error
      if (error && typeof error.code === 'string' && typeof error.status === 'number') {
        throw new BridgeError(error.code, String(error.message || error), error.status)
      }
      throw error
    }
  }

  async rubricSnapshot() {
    return { ok: true, ...(await this._rubricCall(() => this.rubrics.snapshot())) }
  }

  async rubricGet(id) {
    const rid = text(id, 80).trim()
    if (!rid) throw new BridgeError('INVALID_PARAMS', '缺少手册 id', 400)
    const rubric = await this._rubricCall(() => this.rubrics.getRubric(rid))
    if (!rubric) throw new BridgeError('RUBRIC_NOT_FOUND', `找不到评分手册：${rid}`, 404)
    return { ok: true, rubric }
  }

  async rubricCreate(input) {
    return { ...(await this._rubricCall(() => this.rubrics.create(input))) }
  }

  async rubricUpdate(id, patch) {
    const rid = text(id, 80).trim()
    if (!rid) throw new BridgeError('INVALID_PARAMS', '缺少手册 id', 400)
    return { ...(await this._rubricCall(() => this.rubrics.update(rid, patch))) }
  }

  async rubricDelete(id) {
    const rid = text(id, 80).trim()
    if (!rid) throw new BridgeError('INVALID_PARAMS', '缺少手册 id', 400)
    return { ...(await this._rubricCall(() => this.rubrics.remove(rid))) }
  }

  async rubricDuplicate(id) {
    const rid = text(id, 80).trim()
    if (!rid) throw new BridgeError('INVALID_PARAMS', '缺少手册 id', 400)
    return { ...(await this._rubricCall(() => this.rubrics.duplicate(rid))) }
  }

  async rubricSetDefault(id) {
    return { ...(await this._rubricCall(() => this.rubrics.setDefault(text(id, 80).trim()))) }
  }

  async rubricImport(input, opts = {}) {
    return { ...(await this._rubricCall(() => this.rubrics.importRubric(input, { overwrite: opts.overwrite === true }))) }
  }

  async rubricExport(id) {
    const got = await this.rubricGet(id)
    return { ok: true, rubric: got.rubric }
  }

  async _readEvidenceSnippets(targetPath, relPaths) {
    const root = resolve(String(targetPath || ''))
    const prefix = root.endsWith(sep) ? root : root + sep
    const out = []
    const seen = new Set()
    for (const rawRel of arr(relPaths).slice(0, 12)) {
      const rel = text(rawRel, 500).replace(/\\/g, '/').trim()
      if (!rel || seen.has(rel) || rel.startsWith('/') || /^[a-zA-Z]:/.test(rel) || rel.includes('..')) continue
      const full = resolve(root, rel)
      if (!full.startsWith(prefix)) continue
      try {
        const content = await readFile(full, 'utf8')
        seen.add(rel)
        out.push({ path: rel, content: content.slice(0, 1600) })
        if (out.length >= 5) break
      } catch {}
    }
    return out
  }

  /**
   * 将 finding 的 AI 评级排入后台队列。每次写入 finding（含去重合并）都会触发；
   * 同一 finding 队列内去重，失败只审计不打断 record 调用。
   */
  _scheduleAutoGrade({ target = '', findingId = '', sessionId = '', trigger = 'record', attempt = 0, skipIfGraded = false } = {}) {
    const fid = text(findingId, 160).trim()
    if (!fid) return false
    if (!this.llmGrader || typeof this.llmGrader.grade !== 'function') return false
    const key = `${text(target, 160)}::${fid}`
    if (this._autoGradeQueued.has(key)) return true
    const failed = this._autoGradeFailures.get(key)
    if (failed && failed.until > Date.now()) return false
    this._autoGradeQueued.add(key)
    this._autoGradeQueue.push({
      key,
      target: text(target, 160),
      findingId: fid,
      sessionId: text(sessionId, 200),
      trigger: text(trigger, 40) || 'record',
      attempt: Math.max(0, Number(attempt) || 0),
      skipIfGraded: Boolean(skipIfGraded),
    })
    if (!this._autoGradeTimer) {
      this._autoGradeTimer = setTimeout(() => {
        this._autoGradeTimer = null
        void this._drainAutoGrades()
      }, 250)
      this._autoGradeTimer.unref?.()
    }
    return true
  }

  async _drainAutoGrades() {
    if (this._autoGradeRunning) return
    this._autoGradeRunning = true
    try {
      while (this._autoGradeQueue.length) {
        const job = this._autoGradeQueue.shift()
        let retrying = false
        try {
          const out = await this.gradeFinding({
            target: job.target,
            findingId: job.findingId,
            sessionId: job.sessionId,
            skipIfGraded: job.skipIfGraded,
          })
          try {
            await this._audit({
              kind: 'finding_auto_grade',
              ok: true,
              skipped: Boolean(out.skipped),
              trigger: job.trigger,
              target: out.target,
              finding_id: out.finding_id,
              rubric_id: out.rubric?.id || '',
              severity: out.severity_applied,
              severity_locked: Boolean(out.severity_locked),
            })
          } catch {}
          if (!out.skipped) {
            this._autoGradeFailures.delete(job.key)
            this.logger?.info?.(`dsh-armament: 自动 AI 评级完成 ${out.finding_id} -> ${out.severity_applied}`)
          }
        } catch (error) {
          const message = text(error?.message ?? error, 500)
          const attempt = Number(job.attempt) || 0
          const maxAttempts = 3
          const retryable = !['RUBRIC_NOT_CONFIGURED', 'INVALID_PARAMS'].includes(text(error?.code, 60))
          if (retryable && attempt + 1 < maxAttempts) {
            retrying = true
            const delay = [0, 700, 2000][attempt + 1] || 2000
            this.logger?.warn?.(`dsh-armament: 自动 AI 评级失败，${delay}ms 后重试（${attempt + 1}/${maxAttempts - 1}）${job.findingId}：${message}`)
            await new Promise(resolve => setTimeout(resolve, delay))
            this._autoGradeQueue.push({ ...job, attempt: attempt + 1 })
          } else {
            const failureCount = (this._autoGradeFailures.get(job.key)?.count || 0) + 1
            const cooldownMs = Math.min(10 * 60 * 1000, 60 * 1000 * (2 ** (failureCount - 1)))
            this._autoGradeFailures.set(job.key, { count: failureCount, until: Date.now() + cooldownMs })
            try {
              await this._audit({
                kind: 'finding_auto_grade',
                ok: false,
                trigger: job.trigger,
                target: job.target,
                finding_id: job.findingId,
                attempts: attempt + 1,
                retry_cooldown_ms: cooldownMs,
                error: message,
              })
            } catch {}
            this.logger?.warn?.(`dsh-armament: 自动 AI 评级失败 ${job.findingId}（共尝试 ${attempt + 1} 次，冷却 ${Math.round(cooldownMs / 1000)}s）：${message}`)
          }
        } finally {
          if (!retrying) this._autoGradeQueued.delete(job.key)
        }
      }
    } finally {
      this._autoGradeRunning = false
    }
  }

  /** 用 DSH 自身已配置的模型对单条 finding 做独立 AI 评级，并覆盖其正式定级。 */
  async gradeFinding({ target = '', findingId = '', rubricId = '', sessionId = '', skipIfGraded = false } = {}) {
    this.ensureWritable()
    const fid = text(findingId, 160).trim()
    if (!fid) throw new BridgeError('INVALID_PARAMS', '缺少 finding_id', 400)
    if (!this.llmGrader || typeof this.llmGrader.grade !== 'function') {
      throw new BridgeError('DSH_LLM_UNAVAILABLE', 'DSH 宿主模型服务不可用，无法执行 AI 评级。', 503)
    }
    const sid = text(sessionId, 200).trim()
    const resolved = await this.resolveCallerTarget(target, { sessionId: sid })
    const raw = obj(await this._requestJson(`/api/snapshot?t=${encodeURIComponent(resolved.path)}`, {
      timeoutMs: Math.max(this.timeoutMs, 30000),
    }))
    const findingRaw = arr(raw.findings).map(obj).find(f => text(f.id, 160) === fid)
    if (!findingRaw) {
      throw new BridgeError('FINDING_NOT_FOUND', `当前项目快照中找不到发现：${fid}`, 404)
    }
    if (skipIfGraded && findingRaw.rubric_grade && typeof findingRaw.rubric_grade === 'object' && Object.keys(findingRaw.rubric_grade).length) {
      return {
        ok: true,
        skipped: true,
        finding_id: fid,
        target: resolved.name,
        rubric: { id: text(findingRaw.rubric_grade.rubric_id, 80), name: text(findingRaw.rubric_grade.rubric_name, 120), scoring_mode: 'single' },
        grade: findingRaw.rubric_grade,
        severity_applied: text(findingRaw.severity_final ?? findingRaw.severity ?? 'info', 30),
        severity_locked: Boolean(findingRaw.severity_locked),
      }
    }
    const rid = text(rubricId, 80).trim()
    const rubric = await this._rubricCall(async () => {
      if (rid) {
        const r = await this.rubrics.getRubric(rid)
        if (!r) throw new BridgeError('RUBRIC_NOT_FOUND', `找不到评分手册：${rid}`, 404)
        return r
      }
      return await this.rubrics.getDefaultRubric()
    })
    if (!rubric) {
      throw new BridgeError('RUBRIC_NOT_CONFIGURED', '尚未配置默认评分手册；请先在面板「评分手册」中导入或新建手册并设为默认。', 400)
    }
    const evidenceSnippets = await this._readEvidenceSnippets(resolved.path, findingRaw.evidence_paths)
    const finding = {
      id: text(findingRaw.id, 160),
      title: text(findingRaw.title, 400),
      summary: text(findingRaw.summary, 4000),
      state: text(findingRaw.state ?? findingRaw.status, 40),
      severity_final: text(findingRaw.severity_final ?? findingRaw.severity, 30),
      severity_auto: text(findingRaw.severity_auto ?? '', 30),
      category: text(findingRaw.category, 120),
      cwe: text(findingRaw.cwe, 80),
      endpoint: text(findingRaw.endpoint, 400),
      param: text(findingRaw.param, 200),
      conclusion: text(findingRaw.conclusion, 120),
      grade: text(findingRaw.grade, 80),
      reportable: bool(findingRaw.reportable),
      reportable_reasons: arr(findingRaw.reportable_reasons).slice(0, 12).map(x => text(x, 500)).filter(Boolean),
      missing_segments: arr(findingRaw.missing_segments).slice(0, 12).map(x => text(x, 500)).filter(Boolean),
      missing_fix: text(findingRaw.missing_fix, 800),
      evidence_snippets: evidenceSnippets,
    }
    let graded
    try {
      graded = await this.llmGrader.grade({ rubric, finding })
    } catch (error) {
      if (error instanceof BridgeError) throw error
      if (error && typeof error.code === 'string') {
        throw new BridgeError(error.code, String(error.message || error), Number(error.status) || 502)
      }
      throw error
    }
    const grade = obj(graded && graded.grade)
    const saveResp = obj(await this._requestJson('/api/dsh/finding_grade', {
      method: 'POST',
      bridge: true,
      body: { target: resolved.path, finding_id: fid, grade },
      timeoutMs: 15000,
    }))
    this._snapshotCache.delete(resolved.path)
    return {
      ok: true,
      finding_id: fid,
      target: resolved.name,
      rubric: {
        id: text(rubric.id, 80),
        name: text(rubric.name, 120),
        scoring_mode: rubric.scoring_mode === 'multi' ? 'multi' : 'single',
      },
      grade,
      severity_applied: text(saveResp.severity_applied ?? (grade.severity === 'none' ? 'info' : grade.severity), 30),
      severity_locked: bool(saveResp.severity_locked),
    }
  }
  /** 便携 Worker 统一执行入口：直接发包；默认走全局代理池选定出口，也可显式 direct。 */
  async dshExec({ target = '', sessionId, agent, script = '', cwd = '', timeoutMs = 120000, proxy = undefined } = {}) {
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
    let egress
    try {
      egress = await this.proxyPool.resolve(proxy)
    } catch (error) {
      throw new BridgeError('PROXY_INVALID', String(error?.message || error), 400)
    }
    const runtime = await this._portableRuntime()
    if (!runtime.ok) {
      throw new BridgeError('PORTABLE_RUNTIME_INCOMPLETE', `portable 运行时不可用：缺少 ${(runtime.missing || []).join('、') || 'bash/python'}；请运行 scripts/install-portable-runtime.ps1 安装便携运行时。`, 503)
    }
    let out
    const execCtl = new AbortController()
    const execHandle = { child: null, controller: execCtl, startedAt: Date.now() }
    let handleSet = ACTIVE_DSH_EXEC_HANDLES.get(run)
    if (!handleSet) {
      handleSet = new Set()
      ACTIVE_DSH_EXEC_HANDLES.set(run, handleSet)
    }
    handleSet.add(execHandle)
    try {
      if (run.assignmentClosed) {
        throw new BridgeError('ASSIGNMENT_STALE', '当前派单在执行前已关闭，拒绝继续下发。', 409)
      }
      out = await executePortableScript({
        runtime,
        script: scriptText,
        cwd,
        targetPath: run.targetPath,
        proxyUrl: egress.proxy_url,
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
      handleSet.delete(execHandle)
      if (handleSet.size === 0) ACTIVE_DSH_EXEC_HANDLES.delete(run)
    }
    const proxyInfo = {
      mode: egress.mode,
      id: egress.id,
      label: egress.label,
      warning: egress.warning || '',
    }
    const notes = []
    if (egress.warning) notes.push(egress.warning)
    if (!attached) notes.push('当前派单尚未 attach：请先调用 armament_attach 绑定派单，再按流程发目标请求。')
    if (run.assignmentClosed) notes.push('派单执行期间已被关闭，本次执行上下文已作废。')
    return {
      ...out,
      target: run.target,
      intent_id: run.intentId || '',
      attached,
      proxy: proxyInfo,
      note: notes.join('；'),
    }
  }
  /**
   * 统一 HTTP 探测采集（armament_probe）：通过便携 Python + 当前 Worker 的
   * 代理出口发请求，保存 raw request/response 证据，并自动登记/更新 Lead 基线。
   * 只允许运行中的托管 Worker 调用（与 dshExec 相同边界）。
   */
  async probeHttp({
    target = '', sessionId, agent, url = '', method = 'GET', headers = {}, body = '',
    timeoutMs = 15000, retries = 1, proxy = undefined, followRedirects = false,
    recordLead = true, leadId = '', params = '', source = '', preconditions = '',
    branchSwitches = '', siblingRoutes = '', state = '', note = '', attemptNote = '',
  } = {}) {
    const methodS = String(method || 'GET').trim().toUpperCase().replace(/[^A-Z]/g, '').slice(0, 12) || 'GET'
    let parsedUrl
    try {
      parsedUrl = new URL(String(url || '').trim())
    } catch {
      throw new BridgeError('INVALID_PARAMS', 'url 不是合法绝对 URL（需 http:// 或 https://）', 400)
    }
    if (!['http:', 'https:'].includes(parsedUrl.protocol)) {
      throw new BridgeError('INVALID_PARAMS', 'url 只支持 http/https', 400)
    }
    let headerObj = {}
    if (typeof headers === 'string' && headers.trim()) {
      try { headerObj = JSON.parse(headers) } catch { throw new BridgeError('INVALID_PARAMS', 'headers 必须是 JSON 对象或留空', 400) }
    } else if (headers && typeof headers === 'object' && !Array.isArray(headers)) {
      headerObj = headers
    }
    const cleanHeaders = {}
    for (const [k, v] of Object.entries(headerObj).slice(0, 30)) {
      const key = text(k, 80).trim()
      const val = text(v, 4000).trim()
      if (!key || /[\r\n]/.test(key) || /[\r\n]/.test(val)) throw new BridgeError('INVALID_PARAMS', 'header 名称/值不能包含换行', 400)
      cleanHeaders[key] = val
    }
    const timeoutSec = Math.max(1, Math.min(120, Number(timeoutMs) / 1000 || 15))
    if (String(body ?? '').length > 120000) throw new BridgeError('INVALID_PARAMS', 'body 过大（上限 120KB），请改用 armament_exec 或文件方式发包', 400)
    const retryCount = Math.max(1, Math.min(5, Math.floor(Number(retries) || 1)))
    const resolved = await this.resolveCallerTarget(target, { sessionId, agent })
    const spec = {
      url: parsedUrl.href,
      method: methodS,
      headers: cleanHeaders,
      body: body === undefined || body === null ? '' : String(body),
      has_body: body !== undefined && body !== null && String(body).length > 0,
      timeout_s: timeoutSec,
      retries: retryCount,
      follow_redirects: Boolean(followRedirects),
    }
    const specB64 = Buffer.from(JSON.stringify(spec), 'utf8').toString('base64')
    const py = `python - <<'PYEOF'\n` + [
      'import base64, hashlib, json, os, re, sys, time',
      'from datetime import datetime',
      'from pathlib import Path',
      'try:',
      '    import requests',
      'except Exception as e:',
      '    print("__ARMAMENT_PROBE__" + json.dumps({"ok": False, "error": "requests 模块不可用: " + str(e)}, ensure_ascii=False))',
      '    sys.exit(0)',
      'spec = json.loads(base64.b64decode("' + specB64 + '").decode("utf-8"))',
      'def now():',
      '    return datetime.now().astimezone().isoformat(timespec="seconds")',
      'def mask_text(s):',
      '    s = re.sub(r"(?i)(pwd|pass|password|passwd|token|ticket|cookie|session|secret)[^=&\\s]*=[^&\\s]*", r"\\1=***", s)',
      '    return s',
      'def mask_headers(h):',
      '    out = {}',
      '    for k, v in h.items():',
      '        if re.search(r"(?i)cookie|authorization|token|api-key|apikey|secret|password", k):',
      '            out[k] = "<redacted:%d chars>" % len(str(v))',
      '        else:',
      '            out[k] = str(v)',
      '    return out',
      'out_dir = Path(os.getcwd()) / "evidence" / "probes"',
      'out_dir.mkdir(parents=True, exist_ok=True)',
      'stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime())',
      'uniq = hashlib.sha1((stamp + str(time.time_ns())).encode()).hexdigest()[:6]',
      'probe_id = "PR-%s-%s" % (stamp, uniq)',
      'attempts = []',
      'last = None',
      'sess = requests.Session()',
      'sess.trust_env = True',
      'for i in range(max(1, int(spec.get("retries") or 1))):',
      '    t0 = time.time()',
      '    rec = {"attempt": i + 1, "at": now()}',
      '    try:',
      '        resp = sess.request(spec["method"], spec["url"], headers=spec["headers"],',
      '                            data=(spec["body"].encode("utf-8") if spec.get("has_body") else None),',
      '                            timeout=float(spec.get("timeout_s") or 15),',
      '                            allow_redirects=bool(spec.get("follow_redirects")))',
      '        content = resp.content or b""',
      '        rec.update({"status": int(resp.status_code), "length": len(content),',
      '                    "hash": hashlib.sha256(content).hexdigest(),',
      '                    "time_ms": int((time.time() - t0) * 1000),',
      '                    "content_type": (resp.headers.get("content-type") or "")[:120],',
      '                    "url_effective": resp.url})',
      '        attempts.append(rec)',
      '        last = {"resp": resp, "content": content, "time_ms": rec["time_ms"]}',
      '    except Exception as e:',
      '        rec.update({"status": 0, "length": 0, "hash": "", "time_ms": int((time.time() - t0) * 1000),',
      '                    "error": str(e)[:300]})',
      '        attempts.append(rec)',
      '        last = {"error": str(e)[:300], "time_ms": rec["time_ms"]}',
      'result = {"ok": False, "probe_id": probe_id, "at": now(), "attempts": attempts}',
      'if last is None or "resp" not in last:',
      '    result["error"] = (last or {}).get("error", "请求未完成")',
      '    result["status"] = 0',
      '    result["length"] = 0',
      '    result["hash"] = ""',
      '    result["ts_ms"] = (last or {}).get("time_ms", 0)',
      '    result["final_url"] = spec["url"]',
      'else:',
      '    resp = last["resp"]',
      '    content = last["content"]',
      '    result.update({"ok": True, "status": int(resp.status_code), "length": len(content),',
      '                   "hash": hashlib.sha256(content).hexdigest(),',
      '                   "ts_ms": last["time_ms"], "final_url": resp.url,',
      '                   "content_type": (resp.headers.get("content-type") or "")[:120],',
      '                   "headers": mask_headers(dict(resp.headers)),',
      '                   "body_snippet": content[:1500].decode("utf-8", "replace")})',
      '    save_content = content[:1024 * 1024]',
      '    body_file = out_dir / (probe_id + ".body")',
      '    body_file.write_bytes(save_content)',
      '    result["body_truncated"] = len(content) > len(save_content)',
      '    result["body_ref"] = "evidence/probes/%s.body" % probe_id',
      'hdr_prev = ""',
      'for k, v in mask_headers(spec["headers"]).items():',
      '    hdr_prev += "%s: %s\\n" % (k, v)',
      'body_text = spec.get("body") or ""',
      'body_prev = mask_text(body_text)[:500]',
      'meta = {"schema": "armament-probe/v1", "probe_id": probe_id, "at": result.get("at"),',
      '        "request": {"method": spec["method"], "url": spec["url"], "headers": mask_headers(spec["headers"]),',
      '                    "body_sha256": hashlib.sha256(body_text.encode("utf-8")).hexdigest() if body_text else "",',
      '                    "body_length": len(body_text.encode("utf-8")), "body_preview": body_prev},',
      '        "attempts": attempts, "response": {k: v for k, v in result.items() if k not in ("ok", "probe_id", "at", "attempts", "body_snippet")},',
      '        "body_snippet": result.get("body_snippet", ""),',
      '        "request_headers_preview": hdr_prev}',
      'meta_file = out_dir / (probe_id + ".json")',
      'meta_file.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")',
      'result["evidence_ref"] = "evidence/probes/%s.json" % probe_id',
      'result["meta_file"] = str(meta_file)',
      'status = int(result.get("status") or 0)',
      'length = int(result.get("length") or 0)',
      'if result.get("error") and status == 0:',
      '    cls = "network_error"; hint = "请求未完成/网络错误：不能据此判漏洞阴性；先校准代理/目标可达性，再重试或换出口。"',
      'elif status in (502, 503, 504):',
      '    cls = "gateway_error"; hint = "网关错误（%d）：可能是环境噪声或上游不可用，不要直接判 ruled_out；换时间/出口重试并记录。" % status',
      'elif status in (301, 302, 303, 307, 308):',
      '    loc = str((result.get("headers") or {}).get("Location") or (result.get("headers") or {}).get("location") or "")',
      '    cls = "auth_redirect" if re.search(r"login|logon|sso|auth|cas|passport", loc, re.I) else "redirect"',
      '    hint = "重定向到登录/SSO（%s）：说明请求未认证到达业务分支，不代表接口无洞；检查认证要求和入口前置条件。" % (loc[:120] or "-")',
      'elif length == 0:',
      '    cls = "empty_body"; hint = "响应 0 字节：很可能缺少前置参数/分支开关未进入业务分支；不得判 ruled_out，标为 needs_precondition 并补全隐藏参数后再测。"',
      'else:',
      '    cls = "normal"; hint = ""',
      'result["classification"] = cls',
      'result["hint"] = hint',
      'if len(attempts) > 1 and all((a.get("status"), a.get("length"), a.get("hash")) == (attempts[0].get("status"), attempts[0].get("length"), attempts[0].get("hash")) for a in attempts):',
      '    result["stable"] = True',
      'print("__ARMAMENT_PROBE__" + json.dumps(result, ensure_ascii=False))',
    ].join('\n') + `\nPYEOF`
    const totalTimeout = Math.max(3000, Math.min(600000, (Number(timeoutMs) || 15000) * retryCount + 5000))
    const execOut = await this.dshExec({
      target: resolved.name, sessionId, agent, script: py, timeoutMs: totalTimeout, proxy,
    })
    const stdout = String(execOut?.stdout || '')
    const markerLine = stdout.split(/\r?\n/).reverse().find(line => line.startsWith('__ARMAMENT_PROBE__'))
    if (!markerLine) {
      throw new BridgeError('PROBE_FAILED', `probe 脚本未返回结果（exit=${execOut?.code ?? '?'}）。stdout/stderr 摘要：${text(stdout.slice(-500), 500)}`, 500)
    }
    let probe
    try {
      probe = JSON.parse(markerLine.slice('__ARMAMENT_PROBE__'.length))
    } catch (error) {
      throw new BridgeError('PROBE_FAILED', `probe 返回 JSON 解析失败：${text(error?.message ?? error, 200)}`, 500)
    }
    if (probe.ok === false && probe.error && probe.status === 0) {
      probe.classification = probe.classification || 'network_error'
      probe.hint = probe.hint || '请求未完成/网络错误：不能据此判漏洞阴性；请检查目标可达性/代理出口后重试。'
    }
    probe.target = resolved.name
    probe.method = methodS
    probe.url = parsedUrl.href
    probe.proxy = execOut?.proxy || null
    let leadOut = null
    if (recordLead) {
      const leadState = String(state || '').trim().toLowerCase()
      const existingLead = leadId ? await this._leadStoreFor(resolved.path).get(leadId).catch(() => null) : null
      let effectiveState = leadState
      if (!effectiveState && probe.classification === 'empty_body' && (!existingLead || existingLead.state === 'new')) {
        effectiveState = 'needs_precondition'
      }
      const baseline = { status: Number(probe.status ?? 0), length: Number(probe.length ?? 0), hash: probe.hash || '', content_type: probe.content_type || '', snippet: text(probe.body_snippet || '', 300), at: probe.at || new Date().toISOString() }
      const attempt = { at: probe.at || new Date().toISOString(), status: String(probe.status ?? 0), length: String(probe.length ?? 0), hash: probe.hash || '', result: probe.classification || 'probe', note: text(attemptNote || note || probe.hint || '', 400) }
      const leadInput = {
        url: parsedUrl.href, method: methodS, params,
        source: source || 'armament_probe', source_ref: probe.evidence_ref || '',
        preconditions, branch_switches: branchSwitches, sibling_routes: siblingRoutes,
        state: effectiveState || undefined, notes: note, baseline, attempt,
      }
      // 网络错误/503 网关噪声不自动新建 Lead（除非调用方显式给了 lead_id 要记录本次尝试）；
      // 避免代理抖动或环境故障污染攻击面账本。
      const noise = probe.classification === 'network_error' || probe.classification === 'gateway_error'
      try {
        if (leadId) {
          leadOut = await this._leadStoreFor(resolved.path).update(leadId, {
            baseline, attempt, state: effectiveState || undefined,
            notes: note !== undefined && note !== '' ? note : undefined,
            params: params || undefined, preconditions: preconditions || undefined,
            branch_switches: branchSwitches || undefined, sibling_routes: siblingRoutes || undefined,
          })
        }
        if (!leadOut && !noise) leadOut = await this._leadStoreFor(resolved.path).add({ ...leadInput, lead_id: leadId || undefined })
      } catch (error) {
        this.logger?.warn?.(`dsh-armament: probe 自动写 Lead 失败：${text(error?.message ?? error, 200)}`)
      }
    }
    if (leadOut?.lead) {
      probe.lead_id = leadOut.lead.id
      probe.lead_state = leadOut.lead.state
      probe.lead_merged = Boolean(leadOut.merged)
    } else {
      probe.lead_id = leadId || ''
    }
    return probe
  }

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
    const findingIdOut = text(result.finding_id ?? (k === 'finding' ? result.evidence_id : '') ?? '', 120)
    const autoGrade = k === 'finding' && findingIdOut
      ? this._scheduleAutoGrade({
          target: resolved.name,
          findingId: findingIdOut,
          sessionId,
          trigger: result.merged ? 'record_merged' : 'record',
        })
      : false
    return {
      ok: result.ok !== false,
      target: resolved.name,
      intent_id: text(result.intent_id ?? id, 120),
      related_intent_id: text(result.related_intent_id ?? relId, 120),
      kind: text(result.kind ?? k, 20),
      evidence_id: text(result.evidence_id ?? '', 120),
      finding_id: findingIdOut,
      duplicate_of: text(result.duplicate_of ?? '', 120),
      merged: Boolean(result.merged),
      evidence_ref: text(result.evidence_ref ?? '', 300),
      graph_state: text(result.graph_state ?? '', 40),
      downgraded: text(result.downgraded ?? '', 80),
      auto_grade: autoGrade ? 'queued' : '',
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
      const verifiedFindingId = text(parsed.finding_id ?? fid, 160)
      const autoGrade = verdict === 'confirm'
        ? this._scheduleAutoGrade({
            target: resolved.name,
            findingId: verifiedFindingId,
            sessionId,
            trigger: 'verify_confirm',
            skipIfGraded: true,
          })
        : false
      return {
        ok: true,
        target: resolved.name,
        finding_id: verifiedFindingId,
        related_intent_id: relId,
        result: verdict,
        db_status: text(parsed.db_status ?? '', 40),
        verification_proof: text(verification.independence_proof ?? '', 40),
        verifier_agent: text(verification.verifier_agent ?? verifierAgent, 80),
        goals_closed: arr(parsed.goals_closed).map(g => text(g, 120)),
        auto_grade: autoGrade ? 'queued' : '',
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

  /** 人工确认动作的预览信息（不再签发一次性 actionRef 令牌）。 */
  async previewAction({ target, action, params, sessionId }) {
    this.requireControl()
    const resolved = await this.resolveTarget(target, { sessionId })
    const request = buildControlRequest(resolved.path, action, params ?? {})
    const summary = formatActionSummary(action, resolved.name, request.body)
    return {
      target: resolved.name,
      target_path: resolved.path,
      action,
      action_label: CONTROL_ACTIONS[action]?.label ?? action,
      summary,
      params: request.body,
      endpoint: request.endpoint,
    }
  }

  /** 用户确认后直接执行控制动作；scope/写操作保留人工确认与审计记录。 */
  async executeAction({ target, action, params, actor, reason, sessionId }) {
    this.requireControl()
    const preview = await this.previewAction({ target, action, params, sessionId })
    const body = { ...preview.params, confirm: true }
    if (!body.actor) body.actor = text(actor, 160) || 'armament'
    try {
      const result = await this._requestJson(preview.endpoint, { method: 'POST', body })
      this._snapshotCache.delete(preview.target_path)
      await this._audit({
        kind: 'control_action',
        ok: true,
        actor: text(actor, 160) || 'armament',
        target: preview.target,
        action: preview.action,
        reason: text(reason, 400),
        summary: text(preview.summary, 400),
      })
      return { ok: result?.ok !== false, target: preview.target, action: preview.action, summary: preview.summary, result }
    } catch (error) {
      await this._audit({
        kind: 'control_action',
        ok: false,
        actor: text(actor, 160) || 'armament',
        target: preview.target,
        action: preview.action,
        reason: text(reason, 400),
        error: text(error?.message ?? error, 300),
      })
      throw error
    }
  }

  // ===== 继续确认（AI 判断可能无法突破时向用户弹窗询问） =====

  _publicContinueRequest(req) {
    if (!req) return null
    return {
      id: req.id,
      session_id: req.session_id || '',
      target: req.target || '',
      target_name: req.target_name || '',
      intent_id: req.intent_id || '',
      actor: req.actor || '',
      reason: req.reason || '',
      progress: req.progress || '',
      created_at: req.created_at,
      expires_at: req.expires_at,
      status: req.status,
      decision: req.decision || '',
      note: req.note || '',
    }
  }

  /** 返回仍在等待用户决定的请求；超时请求自动按 stop 结算。 */
  pendingContinue(sessionId = '') {
    const now = Date.now()
    const sid = text(sessionId, 200).trim()
    for (const req of [...this._continueRequests.values()]) {
      if (req.status === 'pending' && req.expires_at <= now) {
        this._settleContinue(req.id, 'stop', '超过等待时限，自动默认停止', 'timeout')
      }
      if (req.status !== 'pending' && req.settled_at && now - req.settled_at > 24 * 3600 * 1000) {
        this._continueRequests.delete(req.id)
      }
    }
    return [...this._continueRequests.values()]
      .filter(req => req.status === 'pending' && (!sid || !req.session_id || req.session_id === sid))
      .map(req => this._publicContinueRequest(req))
  }

  _settleContinue(id, decision, note = '', status = 'answered') {
    const req = this._continueRequests.get(text(id, 120))
    if (!req) return null
    if (req.status !== 'pending') return this._publicContinueRequest(req)
    req.status = status
    req.decision = ['continue', 'redirect', 'stop'].includes(decision) ? decision : 'stop'
    req.note = text(note, 600)
    req.answered_at = Date.now()
    req.settled_at = req.answered_at
    if (req._timer) { clearTimeout(req._timer); req._timer = null }
    const publicReq = this._publicContinueRequest(req)
    const waiters = this._continueWaiters.get(req.id)
    if (waiters) {
      this._continueWaiters.delete(req.id)
      for (const resolveWaiter of waiters) {
        try { resolveWaiter(publicReq) } catch {}
      }
    }
    return publicReq
  }

  /** 面板弹窗回传用户决定：continue / redirect（换方向）/ stop。 */
  async resolveContinue(id, decision, note = '', actor = 'panel') {
    const raw = String(decision || '').trim().toLowerCase()
    const normalized = raw === 'continue' || raw === '继续' ? 'continue'
      : raw === 'redirect' || raw === 'change' || raw === '换方向' ? 'redirect'
      : raw === 'stop' || raw === '停止' ? 'stop' : ''
    if (!normalized) {
      throw new BridgeError('INVALID_PARAMS', 'decision 只允许 continue / redirect / stop', 400)
    }
    const req = this._continueRequests.get(text(id, 120))
    if (!req) throw new BridgeError('CONTINUE_NOT_FOUND', '找不到该继续确认请求（可能已处理或已过期）', 404)
    const settled = this._settleContinue(req.id, normalized, text(note, 600), 'answered')
    try {
      await this._audit({
        kind: 'continue_decision',
        actor: text(actor, 160) || 'panel',
        request_id: req.id,
        target: req.target_name || req.target || '',
        decision: normalized,
        note: text(note, 400),
      })
    } catch {}
    return { ok: true, request: settled }
  }

  /**
   * AI 主动请求继续：阻塞等待用户在插件面板弹窗中选择继续 / 换方向 / 停止。
   * 超时未响应默认 stop；插件退出时 dispose 也会按 stop 结束。
   */
  async askContinue({
    sessionId, target = '', reason = '', progress = '',
    timeoutMs = 600000, actor = '', intentId = '',
  } = {}) {
    const why = text(reason, 1200).trim()
    if (!why) throw new BridgeError('INVALID_PARAMS', 'reason 不能为空：请说明为什么可能无法继续突破', 400)
    let targetName = text(target, 200).trim()
    let targetPath = ''
    if (targetName) {
      try {
        const resolved = await this.resolveTarget(targetName, { sessionId })
        targetName = resolved.name
        targetPath = resolved.path
      } catch {}
    }
    const run = this._findDshWorkerRun({ sessionId, agent: actor })
    if (!targetName && run?.target) targetName = run.target
    if (!targetPath && run?.targetPath) targetPath = run.targetPath
    const ttl = Math.max(30_000, Math.min(1_800_000, Math.floor(Number(timeoutMs) || 600_000)))
    const now = Date.now()
    const id = `ask_${randomBytes(8).toString('hex')}`
    const req = {
      id,
      session_id: text(sessionId, 200).trim(),
      target: targetPath,
      target_name: targetName,
      intent_id: text(intentId || run?.intentId || '', 120),
      actor: text(actor, 160),
      reason: why,
      progress: text(progress, 1200),
      created_at: now,
      expires_at: now + ttl,
      status: 'pending',
      decision: '',
      note: '',
      _timer: null,
    }
    this._continueRequests.set(id, req)
    try {
      await this._audit({
        kind: 'continue_requested',
        actor: req.actor || 'dsh-worker',
        request_id: id,
        target: req.target_name || '',
        intent_id: req.intent_id || '',
        reason: why.slice(0, 400),
      })
    } catch {}
    const result = await new Promise((resolveWaiter) => {
      let list = this._continueWaiters.get(id)
      if (!list) { list = []; this._continueWaiters.set(id, list) }
      list.push(resolveWaiter)
      req._timer = setTimeout(() => {
        this._settleContinue(id, 'stop', '超过等待时限，自动默认停止', 'timeout')
      }, ttl)
      if (typeof req._timer.unref === 'function') req._timer.unref()
    })
    return { ...result, timed_out: result.status === 'timeout' }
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
    lines.push(
      `- ${t.name}${t.current ? '（当前）' : ''}｜状态：${t.status || '未知'}｜已确认发现：${t.finding_counts.confirmed}｜可报告：${t.finding_counts.reportable}`,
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
  ].filter(Boolean)
  if (s.proxy_pool) {
    const d = s.proxy_pool.default_id === 'direct'
      ? '直连'
      : (s.proxy_pool.proxies || []).find(p => p.id === s.proxy_pool.default_id)?.display_url || '未设置（回退直连）'
    lines.push(`默认出口：${d}（共 ${s.proxy_pool.count || 0} 个代理）`)
  }
  if (Array.isArray(s.pending_continue) && s.pending_continue.length) {
    for (const c of s.pending_continue) lines.push(`等待用户决定：${c.actor || 'Worker'}｜${c.reason}`)
  }
  if (s.leads_summary) {
    const ls = s.leads_summary
    const counts = Object.entries(ls.counts || {}).filter(([, v]) => Number(v) > 0).map(([k, v]) => `${LEAD_STATE_CN[k] || k} ${v}`).join('，') || '无'
    lines.push(`线索账本：共 ${ls.total} 条（${counts}）`)
    for (const l of (ls.top || []).slice(0, 6)) {
      const marks = []
      if (l.preconditions?.length) marks.push(`前置:${l.preconditions.slice(0, 2).join('/')}`)
      if (l.branch_switches?.length) marks.push(`分支:${l.branch_switches.slice(0, 2).join('/')}`)
      if (l.baseline?.status !== undefined) marks.push(`基线 ${l.baseline.status}/${l.baseline.length}B`)
      lines.push(`- ${l.id}｜${l.state_cn}｜${l.method} ${l.url}${l.params?.length ? `｜参数:${l.params.slice(0, 5).join(',')}` : ''}${marks.length ? `｜${marks.join('｜')}` : ''}${l.note ? `｜${l.note}` : ''}`)
    }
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
    `摘要：${brief.summary}`,
    `负责人：${brief.owner || '未领取'}｜关联目标：${brief.goal_id || '无'}`,
    brief.why ? `\n为什么做：\n${brief.why}` : '',
    brief.falsify ? `\n证伪条件：\n${brief.falsify}` : '',
    brief.acceptance ? `\n验收标准：\n${brief.acceptance}` : '',
    brief.details ? `\n详细说明：\n${brief.details}` : '',
  ].filter(Boolean).join('\n')
}