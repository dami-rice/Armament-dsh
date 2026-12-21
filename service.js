/**
 * dsh-armament Host service.
 *
 * Only talks to the Armament dashboard HTTP API on loopback and never reads
 * target directories or token files directly. All payloads returned to the
 * browser or model pass through a field whitelist so evidence paths, tokens and
 * runtime configuration cannot leak.
 */
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { access, appendFile, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { homedir } from 'node:os'
import { promisify } from 'node:util'

import { DashboardHost, DashboardHostError, PACKAGE_ROOT, defaultArmamentDataDir, resolvePython } from './dashboard_host.js'

const execFileAsync = promisify(execFile)

export const PLUGIN_VERSION = '0.7.1'
export const NORMALIZED_SCHEMA = 'dsh-armament/v1'

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1'])
const DEFAULT_TIMEOUT_MS = 5000
const DEFAULT_CACHE_MS = 1200
const ACTION_REF_TTL_MS = 120_000
const MAX_TEXT = 2000
const MAX_DETAIL = 12000
const MAX_DSH_WORKER_RUNS = 32
const DSH_WORKER_KEEP_MS = 120_000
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

function parseScopeEntry(raw, defaultScheme) {
  let s = String(raw ?? '').trim()
  if (!s) return null
  let scheme = defaultScheme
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
    const host = url.hostname
    const port = url.port || (scheme === 'https' ? '443' : '80')
    const bracketed = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host
    return { host: `${bracketed}:${port}`, scheme, loopback: LOOPBACK_HOSTS.has(host.toLowerCase()) }
  }
  s = s.replace(/[/?#].*$/, '')
  const m = s.match(/^(\[[^\]]+\]|[^:/\s]+)(?::(\d{1,5}))?$/)
  if (!m) throw new BridgeError('INVALID_PARAMS', `scope 目标格式应为 host:port 或 URL：${raw}`, 400)
  const host = m[1]
  const port = m[2] || (scheme === 'https' ? '443' : '80')
  const portNum = Number(port)
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new BridgeError('INVALID_PARAMS', `scope 端口不合法：${raw}`, 400)
  }
  return { host: `${host}:${portNum}`, scheme, loopback: LOOPBACK_HOSTS.has(host.toLowerCase()) }
}

/** Parse one or more scope targets (URLs or host:port) into exact Armament host:port entries. */
export function parseProjectScope(rawScope, rawScheme = '') {
  const schemeInput = String(rawScheme ?? '').trim().toLowerCase()
  if (schemeInput && schemeInput !== 'http' && schemeInput !== 'https') {
    throw new BridgeError('INVALID_PARAMS', 'scheme 只允许 http 或 https', 400)
  }
  const defaultScheme = schemeInput || 'http'
  const parts = Array.isArray(rawScope) ? rawScope : String(rawScope ?? '').split(/[\n,，;；]+/)
  const hosts = []
  let scheme = defaultScheme
  let allLoopback = true
  for (const part of parts) {
    const parsed = parseScopeEntry(part, defaultScheme)
    if (!parsed) continue
    scheme = parsed.scheme
    if (!hosts.includes(parsed.host)) hosts.push(parsed.host)
    if (!parsed.loopback) allLoopback = false
  }
  if (!hosts.length) throw new BridgeError('INVALID_PARAMS', '缺少 scope：请提供至少一个 host:port 或 URL', 400)
  if (hosts.length > 20) throw new BridgeError('INVALID_PARAMS', 'scope 目标过多（最多 20 个）', 400)
  return { hosts, scheme, all_loopback: allLoopback }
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
  const ok = preset === 'danger-full-access' || sandbox === 'danger-full-access'
  const label = ok
    ? '完全权限'
    : (preset === 'workspace-write' || sandbox === 'workspace-write' ? '工作区内修改' : (preset || sandbox || '受限模式'))
  return { checked: true, ok, status: ok ? 'verified_full' : 'denied',
    preset, sandbox, label }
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

  const project = {
    name: text(projectRaw.name ?? meta.target_name ?? '', 160),
    target: text(projectRaw.target ?? meta.target_name ?? '', 160),
    campaign_status: text(projectRaw.campaign_status ?? '', 60),
    campaign_status_cn: text(projectRaw.campaign_status_cn ?? projectRaw.campaign_status ?? '', 60),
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
      const mission = obj(p.mission ?? p)
      const cleaned = {}
      if (Array.isArray(mission.goals)) cleaned.goals = mission.goals.slice(0, 20).map(g => text(g, 500))
      if (Array.isArray(mission.scope)) cleaned.scope = mission.scope.slice(0, 30).map(s => text(s, 400))
      if (Array.isArray(mission.forbidden)) cleaned.forbidden = mission.forbidden.slice(0, 30).map(s => text(s, 400))
      if (typeof mission.notes === 'string') cleaned.notes = text(mission.notes, 2000)
      if (Object.keys(cleaned).length === 0) {
        throw new BridgeError('INVALID_PARAMS', 'mission_update 需要 goals/scope/forbidden/notes 中至少一项', 400)
      }
      out.mission = cleaned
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
    this._targetsCache = { at: 0, value: undefined }
    this._snapshotCache = new Map()
    this._actionRefs = new Map()
    this._channels = {}
    this._dshWorkers = new Map()
    this._dshWorkerHandles = new Map()
    this._dshWorkersSave = Promise.resolve()
    this._dshHeartbeatTimer = null
    this._dshHeartbeatBusy = false
    this._loadDshWorkers()
    this._sessionBindings = new Map()
    this._bindingsLoaded = false
    this._inflightTargets = undefined
    this._inflightSnapshots = new Map()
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

  /** Track one DSH Worker subagent spawned by armament_worker_run while it is alive. */
  registerDshWorker({ childId, name, label, target, targetPath, scopeHosts, intentId, agent, sessionId, handle } = {}) {
    const id = text(childId, 120).trim()
    if (!id) return null
    const now = Date.now()
    for (const [key, run] of this._dshWorkers) {
      if (run.status !== 'running' && now - run.settledAt > DSH_WORKER_KEEP_MS) this._dshWorkers.delete(key)
    }
    while (this._dshWorkers.size >= MAX_DSH_WORKER_RUNS) {
      const oldest = [...this._dshWorkers.entries()].sort((a, b) => a[1].startedAt - b[1].startedAt)[0]
      if (!oldest) break
      this._dshWorkers.delete(oldest[0])
      this._dshWorkerHandles.delete(oldest[0])
    }
    const run = {
      childId: id,
      name: text(name, 80),
      label: text(label, 300),
      target: text(target, 160),
      targetPath: text(targetPath, 500),
      scopeHosts: normalizeScopeHosts(scopeHosts),
      intentId: text(intentId, 120),
      attemptId: '',
      agent: text(agent, 130),
      conversationId: text(sessionId, 200).trim(),
      status: 'running',
      claimed: false,
      cancelRequested: false,
      startedAt: now,
      settledAt: 0,
      stopReason: '',
    }
    this._dshWorkers.set(id, run)
    if (handle && typeof handle === 'object') this._dshWorkerHandles.set(id, handle)
    void this._saveDshWorkers()
    return this._publicDshWorker(run)
  }

  settleDshWorker(childId, { status = 'done', stopReason = '', release = true } = {}) {
    const id = text(childId, 120).trim()
    const run = this._dshWorkers.get(id)
    if (!run) return
    if (run.status !== 'running') return
    const nextStatus = DSH_WORKER_STATUSES.has(status) && status !== 'running' ? status : 'done'
    run.status = nextStatus
    run.stopReason = text(stopReason, 80)
    run.settledAt = Date.now()
    this._dshWorkerHandles.delete(id)
    void this._saveDshWorkers()
    // A1：Worker 结束/异常死亡后若意图仍停在 running，自动放回 open，避免 owner 锁死。
    if (release !== false && run.intentId) {
      const whyMap = {
        failed: `DSH Worker 异常结束（${run.stopReason || 'error'}），自动释放 running 意图`,
        cancelled: `DSH Worker 已取消（${run.stopReason || 'cancelled'}），自动释放 running 意图`,
        lost: `DSH Worker 状态丢失（${run.stopReason || 'lost'}），自动释放 running 意图`,
        done: `DSH Worker 已结束但未 finish（${run.stopReason || 'done'}），自动释放 running 意图`,
      }
      void this._releaseDshRunIntent(run, whyMap[run.status] || whyMap.done)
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
        const childId = text(item?.childId, 120).trim()
        if (!childId) continue
        const statusRaw = text(item.status, 20).trim()
        const stale = statusRaw === 'running' || !DSH_WORKER_STATUSES.has(statusRaw)
        this._dshWorkers.set(childId, {
          childId,
          name: text(item.name || childId, 80),
          label: text(item.label, 300),
          target: text(item.target, 160),
          targetPath: text(item.targetPath, 500),
          scopeHosts: normalizeScopeHosts(item.scopeHosts),
          intentId: text(item.intentId, 120),
          attemptId: text(item.attemptId, 160),
          agent: text(item.agent, 130),
          conversationId: text(item.conversationId, 200).trim(),
          status: stale ? 'lost' : statusRaw,
          claimed: item.claimed === true,
          cancelRequested: item.cancelRequested === true,
          startedAt: num(item.startedAt, Date.now()),
          settledAt: stale ? Date.now() : num(item.settledAt, 0),
          stopReason: stale ? 'plugin_restart' : text(item.stopReason, 80),
        })
      }
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 读取 DSH Worker 记录失败：${text(error?.message ?? error, 300)}`)
    }
  }

  _saveDshWorkers() {
    // 串行化写盘，避免 register/settle/cancel 几乎同时触发时旧快照覆盖新快照。
    const payload = JSON.stringify({
      version: 1,
      workers: [...this._dshWorkers.values()].slice(-MAX_DSH_WORKER_RUNS),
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

  async _releaseDshRunIntent(run, reason = '') {
    const iid = text(run?.intentId ?? '', 120).trim()
    if (!iid) return
    let targetPath = text(run?.targetPath ?? '', 500).trim()
    if (!targetPath && !text(run?.target ?? '', 160).trim()) return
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
    const iid = text(intentId ?? run?.intentId ?? '', 120).trim()
    const why = text(detail ?? '', 500)
    await this._audit({
      kind: 'worker_preflight', ok: Boolean(ok), actor: 'armament-worker',
      target: run?.target || text(target ?? '', 160),
      agent: worker, intent_id: iid,
      status: ok ? 'verified_full' : 'failed_preflight', detail: why,
    })
    if (!ok) {
      if (run) {
        if (!run.agent) run.agent = worker
        if (iid) run.intentId = iid
        this.settleDshWorker(run.childId, { status: 'failed', stopReason: 'failed_preflight' })
        if (run.conversationId && typeof this.autoDispatch?.notifyWorkerFinished === 'function') {
          try {
            await this.autoDispatch.notifyWorkerFinished({
              sessionId: run.conversationId,
              target: run.target,
              worker: {
                name: run.name || run.childId,
                child_id: run.childId,
                intent_id: iid,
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
      return { ok: false, status: 'failed_preflight', intent_id: iid, detail: why }
    }
    return { ok: true, status: 'verified_full', intent_id: iid }
  }

  _findDshWorkerRun({ sessionId, agent } = {}) {
    const sid = text(sessionId, 120).trim()
    const key = text(agent, 120).trim()
    if (sid && this._dshWorkers.has(sid)) return this._dshWorkers.get(sid)
    for (const run of this._dshWorkers.values()) {
      if (sid && run.childId === sid) return run
      const shortId = run.childId ? run.childId.slice(0, 8) : ''
      if (key && shortId && key.includes(shortId)) return run
      if (key && run.name && key.includes(run.name)) return run
    }
    return null
  }

  /**
   * WP-1：给 tools/pre-execute 出站闸门提供当前 Worker 作用域与 mproxy 端口。
   * 只读取 ~/.apf/active-proxy.json 这一份代理元数据，不读取任何目标文件内容。
   */
  _outboundProxyInfo(targetPath) {
    try {
      const activePath = join(homedir(), '.apf', 'active-proxy.json')
      const active = JSON.parse(readFileSync(activePath, 'utf8'))
      const activeTarget = resolve(String(active?.target || ''))
      const sameTarget = Boolean(targetPath) && activeTarget.toLowerCase() === resolve(String(targetPath)).toLowerCase()
      const port = Math.floor(Number(active?.port || 0))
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
      lost: '状态丢失（插件重启）',
    }
    return {
      id: run.childId,
      name: run.name || run.childId,
      label: run.label,
      target: run.target,
      intent_id: run.intentId,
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

  async _requestJson(path, { method = 'GET', body, timeoutMs } = {}) {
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
    let response
    try {
      response = await fetch(url, {
        method,
        headers: {
          accept: 'application/json',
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
      throw new BridgeError('DASHBOARD_ERROR', `Armament 仪表盘返回 HTTP ${response.status}：${message || '无错误说明'}`, response.status >= 400 && response.status < 500 ? 400 : 502)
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
    if (this._dshHeartbeatTimer) {
      clearInterval(this._dshHeartbeatTimer)
      this._dshHeartbeatTimer = null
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
  async createProject(input = {}) {
    this.ensureWritable()
    const sid = text(input.sessionId, 200).trim()
    if (!sid) throw new BridgeError('NO_SESSION', '缺少会话 id', 400)
    const name = normalizeProjectSlug(input.name)
    const scopeInfo = parseProjectScope(input.scope, input.scheme)
    const objective = text(input.objective, 4000).trim()
    if (!objective) throw new BridgeError('INVALID_PARAMS', '缺少 objective：请填写本次测试的目标、规则与授权边界', 400)
    const displayName = text(input.displayName ?? '', 80).replace(/[\r\n\t]+/g, ' ').trim()
    const allowWrite = bool(input.allowWrite)
    const lab = input.lab === undefined || input.lab === null || input.lab === '' ? scopeInfo.all_loopback : bool(input.lab)
    if (lab && !scopeInfo.all_loopback) {
      throw new BridgeError('INVALID_PARAMS', 'scope 包含非回环地址，不能使用 lab 模式', 400)
    }
    const workers = clampInt(input.workers, 1, 5, 2)
    const list = await this.targets({ fresh: true })
    const workspace = text(list.workspace || '', 500).trim()
    if (!workspace) throw new BridgeError('NO_WORKSPACE', 'Armament 仪表盘没有配置工作区，无法创建项目', 500)
    const workspaceResolved = resolve(workspace)
    const projectPath = resolve(workspaceResolved, name)
    if (dirname(projectPath) !== workspaceResolved) {
      throw new BridgeError('INVALID_PARAMS', '项目路径越界', 400)
    }
    const existing = list.targets.find(t => t.base_name === name || t.name === name || t.path === projectPath)
    if (existing) {
      throw new BridgeError('TARGET_EXISTS', `项目「${existing.name}」已存在；如需复用请直接绑定，不要重复创建`, 409, { name: existing.name })
    }
    try {
      await access(projectPath)
      throw new BridgeError('TARGET_EXISTS', `目录已存在：${projectPath}`, 409)
    } catch (error) {
      if (error instanceof BridgeError) throw error
    }
    const { bodyPath, python } = await this._resolveTooling(workspace)
    await mkdir(workspaceResolved, { recursive: true })
    try {
      await mkdir(projectPath)
    } catch (error) {
      if (error?.code === 'EEXIST') throw new BridgeError('TARGET_EXISTS', `项目目录已存在：${name}`, 409)
      throw new BridgeError('PROJECT_CREATE_FAILED', `创建项目目录失败：${error?.message || error}`, 500)
    }
    const args = [bodyPath, '--target', projectPath, 'mission', 'bootstrap']
    for (const host of scopeInfo.hosts) args.push('--scope', host)
    args.push('--scheme', scopeInfo.scheme, '--objective', objective, '--workers', String(workers), '--brief')
    if (lab) args.push('--lab')
    if (allowWrite) args.push('--allow-write')
    try {
      const run = await this._runTool(python, args, this.projectTimeoutMs, {
        cwd: projectPath, code: 'PROJECT_CREATE_FAILED', label: 'Armament 项目初始化失败',
      })
      const parsed = parseJsonLoose(run.stdout)
      if (!parsed?.ok) {
        const reason = parsed?.reason || parsed?.message || parsed?.error || 'mission bootstrap 未返回 ok'
        throw new Error(reason)
      }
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
    const target = refreshed.targets.find(t => normPath(t.path) === normPath(projectPath) || t.base_name === name)
    if (!target) {
      throw new BridgeError('PROJECT_CREATE_FAILED', `项目已初始化但未出现在 Armament 项目列表中：${projectPath}`, 500)
    }
    await this.bindSession(sid, target.name)
    await this.autoDispatch?.syncTarget?.(sid, target.name).catch(() => {})
    await this._audit({
      kind: 'project_create', ok: true, actor: 'armament-router', target: target.name,
      session_id: sid, scope: scopeInfo.hosts, lab, allow_write: allowWrite, workers,
    })
    return {
      ok: true,
      session_id: sid,
      target: target.name,
      base_name: target.base_name,
      path: target.path,
      project: pickTarget(target),
      scope: scopeInfo.hosts,
      scheme: scopeInfo.scheme,
      lab,
      allow_write: allowWrite,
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
    const details = text(input.details, 8000).trim()
    if (!summary) throw new BridgeError('INVALID_PARAMS', '缺少 summary（中文任务摘要）', 400)
    if (!details) throw new BridgeError('INVALID_PARAMS', '缺少 details（精确 URL/端点、执行步骤、证据要求）', 400)
    const target = await this.resolveTarget(input.target || '', { sessionId: sid })
    const list = await this.targets()
    const { bodyPath, python } = await this._resolveTooling(list.workspace || '')
    const budget = clampInt(input.budget, 100, 5000, 200)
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

  async snapshot(rawTarget, { fresh = false, sessionId = '' } = {}) {
    const sid = text(sessionId, 200).trim()
    const target = await this.resolveTarget(rawTarget, { sessionId: sid })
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

  async intentBrief(intentId, rawTarget, sessionId = '') {
    const id = text(intentId, 120).trim()
    if (!id) throw new BridgeError('INVALID_PARAMS', '缺少 intent_id', 400)
    const target = await this.resolveTarget(rawTarget, { sessionId })
    const raw = obj(await this._requestJson(`/api/snapshot?t=${encodeURIComponent(target.path)}`))
    const found = arr(raw.intents).map(obj).find(i => i.id === id || i.id.startsWith(id))
    if (!found) throw new BridgeError('INTENT_NOT_FOUND', `目标 ${target.name} 中找不到意图 ${id}`, 404)
    return {
      target: target.name,
      id: text(found.id, 100),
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

  cleanDshIntent(raw) {
    const id = text(raw, 120).trim()
    if (!id || /\s/.test(id)) throw new BridgeError('INVALID_PARAMS', '缺少或非法的 intent_id', 400)
    return id
  }

  async _dshWrite(targetPath, endpoint, body, auditEntry) {
    this.ensureWritable()
    const result = obj(await this._requestJson(endpoint, { method: 'POST', body }))
    this._snapshotCache.delete(targetPath)
    this._targetsCache = { at: 0, value: undefined }
    await this._audit({ kind: 'dsh_worker', ok: result.ok !== false, ...auditEntry })
    return result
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
    const resolved = await this.resolveTarget(target, { sessionId })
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

  /** Auto-account HTTP requests made by a DSH Worker through native DSH tools. */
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

  async dshRecord({ target, intentId, relatedIntentId, forceNewFinding, agent, kind, payload, sessionId } = {}) {
    const rawId = text(intentId ?? '', 120).trim()
    const id = rawId ? this.cleanDshIntent(rawId) : ''
    const rawRel = text(relatedIntentId ?? '', 120).trim()
    const relId = rawRel ? this.cleanDshIntent(rawRel) : ''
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
    const resolved = await this.resolveTarget(target, { sessionId })
    const result = await this._dshWrite(resolved.path, '/api/dsh/record', {
      target: resolved.path, intent_id: id, related_intent_id: relId,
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
        throw new BridgeError('VERIFY_FAILED', redactSecret(`Verifier 复核失败：${reason}`, token), 400)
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
    const resolved = await this.resolveTarget(target, { sessionId })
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
      if (run) this.settleDshWorker(run.childId, { status: 'done', stopReason: st, release: false })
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
      if (value.expires_at < now) this._actionRefs.delete(key)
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
    if (!record) throw new BridgeError('ACTION_REF_INVALID', '操作凭据无效、已过期或已使用，请重新发起并等待用户确认', 403)
    this._actionRefs.delete(key)
    if (record.expires_at < Date.now()) {
      throw new BridgeError('ACTION_REF_EXPIRED', '操作凭据已过期，请重新发起并等待用户确认', 403)
    }
    this.requireControl()
    try {
      const result = await this._requestJson(record.endpoint, { method: 'POST', body: record.body })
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
    `摘要：${brief.summary}`,
    `预算(实际扣配额)：${brief.used_actual ?? brief.used}/${brief.budget}，剩余 ${brief.remaining} · 估算对照 ${brief.used_reported || 0} 条（不扣配额）｜负责人：${brief.owner || '未领取'}｜关联目标：${brief.goal_id || '无'}`,
    brief.reconcile_warning ? `预算对账提示：${brief.reconcile_warning}` : '',
    brief.why ? `\n为什么做：\n${brief.why}` : '',
    brief.falsify ? `\n证伪条件：\n${brief.falsify}` : '',
    brief.acceptance ? `\n验收标准：\n${brief.acceptance}` : '',
    brief.details ? `\n详细说明：\n${brief.details}` : '',
  ].filter(Boolean).join('\n')
}