/**
 * dsh-armament Host service.
 *
 * Only talks to the Armament dashboard HTTP API on loopback and never reads
 * target directories or token files directly. All payloads returned to the
 * browser or model pass through a field whitelist so evidence paths, tokens and
 * runtime configuration cannot leak.
 */
import { randomBytes } from 'node:crypto'
import { appendFile, mkdir, readFile, writeFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'

export const PLUGIN_VERSION = '0.3.0'
export const NORMALIZED_SCHEMA = 'dsh-armament/v1'

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1'])
const DEFAULT_TIMEOUT_MS = 5000
const DEFAULT_CACHE_MS = 1200
const ACTION_REF_TTL_MS = 120_000
const MAX_TEXT = 2000
const MAX_DETAIL = 12000
const MAX_DSH_WORKER_RUNS = 32
const DSH_WORKER_KEEP_MS = 120_000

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
      used: num(budget.used),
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
      used: num(item.used),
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
    mission,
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
    this.baseUrl = normalizeBaseUrl(options.dashboardUrl)
    this.timeoutMs = num(options.requestTimeoutMs, DEFAULT_TIMEOUT_MS)
    this.cacheMs = num(options.cacheMs, DEFAULT_CACHE_MS)
    this.allowControl = options.allowControl !== false
    this.auditFile = options.auditFile || join(homedir(), '.dsh', 'armament', 'audit.jsonl')
    this.bindingsFile = options.bindingsFile || join(homedir(), '.dsh', 'armament', 'session-bindings.json')
    this.logger = options.logger
    this._targetsCache = { at: 0, value: undefined }
    this._snapshotCache = new Map()
    this._actionRefs = new Map()
    this._channels = {}
    this._dshWorkers = new Map()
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

  /** Return (and auto-bind on first use) the project for one conversation. */
  async sessionInfo(sessionId) {
    const sid = text(sessionId, 200).trim()
    if (!sid) throw new BridgeError('NO_SESSION', '缺少会话 id', 400)
    await this._loadBindings()
    const before = this._sessionBindings.get(sid) || ''
    const target = await this.resolveTarget('', { sessionId: sid })
    return {
      session_id: sid,
      target: target.name,
      target_info: pickTarget(target),
      bound: Boolean(before),
      auto_bound: !before,
    }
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
  registerDshWorker({ childId, name, label, target, intentId, sessionId } = {}) {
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
    }
    const run = {
      childId: id,
      name: text(name, 80),
      label: text(label, 300),
      target: text(target, 160),
      intentId: text(intentId, 120),
      conversationId: text(sessionId, 200).trim(),
      status: 'running',
      startedAt: now,
      settledAt: 0,
      stopReason: '',
    }
    this._dshWorkers.set(id, run)
    return this._publicDshWorker(run)
  }

  settleDshWorker(childId, { status = 'done', stopReason = '' } = {}) {
    const run = this._dshWorkers.get(text(childId, 120).trim())
    if (!run) return
    if (run.status !== 'running') return
    run.status = status === 'failed' ? 'failed' : 'done'
    run.stopReason = text(stopReason, 60)
    run.settledAt = Date.now()
  }

  _publicDshWorker(run) {
    const now = Date.now()
    const end = run.status === 'running' ? now : (run.settledAt || now)
    return {
      id: run.childId,
      name: run.name || run.childId,
      label: run.label,
      target: run.target,
      intent_id: run.intentId,
      status: run.status,
      status_cn: run.status === 'running' ? '执行中' : (run.status === 'failed' ? '异常结束' : '已完成'),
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
      if (run.status !== 'running' && now - run.settledAt > DSH_WORKER_KEEP_MS) this._dshWorkers.delete(key)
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
        if (bound) item = list.targets.find(t => t.name === bound || t.base_name === bound)
        if (!item) {
          item = list.targets.find(t => t.current) ?? list.targets[0]
          if (!item) throw new BridgeError('NO_TARGETS', 'Armament 工作区里没有可用目标', 404)
          this._sessionBindings.set(sid, item.name)
          await this._saveBindings()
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
      used: num(found.used),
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
    const lease = Math.max(60, Math.min(7200, Math.floor(num(ttl, 1800))))
    const resolved = await this.resolveTarget(target, { sessionId })
    const result = await this._dshWrite(resolved.path, '/api/dsh/claim', {
      target: resolved.path, intent_id: id, agent: worker, ttl: lease,
    }, { target: resolved.name, action: 'dsh_claim', intent_id: id, agent: worker })
    return {
      ok: result.ok !== false,
      target: resolved.name,
      intent_id: text(result.intent_id ?? id, 120),
      owner: text(result.owner ?? worker, 130),
      state: text(result.state ?? 'running', 40),
      summary: text(result.summary ?? '', 800),
      lease_until: text(result.lease_until ?? '', 60),
      ttl: num(result.ttl, lease),
      message: text(result.message ?? '', 300),
    }
  }

  async dshHeartbeat({ target, intentId, agent, ttl, sessionId } = {}) {
    const id = this.cleanDshIntent(intentId)
    const worker = this.cleanDshAgent(agent)
    const lease = Math.max(60, Math.min(7200, Math.floor(num(ttl, 1800))))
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
    }
  }

  /** Record evidence/fact through Armament's official body_api (visible in dashboard). */
  async dshRecord({ target, intentId, agent, kind, payload, sessionId } = {}) {
    const id = this.cleanDshIntent(intentId)
    const worker = this.cleanDshAgent(agent)
    const k = text(kind ?? 'evidence', 20).trim().toLowerCase()
    if (!['evidence', 'fact'].includes(k)) {
      throw new BridgeError('INVALID_PARAMS', 'kind 只允许 evidence 或 fact', 400)
    }
    const data = obj(payload)
    const title = text(data.title, 300).trim()
    const summary = text(data.summary ?? data.note, 4000).trim()
    if (!title) throw new BridgeError('INVALID_PARAMS', 'armament_record 需要 title', 400)
    if (!summary) throw new BridgeError('INVALID_PARAMS', 'armament_record 需要 summary', 400)
    const cleanPayload = { ...data, title, summary }
    if (JSON.stringify(cleanPayload).length > 12000) {
      throw new BridgeError('INVALID_PARAMS', 'payload 过大（上限 12000 字符），请精简后再记录', 400)
    }
    const resolved = await this.resolveTarget(target, { sessionId })
    const result = await this._dshWrite(resolved.path, '/api/dsh/record', {
      target: resolved.path, intent_id: id, agent: worker, kind: k, payload: cleanPayload,
    }, { target: resolved.name, action: 'dsh_record', intent_id: id, agent: worker, kind: k })
    return {
      ok: result.ok !== false,
      target: resolved.name,
      intent_id: text(result.intent_id ?? id, 120),
      kind: text(result.kind ?? k, 20),
      evidence_id: text(result.evidence_id ?? '', 120),
      evidence_ref: text(result.evidence_ref ?? '', 300),
    }
  }

  async dshFinish({ target, intentId, agent, state, verdict, reason, evidence, tried, remaining, blockedBy, sessionId } = {}) {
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
    }, { target: resolved.name, action: 'dsh_finish', intent_id: id, agent: worker, state: st })
    return {
      ok: result.ok !== false,
      target: resolved.name,
      intent_id: text(result.intent_id ?? id, 120),
      state: text(result.state ?? st, 40),
      verdict: text(result.verdict ?? vd, 40),
      evidence_count: num(result.evidence_count, refs.length),
      reason: text(result.reason ?? reason ?? '', 500),
    }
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
      `- ${t.name}${t.current ? '（当前）' : ''}｜状态：${t.status || '未知'}｜已确认发现：${t.finding_counts.confirmed}｜可报告：${t.finding_counts.reportable}｜意图预算：${budget.used}/${budget.allocated}（${budget.pct}%）｜意图数：${budget.intent_count}`,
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
    `预算：${brief.used}/${brief.budget}，剩余 ${brief.remaining}｜负责人：${brief.owner || '未领取'}｜关联目标：${brief.goal_id || '无'}`,
    brief.why ? `\n为什么做：\n${brief.why}` : '',
    brief.falsify ? `\n证伪条件：\n${brief.falsify}` : '',
    brief.acceptance ? `\n验收标准：\n${brief.acceptance}` : '',
    brief.details ? `\n详细说明：\n${brief.details}` : '',
  ].filter(Boolean).join('\n')
}