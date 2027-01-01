/**
 * Per-target structured attack-surface ledger (leads.json).
 *
 * The ledger is intentionally stored inside the target workspace (next to
 * state.db/findings.json) so it travels with the project and is visible to the
 * Planner/Workers without touching the Python state schema. All writes are
 * serialized in-process; the plugin host is the only writer.
 */
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { dirname, join } from 'node:path'

export const LEAD_STORE_VERSION = 1
export const LEAD_STATES = ['new', 'exploring', 'needs_precondition', 'candidate', 'confirmed_vuln', 'ruled_out', 'dead']
export const LEAD_STATE_CN = {
  new: '新线索',
  exploring: '调查中',
  needs_precondition: '缺前置条件',
  candidate: '候选漏洞',
  confirmed_vuln: '已确认漏洞',
  ruled_out: '已排除',
  dead: '死入口',
}
const MAX_LEADS = 800
const MAX_ATTEMPTS = 30
const MAX_ARRAY = 30

function text(value, max = 500) {
  if (value === undefined || value === null) return ''
  const out = typeof value === 'string' ? value : String(value)
  return out.length > max ? `${out.slice(0, max)}…` : out
}

function cleanList(value, max = MAX_ARRAY, itemMax = 300) {
  const raw = Array.isArray(value)
    ? value
    : String(value ?? '').split(/[\n,，;；]+/)
  const out = []
  for (const item of raw) {
    const v = text(item, itemMax).trim()
    if (v && !out.includes(v)) out.push(v)
    if (out.length >= max) break
  }
  return out
}

export function normalizeLeadMethod(method) {
  const m = String(method || 'GET').trim().toUpperCase().replace(/[^A-Z]/g, '') || 'GET'
  return m.slice(0, 12)
}

/**
 * Stable endpoint key: method + host/path + routing query parameters
 * (method/action/cmd/op/m/func/api). Ordinary query parameters (account,
 * userAccount, hidden fields, id branch switches) are deliberately excluded so
 * discovering hidden fields or test values merges into the same lead record.
 */
const ROUTE_PARAMS = ['method', 'action', 'cmd', 'op', 'm', 'func', 'api']
export function leadKey(method, url) {
  const raw = String(url || '').trim()
  if (!raw) return ''
  let parsed
  try {
    parsed = new URL(raw, 'http://_local_')
  } catch {
    parsed = null
  }
  const m = normalizeLeadMethod(method)
  if (!parsed) return `${m} ${raw.split(/[?#]/)[0]}`
  const host = parsed.host === '_local_' ? '' : parsed.host.toLowerCase()
  const route = []
  for (const key of ROUTE_PARAMS) {
    if (!parsed.searchParams.has(key)) continue
    const value = String(parsed.searchParams.get(key) || '').trim().toLowerCase()
    if (value) route.push(`${key}=${value}`)
  }
  const query = route.length ? `?${route.sort().join('&')}` : ''
  return `${m} ${host}${parsed.pathname || '/'}${query}`
}

export function makeLeadId(method, url) {
  const key = leadKey(method, url)
  return key ? `L-${createHash('sha1').update(key).digest('hex').slice(0, 10)}` : ''
}

function normalizeBaseline(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const out = {}
  const status = Number(raw.status ?? raw.status_code)
  if (Number.isFinite(status) && status >= 0) out.status = Math.floor(status)
  const length = Number(raw.length ?? raw.size ?? raw.size_download)
  if (Number.isFinite(length) && length >= 0) out.length = Math.floor(length)
  if (raw.hash) out.hash = text(raw.hash, 80)
  if (raw.content_type) out.content_type = text(raw.content_type, 120)
  if (raw.snippet) out.snippet = text(raw.snippet, 500)
  if (raw.at) out.at = text(raw.at, 60)
  return Object.keys(out).length ? out : null
}

function normalizeAttempt(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const out = {}
  for (const [k, max] of [['at', 60], ['note', 500], ['payload', 300], ['status', 20], ['length', 20], ['hash', 80], ['result', 200]]) {
    if (raw[k] !== undefined && raw[k] !== null && raw[k] !== '') out[k] = text(raw[k], max)
  }
  return Object.keys(out).length ? out : null
}

function mergeUnique(a, b, max = MAX_ARRAY, itemMax = 300) {
  return cleanList([...cleanList(a, MAX_ARRAY, itemMax), ...cleanList(b, MAX_ARRAY, itemMax)], max, itemMax)
}

function normalizeLead(raw, fallback = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const url = text(raw.url || fallback.url, 1200).trim()
  const method = normalizeLeadMethod(raw.method || fallback.method || 'GET')
  if (!url) return null
  const id = text(raw.id || fallback.id || makeLeadId(method, url), 40).trim()
  const stateRaw = String(raw.state || fallback.state || 'new').trim().toLowerCase()
  const state = LEAD_STATES.includes(stateRaw) ? stateRaw : 'new'
  const baseline = normalizeBaseline(raw.baseline)
  const attempts = (Array.isArray(raw.attempts) ? raw.attempts : [])
    .map(normalizeAttempt).filter(Boolean).slice(-MAX_ATTEMPTS)
  return {
    id,
    key: leadKey(method, url),
    url,
    method,
    params: cleanList(raw.params, MAX_ARRAY, 120),
    auth: text(raw.auth || fallback.auth || '', 60),
    source: text(raw.source || fallback.source || 'worker', 120),
    source_ref: text(raw.source_ref || fallback.source_ref || '', 300),
    preconditions: cleanList(raw.preconditions),
    branch_switches: cleanList(raw.branch_switches),
    sibling_routes: cleanList(raw.sibling_routes),
    baseline,
    attempts,
    state,
    parent_lead_id: text(raw.parent_lead_id || fallback.parent_lead_id || '', 40),
    intent_id: text(raw.intent_id || fallback.intent_id || '', 120),
    notes: text(raw.notes ?? raw.note ?? '', 3000),
    created_at: text(raw.created_at || fallback.created_at || new Date().toISOString(), 60),
    updated_at: text(raw.updated_at || fallback.updated_at || new Date().toISOString(), 60),
  }
}

function leadScore(lead) {
  const stateWeight = {
    confirmed_vuln: 100,
    candidate: 90,
    needs_precondition: 70,
    new: 60,
    exploring: 40,
    dead: 0,
    ruled_out: 0,
  }
  let score = stateWeight[lead.state] ?? 20
  const hay = `${lead.url} ${lead.notes} ${(lead.params || []).join(' ')}`.toLowerCase()
  for (const kw of ['sqli', 'sql', '注入', '找回密码', 'reset', 'resetpasswd', 'newsend', '登录', 'logon', 'ssrf', 'idor', '越权', '上传', 'upload', 'sso', 'ticket', 'auth', 'token']) {
    if (hay.includes(kw)) score += 3
  }
  if (lead.baseline?.status === 200 && Number(lead.baseline?.length) === 0) score += 4
  if (/login|findmm|findpwd|密码|找回/i.test(hay)) score += 4
  return score
}

export class LeadStore {
  constructor(file) {
    this.file = file
    this._loaded = false
    this._data = { version: LEAD_STORE_VERSION, updated_at: '', leads: {} }
    this._queue = Promise.resolve()
  }

  async _load() {
    if (this._loaded) return
    this._loaded = true
    try {
      const raw = JSON.parse(await readFile(this.file, 'utf8'))
      const source = raw && typeof raw === 'object' ? (raw.leads || {}) : {}
      const map = {}
      for (const [id, item] of Object.entries(source)) {
        const lead = normalizeLead({ ...item, id: item?.id || id })
        if (lead) map[lead.id] = lead
      }
      this._data = { version: LEAD_STORE_VERSION, updated_at: text(raw?.updated_at || '', 60), leads: map }
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error
    }
  }

  _serialize(fn) {
    const run = async () => {
      await this._load()
      const result = await fn(this._data.leads)
      this._data.updated_at = new Date().toISOString()
      const entries = Object.values(this._data.leads)
      if (entries.length > MAX_LEADS) {
        entries.sort((a, b) => String(b.updated_at).localeCompare(String(a.updated_at)))
        const keep = entries.slice(0, MAX_LEADS)
        this._data.leads = Object.fromEntries(keep.map(l => [l.id, l]))
      }
      await mkdir(dirname(this.file), { recursive: true })
      await writeFile(this.file, JSON.stringify(this._data, null, 2) + '\n', 'utf8')
      return result
    }
    const next = this._queue.then(run, run)
    this._queue = next.catch(() => {})
    return next
  }

  async list({ state = '', limit = 100 } = {}) {
    await this._load()
    const wanted = String(state || '').trim().toLowerCase()
    const all = Object.values(this._data.leads)
      .map(l => ({ ...l }))
      .sort((a, b) => {
        const delta = leadScore(b) - leadScore(a)
        return delta || String(b.updated_at).localeCompare(String(a.updated_at))
      })
    const filtered = wanted ? all.filter(l => l.state === wanted) : all
    return filtered.slice(0, Math.max(1, Math.min(500, Number(limit) || 100)))
  }

  async get(id) {
    await this._load()
    return this._data.leads[text(id, 40).trim()] || null
  }

  async add(input = {}) {
    const now = new Date().toISOString()
    const method = normalizeLeadMethod(input.method || 'GET')
    const url = text(input.url, 1200).trim()
    if (!url) throw new Error('lead 缺少 url')
    const key = leadKey(method, url)
    return this._serialize((map) => {
      const existing = Object.values(map).find(l => l.key === key)
      const id = existing?.id || text(input.lead_id, 40).trim() || makeLeadId(method, url)
      const base = existing || { id, key, url, method, created_at: now, updated_at: now, state: 'new' }
      const baseline = normalizeBaseline(input.baseline)
      const attempt = normalizeAttempt(input.attempt)
      const nextStateRaw = String(input.state || '').trim().toLowerCase()
      const nextState = LEAD_STATES.includes(nextStateRaw) ? nextStateRaw : base.state
      const merged = normalizeLead({
        ...base,
        url: input.url || base.url,
        method,
        params: mergeUnique(base.params, input.params, MAX_ARRAY, 120),
        auth: input.auth || base.auth,
        source: input.source || base.source,
        source_ref: input.source_ref || base.source_ref,
        preconditions: mergeUnique(base.preconditions, input.preconditions),
        branch_switches: mergeUnique(base.branch_switches, input.branch_switches),
        sibling_routes: mergeUnique(base.sibling_routes, input.sibling_routes),
        baseline: baseline || base.baseline,
        attempts: [...(base.attempts || []), ...(attempt ? [attempt] : [])].slice(-MAX_ATTEMPTS),
        state: nextState,
        parent_lead_id: input.parent_lead_id || base.parent_lead_id,
        intent_id: input.intent_id || base.intent_id,
        notes: input.notes !== undefined ? text(input.notes, 3000) : base.notes,
        created_at: base.created_at || now,
        updated_at: now,
      }, base)
      map[merged.id] = merged
      return { lead: { ...merged }, merged: Boolean(existing), created: !existing }
    })
  }

  async update(id, patch = {}) {
    const lid = text(id, 40).trim()
    if (!lid) throw new Error('缺少 lead_id')
    return this._serialize((map) => {
      const current = map[lid]
      if (!current) return null
      const now = new Date().toISOString()
      const stateRaw = String(patch.state ?? '').trim().toLowerCase()
      const state = stateRaw ? (LEAD_STATES.includes(stateRaw) ? stateRaw : current.state) : current.state
      const baseline = normalizeBaseline(patch.baseline)
      const attempt = normalizeAttempt(patch.attempt)
      const next = normalizeLead({
        ...current,
        params: patch.params !== undefined ? mergeUnique(current.params, patch.params, MAX_ARRAY, 120) : current.params,
        auth: patch.auth !== undefined ? patch.auth : current.auth,
        source: patch.source !== undefined ? patch.source : current.source,
        source_ref: patch.source_ref !== undefined ? patch.source_ref : current.source_ref,
        preconditions: patch.preconditions !== undefined ? mergeUnique(current.preconditions, patch.preconditions) : current.preconditions,
        branch_switches: patch.branch_switches !== undefined ? mergeUnique(current.branch_switches, patch.branch_switches) : current.branch_switches,
        sibling_routes: patch.sibling_routes !== undefined ? mergeUnique(current.sibling_routes, patch.sibling_routes) : current.sibling_routes,
        baseline: baseline || current.baseline,
        attempts: [...(current.attempts || []), ...(attempt ? [attempt] : [])].slice(-MAX_ATTEMPTS),
        state,
        parent_lead_id: patch.parent_lead_id !== undefined ? patch.parent_lead_id : current.parent_lead_id,
        intent_id: patch.intent_id !== undefined ? patch.intent_id : current.intent_id,
        notes: patch.notes !== undefined ? text(patch.notes, 3000) : current.notes,
        updated_at: now,
      }, current)
      map[lid] = next
      return { lead: { ...next }, updated: true }
    })
  }

  /** Compact summary used by Planner wake-ups and armament_status. */
  async summary({ top = 8 } = {}) {
    await this._load()
    const all = Object.values(this._data.leads)
    const counts = {}
    for (const state of LEAD_STATES) counts[state] = 0
    for (const l of all) counts[l.state] = (counts[l.state] || 0) + 1
    const openStates = new Set(['confirmed_vuln', 'candidate', 'needs_precondition', 'new', 'exploring'])
    const prioritized = all
      .filter(l => openStates.has(l.state))
      .sort((a, b) => {
        const delta = leadScore(b) - leadScore(a)
        return delta || String(b.updated_at).localeCompare(String(a.updated_at))
      })
      .slice(0, Math.max(0, Math.min(30, Number(top) || 8)))
      .map(l => ({
        id: l.id,
        state: l.state,
        state_cn: LEAD_STATE_CN[l.state] || l.state,
        method: l.method,
        url: l.url,
        params: (l.params || []).slice(0, 8),
        preconditions: (l.preconditions || []).slice(0, 4),
        branch_switches: (l.branch_switches || []).slice(0, 4),
        sibling_routes: (l.sibling_routes || []).slice(0, 4),
        baseline: l.baseline || null,
        source: l.source,
        note: text(l.notes, 160),
        updated_at: l.updated_at,
      }))
    return {
      total: all.length,
      counts,
      open_total: all.filter(l => openStates.has(l.state)).length,
      top: top > 0 ? prioritized : [],
    }
  }
}

export function createLeadStore(targetPath) {
  return new LeadStore(join(targetPath, 'leads.json'))
}