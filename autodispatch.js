/**
 * Host-side Armament auto-dispatch coordinator.
 *
 * DSH conversations are turn-based: nothing wakes the Router just because the
 * Armament queue has claimable intents. This manager bridges that gap without
 * polling the model every minute:
 *
 * 1. `enable()` creates one DSH Schedule task bound to the conversation. Its
 *    recurrence is only a daily fallback; real wake-ups are source deliveries.
 * 2. A lightweight host timer watches the Armament snapshot for the bound
 *    session. When a "待领取" intent exists with a free Worker slot it submits
 *    gap-filled dispatch observations; when the queue is empty but slots are
 *    free it submits a `planner_review` observation so the Router/Planner keeps
 *    analyzing new leads instead of stalling. Identical state is backed off.
 * 3. The Schedule service delivers the stored prompt + observation to the
 *    Router conversation, which wakes up and calls `armament_worker_run`.
 *
 * No model turn is spent while Workers are saturated or the same state is backed off.
 */
import { createHash } from 'node:crypto'
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { BridgeError } from './service.js'

export const AUTO_DISPATCH_VERSION = 1
export const AUTO_DISPATCH_DEFAULT_INTERVAL_SECONDS = 60
export const AUTO_DISPATCH_MIN_INTERVAL_SECONDS = 60
export const AUTO_DISPATCH_MAX_INTERVAL_SECONDS = 3600
export const AUTO_DISPATCH_DEFAULT_MAX_WORKERS = 2
export const AUTO_DISPATCH_MAX_WORKERS = 16
export const AUTO_DISPATCH_MAX_BACKOFF_SECONDS = 900
// The Schedule task stays active all day; host source submissions are the real trigger.
const FALLBACK_OCCURRENCE_SECONDS = 86400
const MAX_SUMMARY = 260

function text(value, max = 500) {
  if (value === undefined || value === null) return ''
  const out = typeof value === 'string' ? value : (typeof value === 'object' ? '' : String(value))
  return out.length > max ? `${out.slice(0, max)}…` : out
}

function nowIso(now = Date.now()) {
  return new Date(now).toISOString()
}

function clampInt(value, min, max, fallback) {
  const n = Number(value)
  if (!Number.isFinite(n)) return fallback
  return Math.max(min, Math.min(max, Math.floor(n)))
}

export function isClaimableIntent(intent) {
  if (!intent || typeof intent !== 'object') return false
  if (text(intent.owner).trim()) return false
  const status = text(intent.status, 40).trim().toLowerCase()
  const statusCn = text(intent.status_cn, 40).trim()
  return ['proposed', 'open', 'pending', 'queued', 'claimable'].includes(status) || statusCn === '待领取'
}

export function buildAutoDispatchPrompt() {
  return [
    '【Armament 自动派单 / Planner 周期唤醒】你是当前对话的 Armament Router（总控），同时承担 Planner 职责：分析线索账本与攻击面、排列优先级、派发能带来信息增量的 Scout 或定向验证 Worker。每次唤醒必须完成一个 Planner 循环，禁止因为“当前 0 条待领取意图”就直接结束。',
    '1. 先看 source_input_json / 观测 JSON（其中 situation.leads 是当前目标的结构化 Lead 攻击面账本摘要：入口、参数、前置条件、分支开关、兄弟路由、响应基线与状态）：',
    '   - event="worker_finished"：有 Worker 收尾。立刻复核它的证据并决定入账（必要时 armament_finding_record / armament_finding_verify），并从 summary/remaining/evidence/leads 中提取新端点、新参数、过滤/鉴权差异、绕过线索或机制结论；把新线索登记为 Lead（若 Worker 已登记则更新状态）。',
    '   - event="pending_intents"：优先处理 status=proposed 且无 owner 的待领取意图，按优先级与槽位派发；派发时明确 mode：攻击面未知/一个业务域还没系统测绘时用 Scout，已有明确单一假设时用 Verify。',
    '   - event="planner_review"：没有待领取意图但有空闲 Worker 槽位。必须主动做 Planner 分析：先看 Lead 账本（new/needs_precondition/candidate/exploring），对缺前置条件的线索补条件、对候选漏洞做独立验证、对空白业务域派 Scout；只要还有高价值未测面就新建并派发意图。',
    '2. 读态势（armament_status；必要时读目标证据/代码或使用已有 Worker 结论），明确当前已覆盖面、已排除根因（含阴性条件）、运行中 Worker 各自假设、剩余槽位与 Lead 账本；避免重复派同一入口/同一参数/同一根因。',
    '3. 只要 slots>0，就在分析后产出动作：按优先级选“用户指定线索/文件 > Lead 中 candidate/needs_precondition 线索 > Worker 新线索/匿名可达业务面 > 已认证或需凭据的高价值入口”中的最高价值假设，创建并派发至少 1 个新意图，直到补满槽位或不存在新的高价值假设。不要因为还有 Worker 在跑就原地等待。新建意图优选用 armament_intent_create：给具体 URL/方法/参数/认证要求、基线对照与差分判据、falsify、acceptance；并带 lead_id、preconditions、branch_switches、sibling_routes、baseline 模板字段，让 Worker 不用猜。',
    '4. Planner 的攻击面优先级（从高到低）：用户点名的线索/目标接口；Lead 中已到达业务分支且可控的候选（candidate）或只差前置条件（needs_precondition）的入口；未登录可达业务接口（找回密码/注册/SSO/旧版应用上下文、JS/页面/字典枚举出的 .do/.htmlx 端点、隐藏字段与分支开关）；可直接验证的 SQLi/XSS/越权/IDOR/逻辑漏洞链；需凭据但可绕过或可获取入口的高价值链；最后才是辅助信息。不要把版本号、错误堆栈、验证码强度、TRACE、目录列表、安全响应头、常规敏感路径字典命中、空响应/统一错误页这类低价值观察单独立为 Worker 主方向或 finding——只能记 Lead/evidence/fact，除非已构成直接可利用链或用户明确要求。',
    '5. 线索必须转化为具体假设：写清入口 URL/方法/参数/认证要求、前置条件与分支切换参数、基线对照与差分判据、允许与停止条件、验收三态（confirmed/ruled_out/open_proof_gap）。有门禁（验证码/登录/WAF）阻断时，禁止把大批 Worker 耗在爆破/OCR 单点；应转去同业务链路中无门禁的端点（如找回密码、注册、发送验证码/邮件、旧版上下文接口）或先派 Scout 找可到达分支。0 字节/统一错误页/跳登录/503 不得判 ruled_out，应回到 Lead 标 needs_precondition 并写清缺少的前置条件/分支开关。不得重复派发已 ruled_out 的同根因方向。同系统同类型同根因（root_cause）只报一次 finding，不把多个入口重复计为新漏洞。',
    '6. 派发前查重：对照运行中与已完成意图、Lead 与 finding 的 root_cause，不要重复派同一入口/同一参数/同一根因。调用 armament_worker_run 必须传 intent_id；mode="scout" 用于宽域只读探索（一个业务域/入口族的攻击面测绘、隐藏参数/分支开关/兄弟路由发现，产出结构化 Lead），mode="verify"（默认）用于定向验证单一假设。提示词写目标、意图、授权边界、证据与回写要求，并可传 skills（如 pengstrike,payloader-web-attack-manual,edusrc；SQLi 场景至少带 pengstrike,payloader-web-attack-manual,edusrc）。Worker 收口若报告新线索，下一轮 Planner 必须处理。',
    '7. 反水洞闸门：任何 finding 必须有到达业务分支的证据（不是 0B/统一错误/登录跳转）、可控输入与可重复的稳定差分（建议 3 次或 retries>=2 一致）、以及实际影响链（entry/controllability/sink 三段）；缺任一项只能停在 Lead（needs_precondition/candidate）或 open_proof_gap，不立 finding。自动评级会在 finding 写入后由后台按默认评分手册完成并覆盖正式定级，不需要另调评级工具。',
    '8. 自动派单/并发由宿主插件和 armament_autodispatch 工具管理；处理本消息时不要创建、修改或删除定时任务。',
    '9. 完成后用中文简短汇报：收口复核了什么；Planner 分析出的新线索/Lead 与优先级理由；新建/派发了哪些 intent_id、mode（scout/verify）、Worker 名称/childId、剩余槽位；若本轮没有新方向，明确列出已覆盖的攻击面、Lead 状态与剩余限制，不能只写“无待领取意图”。',
  ].join('\n')
}

export function formatAutoDispatchText(status) {
  const lines = [
    `Armament 自动派单：${status.enabled ? '已开启' : '未开启'}`,
    `当前对话项目：${status.target || '未绑定'}`,
  ]
  if (status.enabled) {
    lines.push(`派单节流：最短每 ${status.interval_seconds} 秒唤醒一次｜并发上限：${status.max_workers} 个 DSH Worker`)
    lines.push(`定时任务：${status.schedule_id || '无'}｜状态：${autoDispatchTaskStatusCn(status.task_status)}${status.next_run_at ? `｜兜底下次触发 ${status.next_run_at}` : ''}`)
    if (status.last_wake_at) lines.push(`最近自动唤醒：${status.last_wake_at}`)
    if (status.last_delivery_at) lines.push(`最近投递确认：${status.last_delivery_at}`)
    if (status.pending_count !== undefined) {
      const ids = (status.pending_intents || []).map(i => i.id).join('、')
      lines.push(`当前待领取意图：${status.pending_count} 条${ids ? `（${ids}）` : ''}｜运行中 DSH Worker：${status.running_count ?? 0} 个`)
    }
    if (status.state_error) lines.push(`态势读取失败：${status.state_error}`)
  } else if (status.disabled_by_user) {
    lines.push('已在对话中按你的要求关闭；后续新对话/新项目不会自动重开。需要时让 Router 调用 armament_autodispatch(action="enable") 恢复。')
  } else {
    lines.push('尚未初始化；自动派单默认开启，新项目创建或同步后会自动生效（仅当用户明确要求关闭时才关闭）。')
  }
  if (status.last_error) lines.push(`最近错误：${status.last_error}`)
  return lines.join('\n')
}

function autoDispatchTaskStatusCn(status) {
  switch (status) {
    case 'active': return '活动'
    case 'paused': return '已暂停'
    case 'ended': return '已结束'
    case 'missing': return '任务丢失'
    case 'unavailable': return 'Schedule 服务不可用'
    default: return '未创建'
  }
}

export class AutoDispatchManager {
  constructor(options = {}) {
    this.service = options.service
    this.getSchedule = options.getSchedule ?? (() => undefined)
    this.file = options.file || join(homedir(), '.dsh', 'armament', 'auto-dispatch.json')
    this.pollMs = clampInt(options.pollMs, 2000, 300000, 15000)
    this.logger = options.logger
    this._sessions = new Map()
    this._loaded = false
    this._timer = null
    this._started = false
    this._ticking = false
    this._kickTimer = null
    this._pendingFinish = new Map()
    this._finishRetryTimer = null
    this._reconcileTimer = null
    this._promptSynced = new Set()
  }

  _schedule() {
    let schedule
    try {
      schedule = this.getSchedule()
    } catch {
      schedule = undefined
    }
    return schedule && typeof schedule.create === 'function' && typeof schedule.submit === 'function'
      ? schedule
      : null
  }

  async _load() {
    if (this._loaded) return
    this._loaded = true
    try {
      const raw = JSON.parse(await readFile(this.file, 'utf8'))
      const map = raw && typeof raw === 'object' ? (raw.sessions ?? raw) : {}
      for (const [key, value] of Object.entries(map)) {
        const sid = text(key, 200).trim()
        if (!sid || !value || typeof value !== 'object' || Array.isArray(value)) continue
        this._sessions.set(sid, this._normalizeRecord(sid, value))
      }
    } catch (error) {
      if (error?.code !== 'ENOENT') this.logger?.warn?.(`dsh-armament: 读取自动派单记录失败：${error?.message ?? error}`)
    }
  }

  _normalizeRecord(sessionId, raw) {
    return {
      session_id: sessionId,
      target: text(raw.target, 160),
      schedule_id: text(raw.schedule_id ?? raw.scheduleId, 160),
      enabled: raw.enabled === true,
      disabled_by_user: raw.disabled_by_user === true,
      interval_seconds: clampInt(raw.interval_seconds ?? raw.intervalSeconds, AUTO_DISPATCH_MIN_INTERVAL_SECONDS, AUTO_DISPATCH_MAX_INTERVAL_SECONDS, AUTO_DISPATCH_DEFAULT_INTERVAL_SECONDS),
      max_workers: clampInt(raw.max_workers ?? raw.maxWorkers, 1, AUTO_DISPATCH_MAX_WORKERS, AUTO_DISPATCH_DEFAULT_MAX_WORKERS),
      created_at: text(raw.created_at ?? raw.createdAt, 60),
      updated_at: text(raw.updated_at ?? raw.updatedAt, 60),
      last_wake_at: text(raw.last_wake_at ?? raw.lastWakeAt, 60),
      last_wake_hash: text(raw.last_wake_hash ?? raw.lastWakeHash, 64),
      same_state_count: clampInt(raw.same_state_count ?? raw.sameStateCount, 0, 20, 0),
      last_error: text(raw.last_error ?? raw.lastError, 500),
    }
  }

  async _save() {
    try {
      await mkdir(dirname(this.file), { recursive: true })
      const payload = { version: AUTO_DISPATCH_VERSION, sessions: Object.fromEntries(this._sessions) }
      await writeFile(this.file, JSON.stringify(payload, null, 2), 'utf8')
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 保存自动派单记录失败：${error?.message ?? error}`)
    }
  }

  async _audit(entry) {
    try {
      await this.service?._audit?.({ kind: 'auto_dispatch', ...entry })
    } catch {
      // Audit failures must not break scheduling.
    }
  }

  _cleanSid(sessionId) {
    const sid = text(sessionId, 200).trim()
    if (!sid) throw new BridgeError('NO_SESSION', '缺少会话 id', 400)
    return sid
  }

  _taskPrompt() {
    return buildAutoDispatchPrompt()
  }

  _taskTitle(targetName) {
    const base = 'Armament 自动派单'
    return targetName ? `${base} · ${targetName}`.slice(0, 120) : base
  }

  /** Create or update the Schedule task backing one conversation's auto-dispatch. */
  async _ensureTask(record, schedule) {
    const prompt = this._taskPrompt()
    const title = this._taskTitle(record.target)
    const timing = { kind: 'every', every_seconds: FALLBACK_OCCURRENCE_SECONDS }
    const target = { kind: 'session', sessionId: record.session_id }
    if (record.schedule_id) {
      let current
      try {
        current = await schedule.view({ id: record.schedule_id })
      } catch {
        current = undefined
      }
      if (current && !current.code) {
        const edited = await schedule.edit({
          id: record.schedule_id,
          action: 'update',
          patch: { title, prompt, timing, target, active: true },
        }, record.session_id)
        if (edited && !edited.code && !edited.deleted && edited.id) return edited
        if (edited && edited.code && edited.code !== 'schedule_not_found') {
          throw new BridgeError('AUTO_DISPATCH_TASK_ERROR', `更新自动派单定时任务失败：${edited.code}`, 502)
        }
      }
    }
    const created = await schedule.create({ title, prompt, timing, target }, record.session_id)
    if (!created || !created.id) throw new BridgeError('AUTO_DISPATCH_TASK_ERROR', '创建自动派单定时任务失败：Schedule 未返回任务 id', 502)
    return created
  }

  async enable(sessionId, { target: rawTarget = '', intervalSeconds, maxWorkers } = {}) {
    const sid = this._cleanSid(sessionId)
    const schedule = this._schedule()
    if (!schedule) throw new BridgeError('SCHEDULE_UNAVAILABLE', '当前 DSH 没有可用的 Schedule 服务，无法开启自动派单', 503)
    const target = await this.service.resolveTarget(rawTarget, { sessionId: sid })
    await this._load()
    const before = this._sessions.get(sid)
    const now = nowIso()
    const record = this._normalizeRecord(sid, {
      ...(before || {}),
      target: target.name,
      enabled: true,
      disabled_by_user: false,
      interval_seconds: intervalSeconds ?? before?.interval_seconds,
      max_workers: maxWorkers ?? before?.max_workers,
      created_at: before?.created_at || now,
      updated_at: now,
      last_wake_at: '',
      last_wake_hash: '',
      same_state_count: 0,
      last_error: '',
    })
    let task
    try {
      task = await this._ensureTask(record, schedule)
    } catch (error) {
      if (error instanceof BridgeError) throw error
      throw new BridgeError('AUTO_DISPATCH_TASK_ERROR', `创建/更新自动派单定时任务失败：${error?.message ?? error}`, 502)
    }
    record.schedule_id = text(task.id, 160)
    record.updated_at = nowIso()
    this._sessions.set(sid, record)
    await this._save()
    await this._audit({
      ok: true,
      action: 'enable',
      session_id: sid,
      target: record.target,
      schedule_id: record.schedule_id,
      interval_seconds: record.interval_seconds,
      max_workers: record.max_workers,
    })
    if (this._started) this._kickSoon(250)
    return this.status(sid, { withState: true })
  }

  /**
   * 绑定/切换目标时自动确保自动派单开启（默认开启）。
   * 用户明确让 Leader 关闭后（disabled_by_user=true）保持关闭，不因重载或切换目标自动重开。
   */
  async syncTarget(sessionId, targetName) {
    const sid = text(sessionId, 200).trim()
    const nextTarget = text(targetName, 160).trim()
    if (!sid || !nextTarget) return null
    await this._load()
    let record = this._sessions.get(sid)
    const now = nowIso()
    if (record?.disabled_by_user) {
      if (record.target !== nextTarget) {
        record.target = nextTarget
        record.updated_at = now
        this._sessions.set(sid, record)
        await this._save()
      }
      return record
    }
    if (!record) {
      record = this._normalizeRecord(sid, {
        target: nextTarget,
        enabled: true,
        disabled_by_user: false,
        created_at: now,
        updated_at: now,
      })
    } else {
      record.target = nextTarget
      record.enabled = true
    }
    const schedule = this._schedule()
    if (schedule) {
      try {
        const task = await this._ensureTask(record, schedule)
        record.schedule_id = text(task.id, 160) || record.schedule_id
        record.last_error = ''
      } catch (error) {
        record.enabled = false
        record.last_error = `自动派单开启失败：${text(error?.message ?? error, 500)}`
      }
    } else {
      record.enabled = false
      record.last_error = '当前 DSH 没有可用的 Schedule 服务，自动派单暂未开启'
    }
    record.updated_at = nowIso()
    this._sessions.set(sid, record)
    await this._save()
    await this._audit({
      ok: record.enabled,
      action: record.enabled ? 'auto_enable' : 'auto_enable_failed',
      session_id: sid,
      target: record.target,
      schedule_id: record.schedule_id,
      ...(record.last_error ? { error: record.last_error } : {}),
    })
    if (record.enabled && this._started) this._kickSoon(400)
    return record
  }
  async disable(sessionId, { byUser = true } = {}) {
    const sid = this._cleanSid(sessionId)
    await this._load()
    const record = this._sessions.get(sid)
    if (!record) return this.status(sid, { withState: false })
    const schedule = this._schedule()
    let taskError = ''
    if (record.schedule_id && schedule) {
      try {
        const result = await schedule.edit({ id: record.schedule_id, action: 'delete' }, sid)
        if (result && result.code && result.code !== 'schedule_not_found') {
          taskError = `删除定时任务返回 ${result.code}`
        }
      } catch (error) {
        taskError = `删除定时任务失败：${error?.message ?? error}`
      }
    } else if (record.schedule_id && !schedule) {
      taskError = 'Schedule 服务不可用，未删除宿主定时任务'
    }
    record.enabled = false
    record.disabled_by_user = byUser === true
    record.schedule_id = taskError ? record.schedule_id : ''
    record.updated_at = nowIso()
    record.last_error = taskError
    this._sessions.set(sid, record)
    this._pendingFinish.delete(sid)
    this._promptSynced.delete(sid)
    await this._save()
    await this._audit({ ok: !taskError, action: 'disable', session_id: sid, target: record.target, error: taskError })
    return this.status(sid, { withState: true })
  }

  /**
   * A Worker called armament_finish. Wake its Router conversation immediately
   * (do not wait for the whole subagent turn or for other Workers to settle).
   * If the conversation is mid-turn, coalesce and retry until the turn is free.
   */
  async notifyWorkerFinished({ sessionId, target, worker } = {}) {
    const sid = text(sessionId, 200).trim()
    if (!sid) return { ok: false, skipped: 'NO_SESSION' }
    await this._load()
    const record = this._sessions.get(sid)
    const schedule = this._schedule()
    if (!record || !record.enabled || !record.schedule_id || !schedule) {
      return { ok: false, skipped: 'auto_dispatch_disabled' }
    }
    if (target) record.target = text(target, 160).trim() || record.target
    if (!this._promptSynced.has(sid)) {
      try {
        const task = await this._ensureTask(record, schedule)
        if (task?.id && task.id !== record.schedule_id) {
          record.schedule_id = text(task.id, 160)
          this._sessions.set(sid, record)
          await this._save()
        }
        this._promptSynced.add(sid)
      } catch (error) {
        this.logger?.warn?.(`dsh-armament: 同步收尾唤醒提示词失败：${text(error?.message ?? error, 300)}`)
      }
    }
    const item = {
      name: text(worker?.name, 80),
      child_id: text(worker?.child_id, 120),
      intent_id: text(worker?.intent_id, 120),
      state: text(worker?.state, 20),
      verdict: text(worker?.verdict, 40),
      reason: text(worker?.reason, MAX_SUMMARY),
      summary: text(worker?.summary, MAX_SUMMARY),
      summary_source: text(worker?.summary_source, 20),
      coverage_refs: (Array.isArray(worker?.coverage_refs) ? worker.coverage_refs : [])
        .map(v => text(v, 300)).filter(Boolean).slice(0, 50),
      coverage_unavailable: text(worker?.coverage_unavailable, 300),
      remaining: text(worker?.remaining, 800),
      evidence_refs: (Array.isArray(worker?.evidence_refs) ? worker.evidence_refs : [])
        .map(v => text(v, 300)).filter(Boolean).slice(0, 20),
      evidence_count: clampInt(worker?.evidence_count ?? 0, 0, 100000, 0),
    }
    const queue = this._pendingFinish.get(sid) || []
    queue.push(item)
    this._pendingFinish.set(sid, queue.slice(-20))
    try {
      return await this._flushFinishWake(sid)
    } catch (error) {
      this._scheduleFinishRetry()
      return { ok: false, queued: this._pendingFinish.get(sid)?.length || 0, error: text(error?.message ?? error, 300) }
    }
  }

  async _situationSummary(record) {
    if (!record?.target) return null
    try {
      const leadSum = await this.service.leadSummary(record.target, { top: 10 })
      return {
        leads: {
          total: leadSum.total,
          open_total: leadSum.open_total,
          counts: leadSum.counts,
          top: (leadSum.top || []).map(l => ({
            id: l.id, state: l.state, state_cn: l.state_cn,
            method: l.method, url: text(l.url, 240),
            params: (l.params || []).slice(0, 8),
            preconditions: (l.preconditions || []).slice(0, 4),
            branch_switches: (l.branch_switches || []).slice(0, 4),
            sibling_routes: (l.sibling_routes || []).slice(0, 4),
            baseline: l.baseline || null,
            note: text(l.note || '', 160),
          })),
        },
      }
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 读取 Lead 摘要失败（${record.target}）：${text(error?.message ?? error, 200)}`)
      return null
    }
  }

  async _flushFinishWake(sid) {
    const items = this._pendingFinish.get(sid) || []
    if (!items.length) return { ok: true, delivered: 0, queued: 0 }
    const record = this._sessions.get(sid)
    const schedule = this._schedule()
    if (!record || !record.enabled || !record.schedule_id || !schedule) {
      this._pendingFinish.delete(sid)
      return { ok: false, skipped: 'auto_dispatch_disabled', delivered: 0, queued: 0 }
    }
    const batch = items.splice(0, items.length)
    let runningCount = 0
    try {
      runningCount = this.service.listDshWorkers(record.target, sid).filter(w => w.status === 'running').length
    } catch { runningCount = 0 }
    const observation = {
      event: 'worker_finished',
      target: record.target,
      checked_at: nowIso(),
      workers: batch.slice(0, 20),
      running_count: runningCount,
      slots: Math.max(0, record.max_workers - runningCount),
      situation: await this._situationSummary(record),
      instruction: '有 Worker 已收尾：先复核其发现/证据并提取新端点、新参数、鉴权差异、分支开关等线索（登记/更新 Lead 账本）；结合 situation.leads 与空闲槽位，执行 Planner 分析并继续创建/派发下一批高价值意图（空白业务域派 Scout，明确假设派 Verify）。不要等待其他仍在运行的 Worker，也不要把整个项目停下来等它们。',
    }
    try {
      await schedule.submit(record.schedule_id, { text: JSON.stringify(observation) })
    } catch (error) {
      const detail = `${error?.code || ''} ${error?.message || String(error)}`
      if (/SOURCE_TASK_BUSY|cannot accept another delivery/i.test(detail)) {
        this._pendingFinish.set(sid, [...batch, ...(this._pendingFinish.get(sid) || [])].slice(-20))
        this._scheduleFinishRetry()
        return { ok: true, delivered: 0, queued: this._pendingFinish.get(sid)?.length || 0, busy: true }
      }
      if (/SOURCE_TASK_UNAVAILABLE|does not exist/i.test(detail)) {
        record.enabled = false
        record.schedule_id = ''
        record.last_error = '定时任务不存在，自动派单已停用'
        record.updated_at = nowIso()
        this._sessions.set(sid, record)
        this._pendingFinish.delete(sid)
        await this._save()
        return { ok: false, delivered: 0, queued: 0, error: record.last_error }
      }
      if (/SOURCE_TASK_INACTIVE|not active/i.test(detail)) {
        record.last_error = '定时任务已暂停或结束，未投递收尾唤醒'
        record.updated_at = nowIso()
        this._sessions.set(sid, record)
        this._pendingFinish.delete(sid)
        await this._save()
        return { ok: false, delivered: 0, queued: 0, error: record.last_error }
      }
      this._pendingFinish.set(sid, [...batch, ...(this._pendingFinish.get(sid) || [])].slice(-20))
      throw error
    }
    await this._audit({
      ok: true,
      action: 'wake_worker_finished',
      session_id: sid,
      target: record.target,
      schedule_id: record.schedule_id,
      workers: batch.map(w => ({ name: w.name, intent_id: w.intent_id, state: w.state, verdict: w.verdict })),
    })
    return { ok: true, delivered: batch.length, queued: this._pendingFinish.get(sid)?.length || 0 }
  }

  _scheduleFinishRetry() {
    if (this._finishRetryTimer) return
    this._finishRetryTimer = setTimeout(() => {
      this._finishRetryTimer = null
      void this._flushAllFinishWakes()
    }, 4000)
    this._finishRetryTimer.unref?.()
  }

  async _flushAllFinishWakes() {
    for (const sid of [...this._pendingFinish.keys()]) {
      try {
        const out = await this._flushFinishWake(sid)
        if (out?.busy) return
      } catch (error) {
        this.logger?.warn?.(`dsh-armament: 收尾唤醒重试失败（${sid}）：${text(error?.message ?? error, 300)}`)
      }
    }
  }

  async status(sessionId, { withState = false } = {}) {
    const sid = this._cleanSid(sessionId)
    await this._load()
    const record = this._sessions.get(sid)
    const targetFallback = record?.target || await this.service.getSessionBinding(sid).catch(() => '') || ''
    const out = {
      ok: true,
      session_id: sid,
      target: targetFallback,
      enabled: record?.enabled === true,
      disabled_by_user: record?.disabled_by_user === true,
      interval_seconds: record?.interval_seconds ?? AUTO_DISPATCH_DEFAULT_INTERVAL_SECONDS,
      max_workers: record?.max_workers ?? AUTO_DISPATCH_DEFAULT_MAX_WORKERS,
      schedule_id: record?.schedule_id || '',
      task_status: 'none',
      next_run_at: '',
      last_delivery_at: '',
      last_wake_at: record?.last_wake_at || '',
      last_wake_hash: record?.last_wake_hash || '',
      same_state_count: record?.same_state_count ?? 0,
      last_error: record?.last_error || '',
      created_at: record?.created_at || '',
      updated_at: record?.updated_at || '',
    }
    if (record?.schedule_id) {
      const schedule = this._schedule()
      if (!schedule) {
        out.task_status = 'unavailable'
      } else {
        try {
          const task = await schedule.view({ id: record.schedule_id })
          if (!task || task.code === 'schedule_not_found') {
            out.task_status = 'missing'
          } else {
            out.task_status = text(task.status, 20) || 'unknown'
            out.next_run_at = text(task.scheduledAt, 60)
            out.last_delivery_at = text(task.lastDelivery?.deliveredAt, 60)
          }
        } catch (error) {
          out.task_status = 'unavailable'
          out.last_error = out.last_error || `读取定时任务失败：${error?.message ?? error}`
        }
      }
    }
    if (withState) {
      try {
        const snapshot = await this.service.snapshot(record?.target || '', { fresh: true, sessionId: sid })
        const pending = (snapshot.intents || []).filter(isClaimableIntent)
        const running = this.service.listDshWorkers(snapshot.target_name, sid).filter(w => w.status === 'running')
        out.target = snapshot.target_name || out.target
        out.pending_count = pending.length
        out.pending_intents = pending.slice(0, 8).map(i => ({ id: i.id, summary: text(i.summary, 120), priority: i.priority }))
        out.running_count = running.length
        out.running_workers = running.map(w => ({ name: w.name, intent_id: w.intent_id, elapsed_seconds: w.elapsed_seconds }))
      } catch (error) {
        out.state_error = error?.message ?? String(error)
      }
    }
    return out
  }

  _kickSoon(delayMs = 250) {
    if (this._kickTimer) clearTimeout(this._kickTimer)
    this._kickTimer = setTimeout(() => {
      this._kickTimer = null
      void this.tick()
    }, delayMs)
    this._kickTimer.unref?.()
  }

  start() {
    if (this._started) return
    this._started = true
    this._timer = setInterval(() => { void this.tick() }, this.pollMs)
    this._timer.unref?.()
    this._kickSoon(1200)
    if (this._reconcileTimer) clearTimeout(this._reconcileTimer)
    this._reconcileTimer = setTimeout(() => {
      this._reconcileTimer = null
      void this.reconcileRecentBindings().catch(() => {})
    }, 1500)
    this._reconcileTimer.unref?.()
  }

  stop() {
    this._started = false
    if (this._timer) clearInterval(this._timer)
    if (this._kickTimer) clearTimeout(this._kickTimer)
    if (this._finishRetryTimer) clearTimeout(this._finishRetryTimer)
    if (this._reconcileTimer) clearTimeout(this._reconcileTimer)
    this._timer = null
    this._kickTimer = null
    this._finishRetryTimer = null
    this._reconcileTimer = null
  }

  /**
   * 默认自动派单：插件加载后把最近 6 小时内活跃、已绑定对话且尚无记录/被失败的会话补建自动派单任务。
   * 已被用户明确关闭（disabled_by_user）的会话不会重开。
   */
  async reconcileRecentBindings(maxAgeMs = 6 * 3600 * 1000, limit = 5) {
    if (typeof this.service?.listSessionBindings !== 'function') return 0
    await this._load()
    let bindings = []
    try {
      bindings = await this.service.listSessionBindings()
    } catch {
      return 0
    }
    let created = 0
    const now = Date.now()
    for (const item of bindings) {
      if (created >= limit) break
      const sid = text(item?.sessionId, 200).trim()
      const target = text(item?.target, 160).trim()
      if (!sid || !target) continue
      const record = this._sessions.get(sid)
      if (record && (record.disabled_by_user || record.enabled)) continue
      let resolved
      try {
        resolved = await this.service.resolveTarget(target)
      } catch {
        continue
      }
      let mtime = 0
      try {
        mtime = (await stat(resolved.path)).mtimeMs
      } catch {
        continue
      }
      if (!mtime || now - mtime > maxAgeMs) continue
      await this.syncTarget(sid, resolved.name).catch(() => {})
      created += 1
    }
    return created
  }

  /** 用户要求扩大/调整自动派单并发时持久化新上限（不重建任务）。 */
  async setMaxWorkers(sessionId, maxWorkers) {
    const sid = this._cleanSid(sessionId)
    await this._load()
    const record = this._sessions.get(sid)
    if (!record) return null
    const next = clampInt(maxWorkers, 1, AUTO_DISPATCH_MAX_WORKERS, record.max_workers)
    if (next !== record.max_workers) {
      record.max_workers = next
      record.updated_at = nowIso()
      this._sessions.set(sid, record)
      await this._save()
      await this._audit({ ok: true, action: 'set_max_workers', session_id: sid, target: record.target, max_workers: next })
      this._kickSoon(250)
    }
    return record
  }

  /** Inspect all enabled conversations once; submit a wake-up only when actionable. */
  async tick() {
    if (this._ticking) return
    this._ticking = true
    try {
      await this._load()
      for (const record of [...this._sessions.values()]) {
        if (!record.enabled) continue
        try {
          await this._evaluate(record)
        } catch (error) {
          const message = text(error?.message ?? error, 500)
          if (record.last_error !== message) {
            record.last_error = message
            record.updated_at = nowIso()
            this._sessions.set(record.session_id, record)
            await this._save()
          }
          this.logger?.warn?.(`dsh-armament: 自动派单检查失败（${record.session_id}）：${message}`)
        }
      }
      if (this._pendingFinish.size) await this._flushAllFinishWakes()
    } finally {
      this._ticking = false
    }
  }

  async _evaluate(record) {
    const schedule = this._schedule()
    if (!schedule) return
    let task
    try {
      task = await schedule.view({ id: record.schedule_id })
    } catch (error) {
      throw new Error(`读取自动派单定时任务失败：${error?.message ?? error}`)
    }
    if (!task || task.code === 'schedule_not_found') {
      record.enabled = false
      record.schedule_id = ''
      record.last_error = '定时任务已被删除，自动派单已停用'
      record.updated_at = nowIso()
      this._sessions.set(record.session_id, record)
      await this._save()
      return
    }
    if (task.status !== 'active') return
    const now = Date.now()
    const lastWake = Date.parse(record.last_wake_at || '')
    if (Number.isFinite(lastWake) && now - lastWake < record.interval_seconds * 1000) return

    const snapshot = await this.service.snapshot(record.target, { fresh: true, sessionId: record.session_id })
    const snapshotTarget = snapshot.target_name || record.target
    if (snapshot.target_name && snapshot.target_name !== record.target) {
      record.target = snapshot.target_name
    }
    const running = this.service.listDshWorkers(snapshotTarget, record.session_id)
      .filter(w => w.status === 'running')
    const runningIntentIds = new Set(running.map(w => w.intent_id).filter(Boolean))
    const slots = record.max_workers - running.length
    if (slots <= 0) return
    const pending = (snapshot.intents || []).filter(isClaimableIntent)
    const candidates = pending.filter(i => !runningIntentIds.has(i.id)).slice(0, slots)
    const status = String(snapshot.status || snapshot.state || '').toUpperCase()
    if (!candidates.length && ['DONE', 'STOPPED', 'PAUSED_TIME', 'PAUSED', 'ARCHIVED'].includes(status)) return

    // 队列为 0 且有空槽时也要给 Planner 分析周期：否则最后一个意图收口后自动派单就停摆。
    const plannerReview = candidates.length === 0
    const intentSig = (snapshot.intents || []).map(i => [
      i.id || '', i.status || '', i.owner || '', i.updated_at || i.updatedAt || '',
    ]).sort((a, b) => String(a[0]).localeCompare(String(b[0])))
    const findingSig = (snapshot.findings || []).map(f => [
      f.id || '', f.status || f.state || '', f.severity_final || f.severity || '', f.updated_at || f.updatedAt || '',
    ]).sort((a, b) => String(a[0]).localeCompare(String(b[0])))
    const leadSig = ((snapshot.leads_summary?.top) || []).map(l => [l.id || '', l.state || '', l.updated_at || ''])
      .sort((a, b) => String(a[0]).localeCompare(String(b[0])))
    const statePayload = {
      target: snapshotTarget,
      mode: plannerReview ? 'planner_review' : 'dispatch',
      pending: pending.map(i => [i.id, i.priority ?? '', i.test_class || '']).sort((a, b) => String(a[0]).localeCompare(String(b[0]))),
      running: running.map(w => [w.id, w.intent_id || '']).sort((a, b) => String(a[0]).localeCompare(String(b[0]))),
      intents: intentSig,
      findings: findingSig,
      leads: leadSig,
      slots,
    }
    const stateHash = createHash('sha256').update(JSON.stringify(statePayload)).digest('hex').slice(0, 16)
    const sameState = Boolean(record.last_wake_hash) && record.last_wake_hash === stateHash
    const sameStateCount = sameState ? record.same_state_count + 1 : 0
    if (sameState && Number.isFinite(lastWake)) {
      // 同一队列状态反复唤醒时指数退避：60s→120s→240s→480s→900s，避免每 60 秒空转。
      const backoffSeconds = Math.min(
        record.interval_seconds * Math.pow(2, Math.min(sameStateCount, 6)),
        AUTO_DISPATCH_MAX_BACKOFF_SECONDS,
      )
      if (now - lastWake < backoffSeconds * 1000) return
    }

    const situation = await this._situationSummary(record)
    const observation = plannerReview
      ? {
          event: 'planner_review',
          target: snapshotTarget,
          checked_at: nowIso(now),
          pending_count: 0,
          running_count: running.length,
          slots,
          state_hash: stateHash,
          same_state_count: sameStateCount,
          situation,
          instruction: '当前没有待领取意图且有空闲槽位：执行 Planner 分析——先看 situation.leads 中 new/needs_precondition/candidate/exploring 的线索和未覆盖业务域，再决定派 Scout（宽域只读测绘）或 Verify（定向验证单一假设）。基于已有证据提出新的可验证假设并创建/派发高价值意图；如果确认已经没有新的高价值方向，明确列出已覆盖面、Lead 状态与剩余限制。',
        }
      : {
          event: 'pending_intents',
          target: snapshotTarget,
          checked_at: nowIso(now),
          pending_count: pending.length,
          running_count: running.length,
          slots,
          state_hash: stateHash,
          same_state_count: sameStateCount,
          situation,
          claimable_intents: candidates.map(i => ({
            id: i.id,
            summary: text(i.summary, MAX_SUMMARY),
            priority: i.priority,
            test_class: i.test_class || '',
          })),
        }
    try {
      await schedule.submit(record.schedule_id, { text: JSON.stringify(observation) })
    } catch (error) {
      const detail = `${error?.code || ''} ${error?.message || String(error)}`
      if (/SOURCE_TASK_BUSY|cannot accept another delivery/i.test(detail)) return
      if (/SOURCE_TASK_UNAVAILABLE|does not exist/i.test(detail)) {
        record.enabled = false
        record.schedule_id = ''
        record.last_error = '定时任务不存在，自动派单已停用'
        record.updated_at = nowIso()
        this._sessions.set(record.session_id, record)
        await this._save()
        return
      }
      if (/SOURCE_TASK_INACTIVE|not active/i.test(detail)) {
        record.last_error = '定时任务已暂停或结束，未投递自动派单'
        record.updated_at = nowIso()
        this._sessions.set(record.session_id, record)
        await this._save()
        return
      }
      throw error
    }
    record.last_wake_at = nowIso(now)
    record.last_wake_hash = stateHash
    record.same_state_count = sameStateCount
    record.last_error = ''
    record.updated_at = nowIso(now)
    this._sessions.set(record.session_id, record)
    await this._save()
    await this._audit({
      ok: true,
      action: 'wake',
      event: observation.event,
      session_id: record.session_id,
      target: observation.target,
      schedule_id: record.schedule_id,
      intent_ids: candidates.map(i => i.id),
      slots,
      state_hash: stateHash,
      same_state_count: sameStateCount,
    })
  }
}