/**
 * DSH-hosted one-shot LLM grading for Armament findings.
 *
 * Uses the DSH runtime's own configured model service (ctx.llm + shared
 * auxiliary model when present).  No plugin-level API key / base URL is stored
 * here.  The grader is deliberately isolated from the Router/Worker session
 * history: it receives only the selected rubric and the finding facts/evidence,
 * and its JSON output is strictly validated before anything is persisted.
 */
import { normalizeSeverity, SEVERITIES } from './rubric_store.js'

export const GRADE_PROMPT_VERSION = '1.0'

export class GradeError extends Error {
  constructor(code, message, status = 400) {
    super(message)
    this.name = 'GradeError'
    this.code = code
    this.status = status
  }
}

const SEV_RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]))
const asText = (v) => String(v ?? '').trim()

function severityMax(list) {
  let best = 'none'
  for (const s of list) {
    const n = normalizeSeverity(s)
    if (n && SEV_RANK[n] > SEV_RANK[best]) best = n
  }
  return best
}

function parseJsonObject(text) {
  const raw = asText(text)
  if (!raw) throw new GradeError('GRADE_OUTPUT_INVALID', 'DSH 模型未返回任何内容', 502)
  const candidates = []
  const fence = raw.match(/```(?:json)?\s*([\s\S]*?)```/i)
  if (fence) candidates.push(fence[1].trim())
  candidates.push(raw)
  const first = raw.indexOf('{')
  const last = raw.lastIndexOf('}')
  if (first >= 0 && last > first) candidates.push(raw.slice(first, last + 1))
  for (const c of candidates) {
    try {
      const obj = JSON.parse(c)
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) return obj
    } catch {}
  }
  throw new GradeError('GRADE_OUTPUT_INVALID', 'DSH 模型返回的内容不是合法 JSON 对象（已拒绝落库）', 502)
}

/**
 * Strictly validate raw model JSON against the selected rubric.
 * Returns a canonical sanitized grade object ready to persist.
 */
export function validateGradeOutput(raw, rubric, meta = {}) {
  if (!rubric || typeof rubric !== 'object' || !Array.isArray(rubric.items)) {
    throw new GradeError('RUBRIC_INVALID', '评分手册数据无效', 500)
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new GradeError('GRADE_OUTPUT_INVALID', '评级结果必须是 JSON 对象', 502)
  }
  const byCode = new Map()
  for (const item of rubric.items) {
    byCode.set(String(item.code || '').trim().toLowerCase(), item)
  }
  const mode = rubric.scoring_mode === 'multi' ? 'multi' : 'single'
  if (!Array.isArray(raw.matched)) {
    throw new GradeError('GRADE_OUTPUT_INVALID', '评级结果缺少 matched 数组', 502)
  }
  if (mode === 'single' && raw.matched.length > 1) {
    throw new GradeError('GRADE_MULTI_MATCH_FORBIDDEN', `当前手册为单选模式（single），最多只能命中 1 条，模型返回了 ${raw.matched.length} 条`, 502)
  }
  if (raw.matched.length > 100) {
    throw new GradeError('GRADE_OUTPUT_INVALID', 'matched 条目数量异常', 502)
  }
  const seen = new Set()
  const matched = []
  for (const rawItem of raw.matched) {
    if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
      throw new GradeError('GRADE_OUTPUT_INVALID', 'matched 中存在非对象条目', 502)
    }
    const code = asText(rawItem.code)
    if (!code) throw new GradeError('GRADE_OUTPUT_INVALID', 'matched 条目缺少 code', 502)
    const key = code.toLowerCase()
    if (seen.has(key)) {
      throw new GradeError('GRADE_DUPLICATE_CODE', `评级结果重复命中同一 code：${code}`, 502)
    }
    seen.add(key)
    const rubricItem = byCode.get(key)
    if (!rubricItem) {
      throw new GradeError('GRADE_UNKNOWN_CODE', `评级结果使用了评分手册中不存在的 code：${code}`, 502)
    }
    const score = Number(rawItem.score)
    if (!Number.isFinite(score)) {
      throw new GradeError('GRADE_SCORE_INVALID', `条目 ${code} 缺少有效分数`, 502)
    }
    const min = Number(rubricItem.score_min)
    const max = Number(rubricItem.score_max)
    if (score < min || score > max) {
      throw new GradeError('GRADE_SCORE_OUT_OF_RANGE', `条目 ${code} 分数 ${score} 超出范围 ${min}..${max}`, 502)
    }
    const reason = asText(rawItem.reason)
    if (!reason) {
      throw new GradeError('GRADE_OUTPUT_INVALID', `条目 ${code} 缺少 reason`, 502)
    }
    matched.push({
      code: String(rubricItem.code),
      title: String(rubricItem.title || ''),
      score,
      severity: normalizeSeverity(rubricItem.severity) || 'none',
      reason: reason.slice(0, 2000),
    })
  }
  const expectedTotal = matched.reduce((sum, m) => sum + m.score, 0)
  const totalScore = Number(raw.total_score)
  if (!Number.isFinite(totalScore)) {
    throw new GradeError('GRADE_TOTAL_INVALID', '评级结果缺少有效 total_score', 502)
  }
  if (Math.abs(totalScore - expectedTotal) > 1e-6) {
    throw new GradeError('GRADE_TOTAL_MISMATCH', `total_score=${totalScore} 与命中所选条目分数之和 ${expectedTotal} 不一致`, 502)
  }
  const expectedSeverity = matched.length ? severityMax(matched.map(m => m.severity)) : 'none'
  const severity = normalizeSeverity(raw.severity)
  if (!severity) {
    throw new GradeError('GRADE_SEVERITY_INVALID', `评级结果 severity 非法：${asText(raw.severity) || '(空)'}`, 502)
  }
  if (severity !== expectedSeverity) {
    throw new GradeError('GRADE_SEVERITY_MISMATCH', `severity=${severity} 与命中条目的最高严重度 ${expectedSeverity} 不一致`, 502)
  }
  const basis = asText(raw.basis)
  if (!basis) throw new GradeError('GRADE_OUTPUT_INVALID', '评级结果缺少 basis 依据说明', 502)
  return {
    schema: 'armament-rubric-grade/v1',
    prompt_version: GRADE_PROMPT_VERSION,
    rubric_id: String(rubric.id || ''),
    rubric_name: String(rubric.name || ''),
    scoring_mode: mode,
    matched,
    total_score: expectedTotal,
    severity,
    basis: basis.slice(0, 4000),
    model: meta.model && typeof meta.model === 'object' ? meta.model : {},
    graded_at: meta.graded_at || new Date().toISOString(),
  }
}

export function buildGradingPrompt(rubric, finding) {
  const mode = rubric.scoring_mode === 'multi' ? 'multi' : 'single'
  const items = rubric.items.map(it => ({
    code: it.code,
    title: it.title,
    severity: it.severity,
    score_min: it.score_min,
    score_max: it.score_max,
    criteria: it.criteria || '',
    notes: it.notes || '',
  }))
  const system = [
    '你是授权安全测试中的漏洞评级助手。你只能依据给定的《评分手册》条目对给定 finding 做定级，禁止补充手册之外的规则或编造 code。',
    `本次使用的手册：${rubric.name || rubric.id}（scoring_mode=${mode}）。`,
    mode === 'single'
      ? '本手册是单选模式：最多只能命中 1 个最适用条目，禁止累加多个条目。同一事实若同时接近通用条目和更具体条目/阶梯，只能选最匹配、最具体的那一条。'
      : '本手册是多选模式：可选择多个确实适用的条目，但同一 code 只能出现一次；total_score 为各条 score 之和，severity 取命中条目的最高严重度。',
    '严格输出规则：',
    '1) 只能选择手册中存在的 code；title 可省略，服务端以手册为准。',
    '2) 每个命中条目的 score 必须是数字且落在该条目 score_min..score_max（含端点）；min==max 时必须取该值。',
    '3) total_score 必须精确等于全部命中条目 score 之和（单选即该项分数）；未命中任何条目时为 0 且 severity="none"。',
    '4) severity 只能是 critical/high/medium/low/none，且必须等于命中条目的最高严重度（单选即该项的 severity）。',
    '5) 依据只来自给定漏洞事实与证据；证据不足时选择最保守且确实适用的条目，不要脑补未提供的利用效果。',
    '6) 只输出一个 JSON 对象，不要 Markdown 代码块、前后缀说明或多余字段。字段：'
      + '{"matched":[{"code":"条目code","title":"条目title","reason":"中文判定理由","score":数字}],"total_score":数字,"severity":"critical|high|medium|low|none","basis":"中文定级依据摘要"}',
  ].join('\n')
  const user = [
    '请对下列 finding 做独立定级。',
    '',
    '【评分手册条目】',
    JSON.stringify(items, null, 2),
    '',
    '【finding 事实与证据】',
    JSON.stringify(finding, null, 2),
    '',
    '再次强调：' + (mode === 'single'
      ? '单选模式最多命中 1 条，禁止累加；'
      : '多选模式同一 code 只计一次，总分为各项之和；')
      + '只返回合法 JSON 对象。',
  ].join('\n')
  return { system, user }
}

function buildRouteFallback(llm) {
  const providers = Array.isArray(llm?.listProviders?.()) ? llm.listProviders() : []
  return { providers }
}

export class LlmGrader {
  constructor({ ctx, logger, timeoutMs = 60000, maxTokens = 1800 } = {}) {
    this.ctx = ctx
    this.logger = logger
    this.timeoutMs = timeoutMs
    this.maxTokens = maxTokens
  }

  _llm() {
    const fromCtx = this.ctx && typeof this.ctx.get === 'function' ? this.ctx.get('llm') : this.ctx?.llm
    if (fromCtx && typeof fromCtx.prepareCall === 'function' && typeof fromCtx.stream === 'function') return fromCtx
    throw new GradeError('DSH_LLM_UNAVAILABLE', 'DSH 宿主模型服务不可用（ctx.llm 未挂载）；无法执行 AI 评级，未调用任何插件独立 LLM 配置。', 503)
  }

  _primaryRoute() {
    const defaults = this.ctx && typeof this.ctx.get === 'function' ? this.ctx.get('agentDefaultModel') : this.ctx?.agentDefaultModel
    if (!defaults || typeof defaults.currentSelection !== 'function') return null
    try {
      const selection = defaults.currentSelection()
      const provider = asText(selection?.provider)
      const model = asText(selection?.model)
      if (provider && model) return { provider, model }
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 读取 DSH 默认模型失败：${error?.message ?? error}`)
    }
    return null
  }

  async _resolveRoute(llm, signal) {
    const providers = Array.isArray(llm?.listProviders?.()) ? llm.listProviders() : []
    const providerIds = new Set(providers.map(p => asText(p?.id ?? p?.provider ?? p?.name)).filter(Boolean))
    const primary = this._primaryRoute()
    const usablePrimary = primary && (providerIds.size === 0 || providerIds.has(primary.provider)) ? primary : null
    // 1) If the host exposes a callable auxiliary resolver, let it choose its
    //    configured task model; when automatic it can fall back to primary.
    const aux = this.ctx && typeof this.ctx.get === 'function' ? this.ctx.get('auxiliaryModel') : this.ctx?.auxiliaryModel
    if (aux && typeof aux.resolve === 'function') {
      try {
        const selection = await aux.resolve(usablePrimary ? { provider: usablePrimary.provider, model: usablePrimary.model } : undefined, signal)
        if (selection && selection.route && selection.route.provider && selection.route.model) {
          return {
            route: { provider: String(selection.route.provider), model: String(selection.route.model) },
            configure: typeof selection.configure === 'function' ? selection.configure : undefined,
            source: 'auxiliary',
          }
        }
      } catch (error) {
        this.logger?.warn?.(`dsh-armament: 辅助模型解析失败，回退 DSH 默认模型：${error?.message ?? error}`)
      }
    }
    // 2) Use DSH's configured default model first. This is the exact route
    //    shown/used by the host (e.g. agent/xing4.1-preview), not a possibly
    //    unrelated first entry from the provider catalog.
    if (usablePrimary) {
      return { route: usablePrimary, configure: undefined, source: 'default' }
    }
    // 3) Fallback: first available DSH provider/model in the configured catalog.
    for (const p of providers) {
      const pid = asText(p?.id ?? p?.provider ?? p?.name)
      if (!pid) continue
      let models = []
      try {
        models = await llm.listModels(pid)
      } catch (error) {
        this.logger?.warn?.(`dsh-armament: 列出模型失败 ${pid}: ${error?.message ?? error}`)
      }
      for (const m of Array.isArray(models) ? models : []) {
        const mid = asText(m?.id ?? m?.model)
        if (mid) return { route: { provider: pid, model: mid }, configure: undefined, source: 'catalog' }
      }
    }
    throw new GradeError('DSH_LLM_UNAVAILABLE', 'DSH 没有可用的已配置模型（默认模型、辅助模型与模型目录均为空）；请先在 DSH 设置中配置模型后再评级。', 503)
  }

  async ask(system, user) {
    const llm = this._llm()
    const controller = new AbortController()
    let timedOut = false
    let routeLabel = ''
    const timer = setTimeout(() => { timedOut = true; controller.abort() }, this.timeoutMs)
    try {
      const resolved = await this._resolveRoute(llm, controller.signal)
      const { route, configure, source } = resolved
      routeLabel = `${route.provider}/${route.model}（${source}）`
      const call = await llm.prepareCall({ ...route, maxTokens: this.maxTokens }, controller.signal, configure)
      const options = {
        ...call.config,
        messages: [{ role: 'user', content: [{ type: 'text', text: user }] }],
        system,
        signal: controller.signal,
      }
      let text = ''
      let blockText = ''
      let finish = null
      for await (const chunk of call.stream(options)) {
        if (controller.signal.aborted) break
        if (chunk?.type === 'text-delta' && typeof chunk.text === 'string') {
          text += chunk.text
        } else if (chunk?.type === 'block-end' && chunk.block?.type === 'text' && typeof chunk.block.text === 'string') {
          blockText += chunk.block.text
        } else if (chunk?.type === 'finish') {
          finish = chunk.reason || null
        }
      }
      if (timedOut) {
        throw new GradeError('DSH_LLM_TIMEOUT', `DSH 模型评级超时（${Math.round(this.timeoutMs / 1000)} 秒）`, 504)
      }
      if (finish && finish.kind === 'error') {
        const failure = finish.failure || {}
        const detail = asText(failure.message || failure.code) || '未知模型错误'
        const code = asText(failure.code)
        throw new GradeError('DSH_LLM_FAILED', `DSH 模型调用失败（${routeLabel}）${code ? `（${code}）` : ''}：${detail}`, 502)
      }
      if (finish && finish.kind === 'aborted') {
        throw new GradeError('DSH_LLM_ABORTED', 'DSH 模型调用已取消', 502)
      }
      const output = text.trim() || blockText.trim()
      return { text: output, route, source, finish }
    } catch (error) {
      if (error instanceof GradeError) throw error
      if (timedOut) throw new GradeError('DSH_LLM_TIMEOUT', `DSH 模型评级超时（${Math.round(this.timeoutMs / 1000)} 秒）`, 504)
      const code = asText(error?.code)
      const codeMap = {
        NO_ADAPTER: 'DSH_LLM_UNAVAILABLE',
        MISSING_CREDENTIAL: 'DSH_LLM_UNAVAILABLE',
        INVALID_CREDENTIAL: 'DSH_LLM_AUTH_FAILED',
        AUTH: 'DSH_LLM_AUTH_FAILED',
        QUOTA: 'DSH_LLM_QUOTA_EXHAUSTED',
        ACCOUNT_QUOTA: 'DSH_LLM_QUOTA_EXHAUSTED',
        RATE_LIMIT: 'DSH_LLM_RATE_LIMITED',
        CONTEXT_WINDOW_EXCEEDED: 'DSH_LLM_CONTEXT_EXCEEDED',
      }
      const mapped = codeMap[code] || 'DSH_LLM_FAILED'
      const status = mapped === 'DSH_LLM_UNAVAILABLE' ? 503 : (mapped === 'DSH_LLM_QUOTA_EXHAUSTED' ? 402 : (mapped === 'DSH_LLM_RATE_LIMITED' ? 429 : 502))
      throw new GradeError(mapped, `DSH 模型调用失败${routeLabel ? `（${routeLabel}）` : ''}${code ? `（${code}）` : ''}：${error?.message || error}`, status)
    } finally {
      clearTimeout(timer)
    }
  }

  async grade({ rubric, finding }) {
    if (!rubric) throw new GradeError('RUBRIC_NOT_CONFIGURED', '尚未配置默认评分手册；请先在面板「评分手册」中导入或新建手册并设为默认。', 400)
    const { system, user } = buildGradingPrompt(rubric, finding)
    const asked = await this.ask(system, user)
    const raw = parseJsonObject(asked.text)
    const grade = validateGradeOutput(raw, rubric, {
      model: { provider: asked.route.provider, model: asked.route.model, source: asked.source },
    })
    return { grade, output_text: asked.text.slice(0, 4000) }
  }
}