/**
 * Local rubric store for Armament AI grading.
 *
 * The store lives in the operator's Armament data directory (rubrics.json), never
 * in the repository or npm package.  Rubrics are user-managed data: this module
 * only validates shape/invariants so the grader can fail closed on bad manuals.
 */
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { dirname } from 'node:path'
import { randomBytes } from 'node:crypto'

export const SEVERITIES = ['none', 'low', 'medium', 'high', 'critical']
export const SCORING_MODES = ['single', 'multi']
export const MAX_RUBRIC_BYTES = 512 * 1024
const MAX_ITEMS = 500

export class RubricError extends Error {
  constructor(code, message, status = 400) {
    super(message)
    this.name = 'RubricError'
    this.code = code
    this.status = status
  }
}

const str = (v, max) => String(v ?? '').trim().slice(0, max)

export function normalizeSeverity(raw) {
  const s = String(raw ?? '').trim().toLowerCase()
  if (!s) return ''
  if (SEVERITIES.includes(s)) return s
  const map = {
    '严重': 'critical', '高危': 'high', '中危': 'medium', '低危': 'low',
    '暂不收录': 'none', '无': 'none', '信息': 'none', 'info': 'none',
    'critical': 'critical', 'high': 'high', 'medium': 'medium', 'low': 'low', 'none': 'none',
  }
  if (map[s]) return map[s]
  const byCn = String(raw ?? '').trim()
  return map[byCn] || ''
}

function normalizeScore(raw, field, code) {
  if (raw === '' || raw === null || raw === undefined) return null
  const n = Number(raw)
  if (!Number.isFinite(n) || n < 0 || n > 100000) {
    throw new RubricError('RUBRIC_INVALID', `条目 ${code} 的 ${field} 必须是非负数字`)
  }
  return n
}

function normalizeItem(raw, index) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new RubricError('RUBRIC_INVALID', `第 ${index + 1} 个条目必须是 JSON 对象`)
  }
  const code = str(raw.code, 40)
  if (!code) throw new RubricError('RUBRIC_INVALID', `第 ${index + 1} 个条目缺少 code`)
  if (/\s/.test(code)) throw new RubricError('RUBRIC_INVALID', `条目 code 不能包含空白：${code}`)
  const title = str(raw.title, 300)
  if (!title) throw new RubricError('RUBRIC_INVALID', `条目 ${code} 缺少 title`)
  const severity = normalizeSeverity(raw.severity)
  if (!severity) throw new RubricError('RUBRIC_INVALID', `条目 ${code} 的 severity 必须是 critical/high/medium/low/none`)
  const scoreMin = normalizeScore(raw.score_min, 'score_min', code)
  const scoreMax = normalizeScore(raw.score_max, 'score_max', code)
  if (scoreMin === null || scoreMax === null) {
    throw new RubricError('RUBRIC_INVALID', `条目 ${code} 必须填写 score_min 和 score_max`)
  }
  if (scoreMin > scoreMax) {
    throw new RubricError('RUBRIC_INVALID', `条目 ${code} 的 score_min 不能大于 score_max`)
  }
  let notes = raw.notes
  if (Array.isArray(notes)) notes = notes.map(x => String(x ?? '').trim()).filter(Boolean).join('\n')
  const out = {
    code,
    title,
    criteria: str(raw.criteria, 4000),
    score_min: scoreMin,
    score_max: scoreMax,
    severity,
    notes: str(notes, 4000),
  }
  const sort = Number(raw.sort)
  if (Number.isFinite(sort)) out.sort = Math.trunc(sort)
  return out
}

function slugify(raw) {
  const s = String(raw ?? '').trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48)
  return s
}

export function normalizeRubric(input, { id } = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new RubricError('RUBRIC_INVALID', '评分手册必须是 JSON 对象')
  }
  const name = str(input.name ?? input.title, 120)
  if (!name) throw new RubricError('RUBRIC_INVALID', '评分手册缺少 name')
  const description = str(input.description, 4000)
  const rawMode = str(input.scoring_mode ?? input.scoringMode ?? 'single', 20).toLowerCase()
  if (!SCORING_MODES.includes(rawMode)) {
    throw new RubricError('RUBRIC_INVALID', 'scoring_mode 只允许 single 或 multi')
  }
  if (!Array.isArray(input.items)) {
    throw new RubricError('RUBRIC_INVALID', '评分手册缺少 items 数组')
  }
  if (!input.items.length) {
    throw new RubricError('RUBRIC_INVALID', '评分手册至少需要 1 个条目')
  }
  if (input.items.length > MAX_ITEMS) {
    throw new RubricError('RUBRIC_INVALID', `评分手册条目不能超过 ${MAX_ITEMS} 条`)
  }
  const items = input.items.map(normalizeItem)
  const seenCodes = new Set()
  for (const item of items) {
    const key = item.code.toLowerCase()
    if (seenCodes.has(key)) {
      throw new RubricError('RUBRIC_INVALID', `评分手册存在重复 code：${item.code}`)
    }
    seenCodes.add(key)
  }
  let finalId = String(id ?? input.id ?? '').trim()
  if (!finalId) {
    finalId = slugify(input.source) || slugify(name) || `rubric-${randomBytes(4).toString('hex')}`
    if (finalId.startsWith('builtin-')) finalId = finalId.slice('builtin-'.length)
  }
  if (!/^[a-z0-9][a-z0-9_-]{1,63}$/.test(finalId)) {
    throw new RubricError('RUBRIC_INVALID', '评分手册 id 只能包含小写字母、数字、下划线和连字符（2-64 位）')
  }
  return {
    id: finalId,
    name,
    description,
    scoring_mode: rawMode,
    source: str(input.source, 120),
    items,
    updated_at: new Date().toISOString(),
  }
}

function emptyStore() {
  return { version: 1, default_id: '', rubrics: [] }
}

function normalizeStore(raw) {
  const obj = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {}
  const rubrics = Array.isArray(obj.rubrics) ? obj.rubrics.filter(r => r && typeof r === 'object') : []
  const defaultId = String(obj.default_id || '').trim()
  return {
    version: 1,
    default_id: rubrics.some(r => r.id === defaultId) ? defaultId : (rubrics[0]?.id || ''),
    rubrics,
  }
}

export class RubricStore {
  constructor(file) {
    this.file = file
    this._queue = Promise.resolve()
  }

  async _read() {
    try {
      const raw = await readFile(this.file, 'utf8')
      return normalizeStore(JSON.parse(raw))
    } catch (error) {
      if (error?.code === 'ENOENT') return emptyStore()
      if (error instanceof SyntaxError) {
        throw new RubricError('RUBRIC_STORE_CORRUPT', `本地评分手册文件损坏：${this.file}`, 500)
      }
      throw error
    }
  }

  async _write(store) {
    await mkdir(dirname(this.file), { recursive: true })
    const tmp = `${this.file}.tmp-${process.pid}-${Date.now()}`
    await writeFile(tmp, JSON.stringify(normalizeStore(store), null, 2), 'utf8')
    await rename(tmp, this.file)
  }

  _serialize(fn) {
    const next = this._queue.then(fn, fn)
    this._queue = next.then(() => undefined, () => undefined)
    return next
  }

  async snapshot() {
    const store = await this._read()
    return {
      default_id: store.default_id,
      count: store.rubrics.length,
      rubrics: store.rubrics.map(r => ({
        id: r.id,
        name: r.name,
        description: r.description || '',
        scoring_mode: r.scoring_mode || 'single',
        source: r.source || '',
        item_count: Array.isArray(r.items) ? r.items.length : 0,
        updated_at: r.updated_at || '',
      })),
    }
  }

  async getRubric(id) {
    const want = String(id || '').trim()
    if (!want) return null
    const store = await this._read()
    return store.rubrics.find(r => r.id === want) || null
  }

  async getDefaultRubric() {
    const store = await this._read()
    return store.rubrics.find(r => r.id === store.default_id) || null
  }

  async create(input = {}) {
    return this._serialize(async () => {
      const store = await this._read()
      if (store.rubrics.length >= 100) throw new RubricError('RUBRIC_LIMIT', '评分手册数量已达上限 100', 400)
      const wantId = String(input.id || '').trim()
      const rubric = normalizeRubric(input)
      if (store.rubrics.some(r => r.id === rubric.id)) {
        throw new RubricError('RUBRIC_EXISTS', `评分手册 ID 已存在：${rubric.id}`, 409)
      }
      if (wantId && wantId !== rubric.id) {
        throw new RubricError('RUBRIC_INVALID', '评分手册 ID 格式非法')
      }
      store.rubrics.push(rubric)
      if (!store.default_id) store.default_id = rubric.id
      await this._write(store)
      return { ok: true, rubric, ...(await this._snapshotOf(store)) }
    })
  }

  async update(id, patch = {}) {
    return this._serialize(async () => {
      const store = await this._read()
      const idx = store.rubrics.findIndex(r => r.id === id)
      if (idx < 0) throw new RubricError('RUBRIC_NOT_FOUND', `找不到评分手册：${id}`, 404)
      const existing = store.rubrics[idx]
      const merged = {
        ...existing,
        ...patch,
        id: existing.id,
        items: patch.items !== undefined ? patch.items : existing.items,
      }
      const rubric = normalizeRubric(merged, { id: existing.id })
      rubric.source = existing.source || rubric.source || ''
      store.rubrics[idx] = rubric
      await this._write(store)
      return { ok: true, rubric, ...(await this._snapshotOf(store)) }
    })
  }

  async remove(id) {
    return this._serialize(async () => {
      const store = await this._read()
      const idx = store.rubrics.findIndex(r => r.id === id)
      if (idx < 0) throw new RubricError('RUBRIC_NOT_FOUND', `找不到评分手册：${id}`, 404)
      store.rubrics.splice(idx, 1)
      if (store.default_id === id) store.default_id = store.rubrics[0]?.id || ''
      await this._write(store)
      return { ok: true, removed_id: id, ...(await this._snapshotOf(store)) }
    })
  }

  async duplicate(id) {
    return this._serialize(async () => {
      const store = await this._read()
      const src = store.rubrics.find(r => r.id === id)
      if (!src) throw new RubricError('RUBRIC_NOT_FOUND', `找不到评分手册：${id}`, 404)
      let n = 2
      let newId = `${id}-copy`
      while (store.rubrics.some(r => r.id === newId)) {
        newId = `${id}-copy-${n++}`
      }
      const copy = normalizeRubric({
        ...src,
        id: newId,
        name: `${src.name}（副本）`,
        source: '',
      }, { id: newId })
      store.rubrics.push(copy)
      await this._write(store)
      return { ok: true, rubric: copy, ...(await this._snapshotOf(store)) }
    })
  }

  async setDefault(id) {
    return this._serialize(async () => {
      const store = await this._read()
      const want = String(id || '').trim()
      if (want && !store.rubrics.some(r => r.id === want)) {
        throw new RubricError('RUBRIC_NOT_FOUND', `找不到评分手册：${want}`, 404)
      }
      store.default_id = want
      await this._write(store)
      return { ok: true, ...(await this._snapshotOf(store)) }
    })
  }

  async importRubric(input = {}, { overwrite = false } = {}) {
    // 支持导入裸手册、{rubric:...} 包装，或 ARTE X 导出结构
    let raw = input && typeof input === 'object' && input.rubric && typeof input.rubric === 'object'
      ? input.rubric
      : input
    if (typeof raw === 'string') {
      try { raw = JSON.parse(raw) } catch { throw new RubricError('RUBRIC_INVALID', '导入内容不是合法 JSON') }
    }
    return this._serialize(async () => {
      const store = await this._read()
      if (store.rubrics.length >= 100) throw new RubricError('RUBRIC_LIMIT', '评分手册数量已达上限 100', 400)
      const rubric = normalizeRubric(raw)
      const idx = store.rubrics.findIndex(r => r.id === rubric.id)
      if (idx >= 0) {
        if (!overwrite) {
          throw new RubricError('RUBRIC_EXISTS', `评分手册 ID 已存在：${rubric.id}；请启用覆盖或修改 id`, 409)
        }
        rubric.source = store.rubrics[idx].source || rubric.source || ''
        store.rubrics[idx] = rubric
      } else {
        store.rubrics.push(rubric)
      }
      if (!store.default_id) store.default_id = rubric.id
      await this._write(store)
      return { ok: true, rubric, ...(await this._snapshotOf(store)) }
    })
  }

  async _snapshotOf(store) {
    return {
      default_id: store.default_id,
      count: store.rubrics.length,
      rubrics: store.rubrics.map(r => ({
        id: r.id,
        name: r.name,
        description: r.description || '',
        scoring_mode: r.scoring_mode || 'single',
        source: r.source || '',
        item_count: Array.isArray(r.items) ? r.items.length : 0,
        updated_at: r.updated_at || '',
      })),
    }
  }
}