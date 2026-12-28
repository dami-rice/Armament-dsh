import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import { RubricStore, normalizeSeverity } from '../../rubric_store.js'
import { LlmGrader, buildGradingPrompt, validateGradeOutput } from '../../llm_grader.js'

const dir = await mkdtemp(join(tmpdir(), 'arm-rubric-'))
try {
  const store = new RubricStore(join(dir, 'rubrics.json'))

  // 1) Import flat ARTEX-style EDUSRC rubric locally (no builtin in repo).
  let snap = await store.snapshot()
  assert.equal(snap.count, 0)
  assert.equal(snap.default_id, '')
  const imported = await store.importRubric({
    name: 'EDUSRC 测试手册',
    source: 'builtin_edusrc',
    description: '五档 + PII 阶梯',
    items: [
      { code: 'S1', title: '严重-1 命令执行', severity: 'critical', score_min: 10, score_max: 10, criteria: '无认证 RCE' },
      { code: 'H1', title: '高危-1 越权', severity: 'high', score_min: 8, score_max: 8, criteria: '越权访问' },
      { code: 'P1', title: 'PII ≥1万', severity: 'medium', score_min: 5, score_max: 5, criteria: '4 类敏感字段' },
    ],
  })
  assert.equal(imported.rubric.id, 'edusrc')
  assert.equal(imported.rubric.scoring_mode, 'single')
  assert.equal(imported.default_id, 'edusrc')
  snap = await store.snapshot()
  assert.equal(snap.count, 1)
  assert.equal(snap.rubrics[0].item_count, 3)

  // Duplicate id import refuses unless overwrite=true.
  await assert.rejects(() => store.importRubric({ name: 'EDUSRC 2', source: 'builtin_edusrc', items: [{ code: 'A', title: 'a', severity: 'low', score_min: 1, score_max: 2 }] }), /已存在/)
  const overwritten = await store.importRubric({ name: 'EDUSRC 2', source: 'builtin_edusrc', items: [{ code: 'A', title: 'a', severity: 'low', score_min: 1, score_max: 2 }] }, { overwrite: true })
  assert.equal(overwritten.rubric.name, 'EDUSRC 2')

  // Create/update/duplicate/set default/delete.
  const created = await store.create({
    name: '自定义手册',
    scoring_mode: 'multi',
    items: [{ code: 'X1', title: 'x', severity: 'medium', score_min: 2, score_max: 4 }],
  })
  assert.ok(created.rubric.id)
  const customId = created.rubric.id
  const updated = await store.update(customId, { description: '改过', items: [{ code: 'X1', title: 'x2', severity: 'high', score_min: 3, score_max: 6 }, { code: 'X2', title: 'x3', severity: 'low', score_min: 1, score_max: 1 }] })
  assert.equal(updated.rubric.description, '改过')
  assert.equal(updated.rubric.items.length, 2)
  const dup = await store.duplicate(customId)
  assert.equal(dup.rubric.id, customId + '-copy')
  assert.equal((await store.setDefault(customId)).default_id, customId)
  assert.equal((await store.getDefaultRubric()).id, customId)
  const removed = await store.remove(customId)
  assert.ok(!removed.rubrics.some(r => r.id === customId))
  assert.notEqual(removed.default_id, customId)
  assert.equal((await store.getDefaultRubric()).id, 'edusrc')

  // Invalid manuals fail closed.
  await assert.rejects(() => store.create({ name: 'bad', items: [{ code: 'X', title: 'x', severity: 'nope', score_min: 1, score_max: 1 }] }), /severity/)
  await assert.rejects(() => store.create({ name: 'bad', items: [{ code: 'X', title: 'x', severity: 'low', score_min: 5, score_max: 1 }] }), /score_min/)
  await assert.rejects(() => store.create({ name: 'bad', items: [{ code: 'X', title: 'x', severity: 'low', score_min: 1, score_max: 1 }, { code: 'x', title: 'y', severity: 'low', score_min: 1, score_max: 1 }] }), /重复 code/)
  assert.equal(normalizeSeverity('严重'), 'critical')
  assert.equal(normalizeSeverity('暂不收录'), 'none')

  // 2) Strict grade validation.
  const singleRubric = {
    id: 'edusrc', name: 'EDUSRC', scoring_mode: 'single',
    items: [
      { code: 'S1', title: '严重-1 命令执行', severity: 'critical', score_min: 10, score_max: 10 },
      { code: 'P1', title: 'PII ≥1万', severity: 'medium', score_min: 5, score_max: 5 },
      { code: 'N1', title: '暂不收录', severity: 'none', score_min: 0, score_max: 0 },
    ],
  }
  const valid = validateGradeOutput({
    matched: [{ code: 'S1', title: 'whatever', score: 10, reason: '可无认证执行命令' }],
    total_score: 10, severity: 'critical', basis: 'S1 直接满足',
  }, singleRubric, { model: { provider: 'fake', model: 'm' } })
  assert.equal(valid.matched[0].title, '严重-1 命令执行')
  assert.equal(valid.scoring_mode, 'single')
  assert.equal(valid.total_score, 10)
  assert.equal(valid.severity, 'critical')

  const noneMatched = validateGradeOutput({ matched: [], total_score: 0, severity: 'none', basis: '不适用' }, singleRubric)
  assert.equal(noneMatched.matched.length, 0)

  assert.throws(() => validateGradeOutput({
    matched: [{ code: 'S1', score: 10, reason: 'r' }, { code: 'P1', score: 5, reason: 'r2' }],
    total_score: 15, severity: 'critical', basis: 'b',
  }, singleRubric), /单选模式/)
  assert.throws(() => validateGradeOutput({
    matched: [{ code: 'ZZ9', score: 1, reason: 'r' }], total_score: 1, severity: 'low', basis: 'b',
  }, singleRubric), /不存在的 code/)
  assert.throws(() => validateGradeOutput({
    matched: [{ code: 'S1', score: 9, reason: 'r' }], total_score: 9, severity: 'critical', basis: 'b',
  }, singleRubric), /超出范围/)
  assert.throws(() => validateGradeOutput({
    matched: [{ code: 'S1', score: 10, reason: 'r' }], total_score: 99, severity: 'critical', basis: 'b',
  }, singleRubric), /不一致/)
  assert.throws(() => validateGradeOutput({
    matched: [{ code: 'S1', score: 10, reason: 'r' }], total_score: 10, severity: 'low', basis: 'b',
  }, singleRubric), /severity=/)
  assert.throws(() => validateGradeOutput({
    matched: [{ code: 'S1', score: 10, reason: 'r' }, { code: 'S1', score: 10, reason: 'r' }],
    total_score: 20, severity: 'critical', basis: 'b',
  }, { ...singleRubric, scoring_mode: 'multi' }), /重复命中/)

  const multiRubric = { id: 'm', name: 'multi', scoring_mode: 'multi', items: [
    { code: 'A', title: 'a', severity: 'low', score_min: 1, score_max: 3 },
    { code: 'B', title: 'b', severity: 'medium', score_min: 2, score_max: 4 },
  ] }
  const multi = validateGradeOutput({
    matched: [{ code: 'A', score: 2, reason: 'r1' }, { code: 'B', score: 3, reason: 'r2' }],
    total_score: 5, severity: 'medium', basis: 'b',
  }, multiRubric)
  assert.equal(multi.total_score, 5)
  assert.equal(multi.severity, 'medium')

  // 3) Prompt carries single-mode anti-double-count constraints.
  const prompt = buildGradingPrompt(singleRubric, { id: 'F1', title: 'test', summary: 's' })
  assert.match(prompt.system, /单选模式/)
  assert.match(prompt.system, /禁止累加/)
  assert.match(prompt.system, /total_score/)

  // 4) LlmGrader uses DSH auxiliary model route and no plugin LLM config.
  const reply = '```json\n' + JSON.stringify({
    matched: [{ code: 'S1', title: '严重-1 命令执行', score: 10, reason: '命令执行' }],
    total_score: 10, severity: 'critical', basis: '命中 S1',
  }) + '\n```'
  let streamCalls = 0
  const fakeLlm = {
    listProviders() { return [] },
    async prepareCall(config, signal, configure) {
      assert.equal(config.provider, 'fake-provider')
      assert.equal(config.model, 'fake-model')
      assert.equal(typeof configure, 'function')
      return {
        config: { ...config, reasoningEffort: 'low' },
        stream(options) {
          streamCalls += 1
          assert.ok(options.system.includes('单选模式'))
          assert.equal(options.messages[0].role, 'user')
          return (async function* () {
            yield { type: 'text-delta', index: 0, text: reply.slice(0, 20) }
            yield { type: 'text-delta', index: 0, text: reply.slice(20) }
            yield { type: 'finish', reason: { kind: 'stop' } }
          })()
        },
      }
    },
    async *stream() { yield { type: 'finish', reason: { kind: 'stop' } } },
  }
  const fakeCtx = {
    get(name) {
      if (name === 'llm') return fakeLlm
      if (name === 'auxiliaryModel') {
        return {
          async resolve() {
            return { route: { provider: 'fake-provider', model: 'fake-model' }, configure: (controls) => ({ ...controls, reasoningEffort: 'low' }) }
          },
        }
      }
      return undefined
    },
  }
  const grader = new LlmGrader({ ctx: fakeCtx, timeoutMs: 5000 })
  const graded = await grader.grade({ rubric: singleRubric, finding: { id: 'F1', title: 'RCE', summary: 'unauth rce' } })
  assert.equal(streamCalls, 1)
  assert.equal(graded.grade.total_score, 10)
  assert.equal(graded.grade.severity, 'critical')
  assert.equal(graded.grade.model.provider, 'fake-provider')
  assert.equal(graded.grade.model.model, 'fake-model')
  assert.equal(graded.grade.model.source, 'auxiliary')
  assert.equal(graded.grade.rubric_id, 'edusrc')

  // Missing DSH LLM service -> clear unavailable error, never constructs own LLM client.
  await assert.rejects(() => new LlmGrader({ ctx: { get() { return undefined } } }).grade({ rubric: singleRubric, finding: {} }), /DSH 宿主模型服务不可用/)

  // 5) Real DSH shape: auxiliaryModel service has no .resolve; use agentDefaultModel.currentSelection()
  //    instead of picking the first (possibly unusable) provider catalog entry.
  let attempted = null
  const defaultRouteLlm = {
    listProviders() { return [{ id: 'deepseek-account', name: 'DeepSeek Account' }, { id: 'agent', name: 'Agent' }] },
    async listModels(pid) {
      if (pid === 'deepseek-account') return [{ id: 'bad-account-model' }]
      return [{ id: 'xing4.1-preview' }]
    },
    async prepareCall(config, signal, configure) {
      attempted = { config, configure }
      return {
        config: { ...config },
        stream() {
          return (async function* () {
            yield { type: 'text-delta', index: 0, text: reply }
            yield { type: 'finish', reason: { kind: 'stop' } }
          })()
        },
      }
    },
    async *stream() { yield { type: 'finish', reason: { kind: 'stop' } } },
  }
  const realShapeCtx = {
    get(name) {
      if (name === 'llm') return defaultRouteLlm
      if (name === 'auxiliaryModel') return { list() { return [] }, previewAutomatic() { return [] } }
      if (name === 'agentDefaultModel') return { currentSelection() { return { provider: 'agent', model: 'xing4.1-preview' } } }
      return undefined
    },
  }
  const defaultGrader = new LlmGrader({ ctx: realShapeCtx, timeoutMs: 5000 })
  const defaultGraded = await defaultGrader.grade({ rubric: singleRubric, finding: { id: 'F2', title: 'demo' } })
  assert.equal(attempted.config.provider, 'agent')
  assert.equal(attempted.config.model, 'xing4.1-preview')
  assert.equal(defaultGraded.grade.model.provider, 'agent')
  assert.equal(defaultGraded.grade.model.model, 'xing4.1-preview')
  assert.equal(defaultGraded.grade.model.source, 'default')

  console.log('rubric-ai-grade-ok')
} finally {
  await rm(dir, { recursive: true, force: true })
}