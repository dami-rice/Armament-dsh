import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import { ArmamentService } from '../../service.js'

const dir = await mkdtemp(join(tmpdir(), 'arm-autograde-resilience-'))
try {
  // 1) Transient LLM/validation failure is retried automatically and succeeds on a later attempt.
  let calls = 0
  const audits = []
  const svc = new ArmamentService({
    dataDir: dir,
    autoStartDashboard: false,
    verifyPythonVersion: false,
    llmGrader: { async grade() { return {} } },
  })
  svc.ensureWritable = () => {}
  svc.resolveCallerTarget = async (target) => ({ path: '/tmp/demo', name: target || 'demo' })
  svc._audit = async (entry) => { audits.push(entry) }
  svc._dshWrite = async () => ({
    ok: true, kind: 'finding', finding_id: 'F-RETRY', merged: false, evidence_ref: 'evidence/body/x.txt',
  })
  svc.gradeFinding = async ({ findingId, target }) => {
    calls += 1
    if (calls === 1) throw new Error('GRADE_MULTI_MATCH_FORBIDDEN: model returned 2 matches')
    return { target, finding_id: findingId, rubric: { id: 'edusrc' }, severity_applied: 'medium', severity_locked: true }
  }
  const out = await svc.dshRecord({
    target: 'demo', routerWrite: true, agent: 'dsh:test-router', kind: 'finding',
    payload: { title: 't1', summary: 's1', category: 'infoleak' },
  })
  assert.equal(out.auto_grade, 'queued')
  await svc._drainAutoGrades()
  assert.equal(calls, 2, 'first failure should auto-retry and succeed on attempt 2')
  assert.equal(audits.filter(a => a.kind === 'finding_auto_grade' && a.ok).length, 1)
  assert.equal(audits.filter(a => a.kind === 'finding_auto_grade' && !a.ok).length, 0)

  // 2) skipIfGraded: verified trigger must not overwrite an existing (e.g. manual) AI grade.
  let gradeCalls = 0
  const svc2 = new ArmamentService({
    dataDir: dir,
    autoStartDashboard: false,
    verifyPythonVersion: false,
    llmGrader: { async grade() { gradeCalls += 1; return { grade: { severity: 'low' } } } },
  })
  svc2.ensureWritable = () => {}
  svc2.resolveCallerTarget = async (target) => ({ path: '/tmp/demo', name: target || 'demo' })
  svc2._requestJson = async () => ({
    findings: [{
      id: 'F-GRADED', severity_final: 'medium', severity_locked: true,
      rubric_grade: { rubric_id: 'edusrc', severity: 'medium', matched: [{ code: 'M4' }] },
    }],
  })
  const skipped = await svc2.gradeFinding({ target: 'demo', findingId: 'F-GRADED', skipIfGraded: true })
  assert.equal(skipped.skipped, true)
  assert.equal(gradeCalls, 0, 'existing grade must be preserved when skipIfGraded=true')

  // 3) Startup/reconcile sweep finds ungraded findings and queues them.
  const graded = []
  const svc3 = new ArmamentService({
    dataDir: dir,
    autoStartDashboard: false,
    verifyPythonVersion: false,
    llmGrader: { async grade() { return {} } },
  })
  svc3.targets = async () => ({ targets: [{ name: 'demo', path: '/tmp/demo' }] })
  svc3._requestJson = async (path) => {
    if (!String(path).startsWith('/api/snapshot')) throw new Error(`unexpected ${path}`)
    return {
      findings: [
        { id: 'F-NEW', state: 'open_proof_gap', rubric_grade: null, updated_at: '2026-12-31T22:26:55' },
        { id: 'F-OLD', state: 'confirmed', rubric_grade: { rubric_id: 'edusrc' }, updated_at: '2026-12-31T22:20:00' },
      ],
    }
  }
  svc3.gradeFinding = async ({ findingId, target }) => {
    graded.push({ findingId, target })
    return { target, finding_id: findingId, rubric: { id: 'edusrc' }, severity_applied: 'medium', severity_locked: true }
  }
  svc3._audit = async () => {}
  const rec = await svc3._reconcileUngradedFindings()
  assert.equal(rec.queued, 1)
  await svc3._drainAutoGrades()
  assert.deepEqual(graded, [{ findingId: 'F-NEW', target: 'demo' }])
  svc.stop?.()
  console.log('OK auto_grade_resilience')
} finally {
  await rm(dir, { recursive: true, force: true })
}
