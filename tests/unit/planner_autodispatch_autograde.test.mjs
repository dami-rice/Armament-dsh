import { mkdtemp, rm, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import { ArmamentService } from '../../service.js'
import {
  AutoDispatchManager,
  buildAutoDispatchPrompt,
  AUTO_DISPATCH_MAX_WORKERS,
} from '../../autodispatch.js'

const dir = await mkdtemp(join(tmpdir(), 'arm-autoplan-'))
try {
  // 1) Auto AI grading: every finding record queues exactly one background grade.
  const graded = []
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
    ok: true, kind: 'finding', finding_id: 'F-AUTO-1', merged: false, evidence_ref: 'evidence/body/x.txt',
  })
  svc.gradeFinding = async ({ findingId, target }) => {
    graded.push({ findingId, target })
    if (findingId === 'F-FAIL') throw new Error('llm exploded')
    return { target, finding_id: findingId, rubric: { id: 'edusrc' }, severity_applied: 'medium', severity_locked: true }
  }
  const payload = { title: 't1', summary: 's1', category: 'sqli', severity: 'low' }
  const out1 = await svc.dshRecord({ target: 'demo', routerWrite: true, agent: 'dsh:test-router', kind: 'finding', payload })
  assert.equal(out1.auto_grade, 'queued')
  assert.equal(out1.finding_id, 'F-AUTO-1')
  // Same finding queued while already pending is deduped.
  const out2 = await svc.dshRecord({ target: 'demo', routerWrite: true, agent: 'dsh:test-router', kind: 'finding', payload })
  assert.equal(out2.auto_grade, 'queued')
  assert.equal(svc._autoGradeQueue.length, 1)
  await svc._drainAutoGrades()
  assert.equal(graded.length, 1)
  assert.deepEqual(graded[0], { findingId: 'F-AUTO-1', target: 'demo' })
  assert.equal(audits.filter(a => a.kind === 'finding_auto_grade' && a.ok).length, 1)
  // Non-finding must not trigger auto grading.
  svc._dshWrite = async () => ({ ok: true, kind: 'evidence', evidence_id: 'E1' })
  const ev = await svc.dshRecord({ target: 'demo', routerWrite: true, agent: 'dsh:test-router', kind: 'evidence', payload })
  assert.equal(ev.auto_grade, '')
  assert.equal(svc._autoGradeQueue.length, 0)
  // Failure is audited and never bubbles out of the background drain.
  svc._dshWrite = async () => ({ ok: true, kind: 'finding', finding_id: 'F-FAIL' })
  await svc.dshRecord({ target: 'demo', routerWrite: true, agent: 'dsh:test-router', kind: 'finding', payload })
  await svc._drainAutoGrades()
  assert.equal(audits.filter(a => a.kind === 'finding_auto_grade' && !a.ok).length, 1)
  svc.stop?.()

  // 2) Planner wake prompt carries analysis / anti-water-hole rules.
  const prompt = buildAutoDispatchPrompt()
  assert.match(prompt, /Planner/)
  assert.match(prompt, /planner_review/)
  assert.match(prompt, /禁止因为“当前 0 条待领取意图”就直接结束/)
  assert.match(prompt, /找回密码/)
  assert.match(prompt, /低价值/)
  assert.match(prompt, /pengstrike/)

  // 3) Empty queue + free slots still triggers a planner_review observation.
  const submitted = []
  const schedule = {
    async create() { return { id: 'sch-1' } },
    async view() { return { id: 'sch-1', status: 'active' } },
    async submit(id, payload) { submitted.push({ id, observation: JSON.parse(payload.text) }) },
  }
  const fakeService = {
    async snapshot() { return { target_name: 'demo', intents: [], findings: [], status: 'ACTIVE' } },
    listDshWorkers() { return [] },
    async listSessionBindings() { return [] },
  }
  const mgr = new AutoDispatchManager({
    service: fakeService,
    getSchedule: () => schedule,
    file: join(dir, 'auto-dispatch.json'),
    pollMs: 2000,
  })
  mgr._loaded = true
  const now = new Date().toISOString()
  const rec = {
    session_id: 's1', target: 'demo', schedule_id: 'sch-1', enabled: true, disabled_by_user: false,
    interval_seconds: 60, max_workers: 2, created_at: now, updated_at: now,
    last_wake_at: '', last_wake_hash: '', same_state_count: 0, last_error: '',
  }
  mgr._sessions.set('s1', rec)
  await mgr._evaluate(rec)
  assert.equal(submitted.length, 1)
  assert.equal(submitted[0].observation.event, 'planner_review')
  assert.equal(submitted[0].observation.slots, 2)
  assert.equal(submitted[0].observation.pending_count, 0)
  // Same state wakes back off instead of spamming the Router.
  await mgr._evaluate(rec)
  assert.equal(submitted.length, 1)

  // 4) setMaxWorkers persists and clamps to 1..16.
  await mgr.setMaxWorkers('s1', 99)
  assert.equal(rec.max_workers, AUTO_DISPATCH_MAX_WORKERS)
  assert.equal(AUTO_DISPATCH_MAX_WORKERS, 16)
  const saved = JSON.parse(await readFile(join(dir, 'auto-dispatch.json'), 'utf8'))
  assert.equal(saved.sessions.s1.max_workers, 16)
  await mgr.setMaxWorkers('s1', 0)
  assert.equal(rec.max_workers, 1)
  mgr.stop()
  console.log('OK planner_autodispatch_autograde')
} finally {
  await rm(dir, { recursive: true, force: true })
}