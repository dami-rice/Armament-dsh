import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import module from 'node:module'

import { LeadStore, leadKey, makeLeadId, LEAD_STATES } from '../../lead_store.js'
import { buildWorkerTaskPrompt } from '../../worker_prompt.js'
import { buildAutoDispatchPrompt } from '../../autodispatch.js'
import { ArmamentService } from '../../service.js'

module.registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === '@deepseek-ai/dsh-tools') {
      return { url: new URL('./helpers/dsh-tools-stub.mjs', import.meta.url).href, shortCircuit: true }
    }
    return nextResolve(specifier, context)
  },
})
const { apply } = await import('../../tools.js')

function makeCtx(svc) {
  const tools = new Map()
  const ctx = {
    get(name) { return name === 'armament' ? svc : undefined },
    armament: svc,
    tools: { register(def) { tools.set(def.name, def); return () => {} } },
    effect(fn) { fn() },
    on() {},
  }
  return { ctx, tools }
}

test('leadKey normalizes method/path/routing parameters and ignores hidden query fields', () => {
  const a = leadKey('get', 'https://T.HZC.EDU.CN/Logon.do?method=newSend&account=admin')
  const b = leadKey('GET', 'https://t.hzc.edu.cn/Logon.do?account=test&method=newSend&pwdAnswer1=x&sfzjh=y')
  assert.equal(a, b)
  assert.equal(a, 'GET t.hzc.edu.cn/Logon.do?method=newsend')
  assert.notEqual(a, leadKey('GET', 'https://t.hzc.edu.cn/Logon.do?method=newResetPasswd&type=yz'))
  assert.match(makeLeadId('GET', 'https://t.hzc.edu.cn/a'), /^L-[0-9a-f]{10}$/)
  assert.notEqual(a, leadKey('POST', 'https://t.hzc.edu.cn/Logon.do?method=newSend&account=admin'))
})

test('LeadStore add merges by endpoint key, keeps attempts and summarizes states', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'armament-lead-test-'))
  try {
    const store = new LeadStore(join(dir, 'leads.json'))
    const first = await store.add({
      url: 'https://t.hzc.edu.cn/Logon.do?method=newSend&account=admin',
      method: 'GET', params: 'method,account',
      source: 'page_js', source_ref: 'https://t.hzc.edu.cn/findmm_new.htmlx',
      preconditions: 'pwdAnswer1,pwdAnswer2,sfzjh',
      baseline: { status: 200, length: 0, hash: 'abc' },
      attempt: { at: '2026-12-28T10:00:00+08:00', status: '200', length: '0', result: 'empty_body' },
      notes: '缺隐藏参数时返回 0 字节，不能判 ruled_out',
    })
    assert.equal(first.created, true)
    assert.equal(first.merged, false)
    assert.equal(first.lead.state, 'new')

    const second = await store.add({
      url: 'https://t.hzc.edu.cn/Logon.do?account=x&method=newSend',
      method: 'GET', branch_switches: 'id=account2 回显密保问题',
      baseline: { status: 200, length: 67, hash: 'def' },
      attempt: { at: '2026-12-28T10:01:00+08:00', status: '200', length: '67' },
    })
    assert.equal(second.created, false)
    assert.equal(second.merged, true)
    assert.equal(second.lead.id, first.lead.id)
    assert.deepEqual(second.lead.preconditions, ['pwdAnswer1', 'pwdAnswer2', 'sfzjh'])
    assert.deepEqual(second.lead.branch_switches, ['id=account2 回显密保问题'])
    assert.equal(second.lead.attempts.length, 2)
    assert.equal(second.lead.baseline.length, 67)
    assert.equal(second.lead.params.length, 2)

    const upd = await store.update(first.lead.id, {
      state: 'needs_precondition',
      notes: '补齐隐藏参数后重测',
      sibling_routes: ['旧版 /jsxsd 找回密码页', '/jsxsd/view/findpwd/enteraccount_new.htmlx'],
    })
    assert.equal(upd.lead.state, 'needs_precondition')
    assert.equal(upd.lead.notes, '补齐隐藏参数后重测')
    assert.equal(upd.lead.sibling_routes.length, 2)

    const summary = await store.summary({ top: 5 })
    assert.equal(summary.total, 1)
    assert.equal(summary.counts.needs_precondition, 1)
    assert.equal(summary.open_total, 1)
    assert.equal(summary.top[0].id, first.lead.id)
    assert.equal(summary.top[0].baseline.length, 67)

    const listed = await store.list({ state: 'needs_precondition' })
    assert.equal(listed.length, 1)
    assert.equal((await store.list({ state: 'ruled_out' })).length, 0)

    // 落盘文件可读且包含 schema 版本
    const disk = JSON.parse(await readFile(join(dir, 'leads.json'), 'utf8'))
    assert.equal(disk.version, 1)
    assert.ok(disk.leads[first.lead.id])
    assert.ok(LEAD_STATES.includes('needs_precondition'))
    assert.equal(LEAD_STATES.includes('open_proof_gap'), false, 'open_proof_gap 是 verdict 而非 Lead 状态')
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('worker tools expose armament_probe and armament_lead; router exposes armament_lead but not probe', () => {
  const svc = { noteTools() {} }
  const worker = makeCtx(svc)
  apply(worker.ctx, { role: 'worker' })
  assert.ok(worker.tools.has('armament_probe'))
  assert.ok(worker.tools.has('armament_lead'))
  assert.ok(worker.tools.has('armament_exec'))
  assert.ok(worker.tools.get('armament_probe').parameters.url?.required)
  assert.ok(worker.tools.get('armament_lead').parameters.action?.required)

  const router = makeCtx(svc)
  apply(router.ctx, { role: 'router' })
  assert.ok(router.tools.has('armament_lead'))
  assert.equal(router.tools.has('armament_probe'), false)
  const runTool = router.tools.get('armament_worker_run')
  assert.ok(runTool.parameters.mode, 'armament_worker_run 必须暴露 mode 参数')
  const intentTool = router.tools.get('armament_intent_create')
  assert.ok(intentTool.parameters.lead_id)
  assert.ok(intentTool.parameters.preconditions)
  assert.ok(intentTool.parameters.branch_switches)
  assert.ok(intentTool.parameters.sibling_routes)
  assert.ok(intentTool.parameters.baseline)
})

test('worker prompt switches between scout discipline and verify discipline', () => {
  const base = {
    taskPrompt: '探索找回密码业务域',
    intentId: 'intent-9',
    assignmentId: 'assign-9',
    targetName: 'hzc',
  }
  const scout = buildWorkerTaskPrompt({ ...base, mode: 'scout' })
  assert.match(scout, /Worker 模式：Scout/)
  assert.match(scout, /Scout 模式纪律/)
  assert.match(scout, /armament_probe/)
  assert.match(scout, /armament_lead/)
  assert.match(scout, /0 字节/)
  assert.match(scout, /needs_precondition/)

  const verify = buildWorkerTaskPrompt({ ...base, mode: 'verify' })
  assert.doesNotMatch(verify, /Scout 模式纪律/)
  assert.match(verify, /验证模式纪律/)
  assert.match(verify, /armament_probe/)
})

test('auto dispatch prompt includes lead situation, scout mode and anti-water gate', () => {
  const prompt = buildAutoDispatchPrompt()
  assert.match(prompt, /situation\.leads|Lead/)
  assert.match(prompt, /mode="scout"/)
  assert.match(prompt, /root_cause/)
  assert.match(prompt, /0 字节/)
  assert.match(prompt, /needs_precondition/)
})

test('createIntent fills default directions/acceptance instead of failing taskbook gate', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'armament-intent-defaults-'))
  let svc
  try {
    svc = new ArmamentService({
      dataDir: join(dir, 'data'), workspace: join(dir, 'workspace'),
      autoStartDashboard: false, verifyPythonVersion: false,
    })
    let captured = []
    svc._resolveTooling = async () => ({ bodyPath: 'body.py', python: 'python' })
    svc._prepareAuxRoles = async () => {}
    svc._rotateAndHello = async () => ({ token: 'tok' })
    svc.resolveTarget = async () => ({ name: 'alpha', path: dir })
    svc.targets = async () => ({ workspace: dir })
    svc._audit = async () => {}
    svc._runTool = async (_exe, args) => {
      captured = args
      return { stdout: JSON.stringify({ ok: true, node: { id: 'intent-default-1', state: 'open' } }), stderr: '' }
    }
    const out = await svc.createIntent({
      sessionId: 's1', summary: '测试意图', details: '这是一个足够长的详细说明，包含目标 URL 与操作步骤，用来验证默认任务书字段补齐。',
    })
    assert.equal(out.id, 'intent-default-1')
    assert.ok(captured.includes('--directions'), '缺省时必须自动补 directions')
    assert.ok(captured.includes('--acceptance'), '缺省时必须自动补 acceptance')
    assert.ok(captured.includes('--why'), '缺省时必须自动补 why')
    const di = captured.indexOf('--directions')
    const ai = captured.indexOf('--acceptance')
    assert.ok(captured[di + 1] && captured[di + 1].length >= 1)
    assert.ok(captured[ai + 1] && captured[ai + 1].length >= 8)
    const router = makeCtx({ noteTools() {} })
    apply(router.ctx, { role: 'router' })
    const intentTool = router.tools.get('armament_intent_create')
    assert.equal(intentTool.parameters.directions?.required, true)
    assert.equal(intentTool.parameters.acceptance?.required, true)
  } finally {
    try { if (svc?.dispose) await svc.dispose() } catch {}
    await rm(dir, { recursive: true, force: true })
  }
})

test('deleteTargets continues after busy target and reports per-item results', async () => {
  const svc = new ArmamentService({ dataDir: 'D:/Temp/none', workspace: 'D:/Temp/none', autoStartDashboard: false, verifyPythonVersion: false })
  try {
    svc.allowControl = true
    const calls = []
    svc._audit = async (entry) => { calls.push(entry) }
    svc.deleteTarget = async (name) => {
      if (name === 'busy-one') {
        const err = new Error('项目「busy-one」仍有 1 个 DSH Worker 在执行，请等待完成或停止后再删除。')
        err.code = 'TARGET_BUSY'
        throw err
      }
      return { ok: true, target: name, name: name, trashed_at: '2026-12-29T16:00:00', affected_sessions: 0 }
    }
    const out = await svc.deleteTargets(['ok-one', 'busy-one', 'ok-two', 'ok-one'])
    assert.equal(out.total, 3, '重复项目名应去重')
    assert.equal(out.deleted, 2)
    assert.equal(out.failed, 1)
    assert.equal(out.results.length, 3)
    assert.equal(out.results[1].ok, false)
    assert.equal(out.results[1].code, 'TARGET_BUSY')
    assert.ok(/仍有 1 个 DSH Worker/.test(out.results[1].error))
    assert.equal(out.results[2].ok, true)
    const audit = calls.find(c => c.kind === 'project_batch_delete')
    assert.equal(audit.total, 3)
    assert.equal(audit.deleted, 2)
    assert.equal(audit.failed, 1)
    await assert.rejects(svc.deleteTargets([]), (err) => err.code === 'INVALID_PARAMS')
  } finally {
    try { await svc.dispose?.() } catch {}
  }
})

test('_runTool includes stdout structured error before stderr noise', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'armament-runtool-err-'))
  let svc
  try {
    svc = new ArmamentService({
      dataDir: join(dir, 'data'), workspace: join(dir, 'workspace'),
      autoStartDashboard: false, verifyPythonVersion: false,
    })
    await assert.rejects(
      svc._runTool(process.execPath, ['-e', 'console.log(JSON.stringify({ok:false,error:"INTENT_TASKBOOK_INCOMPLETE: 缺少 directions"})); console.error("[apf] warning noise"); process.exit(2)'], 10000, { code: 'INTENT_CREATE_FAILED', label: '创建意图失败' }),
      (err) => /INTENT_TASKBOOK_INCOMPLETE/.test(err.message) && /apf/.test(err.message),
    )
  } finally {
    try { if (svc?.dispose) await svc.dispose() } catch {}
    await rm(dir, { recursive: true, force: true })
  }
})