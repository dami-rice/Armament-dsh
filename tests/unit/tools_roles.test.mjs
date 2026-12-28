import test from 'node:test'
import assert from 'node:assert/strict'
import module from 'node:module'

// tools.js imports the host package at module load; map it to a local stub so
// role gating and tool wiring can be tested without the DSH runtime.
module.registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === '@deepseek-ai/dsh-tools') {
      return { url: new URL('./helpers/dsh-tools-stub.mjs', import.meta.url).href, shortCircuit: true }
    }
    return nextResolve(specifier, context)
  },
})

const { apply } = await import('../../tools.js')
const { normalizeSnapshot } = await import('../../service.js')

function makeCtx(svc) {
  const tools = new Map()
  const hooks = []
  const ctx = {
    get(name) { return name === 'armament' ? svc : undefined },
    armament: svc,
    tools: { register(def) { tools.set(def.name, def); return () => {} } },
    effect(fn) { fn() },
    on(event, fn) { hooks.push([event, fn]) },
  }
  return { ctx, tools, hooks }
}

test('worker role registers worker tools but not router dispatch tools', () => {
  const noted = []
  const svc = { noteTools(role, names) { noted.push({ role, names }) } }
  const { ctx, tools, hooks } = makeCtx(svc)
  apply(ctx, { role: 'worker' })
  assert.ok(tools.has('armament_attach'))
  assert.ok(tools.has('armament_exec'))
  assert.ok(tools.has('armament_preflight'))
  assert.ok(tools.has('armament_status'))
  assert.ok(tools.has('armament_ask_continue'))
  assert.equal(tools.has('armament_note_usage'), false)
  assert.equal(tools.has('armament_worker_run'), false)
  assert.equal(tools.has('armament_finding_verify'), false)
  assert.equal(hooks.some(([event]) => event === 'tools/pre-execute'), false)
  assert.equal(noted[0].role, 'worker')
})

test('router role registers dispatch tools but not worker attach tools', () => {
  const svc = { noteTools() {} }
  const { ctx, tools, hooks } = makeCtx(svc)
  apply(ctx, { role: 'router' })
  assert.ok(tools.has('armament_worker_run'))
  const runTool = tools.get('armament_worker_run')
  assert.ok(runTool.parameters.skills, 'armament_worker_run must expose skills parameter')
  assert.ok(runTool.parameters.intent_id?.required)
  assert.equal(tools.has('armament_attach'), false)
  assert.equal(tools.has('armament_preflight'), false)
  assert.equal(hooks.some(([event]) => event === 'tools/pre-execute'), false)
})

test('armament_status forwards session and agent to snapshot', async () => {
  const calls = []
  const svc = {
    noteTools() {},
    async snapshot(...args) {
      calls.push(args)
      return normalizeSnapshot({}, { target_name: 'alpha', target_path: '/tmp/alpha' })
    },
  }
  const { ctx, tools } = makeCtx(svc)
  apply(ctx, { role: 'worker' })
  const exec = { agent: { id: 'worker-aa-12345678', sessionId: 'router-session' } }
  await tools.get('armament_status').execute({ fresh: true }, exec)
  assert.equal(calls.length, 1)
  assert.equal(calls[0][0], undefined)
  assert.equal(calls[0][1].fresh, true)
  assert.equal(calls[0][1].sessionId, 'router-session')
  assert.equal(calls[0][1].agent, 'dsh:worker-aa-12345678')
})

test('router finding_record / finding_verify pass empty intentId + routerWrite=true', async () => {
  const recordCalls = []
  const verifyCalls = []
  const svc = {
    noteTools() {},
    async dshRecord(args) {
      recordCalls.push(args)
      if (args.kind === 'finding') {
        return { finding_id: 'BR-router-1', merged: false, related_intent_id: args.relatedIntentId || '' }
      }
      return { evidence_ref: 'evidence/body/E-router-ev.json', evidence_id: 'E-router-ev' }
    },
    async dshVerifyFinding(args) {
      verifyCalls.push(args)
      return { finding_id: args.findingId, result: args.result, db_status: 'confirmed', verification_proof: 'independent_verifier' }
    },
  }
  const { ctx, tools } = makeCtx(svc)
  apply(ctx, { role: 'router' })
  const exec = { agent: { id: 'router-main-12345678', sessionId: 'sess-router' } }

  const recOut = await tools.get('armament_finding_record').execute({
    title: '教师登录口令旁路',
    summary: 'loginType=0 跳过验证码',
    related_intent_id: 'intent-source-1',
  }, exec)
  assert.match(recOut, /BR-router-1/)
  assert.equal(recordCalls[0].intentId, '')
  assert.equal(recordCalls[0].relatedIntentId, 'intent-source-1')
  assert.equal(recordCalls[0].routerWrite, true, 'Router finding_record 必须显式声明走无 intent 写通道')

  const verOut = await tools.get('armament_finding_verify').execute({
    finding_id: 'BR-router-1',
    result: 'confirm',
    repro_summary: '独立复测 loginType=0 返回 200 并携带 Set-Cookie',
    related_intent_id: 'intent-source-1',
  }, exec)
  assert.match(verOut, /已确认/)
  assert.equal(recordCalls[1].kind, 'evidence')
  assert.equal(recordCalls[1].intentId, '')
  assert.equal(recordCalls[1].relatedIntentId, 'intent-source-1')
  assert.equal(recordCalls[1].routerWrite, true, 'Router finding_verify 复核证据必须显式声明 routerWrite')
  assert.equal(recordCalls[1].payload.role, 'Verifier')
  assert.equal(recordCalls[1].payload.evidence_for, 'BR-router-1')
  assert.equal(verifyCalls.length, 1)
  assert.equal(verifyCalls[0].relatedIntentId, 'intent-source-1')
  assert.deepEqual(verifyCalls[0].evidence, ['evidence/body/E-router-ev.json'])
})