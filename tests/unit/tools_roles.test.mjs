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
  assert.equal(tools.has('armament_worker_run'), false)
  assert.equal(tools.has('armament_finding_verify'), false)
  assert.ok(hooks.some(([event]) => event === 'tools/pre-execute'))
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