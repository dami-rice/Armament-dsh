import test from 'node:test'
import assert from 'node:assert/strict'
import module from 'node:module'

// tools.js imports the host package at module load; map it to a local stub so
// the router dispatch path can be exercised without the DSH runtime.
module.registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === '@deepseek-ai/dsh-tools') {
      return { url: new URL('./helpers/dsh-tools-stub.mjs', import.meta.url).href, shortCircuit: true }
    }
    return nextResolve(specifier, context)
  },
})

const { apply } = await import('../../tools.js')

test('armament_worker_run spawns after assign when server canonical target differs', async () => {
  const tools = new Map()
  const starts = []
  const bound = []
  const subagents = {
    async startActivation(params) {
      starts.push(params)
      return {
        childId: 'child-1',
        name: 'worker-alpha',
        result: Promise.resolve({ stopReason: 'done' }),
        dispose: async () => {},
      }
    },
    async interrupt() {},
  }
  const svc = {
    frameworkDir: process.cwd(),
    attachTimeoutMs: 1000,
    noteTools() {},
    async resolveTarget() {
      return { name: 'alpha', path: '/tmp/alpha', hosts: ['example.com'] }
    },
    listDshWorkers() { return [] },
    async snapshot() {
      return {
        target_name: 'alpha',
        intents: [{ id: 'intent-1', status: 'open', status_cn: '待领取' }],
      }
    },
    async dshAssign() {
      return {
        ok: true,
        assignment_id: 'asg-1',
        assignment_state: 'dispatching',
        attempt_id: 'att-1',
        target: 'alpha-canonical',
        target_path: '/tmp/alpha-canonical',
      }
    },
    reserveDshAssignment() { return { id: 'pending-1' } },
    async _saveDshWorkers() {},
    bindDshWorkerChild(pendingRunId, child) {
      bound.push({ pendingRunId, ...child })
      return { ok: true }
    },
    settleDshWorker() {},
    async dshCloseAssignment() {},
  }
  const ctx = {
    armament: svc,
    get(name) {
      if (name === 'armament') return svc
      if (name === 'subagents') return subagents
      return undefined
    },
    tools: { register(def) { tools.set(def.name, def); return () => {} } },
    effect(fn) { fn() },
    on() {},
  }
  apply(ctx, { role: 'router' })
  const runTool = tools.get('armament_worker_run')
  const result = await runTool.execute(
    { description: '派发测试', prompt: '测试任务', intent_id: 'intent-1' },
    { agent: { id: 'parent-agent', session: { id: 'session-1' } } },
  )
  assert.equal(starts.length, 1, 'assign 成功后应调用 startActivation')
  assert.match(result, /已由 Planner 原子派发并启动/)
  assert.match(result, /childId=child-1/)
  assert.equal(bound.length, 1)
  assert.equal(bound[0].childId, 'child-1')
})