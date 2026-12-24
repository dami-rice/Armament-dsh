import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { ArmamentService, BridgeError } from '../../service.js'

const WORKER_CHILD = 'worker-aa-12345678'
const WORKER_AGENT = `dsh:${WORKER_CHILD}`

function makeService(extra = {}) {
  const root = mkdtempSync(join(tmpdir(), 'armament-scope-test-'))
  const alphaPath = join(root, 'projects', 'alpha')
  const betaPath = join(root, 'projects', 'beta')
  const svc = new ArmamentService({
    dataDir: join(root, 'data'),
    workspace: join(root, 'workspace'),
    autoStartDashboard: false,
    verifyPythonVersion: false,
    ...extra,
  })
  const targets = [
    { name: 'alpha', base_name: 'alpha', path: alphaPath, current: true },
    { name: 'beta', base_name: 'beta', path: betaPath, current: false },
  ]
  svc.targets = async () => ({ targets })
  return { svc, root, alphaPath, betaPath }
}

async function cleanup(svc, root) {
  try { await svc._dshWorkersSave } catch {}
  await svc.dispose()
  rmSync(root, { recursive: true, force: true })
}

test('managed Worker omits target and resolves to its dispatch target without session binding', async () => {
  const { svc, root, alphaPath } = makeService()
  try {
    svc.registerDshWorker({
      childId: WORKER_CHILD,
      target: 'alpha',
      targetPath: alphaPath,
      agent: WORKER_AGENT,
      intentId: 'intent-1',
    })
    const resolved = await svc.resolveCallerTarget('', { sessionId: 'router-session', agent: WORKER_AGENT })
    assert.equal(resolved.name, 'alpha')
    assert.equal(resolved.path, alphaPath)
  } finally {
    await cleanup(svc, root)
  }
})

test('managed Worker explicit target must match dispatch target', async () => {
  const { svc, root, alphaPath } = makeService()
  try {
    svc.registerDshWorker({ childId: WORKER_CHILD, target: 'alpha', targetPath: alphaPath, agent: WORKER_AGENT, intentId: 'intent-1' })
    const same = await svc.resolveCallerTarget('alpha', { sessionId: 'router-session', agent: WORKER_AGENT })
    assert.equal(same.name, 'alpha')

    await assert.rejects(
      () => svc.resolveCallerTarget('beta', { sessionId: 'router-session', agent: WORKER_AGENT }),
      (err) => err instanceof BridgeError && err.code === 'TARGET_SCOPE_MISMATCH' && err.status === 403,
    )
  } finally {
    await cleanup(svc, root)
  }
})

test('router/server callers keep session-binding resolution', async () => {
  const { svc, root, betaPath } = makeService()
  try {
    svc._sessionBindings.set('router-a', 'alpha')
    svc._bindingsLoaded = true
    const bound = await svc.resolveCallerTarget('', { sessionId: 'router-a', agent: 'dsh:router' })
    assert.equal(bound.name, 'alpha')

    const explicit = await svc.resolveCallerTarget('beta', { sessionId: 'router-a', agent: 'dsh:router' })
    assert.equal(explicit.path, betaPath)

    await assert.rejects(
      () => svc.resolveCallerTarget('', { sessionId: 'unbound-router', agent: 'dsh:router' }),
      (err) => err instanceof BridgeError && err.code === 'NO_SESSION_PROJECT' && err.status === 409,
    )
  } finally {
    await cleanup(svc, root)
  }
})

test('intentBrief passes agent through so Worker can omit target', async () => {
  const { svc, root, alphaPath } = makeService()
  try {
    svc.registerDshWorker({ childId: WORKER_CHILD, target: 'alpha', targetPath: alphaPath, agent: WORKER_AGENT, intentId: 'intent-1' })
    const requested = []
    svc._requestJson = async (url) => {
      requested.push(url)
      return { intents: [{ id: 'intent-1', summary: '测试意图', status: 'running' }] }
    }
    const brief = await svc.intentBrief('intent-1', '', 'router-session', WORKER_AGENT)
    assert.equal(brief.target, 'alpha')
    assert.equal(brief.id, 'intent-1')
    assert.ok(requested[0].includes(encodeURIComponent(alphaPath)))
  } finally {
    await cleanup(svc, root)
  }
})

test('dshFinish uses dispatch target when omitted and rejects cross-target writes', async () => {
  const { svc, root, alphaPath } = makeService()
  try {
    svc.registerDshWorker({ childId: WORKER_CHILD, target: 'alpha', targetPath: alphaPath, agent: WORKER_AGENT, intentId: 'intent-1' })
    const writes = []
    svc._dshWrite = async (targetPath, endpoint, body, audit) => {
      writes.push({ targetPath, endpoint, body, audit })
      return { ok: true, intent_id: 'intent-1', state: 'done' }
    }

    await assert.rejects(
      () => svc.dshFinish({ target: 'beta', intentId: 'intent-1', agent: WORKER_AGENT, state: 'done', verdict: 'ruled_out' }),
      (err) => err instanceof BridgeError && err.code === 'TARGET_SCOPE_MISMATCH' && err.status === 403,
    )
    assert.equal(writes.length, 0)

    const out = await svc.dshFinish({ intentId: 'intent-1', agent: WORKER_AGENT, state: 'done', verdict: 'ruled_out', summary: 'ok' })
    assert.equal(out.target, 'alpha')
    assert.equal(writes.length, 1)
    assert.equal(writes[0].targetPath, alphaPath)
    assert.equal(writes[0].endpoint, '/api/dsh/finish')
  } finally {
    await cleanup(svc, root)
  }
})