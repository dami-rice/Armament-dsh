import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { ArmamentService } from '../../service.js'

function makeService() {
  const root = mkdtempSync(join(tmpdir(), 'armament-router-write-'))
  const svc = new ArmamentService({
    dataDir: join(root, 'data'),
    workspace: join(root, 'workspace'),
    autoStartDashboard: false,
    verifyPythonVersion: false,
  })
  const writes = []
  svc.resolveCallerTarget = async () => ({ name: 'alpha', path: '/tmp/alpha' })
  svc._dshWrite = async (targetPath, route, body, meta) => {
    writes.push({ targetPath, route, body, meta })
    return {
      ok: true,
      intent_id: body.intent_id,
      related_intent_id: body.related_intent_id,
      kind: body.kind,
      finding_id: body.kind === 'finding' ? 'BR-router-1' : '',
      evidence_ref: body.kind === 'evidence' ? 'evidence/body/E1.json' : '',
    }
  }
  return { svc, root, writes }
}

async function cleanup(svc, root) {
  try { if (typeof svc.dispose === 'function') await svc.dispose() } catch {}
  rmSync(root, { recursive: true, force: true })
}

test('worker dshRecord without intentId is rejected locally and sends nothing', async () => {
  const { svc, root, writes } = makeService()
  try {
    await assert.rejects(
      svc.dshRecord({
        target: 'alpha', intentId: '', agent: 'dsh:worker-1', kind: 'finding',
        payload: { title: 't', summary: 's' },
      }),
      (err) => err.code === 'INTENT_REQUIRED' && Number(err.status) === 400,
    )
    assert.equal(writes.length, 0, '无 intent 的 Worker 回写必须在本地拒绝，不得发请求')
  } finally {
    await cleanup(svc, root)
  }
})

test('routerWrite=true allows empty intentId and sends explicit router_write flag', async () => {
  const { svc, root, writes } = makeService()
  try {
    const out = await svc.dshRecord({
      target: 'alpha', intentId: '', relatedIntentId: 'intent-source-1',
      routerWrite: true, agent: 'dsh:router-main', kind: 'finding',
      payload: { title: 'router finding', summary: 'summary' },
    })
    assert.equal(out.finding_id, 'BR-router-1')
    assert.equal(writes.length, 1)
    assert.equal(writes[0].route, '/api/dsh/record')
    assert.equal(writes[0].body.intent_id, '')
    assert.equal(writes[0].body.related_intent_id, 'intent-source-1')
    assert.equal(writes[0].body.router_write, true, 'Router 无 intent 写必须带 router_write:true')
    assert.equal(writes[0].body.payload.status, 'open_proof_gap')
  } finally {
    await cleanup(svc, root)
  }
})

test('worker write with real intentId does not send router_write and keeps 15s default timeout', async () => {
  const { svc, root, writes } = makeService()
  try {
    assert.equal(svc.timeoutMs, 15000, '默认请求超时提升到 15s，避免慢快照/目标扫描误报 DASHBOARD_UNREACHABLE')
    await svc.dshRecord({
      target: 'alpha', intentId: 'intent-worker-1', agent: 'dsh:worker-1', kind: 'evidence',
      payload: { title: 'ev', summary: 'ok' },
    })
    assert.equal(writes.length, 1)
    assert.equal(writes[0].body.intent_id, 'intent-worker-1')
    assert.equal(Object.prototype.hasOwnProperty.call(writes[0].body, 'router_write'), false,
      'Worker 写路径绝不能带 router_write')
  } finally {
    await cleanup(svc, root)
  }
})