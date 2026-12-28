import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { ArmamentService, buildControlRequest } from '../../service.js'

test('dshAssign returns resolved target_path for downstream placeholder runs', async () => {
  const svc = Object.create(ArmamentService.prototype)
  svc.resolveTarget = async () => ({ name: 'alpha', path: '/tmp/alpha-project' })
  svc._dshWrite = async (_path, endpoint, body) => {
    assert.equal(endpoint, '/api/dsh/assign')
    assert.equal(body.target, '/tmp/alpha-project')
    return { ok: true, assignment_id: 'asg-1234', intent_id: 'i-1', assignment_state: 'dispatching' }
  }
  const out = await svc.dshAssign({ target: 'alpha', intentId: 'i-1' })
  assert.equal(out.target_path, '/tmp/alpha-project', 'dshAssign 必须回传 target_path，供 worker_run 占位 run 使用')
  assert.equal(out.assignment_id, 'asg-1234')
})

test('dshExec self-heals empty run.targetPath from run.target before TARGET_NOT_FOUND', async () => {
  const root = mkdtempSync(join(tmpdir(), 'apf-target-heal-'))
  const targetDir = join(root, 'alpha')
  mkdirSync(targetDir, { recursive: true })
  try {
    const svc = Object.create(ArmamentService.prototype)
    const run = {
      status: 'running', targetPath: '', target: 'alpha', assignmentState: 'dispatching',
      intentId: 'i-1', sessionId: 's-none', assignmentClosed: false,
    }
    svc._findDshWorkerRun = () => run
    svc.resolveTarget = async (name) => {
      assert.equal(name, 'alpha')
      return { name: 'alpha', path: targetDir }
    }
    svc._saveDshWorkers = async () => {}
    svc.proxyPool = { resolve: async () => ({ mode: 'direct', proxy_url: '', label: '直连', warning: '' }) }
    svc._portableRuntime = async () => ({ ok: false, missing: ['unit-test-stop-before-runtime'] })
    await assert.rejects(
      () => svc.dshExec({ agent: 'dsh:worker-alpha', script: 'echo selfcheck' }),
      (err) => err?.code === 'PORTABLE_RUNTIME_INCOMPLETE',
    )
    assert.equal(run.targetPath, targetDir, '执行前应从 run.target 重新解析并回填 targetPath')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('dshExec TARGET_NOT_FOUND includes target name and recorded path', async () => {
  const svc = Object.create(ArmamentService.prototype)
  const run = {
    status: 'running', targetPath: 'C:\\missing\\alpha', target: 'alpha', assignmentState: 'dispatching',
    sessionId: 's-none', assignmentClosed: false,
  }
  svc._findDshWorkerRun = () => run
  svc.resolveTarget = async () => { throw new Error('target list unavailable') }
  await assert.rejects(
    () => svc.dshExec({ agent: 'dsh:worker-alpha', script: 'echo hi' }),
    (err) => {
      assert.equal(err?.code, 'TARGET_NOT_FOUND')
      assert.match(String(err?.message || ''), /target=alpha/)
      assert.match(String(err?.message || ''), /missing/)
      assert.match(String(err?.message || ''), /重新解析失败/)
      return true
    },
  )
})

test('Router mission_update hosts preserves explicit scheme for http switch', () => {
  const req = buildControlRequest('/tmp/alpha', 'mission_update', {
    mission: { hosts: ['http://pe.hbuas.edu.cn', 'example.com:443'], allow_methods: ['GET', 'HEAD', 'OPTIONS', 'POST'] },
  })
  assert.deepEqual(req.body.mission.hosts, ['http://pe.hbuas.edu.cn:80', 'example.com:443'])
})