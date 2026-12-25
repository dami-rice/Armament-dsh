import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { apply } from '../../index.js'
import { ArmamentService } from '../../service.js'
import { freePort, createSandbox, findPython, REPO_ROOT } from './_sandbox.mjs'
import { DashboardHost } from '../../dashboard_host.js'

test('index.js apply passes 15s default dashboard request timeout to ArmamentService', async () => {
  const root = mkdtempSync(join(tmpdir(), 'apf-plugin-timeout-'))
  const provided = {}
  const disposers = []
  const ctx = {
    logger: { info() {}, warn() {}, error() {} },
    webServer: { register() { return () => {} } },
    effect(fn) {
      const d = fn()
      if (typeof d === 'function') disposers.push(d)
    },
    provide(name, value) { provided[name] = value },
    get() { return undefined },
  }
  try {
    apply(ctx, {
      dataDir: join(root, 'data'),
      workspace: join(root, 'ws'),
      autoStartDashboard: false,
      verifyPythonVersion: false,
      autoDispatchFile: join(root, 'auto-dispatch.json'),
      autoDispatchPollMs: 600000,
    })
    assert.ok(provided.armament instanceof ArmamentService)
    assert.equal(provided.armament.timeoutMs, 15000, '插件默认请求超时应为 15s，不再被 index.js 覆盖成 5s')
    assert.equal(provided.armament.timeoutMs, ArmamentService.DEFAULT_TIMEOUT_MS ?? 15000)
  } finally {
    for (const d of disposers.reverse()) {
      try { await d() } catch {}
    }
    try { await provided.armament?.dispose?.() } catch {}
    rmSync(root, { recursive: true, force: true })
  }
})

test('Router mission_update mints one-time actionRef bound to the same scope_relax payload', async () => {
  const root = mkdtempSync(join(tmpdir(), 'apf-router-scope-'))
  const svc = new ArmamentService({
    dataDir: join(root, 'data'),
    workspace: join(root, 'ws'),
    autoStartDashboard: false,
    verifyPythonVersion: false,
  })
  try {
    svc.resolveTarget = async () => ({ name: 'alpha', path: '/tmp/alpha' })
    const calls = []
    svc._requestJson = async (path, opts = {}) => {
      calls.push({ path, opts })
      if (path === '/api/internal/actionref') {
        return { ok: true, actionRef: 'b'.repeat(40), action_ref: 'b'.repeat(40), exp_in: 120 }
      }
      if (path === '/api/mission/update') {
        return { ok: true, scope_updated: true, message: '任务合同已保存（Scope Grant 已记账）' }
      }
      throw new Error(`unexpected dashboard path: ${path}`)
    }
    const prepared = await svc.prepareAction({
      target: 'alpha',
      action: 'mission_update',
      params: {
        mission: {
          goals: [{ text: '验证登录面' }],
          hosts: ['127.0.0.1:80'],
          allow_methods: ['GET', 'HEAD', 'OPTIONS', 'POST'],
          notes: '测试放宽',
        },
      },
      actor: 'test',
      reason: 'unit test',
    })
    assert.ok(Array.isArray(prepared.params.mission.hosts))
    assert.ok(prepared.params.mission.allow_methods.includes('POST'))

    const out = await svc.executeActionRef(prepared.ref)
    assert.equal(out.ok, true)
    assert.equal(calls.length, 2, '应先铸 actionRef，再调用 /api/mission/update')
    const expectedPayload = {
      kind: 'scope_relax',
      hosts: prepared.params.mission.hosts.slice(),
      allowed_methods: prepared.params.mission.allow_methods.slice(),
    }
    assert.equal(calls[0].path, '/api/internal/actionref')
    assert.equal(calls[0].opts.bridge, true)
    assert.deepEqual(calls[0].opts.body.payload, expectedPayload)
    assert.equal(calls[1].path, '/api/mission/update')
    assert.equal(calls[1].opts.bridge, undefined)
    assert.equal(calls[1].opts.body.actionRef, 'b'.repeat(40))
    assert.deepEqual(calls[1].opts.body.payload, expectedPayload)
    assert.equal(calls[1].opts.body.confirm, true)
    assert.deepEqual(calls[1].opts.body.mission, prepared.params.mission)

    await assert.rejects(() => svc.executeActionRef(prepared.ref), /一次性凭据不能重复执行/)
  } finally {
    try { await svc.dispose() } catch {}
    rmSync(root, { recursive: true, force: true })
  }
})

test('DashboardHost reclaims stale managed instance on configured port instead of drifting (simulating plugin reload)', async (t) => {
  const sb = createSandbox(t, { prefix: 'apf-dh-reclaim-' })
  const port = await freePort()
  const ws = join(sb.workspace, 'ws-reclaim')
  mkdirSync(ws, { recursive: true })
  const makeHost = () => new DashboardHost({
    baseUrl: `http://127.0.0.1:${port}`,
    port,
    autoStart: true,
    frameworkDir: REPO_ROOT,
    dataDir: sb.dataDir,
    workspace: ws,
    pythonPath: findPython(),
    env: sb.env(),
    startTimeoutMs: 25000,
  })
  const hostA = makeHost()
  const hostB = makeHost()
  t.after(async () => {
    try { await hostB.dispose() } catch {}
    try { await hostA.dispose() } catch {}
  })

  const urlA = await hostA.ensureStarted()
  assert.equal(Number(new URL(urlA).port), port, '首次应使用配置端口')
  const oldLauncherPid = Number(hostA._child?.pid || 0)
  const oldServerPid = Number(hostA._pid || 0)
  const oldToken = hostA.uiToken
  const recordFile = join(sb.dataDir, 'control', 'dashboard-instance.json')
  assert.ok(existsSync(recordFile), '启动成功后应写入受管实例登记')
  const record = JSON.parse(readFileSync(recordFile, 'utf8'))
  assert.equal(record.port, port)
  assert.ok(record.instance_tag && record.launcher_pid > 0 && record.server_pid > 0)

  // 故意不 dispose hostA，模拟旧插件实例/父进程遗留的受管 dashboard
  const urlB = await hostB.ensureStarted()
  assert.equal(urlB, urlA, '新受管实例应回收旧实例并沿用配置端口，不应漂移到随机端口')
  assert.equal(Number(new URL(urlB).port), port)
  assert.notEqual(hostB.uiToken, oldToken, '新实例必须使用新生成的凭据')

  // 旧实例进程树应已退出
  for (const pid of new Set([oldLauncherPid, oldServerPid].filter(n => n > 0))) {
    let alive = true
    try { process.kill(pid, 0) } catch { alive = false }
    assert.equal(alive, false, `旧受管 dashboard 进程 ${pid} 应已被回收`)
  }
  // 新实例可正常鉴权访问
  const res = await fetch(`${urlB}/api/targets`, { headers: hostB.getAuthHeaders() })
  assert.equal(res.status, 200)
  const body = await res.json()
  assert.equal(body.ok, true)

  // dispose 同步清理登记文件
  await hostB.dispose()
  assert.equal(existsSync(recordFile), false, 'dispose 后应移除受管实例登记')
})

test('DashboardHost keeps stable managed port across reload even when configured default port is occupied by external service', async (t) => {
  const sb = createSandbox(t, { prefix: 'apf-dh-stable-' })
  const externalPort = await freePort()
  const fake = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json')
    res.end(JSON.stringify({ ok: true, service: 'legacy-external', version: '0.3.0', pid: process.pid }))
  })
  await new Promise(resolvePromise => fake.listen(externalPort, '127.0.0.1', resolvePromise))
  t.after(() => new Promise(resolvePromise => fake.close(() => resolvePromise())))

  const ws = join(sb.workspace, 'ws-stable')
  mkdirSync(ws, { recursive: true })
  const makeHost = () => new DashboardHost({
    baseUrl: `http://127.0.0.1:${externalPort}`,
    port: 0,
    autoStart: true,
    frameworkDir: REPO_ROOT,
    dataDir: sb.dataDir,
    workspace: ws,
    pythonPath: findPython(),
    env: sb.env(),
    startTimeoutMs: 25000,
  })
  const hostA = makeHost()
  const hostB = makeHost()
  t.after(async () => {
    try { await hostB.dispose() } catch {}
    try { await hostA.dispose() } catch {}
  })

  const urlA = await hostA.ensureStarted()
  const portA = Number(new URL(urlA).port)
  assert.notEqual(portA, externalPort, '外部服务占用配置端口时，首启应另选临时端口')
  const oldPid = Number(hostA._pid || hostA._child?.pid || 0)
  // 外部假服务仍存活
  const extCheck = await fetch(`http://127.0.0.1:${externalPort}/api/health`)
  assert.equal(extCheck.status, 200)

  // 模拟插件重载：配置端口仍被外部服务占用，新实例应回收上次登记的管理实例并沿用其端口，而不是再次漂移
  const urlB = await hostB.ensureStarted()
  assert.equal(urlB, urlA, '应沿用上次受管端口，避免每次重载漂移')
  assert.equal(Number(new URL(urlB).port), portA)
  let alive = true
  try { process.kill(oldPid, 0) } catch { alive = false }
  assert.equal(alive, false, '旧受管仪表盘进程应被回收')
  const extAfter = await fetch(`http://127.0.0.1:${externalPort}/api/health`)
  assert.equal(extAfter.status, 200, '外部服务绝不能被误杀')
  const res = await fetch(`${urlB}/api/targets`, { headers: hostB.getAuthHeaders() })
  assert.equal(res.status, 200)
})