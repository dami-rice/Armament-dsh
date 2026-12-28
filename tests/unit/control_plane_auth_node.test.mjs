import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { join } from 'node:path'
import test from 'node:test'
import { DashboardHost } from '../../dashboard_host.js'
import { ArmamentService } from '../../service.js'
import { createSandbox, findPython, pathToFileUrl, REPO_ROOT } from './_sandbox.mjs'

async function startFakeLegacyDashboard(port = 0) {
  const hits = []
  const server = http.createServer((req, res) => {
    hits.push(`${req.method} ${req.url}`)
    res.setHeader('Content-Type', 'application/json')
    if (req.url.startsWith('/api/health')) {
      // 模拟旧版无 auth_protocol、无鉴权服务
      res.end(JSON.stringify({ ok: true, service: 'apf-dashboard', version: '0.3.0', pid: process.pid }))
      return
    }
    res.end(JSON.stringify({ ok: true, fake: true }))
  })
  await new Promise(resolve => server.listen(port, '127.0.0.1', resolve))
  const actualPort = server.address().port
  return {
    server,
    port: actualPort,
    url: `http://127.0.0.1:${actualPort}`,
    hits,
    close: () => new Promise(resolve => server.close(() => resolve())),
  }
}

test('0-3 test 8: DashboardHost never reuses or kills non-owned fake legacy service; starts own managed auth instance', async (t) => {
  const sb = createSandbox(t, { prefix: 'apf-0-3-node-' })
  const fake = await startFakeLegacyDashboard(0)
  let host = null
  t.after(async () => {
    try { await host?.dispose() } catch {}
    // 兜底只杀本测试自己记录的 host._child PID
    try {
      const child = host?._child
      if (child && child.exitCode === null && child.pid) {
        spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' })
      }
    } catch {}
    await fake.close()
  })

  host = new DashboardHost({
    baseUrl: fake.url,
    port: fake.port,
    autoStart: true,
    frameworkDir: REPO_ROOT,
    dataDir: sb.dataDir,
    workspace: join(sb.workspace, 'ws'),
    pythonPath: findPython(),
    env: sb.env(),
    startTimeoutMs: 25000,
  })
  const url = await host.ensureStarted()
  assert.equal(host.managed, true, 'host.managed 必须为 true（由 _owned 与本进程子进程决定）')
  assert.equal(host._owned, true, 'this._owned 必须为 true')
  const newPort = Number(new URL(url).port)
  assert.notEqual(newPort, fake.port, '新 baseUrl 端口必须不同于被假服务占用的旧端口')
  assert.ok(host.baseUrl.startsWith(`http://127.0.0.1:${newPort}`))

  // 假旧服务未被杀、仍可访问
  const fakeCheck = await fetch(`${fake.url}/api/health`)
  assert.equal(fakeCheck.status, 200, '假旧服务必须仍然存活可访问')

  // tokenFilePath 与 getAuthHeaders
  assert.ok(host.tokenFilePath, 'DashboardHost 必须有 tokenFilePath 属性')
  assert.ok(existsSync(host.tokenFilePath), `tokenFilePath 文件必须存在：${host.tokenFilePath}`)
  assert.ok(String(host.tokenFilePath).startsWith(sb.dataDir),
    `tokenFilePath 应位于 dataDir 沙箱内（防写真实用户目录）：${host.tokenFilePath}`)
  const tfContent = readFileSync(host.tokenFilePath, 'utf8')
  assert.ok(tfContent.includes(host.uiToken), 'token 文件内容应含 uiToken 供人工用户粘贴')
  assert.ok(!tfContent.includes(host.bridgeKey), 'token 文件绝不能含 bridgeKey')
  assert.ok(!tfContent.includes(host.leaseKey), 'token 文件绝不能含 leaseKey')

  const uiH = host.getAuthHeaders()
  assert.equal(uiH['X-APF-Dashboard-Token'], host.uiToken)
  assert.equal(uiH['X-APF-Bridge-Key'], undefined)
  const brH = host.getAuthHeaders({ bridge: true })
  assert.equal(brH['X-APF-Dashboard-Token'], host.uiToken)
  assert.equal(brH['X-APF-Bridge-Key'], host.bridgeKey)

  // 新 baseUrl 带 uiToken 鉴权通过；无 token /api/snapshot 被拒
  const snapNoAuth = await fetch(`${host.baseUrl}/api/snapshot`)
  assert.ok(snapNoAuth.status === 401 || snapNoAuth.status === 403)
  const snapAuth = await fetch(`${host.baseUrl}/api/targets`, { headers: uiH })
  assert.equal(snapAuth.status, 200)

  // dispose 只停自己的子进程，绝不影响假旧服务
  await host.dispose()
  const fakeAfter = await fetch(`${fake.url}/api/health`)
  assert.equal(fakeAfter.status, 200, 'host.dispose 后假旧服务仍必须存活')
})

test('DashboardHost persists leaseKey in dataDir/control/lease-key across process restarts', (t) => {
  const sb = createSandbox(t, { prefix: 'apf-lease-persist-' })
  const opts = {
    baseUrl: 'http://127.0.0.1:0',
    frameworkDir: REPO_ROOT,
    dataDir: sb.dataDir,
    workspace: join(sb.workspace, 'ws3'),
    env: sb.env(),
  }
  const first = new DashboardHost(opts)
  const second = new DashboardHost(opts)
  assert.match(first.leaseKey, /^[0-9a-f]{64}$/)
  assert.equal(second.leaseKey, first.leaseKey, '同一 dataDir 重启后必须复用租约签名密钥')
  const file = join(sb.dataDir, 'control', 'lease-key')
  assert.ok(existsSync(file), 'lease-key 应写入 dataDir/control/lease-key')
  assert.equal(readFileSync(file, 'utf8').trim(), first.leaseKey)
  assert.notEqual(first.bridgeKey, second.bridgeKey, 'bridgeKey 仍为每进程随机，不落盘复用')
})

test('0-3 DashboardHost reuses own live child on repeated ensureStarted, keeps same bridgeKey', async (t) => {
  const sb = createSandbox(t, { prefix: 'apf-0-3-reuse-' })
  const host = new DashboardHost({
    baseUrl: 'http://127.0.0.1:0',
    port: 0,
    autoStart: true,
    frameworkDir: REPO_ROOT,
    dataDir: sb.dataDir,
    workspace: join(sb.workspace, 'ws2'),
    pythonPath: findPython(),
    env: sb.env(),
    startTimeoutMs: 25000,
  })
  t.after(async () => {
    try { await host.dispose() } catch {}
    try {
      const child = host._child
      if (child && child.exitCode === null && child.pid) {
        spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' })
      }
    } catch {}
  })
  await host.ensureStarted()
  const firstUrl = host.baseUrl
  const firstBridge = host.bridgeKey
  assert.ok(typeof firstBridge === 'string' && firstBridge.length >= 32, 'bridgeKey 应为本进程生成的非空随机密钥')
  assert.equal(host._owned, true, '本进程 spawn 的实例 _owned 必须为 true')
  host.invalidate()
  const secondUrl = await host.ensureStarted()
  assert.equal(secondUrl, firstUrl, '同一个 _owned 子进程 invalidate 后应复用自身实例而不是另起端口')
  assert.equal(host.bridgeKey, firstBridge)
  assert.equal(host._owned, true, '复用本进程仍存活的子进程后 _owned 必须保持 true（不能变成 false）')
})

test('0-3 service.js _requestJson and _dshWrite pass auth headers from dashboardHost (bridge:true for _dshWrite), never query token', async () => {
  const calls = []
  const svc = Object.create(ArmamentService.prototype)
  svc.baseUrl = 'http://127.0.0.1:1'
  svc.timeoutMs = 2000
  svc.auditFile = join(REPO_ROOT, 'tests', 'unit', '.nonexistent-audit-probe.jsonl')
  svc._snapshotCache = new Map()
  svc._targetsCache = {}
  svc.ensureWritable = () => {}
  svc._audit = async () => {}
  const gotHeaders = []
  const realFetch = globalThis.fetch
  globalThis.fetch = async (url, opts = {}) => {
    gotHeaders.push({ url: String(url), headers: { ...(opts.headers || {}) } })
    return new Response(JSON.stringify({ ok: true, echoed: true }), {
      status: 200, headers: { 'Content-Type': 'application/json' },
    })
  }
  try {
    svc.dashboardHost = {
      getAuthHeaders(opts = {}) {
        calls.push(opts)
        return opts?.bridge
          ? { 'X-APF-Dashboard-Token': 'ui-secret-abc', 'X-APF-Bridge-Key': 'bridge-secret-xyz' }
          : { 'X-APF-Dashboard-Token': 'ui-secret-abc' }
      },
    }
    await svc._requestJson('/api/targets', { method: 'GET' })
    await svc._dshWrite('t1', '/api/dsh/heartbeat', { intent_id: 'i1' }, {})

    assert.equal(gotHeaders.length, 2)
    assert.equal(gotHeaders[0].headers['X-APF-Dashboard-Token'], 'ui-secret-abc')
    assert.equal(gotHeaders[0].headers['X-APF-Bridge-Key'], undefined, '非 bridge 读请求不应带 bridge_key')
    assert.equal(gotHeaders[1].headers['X-APF-Bridge-Key'], 'bridge-secret-xyz', '_dshWrite 必须携带 X-APF-Bridge-Key')
    assert.ok(!gotHeaders[0].url.includes('ui-secret-abc'), 'token 绝不能出现在 URL query')
    assert.ok(!gotHeaders[1].url.includes('bridge-secret-xyz'), 'bridge_key 绝不能出现在 URL query')
    assert.deepEqual(calls[calls.length - 1], { bridge: true })
  } finally {
    globalThis.fetch = realFetch
  }
})

test('0-3 dashboard static app.js uses sessionStorage (not localStorage) for UI token and creates EventSource session', async () => {
  const appSrc = readFileSync(join(REPO_ROOT, 'dashboard', 'static', 'app.js'), 'utf8')
  const { pathToFileURL } = await import('node:url')
  void pathToFileURL
  void pathToFileUrl
  void writeFileSync
  void mkdirSync
  // 从 hash 取 token 的代码存在；不含 localStorage.setItem 存 token
  assert.match(appSrc, /location\.hash/, 'app.js 应从 location.hash 读取 #token=')
  assert.match(appSrc, /sessionStorage/, 'app.js 应把 token 存 sessionStorage 供刷新恢复')
  assert.doesNotMatch(appSrc, /localStorage\.setItem\([^)]*token/i, '禁止把 token 写入 localStorage')
  assert.match(appSrc, /\/api\/auth\/session/, 'app.js 在 EventSource 前应调 POST /api/auth/session 换取 Cookie')
})
