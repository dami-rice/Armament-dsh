/**
 * 任务卡 3-5 / 3-6 Node 红灯测试：
 *  - service.createBrowserSession 受管浏览器会话（票据、一次性 MV3 扩展、SPKI 固定 CA、独立 profile、
 *    URL 不含 token、active run 前置、Worker 限流、closeBrowserSession 杀进程+删目录、M3 经 mproxy 200）
 *  - _findDshWorkerRun 精确身份匹配（去 includes 子串误匹配）
 *  - dshExec 用 __ping + target_hash 验证 activeProxyForTarget 真伪（拒绝假 mproxy）
 */
import assert from 'node:assert/strict'
import { createHash, X509Certificate } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import test from 'node:test'

import { ArmamentService } from '../../service.js'
import {
  createSandbox,
  findPython,
  REPO_ROOT,
  startMitmdumpDirect,
  startMockServer,
  writeProject,
} from './_sandbox.mjs'

function computeExpectedTargetHash(targetDir) {
  const abs = resolve(targetDir)
  const norm = process.platform === 'win32' ? abs.toLowerCase().replace(/\//g, '\\') : abs
  return createHash('sha256').update(Buffer.from(norm, 'utf8')).digest('hex').slice(0, 12)
}

function proxiedGet(proxyUrl, targetUrl, headers = {}) {
  return import('node:http').then(httpMod => new Promise((resolveP) => {
    const u = new URL(targetUrl)
    const proxyU = new URL(proxyUrl)
    const req = httpMod.request({
      hostname: proxyU.hostname,
      port: Number(proxyU.port),
      method: 'GET',
      path: targetUrl,
      headers: { Host: u.host, ...headers },
      timeout: 8000,
    }, (res) => {
      const chunks = []
      res.on('data', c => chunks.push(c))
      res.on('end', () => resolveP({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }))
    })
    req.on('error', (e) => resolveP({ status: 0, body: String(e.message || e) }))
    req.on('timeout', () => { req.destroy(); resolveP({ status: 0, body: 'timeout' }) })
    req.end()
  }))
}

test('3-6-node-a: _findDshWorkerRun 只按精确 assignmentId / sessionId / agent 边界匹配，绝不子串 includes', () => {
  const svc = Object.create(ArmamentService.prototype)
  const runA = {
    childId: 'abcd1234-1111-2222-3333',
    sessionId: 'sess-worker-exact',
    name: 'worker-alpha',
    agent: 'dsh:worker-alpha',
    assignmentId: 'assign-real-001',
    status: 'running',
  }
  svc._dshWorkers = new Map([
    ['sess-worker-exact', runA],
    ['sess-real-2', { childId: 'efgh5678', name: 'worker-beta', agent: 'dsh:worker-beta', assignmentId: 'assign-2', status: 'running' }],
  ])

  // 以下三种预-B3 会被 shortId / run.name includes 误命中
  assert.equal(svc._findDshWorkerRun({ agent: 'prefix-abcd1234-suffix' }), null,
    'agent 仅包含 childId 前 8 位短 id 不得误匹配')
  assert.equal(svc._findDshWorkerRun({ agent: 'planner-supervising-worker-alpha-team' }), null,
    'agent 包含 run.name 子串不得误匹配')
  assert.equal(svc._findDshWorkerRun({ sessionId: 'sess-worker' }), null,
    'sessionId 子串不得误匹配')
  assert.equal(svc._findDshWorkerRun({ assignmentId: 'assign-real' }), null,
    'assignmentId 子串不得误匹配')

  // 精确匹配全部通过
  assert.equal(svc._findDshWorkerRun({ assignmentId: 'assign-real-001' }), runA)
  assert.equal(svc._findDshWorkerRun({ sessionId: 'sess-worker-exact' }), runA)
  assert.equal(svc._findDshWorkerRun({ sessionId: 'abcd1234-1111-2222-3333' }), runA)
  assert.equal(svc._findDshWorkerRun({ agent: 'worker-alpha' }), runA)
  assert.equal(svc._findDshWorkerRun({ agent: 'dsh:worker-alpha' }), runA)
})

test('3-6-node-b: _verifyMproxyTarget 校验 __ping magic 与 target_hash，跨语言与 Python 哈希一致，dshExec 拒绝假 mproxy', async (t) => {
  const sandbox = createSandbox(t, { prefix: 'apf-b3-mpverify-' })
  const tDir = resolve(sandbox.workspace, 'proj-verify-a')
  const tDirB = resolve(sandbox.workspace, 'proj-verify-b')
  writeProject(tDir, { host: '127.0.0.2', port: 18991 })
  writeProject(tDirB, { host: '127.0.0.2', port: 18992 })

  const svc = Object.create(ArmamentService.prototype)
  svc._readRecorderState = (dir) => {
    try {
      return JSON.parse(readFileSync(resolve(dir, 'inventory', 'proxy-logs', 'recorder.json'), 'utf8'))
    } catch { return null }
  }

  assert.equal(typeof svc._verifyMproxyTarget, 'function', 'service.js 必须实现异步 _verifyMproxyTarget(targetDir, portOrOpts)')
  assert.equal(typeof svc._targetHashFor, 'function', 'service.js 必须实现 _targetHashFor(targetDir)')
  assert.equal(svc._targetHashFor(tDir), computeExpectedTargetHash(tDir), 'Node target_hash 必须与规范化绝对路径 sha256[:12] 一致')

  // Python recorder.target_hash_for 与 Node _targetHashFor 完全一致（跨语言一致性）
  const py = findPython()
  const pyRes = await new Promise((res) => {
    import('node:child_process').then(({ execFile }) => {
      execFile(py, ['-B', '-c', `import sys; sys.path.insert(0, ${JSON.stringify(REPO_ROOT)}); from capture import recorder; print(recorder.target_hash_for(${JSON.stringify(tDir)}))`],
        { env: sandbox.env(), timeout: 20000 }, (err, stdout) => res({ err, stdout: String(stdout || '').trim() }))
    })
  })
  assert.equal(pyRes.err, null, `调用 recorder.target_hash_for 失败：${pyRes.err}`)
  assert.equal(svc._targetHashFor(tDir), pyRes.stdout, 'Node _targetHashFor 与 Python recorder.target_hash_for 计算结果必须完全相同')

  // 启动真实 mproxy（本测试目标 A）→ _verifyMproxyTarget(A) true，_verifyMproxyTarget(B) false（防串项目）
  const mp = await startMitmdumpDirect(tDir, sandbox, { port: 0, leaseKey: '', bridgeKey: '' })
  assert.equal(await svc._verifyMproxyTarget(tDir, mp.port), true, '真实本目标 mproxy 验证须返回 true')
  assert.equal(await svc._verifyMproxyTarget(tDirB, mp.port), false, '把 A 的 mproxy 用于项目 B 时验证必须返回 false（target_hash 不匹配）')

  // 假 mproxy（普通 HTTP 服务，非 magic __ping）→ dshExec 即使 activeProxyForTarget=true 也拒绝
  const fake = await startMockServer(t)
  const fakePort = fake.port
  let ensureCalls = 0
  svc._findDshWorkerRun = () => ({
    status: 'running', targetPath: tDir, target: 'proj-verify-a',
    assignmentState: 'attached', intentId: 'i-1', attemptId: 'a-1', fencingToken: 'f-1',
  })
  svc._outboundProxyInfo = () => ({ activeProxyForTarget: true, activeProxyPort: fakePort })
  svc._ensureCaptureViaTool = async () => { ensureCalls++; return { ok: true, restarted: true } }
  svc._portableRuntime = async () => ({ ok: false, missing: ['unit-test-stop-after-proxy-verify'] })

  await assert.rejects(
    () => svc.dshExec({ agent: 'dsh:worker-fake-mp', script: 'curl -sS http://127.0.0.2:18991/' }),
    (err) => String(err?.code || '').startsWith('MPROXY_'),
    'dshExec 遇到假 mproxy 必须抛 MPROXY_* 错误码（不能信任 activeProxyForTarget=true 直接放行执行）',
  )
  assert.ok(ensureCalls >= 1, '发现假 mproxy 后须先尝试 ensure/重拉一次，重拉仍非 magic 才报 MPROXY_*')
  assert.equal(fake.requests.length, 0, 'dshExec 探测失败绝不能让业务 curl 打到假 mproxy 上游')
})

test('3-5-node-a: createBrowserSession 前置 active attached run 校验、Worker 限流与 TTL 上限', async (t) => {
  const sandbox = createSandbox(t, { prefix: 'apf-b3-bsc-guard-' })
  const tDir = resolve(sandbox.workspace, 'proj-bsc-guard')
  writeProject(tDir, { host: '127.0.0.2', port: 18995 })

  const svc = Object.create(ArmamentService.prototype)
  assert.equal(typeof svc.createBrowserSession, 'function', 'service 必须实现 createBrowserSession()')
  assert.equal(typeof svc.closeBrowserSession, 'function', 'service 必须实现 closeBrowserSession()')

  svc._dshWorkers = new Map()
  svc._browserTicketRate = new Map()
  svc._managedBrowsers = new Map()

  // 无 active attached run → 拒绝 INTENT_NOT_ACTIVE
  await assert.rejects(
    () => svc.createBrowserSession({ target: tDir, intentId: 'intent-no-active', launchBrowser: false }),
    (err) => String(err?.code || '').includes('INTENT_NOT_ACTIVE'),
  )

  // 构造一个 active attached run 对应 planner 调用（限流只针对 worker 角色）
  const run = {
    childId: 'child-run-1', sessionId: 'sess-run-1', name: 'worker-role-name',
    agent: 'dsh:worker-role-name', status: 'running', assignmentState: 'attached', assignmentClosed: false,
    intentId: 'intent-live-1', attemptId: 'att-1', fencingToken: 'fence-1',
    leaseHeaders: { intent_id: 'intent-live-1', attempt_id: 'att-1', fencing_token: 'fence-1' },
  }
  svc._dshWorkers.set('sess-run-1', run)

  // Worker 角色快速连续调用超过阈值（约定 60s 内最多 3 次）→ 后续调用报 BROWSER_TICKET_RATE_LIMIT
  let rateLimited = false
  for (let i = 0; i < 5; i++) {
    try {
      // launchBrowser:false 时若 mproxy 不在会抛 MPROXY_* 等其它码——限流必须在发 mproxy 请求之前判定！
      // 因此这里只断言：在 5 次内至少抛出一次 RATE_LIMIT（且抛 RATE_LIMIT 前的错误码绝不是 RATE_LIMIT 或限流逻辑后置）
      await svc.createBrowserSession({ target: tDir, intentId: 'intent-live-1', launchBrowser: false, caller: 'worker', callerRole: 'worker', agent: 'dsh:worker-role-name' })
    } catch (err) {
      const code = String(err?.code || err?.message || '')
      if (code.includes('RATE')) { rateLimited = true; break }
    }
  }
  assert.equal(rateLimited, true, 'Worker 角色高频调用 createBrowserSession 必须在写盘/票据注册前触发限流（BROWSER_TICKET_RATE_LIMIT）')

  // Planner/用户调用且 TTL 传入超大值 99999 → 上限 3600（用不启动浏览器 + 真实 mproxy 在下一用例验证 expires）
})

test('3-5-node-b: createBrowserSession E2E：票据注入扩展+SPKI 固定+独立 profile+URL 无 token，扩展票据真实请求 200，close 后杀进程删目录', async (t) => {
  const sandbox = createSandbox(t, { prefix: 'apf-b3-browser-e2e-' })
  const bridgeKey = 'svc-bridge-key-' + createHash('sha256').update(String(Date.now())).digest('hex').slice(0, 24)
  const leaseKeyHex = 'a'.repeat(64)
  const mock = await startMockServer(t, { host: '127.0.0.2' })
  const tDir = resolve(sandbox.workspace, 'proj-browser-e2e')
  writeProject(tDir, { host: mock.host, port: mock.port, allowedMethods: ['GET', 'HEAD', 'OPTIONS'] })

  // 先用 graph 在 tDir 内建 attached intent 并拿到真实租约三元组，使票据经 mproxy 能 200
  const { execFileSync } = await import('node:child_process')
  const py = findPython()
  const setupOut = execFileSync(py, ['-B', '-c',
    [
      'import json, sys',
      `sys.path.insert(0, ${JSON.stringify(REPO_ROOT)})`,
      `sys.path.insert(0, ${JSON.stringify(resolve(REPO_ROOT, 'tests', 'unit'))})`,
      'import graph, lease_auth, _sandbox as sb',
      `lease_auth.set_lease_key(${JSON.stringify(leaseKeyHex)})`,
      `graph.set_lease_key(${JSON.stringify(leaseKeyHex)})`,
      `l = sb.make_attached_lease(${JSON.stringify(tDir)}, worker="dsh:worker-browser-e2e", quota=50)`,
      'print(json.dumps(l))',
    ].join('\n'),
  ], { env: sandbox.env(), encoding: 'utf8', timeout: 30000 })
  const leaseInfo = JSON.parse(setupOut.trim().split(/\r?\n/).pop())
  const intentId = leaseInfo.intent_id
  const attemptId = leaseInfo.headers['X-APF-Attempt']
  const fencingToken = leaseInfo.headers['X-APF-Fencing']

  const mp = await startMitmdumpDirect(tDir, sandbox, { port: 0, leaseKey: leaseKeyHex, bridgeKey })
  assert.equal(mp.pid > 0, true)

  const svc = Object.create(ArmamentService.prototype)
  svc._dshWorkers = new Map([['sess-br-1', {
    childId: 'child-br-1', sessionId: 'sess-br-1', name: 'worker-browser-e2e', agent: 'dsh:worker-browser-e2e',
    status: 'running', assignmentState: 'attached', assignmentClosed: false,
    intentId, attemptId, fencingToken,
    leaseHeaders: { intent_id: intentId, attempt_id: attemptId, fencing_token: fencingToken },
  }]])
  svc._managedBrowsers = new Map()
  svc._browserTicketRate = new Map()
  svc.dashboardHost = { bridgeKey, leaseKey: leaseKeyHex }
  svc._readRecorderState = (dir) => {
    try { return JSON.parse(readFileSync(resolve(dir, 'inventory', 'proxy-logs', 'recorder.json'), 'utf8')) } catch { return null }
  }

  const spawnCalls = []
  const fakeChild = { pid: 0, _killed: false, on() {}, once() {}, kill() { this._killed = true }, unref() {} }
  fakeChild.pid = 987654 // 仅记录，closeBrowserSession 只对自己 spawn 的子进程调用 kill/通过 child handle 终止
  const spawnImpl = (exe, args, opts) => {
    spawnCalls.push({ exe, args: [...args], opts })
    return fakeChild
  }

  const ret = await svc.createBrowserSession({
    target: tDir, intentId, ttlSeconds: 99999, launchBrowser: true,
    spawnImpl, browserExe: 'C:\\fake-path\\chrome.exe',
  })
  assert.equal(ret.ok, true, `createBrowserSession 应成功：${JSON.stringify(ret)}`)
  assert.ok(/^bt_[A-Za-z0-9_-]{40,}$/.test(String(ret.ticket || '')), `票据格式 bt_<32字节随机 base64url>，实得 ${ret.ticket}`)

  // 1) URL 是正常目标页面 URL，不含 token/ticket
  const u = new URL(ret.url)
  assert.equal(u.hostname, mock.host, `返回 url 应为目标 scope host：${ret.url}`)
  assert.equal(u.search, '', `返回 url 不得带 query 参数（防 token 泄露）：${ret.url}`)
  assert.ok(!ret.url.includes(ret.ticket), '返回 URL 绝不得包含会话票据')

  // 2) TTL 上限 3600
  const ttlVal = Number(ret.ttl_seconds ?? ret.expires_in ?? 0)
  assert.ok(ttlVal > 0 && ttlVal <= 3600, `TTL 须收敛到 <=3600 秒，实得 ${ttlVal}`)

  // 3) Chrome 启动参数核验
  assert.equal(spawnCalls.length, 1, '应调用 spawnImpl 启动受管浏览器一次')
  const args = spawnCalls[0].args
  const getArg = (prefix) => (args.find(a => a.startsWith(prefix)) || '').slice(prefix.length)
  const userDataDir = getArg('--user-data-dir=')
  const proxyArg = getArg('--proxy-server=')
  const loadExtDir = getArg('--load-extension=')
  assert.ok(userDataDir, `必须指定独立 --user-data-dir：${args.join(' ')}`)
  assert.ok(!/Google[\\/]Chrome[\\/]User Data/i.test(userDataDir) && !/Edge[\\/]User Data/i.test(userDataDir),
    `不得复用用户默认浏览器 profile：${userDataDir}`)
  assert.equal(proxyArg.toLowerCase(), `http://127.0.0.1:${mp.port}`.toLowerCase(), `--proxy-server 必须指向本目标 mproxy：${proxyArg}`)
  assert.ok(args.includes('--no-first-run'), '须带 --no-first-run')
  assert.ok(!args.includes('--ignore-certificate-errors'), '严禁使用裸 --ignore-certificate-errors！')

  // 4) SPKI 列表与 recorder.json 的 ca_cert 匹配
  const recState = JSON.parse(readFileSync(resolve(tDir, 'inventory', 'proxy-logs', 'recorder.json'), 'utf8'))
  const cert = new X509Certificate(readFileSync(recState.ca_cert))
  const expectedSpki = createHash('sha256').update(cert.publicKey.export({ type: 'spki', format: 'der' })).digest('base64')
  const spkiArg = getArg('--ignore-certificate-errors-spki-list=')
  assert.equal(spkiArg, expectedSpki, `--ignore-certificate-errors-spki-list 须等于 mproxy CA 证书公钥 SPKI sha256 base64，实得 ${spkiArg}`)

  // 5) 一次性 MV3 扩展：manifest v3 + background 注入 X-APF-Session-Ticket 且限定目标 host
  const manifest = JSON.parse(readFileSync(resolve(loadExtDir, 'manifest.json'), 'utf8'))
  assert.equal(manifest.manifest_version, 3, '扩展须为 MV3')
  const bgScript = existsSync(resolve(loadExtDir, 'background.js'))
    ? readFileSync(resolve(loadExtDir, 'background.js'), 'utf8') : ''
  assert.ok(bgScript.includes(ret.ticket), '扩展脚本须包含本次会话票据（用于注入 X-APF-Session-Ticket）')
  assert.ok(/X-APF-Session-Ticket/i.test(bgScript), '扩展脚本须注入 X-APF-Session-Ticket 头')
  assert.ok(bgScript.includes(mock.host), '扩展脚本须把请求匹配范围限定到目标 host，不得全互联网注入')

  // 6) 模拟浏览器经 mproxy 携带票据访问目标 → Mock 200 且上游收不到票据头
  const before = mock.requests.length
  const r1 = await proxiedGet(`http://127.0.0.1:${mp.port}`, `${mock.url}/page-from-managed-browser`, {
    'X-APF-Session-Ticket': ret.ticket,
  })
  assert.equal(r1.status, 200, `受管浏览器票据经 mproxy 访问 scope 内页面应 200，实得 ${r1.status} body=${r1.body.slice(0, 200)}`)
  assert.equal(mock.requests.length, before + 1, 'Mock 应收到 1 个请求')
  const upHeaders = mock.requests[mock.requests.length - 1].headers
  assert.equal(upHeaders['x-apf-session-ticket'], undefined, '上游不得收到 X-APF-Session-Ticket')
  assert.equal(upHeaders['x-apf-fencing'], undefined, '上游不得收到 X-APF-Fencing')

  // 7) closeBrowserSession 只终止自己的进程并删除临时目录
  const tempDir = ret.temp_dir
  assert.ok(tempDir && existsSync(tempDir), '应返回临时目录路径且当前存在')
  const closed = await svc.closeBrowserSession(ret.session_id || { session_id: ret.session_id })
  assert.equal(closed.ok !== false, true, `closeBrowserSession 应成功：${JSON.stringify(closed)}`)
  assert.equal(existsSync(tempDir), false, `关闭受管浏览器后临时目录（profile/扩展）必须删除：${tempDir}`)
})
