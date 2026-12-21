import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { once } from 'node:events'
import { existsSync } from 'node:fs'
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import { ArmamentService, BridgeError, buildControlRequest, normalizeBaseUrl, normalizeSnapshot, workerPermissionCheck } from '../service.js'
import { AutoDispatchManager, isClaimableIntent } from '../autodispatch.js'
import { PluginUpdater, compareSemver, extractChangelogSection, parseGitHubRepo } from '../updater.js'
import { apply as applyHost } from '../index.js'

const TARGET_PATH = 'D:/fake-workspace/alpha-20261220'

function fakeSnapshot() {
  return {
    schema: 'apf-dashboard/v2',
    generated_at: '2026-12-20T10:00:00',
    project: { name: 'alpha-20261220', target: 'alpha-20261220', campaign_status: 'running', campaign_status_cn: '运行中', updated_at: '2026-12-20T10:00:00', is_stale: false },
    banner: { kind: 'warning', title: '待处理：Planner 空闲', detail: '队列 2 条', primary: '提醒 Planner', primary_action: { id: 'remind' } },
    roles: {
      planner: { online: true, state: 'idle', state_cn: '空闲', queue: { open: 2, running: 1, claimable: 2, paused: 0, blocked: 1 }, idle_workers: ['Worker-1'], online_workers: ['Worker-1', 'Worker-2'], running_workers: ['Worker-1'], last_action: '派发了 I21', refresh_token: 'SECRET_PLANNER_TOKEN' },
      workers: [
        { slot: 1, online: true, state: 'running', state_cn: '执行中', current_intent: 'I21 越权复核', last_seen: '10:00:00', last_activity_rel: '12 秒前', agent: 'worker-1', token: 'SECRET_WORKER_TOKEN' },
        { slot: 2, online: true, state: 'idle', state_cn: '空闲待派单', current_intent: '', last_activity_rel: '1 分钟前', agent: 'worker-2' },
      ],
      verifier: { online: true, state: 'idle', state_cn: '空闲', agent: 'verifier', last_activity_rel: '30 秒前', recent_action: '核验 F-2' },
      leader_consumer: { alive: true, state: 'online', age_seconds: 42 },
      watchdog: { running: true, pid: 1234, started_at: '09:00' },
    },
    goals: [{ id: 'G-1', text: '越权与认证会话安全', metric: '取得证据', state: 'open', state_cn: '进行中', linked_findings: 2, running_intents: 1 }],
    findings: [
      { id: 'F-1', title: '未授权读取用户列表', summary: '越权读取用户列表摘要', severity: 'high', severity_cn: '高危', state: 'confirmed', state_cn: '已确认', reportable: true, category: 'idor', test_class_cn: '越权访问排查', cwe: 'CWE-639', conclusion: 'vuln', grade: '高危', endpoint: '/api/admin/users', param: 'id', evidence_count: 3, missing_segments: ['未覆盖导出接口'], missing_fix: '补充分页接口', reportable_reasons: ['可稳定复现'], time: '10:00', updated_at: '2026-12-20T10:00:00', evidence_paths: ['evidence/secret.json'], token: 'SECRET_FINDING' },
      { id: 'F-2', title: '反射型 XSS 待核验', summary: 'x', severity: 'low', severity_cn: '低危', state: 'open', state_cn: '待核验', reportable: false, category: 'xss' },
    ],
    coverage: { observed: 30, tested: 20, verified: 10, blind_spot_count: 2, gaps: [{ host: 'a.test', reason: 'untested_endpoint', ref: '/api/a', next: '待测' }], blind_spots: ['/api/b'], activity: { secret: 'SECRET_ACTIVITY' }, endpoints: [{ path: '/api/a' }] },
    blockers: [{ id: 'b1', kind: 'planner', severity: 'warn', title: '队列积压', detail: '2 条待派单', actions: [{ label: '提醒 Planner', action: 'remind' }] }],
    timeline: [{ ts: '10:00', ts_iso: '2026-12-20T10:00:00', text: 'Planner 派发 I21', kind: 'intent_dispatched', actor: 'planner' }],
    mission: { version: 2, updated_at: '09:50', goals: ['G-1'], scope: ['alpha'], forbidden: ['读 token'], notes: '合同', secret: 'SECRET_MISSION' },
    intents: [
      { id: 'I21', status: 'running', status_cn: '执行中', summary: 'I21 越权复核', test_class: 'idor', priority: 5, owner: 'worker-1', budget: 200, quota: 200, used: 50, remaining: 150, reserved: 0, attempts: 2, verdict: '', created_at: '2026-12-20T09:00:00', updated_at: '10:00', completed_at: '', paused_reason: '', goal_id: 'G-1', details: 'DETAIL_LONG', evidence: ['SECRET_INTENT_EVIDENCE'] },
      { id: 'I22', status: 'proposed', status_cn: '待领取', summary: 'I22 SQLi 复核', test_class: 'sqli', priority: 3, owner: '', budget: 100, used: 0, remaining: 100, goal_id: 'G-1' },
    ],
    debug: { next_action: '提醒 Planner 派单', verdict: 'continue', degraded: false, live_activity: 'worker-1 执行中', llm_runtime: { api_key: 'SECRET_LLM_KEY' }, intent_counts: { a: 1 }, campaign: { secret: 'SECRET_CAMPAIGN' } },
  }
}

function startServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler)
    server.listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` }))
  })
}

async function readJson(response) {
  const text = await response.text()
  return { status: response.status, body: text ? JSON.parse(text) : {} }
}

test('normalizeBaseUrl only accepts loopback http(s)', () => {
  assert.equal(normalizeBaseUrl('http://127.0.0.1:8799/'), 'http://127.0.0.1:8799')
  assert.equal(normalizeBaseUrl('http://localhost:8799'), 'http://localhost:8799')
  assert.throws(() => normalizeBaseUrl('http://evil.example:8799'), /回环/)
  assert.throws(() => normalizeBaseUrl('file:///C:/tmp'), /http/)
  assert.throws(() => normalizeBaseUrl('http://user:pass@127.0.0.1:8799'), /凭据/)
})

test('workerPermissionCheck refuses workspace-write delegation and accepts danger-full-access', () => {
  const parent = { session: { id: 's-1' } }
  const limited = workerPermissionCheck(
    { current: () => 'workspace-write' },
    { overrideOf: () => 'workspace-write' },
    parent,
  )
  assert.equal(limited.checked, true)
  assert.equal(limited.ok, false)
  assert.equal(limited.status, 'denied')
  assert.match(limited.label, /工作区内修改/)
  const full = workerPermissionCheck(
    { current: () => 'danger-full-access' },
    { overrideOf: () => 'danger-full-access' },
    parent,
  )
  assert.equal(full.ok, true)
  assert.equal(full.status, 'verified_full')
  const unavailable = workerPermissionCheck(undefined, undefined, parent)
  assert.equal(unavailable.checked, false)
  assert.equal(unavailable.ok, true)
  assert.equal(unavailable.status, 'unverified_host_service_missing')
})

test('normalizeSnapshot whitelists fields and drops secrets/evidence internals', () => {
  const out = normalizeSnapshot(fakeSnapshot(), { target_name: 'alpha-20261220', target_path: TARGET_PATH })
  const json = JSON.stringify(out)
  for (const secret of ['SECRET_PLANNER_TOKEN', 'SECRET_WORKER_TOKEN', 'SECRET_FINDING', 'SECRET_EVIDENCE', 'SECRET_ACTIVITY', 'SECRET_MISSION', 'SECRET_LLM_KEY', 'SECRET_CAMPAIGN', 'SECRET_INTENT_EVIDENCE', 'evidence/secret.json']) {
    assert.equal(json.includes(secret), false, `leaked ${secret}`)
  }
  assert.equal(out.schema, 'dsh-armament/v1')
  assert.equal(out.source_schema, 'apf-dashboard/v2')
  assert.equal(out.banner.primary, '提醒 Planner')
  assert.equal(out.banner.primary_action, '')
  assert.equal(json.includes('[object Object]'), false)
  assert.equal(out.finding_counts.total, 2)
  assert.equal(out.finding_counts.confirmed, 1)
  assert.equal(out.finding_counts.reportable, 1)
  assert.equal(out.intent_counts.total, 2)
  assert.equal(out.intent_counts.by_status['执行中'], 1)
  assert.equal(out.active_intent.id, 'I21')
  assert.equal(out.roles.workers.length, 2)
  assert.equal(out.roles.planner.queue, 2)
  assert.equal(out.roles.planner.queue_detail.running, 1)
  assert.equal(out.roles.planner.idle_workers, 1)
  assert.equal(out.roles.planner.online_workers, 2)
  assert.equal(out.roles.planner.running_workers, 1)
  assert.equal(out.coverage.blind_spot_count, 2)
  assert.equal(out.blockers[0].actions[0].label, '提醒 Planner')
  assert.equal(out.mission.goals[0], 'G-1')
  assert.equal(out.debug.next_action, '提醒 Planner 派单')
  assert.equal('details' in out.intents[0], false)
  assert.equal(out.intents[0].created_at, '2026-12-20T09:00:00')
  assert.equal(out.timeline[0].ts_iso, '2026-12-20T10:00:00')
  assert.equal(out.findings[0].cwe, 'CWE-639')
  assert.equal(out.findings[0].evidence_count, 3)
  assert.equal(out.findings[0].missing_segments.length, 1)
  assert.equal(out.findings[0].test_class_cn, '越权访问排查')
  assert.equal('evidence_paths' in out.findings[0], false)
})

test('buildControlRequest enforces allowlist and parameter bounds', () => {
  assert.deepEqual(buildControlRequest(TARGET_PATH, 'intent_budget', { intent_id: 'I21', extend: 50, resume: true }), {
    endpoint: '/api/intent/budget',
    body: { target: TARGET_PATH, intent_id: 'I21', extend: 50, resume: true },
  })
  assert.equal(buildControlRequest(TARGET_PATH, 'worker_add', { n: 2 }).endpoint, '/api/worker/add')
  assert.throws(() => buildControlRequest(TARGET_PATH, 'role_rotate', { role: 'planner' }), (e) => e instanceof BridgeError && e.code === 'ACTION_NOT_ALLOWED' && e.status === 403)
  assert.throws(() => buildControlRequest(TARGET_PATH, 'project_trash', { path: TARGET_PATH }), /不允许/)
  assert.throws(() => buildControlRequest(TARGET_PATH, 'intent_budget', { intent_id: 'I21', extend: 0 }), /extend/)
  assert.throws(() => buildControlRequest(TARGET_PATH, 'mission_update', {}), /至少一项/)
})

test('ArmamentService reads, caches, redacts and executes one-time approved action against mock dashboard', async () => {
  const calls = []
  const snap = fakeSnapshot()
  const { server, url } = await startServer(async (req, res) => {
    const parsed = new URL(req.url, 'http://127.0.0.1')
    let body = ''
    for await (const chunk of req) body += chunk
    calls.push({ method: req.method, path: parsed.pathname, query: parsed.search, body })
    const json = (status, data) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(data)) }
    if (parsed.pathname === '/api/health') return json(200, { ok: true, service: 'apf-dashboard', version: '0.3.0', readonly: false, manage: true, pid: 4321 })
    if (parsed.pathname === '/api/targets') return json(200, { ok: true, targets: [{ name: 'alpha-20261220', path: TARGET_PATH, current: true, status: 'running', hosts: ['a.test'], finding_counts: { confirmed: 1, reportable: 1 }, intent_budget: { used: 50, allocated: 300, pct: 17, intent_count: 2 } }], workspace: 'D:/fake-workspace', has_workspace: true })
    if (parsed.pathname === '/api/snapshot') {
      assert.equal(parsed.searchParams.get('t'), TARGET_PATH)
      return json(200, snap)
    }
    if (parsed.pathname === '/api/intent/budget' && req.method === 'POST') return json(200, { ok: true, intent_id: JSON.parse(body).intent_id, extended: 50 })
    if (parsed.pathname === '/api/intent/pause' && req.method === 'POST') {
      if (JSON.parse(body).intent_id === 'BAD') return json(400, { ok: false, error: 'ACTION_REJECTED' })
      return json(200, { ok: true })
    }
    return json(404, { ok: false, error: 'NOT_FOUND' })
  })
  try {
    const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-test-'))
    const svc = new ArmamentService({ dashboardUrl: url, dataDir: dir, cacheMs: 50, auditFile: join(dir, 'audit.jsonl'), logger: { warn() {} } })

    const health = await svc.health()
    assert.equal(health.ok, true)
    assert.equal(health.dashboard.service, 'apf-dashboard')
    assert.equal(health.allow_control, true)

    const targets = await svc.targets()
    assert.equal(targets.targets.length, 1)
    assert.equal(targets.targets[0].name, 'alpha-20261220')

    const a = await svc.snapshot('alpha-20261220')
    const b = await svc.snapshot('alpha-20261220')
    assert.equal(a, b)
    assert.equal(a.target_name, 'alpha-20261220')

    // DSH Worker 子代理运行态由插件跟踪，快照缓存命中时也实时反映在 dsh_workers 中。
    svc.registerDshWorker({ childId: 'child-1', name: 'api-prefix-probe', label: '/api 前缀 2xx JSON 观察补证', target: 'alpha-20261220', intentId: '' })
    const withWorker = await svc.snapshot('alpha-20261220')
    assert.equal(withWorker, a)
    assert.equal(withWorker.dsh_workers.length, 1)
    assert.equal(withWorker.dsh_workers[0].status, 'running')
    assert.equal(withWorker.dsh_workers[0].name, 'api-prefix-probe')
    assert.equal(withWorker.dsh_workers[0].intent_id, '')
    svc.settleDshWorker('child-1', { status: 'done', stopReason: 'completed' })
    const settled = await svc.snapshot('alpha-20261220')
    assert.equal(settled.dsh_workers[0].status, 'done')
    assert.equal(settled.dsh_workers[0].stop_reason, 'completed')
    const snapCalls = calls.filter(c => c.path === '/api/snapshot').length
    assert.equal(snapCalls, 1)

    await assert.rejects(() => svc.snapshot('unknown-target'), (e) => e.code === 'TARGET_UNKNOWN' && e.status === 404)

    const brief = await svc.intentBrief('I21', 'alpha-20261220')
    assert.equal(brief.id, 'I21')
    assert.match(brief.details, /DETAIL_LONG/)
    assert.match(brief.acceptance ?? '', /.*/)

    // Approval ref: single-use and bound to the prepared action.
    const prepared = await svc.prepareAction({ target: 'alpha-20261220', action: 'intent_budget', params: { intent_id: 'I21', extend: 50, resume: true }, actor: 'router', reason: '测试' })
    assert.match(prepared.ref, /^arm_/)
    const first = await svc.executeActionRef(prepared.ref)
    assert.equal(first.ok, true)
    await assert.rejects(() => svc.executeActionRef(prepared.ref), (e) => e.code === 'ACTION_REF_INVALID')
    const budgetCall = calls.find(c => c.path === '/api/intent/budget')
    assert.deepEqual(JSON.parse(budgetCall.body), { target: TARGET_PATH, intent_id: 'I21', extend: 50, resume: true })

    // Invalid control action refused before any network call.
    await assert.rejects(() => svc.prepareAction({ target: 'alpha-20261220', action: 'role_rotate', params: {} }), (e) => e.code === 'ACTION_NOT_ALLOWED')

    // Dashboard error mapped to BridgeError.
    const bad = await svc.prepareAction({ target: 'alpha-20261220', action: 'intent_pause', params: { intent_id: 'BAD' } })
    await assert.rejects(() => svc.executeActionRef(bad.ref), (e) => e.code === 'DASHBOARD_ERROR')

    // allowControl=false refuses prepare.
    const svcOff = new ArmamentService({ dashboardUrl: url, allowControl: false })
    await assert.rejects(() => svcOff.prepareAction({ target: 'alpha-20261220', action: 'worker_add', params: {} }), (e) => e.code === 'CONTROL_DISABLED')
  } finally {
    server.close()
  }
})

test('Host plugin registers routes, proxies GET APIs, rejects unapproved POST action and streams SSE', async () => {
  const routes = []
  const ctx = {
    logger: { warn() {}, info() {} },
    provide(name, value) { this[name] = value },
    effect(fn) { fn() },
    webServer: { register(route) { routes.push(route); return () => {} } },
  }
  const snap = fakeSnapshot()
  const mock = await startServer(async (req, res) => {
    const parsed = new URL(req.url, 'http://127.0.0.1')
    const json = (status, data) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(data)) }
    if (parsed.pathname === '/api/health') return json(200, { ok: true, service: 'apf-dashboard', version: '0.3.0', readonly: true, manage: false })
    if (parsed.pathname === '/api/targets') return json(200, { ok: true, targets: [{ name: 'alpha-20261220', path: TARGET_PATH, current: true }], workspace: 'D:/fake-workspace' })
    if (parsed.pathname === '/api/snapshot') return json(200, snap)
    return json(404, { ok: false })
  })
  let web
  try {
    const routeDir = await mkdtemp(join(tmpdir(), 'dsh-arm-route-'))
    applyHost(ctx, {
      dashboardUrl: mock.url,
      dataDir: routeDir,
      cacheMs: 50,
      auditFile: join(routeDir, 'audit.jsonl'),
      bindingsFile: join(routeDir, 'bindings.json'),
      autoDispatchFile: join(routeDir, 'auto-dispatch.json'),
      autoDispatchPollMs: 60000,
    })
    assert.equal(typeof ctx.armament?.snapshot, 'function')
    assert.deepEqual(routes.map(r => r.path).sort(), [
      '/api/armament/action',
      '/api/armament/autodispatch',
      '/api/armament/health',
      '/api/armament/session',
      '/api/armament/snapshot',
      '/api/armament/stream',
      '/api/armament/targets',
      '/api/armament/update',
    ])
    for (const r of routes) assert.equal(r.auth, 'required')
    const postRoute = routes.find(r => r.path === '/api/armament/action')
    assert.equal(typeof postRoute.handler, 'function')
    assert.equal('resource' in postRoute, false)

    web = await startServer((req, res) => {
      const parsed = new URL(req.url, 'http://127.0.0.1')
      const route = routes.find(r => r.path === parsed.pathname)
      if (!route) { res.writeHead(404); res.end('not found'); return }
      route.handler(req, res)
    })

    const h = await readJson(await fetch(`${web.url}/api/armament/health`))
    assert.equal(h.status, 200)
    assert.equal(h.body.plugin, 'dsh-armament')
    assert.equal(h.body.ok, true)
    assert.equal(h.body.version, '0.7.1')

    const upd = await readJson(await fetch(`${web.url}/api/armament/update`))
    assert.equal(upd.status, 200)
    assert.equal(upd.body.plugin, 'dsh-armament')
    assert.equal(upd.body.current_version, '0.7.1')
    assert.equal(upd.body.latest_version, '')
    assert.equal(upd.body.stale, true)
    const badUpd = await readJson(await fetch(`${web.url}/api/armament/update`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ action: 'nope' }),
    }))
    assert.equal(badUpd.status, 400)
    assert.equal(badUpd.body.error, 'INVALID_PARAMS')

    const t = await readJson(await fetch(`${web.url}/api/armament/targets`))
    assert.equal(t.status, 200)
    assert.equal(t.body.targets[0].name, 'alpha-20261220')

    const s = await readJson(await fetch(`${web.url}/api/armament/snapshot?t=alpha-20261220`))
    assert.equal(s.status, 200)
    assert.equal(s.body.ok, true)
    assert.equal(s.body.snapshot.finding_counts.confirmed, 1)
    assert.equal(JSON.stringify(s.body).includes('SECRET_'), false)

    const missing = await readJson(await fetch(`${web.url}/api/armament/snapshot?t=nope`))
    assert.equal(missing.status, 404)
    assert.equal(missing.body.error, 'TARGET_UNKNOWN')

    // 一对话一项目：新对话默认未绑定，绝不自动回落到全局 current 项目。
    const unbound = await readJson(await fetch(`${web.url}/api/armament/session?session=sess-route-1`))
    assert.equal(unbound.status, 200)
    assert.equal(unbound.body.target, '')
    assert.equal(unbound.body.bound, false)
    assert.equal(unbound.body.unbound, true)
    const unboundSnap = await readJson(await fetch(`${web.url}/api/armament/snapshot?session=sess-route-1`))
    assert.equal(unboundSnap.status, 409)
    assert.equal(unboundSnap.body.error, 'NO_SESSION_PROJECT')

    // 用户在 UI 下拉显式选择已有项目后，才绑定当前对话。
    const boundRes = await readJson(await fetch(`${web.url}/api/armament/session`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ session: 'sess-route-1', target: 'alpha-20261220' }),
    }))
    assert.equal(boundRes.status, 200)
    assert.equal(boundRes.body.target, 'alpha-20261220')

    const sessionBound = await readJson(await fetch(`${web.url}/api/armament/session?session=sess-route-1`))
    assert.equal(sessionBound.status, 200)
    assert.equal(sessionBound.body.target, 'alpha-20261220')
    assert.equal(sessionBound.body.bound, true)
    const sessionSnap = await readJson(await fetch(`${web.url}/api/armament/snapshot?session=sess-route-1`))
    assert.equal(sessionSnap.status, 200)
    assert.equal(sessionSnap.body.snapshot.session_id, 'sess-route-1')
    assert.equal(sessionSnap.body.snapshot.finding_counts.confirmed, 1)

    const autoDisabled = await readJson(await fetch(`${web.url}/api/armament/autodispatch?session=sess-route-1`))
    assert.equal(autoDisabled.status, 200)
    assert.equal(autoDisabled.body.enabled, false)
    assert.equal(autoDisabled.body.target, 'alpha-20261220')
    assert.equal(autoDisabled.body.task_status, 'none')
    const autoNoSession = await readJson(await fetch(`${web.url}/api/armament/autodispatch`))
    assert.equal(autoNoSession.status, 400)
    assert.equal(autoNoSession.body.error, 'NO_SESSION')

    const getAction = await readJson(await fetch(`${web.url}/api/armament/action`))
    assert.equal(getAction.status, 405)
    assert.equal(getAction.body.error, 'METHOD_NOT_ALLOWED')

    const postAction = await readJson(await fetch(`${web.url}/api/armament/action`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ actionRef: 'bogus' }) }))
    assert.equal(postAction.status, 403)
    assert.equal(postAction.body.error, 'ACTION_REF_INVALID')

    const noRef = await readJson(await fetch(`${web.url}/api/armament/action`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }))
    assert.equal(noRef.status, 403)
    assert.equal(noRef.body.error, 'APPROVAL_REQUIRED')

    // SSE: read first event then abort.
    const controller = new AbortController()
    const streamRes = await fetch(`${web.url}/api/armament/stream?t=alpha-20261220&interval=1000`, { signal: controller.signal })
    assert.equal(streamRes.status, 200)
    assert.match(streamRes.headers.get('content-type'), /text\/event-stream/)
    const reader = streamRes.body.getReader()
    const { value } = await reader.read()
    const chunk = new TextDecoder().decode(value)
    assert.match(chunk, /event: hello/)
    controller.abort()
  } finally {
    if (web) web.server.close()
    mock.server.close()
  }
})

test('ArmamentService DSH worker write-back validates params and forwards to dashboard routes', async () => {
  const calls = []
  const { server, url } = await startServer(async (req, res) => {
    const parsed = new URL(req.url, 'http://127.0.0.1')
    let body = ''
    for await (const chunk of req) body += chunk
    calls.push({ method: req.method, path: parsed.pathname, body: body ? JSON.parse(body) : null })
    const json = (status, data) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(data)) }
    if (parsed.pathname === '/api/targets') return json(200, { ok: true, targets: [{ name: 'alpha-20261220', path: TARGET_PATH, current: true }], workspace: 'D:/fake-workspace', has_workspace: true })
    if (parsed.pathname === '/api/dsh/claim') return json(200, { ok: true, intent_id: 'I22', owner: 'dsh:worker-1', state: 'running', summary: 'I22 SQLi 复核', lease_until: '' })
    if (parsed.pathname === '/api/dsh/usage') return json(200, { ok: true, recorded: 2, budget: { intent_id: 'I22', used: 2, quota: 400 } })
    if (parsed.pathname === '/api/dsh/record') {
      const reqBody = body ? JSON.parse(body) : {}
      if (reqBody.kind === 'finding') {
        return json(200, { ok: true, intent_id: reqBody.intent_id || '', kind: 'finding', evidence_id: 'F-9', finding_id: 'F-9', evidence_ref: 'state.db#findings/F-9', graph_state: 'pending' })
      }
      return json(200, { ok: true, intent_id: reqBody.intent_id || '', kind: 'evidence', evidence_id: 'BR-1', evidence_ref: 'evidence/body/BR-1.json' })
    }
    if (parsed.pathname === '/api/dsh/finish') return json(200, { ok: true, intent_id: 'I22', state: 'done', verdict: 'confirmed', evidence_count: 1, reason: 'ok' })
    return json(404, { ok: false })
  })
  try {
    const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-dsh-'))
    const svc = new ArmamentService({ dashboardUrl: url, dataDir: dir, auditFile: join(dir, 'audit.jsonl'), logger: { warn() {} } })
    const wakeCalls = []
    svc.autoDispatch = { async notifyWorkerFinished(info) { wakeCalls.push(info); return { ok: true, delivered: 1, queued: 0 } } }
    svc.registerDshWorker({ childId: 'child-abc', name: 'agent-4', label: '短信找回测试', target: 'alpha-20261220', intentId: 'I22', sessionId: 'parent-session-1' })
    const claimed = await svc.dshClaim({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1', ttl: 900, sessionId: 'child-abc' })
    assert.equal(claimed.ok, true)
    assert.equal(claimed.owner, 'dsh:worker-1')
    assert.deepEqual(calls.find(c => c.path === '/api/dsh/claim').body, { target: TARGET_PATH, intent_id: 'I22', agent: 'dsh:worker-1', ttl: 900 })

    // DSH 默认租约 600 秒并由插件心跳续租；省略 ttl 时传 600，不再传 0（永久锁死）。
    await svc.dshClaim({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1', sessionId: 'child-abc' })
    assert.deepEqual(calls.filter(c => c.path === '/api/dsh/claim').at(-1).body, { target: TARGET_PATH, intent_id: 'I22', agent: 'dsh:worker-1', ttl: 600 })

    // DSH Worker 原生工具（pwsh/web_fetch/浏览器）发出的请求自动计入预算账本。
    const usage = await svc.noteDshUsage({ agent: 'dsh:worker-1', sessionId: 'child-abc', tool: 'dsh:pwsh', count: 2, method: 'POST', url: 'http://localhost:8080/api/login', status: 200, note: 'DSH pwsh 发包估算' })
    assert.equal(usage.ok, true)
    const usageCall = calls.filter(c => c.path === '/api/dsh/usage').at(-1)
    assert.deepEqual(usageCall.body, {
      target: TARGET_PATH, intent_id: 'I22', agent: 'dsh:worker-1', count: 2, method: 'POST',
      url: 'http://localhost:8080/api/login', status: 200, via: 'dsh:pwsh', note: 'DSH pwsh 发包估算',
    })
    // 未 claim 的 Worker 不能把请求记到别人意图上。
    const unclaimed = svc.registerDshWorker({ childId: 'child-xyz', name: 'agent-5', label: '未领取', target: 'alpha-20261220', intentId: 'I23', sessionId: 'parent-session-2' })
    assert.ok(unclaimed.id)
    const skipped = await svc.noteDshUsage({ agent: 'dsh:worker-2', sessionId: 'child-xyz', tool: 'dsh:pwsh', count: 1 })
    assert.equal(skipped.skipped, 'no-claimed-intent')

    const recorded = await svc.dshRecord({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1', kind: 'evidence', payload: { title: '时间盲注证据', summary: 'SLEEP 延迟验证', url: 'http://localhost:8081/api/products' } })
    assert.equal(recorded.evidence_ref, 'evidence/body/BR-1.json')
    const recordCall = calls.find(c => c.path === '/api/dsh/record')
    assert.equal(recordCall.body.payload.title, '时间盲注证据')
    assert.equal(recordCall.body.agent_pid, process.pid)

    // kind=finding 进入待复核候选：服务端强制 open_proof_gap，Router 可省略 intent_id。
    const finding = await svc.dshRecord({
      target: 'alpha-20261220',
      intentId: '',
      agent: 'dsh:router-1',
      kind: 'find',
      payload: { title: '支付签名可伪造', summary: '伪造 sign 支付成功', status: 'confirmed', category: 'business-logic', evidence_refs: ['evidence/body/BR-1.json'] },
    })
    assert.equal(finding.kind, 'finding')
    assert.equal(finding.finding_id, 'F-9')
    const findingCall = calls.filter(c => c.path === '/api/dsh/record').at(-1)
    assert.equal(findingCall.body.intent_id, '')
    assert.equal(findingCall.body.agent_pid, process.pid)
    assert.equal(findingCall.body.payload.status, 'open_proof_gap')
    assert.deepEqual(findingCall.body.payload.evidence, ['evidence/body/BR-1.json'])
    assert.equal('evidence_refs' in findingCall.body.payload, false)

    const finished = await svc.dshFinish({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1', sessionId: 'child-abc', state: 'done', verdict: 'confirmed', reason: '已复核', evidence: ['evidence/body/BR-1.json'] })
    assert.equal(finished.state, 'done')
    assert.equal(finished.evidence_count, 1)
    assert.equal(finished.router_wake.delivered, 1)
    assert.equal(wakeCalls.length, 1)
    assert.equal(wakeCalls[0].sessionId, 'parent-session-1')
    assert.equal(wakeCalls[0].target, 'alpha-20261220')
    assert.equal(wakeCalls[0].worker.name, 'agent-4')
    assert.equal(wakeCalls[0].worker.intent_id, 'I22')
    assert.equal(wakeCalls[0].worker.state, 'done')

    // 模型无法伪造非法 owner / intent / path；非法调用必须在发请求前被拒绝。
    const before = calls.length
    await assert.rejects(() => svc.dshClaim({ target: 'alpha-20261220', intentId: 'I22', agent: 'worker-1' }), (e) => e.code === 'INVALID_PARAMS')
    await assert.rejects(() => svc.dshRecord({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1', kind: 'weird', payload: { title: 'x', summary: 'y' } }), (e) => e.code === 'INVALID_PARAMS')
    await assert.rejects(() => svc.dshRecord({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1', kind: 'evidence', payload: { title: 'x' } }), (e) => e.code === 'INVALID_PARAMS')
    await assert.rejects(() => svc.dshFinish({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1', state: 'done', verdict: 'confirmed', evidence: ['../secret'] }), (e) => e.code === 'INVALID_PARAMS')
    await assert.rejects(() => svc.dshVerifyFinding({ target: 'alpha-20261220', findingId: 'F-9', result: 'confirm', evidence: ['/abs/path'] }), (e) => e.code === 'INVALID_PARAMS')
    assert.equal(calls.length, before)

    const svcOff = new ArmamentService({ dashboardUrl: url, allowControl: false })
    await assert.rejects(() => svcOff.dshClaim({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1' }), (e) => e.code === 'CONTROL_DISABLED')
  } finally {
    server.close()
  }
})

test('per-conversation binding isolates Armament target and DSH Worker list', async () => {
  const betaPath = 'D:/fake-workspace/beta-20261220'
  const { server, url } = await startServer(async (req, res) => {
    const parsed = new URL(req.url, 'http://127.0.0.1')
    const json = (status, data) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(data)) }
    if (parsed.pathname === '/api/targets') {
      return json(200, {
        ok: true,
        targets: [
          { name: 'alpha-20261220', path: TARGET_PATH, current: true },
          { name: 'beta-20261220', path: betaPath, current: false },
        ],
        workspace: 'D:/fake-workspace',
        has_workspace: true,
      })
    }
    if (parsed.pathname === '/api/snapshot') {
      const snap = fakeSnapshot()
      const isBeta = parsed.searchParams.get('t') === betaPath
      snap.project.name = isBeta ? 'beta-20261220' : 'alpha-20261220'
      return json(200, snap)
    }
    return json(404, { ok: false })
  })
  try {
    const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-bind-'))
    const bindingsFile = join(dir, 'session-bindings.json')
    const svc = new ArmamentService({ dashboardUrl: url, cacheMs: 10, bindingsFile, logger: { warn() {} } })

    // 新对话默认未绑定：不继承全局 current（alpha），也不能解析任何目标。
    const first = await svc.sessionInfo('session-a')
    assert.equal(first.target, '')
    assert.equal(first.bound, false)
    assert.equal(first.unbound, true)
    assert.equal(first.auto_bound, false)
    await assert.rejects(
      () => svc.resolveTarget('', { sessionId: 'session-a' }),
      (e) => e instanceof BridgeError && e.code === 'NO_SESSION_PROJECT' && e.status === 409,
    )
    await assert.rejects(
      () => svc.snapshot('', { sessionId: 'session-a' }),
      (e) => e.code === 'NO_SESSION_PROJECT',
    )
    // 首次访问未绑定不会偷偷写 binding 文件。
    let rawBindings = ''
    try { rawBindings = await readFile(bindingsFile, 'utf8') } catch {}
    assert.equal(rawBindings.includes('session-a'), false)

    // 显式绑定后只影响当前对话，另一个对话仍保持未绑定。
    const moved = await svc.bindSession('session-a', 'beta-20261220')
    assert.equal(moved.target, 'beta-20261220')
    assert.equal((await svc.resolveTarget('', { sessionId: 'session-a' })).name, 'beta-20261220')
    await assert.rejects(
      () => svc.resolveTarget('', { sessionId: 'session-b' }),
      (e) => e.code === 'NO_SESSION_PROJECT',
    )
    const boundB = await svc.bindSession('session-b', 'alpha-20261220')
    assert.equal(boundB.target, 'alpha-20261220')
    assert.equal((await svc.resolveTarget('', { sessionId: 'session-b' })).name, 'alpha-20261220')

    // 绑定持久化：重建服务后仍然记得每个会话的项目。
    const svc2 = new ArmamentService({ dashboardUrl: url, cacheMs: 10, bindingsFile, logger: { warn() {} } })
    assert.equal(await svc2.getSessionBinding('session-a'), 'beta-20261220')
    assert.equal(await svc2.getSessionBinding('session-b'), 'alpha-20261220')

    // 每个对话的快照只看到自己派出的 DSH Worker。
    svc.registerDshWorker({ childId: 'child-a', name: 'worker-a', label: 'A', target: 'beta-20261220', intentId: '', sessionId: 'session-a' })
    svc.registerDshWorker({ childId: 'child-b', name: 'worker-b', label: 'B', target: 'alpha-20261220', intentId: '', sessionId: 'session-b' })
    const snapA = await svc.snapshot('', { sessionId: 'session-a' })
    const snapB = await svc.snapshot('', { sessionId: 'session-b' })
    assert.equal(snapA.target_name, 'beta-20261220')
    assert.deepEqual(snapA.dsh_workers.map(w => w.name), ['worker-a'])
    assert.equal(snapB.target_name, 'alpha-20261220')
    assert.deepEqual(snapB.dsh_workers.map(w => w.name), ['worker-b'])
  } finally {
    server.close()
  }
})

test('createProject bootstraps an isolated project for one conversation and binds only it', async () => {
  const { server, url, root, workspace, armDir, logFile, bindingsFile, auditFile } = await setupCreateEnv()
  try {
    const svc = new ArmamentService({
      dashboardUrl: url, cacheMs: 10, bindingsFile, auditFile,
      frameworkDir: armDir, pythonPath: process.execPath, verifyPythonVersion: false, projectTimeoutMs: 15000,
      logger: { warn() {} },
    })
    const created = await svc.createProject({
      sessionId: 'sess-new',
      name: 'demo-app-20261220',
      displayName: '示例应用黑盒测试',
      scope: 'http://localhost:8080/',
      objective: '对本地 8080 示例应用做独立黑盒测试；允许修改类操作；禁止读源码与 /vuln。',
      lab: true,
      allowWrite: true,
      scheme: 'http',
      workers: 2,
    })
    assert.equal(created.ok, true)
    assert.equal(created.base_name, 'demo-app-20261220')
    assert.equal(created.target, '示例应用黑盒测试')
    assert.deepEqual(created.scope, ['localhost:8080'])
    assert.equal(created.lab, true)
    assert.equal(created.allow_write, true)
    assert.equal(created.workers, 2)
    assert.ok(created.path.endsWith('demo-app-20261220'))

    // 只绑定当前对话：新对话已绑定，其他对话仍然未绑定。
    const mine = await svc.sessionInfo('sess-new')
    assert.equal(mine.bound, true)
    assert.equal(mine.target, '示例应用黑盒测试')
    const other = await svc.sessionInfo('sess-other')
    assert.equal(other.bound, false)
    assert.equal(other.target, '')
    await assert.rejects(() => svc.resolveTarget('', { sessionId: 'sess-other' }), (e) => e.code === 'NO_SESSION_PROJECT')

    // 项目目录与 target.json 已创建，并带中文 display_name。
    const targetJson = JSON.parse(await readFile(join(created.path, 'target.json'), 'utf8'))
    assert.equal(targetJson.display_name, '示例应用黑盒测试')
    assert.equal(targetJson.name, 'demo-app-20261220')

    // mission bootstrap 参数正确：scope/lab/allow-write/objective/workers。
    const calls = (await readFile(logFile, 'utf8')).trim().split('\n').map(line => JSON.parse(line))
    const bootstrap = calls.find(argv => argv.includes('mission') && argv.includes('bootstrap'))
    assert.ok(bootstrap)
    assert.ok(bootstrap.includes('--lab'))
    assert.ok(bootstrap.includes('--allow-write'))
    assert.ok(bootstrap.includes('--brief'))
    assert.equal(bootstrap[bootstrap.indexOf('--scheme') + 1], 'http')
    assert.equal(bootstrap[bootstrap.indexOf('--workers') + 1], '2')
    assert.equal(bootstrap[bootstrap.indexOf('--scope') + 1], 'localhost:8080')
    assert.match(bootstrap[bootstrap.indexOf('--objective') + 1], /独立黑盒测试/)

    // 重复创建同名项目被拒绝，不覆盖旧项目。
    await assert.rejects(
      () => svc.createProject({ sessionId: 'sess-new', name: 'demo-app-20261220', scope: 'localhost:8080', objective: '重复' }),
      (e) => e.code === 'TARGET_EXISTS',
    )
    // 非回环地址不允许 lab 模式；非法 slug 被拒绝。
    await assert.rejects(
      () => svc.createProject({ sessionId: 'sess-new', name: 'bad-lab', scope: 'example.com:443', objective: 'x', lab: true }),
      (e) => e.code === 'INVALID_PARAMS' && /lab/.test(e.message),
    )
    await assert.rejects(
      () => svc.createProject({ sessionId: 'sess-new', name: '中文项目', scope: 'localhost:8080', objective: 'x' }),
      (e) => e.code === 'INVALID_PARAMS',
    )
    assert.ok(root && workspace)
  } finally {
    server.close()
  }
})

test('createIntent passes the Planner role gate, creates a claimable intent, and never leaks role tokens', async () => {
  const { server, url, armDir, logFile, bindingsFile, auditFile } = await setupCreateEnv()
  try {
    const svc = new ArmamentService({
      dashboardUrl: url, cacheMs: 10, bindingsFile, auditFile,
      frameworkDir: armDir, pythonPath: process.execPath, verifyPythonVersion: false, projectTimeoutMs: 15000,
      logger: { warn() {} },
    })
    await svc.createProject({ sessionId: 'sess-new', name: 'pay-lab-20261220', scope: 'localhost:8080', objective: '黑盒测试', allowWrite: true })

    // 未绑定的其他对话不能创建意图。
    await assert.rejects(
      () => svc.createIntent({ sessionId: 'sess-other', summary: 'x', details: 'y' }),
      (e) => e.code === 'NO_SESSION_PROJECT',
    )

    const out = await svc.createIntent({
      sessionId: 'sess-new',
      summary: '初始侦察：枚举本地靶场入口与页面',
      details: '访问 http://localhost:8080/ 首页与 robots.txt，记录状态码与页面结构；只读探测。',
      directions: '首页与 robots 枚举\n常见目录与入口探测',
      acceptance: '产出入口清单与技术栈判断',
      why: '新项目冷启动需要先摸清攻击面',
      falsify: '首页与常见入口均不可访问则记为阻塞',
      testClass: 'recon-web',
      priority: 7,
      budget: 150,
    })
    assert.equal(out.ok, true)
    assert.equal(out.target, 'pay-lab-20261220')
    assert.equal(out.id, 'intent-test123456')
    assert.equal(out.state, 'open')
    assert.equal(out.budget, 150)
    assert.equal(out.priority, 7)
    assert.equal(out.test_class, 'recon-web')

    // 角色上岗顺序：Worker-1、Verifier 先拿到收据，最后刷新 Planner 并 dispatch。
    const calls = (await readFile(logFile, 'utf8')).trim().split('\n').map(line => JSON.parse(line))
    const rotates = calls.filter(argv => argv.includes('rotate')).map(argv => argv[argv.lastIndexOf('--role') + 1])
    assert.deepEqual(rotates.slice(-3), ['Worker-1', 'Verifier', 'Planner'])
    const dispatch = calls.find(argv => argv.includes('dispatch'))
    assert.ok(dispatch)
    assert.equal(dispatch[dispatch.indexOf('--summary') + 1], '初始侦察：枚举本地靶场入口与页面')
    assert.equal(dispatch[dispatch.indexOf('--budget') + 1], '150')
    assert.equal(dispatch[dispatch.indexOf('--priority') + 1], '7')
    assert.equal(dispatch[dispatch.indexOf('--test-class') + 1], 'recon-web')
    assert.ok(dispatch.includes('--cold-start'))
    const dirIndex = dispatch.indexOf('--directions')
    assert.deepEqual(dispatch.slice(dirIndex + 1, dirIndex + 3), ['首页与 robots 枚举', '常见目录与入口探测'])

    // 敏感 token 不出现在返回值、审计日志与错误信息里。
    assert.equal(JSON.stringify(out).includes('FAKE_TOKEN'), false)
    assert.equal((await readFile(auditFile, 'utf8')).includes('FAKE_TOKEN'), false)

    process.env.FAKE_FAIL_INTENT = '1'
    try {
      await assert.rejects(
        () => svc.createIntent({ sessionId: 'sess-new', summary: '失败重试测试', details: '触发 ROLE_NOT_READY 重试' }),
        (e) => e.code === 'INTENT_CREATE_FAILED'
          && !String(e.message).includes('FAKE_TOKEN')
          && !String(e.message).includes('FAKE_TOKEN_PLACEHOLDER')
          && /REDACTED|ROLE_NOT_READY|missing Worker/.test(String(e.message)),
      )
    } finally {
      delete process.env.FAKE_FAIL_INTENT
    }
  } finally {
    server.close()
  }
})

async function setupCreateEnv() {
  const root = await mkdtemp(join(tmpdir(), 'dsh-arm-create-'))
  const workspace = join(root, 'targets')
  const armDir = join(root, 'Armament')
  await mkdir(workspace, { recursive: true })
  await mkdir(armDir, { recursive: true })
  const logFile = join(root, 'calls.jsonl')
  const bindingsFile = join(root, 'bindings.json')
  const auditFile = join(root, 'audit.jsonl')
  const bodyPath = join(armDir, 'body.py')
  const fakeBody = `
const fs = require('node:fs')
const path = require('node:path')
const argv = process.argv.slice(2)
fs.appendFileSync(process.env.FAKE_LOG, JSON.stringify(argv) + '\\n')
const target = argv[argv.indexOf('--target') + 1] || ''
if (argv.includes('mission') && argv.includes('bootstrap')) {
  fs.mkdirSync(target, { recursive: true })
  fs.writeFileSync(path.join(target, 'target.json'), JSON.stringify({ name: path.basename(target), lab: argv.includes('--lab'), allow_write: argv.includes('--allow-write') }, null, 2))
  console.log(JSON.stringify({ ok: true, schema: 'mission-bootstrap/v1' }))
} else if (argv.includes('status')) {
  console.log(JSON.stringify({ ok: true, workers: ['Worker-1', 'Worker-2'] }))
} else if (argv.includes('rotate')) {
  const role = argv[argv.lastIndexOf('--role') + 1]
  console.log(JSON.stringify({ ok: true, card: { must_run: [process.execPath, __filename, '--target', target, '--role', role, 'role', 'hello'] } }))
} else if (argv.includes('hello')) {
  const role = argv[argv.lastIndexOf('--role') + 1]
  console.log(JSON.stringify({ ok: true, agent: role.toLowerCase(), token: 'FAKE_TOKEN_' + role + '_0123456789' }))
} else if (argv.includes('dispatch')) {
  if (process.env.FAKE_FAIL_INTENT === '1') {
    console.log(JSON.stringify({ ok: false, code: 'ROLE_NOT_READY', reason: 'missing Worker' }))
    process.exit(1)
  }
  console.log(JSON.stringify({ ok: true, schema: 'body-intent-dispatch/v1', node: { id: 'intent-test123456', state: 'open' } }))
} else {
  console.log(JSON.stringify({ ok: false, reason: 'unknown command' }))
  process.exit(2)
}
`
  await writeFile(bodyPath, fakeBody, 'utf8')
  const { server, url } = await startServer(async (req, res) => {
    const parsed = new URL(req.url, 'http://127.0.0.1')
    const json = (status, data) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(data)) }
    if (parsed.pathname === '/api/targets') {
      const { readdirSync, readFileSync, existsSync } = await import('node:fs')
      const targets = []
      for (const entry of readdirSync(workspace, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue
        const targetFile = join(workspace, entry.name, 'target.json')
        if (!existsSync(targetFile)) continue
        const raw = JSON.parse(readFileSync(targetFile, 'utf8'))
        targets.push({
          name: raw.display_name || raw.name || entry.name,
          base_name: raw.name || entry.name,
          path: join(workspace, entry.name),
          current: targets.length === 0,
          status: 'running',
          lab: raw.lab ? 'lab' : '',
        })
      }
      return json(200, { ok: true, targets, workspace, has_workspace: true })
    }
    return json(404, { ok: false })
  })
  // 假 body.py 由 node 执行，通过环境变量记录调用轨迹。
  process.env.FAKE_LOG = logFile
  return { server, url, root, workspace, armDir, logFile, bindingsFile, auditFile }
}

function makeFakeAutoSchedule() {
  const seq = { n: 0 }
  const tasks = new Map()
  const submits = []
  return {
    tasks,
    submits,
    async create(req, actor) {
      const id = `sched-auto-${++seq.n}`
      const entry = {
        id,
        kind: 'every',
        title: req.title,
        prompt: req.prompt,
        everySeconds: req.timing.every_seconds,
        scheduledAt: new Date(Date.now() + 86_400_000).toISOString(),
        target: req.target,
        status: 'active',
        involvedSessionIds: [actor],
      }
      tasks.set(id, entry)
      return { ...entry }
    },
    async view({ id }) {
      const task = tasks.get(id)
      return task ? { ...task } : { id, code: 'schedule_not_found' }
    },
    async edit(req) {
      if (req.action === 'delete') {
        if (!tasks.has(req.id)) return { id: req.id, code: 'schedule_not_found' }
        tasks.delete(req.id)
        return { id: req.id, deleted: true }
      }
      const task = tasks.get(req.id)
      if (!task) return { id: req.id, code: 'schedule_not_found' }
      const patch = req.patch || {}
      const next = {
        ...task,
        ...(patch.title !== undefined ? { title: patch.title } : {}),
        ...(patch.prompt !== undefined ? { prompt: patch.prompt } : {}),
        ...(patch.timing ? { everySeconds: patch.timing.every_seconds } : {}),
        ...(patch.target ? { target: patch.target } : {}),
        ...(patch.active !== undefined ? { status: patch.active ? 'active' : 'paused' } : {}),
      }
      tasks.set(req.id, next)
      return { ...next }
    },
    async submit(id, candidate) {
      const task = tasks.get(id)
      if (!task) {
        const error = new Error('Automation task does not exist.')
        error.code = 'SOURCE_TASK_UNAVAILABLE'
        throw error
      }
      if (task.status !== 'active') {
        const error = new Error('Automation task is not active.')
        error.code = 'SOURCE_TASK_INACTIVE'
        throw error
      }
      submits.push({ id, candidate })
    },
  }
}

function makeFakeAutoService() {
  const state = {
    target: 'alpha-20261220',
    intents: [
      { id: 'I22', status: 'proposed', status_cn: '待领取', owner: '', summary: 'I22 SQLi 复核', priority: 3, test_class: 'sqli' },
    ],
    workers: [],
    bindings: new Map(),
  }
  const service = {
    state,
    async resolveTarget(rawTarget, { sessionId } = {}) {
      const name = rawTarget || state.bindings.get(sessionId) || state.target
      return { name, path: TARGET_PATH }
    },
    async getSessionBinding(sessionId) {
      return state.bindings.get(sessionId) || ''
    },
    async snapshot(rawTarget, { sessionId } = {}) {
      return {
        target_name: rawTarget || state.target,
        session_id: sessionId || '',
        intents: state.intents.map(i => ({ ...i })),
        dsh_workers: service.listDshWorkers(rawTarget, sessionId),
      }
    },
    listDshWorkers() {
      return state.workers.filter(w => w.status === 'running').map(w => ({ ...w }))
    },
    async _audit() {},
  }
  return service
}

test('AutoDispatchManager creates a Schedule task, gates wake-ups on claimable intents, and persists per-session state', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-auto-'))
  const file = join(dir, 'auto-dispatch.json')
  const service = makeFakeAutoService()
  const schedule = makeFakeAutoSchedule()
  const manager = new AutoDispatchManager({ service, getSchedule: () => schedule, file, logger: { warn() {} } })

  assert.equal(isClaimableIntent({ status: 'proposed', owner: '' }), true)
  assert.equal(isClaimableIntent({ status: 'proposed', owner: 'x' }), false)
  assert.equal(isClaimableIntent({ status: 'done', owner: '' }), false)

  const initial = await manager.status('sess-auto-1', { withState: true })
  assert.equal(initial.enabled, false)
  assert.equal(initial.task_status, 'none')
  assert.equal(initial.pending_count, 1)

  const enabled = await manager.enable('sess-auto-1', { intervalSeconds: 60, maxWorkers: 2 })
  assert.equal(enabled.enabled, true)
  assert.equal(enabled.target, 'alpha-20261220')
  assert.equal(enabled.task_status, 'active')
  assert.equal(enabled.pending_count, 1)
  assert.equal(schedule.tasks.size, 1)
  const firstTask = [...schedule.tasks.values()][0]
  assert.equal(firstTask.target.kind, 'session')
  assert.equal(firstTask.target.sessionId, 'sess-auto-1')
  assert.equal(firstTask.everySeconds, 86400)
  assert.match(firstTask.prompt, /Armament 自动派单/)
  assert.match(firstTask.prompt, /armament_worker_run/)
  assert.equal(enabled.schedule_id, firstTask.id)

  // 重复 enable 更新同一个任务，不重复创建。
  await manager.enable('sess-auto-1', { intervalSeconds: 120, maxWorkers: 2 })
  assert.equal(schedule.tasks.size, 1)
  assert.equal((await manager.status('sess-auto-1')).interval_seconds, 120)

  // 有待领取意图且空闲 -> 投递一次观测。
  await manager.tick()
  assert.equal(schedule.submits.length, 1)
  const observation = JSON.parse(schedule.submits[0].candidate.text)
  assert.equal(observation.target, 'alpha-20261220')
  assert.equal(observation.slots, 2)
  assert.deepEqual(observation.claimable_intents.map(i => i.id), ['I22'])

  // 节流期内不重复唤醒。
  await manager.tick()
  assert.equal(schedule.submits.length, 1)

  // 节流期结束：I22 已有运行 Worker，只派新出现的 I23，并按空位裁剪。
  const fs = await import('node:fs/promises')
  const saved = JSON.parse(await readFile(file, 'utf8'))
  saved.sessions['sess-auto-1'].last_wake_at = new Date(Date.now() - 180_000).toISOString()
  await fs.writeFile(file, JSON.stringify(saved), 'utf8')
  const manager2 = new AutoDispatchManager({ service, getSchedule: () => schedule, file, logger: { warn() {} } })
  service.state.intents.push({ id: 'I23', status: 'proposed', status_cn: '待领取', owner: '', summary: 'I23 越权复核', priority: 5, test_class: 'idor' })
  service.state.workers.push({ id: 'child-1', name: 'worker-i22', status: 'running', intent_id: 'I22' })
  await manager2.tick()
  assert.equal(schedule.submits.length, 2)
  const second = JSON.parse(schedule.submits[1].candidate.text)
  assert.equal(second.slots, 1)
  assert.deepEqual(second.claimable_intents.map(i => i.id), ['I23'])

  // 并发已满 -> 不再唤醒。
  const saved2 = JSON.parse(await readFile(file, 'utf8'))
  saved2.sessions['sess-auto-1'].last_wake_at = new Date(Date.now() - 180_000).toISOString()
  await fs.writeFile(file, JSON.stringify(saved2), 'utf8')
  const manager3 = new AutoDispatchManager({ service, getSchedule: () => schedule, file, logger: { warn() {} } })
  service.state.workers.push({ id: 'child-2', name: 'worker-i23', status: 'running', intent_id: 'I23' })
  await manager3.tick()
  assert.equal(schedule.submits.length, 2)

  // 关闭 -> 删除 Schedule 任务并持久化 disabled。
  const disabled = await manager3.disable('sess-auto-1')
  assert.equal(disabled.enabled, false)
  assert.equal(disabled.schedule_id, '')
  assert.equal(disabled.task_status, 'none')
  assert.equal(schedule.tasks.size, 0)
  const persisted = JSON.parse(await readFile(file, 'utf8'))
  assert.equal(persisted.sessions['sess-auto-1'].enabled, false)
})

test('AutoDispatchManager stops auto-dispatch when its underlying Schedule task is deleted', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-auto-missing-'))
  const service = makeFakeAutoService()
  const schedule = makeFakeAutoSchedule()
  const manager = new AutoDispatchManager({ service, getSchedule: () => schedule, file: join(dir, 'auto-dispatch.json'), logger: { warn() {} } })
  const enabled = await manager.enable('sess-auto-2', {})
  schedule.tasks.delete(enabled.schedule_id)
  await manager.tick()
  const after = await manager.status('sess-auto-2')
  assert.equal(after.enabled, false)
  assert.equal(after.schedule_id, '')
  assert.match(after.last_error, /定时任务已被删除/)
  assert.equal(schedule.submits.length, 0)
})

test('AutoDispatchManager wakes Router immediately on worker finish, coalesces while busy, and updates task prompt', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-auto-finish-'))
  const service = makeFakeAutoService()
  const schedule = makeFakeAutoSchedule()
  const originalSubmit = schedule.submit.bind(schedule)
  let busy = true
  schedule.submit = async (id, candidate) => {
    if (busy) {
      const error = new Error('Task is busy')
      error.code = 'SOURCE_TASK_BUSY'
      throw error
    }
    return originalSubmit(id, candidate)
  }
  const manager = new AutoDispatchManager({ service, getSchedule: () => schedule, file: join(dir, 'auto-dispatch.json'), logger: { warn() {} } })
  const enabled = await manager.enable('sess-finish-1', { intervalSeconds: 60, maxWorkers: 3 })

  // Router 当前正在忙：收尾事件先排队，不丢；随后立即 flush 投递。
  const queued = await manager.notifyWorkerFinished({
    sessionId: 'sess-finish-1',
    target: 'alpha-20261220',
    worker: { name: 'agent-4', child_id: 'child-4', intent_id: 'I24', state: 'done', verdict: 'confirmed', reason: '短信流程完成', evidence_count: 2 },
  })
  assert.equal(queued.ok, true)
  assert.equal(queued.delivered, 0)
  assert.equal(queued.queued, 1)
  assert.equal(schedule.submits.length, 0)
  busy = false
  const flushed = await manager._flushFinishWake('sess-finish-1')
  assert.equal(flushed.delivered, 1)
  assert.equal(schedule.submits.length, 1)
  const observation = JSON.parse(schedule.submits[0].candidate.text)
  assert.equal(observation.event, 'worker_finished')
  assert.equal(observation.workers.length, 1)
  assert.equal(observation.workers[0].name, 'agent-4')
  assert.equal(observation.workers[0].intent_id, 'I24')
  assert.equal(observation.workers[0].verdict, 'confirmed')
  assert.equal(observation.slots, 3)
  assert.match(observation.instruction, /不要等待其他/)

  // 多个 Worker 连续收尾：忙碌期间合并成一批，一次唤醒处理多个。
  busy = true
  await manager.notifyWorkerFinished({ sessionId: 'sess-finish-1', worker: { name: 'agent-5', intent_id: 'I25', state: 'done' } })
  await manager.notifyWorkerFinished({ sessionId: 'sess-finish-1', worker: { name: 'agent-6', intent_id: 'I26', state: 'blocked' } })
  busy = false
  const merged = await manager._flushFinishWake('sess-finish-1')
  assert.equal(merged.delivered, 2)
  const batch = JSON.parse(schedule.submits[1].candidate.text)
  assert.deepEqual(batch.workers.map(w => w.name), ['agent-5', 'agent-6'])

  // 新提示词覆盖 worker_finished 事件，并要求不等待其他 Worker。
  const task = schedule.tasks.get(enabled.schedule_id)
  assert.match(task.prompt, /worker_finished/)
  assert.match(task.prompt, /不要等待其他正在运行的 Worker/)
  assert.match(task.prompt, /继续创建\/派发下一批意图/)

  // 目标切换同步（此前遗留的坏引用一并修复）。
  const synced = await manager.syncTarget('sess-finish-1', 'beta-20261220')
  assert.equal(synced.target, 'beta-20261220')
  assert.match(schedule.tasks.get(enabled.schedule_id).title, /beta-20261220/)
})

function makeTarGz(topDir, files) {
  const entries = []
  const dirs = new Set()
  for (const rel of Object.keys(files)) {
    const parts = rel.split('/')
    for (let i = 1; i < parts.length; i += 1) dirs.add(parts.slice(0, i).join('/') + '/')
  }
  const writeHeader = (name, size, type) => {
    const header = Buffer.alloc(512)
    header.write(name, 0, 100, 'utf8')
    header.write(type === '5' ? '0000755\0' : '0000644\0', 100, 8, 'ascii')
    header.write('0000000\0', 108, 8, 'ascii')
    header.write('0000000\0', 116, 8, 'ascii')
    header.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
    header.write(Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0', 136, 12, 'ascii')
    header.write('        ', 148, 8, 'ascii')
    header.write(type, 156, 1, 'ascii')
    header.write('ustar\0', 257, 6, 'ascii')
    header.write('00', 263, 2, 'ascii')
    let sum = 0
    for (let i = 0; i < 512; i += 1) sum += header[i]
    header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
    return header
  }
  for (const dir of [...dirs].sort()) entries.push(writeHeader(`${topDir}/${dir}`, 0, '5'))
  for (const [rel, content] of Object.entries(files)) {
    const data = Buffer.from(String(content))
    entries.push(writeHeader(`${topDir}/${rel}`, data.length, '0'))
    entries.push(data)
    const pad = (512 - (data.length % 512)) % 512
    if (pad) entries.push(Buffer.alloc(pad))
  }
  entries.push(Buffer.alloc(1024))
  return gzipSync(Buffer.concat(entries))
}

const UPDATER_REQUIRED_FILES = [
  'index.js', 'client.js', 'service.js', 'updater.js', 'dashboard_host.js',
  'body.py', 'dashboard/server.py', 'cordis.patch.yml',
]

async function writePackageFixture(dir, version, marker) {
  await mkdir(dir, { recursive: true })
  const pkg = {
    name: 'dsh-armament',
    version,
    repository: { type: 'git', url: 'https://github.com/dami-rice/Armament-dsh.git' },
  }
  await writeFile(join(dir, 'package.json'), JSON.stringify(pkg), 'utf8')
  for (const rel of UPDATER_REQUIRED_FILES) {
    const file = join(dir, rel)
    await mkdir(dirname(file), { recursive: true })
    await writeFile(file, `${marker}:${rel}`, 'utf8')
  }
}

test('updater helpers: semver comparison and GitHub repository parsing', () => {
  assert.equal(compareSemver('0.6.0', '0.5.0'), 1)
  assert.equal(compareSemver('0.6.0', '0.6.0'), 0)
  assert.equal(compareSemver('0.6.0', '0.7.0'), -1)
  assert.equal(compareSemver('0.6.0-beta.1', '0.6.0'), -1)
  assert.equal(compareSemver('v1.2.3', '1.2.3'), 0)
  assert.equal(parseGitHubRepo('https://github.com/dami-rice/Armament-dsh.git').slug, 'dami-rice/Armament-dsh')
  assert.equal(parseGitHubRepo('git@github.com:dami-rice/Armament-dsh.git').slug, 'dami-rice/Armament-dsh')
  assert.equal(parseGitHubRepo('dami-rice/Armament-dsh').slug, 'dami-rice/Armament-dsh')
  assert.equal(parseGitHubRepo('https://example.com/dami-rice/Armament-dsh'), null)
})

test('extractChangelogSection parses target version heading, date and notes', () => {
  const markdown = [
    '# 更新日志',
    '',
    '## DSH 插件 0.7.01：不应匹配（2026-12-23）',
    '- 错误内容',
    '',
    '## DSH 插件 0.7.0：更新确认弹窗与升级摘要（2026-12-21）',
    '',
    '- **更新弹窗**：展示 `CHANGELOG` 摘要与[链接](https://example.com)。',
    '- 修复问题',
    '',
    '## DSH 插件 0.6.2：旧版本（2026-12-21）',
    '- 旧内容',
  ].join('\n')
  const parsed = extractChangelogSection(markdown, '0.7.0')
  assert.equal(parsed.title, '更新确认弹窗与升级摘要')
  assert.equal(parsed.date, '2026-12-21')
  assert.deepEqual(parsed.notes, ['更新弹窗：展示 CHANGELOG 摘要与链接。', '修复问题'])
  assert.deepEqual(extractChangelogSection(markdown, '9.9.9'), { title: '', date: '', notes: [] })
})

test('PluginUpdater checks latest version via GitHub API and never stores the token', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-update-check-'))
  const packageRoot = join(dir, 'dsh-armament')
  const dataDir = join(dir, 'data')
  await writePackageFixture(packageRoot, '0.6.0', 'old')
  const calls = []
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url: String(url), auth: init.headers?.authorization || '' })
    if (String(url).includes('/contents/package.json')) {
      return new Response(JSON.stringify({ name: 'dsh-armament', version: '0.7.0' }), { status: 200 })
    }
    if (String(url).includes('/contents/CHANGELOG.md')) {
      return new Response([
        '## DSH 插件 0.7.0：测试更新摘要（2026-12-22）',
        '',
        '- **新功能**：升级确认弹窗。',
        '- 修复已知问题。',
        '',
        '## DSH 插件 0.6.2：旧版本（2026-12-21）',
        '- 旧内容',
      ].join('\n'), { status: 200 })
    }
    return new Response('not found', { status: 404 })
  }
  const updater = new PluginUpdater({
    packageRoot,
    dataDir,
    token: 'TEST_TOKEN_MUST_NOT_LEAK',
    fetchImpl,
    now: () => Date.parse('2026-12-21T00:00:00Z'),
    checkTtlMs: 60000,
  })
  const before = await updater.status()
  assert.equal(before.current_version, '0.6.0')
  assert.equal(before.latest_version, '')
  assert.equal(before.stale, true)

  const after = await updater.check()
  assert.equal(calls.length, 2)
  assert.equal(calls[0].auth, 'Bearer TEST_TOKEN_MUST_NOT_LEAK')
  assert.match(calls[0].url, /https:\/\/api\.github\.com\/repos\/dami-rice\/Armament-dsh\/contents\/package\.json\?ref=main/)
  assert.match(calls[1].url, /https:\/\/api\.github\.com\/repos\/dami-rice\/Armament-dsh\/contents\/CHANGELOG\.md\?ref=main/)
  assert.equal(calls[1].auth, 'Bearer TEST_TOKEN_MUST_NOT_LEAK')
  assert.equal(after.current_version, '0.6.0')
  assert.equal(after.latest_version, '0.7.0')
  assert.equal(after.update_available, true)
  assert.equal(after.can_update, true)
  assert.equal(after.phase, 'available')
  assert.equal(after.stale, false)
  assert.equal(after.release_title, '测试更新摘要')
  assert.equal(after.release_date, '2026-12-22')
  assert.deepEqual(after.release_notes, ['新功能：升级确认弹窗。', '修复已知问题。'])
  assert.match(after.release_url, /https:\/\/github\.com\/dami-rice\/Armament-dsh\/blob\/main\/CHANGELOG\.md/)
  assert.ok(Array.isArray(after.upgrade_summary) && after.upgrade_summary.some(line => line.includes('备份')))

  const saved = await readFile(join(dataDir, 'plugin-update.json'), 'utf8')
  assert.match(saved, /0\.7\.0/)
  assert.match(saved, /测试更新摘要/)
  assert.match(saved, /升级确认弹窗/)
  assert.equal(saved.includes('TEST_TOKEN_MUST_NOT_LEAK'), false)

  const cached = new PluginUpdater({
    packageRoot,
    dataDir,
    token: 'TEST_TOKEN_MUST_NOT_LEAK',
    fetchImpl: async () => { throw new Error('cached status should not fetch') },
    now: () => Date.parse('2026-12-21T00:01:00Z'),
    checkTtlMs: 60000,
  })
  const cachedStatus = await cached.status()
  assert.equal(cachedStatus.release_title, '测试更新摘要')
  assert.deepEqual(cachedStatus.release_notes, ['新功能：升级确认弹窗。', '修复已知问题。'])
})

test('PluginUpdater ignores legacy cache older than installed version and auto refreshes stale cache', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-update-stale-'))
  const packageRoot = join(dir, 'dsh-armament')
  const dataDir = join(dir, 'data')
  await writePackageFixture(packageRoot, '0.7.0', 'old')
  await mkdir(dataDir, { recursive: true })
  const nowIso = '2026-12-21T10:00:00.000Z'
  // 模拟 0.7.0 启动时读到的旧版（0.6.2 时代）缓存：没有 checked_current_version。
  await writeFile(join(dataDir, 'plugin-update.json'), JSON.stringify({
    latest_version: '0.6.2',
    checked_at: nowIso,
    source: 'github-api',
    repo: 'dami-rice/Armament-dsh',
  }), 'utf8')
  const calls = []
  const fetchImpl = async (url) => {
    const text = String(url)
    calls.push(text)
    if (text.includes('/contents/package.json')) {
      return new Response(JSON.stringify({ name: 'dsh-armament', version: '0.7.1' }), { status: 200 })
    }
    if (text.includes('/contents/CHANGELOG.md')) {
      return new Response('## DSH 插件 0.7.1：修复更新缓存跨版本残留（2026-12-21）\n\n- 修复旧缓存导致的版本显示问题。\n', { status: 200 })
    }
    return new Response('not found', { status: 404 })
  }
  const now = () => Date.parse(nowIso)
  const updater = new PluginUpdater({ packageRoot, dataDir, fetchImpl, now, checkTtlMs: 6 * 60 * 60 * 1000 })
  const before = await updater.status()
  assert.equal(before.current_version, '0.7.0')
  assert.equal(before.latest_version, '0.7.0') // 旧缓存 0.6.2 不得显示为最新版本
  assert.equal(before.update_available, false)
  assert.equal(before.stale, true)

  const checked = await updater.check({ force: false }) // 旧缓存过期，即使非强制也应重新检查
  assert.ok(calls.some(url => url.includes('/contents/package.json')))
  assert.equal(checked.latest_version, '0.7.1')
  assert.equal(checked.update_available, true)
  assert.equal(checked.stale, false)
  const saved = JSON.parse(await readFile(join(dataDir, 'plugin-update.json'), 'utf8'))
  assert.equal(saved.checked_current_version, '0.7.0')

  // 模拟本机随后升级到 0.7.1：同一个缓存文件因 checked_current_version 不一致而自动过期。
  await writePackageFixture(packageRoot, '0.7.1', 'new')
  const upgraded = new PluginUpdater({
    packageRoot,
    dataDir,
    fetchImpl: async () => { throw new Error('status should not fetch') },
    now: () => Date.parse(nowIso) + 60000,
    checkTtlMs: 6 * 60 * 60 * 1000,
  })
  const afterLocalUpgrade = await upgraded.status()
  assert.equal(afterLocalUpgrade.current_version, '0.7.1')
  assert.equal(afterLocalUpgrade.latest_version, '0.7.1')
  assert.equal(afterLocalUpgrade.stale, true)
})

test('PluginUpdater falls back to raw.githubusercontent.com when GitHub API is unavailable', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-update-raw-'))
  const packageRoot = join(dir, 'dsh-armament')
  const dataDir = join(dir, 'data')
  await writePackageFixture(packageRoot, '0.6.2', 'old')
  const urls = []
  const fetchImpl = async (url) => {
    const text = String(url)
    urls.push(text)
    if (text.includes('api.github.com')) return new Response('unavailable', { status: 503 })
    if (text.includes('raw.githubusercontent.com')) {
      return new Response(JSON.stringify({ name: 'dsh-armament', version: '0.7.0' }), { status: 200 })
    }
    return new Response('not found', { status: 404 })
  }
  const updater = new PluginUpdater({ packageRoot, dataDir, token: 'TEST_TOKEN', fetchImpl })
  const status = await updater.check()
  assert.equal(status.phase, 'available')
  assert.equal(status.latest_version, '0.7.0')
  assert.equal(status.source, 'raw')
  assert.equal(urls.some(u => u.includes('api.github.com')), true)
  assert.equal(urls.some(u => u.includes('raw.githubusercontent.com')), true)
})

test('PluginUpdater downloads, validates, backs up and installs a newer GitHub tarball', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-update-apply-'))
  const packageRoot = join(dir, 'node_modules', 'dsh-armament')
  const dataDir = join(dir, 'data')
  await writePackageFixture(packageRoot, '0.6.0', 'old')
  const nextFiles = {
    'package.json': JSON.stringify({
      name: 'dsh-armament',
      version: '0.7.0',
      repository: { type: 'git', url: 'https://github.com/dami-rice/Armament-dsh.git' },
    }),
  }
  for (const rel of UPDATER_REQUIRED_FILES) nextFiles[rel] = `new:${rel}`
  nextFiles['tests/should-not-install.test.mjs'] = 'should be skipped'
  nextFiles['.gitignore'] = 'should be skipped'
  const archive = makeTarGz('dami-rice-Armament-dsh-abc1234', nextFiles)
  const calls = []
  const fetchImpl = async (url, init = {}) => {
    const text = String(url)
    calls.push({ url: text, auth: init.headers?.authorization || '' })
    if (text.includes('/contents/package.json')) {
      return new Response(JSON.stringify({ name: 'dsh-armament', version: '0.7.0' }), { status: 200 })
    }
    if (text.includes('/tarball/main')) {
      return new Response(archive, { status: 200, headers: { 'content-type': 'application/gzip' } })
    }
    return new Response('not found', { status: 404 })
  }
  const updater = new PluginUpdater({ packageRoot, dataDir, token: 'TEST_TOKEN', fetchImpl })
  const result = await updater.apply()
  assert.equal(result.phase, 'done')
  assert.equal(result.restart_required, true)
  assert.equal(result.current_version, '0.7.0')
  assert.equal(result.latest_version, '0.7.0')
  assert.equal(result.progress, 100)
  assert.match(result.message, /重启 DSH/)

  assert.ok(calls.some(c => c.url.includes('/tarball/main') && c.auth === 'Bearer TEST_TOKEN'))
  const installed = JSON.parse(await readFile(join(packageRoot, 'package.json'), 'utf8'))
  assert.equal(installed.version, '0.7.0')
  assert.equal(await readFile(join(packageRoot, 'index.js'), 'utf8'), 'new:index.js')
  assert.equal(await readFile(join(packageRoot, 'dashboard', 'server.py'), 'utf8'), 'new:dashboard/server.py')
  assert.equal(existsSync(join(packageRoot, 'tests')), false)
  assert.equal(existsSync(join(packageRoot, '.gitignore')), false)
  const backup = JSON.parse(await readFile(join(dataDir, 'updates', 'backup', 'package.json'), 'utf8'))
  assert.equal(backup.version, '0.6.0')
  const appliedState = JSON.parse(await readFile(join(dataDir, 'plugin-update.json'), 'utf8'))
  assert.equal(appliedState.checked_current_version, '0.7.0')

  // 模拟重启 DSH：新实例读取磁盘上的新版本，不再提示更新或重启。
  const restarted = new PluginUpdater({ packageRoot, dataDir, token: 'TEST_TOKEN', fetchImpl })
  const afterRestart = await restarted.status()
  assert.equal(afterRestart.current_version, '0.7.0')
  assert.equal(afterRestart.latest_version, '0.7.0')
  assert.equal(afterRestart.update_available, false)
  assert.equal(afterRestart.restart_required, false)
  assert.equal(afterRestart.phase, 'up_to_date')
})

test('PluginUpdater refuses to overwrite a Git development checkout', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-update-dev-'))
  const packageRoot = join(dir, 'dsh-armament')
  const dataDir = join(dir, 'data')
  await writePackageFixture(packageRoot, '0.6.0', 'old')
  await mkdir(join(packageRoot, '.git'), { recursive: true })
  const updater = new PluginUpdater({
    packageRoot,
    dataDir,
    token: 'TEST_TOKEN',
    fetchImpl: async () => { throw new Error('should not fetch in dev checkout') },
  })
  const result = await updater.apply()
  assert.equal(result.phase, 'error')
  assert.match(result.error, /Git 源码仓库/)
  const pkg = JSON.parse(await readFile(join(packageRoot, 'package.json'), 'utf8'))
  assert.equal(pkg.version, '0.6.0')
})

test('client update flow uses confirmation modal with release summary and progress states', async () => {
  const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const client = await readFile(join(repoRoot, 'client.js'), 'utf8')
  for (const needle of ['renderUpdateModal', '本次更新内容', '升级说明', '暂不升级', '立即升级', 'release_notes', 'upgrade_summary', '重试升级', '查看更新']) {
    assert.ok(client.includes(needle), `client.js 缺少更新弹窗要素：${needle}`)
  }
  assert.equal(client.includes('onUpdateAction'), false)
  assert.equal(client.includes('一键更新'), false)
})

test('DSH native tools auto-account requests into intent budget without probe.py', async () => {
  const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const tools = await readFile(join(repoRoot, 'tools.js'), 'utf8')
  const service = await readFile(join(repoRoot, 'service.js'), 'utf8')
  const bodyApi = await readFile(join(repoRoot, 'body_api.py'), 'utf8')
  const actions = await readFile(join(repoRoot, 'dashboard', 'actions.py'), 'utf8')
  const server = await readFile(join(repoRoot, 'dashboard', 'server.py'), 'utf8')
  const campaign = await readFile(join(repoRoot, 'campaign.py'), 'utf8')
  const graph = await readFile(join(repoRoot, 'graph.py'), 'utf8')
  const hostWatch = await readFile(join(repoRoot, 'host_watch.py'), 'utf8')
  for (const needle of [
    'inferDshHttpUsage', "ctx.on('tools/result'", 'noteDshUsage', 'armament_note_usage',
    '配额唯一扣减来源是 mproxy 旁路记录的实际流量（used_actual）',
    '只记入 used_reported（不扣配额，仅作对照和漏记提示）',
    'DSH web_fetch 自动记账', 'DSH cua_run_code',
    '默认获得 600 秒租约', 'armament_worker_cancel',
  ]) assert.ok(tools.includes(needle), `tools.js 缺少 DSH 预算适配要素：${needle}`)
  assert.equal(tools.includes('每次批量脚本后必须用 armament_note_usage 补记差额'), false)
  assert.ok(service.includes('DSH_DEFAULT_LEASE_TTL'))
  assert.ok(service.includes("'/api/dsh/usage'"))
  assert.ok(service.includes('noteDshUsage'))
  assert.ok(service.includes('used_reported'))
  assert.ok(bodyApi.includes('def record_dsh_usage('))
  assert.ok(bodyApi.includes('"class": "probe"'))
  assert.ok(bodyApi.includes('USAGE_KIND_REPORTED'))
  assert.ok(bodyApi.includes('"counts_budget": False'))
  const mitmAddon = await readFile(join(repoRoot, 'capture', 'mitm_addon.py'), 'utf8')
  assert.ok(mitmAddon.includes('"usage_kind": "actual"'))
  assert.ok(bodyApi.includes('role_pid=None'))
  assert.ok(bodyApi.includes('_finder_pid'))
  assert.ok(actions.includes('def dsh_usage('))
  assert.ok(actions.includes('DSH_DEFAULT_LEASE_TTL'))
  assert.ok(server.includes('"/api/dsh/usage"'))
  assert.equal(server.includes('body.get("ttl", 1800)'), false)
  assert.equal(server.includes('body.get("ttl", 0)'), false)
  assert.ok(server.includes('ttl=body.get("ttl")'))
  assert.ok(server.includes('agent_pid=body.get("agent_pid")'))
  assert.ok(campaign.includes('lease_managed_by'))
  assert.ok(campaign.includes('dsh_owned'))
  assert.ok(campaign.includes('graph.dsh_owner_live'))
  assert.ok(graph.includes('def dsh_owner_live('))
  assert.ok(graph.includes('DSH_HEARTBEAT_STALE_SECONDS'))
  assert.ok(service.includes('_heartbeatDshWorkers'))
  assert.ok(service.includes('ttl: DSH_DEFAULT_LEASE_TTL'))
  assert.ok(service.includes('agent_pid: process.pid'))
  assert.ok(service.includes("BODY_ROLE_PID: 'self'"))
  assert.ok(hostWatch.includes('handle_orphans'))
})

test('client findings panel exposes four severity filters and filters the full list before preview cap', async () => {
  const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const client = await readFile(join(repoRoot, 'client.js'), 'utf8')
  for (const needle of [
    'FINDING_SEVERITY_FILTERS',
    "label: '严重'", "label: '高危'", "label: '中危'", "label: '低危'",
    'findingSeverityKey',
    'ds-ha-sev-filter',
    'ds-ha-sev-chip',
    "'aria-pressed'",
    'filter(f => activeFindingSeverity',
    '.slice(0, FINDING_PREVIEW_LIMIT)',
    '展开其余 ',
    '收起列表',
    '暂无\' + activeFindingSeverityLabel + \'级别漏洞',
  ]) {
    assert.ok(client.includes(needle), `client.js 缺少漏洞等级筛选要素：${needle}`)
  }
  assert.equal(client.includes('sortedFindings'), false)
})

test('single-package layout: root package bundles JS plugin + Python framework and excludes tests/caches', async () => {
  const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const pkg = JSON.parse(await readFile(join(repoRoot, 'package.json'), 'utf8'))
  assert.equal(pkg.name, 'dsh-armament')
  assert.equal(pkg.version, '0.7.1')
  const files = pkg.files
  for (const required of ['index.js', 'service.js', 'updater.js', 'dashboard_host.js', 'autodispatch.js', 'tools.js', 'client.js', 'cordis.patch.yml', '*.py', 'dashboard']) {
    assert.ok(files.includes(required), `files 缺少 ${required}`)
  }
  assert.ok(files.includes('!**/__pycache__/**'))
  assert.equal(files.some(f => /(^|\/)tests(\/?$|_)/.test(f)), false)
  assert.ok(existsSync(join(repoRoot, 'body.py')))
  assert.ok(existsSync(join(repoRoot, 'dashboard', 'server.py')))
  assert.ok(existsSync(join(repoRoot, 'tests', 'bridge.test.mjs')))
  assert.equal(existsSync(join(repoRoot, 'tests_v869')), false) // 纯净仓库不携带本地回归套件；测试套件留在开发环境
  assert.equal(existsSync(join(repoRoot, 'tests_archive')), false)
  assert.ok(existsSync(join(repoRoot, 'proto', 'bridge.py'))) // 运行时兼容依赖：门禁桥/权限矩阵/浏览器回填
  assert.ok(existsSync(join(repoRoot, 'archive', 'legacy', 'sidecar', 'launcher.py'))) // sidecar 兼容 shim 目标
  for (const runtimeDir of ['proto', 'archive']) {
    assert.ok(pkg.files.includes(runtimeDir), `files 缺少运行时依赖 ${runtimeDir}`)
  }
})

test('service defaults to bundled framework root, managed workspace/data dir and bundled body.py', async () => {
  const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-defaults-'))
  const svc = new ArmamentService({
    dashboardUrl: 'http://127.0.0.1:9', dataDir: join(dir, 'data'),
    pythonPath: process.execPath, verifyPythonVersion: false, logger: { warn() {} },
  })
  assert.equal(resolve(svc.frameworkDir), repoRoot)
  assert.equal(svc.workspaceDir, resolve(join(dir, 'data', 'workspace')))
  assert.equal(svc.auditFile, join(resolve(join(dir, 'data')), 'audit.jsonl'))
  assert.equal(svc.bindingsFile, join(resolve(join(dir, 'data')), 'session-bindings.json'))
  assert.equal(svc.workersFile, join(resolve(join(dir, 'data')), 'dsh-workers.json'))
  assert.equal(svc.autoStartDashboard, false)
  const tooling = await svc._resolveTooling('')
  assert.equal(resolve(tooling.bodyPath), resolve(join(repoRoot, 'body.py')))
  assert.equal(tooling.python, process.execPath)
})

test('autoStartDashboard reuses healthy external dashboard and dispose does not stop it', async () => {
  let hits = 0
  const { server, url } = await startServer((req, res) => {
    if (req.url?.startsWith('/api/health')) {
      hits += 1
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true, service: 'apf-dashboard', version: '0.3.0', readonly: false, manage: true, pid: 7777 }))
      return
    }
    res.writeHead(404, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: false }))
  })
  const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-reuse-'))
  const svc = new ArmamentService({
    dashboardUrl: url,
    autoStartDashboard: true,
    dataDir: join(dir, 'data'),
    workspace: join(dir, 'workspace'),
    pythonPath: process.execPath,
    verifyPythonVersion: false,
    logger: { warn() {} },
  })
  try {
    const health = await svc.health()
    assert.equal(health.ok, true)
    assert.equal(health.dashboard_url, url)
    assert.equal(health.dashboard.managed, false)
    assert.equal(health.dashboard.pid, 7777)
    assert.ok(hits >= 2)
    await svc.dispose()
    const after = await fetch(`${url}/api/health`)
    assert.equal(after.status, 200)
  } finally {
    server.close()
  }
})
test('DSH vuln standard: default files, Router tool, record segments and snapshot wiring exist', async () => {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const tools = await readFile(join(root, 'tools.js'), 'utf8')
  const client = await readFile(join(root, 'client.js'), 'utf8')
  const svc = await readFile(join(root, 'service.js'), 'utf8')
  assert.match(tools, /name: 'armament_standard'/)
  assert.match(tools, /action: \{ type: 'string', required: true, description: 'show（查看当前生效标准）/)
  assert.match(tools, /segments: \{ type: 'string'/)
  assert.match(tools, /mergeSegments\(/, 'finding record must merge segments into payload')
  assert.match(svc, /async dshStandard\(/)
  assert.match(svc, /vuln_standard: vulnStandard/)
  assert.match(client, /snap\.vuln_standard/)
  assert.ok(existsSync(join(root, 'reporting', 'standards', 'dsh.json')))
  assert.ok(existsSync(join(root, 'reporting', 'standard.py')))
  assert.ok(existsSync(join(root, 'docs', 'vuln-standard.schema.json')))
  assert.ok(existsSync(join(root, 'VULN_STANDARD.md')))
  const snap = normalizeSnapshot({ ...fakeSnapshot(), vuln_standard: {
    id: 'dsh', name: 'Armament DSH 通用漏洞标准', version: '1.0', source: 'builtin',
    required_segments: ['entry', 'controllability', 'sink'], reportable: { min_severity: 'low' },
  } })
  assert.equal(snap.vuln_standard.id, 'dsh')
  assert.equal(snap.vuln_standard.is_custom, false)
  assert.deepEqual(snap.vuln_standard.required_segments, ['entry', 'controllability', 'sink'])
})

test('ArmamentService cancels DSH workers through host handles, persists history and marks restart leftovers lost', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-cancel-'))
  const svc = new ArmamentService({ dashboardUrl: 'http://127.0.0.1:9', dataDir: dir, logger: { warn() {} } })
  const releases = []
  svc._releaseDshRunIntent = async (run, why) => { releases.push({ intentId: run.intentId, why }) }

  let disposed = 0
  svc.registerDshWorker({
    childId: 'child-1', name: 'w1', target: 'alpha-20261220', targetPath: '',
    intentId: 'I21', sessionId: 'sess-1', handle: { dispose: async () => { disposed += 1 } },
  })
  assert.equal(svc.listDshWorkers('alpha-20261220', 'sess-1').length, 1)
  assert.equal(svc.listDshWorkers('alpha-20261220', 'sess-1')[0].status, 'running')

  const cancelled = await svc.cancelDshWorker({ intentId: 'I21', sessionId: 'sess-1', reason: '测试取消' })
  assert.equal(cancelled.ok, true)
  assert.equal(cancelled.confirmed, true)
  assert.equal(cancelled.status, 'cancelled')
  assert.equal(cancelled.mode, 'dispose')
  assert.equal(disposed, 1)
  assert.equal(releases.length, 1)
  assert.equal(releases[0].intentId, 'I21')
  assert.match(releases[0].why, /已取消/)

  const again = await svc.cancelDshWorker({ childId: 'child-1', sessionId: 'sess-1' })
  assert.equal(again.skipped, 'not_running')
  await assert.rejects(() => svc.cancelDshWorker({ childId: 'missing' }), (e) => e.code === 'WORKER_NOT_FOUND')

  let interrupted = 0
  svc.registerDshWorker({
    childId: 'child-2', name: 'w2', target: 'alpha-20261220', targetPath: '',
    intentId: 'I22', sessionId: 'sess-1', handle: { interrupt: async () => { interrupted += 1 } },
  })
  const cancelled2 = await svc.cancelDshWorker({ childId: 'child-2', sessionId: 'sess-1' })
  assert.equal(cancelled2.mode, 'interrupt')
  assert.equal(interrupted, 1)

  let disposed3 = 0
  svc.registerDshWorker({
    childId: 'child-3', name: 'w3', target: 'alpha-20261220', targetPath: '',
    intentId: 'I23', sessionId: 'sess-1', handle: { dispose: async () => { disposed3 += 1 } },
  })
  await assert.rejects(
    () => svc.cancelDshWorker({ childId: 'child-3', sessionId: 'sess-other' }),
    (e) => e.code === 'WORKER_SESSION_MISMATCH',
  )
  assert.equal(disposed3, 0)

  const releasesBefore = releases.length
  svc.registerDshWorker({
    childId: 'child-4', name: 'w4', target: 'alpha-20261220', targetPath: '',
    intentId: 'I24', sessionId: 'sess-1',
  })
  const unconfirmed = await svc.cancelDshWorker({ childId: 'child-4', sessionId: 'sess-1' })
  assert.equal(unconfirmed.ok, false)
  assert.equal(unconfirmed.confirmed, false)
  assert.equal(unconfirmed.status, 'running')
  const w4 = svc.listDshWorkers('alpha-20261220', 'sess-1').find(w => w.id === 'child-4')
  assert.equal(w4.cancel_requested, true)
  assert.equal(releases.length, releasesBefore)

  await svc._saveDshWorkers()
  const svc2 = new ArmamentService({ dashboardUrl: 'http://127.0.0.1:9', dataDir: dir, logger: { warn() {} } })
  const loaded = svc2.listDshWorkers('alpha-20261220', 'sess-1')
  const lost = loaded.find(w => w.id === 'child-4')
  assert.ok(lost)
  assert.equal(lost.status, 'lost')
  assert.equal(lost.stop_reason, 'plugin_restart')
  assert.equal(loaded.some(w => w.status === 'running'), false)
})

test('AutoDispatchManager backs off repeated identical pending state and resets on state change', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-auto-backoff-'))
  const file = join(dir, 'auto-dispatch.json')
  const service = makeFakeAutoService()
  const schedule = makeFakeAutoSchedule()
  const manager = new AutoDispatchManager({ service, getSchedule: () => schedule, file, logger: { warn() {} } })
  await manager.enable('sess-auto-backoff', { intervalSeconds: 60, maxWorkers: 2 })
  await manager.tick()
  assert.equal(schedule.submits.length, 1)
  const first = JSON.parse(schedule.submits[0].candidate.text)
  assert.match(first.state_hash, /^[0-9a-f]{16}$/)
  assert.equal(first.same_state_count, 0)

  const managerAt = async (msAgo) => {
    const saved = JSON.parse(await readFile(file, 'utf8'))
    saved.sessions['sess-auto-backoff'].last_wake_at = new Date(Date.now() - msAgo).toISOString()
    await writeFile(file, JSON.stringify(saved), 'utf8')
    return new AutoDispatchManager({ service, getSchedule: () => schedule, file, logger: { warn() {} } })
  }

  // 60s 基础节流已过，但同状态退避为 60*2^1=120s：90s 时不得重复唤醒。
  let m = await managerAt(90_000)
  await m.tick()
  assert.equal(schedule.submits.length, 1)

  // 超过 120s：允许一次同状态唤醒，计数 +1。
  m = await managerAt(130_000)
  await m.tick()
  assert.equal(schedule.submits.length, 2)
  const second = JSON.parse(schedule.submits[1].candidate.text)
  assert.equal(second.state_hash, first.state_hash)
  assert.equal(second.same_state_count, 1)

  // 下一次同状态退避为 60*2^2=240s：200s 时不唤醒。
  m = await managerAt(200_000)
  await m.tick()
  assert.equal(schedule.submits.length, 2)

  // 队列状态变化后计数归零，基础节流过后立即唤醒。
  service.state.intents.push({ id: 'I23', status: 'proposed', status_cn: '待领取', owner: '', summary: 'I23 新意图', priority: 5, test_class: 'idor' })
  m = await managerAt(70_000)
  await m.tick()
  assert.equal(schedule.submits.length, 3)
  const third = JSON.parse(schedule.submits[2].candidate.text)
  assert.notEqual(third.state_hash, first.state_hash)
  assert.equal(third.same_state_count, 0)
})

test('DSH worker tools fail closed on snapshot errors, pass host cancel handles, and drop legacy lease prompts', async () => {
  const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const tools = await readFile(join(repoRoot, 'tools.js'), 'utf8')
  for (const needle of [
    '未派发：无法读取目标', '为防止重复派发，已暂停启动 Worker',
    'dispose: () => started.dispose()', 'subs.interrupt(started.childId',
    "name: 'armament_worker_cancel'", '/abort|cancel|interrupt/i',
    '默认获得 600 秒租约',
    '配额唯一扣减来源是 mproxy 旁路记录的实际流量（used_actual）',
  ]) assert.ok(tools.includes(needle), `tools.js 缺少健壮性要素：${needle}`)
  assert.equal(tools.includes('默认不设自动过期租约'), false)
  assert.equal(tools.includes('无需 heartbeat，长任务不会被回收'), false)
  assert.equal(tools.includes('不需要改用 probe.py'), false)
  assert.ok(tools.includes('只记入 used_reported（不扣配额，仅作对照和漏记提示）'))
})
