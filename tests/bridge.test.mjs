import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { once } from 'node:events'
import { mkdtemp, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ArmamentService, BridgeError, buildControlRequest, normalizeBaseUrl, normalizeSnapshot } from '../service.js'
import { AutoDispatchManager, isClaimableIntent } from '../autodispatch.js'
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
    const svc = new ArmamentService({ dashboardUrl: url, cacheMs: 50, auditFile: join(dir, 'audit.jsonl'), logger: { warn() {} } })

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

    const sessionBound = await readJson(await fetch(`${web.url}/api/armament/session?session=sess-route-1`))
    assert.equal(sessionBound.status, 200)
    assert.equal(sessionBound.body.target, 'alpha-20261220')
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
    if (parsed.pathname === '/api/dsh/claim') return json(200, { ok: true, intent_id: 'I22', owner: 'dsh:worker-1', state: 'running', summary: 'I22 SQLi 复核', lease_until: '2026-12-20T15:00:00' })
    if (parsed.pathname === '/api/dsh/record') return json(200, { ok: true, intent_id: 'I22', kind: 'evidence', evidence_id: 'BR-1', evidence_ref: 'evidence/body/BR-1.json' })
    if (parsed.pathname === '/api/dsh/finish') return json(200, { ok: true, intent_id: 'I22', state: 'done', verdict: 'confirmed', evidence_count: 1, reason: 'ok' })
    return json(404, { ok: false })
  })
  try {
    const dir = await mkdtemp(join(tmpdir(), 'dsh-arm-dsh-'))
    const svc = new ArmamentService({ dashboardUrl: url, auditFile: join(dir, 'audit.jsonl'), logger: { warn() {} } })
    const claimed = await svc.dshClaim({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1', ttl: 900 })
    assert.equal(claimed.ok, true)
    assert.equal(claimed.owner, 'dsh:worker-1')
    assert.deepEqual(calls.find(c => c.path === '/api/dsh/claim').body, { target: TARGET_PATH, intent_id: 'I22', agent: 'dsh:worker-1', ttl: 900 })

    const recorded = await svc.dshRecord({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1', kind: 'evidence', payload: { title: '时间盲注证据', summary: 'SLEEP 延迟验证', url: 'http://localhost:8081/api/products' } })
    assert.equal(recorded.evidence_ref, 'evidence/body/BR-1.json')
    assert.equal(calls.find(c => c.path === '/api/dsh/record').body.payload.title, '时间盲注证据')

    const finished = await svc.dshFinish({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1', state: 'done', verdict: 'confirmed', reason: '已复核', evidence: ['evidence/body/BR-1.json'] })
    assert.equal(finished.state, 'done')
    assert.equal(finished.evidence_count, 1)

    // 模型无法伪造非法 owner / intent / path；非法调用必须在发请求前被拒绝。
    const before = calls.length
    await assert.rejects(() => svc.dshClaim({ target: 'alpha-20261220', intentId: 'I22', agent: 'worker-1' }), (e) => e.code === 'INVALID_PARAMS')
    await assert.rejects(() => svc.dshRecord({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1', kind: 'finding', payload: { title: 'x', summary: 'y' } }), (e) => e.code === 'INVALID_PARAMS')
    await assert.rejects(() => svc.dshRecord({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1', kind: 'evidence', payload: { title: 'x' } }), (e) => e.code === 'INVALID_PARAMS')
    await assert.rejects(() => svc.dshFinish({ target: 'alpha-20261220', intentId: 'I22', agent: 'dsh:worker-1', state: 'done', verdict: 'confirmed', evidence: ['../secret'] }), (e) => e.code === 'INVALID_PARAMS')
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

    // 首次访问自动绑定到全局 current 项目；切换只影响当前对话。
    const first = await svc.sessionInfo('session-a')
    assert.equal(first.target, 'alpha-20261220')
    assert.equal(first.auto_bound, true)

    const moved = await svc.bindSession('session-a', 'beta-20261220')
    assert.equal(moved.target, 'beta-20261220')
    assert.equal((await svc.resolveTarget('', { sessionId: 'session-a' })).name, 'beta-20261220')
    assert.equal((await svc.resolveTarget('', { sessionId: 'session-b' })).name, 'alpha-20261220')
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