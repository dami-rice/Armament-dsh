// WP-1 出站计量闭环：outbound_policy.js 纯函数回归 + 源码关键接线断言。
import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import {
  analyzeCommandText,
  detectProxyMarker,
  evaluateOutboundToolCall,
  urlInScope,
} from '../outbound_policy.js'
import { ArmamentService } from '../service.js'

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))
const SCOPE = ['a.test:8080', 'localhost:8080', '*.sub.test']

test('urlInScope matches host:port, loopback aliases and wildcard subdomains', () => {
  assert.equal(urlInScope('http://a.test:8080/api', SCOPE), true)
  assert.equal(urlInScope('http://a.test:9090/api', SCOPE), false)
  assert.equal(urlInScope('http://127.0.0.1:8080/api', SCOPE), true)
  assert.equal(urlInScope('http://localhost:8080/api', SCOPE), true)
  assert.equal(urlInScope('http://api.sub.test/x', SCOPE), true)
  assert.equal(urlInScope('http://sub.test/x', SCOPE), false)
  assert.equal(urlInScope('https://evil.test/', SCOPE), false)
})

test('detectProxyMarker only trusts explicit activation or active proxy port', () => {
  assert.deepEqual(detectProxyMarker('. .\\inventory\\proxy-logs\\proxy-env.ps1; curl http://a.test:8080/'), { trusted: true, kind: 'activation' })
  assert.deepEqual(detectProxyMarker('python capture.py --target T run -- curl http://a.test:8080/'), { trusted: true, kind: 'activation' })
  assert.deepEqual(detectProxyMarker('curl -x http://127.0.0.1:18080 http://a.test:8080/', 18080), { trusted: true, kind: 'active_proxy_port' })
  assert.deepEqual(detectProxyMarker('curl -x http://127.0.0.1:19090 http://a.test:8080/', 18080), { trusted: false, kind: '' })
  assert.deepEqual(detectProxyMarker('curl http://a.test:8080/', 18080), { trusted: false, kind: '' })
})

test('pwsh curl direct to scope is denied; proxy-env / capture.py run allowed', () => {
  const direct = evaluateOutboundToolCall({
    toolName: 'pwsh', args: { command: 'curl http://a.test:8080/api/users' }, scopeHosts: SCOPE, activeProxyPort: 18080,
  })
  assert.equal(direct.allowed, false)
  assert.equal(direct.code, 'DIRECT_HTTP_NOT_PROXIED')

  const proxied = evaluateOutboundToolCall({
    toolName: 'pwsh',
    args: { command: '. .\\inventory\\proxy-logs\\proxy-env.ps1; curl -H "X-APF-Intent: intent-1" http://a.test:8080/api/users' },
    scopeHosts: SCOPE, activeProxyPort: 18080,
  })
  assert.equal(proxied.allowed, true)
  assert.equal(proxied.proxy_kind, 'activation')

  const captured = evaluateOutboundToolCall({
    toolName: 'pwsh',
    args: { command: 'python capture.py --target T run -- python req.py http://a.test:8080/api' },
    scopeHosts: SCOPE, activeProxyPort: 18080,
  })
  assert.equal(captured.allowed, true)
})

test('bypass flags are denied even when proxy-env is loaded', () => {
  const r1 = analyzeCommandText('. .\\proxy-env.ps1; curl --noproxy "*" http://a.test:8080/', { scopeHosts: SCOPE })
  assert.equal(r1.allowed, false)
  assert.equal(r1.code, 'PROXY_BYPASS_DENIED')
  const r2 = analyzeCommandText('. .\\proxy-env.ps1; Invoke-WebRequest http://a.test:8080/ -NoProxy', { scopeHosts: SCOPE })
  assert.equal(r2.allowed, false)
  assert.equal(r2.code, 'PROXY_BYPASS_DENIED')
  const r3 = analyzeCommandText('. .\\proxy-env.ps1; Remove-Item Env:HTTP_PROXY; curl http://a.test:8080/', { scopeHosts: SCOPE })
  assert.equal(r3.allowed, false)
  assert.equal(r3.code, 'PROXY_BYPASS_DENIED')
})

test('explicit active proxy port allows; wrong port is denied', () => {
  const ok = evaluateOutboundToolCall({
    toolName: 'pwsh',
    args: { command: '$env:HTTP_PROXY="http://127.0.0.1:18080"; curl http://a.test:8080/api' },
    scopeHosts: SCOPE, activeProxyPort: 18080,
  })
  assert.equal(ok.allowed, true)
  assert.equal(ok.proxy_kind, 'active_proxy_port')
  const wrong = evaluateOutboundToolCall({
    toolName: 'pwsh',
    args: { command: '$env:HTTP_PROXY="http://127.0.0.1:19090"; curl http://a.test:8080/api' },
    scopeHosts: SCOPE, activeProxyPort: 18080,
  })
  assert.equal(wrong.allowed, false)
  assert.equal(wrong.code, 'DIRECT_HTTP_NOT_PROXIED')
})

test('out-of-scope direct requests are not blocked', () => {
  const r = analyzeCommandText('curl https://pypi.org/simple/', { scopeHosts: SCOPE })
  assert.equal(r.allowed, true)
  assert.equal(r.reason, 'no_in_scope_url')
})

test('web_fetch to scope is denied; out-of-scope web_fetch allowed', () => {
  const denied = evaluateOutboundToolCall({
    toolName: 'web_fetch', args: { url: 'http://localhost:8080/api/me' }, scopeHosts: SCOPE,
  })
  assert.equal(denied.allowed, false)
  assert.equal(denied.code, 'WEB_FETCH_NOT_PROXIED')
  const allowed = evaluateOutboundToolCall({
    toolName: 'web_fetch', args: { url: 'https://example.com/docs' }, scopeHosts: SCOPE,
  })
  assert.equal(allowed.allowed, true)
})

test('cua_run_code: inline HTTP client denied, browser page navigation allowed', () => {
  const bad = evaluateOutboundToolCall({
    toolName: 'cua_run_code',
    args: { code: "const r = await fetch('http://a.test:8080/api/me'); console.log(await r.text())" },
    scopeHosts: SCOPE,
  })
  assert.equal(bad.allowed, false)
  assert.equal(bad.code, 'DIRECT_HTTP_NOT_PROXIED')

  const pyBad = evaluateOutboundToolCall({
    toolName: 'cua_run_code',
    args: { code: "requests.get('http://a.test:8080/api/me')" },
    scopeHosts: SCOPE,
  })
  assert.equal(pyBad.allowed, false)

  const page = evaluateOutboundToolCall({
    toolName: 'cua_run_code',
    args: { code: "await page.goto('http://a.test:8080/login'); await page.click('#submit')" },
    scopeHosts: SCOPE,
  })
  assert.equal(page.allowed, true)
  assert.equal(page.reason, 'cua_allowed')
})

test('python script with inline requests is denied; script without URL is allowed', () => {
  const inline = evaluateOutboundToolCall({
    toolName: 'pwsh',
    args: { command: 'python -c "import requests; requests.get(\'http://a.test:8080/api\')"' },
    scopeHosts: SCOPE,
  })
  assert.equal(inline.allowed, false)
  const noUrl = evaluateOutboundToolCall({
    toolName: 'pwsh',
    args: { command: 'python -c "print(1+1)"' },
    scopeHosts: SCOPE,
  })
  assert.equal(noUrl.allowed, true)

  const scriptWithUrl = evaluateOutboundToolCall({
    toolName: 'pwsh',
    args: { command: 'python .\\probe_script.py http://a.test:8080/api' },
    scopeHosts: SCOPE,
  })
  assert.equal(scriptWithUrl.allowed, false)
  const scriptProxied = evaluateOutboundToolCall({
    toolName: 'pwsh',
    args: { command: 'python capture.py --target T run -- python .\\probe_script.py http://a.test:8080/api' },
    scopeHosts: SCOPE,
  })
  assert.equal(scriptProxied.allowed, true)
})

test('armament_* tools are never intercepted', () => {
  const r = evaluateOutboundToolCall({
    toolName: 'armament_record', args: { url: 'http://a.test:8080' }, scopeHosts: SCOPE,
  })
  assert.equal(r.allowed, true)
})

test('outboundContext returns live worker scope and persists scopeHosts across restart', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-outbound-svc-'))
  try {
    const opts = {
      dataDir: dir,
      workersFile: join(dir, 'dsh-workers.json'),
      bindingsFile: join(dir, 'bindings.json'),
      auditFile: join(dir, 'audit.jsonl'),
    }
    const svc = new ArmamentService(opts)
    svc.registerDshWorker({
      childId: 'child-12345678', name: 'worker-1', target: 'demo',
      targetPath: dir, scopeHosts: ['a.test:8080', 'localhost:8080'],
      intentId: 'intent-1', agent: 'dsh:worker-1-child-12',
    })
    const octx = svc.outboundContext({ sessionId: 'child-12345678', agent: 'dsh:worker-1-child-12' })
    assert.ok(octx)
    assert.deepEqual(octx.scopeHosts, ['a.test:8080', 'localhost:8080'])
    assert.equal(octx.intentId, 'intent-1')
    assert.equal(typeof octx.activeProxyPort, 'number')
    assert.equal(svc.outboundContext({ sessionId: 'other', agent: 'dsh:none' }), null)
    await svc._saveDshWorkers()
    const reloaded = new ArmamentService(opts)
    const run = reloaded._dshWorkers.get('child-12345678')
    assert.deepEqual(run.scopeHosts, ['a.test:8080', 'localhost:8080'])
    const saved = JSON.parse(readFileSync(opts.workersFile, 'utf8'))
    assert.equal(saved.workers[0].scopeHosts.length, 2)
    assert.equal('fencingToken' in saved.workers[0], false)
    assert.equal('fencing_token' in saved.workers[0], false)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('source wiring assertions for WP-1 host gate and global soft cap', () => {
  const tools = readFileSync(join(ROOT, 'tools.js'), 'utf8')
  assert.match(tools, /ctx\.on\('tools\/pre-execute'/)
  assert.match(tools, /evaluateOutboundToolCall/)
  assert.match(tools, /ArmamentOutboundPolicy/)
  assert.match(tools, /budget_override/)
  assert.match(tools, /X-APF-Attempt/)
  assert.match(tools, /scopeHosts: Array\.isArray\(resolvedTarget\?\.hosts\)/)
  const service = readFileSync(join(ROOT, 'service.js'), 'utf8')
  assert.match(service, /outboundContext\(/)
  assert.match(service, /budget_global: budgetGlobal/)
  assert.match(service, /capture,/)
  assert.match(service, /attempt_id: text\(result\.attempt_id/)
  const auto = readFileSync(join(ROOT, 'autodispatch.js'), 'utf8')
  assert.match(auto, /gcap\.exceeded/)
  const ledgerPy = readFileSync(join(ROOT, 'ledger.py'), 'utf8')
  assert.match(ledgerPy, /def global_budget\(/)
  assert.match(ledgerPy, /"global_soft_cap": global_budget\(target, rows=rows\)/)
  const guardPy = readFileSync(join(ROOT, 'capture', 'guard.py'), 'utf8')
  assert.match(guardPy, /FENCING_REQUIRED/)
  assert.match(guardPy, /STALE_LEASE/)
  assert.match(guardPy, /APF_CAPTURE_FENCING/)
  const mitm = readFileSync(join(ROOT, 'capture', 'mitm_addon.py'), 'utf8')
  assert.match(mitm, /_strip_fencing_header/)
  assert.match(mitm, /x-apf-fencing/)
  assert.match(mitm, /int\(res\.get\("status"\) or 403\)/)
})