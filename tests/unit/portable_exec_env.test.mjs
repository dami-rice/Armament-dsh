import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import * as portableExec from '../../portable_exec.js'
import { PORTABLE_SITECUSTOMIZE } from '../../portable_runtime.js'
import {
  REPO_ROOT,
  createSandbox,
  findBash,
  findMitmdump,
  findPython,
  freePort,
  startMockServer,
  startMitmdumpDirect,
  writeProject,
} from './_sandbox.mjs'

function pickPythonWithRequestsAndHttpx() {
  const home = process.env.USERPROFILE || process.env.HOME || ''
  const candidates = [
    process.env.APF_PYTHON || '',
    process.env.ARMAMENT_PYTHON || '',
    findPython(),
    join(home, '.dsh', 'armament', 'runtime', `${process.platform}-${process.arch}`, 'python', 'python.exe'),
    'python',
  ].filter(Boolean)
  for (const c of candidates) {
    const r = spawnSync(c, ['-B', '-c', 'import requests, httpx'], { encoding: 'utf8', timeout: 15000 })
    if (r.status === 0) return c
  }
  return ''
}

test('0-8 test 1: buildExecEnv cleans APF_*/ARMAMENT_* and sets APF_TARGET native, 6 lease vars, PYTHONPATH=pylibDir only', () => {
  const fn = portableExec.buildExecEnv
  assert.equal(typeof fn, 'function', 'portable_exec.js 必须导出 buildExecEnv（改为 export function）')

  const targetRoot = resolve('D:\\fake-current-proj')
  if (process.platform !== 'win32') {
    // 非 Windows 下用原生解析路径即可（本测试在 Windows 跑；CI Linux 兼容）
  }
  const pylibDir = resolve('D:\\fake-tmp\\pylib')
  const workDir = join(targetRoot, 'sub')
  const pollutedEnv = {
    PATH: 'C:\\Windows\\System32',
    APF_TARGET: 'D:\\old\\proj',
    APF_PROJECT: 'old-proj',
    APF_INTENT: 'old-int',
    APF_ATTEMPT: 'old-att',
    APF_FENCING: 'old-tok',
    APF_LEASE_HEADERS_JSON: '{"X-APF-Intent":"stale"}',
    ARMAMENT_TARGET_DIR: 'D:\\old',
    PYTHONPATH: 'D:\\host\\bad-pypath',
    HTTP_PROXY: 'http://127.0.0.1:9999',
  }
  const caCert = process.platform === 'win32' ? 'D:\\ca-dir\\mitm-ca.pem' : '/tmp/ca/mitm-ca.pem'
  const headers = {
    'X-APF-Intent': 'new-intent-1',
    'x-apf-attempt': 'new-attempt-1',
    'X-APF-Fencing': 'new-fence-1',
  }
  const out = fn({
    env: pollutedEnv,
    platform: process.platform,
    runtime: { python: 'D:\\py\\python.exe', mitmdump: 'D:\\py\\mitmdump.exe' },
    proxyUrl: 'http://127.0.0.1:18099',
    caCert,
    headers,
    workDir,
    targetRoot,
    frameworkDir: REPO_ROOT,
    curlDir: resolve('D:\\fake-tmp\\curl'),
    pylibDir,
  })

  assert.equal(out.APF_TARGET, targetRoot, 'APF_TARGET 必须为原生 targetRoot 路径（非 shell 转换路径）')
  assert.equal(out.APF_PROJECT, '')
  assert.equal(out.PYTHONPATH, pylibDir, 'PYTHONPATH 必须只含 pylibDir（不拼 env.PYTHONPATH）')
  assert.equal(out.APF_LEASE_HEADERS_JSON, JSON.stringify(headers))
  assert.equal(out.APF_INTENT, 'new-intent-1')
  assert.equal(out.APF_INTENT_ID, 'new-intent-1')
  assert.equal(out.APF_ATTEMPT, 'new-attempt-1')
  assert.equal(out.APF_ATTEMPT_ID, 'new-attempt-1')
  assert.equal(out.APF_FENCING, 'new-fence-1')
  assert.equal(out.APF_FENCING_TOKEN, 'new-fence-1')
  assert.equal(out.ARMAMENT_TARGET_DIR_WIN, targetRoot)
  assert.ok(out.ARMAMENT_TARGET_DIR, 'ARMAMENT_TARGET_DIR shell 路径仍保留')
  assert.ok(out.ARMAMENT_EXEC_CWD, 'ARMAMENT_EXEC_CWD 仍保留')
  assert.ok(out.ARMAMENT_FRAMEWORK_DIR, 'ARMAMENT_FRAMEWORK_DIR 仍保留')
  assert.ok(out.ARMAMENT_CAPTURE_SCRIPT, 'ARMAMENT_CAPTURE_SCRIPT 仍保留')
  const expectedCa = caCert.replace(/\\/g, '/')
  for (const k of ['REQUESTS_CA_BUNDLE', 'SSL_CERT_FILE', 'CURL_CA_BUNDLE', 'NODE_EXTRA_CA_CERTS']) {
    assert.equal(out[k], expectedCa, `${k} 应使用 toCurlPath 正斜杠路径，实得 ${out[k]}`)
  }
  // 无旧宿主残留变量值
  assert.notEqual(out.APF_INTENT, 'old-int')
  assert.ok(!Object.values(out).some(v => v === 'old-att' || v === 'old-tok'))

  // 未 attach（headers={}）时 6 个变量显式空字符串（非 undefined）
  const outEmpty = fn({
    env: pollutedEnv,
    platform: process.platform,
    runtime: { python: 'D:\\py\\python.exe' },
    proxyUrl: 'http://127.0.0.1:18099',
    caCert: '',
    headers: {},
    workDir: targetRoot,
    targetRoot,
    frameworkDir: REPO_ROOT,
    curlDir: resolve('D:\\fake-tmp\\curl'),
    pylibDir,
  })
  assert.equal(outEmpty.APF_TARGET, targetRoot)
  for (const k of ['APF_INTENT', 'APF_INTENT_ID', 'APF_ATTEMPT', 'APF_ATTEMPT_ID', 'APF_FENCING', 'APF_FENCING_TOKEN']) {
    assert.equal(outEmpty[k], '', `未 attach 时 ${k} 应为 ""，实得 ${outEmpty[k]}`)
  }
})

test('0-8 PORTABLE_SITECUSTOMIZE template covers _merge_mapping, requests, urllib, httpx', () => {
  assert.match(PORTABLE_SITECUSTOMIZE, /def _merge_mapping\(/)
  assert.match(PORTABLE_SITECUSTOMIZE, /urllib/)
  assert.match(PORTABLE_SITECUSTOMIZE, /requests/)
  assert.match(PORTABLE_SITECUSTOMIZE, /httpx/)
  assert.match(PORTABLE_SITECUSTOMIZE, /_send_single_request/)
})

test('0-8 test 2: executePortableScript E2E — requests/urllib/httpx auto-lease via mproxy, .js evidence_fetch, wrong headers cleaned', { timeout: 120000 }, async (t) => {
  const bashPath = findBash()
  assert.ok(bashPath && existsSync(bashPath), `便携 bash 应存在：${bashPath}`)
  const pyPath = pickPythonWithRequestsAndHttpx()
  assert.ok(pyPath, '必须找到装有 requests 与 httpx 的 Python（设置 APF_PYTHON 指定）')
  const mitm = findMitmdump(pyPath)

  const sb = createSandbox(t, { prefix: 'apf-0-8-e2e-' })
  const target = join(sb.workspace, 'proj-exec-e2e')
  writeProject(target, { host: '127.0.0.1', port: 1, allowedMethods: ['GET', 'HEAD', 'OPTIONS'] })

  // 起一个 mock 与真实租约（startMockServer 内部已注册 t.after(done)）
  const mock = await startMockServer(t, { host: '127.0.0.1' })
  // scope 改为真实 mock 端口
  const scope = {
    schema: 'apf-scope/v1',
    hosts: [`127.0.0.1:${mock.port}`],
    scheme: 'http',
    allowed_methods: ['GET', 'HEAD', 'OPTIONS'],
  }
  writeFileSync(join(target, 'scope.json'), JSON.stringify(scope, null, 2))
  writeFileSync(join(target, 'target.json'), JSON.stringify({ schema: 'apf-target/v1', name: 'proj-exec-e2e', target: `http://127.0.0.1:${mock.port}/`, scope }, null, 2))

  const { execFileSync } = await import('node:child_process')
  const makeLeaseCode = `
import sys, json
sys.path.insert(0, r"${REPO_ROOT.replace(/\\/g, '/')}")
import graph
p = {"summary": "portable exec e2e", "quota_probes": 50}
n = graph.append_node(r"${target}", "intent", payload=p, state="open")
a = graph.assign_intent(r"${target}", n["id"], "dsh:planner")
att = graph.attach_intent(r"${target}", n["id"], a["payload"]["assignment_id"], "dsh:worker-e2e")
pl = att["payload"]
print(json.dumps({"intent_id": n["id"], "assignment_id": a["payload"]["assignment_id"], "attempt_id": str(pl.get("attempt_id") or ""), "fencing_token": str(pl.get("fencing_token") or "")}))
`
  const leaseJson = execFileSync(pyPath, ['-B', '-c', makeLeaseCode], {
    env: sb.env(), encoding: 'utf8',
  }).trim()
  const lease = JSON.parse(leaseJson.split(/\r?\n/).pop())
  const leaseHeaders = {
    'X-APF-Intent': lease.intent_id,
    'X-APF-Attempt': lease.attempt_id,
    'X-APF-Fencing': lease.fencing_token,
  }

  const mp = await startMitmdumpDirect(target, sb, { extraEnv: { APF_CAPTURE_LEDGER_SYNC: '1' } })
  t.after(() => mp.stop())
  const caCert = join(target, 'inventory', 'proxy-logs', 'mitm-conf', 'mitmproxy-ca-cert.pem')
  const runtime = { bash: { path: bashPath, kind: 'git-bash' }, python: pyPath, mitmdump: mitm }

  const pyScriptPath = join(target, 'apf_exec_e2e_probe.py')
  writeFileSync(pyScriptPath, `
import json, sys
import requests
import urllib.request
out = {}
url_main = "${`http://127.0.0.1:${mock.port}/main-data`}"
try:
    r = requests.get(url_main, timeout=10)
    out['requests'] = r.status_code
except Exception as e:
    out['requests'] = 'ERR:' + type(e).__name__
try:
    with urllib.request.urlopen(url_main, timeout=10) as resp:
        out['urllib'] = int(getattr(resp, 'status', 0) or resp.getcode())
except Exception as e:
    out['urllib'] = 'ERR:' + str(e)[:120]
try:
    import httpx
    r3 = httpx.get(url_main, timeout=10.0)
    out['httpx'] = int(r3.status_code)
except Exception as e:
    out['httpx'] = 'ERR:' + type(e).__name__
try:
    r4 = requests.get("${`http://127.0.0.1:${mock.port}/wrong-hdr`}", headers={"X-APF-Intent": "wrong-id", "x-apf-intent": "wrong-id-2"}, timeout=10)
    out['wrong_hdr'] = r4.status_code
except Exception as e:
    out['wrong_hdr'] = 'ERR:' + type(e).__name__
try:
    r5 = requests.get("${`http://127.0.0.1:${mock.port}/static/app.js`}", timeout=10)
    out['static_js'] = r5.status_code
except Exception as e:
    out['static_js'] = 'ERR:' + type(e).__name__
print("APF_E2E_OUT=" + json.dumps(out))
`, 'utf8')

  const bashScript = `"${pyPath.replace(/\\/g, '/')}" "${pyScriptPath.replace(/\\/g, '/')}"`
  const res = await portableExec.executePortableScript({
    runtime,
    script: bashScript,
    cwd: '',
    targetPath: target,
    proxy: { proxyUrl: mp.proxyUrl, caCert: existsSync(caCert) ? caCert : '' },
    headers: leaseHeaders,
    timeoutMs: 60000,
    frameworkDir: REPO_ROOT,
    logRoot: join(sb.root, 'exec-logs'),
    env: sb.env({ APF_TARGET: 'D:\\stale-host-target', APF_INTENT: 'stale-host-int', PYTHONPATH: 'D:\\stale-pypath' }),
  })
  assert.equal(res.ok, true, `executePortableScript 应成功：exit=${res.exit_code}\nstdout=${res.stdout}\nstderr=${res.stderr}`)
  const markerLine = res.stdout.split(/\r?\n/).find(l => l.startsWith('APF_E2E_OUT='))
  assert.ok(markerLine, `stdout 未包含 APF_E2E_OUT：${res.stdout}\n${res.stderr}`)
  const out = JSON.parse(markerLine.slice('APF_E2E_OUT='.length))
  assert.equal(out.requests, 200, `requests.get 无头自动注入租约应 200：${JSON.stringify(out)}`)
  assert.equal(out.urllib, 200, `urllib.request.urlopen 无头自动注入租约应 200：${JSON.stringify(out)}`)
  assert.equal(out.httpx, 200, `httpx.get 无头自动注入租约应 200：${JSON.stringify(out)}`)
  assert.equal(out.wrong_hdr, 200, `错误大小写双头经清洗后应 200：${JSON.stringify(out)}`)
  assert.equal(out.static_js, 200, `.js 静态资源带租约应 200：${JSON.stringify(out)}`)

  // 上游 Mock 收到 5 个请求（requests/urllib/httpx/wrong_hdr/static_js 各 1），0 个 x-apf-* 头
  assert.equal(mock.requests.length, 5, `Mock 应恰好收到 5 次请求（证明未经直连或重试绕过）：${mock.requests.length} ${JSON.stringify(mock.requests.map(r => r.path))}`)
  for (const r of mock.requests) {
    const leaked = Object.keys(r.headers || {}).filter(k => k.toLowerCase().startsWith('x-apf-'))
    assert.deepEqual(leaked, [], `上游 Mock 收到内部 X-APF-* 头：${JSON.stringify(r.headers)}`)
  }

  // 账本核对：4 条普通探针计 used_actual，1 条 .js 计 used_evidence（不扣 used_actual）
  const budgetCode = `
import sys, json
sys.path.insert(0, r"${REPO_ROOT.replace(/\\/g, '/')}")
import ledger
print(json.dumps(ledger.intent_budget(r"${target}", "${lease.intent_id}")))
`
  const bJson = execFileSync(pyPath, ['-B', '-c', budgetCode], { env: sb.env(), encoding: 'utf8' }).trim()
  const budget = JSON.parse(bJson.split(/\r?\n/).pop())
  assert.equal(Number(budget.used_actual), 4, `used_actual 应只为非静态 4 条计数（不含 .js）：${JSON.stringify(budget)}`)
  assert.equal(Number(budget.used_evidence), 1, `used_evidence 应为 1（.js evidence_fetch）：${JSON.stringify(budget)}`)
})
