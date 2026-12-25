/**
 * 任务卡 3-6 / 3-7 Node 侧红灯测试：
 *  - armament_exec 临时 .curlrc / tempDir 在脚本异常与超时 kill 后无残留（控制项，预-B3 亦应绿）
 *  - 裸 curl 只读临时 curlrc（CURL_HOME）不读 HOME/.curlrc 投毒（控制项）
 *  - buildExecEnv 设置 APF_HTTP_LEASE_DIR 指向 <frameworkDir>/skills/_shared（3-7 红点）
 *  - 3-6 文档同步：OUTBOUND_ACCOUNTING / PORTABLE / PROMPT_MAP / CHANGELOG 口径更新（3-6 红点）
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'

import { buildExecEnv, executePortableScript } from '../../portable_exec.js'
import {
  createSandbox,
  findBash,
  findMitmdump,
  findPython,
  REPO_ROOT,
  startMockServer,
  writeProject,
} from './_sandbox.mjs'

let _cachedRt = null
function getRuntime() {
  if (_cachedRt) return _cachedRt
  const bashPath = findBash()
  assert.ok(bashPath && existsSync(bashPath), `便携 bash 不存在：${bashPath}`)
  const pyPath = findPython()
  assert.ok(pyPath, '找不到 Python')
  _cachedRt = { bash: { path: bashPath, kind: 'msys-bash' }, python: pyPath, mitmdump: findMitmdump(pyPath), ok: true, missing: [] }
  return _cachedRt
}

async function listExecLeftovers(sandboxTmp) {
  try {
    return readdirSync(sandboxTmp).filter(n => n.startsWith('armament-exec-'))
  } catch {
    return []
  }
}

function overrideTmpFor(t, tmpPath) {
  const saved = { TMP: process.env.TMP, TEMP: process.env.TEMP, TMPDIR: process.env.TMPDIR }
  process.env.TMP = tmpPath
  process.env.TEMP = tmpPath
  process.env.TMPDIR = tmpPath
  t.after(() => {
    if (saved.TMP === undefined) delete process.env.TMP; else process.env.TMP = saved.TMP
    if (saved.TEMP === undefined) delete process.env.TEMP; else process.env.TEMP = saved.TEMP
    if (saved.TMPDIR === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = saved.TMPDIR
  })
}

test('3-6-node-c: 控制项——armament_exec 临时 .curlrc / tempDir 在脚本非零退出后清理干净', async (t) => {
  const sandbox = createSandbox(t, { prefix: 'apf-b3-exec-clean-fail-' })
  const targetRoot = resolve(sandbox.workspace, 'proj-exec-fail')
  mkdirSync(targetRoot, { recursive: true })
  overrideTmpFor(t, sandbox.tmp)

  const r = await executePortableScript({
    script: 'echo "about to fail"\nexit 7\n',
    targetPath: targetRoot,
    cwd: '',
    frameworkDir: REPO_ROOT,
    headers: { 'X-APF-Intent': 'i-clean-1', 'X-APF-Fencing': 'f-clean-1' },
    proxy: { proxyUrl: 'http://127.0.0.1:18998', caCert: '' },
    runtime: getRuntime(),
    env: sandbox.env(),
    logRoot: join(sandbox.root, 'exec-logs'),
    timeoutMs: 15000,
    tmpDir: sandbox.tmp,
  })
  assert.equal(r.exit_code, 7, `测试脚本应退出码 7，实得 ${JSON.stringify({ ok: r.ok, exit_code: r.exit_code, stderr: r.stderr })}`)
  const leftovers = await listExecLeftovers(sandbox.tmp)
  assert.deepEqual(leftovers, [], `脚本异常退出后 sandbox.tmp 不得残留 armament-exec-* 临时目录（内含 .curlrc）：${leftovers.join(', ')}`)
})

test('3-6-node-d: 控制项——armament_exec 临时 .curlrc / tempDir 在超时强杀后无残留', async (t) => {
  const sandbox = createSandbox(t, { prefix: 'apf-b3-exec-clean-timeout-' })
  const targetRoot = resolve(sandbox.workspace, 'proj-exec-timeout')
  mkdirSync(targetRoot, { recursive: true })
  overrideTmpFor(t, sandbox.tmp)

  const r = await executePortableScript({
    script: 'sleep 30\n',
    targetPath: targetRoot,
    cwd: '',
    frameworkDir: REPO_ROOT,
    headers: { 'X-APF-Intent': 'i-clean-2', 'X-APF-Fencing': 'f-clean-2' },
    proxy: { proxyUrl: 'http://127.0.0.1:18998', caCert: '' },
    runtime: getRuntime(),
    env: sandbox.env(),
    logRoot: join(sandbox.root, 'exec-logs'),
    timeoutMs: 1500,
    tmpDir: sandbox.tmp,
  })
  assert.equal(r.timed_out, true, `脚本应超时终止，实得 exit_code=${r.exit_code} timed_out=${r.timed_out}`)
  const leftovers = await listExecLeftovers(sandbox.tmp)
  assert.deepEqual(leftovers, [], `超时 kill 后不得残留 armament-exec-* 临时目录或 .curlrc：${leftovers.join(', ')}`)
})

test('3-6-node-e: 控制项——无 -q 的裸 curl 在 armament_exec 中只加载临时 CURL_HOME curlrc，不被 HOME/.curlrc 投毒', async (t) => {
  const sandbox = createSandbox(t, { prefix: 'apf-b3-curlrc-isolate-' })
  const targetRoot = resolve(sandbox.workspace, 'proj-curlrc-iso')
  const mock = await startMockServer(t)
  writeProject(targetRoot, { host: mock.host, port: mock.port, allowedMethods: ['GET', 'HEAD', 'OPTIONS'] })
  overrideTmpFor(t, sandbox.tmp)

  writeFileSync(join(sandbox.home, '.curlrc'), 'proxy = "http://127.0.0.1:1"\nuser-agent = "POISON-HOME-CURLRC"\n', 'utf8')
  writeFileSync(join(sandbox.home, '_curlrc'), 'proxy = "http://127.0.0.1:1"\nuser-agent = "POISON-HOME-CURLRC"\n', 'utf8')

  const r = await executePortableScript({
    script: `curl -sS --max-time 8 http://${mock.host}:${mock.port}/curlrc-no-home-proxy\n`,
    targetPath: targetRoot,
    cwd: '',
    frameworkDir: REPO_ROOT,
    headers: {},
    proxy: { proxyUrl: '', caCert: '' },
    runtime: getRuntime(),
    env: sandbox.env({ CURL_HOME: '' }), // 即使外部传坏 CURL_HOME，buildExecEnv 也应重写为临时 curlDir
    logRoot: join(sandbox.root, 'exec-logs'),
    timeoutMs: 15000,
    tmpDir: sandbox.tmp,
  })
  assert.equal(r.exit_code, 0, `裸 curl 应成功返回（若读 HOME/.curlrc 会连 127.0.0.1:1 失败）：code=${r.exit_code} stderr=${r.stderr}`)
  const hits = mock.requests.filter(q => q.path === '/curlrc-no-home-proxy')
  assert.equal(hits.length, 1, 'Mock 应恰好收到 1 个裸 curl 请求')
  assert.notEqual(hits[0]?.headers['user-agent'], 'POISON-HOME-CURLRC', '裸 curl 读取了 HOME/.curlrc 的 user-agent！')
})

test('3-7-node-a: buildExecEnv 设置 APF_HTTP_LEASE_DIR 指向 skills/_shared，供 sitecustomize 复用 http_lease', () => {
  const env = buildExecEnv({
    env: {},
    platform: 'win32',
    runtime: getRuntime(),
    proxyUrl: 'http://127.0.0.1:18998',
    caCert: '',
    headers: { 'X-APF-Intent': 'i-1' },
    workDir: REPO_ROOT,
    targetRoot: REPO_ROOT,
    frameworkDir: REPO_ROOT,
    curlDir: REPO_ROOT,
    pylibDir: REPO_ROOT,
  })
  const leaseDir = String(env.APF_HTTP_LEASE_DIR || '')
  assert.ok(leaseDir, 'buildExecEnv 必须导出 APF_HTTP_LEASE_DIR 环境变量（指向 <frameworkDir>/skills/_shared）')
  assert.match(leaseDir.replace(/\//g, '\\'), /skills\\_shared$/i, `APF_HTTP_LEASE_DIR 必须以 skills\\_shared 结尾，实得 ${leaseDir}`)
  assert.equal(resolve(leaseDir).toLowerCase(), resolve(join(REPO_ROOT, 'skills', '_shared')).toLowerCase(), `APF_HTTP_LEASE_DIR 应指向当前插件 frameworkDir：${leaseDir}`)
})

test('3-6-docs: OUTBOUND_ACCOUNTING / PORTABLE / PROMPT_MAP / CHANGELOG 同步 B3 新口径与单源', () => {
  const readDoc = (rel) => {
    const p = resolve(REPO_ROOT, rel)
    assert.ok(existsSync(p), `缺少文档 ${rel}`)
    return readFileSync(p, 'utf8')
  }

  const outDoc = readDoc('docs/OUTBOUND_ACCOUNTING.md')
  assert.ok(/fencing_token/.test(outDoc), 'OUTBOUND_ACCOUNTING.md 须说明 fencing_token')
  assert.ok(/明文/.test(outDoc) && /内存/.test(outDoc), '须说明 fencing_token 在 Worker 环境变量/内存中为明文')
  assert.ok(/剥离/.test(outDoc) && /上游/.test(outDoc), '须说明 mproxy 在转发上游前剥离 X-APF-* / 票据头')
  assert.ok(outDoc.includes('recorder.json'), '须说明 recorder.json 不含令牌原值')

  const portDoc = readDoc('docs/PORTABLE.md')
  assert.ok(!portDoc.includes('/tmp/arm-preflight.txt'), 'PORTABLE.md 不得再含 /tmp/arm-preflight.txt')
  assert.ok(!portDoc.includes('curl -q'), 'PORTABLE.md 不得再含 curl -q')
  assert.ok(!portDoc.includes('capture.py run'), 'PORTABLE.md 不得再含 capture.py run')
  assert.ok(portDoc.includes('__selfcheck'), 'PORTABLE.md 预检说明须包含 __selfcheck')
  assert.ok(portDoc.includes('HTTP_PROXY'), 'PORTABLE.md 须说明进程内 HTTP_PROXY 出口')
  assert.ok(portDoc.includes('不装系统钩子') || portDoc.includes('默认不装') || /不.*(安装|设置).*系统.*(代理|PAC)/.test(portDoc),
    'PORTABLE.md 须说明 portable 默认不装系统代理/PAC 钩子')

  const pmap = readDoc('docs/PROMPT_MAP.md')
  assert.ok(pmap.includes('prompts/source'), 'PROMPT_MAP.md 须更新为 prompts/source/ 单一事实源，不再把 prompts/*.md 标为 LEGACY')

  const cl = readDoc('CHANGELOG.md')
  assert.ok(/0\.8\.1|0\.8\.x/.test(cl), 'CHANGELOG.md 须包含 0.8.1/0.8.x 变更记录')
  assert.ok(cl.includes('票据') && cl.includes('提示词'), 'CHANGELOG.md 0.8.x 条目须记录会话票据与提示词单源等变更')
})
