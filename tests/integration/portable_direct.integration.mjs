import assert from 'node:assert/strict'
import { existsSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { executePortableScript } from '../../portable_exec.js'
import { toShellPath } from '../../portable_runtime.js'
import { REPO_ROOT, createSandbox, findBash, findPython, startMockServer, writeProject } from '../unit/_sandbox.mjs'

test('portable direct execution: NO_PROXY=* direct GET succeeds and proxy env follows proxyUrl', { timeout: 120000 }, async (t) => {
  const bash = findBash()
  const py = findPython()
  assert.ok(bash && existsSync(bash), '需要便携 bash')
  assert.ok(py, '需要 python')
  const sb = createSandbox(t, { prefix: 'apf-direct-e2e-' })
  const target = join(sb.workspace, 'proj-direct-e2e')
  writeProject(target, { host: '127.0.0.1', port: 1 })
  mkdirSync(join(target, 'sub'), { recursive: true })
  const mock = await startMockServer(t, { host: '127.0.0.1' })
  const runtime = { bash: { path: bash, kind: 'msys-bash' }, python: py }
  const pySh = toShellPath(py, process.platform)
  const script = `echo "NO_PROXY=$NO_PROXY HTTP_PROXY=\${HTTP_PROXY:-}" && "${pySh}" -c "import urllib.request; print('DIRECT_STATUS=' + str(urllib.request.urlopen('http://127.0.0.1:${mock.port}/direct-ok', timeout=10).status))"`
  const res = await executePortableScript({
    runtime, script, targetPath: target, cwd: 'sub', proxyUrl: '',
    timeoutMs: 60000, frameworkDir: REPO_ROOT, logRoot: join(sb.root, 'exec-logs'),
    env: { ...process.env, HTTP_PROXY: 'http://127.0.0.1:1', HTTPS_PROXY: 'http://127.0.0.1:1', no_proxy: 'localhost' },
  })
  assert.equal(res.ok, true, `直接发包应成功：\nstdout=${res.stdout}\nstderr=${res.stderr}`)
  assert.match(res.stdout, /NO_PROXY=\*/)
  assert.match(res.stdout, /HTTP_PROXY=\s/)
  assert.match(res.stdout, /DIRECT_STATUS=200/)
  assert.ok(mock.requests.some(r => r.path === '/direct-ok'))

  const proxied = await executePortableScript({
    runtime, script: 'echo "HTTP_PROXY=$HTTP_PROXY NO_PROXY=$NO_PROXY"', targetPath: target,
    proxyUrl: 'http://user:pass@127.0.0.1:7890',
    timeoutMs: 30000, frameworkDir: REPO_ROOT, logRoot: join(sb.root, 'exec-logs'),
  })
  assert.equal(proxied.ok, true, proxied.stderr)
  assert.match(proxied.stdout, /HTTP_PROXY=http:\/\/\*\*\*@127\.0\.0\.1:7890/)
  assert.doesNotMatch(proxied.stdout, /NO_PROXY=\S/)
})