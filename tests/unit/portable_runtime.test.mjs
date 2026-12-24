import test from 'node:test'
import assert from 'node:assert/strict'

import {
  buildCurlrc,
  buildExecScript,
  runtimeRoots,
  toShellPath,
  redactSecrets,
} from '../../portable_runtime.js'
import { hasProxyBypass } from '../../outbound_policy.js'

test('buildCurlrc injects proxy, empty noproxy, CA and lease headers', () => {
  const rc = buildCurlrc({
    proxyUrl: 'http://127.0.0.1:18080',
    caCert: 'C:\\work\\target\\mitm-ca.pem',
    headers: {
      'X-APF-Intent': 'intent-1',
      'X-APF-Attempt': 'attempt-1',
      'X-APF-Fencing': 'tok-secret',
    },
    platform: 'win32',
  })
  assert.match(rc, /^proxy = "http:\/\/127\.0\.0\.1:18080"$/m)
  assert.match(rc, /^noproxy = ""$/m)
  assert.match(rc, /^cacert = "C:\/work\/target\/mitm-ca\.pem"$/m)
  assert.match(rc, /^ssl-no-revoke$/m)
  assert.match(rc, /^header = "X-APF-Intent: intent-1"$/m)
  assert.match(rc, /^header = "X-APF-Attempt: attempt-1"$/m)
  assert.match(rc, /^header = "X-APF-Fencing: tok-secret"$/m)
})

test('runtimeRoots orders env, framework and dataDir roots and platform key', () => {
  const roots = runtimeRoots({
    frameworkDir: 'D:\\arm',
    dataDir: 'C:\\Users\\u\\.dsh\\armament',
    env: { ARMAMENT_PORTABLE_RUNTIME: 'E:\\rt' },
    platform: 'win32',
    arch: 'x64',
  })
  assert.equal(roots[0], 'E:\\rt')
  assert.ok(roots.includes('D:\\arm\\runtime\\win32-x64'))
  assert.ok(roots.includes('C:\\Users\\u\\.dsh\\armament\\runtime\\win32-x64'))
  assert.equal(toShellPath('D:\\a\\b', 'win32'), '/d/a/b')
})

test('redactSecrets masks fencing token and buildExecScript normalizes CRLF', () => {
  const text = redactSecrets('token tok-secret here', { 'X-APF-Fencing': 'tok-secret' })
  assert.equal(text, 'token *** here')
  const script = buildExecScript('echo hi\r\necho ok\r\n')
  assert.match(script, /ARMAMENT_EXEC_CWD/)
  assert.ok(!script.includes('\r'))
})

test('hasProxyBypass catches portable bypass variants', () => {
  assert.equal(hasProxyBypass('curl --noproxy "*" http://x'), true)
  assert.equal(hasProxyBypass('curl -NoProxy http://x'), true)
  assert.equal(hasProxyBypass('NO_PROXY=* curl http://x'), true)
  assert.equal(hasProxyBypass('NO_PROXY=localhost curl http://127.0.0.1:1'), true)
  assert.equal(hasProxyBypass('HTTP_PROXY= curl http://x'), true)
  assert.equal(hasProxyBypass('env -u HTTP_PROXY curl http://x'), true)
  assert.equal(hasProxyBypass('curl --proxy "" http://x'), true)
  assert.equal(hasProxyBypass('curl -sS http://x'), false)
  assert.equal(hasProxyBypass('python -c "import requests; requests.get(\'http://x\')"'), false)
})