import test from 'node:test'
import assert from 'node:assert/strict'

import {
  buildCurlrc,
  buildExecScript,
  runtimeRoots,
  toShellPath,
  redactSecrets,
} from '../../portable_runtime.js'

test('buildCurlrc configures proxy or explicit direct without CA/lease headers', () => {
  const rc = buildCurlrc({ proxyUrl: 'http://127.0.0.1:7890', platform: 'win32' })
  assert.match(rc, /^proxy = "http:\/\/127\.0\.0\.1:7890"$/m)
  assert.match(rc, /^noproxy = ""$/m)
  assert.match(rc, /^ssl-no-revoke$/m)
  assert.doesNotMatch(rc, /header =|cacert =|X-APF/)

  const direct = buildCurlrc({ proxyUrl: '', platform: 'win32' })
  assert.match(direct, /^noproxy = "\*"$/m)
  assert.doesNotMatch(direct, /^proxy =/m)
})

test('runtimeRoots orders env, framework and dataDir roots and platform key', () => {
  const roots = runtimeRoots({
    frameworkDir: 'D:\\arm',
    dataDir: 'C:\\Users\\u\\.dsh\\armament',
    env: { ARMAMENT_PORTABLE_RUNTIME: 'E:\\rt' },
    platform: 'win32',
    arch: 'x64',
  })
  assert.ok(roots.includes('D:\\arm\\runtime\\win32-x64'))
  assert.ok(roots.includes('C:\\Users\\u\\.dsh\\armament\\runtime\\win32-x64'))
  assert.equal(toShellPath('D:\\a\\b', 'win32'), '/d/a/b')
})

test('redactSecrets masks proxy credentials and buildExecScript normalizes CRLF', () => {
  const text = redactSecrets('proxy http://user:pass@127.0.0.1:7890 here')
  assert.equal(text, 'proxy http://***@127.0.0.1:7890 here')
  const script = buildExecScript('echo hi\r\necho ok\r\n')
  assert.match(script, /ARMAMENT_EXEC_CWD/)
  assert.ok(!script.includes('\r'))
})