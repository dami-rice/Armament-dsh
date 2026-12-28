import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import test from 'node:test'
import * as portableExec from '../../portable_exec.js'
import { runtimeManifestSummary } from '../../portable_runtime.js'
const { buildExecEnv } = portableExec

test('buildExecEnv proxy mode: cleans host proxies/APF vars and injects pool proxy', () => {
  const targetRoot = resolve('D:\\fake-current-proj')
  const workDir = resolve(targetRoot, 'sub')
  const pollutedEnv = {
    PATH: 'C:\\Windows\\System32',
    APF_TARGET: 'D:\\old\\proj',
    APF_INTENT: 'old-int',
    APF_FENCING: 'old-tok',
    ARMAMENT_TARGET_DIR: 'D:\\old',
    PYTHONPATH: 'D:\\host\\bad-pypath',
    NO_PROXY: 'localhost',
    NO_PROXY_LOWER_TEST: 'x',
    no_proxy: 'localhost',
    HTTPS_PROXY: 'http://stale:1',
  }
  const out = buildExecEnv({
    env: pollutedEnv,
    platform: process.platform,
    runtime: { bash: { path: 'C:\\Git\\bin\\bash.exe' }, python: 'D:\\py\\python.exe' },
    proxyUrl: 'socks5://127.0.0.1:1080',
    workDir,
    targetRoot,
    frameworkDir: resolve('.'),
    curlDir: resolve('D:\\fake-tmp\\curl'),
  })
  assert.equal(out.APF_TARGET, targetRoot)
  assert.equal(out.APF_PROJECT, undefined)
  assert.equal(out.APF_INTENT, undefined)
  assert.equal(out.PYTHONPATH, undefined)
  for (const k of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy']) {
    assert.equal(out[k], 'socks5://127.0.0.1:1080')
  }
  assert.equal(out.NO_PROXY, '')
  assert.equal(out.no_proxy, '')
  assert.equal(out.ARMAMENT_TARGET_DIR_WIN, targetRoot)
  assert.ok(out.ARMAMENT_TARGET_DIR && out.ARMAMENT_EXEC_CWD && out.ARMAMENT_FRAMEWORK_DIR && out.CURL_HOME)
  assert.ok(!Object.values(out).some(v => v === 'old-tok' || v === 'old-int'))
})

test('buildExecEnv direct mode: clears proxies and sets NO_PROXY=*', () => {
  const out = buildExecEnv({
    env: { PATH: 'x', HTTP_PROXY: 'http://stale:1', HTTPS_PROXY: 'http://stale:2', no_proxy: 'localhost' },
    platform: process.platform,
    runtime: { bash: { path: '/bin/bash' }, python: '/usr/bin/python3' },
    proxyUrl: '',
    workDir: '/tmp/t',
    targetRoot: '/tmp/t',
    frameworkDir: '/arm',
    curlDir: '/tmp/curl',
  })
  for (const k of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy']) {
    assert.equal(out[k], undefined)
  }
  assert.equal(out.NO_PROXY, '*')
  assert.equal(out.no_proxy, '*')
})

test('portable_exec exports direct execution helpers without mproxy dependencies', () => {
  assert.equal(typeof portableExec.executePortableScript, 'function')
  assert.equal(typeof portableExec.inspectPortableRuntime, 'function')
  assert.equal(typeof buildExecEnv, 'function')
  const summary = runtimeManifestSummary({ bash: { path: 'bash' }, python: 'py' })
  assert.equal(summary.ok, true)
  assert.deepEqual(runtimeManifestSummary({}).missing, ['bash', 'python'])
})