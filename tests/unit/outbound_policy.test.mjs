import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { hasProxyBypass } from '../../outbound_policy.js'
import { ArmamentService } from '../../service.js'
import { REPO_ROOT, createSandbox } from './_sandbox.mjs'

test('0-4 outbound_policy: card 7 vectors (curl -x, allowed --proxy, NO_PROXY=, proxies={}, prose)', () => {
  assert.equal(hasProxyBypass('curl -x http://127.0.0.1:7890 https://target/'), true,
    '显式非空 curl -x 指向非项目代理必须判为绕过代理')
  const projectProxy = 'http://127.0.0.1:18765'
  assert.equal(hasProxyBypass(`curl --proxy http://127.0.0.1:18765 https://target/`, { allowedProxyUrl: projectProxy }), false,
    '指向当前项目 allowedProxyUrl 的非空 --proxy 应允许')
  assert.equal(hasProxyBypass('curl -x http://127.0.0.1:7890 https://target/', { allowedProxyUrl: projectProxy }), true,
    '传了 allowedProxyUrl 后指向其它端口 7890 的 -x 仍必须拒绝')
  assert.equal(hasProxyBypass('NO_PROXY="" curl https://target/'), false,
    'NO_PROXY="" 空值不是绕过豁免（卡 0-4 测试 6）')
  assert.equal(hasProxyBypass('NO_PROXY="" curl https://target/'), false)
  assert.equal(hasProxyBypass("NO_PROXY='*' curl https://target/"), true,
    "NO_PROXY='*' 通配豁免所有主机必须判为绕过代理")
  assert.equal(hasProxyBypass("curl --noproxy '*' https://target/"), true)
  assert.equal(hasProxyBypass('python -c "requests.get(u, proxies={})"'), true,
    'Python requests proxies={} 强制无代理必须判为绕过')
  assert.equal(hasProxyBypass('echo "说明: NO_PROXY= 表示清空豁免"'), false,
    '说明文字里提到 NO_PROXY= 不得误伤')
})

test('0-4 outbound_policy: legacy bypass vectors still true and normal requests still false', () => {
  for (const s of [
    'curl --noproxy "*" http://x',
    'curl -NoProxy http://x',
    'NO_PROXY=* curl http://x',
    'NO_PROXY=localhost curl http://127.0.0.1:1',
    'HTTP_PROXY= curl http://x',
    'env -u HTTP_PROXY curl http://x',
    'curl --proxy "" http://x',
    'python -c "import requests; requests.get(u, proxies={\'http\': None})"',
  ]) {
    assert.equal(hasProxyBypass(s), true, `应判绕过：${s}`)
  }
  for (const s of [
    'curl -sS http://x',
    'python -c "import requests; requests.get(\'http://x\')"',
  ]) {
    assert.equal(hasProxyBypass(s), false, `普通命令不应误判：${s}`)
  }
})

test('0-4 service.dshExec: passes allowedProxyUrl and computes proxyUrl before check; blocks 7890 allows project proxy', async (t) => {
  const sb = createSandbox(t, { prefix: 'apf-dshexec-bp-' })
  const targetDir = join(sb.root, 'proj-dshexec')
  const { mkdirSync, writeFileSync } = await import('node:fs')
  mkdirSync(targetDir, { recursive: true })
  writeFileSync(join(targetDir, 'target.json'), JSON.stringify({ name: 'proj-dshexec' }))

  const svc = Object.create(ArmamentService.prototype)
  svc.workspaceDir = sb.workspace
  svc.frameworkDir = REPO_ROOT
  svc.projectTimeoutMs = 30000
  svc.cleanDshAgent = ArmamentService.prototype.cleanDshAgent
  svc._findDshWorkerRun = () => ({
    status: 'running',
    targetPath: targetDir,
    target: 'proj-dshexec',
    assignmentState: 'attached',
    intentId: 'i-1',
    attemptId: 'a-1',
    fencingToken: 'f-1',
  })
  svc._outboundProxyInfo = () => ({ activeProxyForTarget: true, activeProxyPort: 18765 })
  svc._readRecorderState = () => ({ host: '127.0.0.1', port: 18765, ca_cert: '' })
  svc._portableRuntime = async () => ({ ok: false, missing: ['unit-test-stop-before-portable-run'] })

  // 1) curl -x 指向 7890：必须抛 PROXY_BYPASS_DENIED（在 _portableRuntime 之前就拦截）
  await assert.rejects(
    () => svc.dshExec({ agent: 'dsh:w1', script: 'curl -x http://127.0.0.1:7890 https://target/' }),
    (err) => err && err.code === 'PROXY_BYPASS_DENIED',
  )

  // 2) 指向当前项目代理 proxyUrl 的 --proxy：不应被 hasProxyBypass 误拦（会继续走到 runtime 检查）
  await assert.rejects(
    () => svc.dshExec({ agent: 'dsh:w1', script: 'curl --proxy http://127.0.0.1:18765 http://127.0.0.2:9/' }),
    (err) => err && err.code === 'PORTABLE_RUNTIME_INCOMPLETE',
  )

  // 静态源码核对：service.js 中 hasProxyBypass 调用必须传 allowedProxyUrl 且在 proxyUrl 定义之后
  const src = readFileSync(join(REPO_ROOT, 'service.js'), 'utf8')
  const callIdx = src.indexOf('hasProxyBypass(scriptText,')
  assert.ok(callIdx > 0, 'dshExec 中 hasProxyBypass(scriptText, { allowedProxyUrl: proxyUrl }) 必须带第二参数')
  const proxyUrlIdx = src.indexOf('const proxyUrl =', src.indexOf('async dshExec('))
  assert.ok(proxyUrlIdx > 0 && proxyUrlIdx < callIdx, 'proxyUrl 计算必须挪到 hasProxyBypass 检查之前')
})

test('B2-AUDIT outbound_policy: curl -X <METHOD>（大写 X 指定 HTTP 方法）不得误判为小写 -x 代理绕过，真 -x/--proxy 绕过仍拦', async (t) => {
  for (const s of [
    "curl -sS -X POST -d 'x=1' http://127.0.0.1:18999/app/post",
    'curl -X GET http://127.0.0.1:18999/app',
    'curl -X PUT -H "Content-Type: application/json" -d "{}" http://127.0.0.1:18999/app',
    'curl -XDELETE http://127.0.0.1:18999/app',
    'curl --request POST -d "a=1" http://127.0.0.1:18999/app',
  ]) {
    assert.equal(hasProxyBypass(s, { allowedProxyUrl: 'http://127.0.0.1:19000' }), false, `HTTP 方法参数 -X 被误判为代理绕过：${s}`)
  }
  for (const s of [
    'curl -x http://127.0.0.1:7890 http://127.0.0.1:18999/app',
    'curl -xhttp://127.0.0.1:7890 http://127.0.0.1:18999/app',
    'curl -x= http://127.0.0.1:18999/app',
    'curl --proxy http://127.0.0.1:7890 http://127.0.0.1:18999/app',
  ]) {
    assert.equal(hasProxyBypass(s, { allowedProxyUrl: 'http://127.0.0.1:19000' }), true, `真实小写 -x / --proxy 绕过必须仍判 true：${s}`)
  }

  // dshExec 入口集成断言：带租约已附着 Worker 跑 curl -X POST 不应抛 PROXY_BYPASS_DENIED，而应继续走到 portable runtime
  const sb = createSandbox(t, { prefix: 'apf-dshexec-method-' })
  const targetDir = join(sb.root, 'proj-method')
  const { mkdirSync, writeFileSync } = await import('node:fs')
  mkdirSync(targetDir, { recursive: true })
  writeFileSync(join(targetDir, 'target.json'), JSON.stringify({ name: 'proj-method' }))
  const svc = Object.create(ArmamentService.prototype)
  svc.workspaceDir = sb.workspace
  svc.frameworkDir = REPO_ROOT
  svc.projectTimeoutMs = 30000
  svc.cleanDshAgent = ArmamentService.prototype.cleanDshAgent
  svc._findDshWorkerRun = () => ({
    status: 'running', targetPath: targetDir, target: 'proj-method',
    assignmentState: 'attached', intentId: 'i-1', attemptId: 'a-1', fencingToken: 'f-1',
  })
  svc._outboundProxyInfo = () => ({ activeProxyForTarget: true, activeProxyPort: 19000 })
  svc._readRecorderState = () => ({ host: '127.0.0.1', port: 19000, ca_cert: '' })
  svc._portableRuntime = async () => ({ ok: false, missing: ['unit-test-stop-after-bypass-check'] })
  await assert.rejects(
    () => svc.dshExec({ agent: 'dsh:w1', script: "curl -sS -X POST -d 'x=1' http://127.0.0.1:18999/app" }),
    (err) => err && err.code === 'PORTABLE_RUNTIME_INCOMPLETE',
  )
})
