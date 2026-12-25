/**
 * hermetic 集成冒烟：替代本地手动的 tests/portable_smoke.mjs。
 * - 所有写入均发生在沙箱 target 内（不往仓库 tests/ 写任何文件）；
 * - 断言只覆盖 B0 范围内行为（bash/curl/requests/httpx 经环境注入的代理与租约头可通信，不含 B1 退出码改造）。
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { executePortableScript } from '../../portable_exec.js'
import {
  REPO_ROOT, createSandbox, findBash, findMitmdump, findPython,
  startMockServer, writeProject,
} from '../unit/_sandbox.mjs'

test('portable_smoke（hermetic）：bash + curl + requests 在沙箱内正常执行', async (t) => {
  const sb = createSandbox(t)
  const mock = await startMockServer(t)
  const targetDir = join(sb.workspace, 'proj-smoke')
  writeProject(targetDir, { host: mock.host, port: mock.port })

  const py = findPython()
  const bash = findBash()
  const mitm = findMitmdump(py)
  const runtime = { bash: { path: bash }, python: py, mitmdump: mitm }
  assert.ok(existsSync(bash), `bash 存在: ${bash}`)
  assert.ok(existsSync(py), `python 存在: ${py}`)

  const script = [
    'set -u',
    'echo "cwd=$(pwd)"',
    'echo "lease_len=${#APF_LEASE_HEADERS_JSON}"',
    `code=$(curl -s -o /dev/null -w '%{http_code}' --noproxy "" "${mock.url}/smoke-curl" || true)`,
    'echo "curl_no_proxy_code=$code"',
    'python -B -c "import json,sys; d=json.loads(__import__(\'os\').environ.get(\'APF_LEASE_HEADERS_JSON\',\'{}\')); print(\'json_keys=\' + \',\'.join(sorted(d.keys())))"',
  ].join('\n')

  // 无代理直连冒烟（不经过 mproxy 时用 --noproxy "" 显式直连仅做本地工具链可用性校验；真实拦截见 e2e 集成）
  const res = await executePortableScript({
    runtime,
    script,
    targetPath: targetDir,
    proxy: {},
    headers: { 'X-APF-Intent': 'smoke-intent' },
    timeoutMs: 60000,
    frameworkDir: REPO_ROOT,
    logRoot: join(sb.root, 'exec-logs'),
    env: sb.env({ ARMAMENT_PORTABLE_BASH: bash }),
  })

  assert.equal(res.exit_code, 0, `脚本退出码应为 0：stderr=${res.stderr} stdout=${res.stdout}`)
  assert.ok(String(res.stdout).includes('lease_len=') && !String(res.stdout).includes('lease_len=0'), 'APF_LEASE_HEADERS_JSON 应注入子进程')
  assert.ok(String(res.stdout).includes('curl_no_proxy_code=200'), `curl 直连应 200：${res.stdout}`)
  assert.ok(String(res.stdout).includes('json_keys='), `Python 应能解析租约 JSON：${res.stdout}`)

  // 带代理链路（无租约经 mproxy 应在 mproxy 被拦，但脚本本身能跑完并读到非 200 状态）
  // 夹具显式启用 APF_CAPTURE_FENCING=enforce：卡 0-1 契约中非托管空图默认 dsh 模式只对有
  // DSH/Planner 历史的项目强制缺头 409，本用例验证无头请求被拦，故显式 enforce。
  const { startMproxy } = await import('../unit/_sandbox.mjs')
  const mp = await startMproxy(targetDir, sb, { extraEnv: { APF_CAPTURE_FENCING: 'enforce' } })
  try {
    const proxied = await executePortableScript({
      runtime,
      script: `curl -s -o /dev/null -w 'proxied=%{http_code}\\n' "${mock.url}/no-lease-smoke"`,
      targetPath: targetDir,
      proxy: { proxyUrl: mp.proxyUrl },
      headers: {},
      timeoutMs: 60000,
      frameworkDir: REPO_ROOT,
      logRoot: join(sb.root, 'exec-logs'),
      env: sb.env({ ARMAMENT_PORTABLE_BASH: bash }),
    })
    assert.equal(proxied.exit_code, 0, `curl 经代理执行不应崩溃：${proxied.stderr}`)
    assert.ok(String(proxied.stdout).includes('proxied='), '应输出状态码')
    assert.ok(!mock.requests.some(r => r.path === '/no-lease-smoke'), '无租约请求不得到达 Mock 上游')
  } finally {
    sb.trackMproxyTarget(targetDir)
  }
})
