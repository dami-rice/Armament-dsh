/**
 * hermetic 集成 E2E：替代本地手动的 tests/portable_e2e.mjs（去除硬编码个人 Python 路径）。
 * 验证 B0 契约：有效租约经 mproxy 200 且上游收不到内部 X-APF-* 头；失效/无租约被 mproxy 拦截且 Mock 0 命中。
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { join } from 'node:path'
import { executePortableScript } from '../../portable_exec.js'
import {
  REPO_ROOT, createSandbox, findBash, findMitmdump, findPython,
  startMockServer, startMproxy, writeProject,
} from '../unit/_sandbox.mjs'

test('portable_exec_e2e（hermetic）：mproxy + curl + lease 完整闭环', async (t) => {
  const sb = createSandbox(t)
  const mock = await startMockServer(t)
  const targetDir = join(sb.workspace, 'proj-e2e')
  writeProject(targetDir, {
    host: mock.host, port: mock.port,
    allowedMethods: ['GET', 'HEAD', 'OPTIONS'],
  })
  const py = findPython()
  const bash = findBash()
  const mitm = findMitmdump(py)

  // 用真实 graph API 在子进程内创建 attach 租约（不污染父进程 HOME）
  const createLeasePy = [
    'import json, sys',
    'import graph',
    `t = ${JSON.stringify(targetDir)}`,
    'n = graph.append_node(t, "intent", payload={"summary": "e2e"}, state="open")',
    'iid = n["id"]',
    'a = graph.assign_intent(t, iid, "dsh:planner", request_id="req-int-e2e")',
    'aid = a["payload"]["assignment_id"]',
    'att = graph.attach_intent(t, iid, aid, "dsh:worker-e2e")',
    'p = att["payload"]',
    'print(json.dumps({"X-APF-Intent": iid, "X-APF-Attempt": p.get("attempt_id", ""), "X-APF-Fencing": p.get("fencing_token", "")}))',
  ].join('\n')
  const leaseJson = execFileSync(py, ['-B', '-c', createLeasePy], {
    cwd: REPO_ROOT,
    env: sb.env({ APF_TARGET: targetDir, PYTHONPATH: REPO_ROOT }),
    encoding: 'utf8',
    timeout: 30000,
  }).trim()
  const leaseHeaders = JSON.parse(leaseJson.split(/\r?\n/).pop())

  const mp = await startMproxy(targetDir, sb)
  const runtime = { bash: { path: bash }, python: py, mitmdump: mitm }

  try {
    const good = await executePortableScript({
      runtime,
      script: [
        `code=$(curl -s -o "$ARMAMENT_TARGET_DIR_WIN/curl_body.txt" -w '%{http_code}' "${mock.url}/e2e-ok")`,
        'echo "curl_code=$code"',
      ].join('\n'),
      targetPath: targetDir,
      proxy: { proxyUrl: mp.proxyUrl },
      headers: leaseHeaders,
      timeoutMs: 60000,
      frameworkDir: REPO_ROOT,
      logRoot: join(sb.root, 'exec-logs'),
      env: sb.env({ ARMAMENT_PORTABLE_BASH: bash }),
    })
    assert.equal(good.exit_code, 0, `e2e 脚本应退出 0：${good.stderr}\n${good.stdout}`)
    assert.ok(String(good.stdout).includes('curl_code=200'), `带租约 curl 应 200：${good.stdout}`)
    assert.ok(mock.requests.some(r => r.path === '/e2e-ok'), 'Mock 应收到带租约的 /e2e-ok')
    const hit = mock.requests.find(r => r.path === '/e2e-ok')
    for (const k of Object.keys(hit.headers)) {
      assert.ok(!k.toLowerCase().startsWith('x-apf-'), `上游不应收到内部头 ${k}`)
    }

    const bad = await executePortableScript({
      runtime,
      script: `code=$(curl -s -o /dev/null -w '%{http_code}' "${mock.url}/e2e-no-lease"); echo "nolease_code=$code"`,
      targetPath: targetDir,
      proxy: { proxyUrl: mp.proxyUrl },
      headers: {},
      timeoutMs: 60000,
      frameworkDir: REPO_ROOT,
      logRoot: join(sb.root, 'exec-logs'),
      env: sb.env({ ARMAMENT_PORTABLE_BASH: bash }),
    })
    assert.equal(bad.exit_code, 0, `无租约探测脚本本身应正常退出：${bad.stderr}`)
    assert.ok(!/nolease_code=200/.test(String(bad.stdout)), `无租约不得 200：${bad.stdout}`)
    assert.ok(!mock.requests.some(r => r.path === '/e2e-no-lease'), '无租约请求不得打到 Mock')
  } finally {
    sb.trackMproxyTarget(targetDir)
  }
})
