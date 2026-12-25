// 任务卡 1-5：执行器进程生命周期回收（后台孙进程、超时 124、stdout 截断标记、参数/环境、
// mktemp 预检）+ mproxy 内建自检端点 __selfcheck + dshPreflight / dshExec / dshCloseAssignment 联动。
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import http from 'node:http'
import test from 'node:test'
import { executePortableScript, buildExecEnv } from '../../portable_exec.js'
import { ArmamentService } from '../../service.js'
import {
  REPO_ROOT,
  createSandbox,
  findBash,
  findMitmdump,
  findPython,
  startMitmdumpDirect,
  startMockServer,
  writeProject,
} from './_sandbox.mjs'

let _cachedRt = null
function getRuntime() {
  if (_cachedRt) return _cachedRt
  const bashPath = findBash()
  assert.ok(bashPath && existsSync(bashPath), `便携 bash 不存在：${bashPath}`)
  const pyPath = process.env.APF_PYTHON || process.env.ARMAMENT_PYTHON || findPython()
  assert.ok(pyPath, '找不到 Python（请设置 APF_PYTHON）')
  const mitm = findMitmdump(pyPath)
  _cachedRt = { bash: { path: bashPath, kind: 'msys-bash' }, python: pyPath, mitmdump: mitm, ok: true, missing: [] }
  return _cachedRt
}

function makeTempDir(t, prefix = 'apf-pel-') {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => { try { rmSync(dir, { recursive: true, force: true }) } catch {} })
  return dir
}

/** Windows 下按命令行唯一标记查活进程 PID（排除 PowerShell 自身 PID）。 */
function pidsWithMarker(marker) {
  if (process.platform !== 'win32') return []
  const safe = String(marker).replace(/'/g, "''")
  const script = `Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -and $_.CommandLine -like '*${safe}*' -and $_.Name -notmatch 'powershell|pwsh' } | Select-Object -ExpandProperty ProcessId`
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
    encoding: 'utf8', timeout: 15000, windowsHide: true,
  })
  return String(r.stdout || '').split(/\r?\n/).map(s => parseInt(s.trim(), 10)).filter(n => Number.isInteger(n) && n > 0)
}

function killPids(pids) {
  for (const pid of pids) {
    try {
      if (process.platform === 'win32') {
        spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true })
      } else {
        process.kill(pid, 'SIGKILL')
      }
    } catch {}
  }
}

function assertPidDead(pid, label) {
  if (process.platform !== 'win32') return
  const script = `$p = Get-CimInstance Win32_Process -Filter "ProcessId = ${Number(pid)}" -ErrorAction SilentlyContinue; if ($p -and $p.CommandLine -like '*sleep*') { 'ALIVE:' + $p.ProcessId } else { 'DEAD' }`
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
    encoding: 'utf8', timeout: 15000, windowsHide: true,
  })
  const out = String(r.stdout || '').trim()
  assert.equal(out, 'DEAD', `${label || ''} PID ${pid} 在脚本返回后仍然存活（${out}）`)
}

/** 在测试进程外用 Python graph API 造一个真实 attached 租约。 */
function makeLeasePy(targetDir, worker = 'dsh:worker-pel', quota = 50) {
  const py = findPython()
  const code = `
import sys, json
sys.path.insert(0, r"${REPO_ROOT.replace(/\\/g, '/')}")
import graph
n = graph.append_node(r"${targetDir}", "intent", payload={"summary": "1-5 lease", "quota_probes": ${Number(quota)}}, state="open")
a = graph.assign_intent(r"${targetDir}", n["id"], "dsh:planner", request_id="req-1-5")
att = graph.attach_intent(r"${targetDir}", n["id"], a["payload"]["assignment_id"], ${JSON.stringify(worker)})
pl = att["payload"]
print(json.dumps({"intent_id": n["id"], "assignment_id": a["payload"]["assignment_id"], "attempt_id": str(pl.get("attempt_id") or ""), "fencing_token": str(pl.get("fencing_token") or "")}))
`
  const out = execFileSync(py, ['-B', '-c', code], { env: getCleanPyEnv(), encoding: 'utf8' }).trim()
  const info = JSON.parse(out.split(/\r?\n/).pop())
  info.headers = {
    'X-APF-Intent': info.intent_id,
    'X-APF-Attempt': info.attempt_id,
    'X-APF-Fencing': info.fencing_token,
  }
  return info
}

function getCleanPyEnv() {
  return {
    ...process.env,
    PYTHONDONTWRITEBYTECODE: '1',
    PYTHONUTF8: '1',
    PYTHONIOENCODING: 'utf-8',
    APF_SYSTEM_PAC: '0',
  }
}

function rawConnectAbsolute(port, method, absUrl, headers = {}) {
  return new Promise((resolvePromise) => {
    const u = new URL(absUrl)
    const req = http.request({
      host: '127.0.0.1', port, method, path: absUrl,
      // agent:false + Connection:close：mproxy 本地控制端点常主动关连接，禁止复用 globalAgent 半关闭 socket（Node 19+ keepAlive 默认开启会偶发 ECONNRESET）
      headers: { Host: u.host, Connection: 'close', ...headers }, timeout: 10000, agent: false,
    }, (res) => {
      const chunks = []
      res.on('data', c => chunks.push(c))
      res.on('end', () => resolvePromise({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }))
    })
    req.on('error', () => resolvePromise({ status: 0, headers: {}, body: '' }))
    req.on('timeout', () => { req.destroy(); resolvePromise({ status: 0, headers: {}, body: '' }) })
    req.end()
  })
}

test('1-5 9MB stdout 截断：stdout_truncated=true 且 meta.json 同步一致', { timeout: 60000 }, async (t) => {
  const runtime = getRuntime()
  const target = makeTempDir(t)
  const script = String.raw`head -c 9437184 /dev/zero | tr '\000' 'a'`
  const res = await executePortableScript({ runtime, script, targetPath: target, timeoutMs: 30000 })
  assert.equal(res.exit_code, 0, `9MB 输出脚本本身应正常退出 0，stderr=${String(res.stderr).slice(-300)}`)
  assert.equal(res.stdout_truncated, true, '输出超过 8MB 上限时 stdout_truncated 必须为 true')
  const metaPath = res.meta_log || join(res.log_dir, 'meta.json')
  const meta = JSON.parse(readFileSync(metaPath, 'utf8'))
  assert.equal(meta.stdout_truncated, true, 'meta.json 中 stdout_truncated 必须为 true（与实际截断一致）')
  assert.equal(meta.exit_code, res.exit_code, 'meta.json exit_code 必须与返回结果一致')
  assert.ok(Buffer.byteLength(res.stdout || '', 'utf8') <= 8 * 1024 * 1024 + 16, '返回的 stdout 应被限制在 maxOutputBytes 以内')
})

test('1-5 sleep 20 & 后台子进程随脚本退出被清理且 duration_ms < 5000', { timeout: 60000 }, async (t) => {
  const runtime = getRuntime()
  const target = makeTempDir(t)
  const marker = `apf-bg20-${Date.now().toString(36)}-${process.pid}`
  // 用 python 包装 sleep 以便带唯一命令行标记，PID 写入 target/bg.pid
  const script = [
    `python -c "import time; time.sleep(20)" ${marker} &`,
    'BG=$!',
    `printf '%s' "$BG" > "${'$'}{ARMAMENT_TARGET_DIR}/bg.pid"`,
    'echo started',
  ].join('\n')

  t.after(() => {
    const pids = pidsWithMarker(marker)
    killPids(pids)
    try {
      const pid = parseInt(readFileSync(join(target, 'bg.pid'), 'utf8').trim(), 10)
      if (pid > 0) killPids([pid])
    } catch {}
  })

  const res = await executePortableScript({ runtime, script, targetPath: target, timeoutMs: 45000 })
  assert.equal(res.exit_code, 0, `脚本应成功返回，stderr=${res.stderr}`)
  assert.ok(String(res.stdout).includes('started'), `stdout 应包含 started，实得 ${res.stdout}`)
  assert.ok(res.duration_ms < 5000, `后台进程不得拖住 stdout/stderr 管道导致阻塞 ~20s：duration_ms=${res.duration_ms} 必须 < 5000`)

  const bgPid = parseInt(readFileSync(join(target, 'bg.pid'), 'utf8').trim(), 10)
  assert.ok(Number.isInteger(bgPid) && bgPid > 0, `bg.pid 应记录有效 PID，实得 ${bgPid}`)
  assertPidDead(bgPid, 'sleep 20 & 后台任务')
  assert.equal(pidsWithMarker(marker).length, 0, '带标记的后台孙进程在脚本结束后必须全部回收')
})

test('1-5 sleep 30 超时 1.5s 返回 exit_code=124、timed_out=true 且无残留孙进程', { timeout: 60000 }, async (t) => {
  const runtime = getRuntime()
  const target = makeTempDir(t)
  const marker = `apf-to30-${Date.now().toString(36)}-${process.pid}`
  t.after(() => { killPids(pidsWithMarker(marker)) })

  const script = `python -c "import time; time.sleep(30)" ${marker}`
  const res = await executePortableScript({ runtime, script, targetPath: target, timeoutMs: 1500 })
  assert.equal(res.timed_out, true, `timeoutMs=1500 超时时 timed_out 必须为 true，实得 ${JSON.stringify({ code: res.exit_code, timedOut: res.timed_out })}`)
  assert.equal(res.exit_code, 124, `超时退出码必须为 124，实得 ${res.exit_code}`)
  assert.ok(res.duration_ms < 8000, `超时回收必须在限定时间内 settle（<8000ms），实得 ${res.duration_ms}`)

  const meta = JSON.parse(readFileSync(res.meta_log || join(res.log_dir, 'meta.json'), 'utf8'))
  assert.equal(meta.exit_code, 124, 'meta.json 中 exit_code 也必须为 124')
  assert.equal(meta.timed_out, true, 'meta.json 中 timed_out 也必须为 true')

  const leftovers = pidsWithMarker(marker)
  killPids(leftovers)
  assert.equal(leftovers.length, 0, `超时后不得残留带标记的孙进程（发现 ${leftovers.join(',')}）`)
})

test('1-5 执行参数/环境/mktemp：去掉 --login、prepend bash 目录、mktemp 预检与 trap 清理', async (t) => {
  const runtime = getRuntime()
  const srcExec = readFileSync(join(REPO_ROOT, 'portable_exec.js'), 'utf8')
  const srcRt = readFileSync(join(REPO_ROOT, 'portable_runtime.js'), 'utf8')
  assert.ok(!/\[\s*['"]--login['"]/.test(srcExec), 'portable_exec.js spawn bash 参数不得再带 --login')
  assert.ok(srcExec.includes('--noprofile') && srcExec.includes('--norc'),
    'portable_exec.js spawn bash 参数必须包含 --noprofile --norc')
  assert.ok(!/--login/.test(srcRt) && srcRt.includes('trap'), 'buildExecScript 不得含 --login 且必须带 EXIT trap 清理后台 job')
  assert.ok(srcRt.includes('mktemp'), 'buildExecScript 必须包含 mktemp 可写性预检')

  const target = makeTempDir(t)
  const bashDir = dirname(runtime.bash.path)
  const env = buildExecEnv({
    env: { PATH: `C:\\host-baseline-path` },
    platform: process.platform,
    runtime,
    proxyUrl: '',
    caCert: '',
    headers: {},
    workDir: target,
    targetRoot: target,
    frameworkDir: REPO_ROOT,
    curlDir: target,
    pylibDir: target,
  })
  const parts = String(env.PATH || '').split(delimiter)
  assert.ok(parts.includes(bashDir), `buildExecEnv 的 PATH 必须包含 dirname(runtime.bash.path)=${bashDir}，实得 ${env.PATH}`)

  // 10 并发 mktemp 两两不重叠
  const results = await Promise.all(Array.from({ length: 10 }, () => executePortableScript({
    runtime,
    script: 'P=$(mktemp "${TMPDIR:-/tmp}/apf-pf.XXXXXX") && printf ok > "$P" && echo "MKT_PATH=$P" && rm -f "$P"',
    targetPath: target,
    timeoutMs: 20000,
  })))
  const paths = results.map((r) => {
    assert.equal(r.exit_code, 0, `mktemp 并发预检应退出 0，stderr=${r.stderr}`)
    const m = String(r.stdout).match(/MKT_PATH=([^\r\n]+)/)
    assert.ok(m, `stdout 未输出 MKT_PATH：${r.stdout}`)
    return m[1].trim()
  })
  assert.equal(new Set(paths).size, 10, `10 并发 mktemp 路径必须两两不重叠，实得 ${JSON.stringify(paths)}`)
})

test('1-5 mproxy 内建自检 http://apf-control.internal/__selfcheck：有效租约 200 自报家门、无效 409、Mock 与 quota 零消耗', { timeout: 60000 }, async (t) => {
  const sb = createSandbox(t, { prefix: 'apf-1-5-selfcheck-' })
  const mock = await startMockServer(t, { host: '127.0.0.1' })
  const target = join(sb.workspace, 'proj-selfcheck')
  writeProject(target, { host: mock.host, port: mock.port })
  const lease = makeLeasePy(target, 'dsh:worker-sc', 10)
  const mp = await startMitmdumpDirect(target, sb, { extraEnv: { APF_CAPTURE_LEDGER_SYNC: '1' } })
  t.after(() => mp.stop())

  const selfUrl = 'http://apf-control.internal/__selfcheck'
  const okRes = await rawConnectAbsolute(mp.port, 'GET', selfUrl, lease.headers)
  assert.equal(okRes.status, 200, `有效租约请求 __selfcheck 应返回 200，实得 ${okRes.status} body=${okRes.body}`)
  const bodyJson = JSON.parse(okRes.body || '{}')
  assert.ok(bodyJson.selfcheck || (bodyJson.data && bodyJson.data.selfcheck), `自检响应 JSON 必须含 selfcheck 标识：${okRes.body}`)
  assert.equal(mock.requests.length, 0, '__selfcheck 绝不允许转发到目标 Mock 服务（命中必须为 0）')

  // 带真实目标 URL 之外的不存在域名检查不转发，且账本 used_actual 未被自检消耗：
  const ledgerOut = execFileSync(findPython(), ['-B', '-c',
    `import sys, json; sys.path.insert(0, r"${REPO_ROOT.replace(/\\/g, '/')}"); import ledger; print(json.dumps(ledger.intent_budget(r"${target}", ${JSON.stringify(lease.intent_id)})))`,
  ], { env: getCleanPyEnv(), encoding: 'utf8' }).trim().split(/\r?\n/).pop()
  const ib = JSON.parse(ledgerOut)
  assert.equal(Number(ib.used_actual || 0), 0, '自检请求不得占用目标 intent 的 quota（used_actual 应保持 0）')

  // 缺失/无效租约头 → 409
  const badRes = await rawConnectAbsolute(mp.port, 'GET', selfUrl, {
    'X-APF-Intent': lease.intent_id, 'X-APF-Attempt': 'wrong-attempt', 'X-APF-Fencing': 'wrong-token',
  })
  assert.equal(badRes.status, 409, `无效租约调用 __selfcheck 应返回 409，实得 ${badRes.status} body=${badRes.body}`)
  assert.equal(mock.requests.length, 0, '无效租约自检同样绝不允许到达 Mock')

  // 通过 executePortableScript 里的 curl 也走通同一自检（.curlrc 自动注入 3 个租约头）
  const runtime = getRuntime()
  const cRes = await executePortableScript({
    runtime,
    script: 'curl -sS -m 8 http://apf-control.internal/__selfcheck',
    targetPath: target,
    proxy: { proxyUrl: mp.proxyUrl, caCert: '' },
    headers: lease.headers,
    timeoutMs: 20000,
  })
  assert.equal(cRes.exit_code, 0, `curl 自检命令应退出 0，stderr=${cRes.stderr} stdout=${cRes.stdout}`)
  assert.ok(String(cRes.stdout).includes('selfcheck'), `curl 自检 stdout 应含 selfcheck：${cRes.stdout}`)
  assert.equal(mock.requests.length, 0, 'curl 自检后 Mock 命中数仍必须为 0')
})

test('1-5 三处预检文案统一口径：__selfcheck + ${TMPDIR:-/tmp}，彻底去除 /tmp/arm-preflight.txt', () => {
  for (const rel of ['tools.js', 'worker_prompt.js', 'cordis.patch.yml']) {
    const src = readFileSync(join(REPO_ROOT, rel), 'utf8')
    assert.ok(!src.includes('arm-preflight.txt'), `${rel} 仍残留旧的硬编码 /tmp/arm-preflight.txt`)
    assert.ok(src.includes('apf-control.internal/__selfcheck'), `${rel} 预检口径必须包含 http://apf-control.internal/__selfcheck`)
    assert.ok(src.includes('${TMPDIR:-/tmp}'), `${rel} 临时文件预检必须统一使用 \${TMPDIR:-/tmp}`)
  }
})

function buildServiceForTarget({ sb, target, run, mp }) {
  const svc = Object.create(ArmamentService.prototype)
  svc.frameworkDir = REPO_ROOT
  svc.dataDir = sb.dataDir
  svc.workspaceDir = sb.workspace
  svc._dshWorkers = new Map([[run.childId, run]])
  svc._audit = async () => {}
  svc._saveDshWorkers = async () => {}
  svc._portableRuntime = async () => getRuntime()
  svc.resolveTarget = async () => ({ path: target, name: 'proj-15-close' })
  svc._dshWrite = async (targetPath, endpoint, body) => {
    assert.equal(endpoint, '/api/dsh/assignment')
    // 模拟真实后端 /api/dsh/assignment 处理：调用真实 graph.close_assignment 写 graph.jsonl
    const mode = body.mode === 'requeue' ? 'requeue' : 'quarantined'
    const py = findPython()
    const code = `
import sys, json
sys.path.insert(0, r"${REPO_ROOT.replace(/\\/g, '/')}")
import graph
mode = ${JSON.stringify(mode)}
aid = ${JSON.stringify(body.assignment_id || '')}
if mode == "requeue" and (graph.load(r"${targetPath}").get(${JSON.stringify(body.intent_id)}) or {}).get("state") == "running":
    graph.close_assignment(r"${targetPath}", ${JSON.stringify(body.intent_id)}, mode="quarantined", assignment_id=aid, reason=${JSON.stringify(body.reason || 'close-test')})
r = graph.close_assignment(r"${targetPath}", ${JSON.stringify(body.intent_id)}, mode=mode, assignment_id=aid, reason=${JSON.stringify(body.reason || 'close-test')})
print(json.dumps(r if isinstance(r, dict) else {"state": str(r)}, ensure_ascii=False, default=str))
`
    const out = execFileSync(py, ['-B', '-c', code], { env: getCleanPyEnv(), encoding: 'utf8', timeout: 20000 }).trim()
    return { ok: true, intent_id: body.intent_id, assignment_id: body.assignment_id, state: 'quarantined', assignment_state: 'quarantined' }
  }
  return svc
}

test('1-5 dshCloseAssignment 后旧 run dshExec 立即报 ASSIGNMENT_STALE/409 且旧租约 mproxy 请求 409', { timeout: 90000 }, async (t) => {
  const sb = createSandbox(t, { prefix: 'apf-1-5-close-' })
  const mock = await startMockServer(t, { host: '127.0.0.1' })
  const target = join(sb.workspace, 'proj-close')
  writeProject(target, { host: mock.host, port: mock.port })
  const lease = makeLeasePy(target, 'dsh:worker-close', 20)
  const mp = await startMitmdumpDirect(target, sb, { extraEnv: { APF_CAPTURE_LEDGER_SYNC: '1' } })
  t.after(() => mp.stop())

  const run = {
    childId: 'child-close-15',
    name: 'worker-close-15',
    agent: 'dsh:worker-close',
    status: 'running',
    target: 'proj-close',
    targetPath: target,
    intentId: lease.intent_id,
    assignmentId: lease.assignment_id,
    assignmentState: 'attached',
    attemptId: lease.attempt_id,
    fencingToken: lease.fencing_token,
  }
  const svc = buildServiceForTarget({ sb, target, run, mp })

  const closed = await svc.dshCloseAssignment({
    target, intentId: lease.intent_id, assignmentId: lease.assignment_id, mode: 'quarantined', reason: '1-5 test close',
  })
  assert.equal(closed.ok, true, `dshCloseAssignment 应成功：${JSON.stringify(closed)}`)
  assert.equal(run.assignmentClosed, true, 'close 后 run.assignmentClosed 必须为 true')

  let err = null
  try {
    await svc.dshExec({ agent: 'dsh:' + run.childId, script: 'echo still-executing-after-close' })
  } catch (e) {
    err = e
  }
  assert.ok(err, 'dshCloseAssignment 之后再调 dshExec 必须抛错，不能继续执行脚本')
  assert.ok(err.code === 'ASSIGNMENT_STALE' || Number(err.status) === 409,
    `dshExec 对已关闭 assignment 的错误码应为 ASSIGNMENT_STALE/409，实得 code=${err.code} status=${err.status}`)

  // 旧租约头直接发 mproxy 目标请求 → 409 且 Mock 0 命中
  const st = await rawConnectAbsolute(mp.port, 'GET', `${mock.url}/api/after-close`, lease.headers)
  assert.equal(st.status, 409, `close 后旧租约头发往目标应被 mproxy 以 409 拒绝，实得 ${st.status} body=${st.body}`)
  assert.equal(mock.requests.length, 0, 'close 后旧租约请求 Mock 命中必须为 0')
})

test('1-5 dshCloseAssignment 联动终止进行中的 dshExec 子进程树并在 5s 内返回', { timeout: 90000 }, async (t) => {
  const sb = createSandbox(t, { prefix: 'apf-1-5-abort-' })
  const mock = await startMockServer(t, { host: '127.0.0.1' })
  const target = join(sb.workspace, 'proj-abort')
  writeProject(target, { host: mock.host, port: mock.port })
  const lease = makeLeasePy(target, 'dsh:worker-abort', 20)
  const mp = await startMitmdumpDirect(target, sb, { extraEnv: { APF_CAPTURE_LEDGER_SYNC: '1' } })
  t.after(() => mp.stop())

  const marker = `apf-close-abort-${Date.now().toString(36)}-${process.pid}`
  t.after(() => { killPids(pidsWithMarker(marker)) })

  const run = {
    childId: 'child-abort-15',
    name: 'worker-abort-15',
    agent: 'dsh:worker-abort',
    status: 'running',
    target: 'proj-abort',
    targetPath: target,
    intentId: lease.intent_id,
    assignmentId: lease.assignment_id,
    assignmentState: 'attached',
    attemptId: lease.attempt_id,
    fencingToken: lease.fencing_token,
  }
  const svc = buildServiceForTarget({ sb, target, run, mp })

  const pyPosix = String(getRuntime().python).replace(/^([A-Za-z]):/, (_, d) => '/' + d.toLowerCase()).replace(/\\/g, '/')
  const execP = svc.dshExec({
    agent: 'dsh:' + run.childId,
    script: `"${pyPosix}" -c "import time; time.sleep(30)" ${marker}`,
    timeoutMs: 30000,
  }).then(r => ({ ok: true, r }), e => ({ ok: false, err: e }))

  // 等子进程真的拉起来并进入 sleep
  const deadline = Date.now() + 8000
  while (Date.now() < deadline && pidsWithMarker(marker).length === 0) {
    await new Promise(r => setTimeout(r, 100))
  }
  assert.ok(pidsWithMarker(marker).length > 0, '前置条件：dshExec 的后台 sleep 进程已启动')

  await svc.dshCloseAssignment({
    target, intentId: lease.intent_id, assignmentId: lease.assignment_id, mode: 'requeue', reason: 'abort-running-exec',
  })

  const settled = await Promise.race([
    execP.then(v => ({ settled: true, ...v })),
    new Promise(r => setTimeout(() => r({ settled: false }), 5000)),
  ])
  assert.equal(settled.settled, true, 'dshCloseAssignment(requeue) 后，进行中的 dshExec 必须在 5s 内 settle（不能继续挂睡 30s）')
  const left = pidsWithMarker(marker)
  killPids(left)
  assert.equal(left.length, 0, 'close 联动终止后旧子进程树的 sleep 孙进程必须已被杀死')
})
