/**
 * B2 第 2 轮独立审计补强（Node 侧，先红后绿）。
 *
 * 针对 service.js 经子进程拉起 mproxy 的钥匙传递契约：
 * 1) _runTool 支持 options.stdinText（写进子进程 stdin 后关闭，不走环境变量或 argv）；
 * 2) _ensureCaptureViaTool 统一给 `capture.py --stdio-keys ... ensure --no-system-hooks`
 *    传 stdin lease_key，且 lease_key 绝不出现在命令行参数与 env 中。
 */
import test from 'node:test'
import { mkdtempSync, mkdirSync, existsSync, readFileSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'
import assert2 from 'node:assert/strict'
import { ArmamentService } from '../../service.js'
import { findPython } from './_sandbox.mjs'

test('B2-AUDIT _runTool 支持 options.stdinText 经 stdin 传给子进程且不落入 env/argv', async () => {
  const svc = Object.create(ArmamentService.prototype)
  svc.projectTimeoutMs = 20000
  const py = findPython()
  const secret = 'lease-key-stdin-only-9f8e7d6c5b'
  const script = [
    'import sys, json',
    'line = sys.stdin.readline()',
    'd = json.loads(line) if line.strip() else {}',
    'print(json.dumps({"got": d.get("lease_key"), "pid": __import__("os").getpid()}))',
  ].join('\n')
  const out = await svc._runTool(py, ['-B', '-c', script], 20000, {
    stdinText: JSON.stringify({ lease_key: secret }) + '\n',
  })
  const parsed = JSON.parse(String(out.stdout || '').trim())
  assert.equal(parsed.got, secret, '子进程必须能从 stdin 读到 options.stdinText 中的 lease_key')
})

test('B2-AUDIT _ensureCaptureViaTool 传 --stdio-keys 与 stdinText lease_key 且不泄露进 argv/env', async () => {
  const svc = Object.create(ArmamentService.prototype)
  svc.projectTimeoutMs = 20000
  const leaseKey = 'ab'.repeat(32)
  svc.dashboardHost = { leaseKey }
  let captured = null
  svc._runTool = async (exe, args, timeoutMs, opts) => {
    captured = { exe, args, timeoutMs, opts }
    return {
      stdout: JSON.stringify({ ok: true, started: true, listen: '127.0.0.1:18991', state: { port: 18991 } }),
      stderr: '',
    }
  }
  const res = await svc._ensureCaptureViaTool('/tmp/proj-x', {
    python: 'python', captureScript: 'C:/fake/capture.py', cwd: '/tmp/proj-x',
  })
  assert.ok(captured, '必须调用底层 _runTool')
  assert.ok(captured.args.some(a => String(a).endsWith('capture.py')), 'args 应包含 capture.py')
  assert.ok(captured.args.includes('--stdio-keys'), 'capture.py args 必须含 --stdio-keys')
  assert.ok(captured.args.includes('ensure'), 'capture.py args 必须含 ensure')
  assert.ok(captured.args.includes('--no-system-hooks'), 'capture.py args 必须含 --no-system-hooks')
  assert.ok(captured.opts && typeof captured.opts.stdinText === 'string', 'options.stdinText 必须是字符串')
  assert.equal(JSON.parse(captured.opts.stdinText).lease_key, leaseKey, 'stdinText 必须携带当前 dashboardHost.leaseKey')
  assert.ok(!captured.args.join(' ').includes(leaseKey), 'lease_key 绝不允许出现在命令行 argv（同机命令行可查）')
  assert.ok(!JSON.stringify(captured.opts.env || {}).includes(leaseKey), 'lease_key 绝不允许放入环境变量')
  assert.equal(res.ok, true)
  assert.equal(res.listen, '127.0.0.1:18991')
})

const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url)).replace(/[\\/]$/, '')

test('B2-AUDIT createProject 预写 v4 scope 含 hosts 供真实 bootstrap 轻任务单读取', async (t) => {
  const tmp = mkdtempSync(join(tmpdir(), 'apf-b2-hosts-'))
  t.after(() => rmSync(tmp, { recursive: true, force: true }))
  const ws = join(tmp, 'workspace')
  mkdirSync(ws, { recursive: true })
  const port = 18992
  const projectPath = join(ws, 'hosts-proj')
  let bootstrapSawHosts = null

  const svc = Object.create(ArmamentService.prototype)
  svc.workspaceDir = ws
  svc.frameworkDir = REPO_ROOT
  svc.dataDir = join(tmp, 'data')
  svc.ensureWritable = () => {}
  svc.resolveCallerTarget = async () => null
  svc.targets = async () => ({
    workspace: ws,
    targets: existsSync(projectPath) ? [{ name: 'hosts-proj', base_name: 'hosts-proj', path: projectPath }] : [],
  })
  svc._resolveTooling = async () => ({ bodyPath: join(REPO_ROOT, 'body.py'), python: 'python' })
  svc.bindSession = async () => {}
  svc._audit = async () => {}
  svc.autoDispatch = { async syncTarget() {} }
  svc._runTool = async (python, args) => {
    const a = args.map(String)
    if (a.some((x) => x.endsWith('capture.py'))) {
      return { stdout: JSON.stringify({ ok: true, listen: '127.0.0.1:19092' }), stderr: '' }
    }
    // 模拟真实 body.py mission bootstrap 内部调用 mission.py ensure_quick_mission：
    // 先裸读磁盘 scope.json 找 hosts，找不到则抛“没有 scope.json/hosts”
    const sp = join(projectPath, 'scope.json')
    const disk = existsSync(sp) ? JSON.parse(readFileSync(sp, 'utf8')) : {}
    bootstrapSawHosts = Array.isArray(disk.hosts) ? disk.hosts : null
    if (!bootstrapSawHosts || bootstrapSawHosts.length === 0) {
      throw new Error('模拟真实 mission.py：没有 scope.json/hosts')
    }
    // bootstrap 随后写 legacy scope.json（与真实 body.py 行为一致）
    writeFileSync(sp, JSON.stringify({ schema: 'apf-scope/v1', hosts: bootstrapSawHosts }), 'utf8')
    if (!existsSync(join(projectPath, 'target.json'))) {
      writeFileSync(join(projectPath, 'target.json'), JSON.stringify({ name: 'hosts-proj', target: `http://127.0.0.1:${port}/app` }))
    }
    return { stdout: JSON.stringify({ ok: true }), stderr: '' }
  }

  await svc.createProject({ name: 'hosts-proj', scope: `http://127.0.0.1:${port}/app` }, {})
  assert.ok(bootstrapSawHosts && bootstrapSawHosts.includes(`127.0.0.1:${port}`),
    `bootstrap 前预写的 v4 scope.json 必须带 hosts=[127.0.0.1:${port}] 供 ensure_quick_mission 读取，实得 ${JSON.stringify(bootstrapSawHosts)}`)
})

test('B2-AUDIT createProject 显式初始化 target.json 且未出现在项目列表时抛错不静默成功', async (t) => {
  const assert = assert2

  // 用例 A：模拟真实 body.py:1961 行为（scope.json 已存在则跳过 target.py init），以及真实 dal.list_targets 规则（无 target.json 不入列表）
  const tmp = mkdtempSync(join(tmpdir(), 'apf-b2-targetjson-'))
  t.after(() => rmSync(tmp, { recursive: true, force: true }))
  const ws = join(tmp, 'workspace')
  mkdirSync(ws, { recursive: true })
  const projectPath = join(ws, 'reg-proj')

  let listedAtEnd = false
  const svc = Object.create(ArmamentService.prototype)
  svc.workspaceDir = ws
  svc.frameworkDir = REPO_ROOT
  svc.dataDir = join(tmp, 'data')
  svc.ensureWritable = () => {}
  svc.resolveCallerTarget = async () => null
  svc.targets = async () => {
    // 与 dashboard/dal.py list_targets 完全一致：必须有 target.json 才进 targets
    const targets = existsSync(join(projectPath, 'target.json'))
      ? [{ name: 'reg-proj', base_name: 'reg-proj', path: projectPath }]
      : []
    listedAtEnd = targets.some((x) => x.path === projectPath)
    return { workspace: ws, targets }
  }
  svc._resolveTooling = async () => ({ bodyPath: join(REPO_ROOT, 'body.py'), python: 'python' })
  svc.bindSession = async () => {}
  svc._audit = async () => {}
  svc.autoDispatch = { async syncTarget() {} }
  const runSim = (args) => {
    const a = args.map(String)
    if (a.some((x) => x.endsWith('target.py')) && a.includes('init')) {
      writeFileSync(join(projectPath, 'target.json'), JSON.stringify({ name: 'reg-proj', target: '127.0.0.1:18993' }), 'utf8')
      writeFileSync(join(projectPath, 'scope.json'), JSON.stringify({ schema: 'apf-scope/v1', hosts: ['127.0.0.1:18993'], allowed_methods: ['GET'] }), 'utf8')
      return { stdout: JSON.stringify({ ok: true, created: ['target.json'] }), stderr: '' }
    }
    if (a.includes('bootstrap')) {
      const sp = join(projectPath, 'scope.json')
      // 与 body.py:1959-1965 完全一致：仅当 scope.json 不存在时才调 target.py init
      if (!existsSync(sp)) {
        runSim([join(REPO_ROOT, 'target.py'), 'init', '--target', projectPath, '--host', '127.0.0.1:18993'])
      }
      return { stdout: JSON.stringify({ ok: true }), stderr: '' }
    }
    if (a.some((x) => x.endsWith('capture.py'))) {
      return { stdout: JSON.stringify({ ok: true, listen: '127.0.0.1:19093' }), stderr: '' }
    }
    return { stdout: JSON.stringify({ ok: true }), stderr: '' }
  }
  svc._runTool = async (python, args) => runSim(args)

  await svc.createProject({ name: 'reg-proj', scope: 'http://127.0.0.1:18993/app' }, {})
  assert.equal(existsSync(join(projectPath, 'target.json')), true,
    'createProject 完成后必须生成 target.json（否则 dashboard 不认为是合法项目目录）')
  assert.equal(listedAtEnd, true, 'createProject 完成后项目必须出现在 dashboard targets 列表中')

  // 用例 B：项目未能进入 targets 列表时必须抛 PROJECT_CREATE_FAILED，不得 fallback 静默返回成功
  const tmp2 = mkdtempSync(join(tmpdir(), 'apf-b2-unlisted-'))
  t.after(() => rmSync(tmp2, { recursive: true, force: true }))
  const ws2 = join(tmp2, 'workspace')
  mkdirSync(ws2, { recursive: true })
  const svc2 = Object.create(ArmamentService.prototype)
  svc2.workspaceDir = ws2
  svc2.frameworkDir = REPO_ROOT
  svc2.dataDir = join(tmp2, 'data')
  svc2.ensureWritable = () => {}
  svc2.resolveCallerTarget = async () => null
  svc2.targets = async () => ({ workspace: ws2, targets: [] })
  svc2._resolveTooling = async () => ({ bodyPath: join(REPO_ROOT, 'body.py'), python: 'python' })
  svc2.bindSession = async () => {}
  svc2._audit = async () => {}
  svc2.autoDispatch = { async syncTarget() {} }
  svc2._runTool = async (python, args) => {
    const a = args.map(String)
    const p2 = join(ws2, 'unlisted-proj')
    mkdirSync(p2, { recursive: true })
    writeFileSync(join(p2, 'target.json'), JSON.stringify({ name: 'unlisted-proj' }), 'utf8')
    return { stdout: JSON.stringify({ ok: true, listen: '127.0.0.1:19094' }), stderr: '' }
  }
  await assert.rejects(
    svc2.createProject({ name: 'unlisted-proj', scope: 'http://127.0.0.1:18994/app' }, {}),
    (err) => err?.code === 'PROJECT_CREATE_FAILED',
    '项目未出现在 dashboard targets 列表时必须抛 PROJECT_CREATE_FAILED 而非静默返回 ok',
  )
})
