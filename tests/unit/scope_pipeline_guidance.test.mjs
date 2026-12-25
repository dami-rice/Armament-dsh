import test from 'node:test'
import assert from 'node:assert/strict'
import module from 'node:module'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = fileURLToPath(new URL('.', import.meta.url))
const REPO_ROOT = join(HERE, '..', '..')

// 与 tools_roles.test.mjs 一致：用 stub 替代宿主 @deepseek-ai/dsh-tools 以便纯 Node 直接执行 tools.js
module.registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === '@deepseek-ai/dsh-tools') {
      return { url: new URL('./helpers/dsh-tools-stub.mjs', import.meta.url).href, shortCircuit: true }
    }
    return nextResolve(specifier, context)
  },
})

const { apply } = await import('../../tools.js')
const { ArmamentService } = await import('../../service.js')

async function loadGuidance() {
  try {
    return await import('../../worker_guidance.js')
  } catch (err) {
    assert.fail(`worker_guidance.js 尚未实现或导入失败：${err && err.message}`)
  }
  return null
}

function makeCtx(svc) {
  const tools = new Map()
  const ctx = {
    get(name) { return name === 'armament' ? svc : undefined },
    armament: svc,
    tools: { register(def) { tools.set(def.name, def); return () => {} } },
    effect(fn) { fn() },
    on() {},
  }
  return { ctx, tools }
}

test('2-6 worker_guidance 对七类 mproxy 拦截码给出可操作中文指引', async () => {
  const g = await loadGuidance()
  assert.equal(typeof g.guidanceForGuardBlock, 'function')
  assert.equal(typeof g.guidanceFromText, 'function')

  const cases = [
    {
      name: 'SCOPE',
      info: { code: 'SCOPE', status: 403, action: 'none', reason: 'host out of scope', fix: 'check scope' },
      must: [/授权范围/, /armament_status/, /(禁止|不要|勿).*(绕|直连|--noproxy)/i],
      mustNot: [/action_ref/],
    },
    {
      name: 'SCOPE_POLICY',
      info: { code: 'SCOPE_POLICY', status: 403, action: 'none' },
      must: [/授权范围|路径|host_policy/i],
      mustNot: [/action_ref/],
    },
    {
      name: 'METHOD',
      info: { code: 'METHOD', status: 403, action: 'none' },
      must: [/方法/, /(申请|Grant|只读)/],
      mustNot: [/action_ref/],
    },
    {
      name: 'INTENT_BUDGET_EXCEEDED',
      info: { code: 'INTENT_BUDGET_EXCEEDED', status: 403, action: 'request_budget', retry_after: 0 },
      must: [/配额耗尽/, /立即停止/, /armament_finish/],
      mustNot: [/action_ref/],
    },
    {
      name: 'LEASE_EXPIRED',
      info: { code: 'LEASE_EXPIRED', status: 409, action: 'reattach' },
      must: [/(armament_attach|reattach|重新挂载|续租|重新绑定)/i],
      mustNot: [/action_ref/],
    },
    {
      name: 'STALE_LEASE',
      info: { code: 'STALE_LEASE', status: 409, action: 'stop' },
      must: [/(旧|派单|assignment)/i, /(armament_attach|Planner|停止|不要)/],
      mustNot: [/action_ref/],
    },
    {
      name: 'ASSIGNMENT_STALE',
      info: { code: 'ASSIGNMENT_STALE', status: 409, action: 'stop' },
      must: [/(armament_attach|Planner|停止|重派)/],
      mustNot: [/action_ref/],
    },
    {
      name: 'SCOPE_CHANGE_NEEDS_GRANT',
      info: { code: 'SCOPE_CHANGE_NEEDS_GRANT', status: 403, action: 'stop' },
      must: [/armament_action/, /actionRef/, /(用户|确认)/],
      mustNot: [/action_ref/],
    },
    {
      name: 'ACTION_REF_REQUIRED',
      info: { code: 'ACTION_REF_REQUIRED', status: 403 },
      must: [/armament_action/, /actionRef/],
      mustNot: [/action_ref/],
    },
    {
      name: 'RATE retry_after=3',
      info: { code: 'RATE', status: 429, action: 'backoff', retry_after: 3 },
      must: [/3/, /(秒|退避|backoff)/i],
      mustNot: [/action_ref/],
    },
  ]
  for (const c of cases) {
    const out = String(g.guidanceForGuardBlock(c.info) || '')
    assert.ok(out.length >= 12, `${c.name} 指引不能为空：${out}`)
    for (const re of c.must) assert.match(out, re, `${c.name} 指引缺要素 ${re}：${out}`)
    for (const re of c.mustNot) assert.doesNotMatch(out, re, `${c.name} 指引不得出现错误拼写 ${re}：${out}`)
  }

  // 从真实 curl -i 文本（带 X-APF-Guard 头 + JSON body）提取
  const rawHttp = [
    'HTTP/1.1 403 Forbidden',
    'X-APF-Guard: SCOPE',
    'Content-Type: application/json',
    '',
    '{"ok":false,"code":"SCOPE","status":403,"action":"none","retryable":false,"reason":"outside scope","fix":"check scope"}',
  ].join('\r\n')
  assert.match(g.guidanceFromText(rawHttp), /授权范围/)

  // 纯 JSON 拦截体混在脚本日志里也能提取
  const mixed = 'log line...\n{"code":"INTENT_BUDGET_EXCEEDED","status":403,"action":"request_budget","retry_after":0,"reason":"quota"}\ntrailing'
  assert.match(g.guidanceFromText(mixed), /配额耗尽/)
  assert.match(g.guidanceFromText(mixed), /armament_finish/)

  // 普通 200 页面不误报
  assert.equal(g.guidanceFromText('HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>ok</html>'), '')
})

test('2-6 armament_exec 在工具输出与异常中追加 Worker 指引', async () => {
  // 1) 正常返回对象 stdout 内含 mproxy 拦截 JSON
  const svc1 = {
    noteTools() {},
    async dshExec() {
      return {
        backend: 'portable', exit_code: 0, duration_ms: 15, ok: true, log_dir: '/tmp/exec-1',
        stdout: '{"ok":false,"code":"INTENT_BUDGET_EXCEEDED","status":403,"action":"request_budget","retryable":false,"retry_after":0,"reason":"quota"}',
        stderr: '',
      }
    },
  }
  const { ctx: ctx1, tools: tools1 } = makeCtx(svc1)
  apply(ctx1, { role: 'worker' })
  const execTool = tools1.get('armament_exec')
  assert.ok(execTool)
  const out1 = await execTool.execute({ script: 'curl -sS http://target/' }, { agent: { id: 'child-test-1', session: { id: 'child-test-1' } } })
  assert.match(out1, /armament_finish/, `armament_exec 返回文本必须带预算耗尽处理指引：${out1}`)
  assert.match(out1, /配额耗尽/)

  // 2) dshExec 抛异常（错误文本内含拦截 JSON）-> 抛出的 Error.message 附带指引
  const svc2 = {
    noteTools() {},
    async dshExec() {
      const err = new Error('mproxy rejected: {"code":"SCOPE","status":403,"action":"none","reason":"host out of scope"}')
      err.code = 'SCOPE'
      throw err
    },
  }
  const { ctx: ctx2, tools: tools2 } = makeCtx(svc2)
  apply(ctx2, { role: 'worker' })
  await assert.rejects(
    tools2.get('armament_exec').execute({ script: 'curl -sS http://target/' }, { agent: { id: 'child-test-2' } }),
    (err) => {
      assert.match(String(err.message), /授权范围|armament_status/)
      return true
    },
  )
})

test('2-6 Worker 提示词与工具描述：使用 actionRef 正确拼写、按 action/retry_after 处理且无绝对隔离承诺', async () => {
  for (const rel of ['tools.js', 'worker_prompt.js', 'cordis.patch.yml']) {
    const src = readFileSync(join(REPO_ROOT, rel), 'utf8')
    for (const bad of ['绝对绕不过', '物理隔离', '硬隔离']) {
      assert.ok(!src.includes(bad), `${rel} 不得包含绝对化隔离承诺「${bad}」`)
    }
  }
  const wp = readFileSync(join(REPO_ROOT, 'worker_prompt.js'), 'utf8')
  assert.ok(!wp.includes('action_ref'), 'worker_prompt.js 不应出现 Python 风格误拼 action_ref（应为 actionRef）')
  assert.match(wp, /actionRef/, 'worker_prompt.js 应指导 Worker 使用正确拼写 actionRef')
  assert.match(wp, /armament_finish/)

  const wpBuild = (await import('../../worker_prompt.js')).buildWorkerTaskPrompt
  const promptText = wpBuild({
    taskPrompt: '测试目标', intentId: 'i-1', assignmentId: 'a-1', targetName: 't-1',
    targetRuntime: { targetPath: '/tmp/t', proxyEnvSh: '/tmp/t/p.sh' }, platform: 'linux',
  })
  assert.match(promptText, /action|retry_after|错误码/, 'Worker 任务提示词必须提示按返回 code/action/retry_after 处理')
  assert.match(promptText, /INTENT_BUDGET_EXCEEDED/)
})

test('2-5 createProject 保留 URL 路径为 v4 include_paths、allowWrite 不直给写方法、scope 先于 mproxy', async (t) => {
  const tmp = mkdtempSync(join(tmpdir(), 'apf-b2-init-'))
  t.after(() => rmSync(tmp, { recursive: true, force: true }))
  const ws = join(tmp, 'workspace')
  mkdirSync(ws, { recursive: true })
  const port = 18991
  const projectPath = join(ws, 'demo-project')

  const calls = []
  let scopeAtMproxyTime = null
  const svc = Object.create(ArmamentService.prototype)
  svc.workspaceDir = ws
  svc.frameworkDir = REPO_ROOT
  svc.dataDir = join(tmp, 'data')
  svc.ensureWritable = () => {}
  svc.resolveCallerTarget = async () => null
  svc.targets = async () => ({
    workspace: ws,
    targets: existsSync(projectPath) ? [{ name: 'demo-project', base_name: 'demo-project', path: projectPath }] : [],
  })
  svc._resolveTooling = async () => ({ bodyPath: join(REPO_ROOT, 'body.py'), python: 'python' })
  svc.bindSession = async () => {}
  svc._audit = async () => {}
  svc.autoDispatch = { async syncTarget() {} }
  svc._runTool = async (python, args) => {
    calls.push(args.map(String))
    const a = args.map(String)
    if (a.some((x) => x.endsWith('capture.py'))) {
      const sp = join(projectPath, 'scope.json')
      scopeAtMproxyTime = existsSync(sp) ? JSON.parse(readFileSync(sp, 'utf8')) : null
      return { stdout: JSON.stringify({ ok: true, listen: '127.0.0.1:19091' }), stderr: '' }
    }
    // 模拟 target.py / body.py 写 target.json
    mkdirSync(projectPath, { recursive: true })
    if (!existsSync(join(projectPath, 'target.json'))) {
      writeFileSync(join(projectPath, 'target.json'), JSON.stringify({ name: 'demo-project', target: `http://127.0.0.1:${port}/app/login` }))
    }
    return { stdout: JSON.stringify({ ok: true }), stderr: '' }
  }

  const res = await svc.createProject({
    name: 'demo-project',
    scope: [`http://127.0.0.1:${port}/app/login`],
    allowWrite: true, // 故意传 true：没有 Grant/actionRef 不得开写方法
  }, {})

  assert.ok(scopeAtMproxyTime, 'mproxy 启动之前 scope.json 必须已经写好（先写 scope 再拉 mproxy）')
  assert.equal(scopeAtMproxyTime.schema_version, 'scope/v4')
  assert.deepEqual(scopeAtMproxyTime.allowed_methods, ['GET', 'HEAD', 'OPTIONS'],
    'allowWrite=true 但没有 Grant/actionRef 时 allowed_methods 必须保持只读默认')
  assert.equal(scopeAtMproxyTime.endpoints.length, 1)
  assert.deepEqual(scopeAtMproxyTime.endpoints[0].include_paths, ['/app/login'],
    '用户给 URL 路径 /app/login 必须收敛到 include_paths，而不是放大成整站 /')
  assert.equal(scopeAtMproxyTime.endpoints[0].subdomains, false)
  assert.equal(scopeAtMproxyTime.endpoints[0].port, port)

  for (const args of calls) {
    if (args.some((x) => x === 'bootstrap' || x === 'init')) {
      assert.ok(!args.includes('--allow-write'), `init/bootstrap 命令不得传 --allow-write 绕开 Grant：${args.join(' ')}`)
    }
  }
  assert.ok(res && (res.project || res.ok !== false))
})

test('2-5 createProject 在 mproxy 启动失败时抛错、不绑定会话、回滚 scope 并标记 init_failed', async (t) => {
  const tmp = mkdtempSync(join(tmpdir(), 'apf-b2-init-fail-'))
  t.after(() => rmSync(tmp, { recursive: true, force: true }))
  const ws = join(tmp, 'workspace')
  mkdirSync(ws, { recursive: true })
  const projectPath = join(ws, 'broken-project')

  let bound = false
  const svc = Object.create(ArmamentService.prototype)
  svc.workspaceDir = ws
  svc.frameworkDir = REPO_ROOT
  svc.dataDir = join(tmp, 'data')
  svc.ensureWritable = () => {}
  svc.resolveCallerTarget = async () => null
  svc.targets = async () => ({
    workspace: ws,
    targets: existsSync(projectPath) ? [{ name: 'broken-project', base_name: 'broken-project', path: projectPath }] : [],
  })
  svc._resolveTooling = async () => ({ bodyPath: join(REPO_ROOT, 'body.py'), python: 'python' })
  svc.bindSession = async () => { bound = true }
  svc._audit = async () => {}
  svc.autoDispatch = { async syncTarget() {} }
  svc._runTool = async (python, args) => {
    const a = args.map(String)
    if (a.some((x) => x.endsWith('capture.py'))) {
      return { stdout: JSON.stringify({ ok: false, error: 'simulated mitmdump start failure' }), stderr: 'boom' }
    }
    mkdirSync(projectPath, { recursive: true })
    writeFileSync(join(projectPath, 'target.json'), JSON.stringify({ name: 'broken-project' }))
    return { stdout: JSON.stringify({ ok: true }), stderr: '' }
  }

  await assert.rejects(
    svc.createProject({ name: 'broken-project', scope: ['http://127.0.0.1:18992'] }, {}),
    (err) => {
      assert.ok(/INIT_FAILED|init_failed|CAPTURE|mproxy/i.test(String(err && (err.message || err))))
      return true
    },
    'mproxy 启动失败时 createProject 必须抛错而非继续绑定会话',
  )
  assert.equal(bound, false, 'mproxy 启动失败时绝不可调用 bindSession 绑定会话')
  assert.equal(existsSync(join(projectPath, 'scope.json')), false,
    'mproxy 启动失败后不得留下可派单的 scope.json（必须回滚删除或改名归档）')
  const tjPath = join(projectPath, 'target.json')
  if (existsSync(tjPath)) {
    const tj = JSON.parse(readFileSync(tjPath, 'utf8'))
    assert.equal(tj.init_status, 'init_failed', 'target.json 必须标记 init_status = "init_failed"')
  }
  const stPath = join(projectPath, 'state', 'init-state.json')
  if (existsSync(stPath)) {
    const st = JSON.parse(readFileSync(stPath, 'utf8'))
    assert.equal(st.status || st.state || st.init_status, 'init_failed')
  }
})
