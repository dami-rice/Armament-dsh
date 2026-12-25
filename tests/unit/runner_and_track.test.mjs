import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const IS_CLEAN_SET_RUN = process.env.APF_CLEAN_SET_CHECK === '1'
const GIT_CANDIDATES = [
  process.env.APF_GIT || '',
  join(process.env.USERPROFILE || process.env.HOME || '', '.qoder-cn', 'bin', 'git', 'cmd', 'git.exe'),
  'C:\\Program Files\\Git\\cmd\\git.exe',
  'git',
].filter(Boolean)

function resolveGit() {
  for (const g of GIT_CANDIDATES) {
    const r = spawnSync(g, ['--version'], { encoding: 'utf8', windowsHide: true })
    if (r.status === 0) return g
  }
  return 'git'
}

function resolveNpmCli() {
  const cands = [
    process.env.npm_execpath && process.env.npm_execpath.endsWith('.js') ? process.env.npm_execpath : '',
    join(dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    join(dirname(process.execPath), '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    join('C:', 'Program Files', 'nodejs', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
  ].filter(Boolean)
  for (const c of cands) {
    if (existsSync(c)) return c
  }
  for (const dir of String(process.env.PATH || '').split(delimiter).filter(Boolean)) {
    const p = join(dir, 'node_modules', 'npm', 'bin', 'npm-cli.js')
    if (existsSync(p)) return p
  }
  return ''
}

function runNpm(args, { cwd, env, timeoutMs = 600000 } = {}) {
  const baseEnv = { ...(env || process.env) }
  delete baseEnv.NODE_TEST_CONTEXT
  // Windows 环境变量键大小写不敏感：普通对象展开会保留原生的 'Path'，再写 'PATH' 会产生两个键，npm 取到截断的 PATH
  const existingPathKey = Object.keys(baseEnv).find(k => k.toLowerCase() === 'path')
  const prevPath = existingPathKey ? baseEnv[existingPathKey] : ''
  if (existingPathKey) delete baseEnv[existingPathKey]
  baseEnv.PATH = `${dirname(process.execPath)}${delimiter}${prevPath || ''}`
  const npmCli = resolveNpmCli()
  if (npmCli) {
    return spawnSync(process.execPath, [npmCli, ...args], {
      cwd,
      env: baseEnv,
      encoding: 'utf8',
      shell: false,
      windowsHide: true,
      timeout: timeoutMs,
      maxBuffer: 64 * 1024 * 1024,
    })
  }
  const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm'
  const comspec = process.env.ComSpec || 'cmd.exe'
  const quoted = [npmCmd, ...args.map(a => `"${String(a).replace(/"/g, '\\"')}"`)].join(' ')
  return spawnSync(comspec, ['/d', '/s', '/c', quoted], {
    cwd,
    env: baseEnv,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    timeout: timeoutMs,
    maxBuffer: 64 * 1024 * 1024,
  })
}

test('0-7 runner --self-test exits 0 and package.json has test & clean pack files list', async () => {
  const r = spawnSync(process.execPath, [join(REPO_ROOT, 'scripts', 'run-tests.mjs'), '--self-test'], {
    cwd: REPO_ROOT, encoding: 'utf8', timeout: 60000,
  })
  assert.equal(r.status, 0, `run-tests.mjs --self-test 应退出 0：\n${r.stdout}\n${r.stderr}`)

  const pkg = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8'))
  assert.ok(pkg.scripts && pkg.scripts.test, 'package.json scripts.test 必须存在')
  // npm test 必须串起单测与隔离 E2E（scripts.test 含 --integration 或 runner 默认含集成）
  assert.match(String(pkg.scripts.test), /--integration/, 'npm test（scripts.test）应显式带 --integration 以包含隔离 E2E')

  const pack = runNpm(['pack', '--dry-run', '--json'], { cwd: REPO_ROOT, timeoutMs: 60000 })
  assert.equal(pack.status, 0, `npm pack --dry-run 应成功：${pack.stderr}`)
  const info = JSON.parse(pack.stdout)[0]
  const paths = (info.files || []).map(f => String(f.path).replace(/\\/g, '/'))
  for (const p of paths) {
    assert.ok(!p.startsWith('archive/') && !p.includes('/archive/'), `npm pack 不得包含 archive/：${p}`)
    assert.ok(!p.startsWith('runtime/'), `npm pack 不得包含 runtime/：${p}`)
    assert.ok(!p.startsWith('tests/'), `npm pack 不得包含 tests/：${p}`)
    assert.ok(!p.includes('__pycache__') && !p.endsWith('.pyc'), `npm pack 不得包含缓存文件：${p}`)
  }
})

test('0-7 runner catches intentional failing test samples (non-zero exit)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'apf-runner-exit-test-'))
  try {
    const { runNodeSuite, runPythonSuite, findPythonFromEnv } = await import(
      pathToFileURL(join(REPO_ROOT, 'scripts', 'run-tests.mjs')).href
    )
    const badN = join(dir, 'bad.test.mjs')
    writeFileSync(badN, "import test from 'node:test'\ntest('exit 1 sample', () => { process.exit(1) })\n")
    const rn = runNodeSuite([badN], { cwd: dir, label: 'unit-check-bad-node' })
    assert.notEqual(rn.exitCode, 0, '注入 process.exit(1) 假测试时 runNodeSuite 必须返回非零 exitCode')

    const badPy = join(dir, 'test_bad_exit.py')
    writeFileSync(badPy, 'import os\ndef test_exit_one():\n    os._exit(1)\n')
    const py = findPythonFromEnv(process.env.APF_PYTHON || '')
    const rp = runPythonSuite([badPy], { python: py, cwd: dir, label: 'unit-check-bad-py' })
    assert.notEqual(rp.exitCode, 0, '注入 os._exit(1) 假测试时 runPythonSuite 必须返回非零 exitCode')
  } finally {
    try { rmSync(dir, { recursive: true, force: true }) } catch {}
  }
})

test('0-7 clean tracked-file set: git ls-files contains tests/unit and runs npm test self-containedly', { skip: IS_CLEAN_SET_RUN, timeout: 1260000 }, async () => {
  const git = resolveGit()
  const ls = spawnSync(git, ['ls-files', '--cached', '--others', '--exclude-standard', '-z'], {
    cwd: REPO_ROOT, encoding: 'utf8', windowsHide: true, maxBuffer: 32 * 1024 * 1024,
  })
  assert.equal(ls.status, 0, `git ls-files 失败：${ls.stderr}`)
  const files = ls.stdout.split('\0').filter(Boolean)
  const trackedTests = files.filter(f => f.startsWith('tests/unit/'))
  assert.ok(trackedTests.length >= 5, `git ls-files tests/unit 应非空且包含本批测试，实得 ${trackedTests.length}`)

  const tmp = mkdtempSync(join(tmpdir(), 'apf-clean-set-'))
  try {
    for (const rel of files) {
      const src = join(REPO_ROOT, rel)
      if (!existsSync(src)) continue
      const dst = join(tmp, rel)
      mkdirSync(dirname(dst), { recursive: true })
      copyFileSync(src, dst)
    }
    // 确认干净集合不依赖未入库的 _sandbox 等文件
    assert.ok(existsSync(join(tmp, 'tests', 'unit', '_sandbox.py')))
    assert.ok(existsSync(join(tmp, 'tests', 'unit', '_sandbox.mjs')))
    assert.ok(existsSync(join(tmp, 'scripts', 'run-tests.mjs')))

    const r = runNpm(['test'], {
      cwd: tmp,
      env: {
        ...process.env,
        APF_CLEAN_SET_CHECK: '1',
        PYTHONDONTWRITEBYTECODE: '1',
        ...(process.env.APF_PYTHON ? { APF_PYTHON: process.env.APF_PYTHON } : {}),
        ...(process.env.ARMAMENT_PYTHON ? { ARMAMENT_PYTHON: process.env.ARMAMENT_PYTHON } : {}),
        ...(process.env.ARMAMENT_PORTABLE_BASH ? { ARMAMENT_PORTABLE_BASH: process.env.ARMAMENT_PORTABLE_BASH } : {}),
      },
      timeoutMs: 1200000,
    })
    assert.equal(r.status, 0,
      `干净追踪文件集合内跑 npm test 必须全绿！\n--- tail stdout ---\n${String(r.stdout || '').slice(-9000)}\n--- tail stderr ---\n${String(r.stderr || '').slice(-5000)}`)
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }) } catch {}
  }
})
