#!/usr/bin/env node
/**
 * 统一测试门禁 runner（S0-3 / 任务卡 0-7）。
 *
 * 用法：
 *   node scripts/run-tests.mjs                  # 跑 Node 单测 + Python 单测（+ 传 --integration 时也跑集成）
 *   node scripts/run-tests.mjs --python <exe>   # 指定 Python 解释器
 *   node scripts/run-tests.mjs --node-only      # 只跑 Node 单测
 *   node scripts/run-tests.mjs --python-only    # 只跑 Python 单测
 *   node scripts/run-tests.mjs --unit-only      # 只跑单测（默认即不含集成）
 *   node scripts/run-tests.mjs --integration    # 在单测之外追加 tests/integration 集成测试
 *   node scripts/run-tests.mjs --integration-only # 只跑 tests/integration 集成测试
 *   node scripts/run-tests.mjs --self-test      # 注入临时失败样例，验证 runner 确实非零退出（0-7）
 *
 * 退出码：任一套件失败 → 退出码 1；全部通过（或 --self-test 验证符合预期）→ 退出码 0。
 */
import { spawnSync } from 'node:child_process'
import { writeSync, existsSync, mkdtempSync, mkdirSync, rmSync, readdirSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

// 同步写 stdout/stderr：避免同步 spawnSync 循环阻塞事件循环导致管道日志积压，且不受 process.exit 截断。
const logOut = (s) => { try { writeSync(1, String(s) + '\n') } catch {} }
const logErr = (s) => { try { writeSync(2, String(s) + '\n') } catch {} }
console.log = (...args) => logOut(args.join(' '))
console.error = (...args) => logErr(args.join(' '))

export function findPythonFromEnv(explicit = '') {
  const fromArg = String(explicit || '').trim()
  if (fromArg) return fromArg
  const fromEnv = String(process.env.APF_PYTHON || process.env.ARMAMENT_PYTHON || '').trim()
  if (fromEnv) return fromEnv
  const home = process.env.USERPROFILE || process.env.HOME || ''
  const portable = home ? join(home, '.dsh', 'armament', 'runtime', `${process.platform}-${process.arch}`, 'python', 'Scripts', 'python.exe') : ''
  if (portable && existsSync(portable)) return portable
  return 'python'
}

export function listFilesRecursive(dir, predicate) {
  if (!existsSync(dir)) return []
  const out = []
  const walk = (d) => {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === '__pycache__' || entry.name === '.git') continue
      const full = join(d, entry.name)
      if (entry.isDirectory()) walk(full)
      else if (entry.isFile() && predicate(entry.name)) out.push(full)
    }
  }
  walk(dir)
  return out.sort()
}

export function runNodeSuite(files, { cwd = REPO_ROOT, label = 'node-unit', timeoutMs = 1800000 } = {}) {
  if (!files.length) {
    console.log(`[${label}] 无匹配 .test.mjs 文件`)
    return { ok: true, exitCode: 0, label, count: 0 }
  }
  const started = Date.now()
  console.log(`\n[${label}] 运行 ${files.length} 个 Node 测试文件…`)
  const pyExe = findPythonFromEnv('')
  const childEnv = {
    ...process.env,
    PYTHONDONTWRITEBYTECODE: '1',
    APF_PYTHON: process.env.APF_PYTHON || pyExe,
    ARMAMENT_PYTHON: process.env.ARMAMENT_PYTHON || pyExe,
    APF_SYSTEM_PAC: process.env.APF_SYSTEM_PAC || '0',
  }
  // 关键：若本进程自身是在 node --test 子进程里被调用的，NODE_TEST_CONTEXT=child-v8 会让
  // 子 node 误以为自己只是测试 worker 而不真正执行 --test 编排（失败也返回 exit=0）。必须剥掉！
  delete childEnv.NODE_TEST_CONTEXT
  const r = spawnSync(process.execPath, ['--test', '--test-reporter=tap', '--test-concurrency=2', ...files], {
    cwd,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 256 * 1024 * 1024,
    env: childEnv,
  })
  const out = `${r.stdout || ''}${r.stderr || ''}`
  const summaryLines = out.split(/\r?\n/).filter(l => /^# (tests|pass|fail|cancelled|skipped|todo|duration_ms)\b/.test(l.trim()))
  const durationMs = Date.now() - started
  const ok = r.status === 0 && !r.error
  console.log(`[${label}] ${ok ? 'PASS' : 'FAIL'} exit=${r.status} signal=${r.signal || '-'} err=${r.error ? (r.error.code || r.error.message) : '-'} 用时=${durationMs}ms`)
  if (summaryLines.length) console.log(summaryLines.map(l => `  ${l}`).join('\n'))
  if (!ok) {
    // 打印失败测试详情便于 CI/排障
    const failBlocks = out.split(/\n(?=not ok \d+ - )/).filter(b => b.startsWith('not ok '))
    if (failBlocks.length) {
      console.log(`[${label}] 失败用例摘录（共 ${failBlocks.length} 个顶层块）：`)
      for (const b of failBlocks.slice(0, 20)) {
        console.log(b.split(/\r?\n/).slice(0, 140).join('\n'))
        console.log('---FAIL-BLOCK-END---')
      }
    } else {
      console.log(out.slice(-12000))
    }
  }
  return { ok, exitCode: r.status ?? 1, label, count: files.length }
}

const PY_RUNNER_BOOTSTRAP = `
import importlib.util, inspect, sys, unittest
from pathlib import Path
fp = Path(sys.argv[1]).resolve()
repo_root = Path(sys.argv[2]).resolve()
for p in (str(fp.parent), str(fp.parent.parent), str(repo_root)):
    if p not in sys.path:
        sys.path.insert(0, p)
spec = importlib.util.spec_from_file_location("_apf_test_mod_" + str(abs(hash(str(fp)))), str(fp))
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
suite = unittest.TestSuite()
suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(mod))
test_case_ids = set()
for s in list(suite):
    for item in (s if isinstance(s, unittest.TestSuite) else [s]):
        test_case_ids.add(getattr(item, '_testMethodName', None))
extra = 0
for name, obj in list(vars(mod).items()):
    if name.startswith('test_') and inspect.isfunction(obj):
        suite.addTest(unittest.FunctionTestCase(obj))
        extra += 1
total = suite.countTestCases()
if total <= 0:
    print("APF_RUNNER_ERROR: 0 个测试用例被收集（禁止无 unittest.main() 或空文件假绿通过）", file=sys.stderr)
    sys.exit(2)
res = unittest.TextTestRunner(verbosity=2, stream=sys.stderr).run(suite)
sys.exit(0 if (res.wasSuccessful() and res.testsRun > 0) else 1)
`

export function runPythonSuite(files, { python, cwd = REPO_ROOT, label = 'python-unit' } = {}) {
  if (!files.length) {
    console.log(`[${label}] 无匹配 test_*.py 文件`)
    return { ok: true, exitCode: 0, label, count: 0 }
  }
  const started = Date.now()
  console.log(`\n[${label}] 使用 ${python} 逐个运行 ${files.length} 个 Python 测试文件…`)
  const failures = []
  for (const file of files) {
    const rel = relative(cwd, file)
    const t0 = Date.now()
    const unitDir = join(cwd, 'tests', 'unit')
    const r = spawnSync(python, ['-B', '-c', PY_RUNNER_BOOTSTRAP, file, cwd], {
      cwd,
      encoding: 'utf8',
      timeout: 600000,
      maxBuffer: 256 * 1024 * 1024,
      env: {
        ...process.env,
        APF_PYTHON: process.env.APF_PYTHON || python,
        ARMAMENT_PYTHON: process.env.ARMAMENT_PYTHON || python,
        APF_SYSTEM_PAC: process.env.APF_SYSTEM_PAC || '0',
        PYTHONDONTWRITEBYTECODE: '1',
        PYTHONUTF8: '1',
        PYTHONIOENCODING: 'utf-8',
        PYTHONPATH: `${unitDir}${process.platform === 'win32' ? ';' : ':'}${cwd}`,
      },
    })
    const code = r.status
    const dt = Date.now() - t0
    const out = `${r.stdout || ''}${r.stderr || ''}`
    if (code === 0 && !r.error) {
      const tail = out.trim().split(/\r?\n/).slice(-2).join(' ')
      console.log(`  PASS ${rel} (${dt}ms) ${tail}`)
    } else {
      const msg = `  FAIL ${rel} (exit=${code}, signal=${r.signal}, err=${r.error ? (r.error.code || r.error.message) : '-'}, ${dt}ms)`
      console.log(msg)
      const detail = out.trim().split(/\r?\n/).slice(-80).map(l => `    ${l}`).join('\n')
      console.log(detail)
      logErr(`PY_SUITE_FAIL_DETAIL ${rel}:\n` + detail.split('\n').slice(-40).join('\n').slice(-3500))
      failures.push({ file: rel, exitCode: code, signal: r.signal })
    }
  }
  const durationMs = Date.now() - started
  const ok = failures.length === 0
  console.log(`[${label}] ${ok ? 'PASS' : 'FAIL'} 文件数=${files.length} 失败=${failures.length} 用时=${durationMs}ms`)
  return { ok, exitCode: ok ? 0 : 1, label, count: files.length, failures }
}

function selfTest(python) {
  console.log('[self-test] 在临时目录注入 Node 与 Python 失败样例，验证 run-tests 确实非零退出…')
  const dir = mkdtempSync(join(tmpdir(), 'apf-runner-selftest-'))
  try {
    const nDir = join(dir, 'node')
    const pDir = join(dir, 'py')
    mkdirSync(nDir, { recursive: true })
    mkdirSync(pDir, { recursive: true })
    const badNode = join(nDir, 'intentional_fail.test.mjs')
    writeFileSync(badNode, "import test from 'node:test'\ntest('intentional failure sample', () => { throw new Error('APF_SELFTEST_FAIL_MARKER_NODE') })\n", 'utf8')
    const badPy = join(pDir, 'test_intentional_fail.py')
    writeFileSync(badPy, 'import unittest\nclass T(unittest.TestCase):\n    def test_fail(self):\n        self.fail("APF_SELFTEST_FAIL_MARKER_PY")\n', 'utf8')
    const bareBadPy = join(pDir, 'test_bare_fail.py')
    writeFileSync(bareBadPy, 'def test_bare_fail():\n    assert False, "APF_SELFTEST_BARE_FAIL"\n', 'utf8')
    const emptyPy = join(pDir, 'test_empty_zero.py')
    writeFileSync(emptyPy, 'VALUE = 42\n', 'utf8')

    const rn = runNodeSuite([badNode], { cwd: dir, label: 'selftest-bad-node' })
    const rp = runPythonSuite([badPy, bareBadPy, emptyPy], { python, cwd: dir, label: 'selftest-bad-py' })
    if (rn.exitCode !== 0 && rp.exitCode !== 0 && (rp.failures?.length || 0) === 3) {
      console.log(`SELF-TEST OK: 注入失败样例均产生非零退出（node=${rn.exitCode}, python_failed_files=${rp.failures.length}/3）`)
      return 0
    }
    console.error(`SELF-TEST FAILED: runner 未正确失败（node=${rn.exitCode}, python_failed_files=${rp.failures?.length}）`)
    return 1
  } finally {
    try { rmSync(dir, { recursive: true, force: true }) } catch {}
  }
}

function main(argv) {
  const args = argv.slice(2)
  const pyIdx = args.indexOf('--python')
  const python = findPythonFromEnv(pyIdx >= 0 ? args[pyIdx + 1] : '')

  if (args.includes('--self-test')) {
    process.exitCode = selfTest(python)
    return
  }

  const nodeOnly = args.includes('--node-only')
  const pyOnly = args.includes('--python-only')
  const unitOnly = args.includes('--unit-only') || (!args.includes('--integration') && !args.includes('--integration-only'))
  const integrationOnly = args.includes('--integration-only')
  const includeIntegration = integrationOnly || (!unitOnly && !nodeOnly && !pyOnly) || args.includes('--integration')

  const results = []
  const unitDir = join(REPO_ROOT, 'tests', 'unit')
  const intDir = join(REPO_ROOT, 'tests', 'integration')

  let gateFiles = []
  if (!pyOnly && !integrationOnly) {
    const nodeFiles = listFilesRecursive(unitDir, n => n.endsWith('.test.mjs'))
    // runner_and_track 会在干净追踪文件副本里跑完整 npm test（嵌套跑一遍全部套件），
    // 放到最后单独批次执行，避免与外层 mitmdump E2E 并发争抢 CPU/端口导致超时。
    const isRunnerTrack = p => basename(p) === 'runner_and_track.test.mjs'
    gateFiles = nodeFiles.filter(isRunnerTrack)
    const mainNodeFiles = nodeFiles.filter(f => !isRunnerTrack(f))
    if (mainNodeFiles.length) results.push(runNodeSuite(mainNodeFiles, { label: 'node-unit' }))
  }
  if (!nodeOnly && !integrationOnly) {
    const pyFiles = listFilesRecursive(unitDir, n => /^test_.*\.py$/.test(n))
    results.push(runPythonSuite(pyFiles, { python, label: 'python-unit' }))
  }
  if (includeIntegration) {
    const intFiles = listFilesRecursive(intDir, n => n.endsWith('.mjs'))
    results.push(runNodeSuite(intFiles, { label: 'node-integration' }))
  }
  if (gateFiles.length) {
    results.push(runNodeSuite(gateFiles, { label: 'node-gate-clean-set', timeoutMs: 1800000 }))
  }

  const failed = results.filter(r => !r.ok)
  console.log(`\n===== 测试汇总：${results.length - failed.length}/${results.length} 套件通过 =====`)
  for (const r of results) {
    console.log(`  ${r.ok ? '✔' : '✘'} ${r.label} (exit=${r.exitCode})`)
  }
  process.exitCode = failed.length ? 1 : 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv)
}
