/**
 * hermetic 便携执行预检：替代本地手动的 tests/portable_trial.mjs。
 * 原版问题：测的是已安装到 ~/.dsh/... 的旧插件副本、写固定 /tmp/arm-preflight.txt。
 * 本版本：始终测当前仓库代码（REPO_ROOT）、全部产物落沙箱临时目录、结束自动清理。
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { executePortableScript } from '../../portable_exec.js'
import {
  REPO_ROOT, createSandbox, findBash, findMitmdump, findPython, writeProject,
} from '../unit/_sandbox.mjs'

test('portable_trial（hermetic）：预检命令走当前仓库脚本并在目标沙箱内落盘', async (t) => {
  const sb = createSandbox(t)
  const targetDir = join(sb.workspace, 'proj-trial')
  writeProject(targetDir, { host: '127.0.0.1', port: 18991 })

  const py = findPython()
  const bash = findBash()
  const mitm = findMitmdump(py)
  const runtime = { bash: { path: bash }, python: py, mitmdump: mitm }

  const res = await executePortableScript({
    runtime,
    script: [
      'echo "bash_ok=$(uname -s)"',
      'python -B -c "import sys; print(\'py_ver=\' + sys.version.split()[0])"',
      'python -B -c "import importlib.util,os; p=os.path.join(os.environ.get(\'ARMAMENT_FRAMEWORK_DIR\',\'\'),\'skills\',\'_shared\',\'probe_gate.py\'); s=importlib.util.spec_from_file_location(\'pg\',p); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); print(\'probe_gate_loaded=\' + str(hasattr(m,\'fetch\')))"',
      `printf 'sandbox-ok' > "preflight-marker.txt"`,
    ].join('\n'),
    targetPath: targetDir,
    proxy: {},
    headers: { 'X-APF-Intent': 'trial-intent' },
    timeoutMs: 60000,
    frameworkDir: REPO_ROOT,
    logRoot: join(sb.root, 'exec-logs'),
    env: sb.env({ ARMAMENT_PORTABLE_BASH: bash }),
  })

  assert.equal(res.exit_code, 0, `预检脚本应成功：stderr=${res.stderr}\nstdout=${res.stdout}`)
  assert.ok(String(res.stdout).includes('bash_ok='), 'bash 可用')
  assert.ok(String(res.stdout).includes('py_ver='), 'python 可用')
  assert.ok(String(res.stdout).includes('probe_gate_loaded=True'), `probe_gate 应从当前仓库加载：${res.stdout}`)
  const marker = join(targetDir, 'preflight-marker.txt')
  assert.ok(existsSync(marker), '标记文件必须落在沙箱 target 内，而非 /tmp 固定路径')
  assert.equal(readFileSync(marker, 'utf8'), 'sandbox-ok')
})
