/**
 * Portable 执行器：用便携 POSIX bash 运行 Worker 脚本，并自动注入
 * mproxy 代理、CA 证书与当前派单的租约请求头。
 *
 * 安全约束：
 *  - 临时 curlrc / sitecustomize 放在系统临时目录，执行后删除；
 *  - fencing token 只在内存环境变量与临时 curlrc 中出现，不写入日志；
 *  - stdout/stderr 落盘前脱敏 token；
 *  - 工作目录限制在当前目标目录内，禁止跳出。
 */
import { spawn } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { existsSync } from 'node:fs'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { delimiter, dirname, isAbsolute, join, relative, resolve } from 'node:path'

import { resolvePython } from './dashboard_host.js'
import {
  PORTABLE_SITECUSTOMIZE,
  buildCurlrc,
  buildExecScript,
  findBash,
  findMitmdump,
  redactSecrets,
  runtimeManifestSummary,
  runtimeRoots,
  toCurlPath,
  toShellPath,
} from './portable_runtime.js'

export class PortableExecError extends Error {
  constructor(code, message, status = 500) {
    super(message)
    this.name = 'PortableExecError'
    this.code = code
    this.status = status
  }
}

/** 检查 portable 运行时是否完整：bash + python + mitmdump。 */
export async function inspectPortableRuntime({
  frameworkDir = '',
  dataDir = '',
  pythonPath = '',
  env = process.env,
  platform = process.platform,
  arch = process.arch,
  verifyVersion = true,
  runtimeDirs = [],
  knownPython = '',
  knownPythonVersion = '',
} = {}) {
  const roots = [
    ...runtimeRoots({ frameworkDir, dataDir, env, platform, arch }),
    ...runtimeDirs.map(value => resolve(String(value))),
  ]
  const bash = findBash({ roots, env, platform })
  let python = String(knownPython || '').trim()
  let pythonVersion = String(knownPythonVersion || '').trim()
  if (!python) {
    try {
      const resolved = await resolvePython({
        pythonPath,
        env,
        frameworkDir,
        dataDir,
        runtimeDirs: roots,
        verifyVersion,
      })
      python = resolved.python
      pythonVersion = resolved.version || ''
    } catch {
      python = ''
    }
  }
  const mitmdump = findMitmdump({ python, env, platform })
  const summary = runtimeManifestSummary({ bash, python, mitmdump, pythonVersion })
  return {
    ...summary,
    roots,
    bash,
    python,
    mitmdump,
    platform,
    arch,
  }
}

function killProcessTree(child, platform) {
  if (!child || !child.pid) return
  if (platform === 'win32') {
    try {
      const killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
        windowsHide: true,
        stdio: 'ignore',
      })
      killer.on('error', () => {})
    } catch {
      try { child.kill() } catch {}
    }
    return
  }
  try {
    process.kill(-child.pid, 'SIGKILL')
  } catch {
    try { child.kill('SIGKILL') } catch {}
  }
}

function collectChunks(stream, maxBytes) {
  const state = { chunks: [], total: 0, truncated: false }
  stream.on('data', (chunk) => {
    if (!chunk || !chunk.length) return
    const remaining = maxBytes - state.total
    if (remaining <= 0) {
      state.truncated = true
      return
    }
    const take = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk
    state.chunks.push(Buffer.from(take))
    state.total += take.length
    if (take.length < chunk.length) state.truncated = true
  })
  return state
}

function decodeCollected(state) {
  return Buffer.concat(state.chunks).toString('utf8')
}

function buildExecEnv({
  env,
  platform,
  runtime,
  proxyUrl,
  caCert,
  headers,
  workDir,
  targetRoot,
  frameworkDir,
  curlDir,
  pylibDir,
}) {
  const out = { ...env }
  for (const key of [
    'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
    'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
    'CURL_HOME', 'PYTHONPATH', 'APF_LEASE_HEADERS_JSON',
  ]) {
    delete out[key]
  }
  if (proxyUrl) {
    for (const key of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy']) {
      out[key] = proxyUrl
    }
  }
  // 关键：不再豁免 localhost/127.0.0.1，否则映射到本机的便携目标会绕过 mproxy。
  out.NO_PROXY = ''
  out.no_proxy = ''
  if (caCert) {
    const ca = toCurlPath(caCert, platform)
    for (const key of ['REQUESTS_CA_BUNDLE', 'SSL_CERT_FILE', 'CURL_CA_BUNDLE', 'NODE_EXTRA_CA_CERTS']) {
      out[key] = ca
    }
  }
  out.CURL_HOME = curlDir
  out.PYTHONPATH = [pylibDir, env.PYTHONPATH || ''].filter(Boolean).join(delimiter)
  out.PYTHONUTF8 = '1'
  out.PYTHONIOENCODING = 'utf-8'
  out.APF_LEASE_HEADERS_JSON = JSON.stringify(headers || {})
  out.ARMAMENT_TARGET_DIR = toShellPath(targetRoot || workDir, platform)
  out.ARMAMENT_EXEC_CWD = toShellPath(workDir, platform)
  out.ARMAMENT_TARGET_DIR_WIN = targetRoot || workDir
  if (frameworkDir) {
    out.ARMAMENT_FRAMEWORK_DIR = frameworkDir
    out.ARMAMENT_CAPTURE_SCRIPT = toShellPath(join(frameworkDir, 'capture.py'), platform)
  }
  const pathParts = []
  if (runtime?.python) pathParts.push(dirname(runtime.python))
  if (runtime?.mitmdump) pathParts.push(dirname(runtime.mitmdump))
  const uniqueParts = [...new Set(pathParts.filter(Boolean))]
  out.PATH = [...uniqueParts, env.PATH || ''].filter(Boolean).join(delimiter)
  return out
}

/**
 * 执行一段 POSIX bash 脚本。调用方负责提供已解析的 runtime / proxy / headers。
 */
export async function executePortableScript({
  runtime,
  script,
  cwd = '',
  targetPath,
  proxy = {},
  headers = {},
  timeoutMs = 120000,
  frameworkDir = '',
  logRoot = '',
  env = process.env,
  platform = process.platform,
  maxOutputBytes = 8 * 1024 * 1024,
} = {}) {
  if (!runtime?.bash?.path) {
    throw new PortableExecError('PORTABLE_BASH_MISSING', '未找到可用的便携 POSIX bash；请运行 scripts/install-portable-runtime.ps1 准备 runtime 目录。', 500)
  }
  if (!runtime?.python) {
    throw new PortableExecError('PORTABLE_PYTHON_MISSING', '未找到可用的便携 Python；请准备 runtime 或设置 ARMAMENT_PYTHON。', 500)
  }
  const scriptText = String(script ?? '')
  if (!scriptText.trim()) {
    throw new PortableExecError('INVALID_PARAMS', 'script 不能为空。', 400)
  }
  if (scriptText.length > 256 * 1024) {
    throw new PortableExecError('INVALID_PARAMS', 'script 过大（上限 256KB），请拆分或先写入文件再执行。', 400)
  }
  const timeout = Math.max(1000, Math.min(600000, Math.floor(Number(timeoutMs) || 120000)))

  const targetRoot = resolve(String(targetPath || ''))
  if (!targetPath || !existsSync(targetRoot)) {
    throw new PortableExecError('TARGET_NOT_FOUND', '目标目录不存在，无法执行 armament_exec。', 404)
  }
  const requestedCwd = String(cwd || '').trim()
  const workDir = requestedCwd ? resolve(targetRoot, requestedCwd) : targetRoot
  const relCwd = relative(targetRoot, workDir)
  if (relCwd.startsWith('..') || isAbsolute(relCwd)) {
    throw new PortableExecError('INVALID_PARAMS', 'cwd 必须位于当前目标目录内。', 400)
  }
  if (!existsSync(workDir)) {
    throw new PortableExecError('INVALID_PARAMS', `cwd 不存在：${requestedCwd}`, 400)
  }

  const logBase = logRoot ? resolve(String(logRoot)) : join(targetRoot, 'inventory', 'exec-logs')
  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z')
  const runId = `${stamp}-${randomBytes(3).toString('hex')}`
  const logDir = join(logBase, runId)
  await mkdir(logDir, { recursive: true })

  const tempDir = await mkdtemp(join(tmpdir(), 'armament-exec-'))
  const scriptPath = join(tempDir, 'run.sh')
  const curlDir = join(tempDir, 'curl')
  const pylibDir = join(tempDir, 'pylib')
  let child = null
  let timer = null
  let timedOut = false
  const startedAt = Date.now()
  const timerFired = { value: false }

  try {
    await mkdir(curlDir, { recursive: true })
    await mkdir(pylibDir, { recursive: true })
    const scriptBody = buildExecScript(scriptText)
    await writeFile(scriptPath, scriptBody, 'utf8')
    const curlrc = buildCurlrc({
      proxyUrl: proxy.proxyUrl || '',
      caCert: proxy.caCert || '',
      headers,
      platform,
    })
    await writeFile(join(curlDir, '.curlrc'), curlrc, 'utf8')
    await writeFile(join(curlDir, '_curlrc'), curlrc, 'utf8')
    await writeFile(join(pylibDir, 'sitecustomize.py'), PORTABLE_SITECUSTOMIZE, 'utf8')

    const childEnv = buildExecEnv({
      env,
      platform,
      runtime,
      proxyUrl: proxy.proxyUrl || '',
      caCert: proxy.caCert || '',
      headers,
      workDir,
      targetRoot,
      frameworkDir,
      curlDir,
      pylibDir,
    })

    const result = await new Promise((resolvePromise) => {
      let spawnError = null
      const outState = { chunks: [], total: 0, truncated: false }
      const errState = { chunks: [], total: 0, truncated: false }
      try {
        // 优先用 GNU timeout 在 POSIX 进程组内终止整棵命令进程树（Windows taskkill /T 存在 fork 竞态漏杀）；
        // Node 侧 timer 作为兜底，略晚于 timeout 的 TERM + 2s KILL 窗口。
        const timeoutSeconds = (timeout / 1000).toFixed(3)
        const wrapper = 'if command -v timeout >/dev/null 2>&1; then exec timeout -k 2 "$1" bash "$2"; else exec bash "$2"; fi'
        child = spawn(
          runtime.bash.path,
          ['--login', '-c', wrapper, 'armament_exec', timeoutSeconds, toShellPath(scriptPath, platform)],
          {
            cwd: workDir,
            env: childEnv,
            windowsHide: true,
            detached: platform !== 'win32',
            stdio: ['ignore', 'pipe', 'pipe'],
          },
        )
      } catch (error) {
        spawnError = error
        resolvePromise({ code: -1, signal: null, spawnError, outState, errState })
        return
      }
      const stdout = collectChunks(child.stdout, maxOutputBytes)
      const stderr = collectChunks(child.stderr, maxOutputBytes)
      Object.assign(outState, stdout)
      Object.assign(errState, stderr)
      child.stdout.on('error', () => {})
      child.stderr.on('error', () => {})
      child.on('error', (error) => {
        spawnError = error
      })
      timer = setTimeout(() => {
        timerFired.value = true
        killProcessTree(child, platform)
      }, timeout + 2500)
      child.on('close', (code, signal) => {
        if (timer) {
          clearTimeout(timer)
          timer = null
        }
        resolvePromise({ code, signal, spawnError, outState, errState })
      })
    })

    const rawStdout = result.spawnError ? '' : decodeCollected(result.outState)
    const rawStderr = result.spawnError
      ? `armament_exec 启动失败：${result.spawnError.message || result.spawnError}`
      : decodeCollected(result.errState)
    const stdout = redactSecrets(rawStdout, headers)
    const stderr = redactSecrets(rawStderr, headers)
    const durationMs = Date.now() - startedAt
    const exitCode = Number.isInteger(result.code) ? result.code : -1
    // GNU timeout 超时退出码为 124；Node 兜底 timer 触发同样视为超时。
    timedOut = timerFired.value || result.code === 124
    const ok = !timedOut && exitCode === 0 && !result.spawnError

    await writeFile(join(logDir, 'stdout.log'), stdout, 'utf8')
    await writeFile(join(logDir, 'stderr.log'), stderr, 'utf8')
    const meta = {
      backend: 'portable',
      bash_kind: runtime.bash.kind || '',
      exit_code: exitCode,
      timed_out: timedOut,
      duration_ms: durationMs,
      cwd: relCwd || '.',
      script_sha256: createHash('sha256').update(scriptText, 'utf8').digest('hex'),
      script_bytes: Buffer.byteLength(scriptText, 'utf8'),
      stdout_truncated: Boolean(result.outState?.truncated),
      stderr_truncated: Boolean(result.errState?.truncated),
      timeout_ms: timeout,
      created_at: new Date(startedAt).toISOString(),
    }
    await writeFile(join(logDir, 'meta.json'), JSON.stringify(meta, null, 2), 'utf8')
    return {
      ok,
      exit_code: exitCode,
      timed_out: timedOut,
      duration_ms: durationMs,
      stdout,
      stderr,
      stdout_truncated: Boolean(result.outState?.truncated),
      stderr_truncated: Boolean(result.errState?.truncated),
      log_dir: logDir,
      stdout_log: join(logDir, 'stdout.log'),
      stderr_log: join(logDir, 'stderr.log'),
      meta_log: join(logDir, 'meta.json'),
      script_sha256: meta.script_sha256,
      backend: 'portable',
    }
  } finally {
    if (timer) clearTimeout(timer)
    try {
      await rm(tempDir, { recursive: true, force: true })
    } catch {}
  }
}