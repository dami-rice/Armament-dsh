/**
 * Portable 执行器：用便携 POSIX bash 运行 Worker 脚本，直接发包。
 *
 * 代理只能来自全局代理池的显式选择（默认代理或 direct），不再启动本地
 * mproxy、不注入 CA/租约头、不强制拦截/旁路记录。
 */
import { spawn, spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { existsSync } from 'node:fs'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { delimiter, dirname, isAbsolute, join, relative, resolve } from 'node:path'

import { resolvePython } from './dashboard_host.js'
import {
  buildCurlrc,
  buildExecScript,
  findBash,
  redactSecrets,
  runtimeManifestSummary,
  runtimeRoots,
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

/** 检查 portable 运行时是否完整：bash + python。 */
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
  const summary = runtimeManifestSummary({ bash, python, pythonVersion })
  return {
    ...summary,
    roots,
    bash,
    python,
    platform,
    arch,
  }
}

/**
 * 同步回收整棵子进程树（阻塞至 taskkill 完成）。
 */
export function killPortableProcessTreeSync(childOrPid, platform = process.platform, _sweepOrphans = true) {
  const pid = Number(childOrPid && typeof childOrPid === 'object' ? childOrPid.pid : childOrPid)
  if (!Number.isInteger(pid) || pid <= 0) return
  if (platform === 'win32') {
    try {
      spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], {
        stdio: 'ignore', windowsHide: true, timeout: 3000,
      })
    } catch {}
    return
  }
  try { process.kill(-pid, 'SIGKILL') } catch {}
  try { process.kill(pid, 'SIGKILL') } catch {}
}

function killProcessTree(child, platform, sweepOrphans = false) {
  if (!child || !child.pid) return
  killPortableProcessTreeSync(child, platform, sweepOrphans)
}

function collectChunks(stream, maxBytes, state = { chunks: [], total: 0, truncated: false }) {
  if (!stream) return state
  stream.on('data', (chunk) => {
    if (!chunk || !chunk.length) return
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    const remaining = maxBytes - state.total
    if (remaining <= 0) {
      state.truncated = true
      return
    }
    const take = buf.length > remaining ? buf.subarray(0, remaining) : buf
    state.chunks.push(Buffer.from(take))
    state.total += take.length
    if (take.length < buf.length) state.truncated = true
  })
  return state
}

function decodeCollected(state) {
  return Buffer.concat(state.chunks).toString('utf8')
}

export function buildExecEnv({
  env = {},
  platform,
  runtime,
  proxyUrl,
  workDir,
  targetRoot,
  frameworkDir,
  curlDir,
}) {
  const out = { ...(env || {}) }
  for (const key of Object.keys(out)) {
    if (/^(APF_|ARMAMENT_)/i.test(key)) delete out[key]
  }
  for (const key of [
    'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
    'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
    'REQUESTS_CA_BUNDLE', 'SSL_CERT_FILE', 'CURL_CA_BUNDLE', 'NODE_EXTRA_CA_CERTS',
    'CURL_HOME', 'PYTHONPATH',
  ]) {
    delete out[key]
  }
  if (proxyUrl) {
    for (const key of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy']) {
      out[key] = proxyUrl
    }
    out.NO_PROXY = ''
    out.no_proxy = ''
  } else {
    // 直连：清空代理变量，避免宿主或上层残留代理影响显式直连。
    out.NO_PROXY = '*'
    out.no_proxy = '*'
  }
  out.CURL_HOME = curlDir
  out.PYTHONUTF8 = '1'
  out.PYTHONIOENCODING = 'utf-8'
  out.PYTHONDONTWRITEBYTECODE = '1'

  out.APF_TARGET = String(targetRoot || '')
  out.ARMAMENT_TARGET_DIR = toShellPath(targetRoot || workDir, platform)
  out.ARMAMENT_EXEC_CWD = toShellPath(workDir, platform)
  out.ARMAMENT_TARGET_DIR_WIN = targetRoot || workDir
  if (frameworkDir) out.ARMAMENT_FRAMEWORK_DIR = frameworkDir
  const pathParts = []
  if (runtime?.bash?.path) {
    const bashDir = dirname(String(runtime.bash.path))
    pathParts.push(bashDir)
    if (bashDir.split(/[\\/]/).pop()?.toLowerCase() === 'bin') {
      const gitRoot = dirname(bashDir)
      const usrBin = join(gitRoot, 'usr', 'bin')
      const mingwBin = join(gitRoot, 'mingw64', 'bin')
      if (existsSync(usrBin)) pathParts.push(usrBin)
      if (existsSync(mingwBin)) pathParts.push(mingwBin)
    }
  }
  if (runtime?.python) pathParts.push(dirname(runtime.python))
  const uniqueParts = [...new Set(pathParts.filter(Boolean))]
  for (const k of Object.keys(out)) {
    if (k !== 'PATH' && k.toUpperCase() === 'PATH') delete out[k]
  }
  const basePath = env.PATH || env.Path || ''
  out.PATH = [...uniqueParts, basePath].filter(Boolean).join(delimiter)
  return out
}

/**
 * 执行一段 POSIX bash 脚本。调用方负责提供已解析的 runtime / proxyUrl。
 */
export async function executePortableScript({
  runtime,
  script,
  cwd = '',
  targetPath,
  proxy = {},
  proxyUrl = '',
  timeoutMs = 120000,
  frameworkDir = '',
  logRoot = '',
  env = process.env,
  platform = process.platform,
  maxOutputBytes = 8 * 1024 * 1024,
  onSpawn = null,
  signal = null,
  tmpDir = '',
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
  const effectiveProxyUrl = String(proxyUrl || proxy?.proxyUrl || '').trim()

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

  const tmpBase = String(tmpDir || '').trim() ? resolve(String(tmpDir)) : tmpdir()
  await mkdir(tmpBase, { recursive: true })
  const tempDir = await mkdtemp(join(tmpBase, 'armament-exec-'))
  const scriptPath = join(tempDir, 'run.sh')
  const curlDir = join(tempDir, 'curl')
  let child = null
  let timer = null
  let timedOut = false
  const startedAt = Date.now()
  const timerFired = { value: false }

  try {
    await mkdir(curlDir, { recursive: true })
    const scriptBody = buildExecScript(scriptText)
    await writeFile(scriptPath, scriptBody, 'utf8')
    const curlrc = buildCurlrc({ proxyUrl: effectiveProxyUrl, platform })
    await writeFile(join(curlDir, '.curlrc'), curlrc, 'utf8')
    await writeFile(join(curlDir, '_curlrc'), curlrc, 'utf8')

    const childEnv = buildExecEnv({
      env,
      platform,
      runtime,
      proxyUrl: effectiveProxyUrl,
      workDir,
      targetRoot,
      frameworkDir,
      curlDir,
    })
    childEnv.TMPDIR = toShellPath(tempDir, platform)
    childEnv.TMP = tempDir
    childEnv.TEMP = tempDir

    const result = await new Promise((resolvePromise) => {
      const outState = { chunks: [], total: 0, truncated: false }
      const errState = { chunks: [], total: 0, truncated: false }
      let done = false
      let proc = null
      let abortListener = null
      let exitInfo = null
      let exitFallbackTimer = null
      const finish = (code, sig, opts = {}) => {
        if (done) return
        done = true
        if (timer) {
          clearTimeout(timer)
          timer = null
        }
        if (exitFallbackTimer) {
          clearTimeout(exitFallbackTimer)
          exitFallbackTimer = null
        }
        if (signal && abortListener) {
          try { signal.removeEventListener('abort', abortListener) } catch {}
        }
        if (opts.timedOut || opts.aborted || opts.spawnError) {
          try { if (proc) killProcessTree(proc, platform, true) } catch {}
        }
        const timedOutNow = Boolean(opts.timedOut || timerFired.value || code === 124)
        const finalCode = timedOutNow
          ? 124
          : (Number.isInteger(code) ? code : (opts.aborted ? 130 : (opts.spawnError ? -1 : (sig ? 128 : -1))))
        resolvePromise({
          code: finalCode,
          signal: sig || null,
          spawnError: opts.spawnError || null,
          outState,
          errState,
          timedOut: timedOutNow,
          aborted: Boolean(opts.aborted),
        })
      }
      if (signal && signal.aborted) {
        finish(null, null, { aborted: true })
        return
      }
      try {
        child = spawn(
          runtime.bash.path,
          ['--noprofile', '--norc', toShellPath(scriptPath, platform)],
          {
            cwd: workDir,
            env: childEnv,
            windowsHide: true,
            detached: platform !== 'win32',
            stdio: ['ignore', 'pipe', 'pipe'],
          },
        )
        proc = child
      } catch (error) {
        finish(null, null, { spawnError: error })
        return
      }
      collectChunks(child.stdout, maxOutputBytes, outState)
      collectChunks(child.stderr, maxOutputBytes, errState)
      child.stdout?.on('error', () => {})
      child.stderr?.on('error', () => {})
      if (typeof onSpawn === 'function') {
        try { onSpawn(child) } catch {}
      }
      child.on('error', (error) => {
        finish(null, null, { spawnError: error })
      })
      timer = setTimeout(() => {
        timerFired.value = true
        finish(null, 'SIGKILL', { timedOut: true })
      }, timeout)
      child.on('exit', (code, sig) => {
        exitInfo = { code, sig }
        try { killProcessTree(proc, platform, false) } catch {}
        exitFallbackTimer = setTimeout(() => finish(code, sig, {}), 350)
      })
      child.on('close', (code, sig) => {
        finish(exitInfo ? exitInfo.code : code, exitInfo ? exitInfo.sig : sig, {})
      })
      if (signal && typeof signal.addEventListener === 'function') {
        abortListener = () => {
          timerFired.value = false
          finish(null, 'SIGKILL', { aborted: true, timedOut: false })
        }
        signal.addEventListener('abort', abortListener, { once: true })
      }
    })

    const rawStdout = result.spawnError ? '' : decodeCollected(result.outState)
    const rawStderr = result.spawnError
      ? `armament_exec 启动失败：${result.spawnError.message || result.spawnError}`
      : decodeCollected(result.errState)
    const stdout = redactSecrets(rawStdout)
    const stderr = redactSecrets(rawStderr)
    const durationMs = Date.now() - startedAt
    const exitCode = result.timedOut ? 124 : (Number.isInteger(result.code) ? result.code : -1)
    timedOut = Boolean(result.timedOut)
    const ok = !timedOut && exitCode === 0 && !result.spawnError

    await writeFile(join(logDir, 'stdout.log'), stdout, 'utf8')
    await writeFile(join(logDir, 'stderr.log'), stderr, 'utf8')
    const meta = {
      backend: 'portable',
      bash_kind: runtime.bash.kind || '',
      exit_code: exitCode,
      timed_out: timedOut,
      signal: result.signal || null,
      duration_ms: durationMs,
      cwd: relCwd || '.',
      script_sha256: createHash('sha256').update(scriptText, 'utf8').digest('hex'),
      script_bytes: Buffer.byteLength(scriptText, 'utf8'),
      stdout_truncated: Boolean(result.outState?.truncated),
      stderr_truncated: Boolean(result.errState?.truncated),
      timeout_ms: timeout,
      proxy: effectiveProxyUrl || 'direct',
      created_at: new Date(startedAt).toISOString(),
    }
    await writeFile(join(logDir, 'meta.json'), JSON.stringify(meta, null, 2), 'utf8')
    return {
      ok,
      exit_code: exitCode,
      timed_out: timedOut,
      signal: result.signal || null,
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
    for (let attempt = 0; attempt < 8; attempt += 1) {
      try {
        await rm(tempDir, { recursive: true, force: true, maxRetries: 4, retryDelay: 30 })
        if (!existsSync(tempDir)) break
      } catch {}
      await new Promise(r => setTimeout(r, 40 * (attempt + 1)))
    }
  }
}