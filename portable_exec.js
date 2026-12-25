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
import { spawn, spawnSync } from 'node:child_process'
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

/**
 * 同步回收整棵子进程树（阻塞至 taskkill 完成）。
 * Windows 额外做一次 CIM ParentProcessId 广度快照，连已失去中间父进程的孤儿孙进程一起精确回收。
 */
export function killPortableProcessTreeSync(childOrPid, platform = process.platform, _sweepOrphans = true) {
  const pid = Number(childOrPid && typeof childOrPid === 'object' ? childOrPid.pid : childOrPid)
  if (!Number.isInteger(pid) || pid <= 0) return
  if (platform === 'win32') {
    // 单条同步 taskkill /T 在 ~50ms 内终止整棵进程树；避免 PowerShell Get-CimInstance 冷启动秒级阻塞。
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
  caCert,
  headers,
  workDir,
  targetRoot,
  frameworkDir,
  curlDir,
  pylibDir,
}) {
  const out = { ...(env || {}) }
  // 彻底清洗宿主残留的 APF_* / ARMAMENT_*，避免旧项目/旧租约串入当前 Worker 环境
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
  }
  // 关键：不豁免 localhost/127.0.0.1，否则映射到本机的便携目标会绕过 mproxy。
  out.NO_PROXY = ''
  out.no_proxy = ''
  if (caCert) {
    const ca = toCurlPath(caCert, platform)
    for (const key of ['REQUESTS_CA_BUNDLE', 'SSL_CERT_FILE', 'CURL_CA_BUNDLE', 'NODE_EXTRA_CA_CERTS']) {
      out[key] = ca
    }
  }
  out.CURL_HOME = curlDir
  out.PYTHONPATH = String(pylibDir || '')
  out.PYTHONUTF8 = '1'
  out.PYTHONIOENCODING = 'utf-8'
  out.PYTHONDONTWRITEBYTECODE = '1'

  // 租约权威源：APF_LEASE_HEADERS_JSON 原样保留；6 个单 env 与 JSON 同步（无租约时全为显式 ""）。
  const h = headers && typeof headers === 'object' ? headers : {}
  const pickHeader = (name) => {
    for (const [k, v] of Object.entries(h)) {
      if (String(k).toLowerCase() === name.toLowerCase() && v !== undefined && v !== null) {
        return String(v)
      }
    }
    return ''
  }
  out.APF_LEASE_HEADERS_JSON = JSON.stringify(h)
  const intentVal = pickHeader('X-APF-Intent')
  const attemptVal = pickHeader('X-APF-Attempt')
  const fencingVal = pickHeader('X-APF-Fencing')
  out.APF_INTENT = intentVal
  out.APF_INTENT_ID = intentVal
  out.APF_ATTEMPT = attemptVal
  out.APF_ATTEMPT_ID = attemptVal
  out.APF_FENCING = fencingVal
  out.APF_FENCING_TOKEN = fencingVal

  out.APF_TARGET = String(targetRoot || '')
  out.APF_PROJECT = ''
  out.ARMAMENT_TARGET_DIR = toShellPath(targetRoot || workDir, platform)
  out.ARMAMENT_EXEC_CWD = toShellPath(workDir, platform)
  out.ARMAMENT_TARGET_DIR_WIN = targetRoot || workDir
  if (frameworkDir) {
    out.ARMAMENT_FRAMEWORK_DIR = frameworkDir
    out.ARMAMENT_CAPTURE_SCRIPT = toShellPath(join(frameworkDir, 'capture.py'), platform)
    out.APF_HTTP_LEASE_DIR = join(frameworkDir, 'skills', '_shared')
  }
  const pathParts = []
  if (runtime?.bash?.path) {
    const bashDir = dirname(String(runtime.bash.path))
    pathParts.push(bashDir)
    // Git for Windows 布局下 coreutils（mktemp/tr/head 等）在 <git>/usr/bin，部分工具在 mingw64/bin
    if (bashDir.split(/[\\/]/).pop()?.toLowerCase() === 'bin') {
      const gitRoot = dirname(bashDir)
      const usrBin = join(gitRoot, 'usr', 'bin')
      const mingwBin = join(gitRoot, 'mingw64', 'bin')
      if (existsSync(usrBin)) pathParts.push(usrBin)
      if (existsSync(mingwBin)) pathParts.push(mingwBin)
    }
  }
  if (runtime?.python) pathParts.push(dirname(runtime.python))
  if (runtime?.mitmdump) pathParts.push(dirname(runtime.mitmdump))
  const uniqueParts = [...new Set(pathParts.filter(Boolean))]
  for (const k of Object.keys(out)) {
    if (k !== 'PATH' && k.toUpperCase() === 'PATH') delete out[k]
  }
  const basePath = env.PATH || env.Path || ''
  out.PATH = [...uniqueParts, basePath].filter(Boolean).join(delimiter)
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
    // 把本次执行独占的 tempDir 同时作为 TMPDIR(POSIX) 与 TMP/TEMP(原生路径) 传给子进程：
    // 1) 避免多进程并发启动时 MSYS /tmp(usertemp) 挂载抖动导致 ${TMPDIR:-/tmp} 落到 /tmp、mktemp 预检 exit 98；
    // 2) 脚本内 mktemp 与 Python tempfile 默认都落进本次私有 tempDir，由下方 finally 统一清理，不污染共享 TEMP。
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
        // 超时/中止：同步 taskkill /T 回收整棵存活进程树（主 bash 仍在，/T 可连同子孙一次清掉）。
        // 正常退出：不提前 destroy 管道，保证已写入内核管道的 stdout/stderr 全部读完再 settle。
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
        // 非 login 非交互 bash：不加载 /etc/profile，避免覆盖注入后的 PATH / 代理与租约环境变量。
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
        // bash 已退出：EXIT trap 已清理直接后台 job；若孙进程意外仍持有 stdout 管道，
        // 先尝试一次 taskkill，再至多等 350ms 让管道 EOF 触发 'close'，避免无限等孙进程。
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
    const stdout = redactSecrets(rawStdout, headers)
    const stderr = redactSecrets(rawStderr, headers)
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