/**
 * 托管本地 Armament 仪表盘（方案 A：插件内置 Python 框架，按需自动拉起）。
 *
 * 设计边界：
 *  - 只探测/启动本机回环地址；
 *  - 已有外部健康仪表盘时绝不复用、绝不杀掉（端口占用时另选空闲端口）；
 *  - 仅回收本 dataDir 登记且命令行带同一 instance-tag 的遗留受管实例（防插件重载后端口漂移/双实例）；
 *  - 只有本模块自己 spawn 的子进程才会在 dispose 时按进程树停止（兼容 Windows venv 启动器父子进程）；
 *  - 不依赖当前工作目录：框架根目录由 import.meta.url 定位到包根。
 */
import { execFile, spawn, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import net from 'node:net'
import { pythonCandidatesInRoot, runtimeRoots } from './portable_runtime.js'

const execFileAsync = promisify(execFile)

/** 包根目录：service.js / dashboard_host.js / body.py 所在目录。 */
export const PACKAGE_ROOT = dirname(fileURLToPath(import.meta.url))

export class DashboardHostError extends Error {
  constructor(code, message, status = 502) {
    super(message)
    this.name = 'DashboardHostError'
    this.code = code
    this.status = status
  }
}

export function defaultArmamentDataDir(env = process.env) {
  const custom = String(env.ARMAMENT_HOME || '').trim()
  if (custom) return resolve(custom)
  return join(homedir(), '.dsh', 'armament')
}

/** 便携运行时 Python 候选位置：包内 runtime、数据目录 runtime 与显式额外目录。 */
export function bundledPythonCandidates(root = PACKAGE_ROOT, extra = {}) {
  let dataDir = ''
  let extraRoots = []
  if (typeof extra === 'string') dataDir = extra
  else if (Array.isArray(extra)) extraRoots = extra
  else if (extra && typeof extra === 'object') {
    dataDir = String(extra.dataDir || '')
    extraRoots = Array.isArray(extra.extraRoots) ? extra.extraRoots : []
  }
  const roots = [
    ...runtimeRoots({ frameworkDir: root, dataDir }),
    ...extraRoots.map(value => String(value || '').trim()).filter(Boolean),
  ]
  const out = []
  for (const base of roots) {
    for (const candidate of pythonCandidatesInRoot(base, process.platform)) {
      if (!out.includes(candidate)) out.push(candidate)
    }
  }
  return out
}

function parsePythonVersion(output) {
  const m = String(output || '').match(/Python\s+(\d+)\.(\d+)(?:\.(\d+))?/i)
  if (!m) return null
  return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3] || 0), raw: m[0] }
}

async function probePython(candidate, { timeoutMs = 5000, verifyVersion = true, env = process.env } = {}) {
  try {
    if (candidate.includes('/') || candidate.includes('\\')) {
      if (!existsSync(candidate)) return null
    }
    const { stdout, stderr } = await execFileAsync(candidate, ['--version'], {
      timeout: timeoutMs,
      windowsHide: true,
      encoding: 'utf8',
      env: { ...process.env, ...env },
    })
    const output = `${stdout || ''}\n${stderr || ''}`
    const parsed = parsePythonVersion(output)
    if (!verifyVersion) return parsed || { raw: 'unverified' }
    if (!parsed || parsed.major !== 3 || parsed.minor < 8) return null
    return parsed
  } catch {
    return null
  }
}

/**
 * 按优先级寻找可用的 Python 3.8+：
 * 1) 插件配置 pythonPath / 环境变量 ARMAMENT_PYTHON
 * 2) 包内便携运行时（方案 B 预留）
 * 3) 系统 python / python3 / py（Windows）
 *
 * verifyVersion=false 仅用于单测里用 Node 充当假 Python 的注入场景。
 */
export async function resolvePython({ pythonPath = '', env = process.env, frameworkDir = PACKAGE_ROOT, dataDir = '', runtimeDirs = [], verifyVersion = true } = {}) {
  const explicit = String(pythonPath || env.ARMAMENT_PYTHON || '').trim()
  const bundled = bundledPythonCandidates(frameworkDir, { dataDir, extraRoots: runtimeDirs })
  const system = process.platform === 'win32' ? ['python', 'python3', 'py'] : ['python3', 'python']
  const seen = new Set()
  const candidates = []
  for (const item of [explicit, ...bundled, ...system]) {
    const value = String(item || '').trim()
    if (!value || seen.has(value)) continue
    seen.add(value)
    candidates.push(value)
  }
  for (const candidate of candidates) {
    const version = await probePython(candidate, { verifyVersion, env })
    if (version) return { python: candidate, version: version.raw }
  }
  throw new DashboardHostError(
    'PYTHON_NOT_FOUND',
    '未找到可用的 Python 3.8+ 解释器。请安装 Python 3，或把解释器路径写入插件配置 pythonPath / 环境变量 ARMAMENT_PYTHON。',
    500,
  )
}

function sleep(ms) {
  return new Promise(resolvePromise => setTimeout(resolvePromise, ms))
}

function stripTrailingSlash(url) {
  return String(url || '').replace(/\/+$/, '')
}

function urlPort(url, fallback = 8799) {
  try {
    const parsed = new URL(url)
    if (parsed.port) return Number(parsed.port)
    if (parsed.protocol === 'https:') return 443
    if (parsed.protocol === 'http:') return 80
  } catch {}
  return fallback
}

function isPortFree(port, host = '127.0.0.1') {
  return new Promise(resolvePromise => {
    const tester = net.createServer()
    tester.once('error', () => resolvePromise(false))
    tester.once('listening', () => tester.close(() => resolvePromise(true)))
    tester.listen(port, host)
  })
}

async function waitPortFree(port, timeoutMs = 3000, host = '127.0.0.1') {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (await isPortFree(port, host)) return true
    await sleep(120)
  }
  return await isPortFree(port, host)
}

function processAlive(pid) {
  const n = Number(pid)
  if (!Number.isInteger(n) || n <= 0) return false
  try {
    process.kill(n, 0)
    return true
  } catch (error) {
    return error?.code === 'EPERM'
  }
}

async function processCommandLine(pid) {
  const n = Number(pid)
  if (!Number.isInteger(n) || n <= 0) return ''
  try {
    if (process.platform === 'linux') {
      return readFileSync(`/proc/${n}/cmdline`, 'utf8').replace(/\0/g, ' ').trim()
    }
    if (process.platform === 'win32') {
      const script = `$p = Get-CimInstance Win32_Process -Filter "ProcessId=${n}"; if ($p) { $p.CommandLine }`
      for (const exe of ['powershell.exe', 'pwsh.exe']) {
        try {
          const { stdout } = await execFileAsync(exe, ['-NoProfile', '-NonInteractive', '-Command', script], {
            timeout: 5000, windowsHide: true, encoding: 'utf8',
          })
          return String(stdout || '').trim()
        } catch {}
      }
      return ''
    }
    const { stdout } = await execFileAsync('ps', ['-p', String(n), '-o', 'command='], {
      timeout: 3000, windowsHide: true, encoding: 'utf8',
    })
    return String(stdout || '').trim()
  } catch {
    return ''
  }
}

async function killProcessTree(pid) {
  const n = Number(pid)
  if (!Number.isInteger(n) || n <= 0) return
  if (process.platform === 'win32') {
    try {
      await execFileAsync('taskkill', ['/PID', String(n), '/T', '/F'], { timeout: 5000, windowsHide: true })
    } catch {}
    return
  }
  try { process.kill(n, 'SIGTERM') } catch { return }
  await sleep(150)
  try { process.kill(n, 'SIGKILL') } catch {}
}

function getEphemeralPort(host = '127.0.0.1') {
  return new Promise((resolvePromise, rejectPromise) => {
    const tester = net.createServer()
    tester.once('error', rejectPromise)
    tester.listen(0, host, () => {
      const addr = tester.address()
      const port = addr && typeof addr === 'object' ? addr.port : 0
      tester.close(() => resolvePromise(port))
    })
  })
}

export async function probeDashboard(baseUrl, timeoutMs = 1200, extraHeaders = {}) {
  try {
    const response = await fetch(`${stripTrailingSlash(baseUrl)}/api/health`, {
      headers: { accept: 'application/json', ...(extraHeaders || {}) },
      signal: AbortSignal.timeout(timeoutMs),
    })
    if (!response.ok) return { ok: false, error: `HTTP ${response.status}` }
    const data = await response.json().catch(() => null)
    if (data && data.ok === true && (data.service === 'apf-dashboard' || data.service === undefined)) {
      return { ok: true, data }
    }
    return { ok: false, error: '端口上的服务不是 Armament 仪表盘' }
  } catch (error) {
    const reason = error?.name === 'TimeoutError' ? 'timeout' : (error?.message ?? String(error))
    return { ok: false, error: reason }
  }
}

/**
 * 本地仪表盘生命周期管理。
 * autoStart=false 时只做透传（用于测试/显式外部仪表盘模式）。
 */
export class DashboardHost {
  constructor(options = {}) {
    this.baseUrl = stripTrailingSlash(options.baseUrl || 'http://127.0.0.1:8799')
    this.autoStart = options.autoStart === true
    this.frameworkDir = resolve(options.frameworkDir || PACKAGE_ROOT)
    this.dataDir = options.dataDir ? resolve(String(options.dataDir)) : ''
    this.pythonPath = String(options.pythonPath || '').trim()
    this.env = options.env || process.env
    this.workspace = resolve(options.workspace || join(defaultArmamentDataDir(this.env), 'workspace'))
    this.requestedPort = Number.isFinite(Number(options.port)) && Number(options.port) > 0 ? Number(options.port) : 0
    this.startTimeoutMs = Number.isFinite(Number(options.startTimeoutMs)) && Number(options.startTimeoutMs) > 0
      ? Number(options.startTimeoutMs) : 15000
    this.logger = options.logger || null
    this._child = null
    this._owned = false
    this._ready = false
    this._starting = null
    this._disposed = false
    this._pid = 0
    this._instanceTag = ''
    this._spawnError = null
    this._output = ''
    // 本进程持有的三层控制面密钥：bridgeKey 仅内存握手给受管子进程，绝不落盘；
    // uiToken 写 dataDir/control/ui-token 供人工浏览器面板使用；leaseKey 仅握手传子进程。
    this.bridgeKey = randomBytes(32).toString('base64url')
    this.uiToken = randomBytes(32).toString('base64url')
    this.leaseKey = this._loadOrCreateLeaseKey()
    this.tokenFilePath = join(this.dataDir || defaultArmamentDataDir(this.env), 'control', 'ui-token')
  }

  getAuthHeaders(opts = {}) {
    const bridge = Boolean(opts && opts.bridge)
    return {
      'X-APF-Dashboard-Token': this.uiToken,
      ...(bridge ? { 'X-APF-Bridge-Key': this.bridgeKey } : {}),
    }
  }

  _leaseKeyFilePath() {
    const dir = this.dataDir || defaultArmamentDataDir(this.env)
    return join(dir, 'control', 'lease-key')
  }

  _hardenSecretFile(filePath) {
    if (process.platform !== 'win32') return
    try {
      const env = this.env || process.env
      const user = String(env.USERNAME || '').trim()
      const domain = String(env.USERDOMAIN || '').trim()
      if (!user) return
      const principal = domain && !user.includes('\\') ? `${domain}\\${user}` : user
      spawnSync('icacls', [filePath, '/inheritance:r', '/grant:r', `${principal}:F`], {
        stdio: 'ignore', windowsHide: true, timeout: 5000,
      })
    } catch {}
  }

  _loadOrCreateLeaseKey() {
    // 租约签名密钥必须跨 DSH 重启稳定，否则重启后旧 intent 的 lease_sig 全部无法校验，
    // requeue/assign/attach 等写操作会报 lease_sig 校验失败；只保存在 control/lease-key（0600）。
    const file = this._leaseKeyFilePath()
    try {
      const raw = readFileSync(file, 'utf8').trim().toLowerCase()
      if (/^[0-9a-f]{64}$/.test(raw)) return raw
    } catch {}
    const fresh = randomBytes(32).toString('hex')
    try {
      mkdirSync(dirname(file), { recursive: true })
      writeFileSync(file, `${fresh}\n`, { encoding: 'utf8', mode: 0o600 })
      this._hardenSecretFile(file)
      return fresh
    } catch {
      return fresh
    }
  }

  _writeUiTokenFile() {
    try {
      mkdirSync(dirname(this.tokenFilePath), { recursive: true })
      writeFileSync(this.tokenFilePath, `${this.uiToken}\n`, { encoding: 'utf8', mode: 0o600 })
      this._hardenSecretFile(this.tokenFilePath)
    } catch (error) {
      try { this.logger?.warn?.(`dsh-armament: 写入 ui-token 文件失败（不影响受管启动）：${error?.message ?? error}`) } catch {}
    }
  }

  _instanceFilePath() {
    const dir = this.dataDir || defaultArmamentDataDir(this.env)
    return join(dir, 'control', 'dashboard-instance.json')
  }

  _readInstanceRecord() {
    try {
      const raw = readFileSync(this._instanceFilePath(), 'utf8')
      const rec = JSON.parse(raw)
      return rec && typeof rec === 'object' && !Array.isArray(rec) ? rec : null
    } catch {
      return null
    }
  }

  _writeInstanceRecord(rec) {
    try {
      const file = this._instanceFilePath()
      mkdirSync(dirname(file), { recursive: true })
      const tmp = `${file}.tmp.${process.pid}.${Date.now()}`
      writeFileSync(tmp, `${JSON.stringify(rec, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
      renameSync(tmp, file)
    } catch {}
  }

  _removeInstanceRecord(predicate = null) {
    const rec = this._readInstanceRecord()
    if (!rec) return
    if (typeof predicate === 'function' && !predicate(rec)) return
    try { rmSync(this._instanceFilePath(), { force: true }) } catch {}
  }

  async _reclaimManagedRecord(rec) {
    if (!rec || typeof rec !== 'object') return false
    const recPort = Number(rec.port)
    if (!Number.isInteger(recPort) || recPort <= 0 || recPort > 65535) return false
    const recWsRaw = String(rec.workspace || '').trim()
    if (!recWsRaw) return false
    let recWs = ''
    try { recWs = resolve(recWsRaw) } catch { return false }
    const sameWs = process.platform === 'win32'
      ? recWs.toLowerCase() === this.workspace.toLowerCase()
      : recWs === this.workspace
    if (!sameWs) return false
    const tag = String(rec.instance_tag || '').trim()
    if (!/^[0-9a-f]{8,64}$/i.test(tag)) return false
    const pids = [...new Set([rec.server_pid, rec.launcher_pid]
      .map(v => Number(v)).filter(n => Number.isInteger(n) && n > 0))]
    let verified = false
    let anyAlive = false
    for (const pid of pids) {
      if (!processAlive(pid)) continue
      anyAlive = true
      const cmd = await processCommandLine(pid)
      if (cmd && cmd.includes('dashboard.server') && cmd.includes(`--instance-tag ${tag}`)) {
        verified = true
        break
      }
    }
    if (!verified) {
      // 登记的进程已全部不存在：视为陈旧登记，清理并在端口空闲时沿用上次端口。
      if (!anyAlive && pids.length) {
        this._removeInstanceRecord(r => String(r.instance_tag || '') === tag)
        return true
      }
      return false
    }
    for (const pid of pids) {
      if (processAlive(pid)) await killProcessTree(pid)
    }
    await waitPortFree(recPort, 3000)
    this._removeInstanceRecord(r => String(r.instance_tag || '') === tag)
    return true
  }

  async _reclaimManagedInstance(port) {
    const rec = this._readInstanceRecord()
    if (!rec || Number(rec.port) !== Number(port)) return false
    return await this._reclaimManagedRecord(rec).catch(() => false)
  }

  get managed() {
    return Boolean(this._owned && this._child && this._child.exitCode === null)
  }

  get pid() {
    return this._pid
  }

  invalidate() {
    this._ready = false
    if (this._child && this._child.exitCode !== null) {
      this._child = null
      this._owned = false
      this._pid = 0
      this._instanceTag = ''
    }
  }

  async ensureStarted() {
    if (!this.autoStart) return this.baseUrl
    if (this._disposed) {
      throw new DashboardHostError('DASHBOARD_HOST_DISPOSED', '本地 Armament 仪表盘管理器已停止', 503)
    }
    if (this._ready) return this.baseUrl
    if (this._starting) return await this._starting
    this._starting = this._start().finally(() => { this._starting = null })
    return await this._starting
  }

  async _start() {
    if (this._disposed) {
      throw new DashboardHostError('DASHBOARD_HOST_DISPOSED', '本地 Armament 仪表盘管理器已停止', 503)
    }
    // 若本进程已持有仍存活的受管子进程，直接复用（invalidate 不重置 _owned/bridgeKey）
    if (this._child && this._child.exitCode === null && this._owned) {
      const ownProbe = await probeDashboard(this.baseUrl, 1200, this.getAuthHeaders())
      if (ownProbe.ok && Number(ownProbe.data?.auth_protocol) === 1) {
        this._ready = true
        return this.baseUrl
      }
    }
    // 关键安全策略：绝不复用、绝不杀掉非本进程持有的旧实例（尤其无法鉴权的 legacy 实例）。
    // 若默认端口被占用（无论新旧服务），另选空闲临时端口启动本进程自己的受管实例。
    this._writeUiTokenFile()

    const serverEntry = join(this.frameworkDir, 'dashboard', 'server.py')
    if (!existsSync(serverEntry)) {
      throw new DashboardHostError(
        'DASHBOARD_SERVER_MISSING',
        `内置 Armament 仪表盘入口不存在：${serverEntry}。请检查插件安装是否完整，或通过 frameworkDir 指定 Armament 框架目录。`,
        500,
      )
    }
    let pythonInfo
    try {
      pythonInfo = await resolvePython({ pythonPath: this.pythonPath, env: this.env, frameworkDir: this.frameworkDir, dataDir: this.dataDir })
    } catch (error) {
      throw new DashboardHostError('PYTHON_NOT_FOUND', error.message, 500)
    }

    try {
      mkdirSync(this.workspace, { recursive: true })
    } catch (error) {
      throw new DashboardHostError('DASHBOARD_WORKSPACE_FAILED', `无法创建 Armament 数据目录 ${this.workspace}：${error?.message ?? error}`, 500)
    }

    // 端口选择：
    // 1) 先回收本 dataDir 上次登记的受管实例（校验 workspace + 命令行 instance-tag），避免双实例；
    // 2) 优先用配置/默认端口（若被外部进程占用则绝不触碰）；
    // 3) 配置/默认端口不可用时，优先沿用上次登记的受管端口（新版重载后可保持端口稳定），最后才选临时端口。
    let previousPort = 0
    const staleRec = this._readInstanceRecord()
    if (staleRec) {
      try {
        if (await this._reclaimManagedRecord(staleRec)) previousPort = Number(staleRec.port) || 0
      } catch {}
    }
    let port = this.requestedPort || urlPort(this.baseUrl)
    if (port && !(await isPortFree(port))) {
      try {
        if (await this._reclaimManagedInstance(port)) previousPort = Number(port) || previousPort
      } catch {}
    }
    if (!port || !(await isPortFree(port))) {
      if (previousPort && previousPort !== port && (await isPortFree(previousPort))) {
        port = previousPort
      } else {
        try {
          port = await getEphemeralPort()
        } catch (error) {
          throw new DashboardHostError('DASHBOARD_PORT_FAILED', `找不到可用的本地端口：${error?.message ?? error}`, 500)
        }
      }
    }
    const managedUrl = `http://127.0.0.1:${port}`
    const instanceTag = randomBytes(8).toString('hex')
    const childEnv = { ...this.env, PYTHONUTF8: '1', PYTHONDONTWRITEBYTECODE: '1' }
    // 显式工作区模式不能继承宿主里可能存在的旧项目环境变量。
    delete childEnv.APF_TARGET
    delete childEnv.APF_PROJECT

    const args = ['-m', 'dashboard.server', '--workspace', this.workspace, '--port', String(port),
      '--instance-tag', instanceTag]
    this._output = ''
    this._spawnError = null
    let child
    try {
      child = spawn(pythonInfo.python, args, {
        cwd: this.frameworkDir,
        env: childEnv,
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      })
    } catch (error) {
      throw new DashboardHostError('DASHBOARD_START_FAILED', `无法启动本地 Armament 仪表盘：${error?.message ?? error}`, 502)
    }

    // 在首次 probeDashboard 之前立即经 stdin 首行交付三把钥匙并关闭 stdin
    child.stdin?.on('error', (error) => {
      if (error && error.code !== 'EPIPE') {
        this._spawnError = error
        this._output = `${this._output}\n[stdin error] ${error?.message ?? error}`.slice(-4000)
      }
    })
    try {
      const bundle = JSON.stringify({
        bridge_key: this.bridgeKey,
        ui_token: this.uiToken,
        lease_key: this.leaseKey,
      }) + '\n'
      child.stdin?.write(bundle)
      child.stdin?.end()
    } catch (error) {
      this._spawnError = error
    }

    const remember = (chunk) => {
      this._output = (this._output + String(chunk || '')).slice(-4000)
    }
    child.stdout?.on('data', remember)
    child.stderr?.on('data', remember)
    child.once('error', (error) => {
      this._spawnError = error
      remember(`\n[spawn error] ${error?.message ?? error}`)
    })
    child.once('exit', (code, signal) => {
      if (this._child === child) {
        this._child = null
        this._owned = false
        this._ready = false
        this._pid = 0
        this._instanceTag = ''
      }
      this._removeInstanceRecord(rec => Number(rec.launcher_pid) === Number(child.pid))
      if (!this._disposed && this.logger?.warn) {
        const tail = this._output.trim().split(/\r?\n/).slice(-5).join(' | ')
        this.logger.warn(`dsh-armament: 本地仪表盘已退出（code=${code ?? '-'}, signal=${signal ?? '-'}）${tail ? `：${tail}` : ''}`)
      }
    })
    this._child = child
    this._owned = true
    this.baseUrl = managedUrl
    this._pid = child.pid || 0
    this._instanceTag = instanceTag

    const deadline = Date.now() + this.startTimeoutMs
    while (Date.now() < deadline) {
      if (this._spawnError) {
        break
      }
      if (child.exitCode !== null) {
        break
      }
      const probe = await probeDashboard(this.baseUrl, 700, this.getAuthHeaders())
      if (probe.ok && Number(probe.data?.auth_protocol) === 1) {
        this._ready = true
        this._pid = Number(probe.data?.pid || child.pid || 0)
        this._writeInstanceRecord({
          schema: 'dashboard-instance/v1',
          instance_tag: instanceTag,
          port,
          workspace: this.workspace,
          launcher_pid: Number(child.pid || 0),
          server_pid: this._pid,
          version: String(probe.data?.version || ''),
          started_at: new Date().toISOString(),
        })
        return this.baseUrl
      }
      await sleep(180)
    }

    // 启动失败：清理已拉起的子进程（按进程树），并把 stderr/stdout 尾部作为诊断信息抛出。
    let tail = this._output.trim().split(/\r?\n/).slice(-6).join(' | ')
    if (this._spawnError) tail = `${this._spawnError.message || this._spawnError}${tail ? ` | ${tail}` : ''}`
    for (const pid of new Set([child.pid, this._pid].map(Number).filter(n => Number.isInteger(n) && n > 0))) {
      await killProcessTree(pid)
    }
    this._removeInstanceRecord(rec => String(rec.instance_tag || '') === instanceTag)
    if (this._child === child) {
      this._child = null
      this._owned = false
      this._ready = false
      this._pid = 0
      this._instanceTag = ''
    }
    const reason = tail ? `：${tail}` : ''
    throw new DashboardHostError('DASHBOARD_START_FAILED', `本地 Armament 仪表盘启动失败（python=${pythonInfo.python}，端口=${port}）${reason}`, 502)
  }

  async dispose() {
    if (this._disposed) return
    this._disposed = true
    const child = this._child
    const serverPid = this._pid
    const instanceTag = this._instanceTag
    this._child = null
    this._ready = false
    this._owned = false
    this._pid = 0
    this._instanceTag = ''
    if (!child && !serverPid) return
    const pids = [...new Set([child?.pid, serverPid]
      .map(v => Number(v)).filter(n => Number.isInteger(n) && n > 0))]
    const waitExit = (child && child.exitCode === null)
      ? new Promise(resolvePromise => {
        let settled = false
        const finish = () => {
          if (settled) return
          settled = true
          clearTimeout(timer)
          resolvePromise()
        }
        const timer = setTimeout(() => {
          try { child.kill('SIGKILL') } catch {}
          finish()
        }, 2500)
        child.once('exit', finish)
      })
      : Promise.resolve()
    for (const pid of pids) await killProcessTree(pid)
    await waitExit
    this._removeInstanceRecord(rec =>
      (instanceTag && String(rec.instance_tag || '') === instanceTag)
      || (child && Number(rec.launcher_pid) === Number(child.pid)))
  }
}