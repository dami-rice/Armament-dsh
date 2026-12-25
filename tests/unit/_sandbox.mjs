/**
 * S0 单元测试共享沙箱夹具（Node 侧）。
 *
 * - 所有路径落在系统临时目录的独立 mkdtemp 下；HOME/USERPROFILE 在导入被测模块前可安全替换；
 * - 自动追踪子进程并只清理自己 spawn 的子进程（Windows 按精确 PID taskkill /T /F）；
 * - 不在代码里硬编码个人用户名路径：工具链位置全部从环境变量或 os.homedir() 推导。
 */
import { spawn, spawnSync, execFile } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { homedir, tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const REAL_HOME_AT_LOAD = homedir()
const ORIGINAL_USERPROFILE_AT_LOAD = process.env.USERPROFILE || REAL_HOME_AT_LOAD

export function realHomeDir() {
  return ORIGINAL_USERPROFILE_AT_LOAD || REAL_HOME_AT_LOAD
}

export function findPython() {
  const fromEnv = String(process.env.APF_PYTHON || process.env.ARMAMENT_PYTHON || '').trim()
  if (fromEnv && existsSync(fromEnv)) return fromEnv
  const home = realHomeDir()
  const candidates = [
    join(home, '.dsh', 'armament', 'runtime', `${process.platform}-${process.arch}`, 'python', 'Scripts', 'python.exe'),
  ]
  // 当前机器常用开发 venv 仅在存在时使用（通用推导：APF_PYTHON 优先）
  for (const c of candidates) {
    if (existsSync(c)) return c
  }
  return process.platform === 'win32' ? 'python' : 'python3'
}

export function findMitmdump(pythonPath = '') {
  const env = String(process.env.APF_MITMDUMP || '').trim()
  if (env && existsSync(env)) return env
  const py = pythonPath || findPython()
  const home = realHomeDir()
  const candidates = [
    py ? join(dirname(py), 'mitmdump.exe') : '',
    py ? join(dirname(py), 'Scripts', 'mitmdump.exe') : '',
    join(home, '.dsh', 'armament', 'runtime', `${process.platform}-${process.arch}`, 'python', 'Scripts', 'mitmdump.exe'),
  ].filter(Boolean)
  for (const c of candidates) {
    if (existsSync(c)) return c
  }
  return ''
}

export function findBash() {
  const envBash = String(process.env.ARMAMENT_PORTABLE_BASH || '').trim()
  if (envBash && existsSync(envBash)) return envBash
  const home = realHomeDir()
  const candidates = [
    join(home, '.dsh', 'armament', 'runtime', `${process.platform}-${process.arch}`, 'git', 'bin', 'bash.exe'),
    'C:\\Program Files\\Git\\bin\\bash.exe',
    '/bin/bash',
  ]
  for (const c of candidates) {
    if (existsSync(c)) return c
  }
  return 'bash'
}

export function cleanBaseEnv(overrides = {}) {
  const out = {}
  for (const [k, v] of Object.entries(process.env)) {
    if (/^(APF_|ARMAMENT_)/i.test(k)) continue
    if (/^(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY)$/i.test(k)) continue
    if (k.toUpperCase() === 'PYTHONPATH') continue
    out[k] = v
  }
  return { ...out, ...overrides }
}

export function createSandbox(t, { prefix = 'apf-node-b0-', applyProcessEnv = false } = {}) {
  const root = mkdtempSync(join(tmpdir(), prefix))
  const home = join(root, 'home')
  const workspace = join(root, 'workspace')
  const dataDir = join(root, 'data')
  const tmp = join(home, 'tmp')
  for (const d of [home, join(home, '.apf'), tmp, workspace, dataDir]) {
    mkdirSync(d, { recursive: true })
  }
  const children = new Set()
  const mproxyTargets = new Set()

  const env = (extra = {}) => cleanBaseEnv({
    HOME: home,
    USERPROFILE: home,
    APPDATA: join(home, 'AppData', 'Roaming'),
    LOCALAPPDATA: join(home, 'AppData', 'Local'),
    APF_CONFIG_DIR: join(home, '.apf'),
    APF_CONFIG: join(home, '.apf', 'config.json'),
    APF_WORKSPACE: workspace,
    TEMP: tmp,
    TMP: tmp,
    PYTHONDONTWRITEBYTECODE: '1',
    PYTHONUTF8: '1',
    PYTHONIOENCODING: 'utf-8',
    PYTHONPATH: REPO_ROOT,
    APF_PAC_PORT: '',
    APF_PAC_FILE: '',
    ...extra,
  })

  const applyEnv = (extra = {}) => {
    for (const k of Object.keys(process.env)) {
      if (/^(APF_|ARMAMENT_)/i.test(k)) delete process.env[k]
    }
    Object.assign(process.env, env(extra))
  }

  if (applyProcessEnv) applyEnv()

  const sandbox = {
    root,
    home,
    workspace,
    dataDir,
    tmp,
    env,
    applyEnv,
    track(child) {
      if (child) children.add(child)
      return child
    },
    untrack(child) {
      children.delete(child)
    },
    trackMproxyTarget(targetDir) {
      mproxyTargets.add(resolve(targetDir))
    },
    async cleanup() {
      for (const dir of mproxyTargets) {
        stopMproxyByRecorder(dir, root)
      }
      for (const child of [...children].reverse()) {
        if (child.exitCode === null && child.signalCode === null) {
          killChildTreeSync(child)
        }
        children.delete(child)
      }
      try { rmSync(root, { recursive: true, force: true, maxRetries: 3, retryDelay: 150 }) } catch {}
    },
  }

  if (t && typeof t.after === 'function') {
    t.after(async () => { await sandbox.cleanup() })
  }
  return sandbox
}

export function killChildTreeSync(child) {
  if (!child || !child.pid) return
  try {
    if (process.platform === 'win32') {
      spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', timeout: 8000 })
    } else {
      process.kill(-child.pid, 'SIGKILL')
    }
  } catch {}
  try { child.kill('SIGKILL') } catch {}
}

function stopMproxyByRecorder(targetDir, sandboxRoot) {
  try {
    const statePath = join(targetDir, 'inventory', 'proxy-logs', 'recorder.json')
    if (!existsSync(statePath)) return
    const st = JSON.parse(readFileSync(statePath, 'utf8'))
    const pid = Number(st?.pid || 0)
    const port = Number(st?.port || 0)
    if (!pid || [6148, 47828, 35616, 33076].includes(pid)) return
    if (!resolve(String(st.target || '')).startsWith(resolve(sandboxRoot))) return
    if (!resolve(targetDir).startsWith(resolve(tmpdir()))) return
    if (process.platform === 'win32') {
      spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore', timeout: 8000 })
    } else {
      try { process.kill(pid, 'SIGTERM') } catch {}
    }
    void port
  } catch {}
}

export function writeProject(targetDir, { host = '127.0.0.1', port = 0, allowedMethods = ['GET', 'HEAD', 'OPTIONS'], scheme = 'http', extraScope = {} } = {}) {
  mkdirSync(targetDir, { recursive: true })
  const hosts = port ? [`${host}:${port}`] : (host ? [host] : [])
  const scope = { schema: 'apf-scope/v1', hosts, scheme, ...extraScope }
  if (allowedMethods !== 'OMIT') scope.allowed_methods = allowedMethods
  writeFileSync(join(targetDir, 'scope.json'), JSON.stringify(scope, null, 2), 'utf8')
  writeFileSync(join(targetDir, 'target.json'), JSON.stringify({
    schema: 'apf-target/v1',
    name: targetDir.split(/[\\/]/).pop(),
    target: hosts.length ? `${scheme}://${hosts[0]}/` : '',
    scope,
  }, null, 2), 'utf8')
  return scope
}

export function startMockServer(t, { host = '127.0.0.2', responder } = {}) {
  const requests = []
  const server = http.createServer((req, res) => {
    const chunks = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const entry = {
        method: req.method || 'GET',
        path: req.url || '/',
        headers: { ...req.headers },
        body: Buffer.concat(chunks).toString('utf8'),
      }
      requests.push(entry)
      let out = { status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ok: true, path: entry.path }) }
      if (typeof responder === 'function') {
        try { out = { ...out, ...responder(entry) } } catch {}
      }
      res.writeHead(out.status || 200, out.headers || { 'content-type': 'application/json' })
      res.end(out.body ?? '')
    })
  })
  return new Promise((resolvePromise, rejectPromise) => {
    server.once('error', (err) => {
      // 127.0.0.2 不可绑定时回退 127.0.0.1
      if (host !== '127.0.0.1') {
        const s2 = http.createServer(server.listeners('request')[0])
        s2.listen(0, '127.0.0.1', () => {
          const port = s2.address().port
          const done = () => new Promise(r => { s2.closeAllConnections?.(); s2.close(() => r()) })
          if (t?.after) t.after(done)
          resolvePromise({ server: s2, host: '127.0.0.1', port, url: `http://127.0.0.1:${port}`, requests, close: done })
        })
        s2.once('error', rejectPromise)
        return
      }
      rejectPromise(err)
    })
    server.listen(0, host, () => {
      const port = server.address().port
      const done = () => new Promise(r => { server.closeAllConnections?.(); server.close(() => r()) })
      if (t?.after) t.after(done)
      resolvePromise({ server, host, port, url: `http://${host}:${port}`, requests, close: done })
    })
  })
}

export async function startMproxy(targetDir, sandbox, { host = '127.0.0.1', port = 0, timeoutMs = 30000, extraEnv = {} } = {}) {
  // Hermetic 红线：绝不走 capture.py ensure / recorder.start（其经 autostart.ensure 会调用
  // proxy_hooks.activate 安装 _curlrc/sitecustomize 并触碰 PATH 下 ASCII curl shim 目录）。
  // 统一用 startMitmdumpDirect 直接 spawn mitmdump，并确保不监听 PAC 端口。
  const r = await startMitmdumpDirect(targetDir, sandbox, { host, port, timeoutMs, extraEnv })
  return { port: r.port, proxyUrl: r.proxyUrl, pid: r.pid, child: r.child }
}

function requireNet() {
  // 同步模块内懒加载 net（保持 ESM 导入简洁）
  return {
    findFree(port) {
      return new Promise((resolvePromise, rejectPromise) => {
        import('node:net').then(netMod => {
          const srv = netMod.createServer()
          srv.once('error', rejectPromise)
          srv.listen(port, '127.0.0.1', () => {
            const p = srv.address().port
            srv.close(() => resolvePromise(p))
          })
        }).catch(rejectPromise)
      })
    },
  }
}

export function startMitmdumpDirect(targetDir, sandbox, { host = '127.0.0.1', port = 0, timeoutMs = 30000, extraEnv = {}, leaseKey = '', bridgeKey = '' } = {}) {
  return (async () => {
    const { createHash } = await import('node:crypto')
    const normTarget = process.platform === 'win32'
      ? resolve(targetDir).toLowerCase().replace(/\//g, '\\')
      : resolve(targetDir)
    const targetHash = createHash('sha256').update(Buffer.from(normTarget, 'utf8')).digest('hex').slice(0, 12)
    const py = findPython()
    const mitm = findMitmdump(py)
    const chosenPort = port || await freePort(host)
    const confdir = join(targetDir, 'inventory', 'proxy-logs', 'mitm-conf')
    const logDir = join(targetDir, 'inventory', 'proxy-logs')
    mkdirSync(confdir, { recursive: true })
    const logPath = join(logDir, 'mitm.log')
    const logFd = (await import('node:fs')).openSync(logPath, 'a')
    const child = spawn(mitm, [
      '-s', join(REPO_ROOT, 'capture', 'mitm_addon.py'),
      '--listen-host', host, '-p', String(chosenPort),
      '--set', `confdir=${confdir}`,
      '--set', 'rawtcp=false', '--set', 'tcp_hosts=^$',
    ], {
      cwd: REPO_ROOT,
      env: sandbox.env({
        APF_TARGET: targetDir,
        APF_RECORDER_RUN_ID: `TEST-${Date.now()}`,
        APF_CAPTURE_ENFORCE: '1',
        APF_CAPTURE_LEDGER_SYNC: '1',
        APF_CAPTURE_FENCING: 'dsh',
        APF_PAC_PORT: '',
        APF_PAC_FILE: '',
        ...extraEnv,
      }),
      windowsHide: true,
      stdio: [(leaseKey || bridgeKey) ? 'pipe' : 'ignore', logFd, logFd],
    })
    ;(await import('node:fs')).closeSync(logFd)
    if ((leaseKey || bridgeKey) && child.stdin) {
      child.stdin.on('error', () => {})
      try {
        const payload = { lease_key: String(leaseKey || '') }
        if (bridgeKey) payload.bridge_key = String(bridgeKey)
        child.stdin.write(JSON.stringify(payload) + '\n')
        child.stdin.end()
      } catch {}
    }
    sandbox.track(child)
    await waitPortListen(chosenPort, timeoutMs)
    writeFileSync(join(logDir, 'recorder.json'), JSON.stringify({
      schema: 'capture-recorder/v2', status: 'running', pid: child.pid,
      listen: `${host}:${chosenPort}`, host, port: chosenPort,
      target: targetDir, log: logPath, confdir,
      ca_cert: join(confdir, 'mitmproxy-ca-cert.pem'),
      pac_port: 0, pac_url: '',
      has_bridge_key: Boolean(bridgeKey),
      target_hash: targetHash,
    }, null, 2), 'utf8')
    return {
      pid: child.pid,
      child,
      port: chosenPort,
      proxyUrl: `http://${host}:${chosenPort}`,
      stop() { try { if (child.exitCode === null) child.kill() } catch {} },
    }
  })()
}

export function readRecorderPort(targetDir) {
  try {
    const st = JSON.parse(readFileSync(join(targetDir, 'inventory', 'proxy-logs', 'recorder.json'), 'utf8'))
    return st.status === 'running' ? Number(st.port || 0) : 0
  } catch {
    return 0
  }
}

export function waitPortListen(port, timeoutMs = 20000, host = '127.0.0.1') {
  return new Promise((resolvePromise, rejectPromise) => {
    const start = Date.now()
    const httpProbe = () => new Promise((res, rej) => {
      // 真实 HTTP GET __ping 并消费完响应后关闭，绝不裸 TCP connect 后 destroy 发 RST
      import('node:http').then(httpMod => {
        const req = httpMod.get({
          host, port, path: 'http://apf-control.internal/__ping',
          headers: { Host: 'apf-control.internal', Connection: 'close' }, timeout: 1500, agent: false,
        }, (resHttp) => {
          resHttp.resume()
          resHttp.once('end', () => res())
        })
        req.once('timeout', () => req.destroy(new Error('timeout')))
        req.once('error', (e) => rej(e))
      }).catch(rej)
    })
    const tick = async () => {
      try {
        await httpProbe()
        resolvePromise()
      } catch {
        if (Date.now() - start > timeoutMs) {
          rejectPromise(new Error(`端口 ${host}:${port} 在 ${timeoutMs}ms 内未监听`))
        } else {
          setTimeout(tick, 200)
        }
      }
    }
    void tick()
  })
}

export function freePort(host = '127.0.0.1') {
  return new Promise((resolvePromise, rejectPromise) => {
    import('node:net').then(netMod => {
      const srv = netMod.createServer()
      srv.once('error', rejectPromise)
      srv.listen(0, host, () => {
        const p = srv.address().port
        srv.close(() => resolvePromise(p))
      })
    }).catch(rejectPromise)
  })
}

export async function startManagedDashboardViaHost(sandbox, { port = 0, workspace, extraEnv = {}, pythonPath = '' } = {}) {
  const { DashboardHost } = await import(pathToFileUrl(join(REPO_ROOT, 'dashboard_host.js')))
  const chosenPort = port || await freePort()
  const ws = workspace || sandbox.workspace
  mkdirSync(ws, { recursive: true })
  const host = new DashboardHost({
    baseUrl: `http://127.0.0.1:${chosenPort}`,
    port: chosenPort,
    autoStart: true,
    frameworkDir: REPO_ROOT,
    dataDir: sandbox.dataDir,
    workspace: ws,
    pythonPath: pythonPath || findPython(),
    env: sandbox.env(extraEnv),
    startTimeoutMs: 20000,
  })
  const url = await host.ensureStarted()
  return { host, url, port: Number(new URL(url).port), stop: () => host.dispose() }
}

export function pathToFileUrl(p) {
  return new URL(`file:///${String(p).replace(/\\/g, '/')}`).href
}
