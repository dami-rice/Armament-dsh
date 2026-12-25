/**
 * dsh-armament 面板内的一键更新支持。
 *
 * 行为：
 *  - 从 GitHub 读取仓库最新 package.json 的版本号；
 *  - 用户点击一键更新时下载最新源码 tarball，校验后备份并覆盖当前插件目录；
 *  - 不持久化、不记录 GitHub Token；私有仓库优先使用 githubToken / 环境变量，
 *    未配置时通过本机 Git 的 credential helper 读取已保存凭据；
 *  - 更新完成后需要重启 DSH 才会加载新版本 Host/Client 代码。
 */
import { execFile, spawn } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { existsSync } from 'node:fs'
import { copyFile, mkdir, mkdtemp, open, readFile, readdir, rename, rmdir, rm, stat, writeFile } from 'node:fs/promises'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'

const execFileAsync = promisify(execFile)
// 同一 Node 进程内按目标文件绝对路径串行化原子写（跨 PluginUpdater 实例共享同一 dataDir 也生效）
const _FILE_WRITE_CHAINS = new Map()
const _LOCK_STALE_MS = 15 * 1000
const _LOCK_TIMEOUT_MS = 20 * 1000

async function _acquireCrossProcessLock(targetPath) {
  const lockPath = `${targetPath}.apf-lock`
  await mkdir(dirname(lockPath), { recursive: true })
  const deadline = Date.now() + _LOCK_TIMEOUT_MS
  for (;;) {
    try {
      // O_CREAT | O_EXCL：跨平台跨进程原子互斥，不同进程写同一目标文件时串行执行 RMW
      const fh = await open(lockPath, 'wx')
      try {
        await fh.writeFile(JSON.stringify({ pid: process.pid, ts: Date.now() }), 'utf8')
      } finally {
        await fh.close()
      }
      let released = false
      return async () => {
        if (released) return
        released = true
        await rm(lockPath, { force: true }).catch(() => {})
      }
    } catch (err) {
      if (String(err?.code || '') !== 'EEXIST') {
        // 不支持原子排他创建或文件系统只读时退回进程内串行，不阻断正常更新
        if (['ENOSYS', 'ENOTSUP', 'EINVAL', 'EACCES', 'EROFS'].includes(String(err?.code || ''))) return async () => {}
        throw err
      }
    }
    // 锁文件已存在：若持锁进程崩溃遗留（超 15s 未释放），清理陈旧锁后重试
    try {
      const st = await stat(lockPath)
      if (Date.now() - Number(st.mtimeMs || 0) > _LOCK_STALE_MS) {
        await rm(lockPath, { force: true }).catch(() => {})
        continue
      }
    } catch (e) {
      if (String(e?.code || '') === 'ENOENT') continue
    }
    if (Date.now() >= deadline) {
      const err = new Error(`等待跨进程文件锁超时：${lockPath}`)
      err.code = 'FILE_LOCK_TIMEOUT'
      throw err
    }
    await new Promise(r => setTimeout(r, 25 + Math.floor(Math.random() * 25)))
  }
}
const PACKAGE_ROOT = dirname(fileURLToPath(import.meta.url))
const DEFAULT_REF = 'main'
const DEFAULT_CHECK_TTL_MS = 6 * 60 * 60 * 1000
const INSTALL_SKIP_NAMES = new Set([
  '.git', '.gitignore', '__pycache__', 'node_modules', 'runtime', 'archive', 'data',
  'tests', 'tests_archive', 'artifacts', 'eval', 'lab',
])
const REQUIRED_PACKAGE_FILES = [
  'index.js',
  'client.js',
  'service.js',
  'updater.js',
  'dashboard_host.js',
  'body.py',
  'dashboard/server.py',
  'cordis.patch.yml',
  'proto/bridge.py',
]

export class UpdaterError extends Error {
  constructor(code, message, status = 500) {
    super(message)
    this.name = 'UpdaterError'
    this.code = code
    this.status = status
  }
}

export function parseSemver(raw) {
  const value = String(raw || '').trim().replace(/^v/i, '')
  const match = value.match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/)
  if (!match) return null
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] || '',
  }
}

export function compareSemver(left, right) {
  const a = parseSemver(left)
  const b = parseSemver(right)
  if (!a || !b) return 0
  for (const key of ['major', 'minor', 'patch']) {
    if (a[key] !== b[key]) return a[key] > b[key] ? 1 : -1
  }
  if (a.prerelease === b.prerelease) return 0
  if (!a.prerelease) return 1
  if (!b.prerelease) return -1
  const ap = a.prerelease.split('.')
  const bp = b.prerelease.split('.')
  const length = Math.max(ap.length, bp.length)
  for (let i = 0; i < length; i += 1) {
    if (ap[i] === undefined) return -1
    if (bp[i] === undefined) return 1
    const an = /^\d+$/.test(ap[i]) ? Number(ap[i]) : null
    const bn = /^\d+$/.test(bp[i]) ? Number(bp[i]) : null
    if (an !== null && bn !== null) {
      if (an !== bn) return an > bn ? 1 : -1
    } else if (ap[i] !== bp[i]) {
      return ap[i] > bp[i] ? 1 : -1
    }
  }
  return 0
}

/** 从 https / ssh / owner/repo 形式解析 GitHub 仓库地址。 */
export function parseGitHubRepo(raw) {
  const input = String(raw || '').trim().replace(/\.git\/?$/i, '').replace(/\/+$/, '')
  if (!input) return null
  let owner = ''
  let repo = ''
  try {
    if (/^https?:\/\//i.test(input)) {
      const url = new URL(input)
      const host = url.hostname.toLowerCase()
      if (host !== 'github.com' && host !== 'www.github.com') return null
      const parts = url.pathname.replace(/^\/+|\/+$/g, '').split('/')
      owner = parts[0] || ''
      repo = parts[1] || ''
    } else if (/^git@github\.com:/i.test(input)) {
      const parts = input.replace(/^git@github\.com:/i, '').split('/')
      owner = parts[0] || ''
      repo = parts[1] || ''
    } else {
      const parts = input.split('/')
      if (parts.length !== 2) return null
      owner = parts[0]
      repo = parts[1]
    }
  } catch {
    return null
  }
  if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repo)) return null
  return {
    owner,
    repo,
    slug: `${owner}/${repo}`,
    webUrl: `https://github.com/${owner}/${repo}`,
  }
}

export function parseGitCredentialOutput(output) {
  for (const line of String(output || '').split(/\r?\n/)) {
    if (line.startsWith('password=')) return line.slice('password='.length).trim()
  }
  return ''
}

/**
 * 从 Git smart HTTP 的 info/refs 广告（pkt-line 文本）或 `git ls-remote` 输出中解析引用对应的 40 位 commit SHA。
 * 仅接受目标引用精确匹配（refs/heads/<ref>、refs/tags/<ref> 或 refs/... 全名），不接受任意 SHA。
 */
export function parseGitRefAdvertisement(text, ref) {
  const raw = String(text || '')
  const target = String(ref || '').trim()
  if (!raw || !target) return ''
  const wanted = target.startsWith('refs/')
    ? [target]
    : [`refs/heads/${target}`, `refs/tags/${target}`]
  for (const full of wanted) {
    const escaped = full.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const match = raw.match(new RegExp(`([0-9a-fA-F]{40}) ${escaped}(?=[\\x00\\s]|$)`))
    if (match) return match[1].toLowerCase()
  }
  for (const line of raw.split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/)
    if (parts.length >= 2 && /^[0-9a-fA-F]{40}$/.test(parts[0]) && wanted.includes(parts[1])) {
      return parts[0].toLowerCase()
    }
  }
  return ''
}

function stripMarkdownInline(text) {
  return String(text || '')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/__([^_]+)__/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\s+/g, ' ')
    .trim()
}

/**
 * 从仓库 CHANGELOG.md 中提取指定版本所在的章节（标题 / 日期 / 要点列表）。
 * 用于面板更新确认弹窗展示“本次更新内容”；解析失败时返回空字段，不影响版本检查。
 */
export function extractChangelogSection(markdown, version) {
  const rawVersion = String(version || '').trim().replace(/^v/i, '')
  if (!rawVersion) return { title: '', date: '', notes: [] }
  const escaped = rawVersion.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const boundary = new RegExp(`(^|[^0-9.])v?${escaped}($|[^0-9.])`, 'i')
  const lines = String(markdown || '').split(/\r?\n/)
  let start = -1
  let heading = ''
  for (let i = 0; i < lines.length; i += 1) {
    const match = lines[i].match(/^##\s+(.+?)\s*$/)
    if (match && boundary.test(match[1])) {
      start = i
      heading = match[1]
      break
    }
  }
  if (start < 0) return { title: '', date: '', notes: [] }
  const body = []
  for (let i = start + 1; i < lines.length; i += 1) {
    if (/^#{1,2}\s+/.test(lines[i])) break
    body.push(lines[i])
  }
  let title = heading
  let date = ''
  const dateMatch = title.match(/[（(](\d{4}-\d{2}-\d{2})[)）]\s*$/)
  if (dateMatch) {
    date = dateMatch[1]
    title = title.slice(0, dateMatch.index).trim()
  }
  const versionMatch = title.match(new RegExp(`v?${escaped}`, 'i'))
  if (versionMatch && versionMatch.index !== undefined) {
    const remainder = title.slice(versionMatch.index + versionMatch[0].length).replace(/^[：:\-—\s]+/, '').trim()
    if (remainder) title = remainder
  }
  const notes = []
  for (const line of body) {
    const match = line.match(/^\s*[-*]\s+(.+)$/)
    if (!match) continue
    const cleaned = stripMarkdownInline(match[1])
    if (cleaned) notes.push(cleaned.length > 260 ? cleaned.slice(0, 257) + '…' : cleaned)
    if (notes.length >= 8) break
  }
  return { title: stripMarkdownInline(title), date, notes }
}

function runCollect(command, args, { input = '', timeoutMs = 10000, env = process.env, cwd } = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    let child
    try {
      child = spawn(command, args, {
        cwd,
        env,
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      })
    } catch (error) {
      rejectPromise(error)
      return
    }
    let stdout = ''
    let stderr = ''
    let settled = false
    const finish = (fn, value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      fn(value)
    }
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL') } catch {}
      finish(rejectPromise, new UpdaterError('UPDATE_COMMAND_TIMEOUT', `命令执行超时：${command}`))
    }, timeoutMs)
    child.stdout?.on('data', (chunk) => {
      if (stdout.length < 1024 * 1024) stdout += chunk
    })
    child.stderr?.on('data', (chunk) => {
      if (stderr.length < 16 * 1024) stderr += chunk
    })
    child.once('error', (error) => {
      finish(rejectPromise, new UpdaterError('UPDATE_COMMAND_FAILED', `无法执行 ${command}：${error?.message || error}`))
    })
    child.once('close', (code) => {
      if (code === 0) {
        finish(resolvePromise, { stdout, stderr })
      } else {
        const tail = stderr.trim().split(/\r?\n/).slice(-2).join(' | ').slice(0, 300)
        finish(rejectPromise, new UpdaterError('UPDATE_COMMAND_FAILED', `${command} 退出码 ${code}${tail ? `：${tail}` : ''}`))
      }
    })
    try {
      if (input) child.stdin.write(input)
      child.stdin.end()
    } catch {}
  })
}

function executableCandidates(kind, configured, env) {
  const list = []
  const add = (value) => {
    const text = String(value || '').trim()
    if (text && !list.includes(text)) list.push(text)
  }
  add(configured)
  if (kind === 'git') {
    add(env.ARMAMENT_GIT)
    add(env.GIT_EXECUTABLE)
  } else {
    add(env.ARMAMENT_TAR)
  }
  add(kind)
  if (process.platform === 'win32') {
    const roots = [env.ProgramFiles || env.PROGRAMFILES, env['ProgramFiles(x86)'] || env.PROGRAMFILES_X86]
    const local = env.LOCALAPPDATA
    if (kind === 'git') {
      if (local) roots.push(join(local, 'Programs'))
      for (const root of roots) {
        if (!root) continue
        add(join(root, 'Git', 'cmd', 'git.exe'))
        add(join(root, 'Git', 'bin', 'git.exe'))
      }
    } else {
      const systemRoot = env.SystemRoot || env.SYSTEMROOT || 'C:\\Windows'
      add(join(systemRoot, 'System32', 'tar.exe'))
    }
  } else if (kind === 'git') {
    add('/usr/bin/git')
    add('/usr/local/bin/git')
    add('/opt/homebrew/bin/git')
  } else {
    add('/usr/bin/tar')
    add('/bin/tar')
  }
  return list
}

async function resolveExecutable(kind, configured, env) {
  for (const candidate of executableCandidates(kind, configured, env)) {
    try {
      await execFileAsync(candidate, ['--version'], {
        timeout: 4000,
        windowsHide: true,
        env,
        maxBuffer: 64 * 1024,
      })
      return candidate
    } catch {}
  }
  return ''
}

async function copyTree(src, dest, { skipNames = new Set() } = {}) {
  await mkdir(dest, { recursive: true })
  const entries = await readdir(src, { withFileTypes: true })
  for (const entry of entries) {
    if (skipNames.has(entry.name)) continue
    const from = join(src, entry.name)
    const to = join(dest, entry.name)
    if (entry.isDirectory()) {
      await copyTree(from, to, { skipNames })
    } else if (entry.isFile()) {
      await copyFile(from, to)
    }
  }
}

export class PluginUpdater {
  constructor(options = {}) {
    this.packageRoot = resolve(options.packageRoot || PACKAGE_ROOT)
    this.dataDir = resolve(options.dataDir || join(homedir(), '.dsh', 'armament'))
    this.repoUrl = String(options.repoUrl || '').trim()
    this.ref = String(options.ref || DEFAULT_REF).trim() || DEFAULT_REF
    this.token = String(options.token || '').trim()
    this.gitPath = String(options.gitPath || '').trim()
    this.tarPath = String(options.tarPath || '').trim()
    this.fetchImpl = options.fetchImpl || globalThis.fetch
    this.env = options.env || process.env
    this.logger = options.logger || null
    this.now = typeof options.now === 'function' ? options.now : () => Date.now()
    const ttl = Number(options.checkTtlMs)
    this.checkTtlMs = Number.isFinite(ttl) && ttl > 0 ? ttl : DEFAULT_CHECK_TTL_MS
    this.stateFile = join(this.dataDir, 'plugin-update.json')
    this.backupDir = join(this.dataDir, 'updates', 'backup')
    this.manifestFile = join(this.dataDir, 'update-manifest.json')
    this.transactionFile = join(this.dataDir, 'update-transaction.json')
    this._appliedCommitSha = ''
    this._remoteCommitSha = ''
    this._errorCode = ''

    this._stateLoaded = false
    this._latest = ''
    this._checkedAt = ''
    this._checkedCurrent = ''
    this._source = ''
    this._repoSlug = ''
    this._checking = false
    this._updating = false
    this._phase = 'idle'
    this._progress = 0
    this._message = ''
    this._error = ''
    this._restartRequired = false
    this._releaseTitle = ''
    this._releaseDate = ''
    this._releaseNotes = []
    this._releaseUrl = ''
    this._checkPromise = null
    this._applyPromise = null
    this._tokenCache = undefined
    this._credentialTried = false
    this._credentialToken = ''
    this._gitExecutable = undefined
    this._tarExecutable = undefined
  }

  async _ensureState() {
    if (this._stateLoaded) return
    this._stateLoaded = true
    try {
      const raw = await readFile(this.stateFile, 'utf8')
      const data = JSON.parse(raw)
      if (data && typeof data.latest_version === 'string' && parseSemver(data.latest_version)) {
        this._latest = data.latest_version
        this._checkedAt = typeof data.checked_at === 'string' ? data.checked_at : ''
        this._checkedCurrent = typeof data.checked_current_version === 'string' ? data.checked_current_version : ''
        this._source = typeof data.source === 'string' ? data.source : ''
        this._repoSlug = typeof data.repo === 'string' ? data.repo : ''
        this._releaseTitle = typeof data.release_title === 'string' ? data.release_title : ''
        this._releaseDate = typeof data.release_date === 'string' ? data.release_date : ''
        this._releaseNotes = Array.isArray(data.release_notes)
          ? data.release_notes.filter(item => typeof item === 'string' && item.trim()).slice(0, 8)
          : []
        this._releaseUrl = typeof data.release_url === 'string' ? data.release_url : ''
        this._remoteCommitSha = typeof data.latest_commit_sha === 'string' ? data.latest_commit_sha : ''
        if (!this._appliedCommitSha) this._appliedCommitSha = typeof data.applied_commit_sha === 'string' ? data.applied_commit_sha : ''
      }
    } catch {}
  }

  _nextTmpPath(targetPath) {
    this._writeSeq = (Number(this._writeSeq) || 0) + 1
    const rand = randomBytes(8).toString('hex')
    return `${targetPath}.tmp-${process.pid}-${Date.now()}-${this._writeSeq}-${rand}`
  }

  _withFileWriteLock(targetPath, task) {
    const resolved = resolve(String(targetPath))
    const key = resolved.toLowerCase()
    const prev = _FILE_WRITE_CHAINS.get(key) || Promise.resolve()
    const run = prev.catch(() => {}).then(async () => {
      const release = await _acquireCrossProcessLock(resolved)
      try {
        return await task()
      } finally {
        await release()
      }
    })
    const chain = run.catch(() => {}).finally(() => {
      if (_FILE_WRITE_CHAINS.get(key) === chain) _FILE_WRITE_CHAINS.delete(key)
    })
    _FILE_WRITE_CHAINS.set(key, chain)
    return run
  }

  async _writeJsonAtomic(filePath, payloadOrFn) {
    return this._withFileWriteLock(filePath, async () => {
      const payload = typeof payloadOrFn === 'function' ? await payloadOrFn() : payloadOrFn
      const text = JSON.stringify(payload, null, 2)
      await mkdir(dirname(filePath), { recursive: true })
      const tmp = this._nextTmpPath(filePath)
      try {
        await writeFile(tmp, text, 'utf8')
        // Windows 下外部读取者/杀软瞬时占用目标文件可能让 rename 抛 EPERM/EBUSY/EACCES，做有限退避重试
        const maxAttempts = 5
        for (let attempt = 1; ; attempt++) {
          try {
            await rename(tmp, filePath)
            break
          } catch (err) {
            const code = String(err?.code || '')
            if (attempt >= maxAttempts || !['EPERM', 'EBUSY', 'EACCES'].includes(code)) throw err
            await new Promise(r => setTimeout(r, 20 * attempt))
          }
        }
      } finally {
        await rm(tmp, { force: true }).catch(() => {})
      }
    })
  }

  async _persistState() {
    try {
      await this._writeJsonAtomic(this.stateFile, {
        latest_version: this._latest,
        checked_at: this._checkedAt,
        checked_current_version: this._checkedCurrent,
        source: this._source,
        repo: this._repoSlug,
        release_title: this._releaseTitle,
        release_date: this._releaseDate,
        release_notes: this._releaseNotes,
        release_url: this._releaseUrl,
        applied_commit_sha: this._appliedCommitSha || '',
        latest_commit_sha: this._remoteCommitSha || '',
      })
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 写入更新缓存失败：${error?.message || error}`)
    }
  }

  async _localPackage() {
    let pkg
    try {
      pkg = JSON.parse(await readFile(join(this.packageRoot, 'package.json'), 'utf8'))
    } catch (error) {
      throw new UpdaterError('UPDATE_PACKAGE_UNREADABLE', `无法读取当前插件版本信息：${error?.message || error}`)
    }
    return {
      name: String(pkg.name || ''),
      version: String(pkg.version || '').trim(),
      repoUrl: String(pkg.repository?.url || pkg.repository || ''),
    }
  }

  _repoFrom(meta) {
    const repo = parseGitHubRepo(this.repoUrl || meta.repoUrl)
    if (!repo) throw new UpdaterError('UPDATE_REPO_INVALID', '无法识别 GitHub 仓库地址，请检查 package.json repository 或配置 updateRepo')
    return repo
  }

  _isStale(currentVersion = '') {
    if (!this._checkedAt || !this._latest) return true
    const checked = Date.parse(this._checkedAt)
    if (!Number.isFinite(checked)) return true
    // 缓存必须对应当前安装的插件版本；本机升级/回退后旧缓存自动视为过期，
    // 避免把旧版本的检查结果当成当前版本的最新版本展示。
    if (currentVersion && this._checkedCurrent !== currentVersion) return true
    return this.now() - checked > this.checkTtlMs
  }

  async _resolveGit() {
    if (this._gitExecutable === undefined) {
      this._gitExecutable = await resolveExecutable('git', this.gitPath, this.env)
    }
    return this._gitExecutable
  }

  async _resolveTar() {
    if (this._tarExecutable === undefined) {
      this._tarExecutable = await resolveExecutable('tar', this.tarPath, this.env)
    }
    return this._tarExecutable
  }

  async _resolveToken(repo) {
    if (this._tokenCache !== undefined) return this._tokenCache
    let token = this.token
    for (const key of ['ARMAMENT_GITHUB_TOKEN', 'GITHUB_TOKEN', 'GH_TOKEN']) {
      if (!token && this.env[key]) token = String(this.env[key]).trim()
    }
    if (!token && !this._credentialTried) {
      this._credentialTried = true
      const git = await this._resolveGit()
      if (git) {
        try {
          const { stdout } = await runCollect(git, ['credential', 'fill'], {
            input: 'protocol=https\nhost=github.com\n\n',
            timeoutMs: 8000,
            env: { ...this.env, GIT_TERMINAL_PROMPT: '0', GCM_INTERACTIVE: 'never' },
          })
          this._credentialToken = parseGitCredentialOutput(stdout)
        } catch {
          this.logger?.warn?.('dsh-armament: 读取本机 Git 凭据失败；如为私有仓库可配置 githubToken 或 gitPath')
        }
      }
      if (!token) token = this._credentialToken
    }
    this._tokenCache = token || ''
    return this._tokenCache
  }

  async _request(url, { token = '', headers = {}, timeoutMs = 20000 } = {}) {
    const finalHeaders = {
      'user-agent': 'dsh-armament-updater',
      ...headers,
    }
    if (token) finalHeaders.authorization = `Bearer ${token}`
    try {
      return await this.fetchImpl(url, {
        headers: finalHeaders,
        redirect: 'follow',
        signal: AbortSignal.timeout(timeoutMs),
      })
    } catch (error) {
      const reason = error?.name === 'TimeoutError' ? '请求超时' : (error?.message || String(error))
      throw new UpdaterError('UPDATE_NETWORK_ERROR', `连接 GitHub 失败：${reason}`)
    }
  }

  _parseRemotePackage(text, source) {
    let pkg
    try {
      pkg = JSON.parse(text)
    } catch {
      throw new UpdaterError('UPDATE_BAD_MANIFEST', '远端 package.json 不是合法 JSON')
    }
    if (pkg?.name !== 'dsh-armament') {
      throw new UpdaterError('UPDATE_BAD_MANIFEST', '远端 package.json 不是 dsh-armament 插件')
    }
    const version = String(pkg.version || '').trim()
    if (!parseSemver(version)) {
      throw new UpdaterError('UPDATE_BAD_VERSION', `远端版本号不合法：${version || '空'}`)
    }
    return { version, source }
  }

  async _resolveCommitSha(repo, token) {
    if (/^[0-9a-f]{40}$/i.test(this.ref)) return this.ref.toLowerCase()
    const failures = []
    const apiUrl = `https://api.github.com/repos/${repo.slug}/commits/${encodeURIComponent(this.ref)}`
    try {
      const response = await this._request(apiUrl, {
        token,
        timeoutMs: 15000,
        headers: { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' },
      })
      if (response.ok) {
        const data = JSON.parse(await response.text())
        const sha = String(data?.sha || data?.object?.sha || '').trim().toLowerCase()
        if (/^[0-9a-f]{40}$/.test(sha)) return sha
        failures.push('GitHub API 响应缺少合法 commit SHA')
      } else {
        const remaining = String(response.headers?.get?.('x-ratelimit-remaining') ?? '').trim()
        if ((response.status === 403 || response.status === 429) && remaining === '0') {
          failures.push(`GitHub API 限流（HTTP ${response.status}，未认证额度已用尽，可稍后重试或配置 githubToken）`)
        } else {
          failures.push(`GitHub API HTTP ${response.status}`)
        }
      }
    } catch (error) {
      this.logger?.warn?.(`dsh-armament: 解析远端 commit SHA（GitHub API）失败：${this._errorText(error)}`)
      failures.push(`GitHub API：${this._errorText(error)}`)
    }

    // 回退 1：Git smart HTTP 的 info/refs 广告不占 GitHub API 限流额度，也不依赖本机 git。
    try {
      const infoUrl = `${repo.webUrl}.git/info/refs?service=git-upload-pack`
      const response = await this._request(infoUrl, {
        timeoutMs: 15000,
        headers: { 'user-agent': 'git/2.45.0', accept: '*/*' },
      })
      if (response.ok) {
        const sha = parseGitRefAdvertisement(await response.text(), this.ref)
        if (sha) return sha
        failures.push(`info/refs 未找到 ${this.ref}`)
      } else {
        failures.push(`info/refs HTTP ${response.status}`)
      }
    } catch (error) {
      failures.push(`info/refs：${this._errorText(error)}`)
    }

    // 回退 2：本机 git ls-remote（需 PATH 或 gitPath 中可用 git；同样不受 API 限流影响）。
    const git = await this._resolveGit()
    if (git) {
      const targets = this.ref.startsWith('refs/') ? [this.ref] : [`refs/heads/${this.ref}`, `refs/tags/${this.ref}`]
      try {
        const { stdout } = await runCollect(git, ['ls-remote', repo.webUrl, ...targets], {
          timeoutMs: 15000,
          env: { ...this.env, GIT_TERMINAL_PROMPT: '0', GCM_INTERACTIVE: 'never' },
        })
        const sha = parseGitRefAdvertisement(stdout, this.ref)
        if (sha) return sha
        failures.push(`git ls-remote 未找到 ${this.ref}`)
      } catch (error) {
        failures.push(`git ls-remote：${this._errorText(error)}`)
      }
    } else {
      failures.push('未找到可用的本机 git')
    }

    this.logger?.warn?.(`dsh-armament: 解析远端 commit SHA 失败：${failures.join('；')}`)
    throw new UpdaterError('UPDATE_COMMIT_UNRESOLVED', `无法将远端引用 ${this.ref} 解析为 40 位 commit SHA，拒绝按浮动分支下载（${failures.join('；').slice(0, 240)}）`)
  }

  async _fetchLatestVersion(repo, token, commitSha = '') {
    const sha = String(commitSha || '').trim()
    if (!sha) throw new UpdaterError('UPDATE_COMMIT_UNRESOLVED', '获取远端版本必须传入已解析的 commit SHA')
    const apiUrl = `https://api.github.com/repos/${repo.slug}/contents/package.json?ref=${encodeURIComponent(sha)}`
    let apiError = null
    try {
      const response = await this._request(apiUrl, {
        token,
        timeoutMs: 15000,
        headers: {
          accept: 'application/vnd.github.raw+json',
          'x-github-api-version': '2022-11-28',
        },
      })
      if (response.ok) {
        return { ...this._parseRemotePackage(await response.text(), 'github-api'), commit_sha: sha }
      }
      if (response.status === 401) apiError = new UpdaterError('UPDATE_AUTH_FAILED', 'GitHub Token 无效或已过期')
      else if (response.status === 403) apiError = new UpdaterError('UPDATE_AUTH_FAILED', 'GitHub 拒绝访问（请检查 Token 权限或 API 限流）')
      else if (response.status === 404) apiError = new UpdaterError('UPDATE_REPO_NOT_FOUND', `GitHub 仓库或提交不存在：${repo.slug}@${sha.slice(0, 7)}`)
      else apiError = new UpdaterError('UPDATE_HTTP_ERROR', `GitHub 返回 HTTP ${response.status}`)
    } catch (error) {
      apiError = error
    }

    const rawUrl = `https://raw.githubusercontent.com/${repo.slug}/${sha}/package.json`
    try {
      const response = await this._request(rawUrl, { timeoutMs: 15000 })
      if (response.ok) return { ...this._parseRemotePackage(await response.text(), 'raw'), commit_sha: sha }
      if (response.status === 404) {
        throw new UpdaterError('UPDATE_AUTH_REQUIRED', '无法读取远程版本：仓库不存在，或为私有仓库，需要 GitHub Token 或本机 Git 凭据（可配置 githubToken / gitPath）')
      }
      throw new UpdaterError('UPDATE_HTTP_ERROR', `GitHub 返回 HTTP ${response.status}`)
    } catch (error) {
      if (error?.code === 'UPDATE_AUTH_REQUIRED') throw error
      throw apiError || error
    }
  }

  _errorText(error) {
    return String(error?.message || error || '未知错误').slice(0, 300)
  }

  async _fetchRemoteText(repo, filePath, token, commitSha = '') {
    const ref = String(commitSha || '').trim() || this.ref
    const apiUrl = `https://api.github.com/repos/${repo.slug}/contents/${filePath}?ref=${encodeURIComponent(ref)}`
    try {
      const response = await this._request(apiUrl, {
        token,
        timeoutMs: 8000,
        headers: {
          accept: 'application/vnd.github.raw+json',
          'x-github-api-version': '2022-11-28',
        },
      })
      if (response.ok) return await response.text()
    } catch {}
    try {
      const rawUrl = `https://raw.githubusercontent.com/${repo.slug}/${ref}/${filePath}`
      const response = await this._request(rawUrl, { timeoutMs: 8000 })
      if (response.ok) return await response.text()
    } catch {}
    return ''
  }

  async _fetchReleaseInfo(repo, token, version, commitSha = '') {
    const ref = String(commitSha || '').trim() || this.ref
    const url = `${repo.webUrl}/blob/${encodeURIComponent(ref)}/CHANGELOG.md`
    const text = await this._fetchRemoteText(repo, 'CHANGELOG.md', token, ref)
    if (!text) return { title: '', date: '', notes: [], url }
    const section = extractChangelogSection(text, version)
    return { ...section, url }
  }

  _sha256Hex(buf) {
    return createHash('sha256').update(buf).digest('hex')
  }

  _protectedRelPrefixes() {
    const prefixes = []
    for (const target of [this.dataDir, this.backupDir]) {
      try {
        const rel = relative(resolve(this.packageRoot), resolve(target))
        if (rel && !rel.startsWith('..') && !rel.startsWith(sep) && !rel.includes(':')) {
          prefixes.push(rel.split(sep).join('/'))
        }
      } catch {}
    }
    return [...new Set(prefixes)]
  }

  _isProtectedOrSkippedRel(relPosix, skipNames = INSTALL_SKIP_NAMES) {
    const parts = String(relPosix || '').split('/').filter(Boolean)
    if (!parts.length) return true
    if (parts.some(part => skipNames.has(part))) return true
    for (const prefix of this._protectedRelPrefixes()) {
      if (relPosix === prefix || relPosix.startsWith(prefix + '/')) return true
    }
    return false
  }

  async _listRelFiles(rootDir, { skipNames = INSTALL_SKIP_NAMES } = {}) {
    const base = resolve(rootDir)
    const out = []
    const walk = async (dirAbs) => {
      let entries
      try { entries = await readdir(dirAbs, { withFileTypes: true }) } catch { return }
      for (const entry of entries) {
        const abs = join(dirAbs, entry.name)
        const rel = relative(base, abs).split(sep).join('/')
        if (this._isProtectedOrSkippedRel(rel, skipNames)) continue
        if (entry.isDirectory()) await walk(abs)
        else if (entry.isFile()) out.push(rel)
      }
    }
    await walk(base)
    out.sort()
    return out
  }

  _resolveRel(baseDir, relPosix) {
    return join(resolve(baseDir), ...String(relPosix).split('/'))
  }

  async _readLocalManifest() {
    try {
      const data = JSON.parse(await readFile(this.manifestFile, 'utf8'))
      if (data && typeof data === 'object' && data.files && typeof data.files === 'object') return data
    } catch {}
    return null
  }

  async _writeLocalManifest(version = '', commitSha = null) {
    const sha = commitSha === null || commitSha === undefined ? (this._appliedCommitSha || '') : String(commitSha)
    const rels = await this._listRelFiles(this.packageRoot)
    const files = {}
    for (const rel of rels) {
      try {
        files[rel] = this._sha256Hex(await readFile(this._resolveRel(this.packageRoot, rel)))
      } catch {}
    }
    const manifest = {
      schema: 'apf-update-manifest/v1',
      version: String(version || (await this._localPackage().catch(() => ({ version: '' }))).version || ''),
      commit_sha: sha,
      updated_at: new Date(this.now()).toISOString(),
      files,
    }
    await this._writeJsonAtomic(this.manifestFile, manifest)
    this._appliedCommitSha = sha
    return manifest
  }

  async _ensureLocalManifestBaseline(currentVersion = '') {
    const existing = await this._readLocalManifest()
    if (existing) {
      if (existing.commit_sha) this._appliedCommitSha = existing.commit_sha
      return existing
    }
    return this._writeLocalManifest(currentVersion, '')
  }

  async _detectLocalModifications() {
    const manifest = await this._readLocalManifest()
    if (!manifest || !manifest.files) return { modified: [], untracked: [] }
    const managed = manifest.files
    const modified = []
    const rels = await this._listRelFiles(this.packageRoot)
    const present = new Set(rels)
    for (const rel of Object.keys(managed)) {
      if (!present.has(rel)) {
        modified.push(rel)
        continue
      }
      try {
        const hash = this._sha256Hex(await readFile(this._resolveRel(this.packageRoot, rel)))
        if (hash !== managed[rel]) modified.push(rel)
      } catch {
        modified.push(rel)
      }
    }
    const untracked = rels.filter(rel => !(rel in managed) && /\.(?:m?js|py)$/i.test(rel))
    return { modified, untracked }
  }

  async _readInterruptedTransaction() {
    try {
      const data = JSON.parse(await readFile(this.transactionFile, 'utf8'))
      if (!data || typeof data !== 'object') return null
      return {
        ...data,
        message: `上次更新中断（phase=${data.phase || 'unknown'}），检测到未清理的事务标记 update-transaction.json`,
        recovery_hint: `建议先从本地备份目录回滚恢复（backup）后再继续，或确认包目录完整后清理该标记；备份目录：${this.backupDir}`,
        backup_dir: this.backupDir,
      }
    } catch {
      return null
    }
  }

  async _writeTransaction(phase, extra = {}) {
    await this._writeJsonAtomic(this.transactionFile, async () => {
      const prev = await this._readRawTransaction()
      return {
        schema: 'apf-update-transaction/v1',
        phase: String(phase || 'unknown'),
        started_at: prev?.started_at || new Date(this.now()).toISOString(),
        updated_at: new Date(this.now()).toISOString(),
        backup_dir: this.backupDir,
        ...extra,
      }
    })
  }

  async _readRawTransaction() {
    try { return JSON.parse(await readFile(this.transactionFile, 'utf8')) } catch { return null }
  }

  async _clearTransaction() {
    await rm(this.transactionFile, { force: true }).catch(() => {})
  }

  async _runCheck() {
    this._progress = 15
    this._error = ''
    this._errorCode = ''
    try {
      const meta = await this._localPackage()
      await this._ensureLocalManifestBaseline(meta.version)
      const repo = this._repoFrom(meta)
      this._repoSlug = repo.slug
      const token = await this._resolveToken(repo)
      this._progress = 40
      const commitSha = await this._resolveCommitSha(repo, token)
      this._remoteCommitSha = commitSha
      this._progress = 60
      const latest = await this._fetchLatestVersion(repo, token, commitSha)
      const localManifest = await this._readLocalManifest()
      const localCommit = String(localManifest?.commit_sha || this._appliedCommitSha || '').trim().toLowerCase()
      const verCmp = compareSemver(latest.version, meta.version)
      const sameCommitUpdate = verCmp === 0 && Boolean(commitSha) && commitSha !== localCommit
      this._latest = latest.version
      this._checkedAt = new Date(this.now()).toISOString()
      this._checkedCurrent = meta.version
      this._source = latest.source
      this._error = ''
      this._restartRequired = false
      this._releaseTitle = ''
      this._releaseDate = ''
      this._releaseNotes = []
      this._releaseUrl = `${repo.webUrl}/blob/${encodeURIComponent(commitSha)}/CHANGELOG.md`
      this._progress = 70
      if (verCmp > 0 || sameCommitUpdate) {
        const release = await this._fetchReleaseInfo(repo, token, latest.version, commitSha)
        this._releaseTitle = release.title || ''
        this._releaseDate = release.date || ''
        this._releaseNotes = Array.isArray(release.notes) ? release.notes : []
        this._releaseUrl = release.url || this._releaseUrl
      }
      this._progress = 100
      this._phase = (verCmp > 0 || sameCommitUpdate) ? 'available' : 'up_to_date'
      this._message = verCmp > 0
        ? `发现新版本 v${latest.version}`
        : sameCommitUpdate
          ? `当前版本 v${latest.version} 同版本有新提交（${commitSha.slice(0, 7)}），确认后可更新`
          : `当前已是最新版本 v${meta.version}`
      await this._persistState()
    } catch (error) {
      this._errorCode = String(error?.code || 'UPDATE_CHECK_FAILED')
      this._error = `检查更新失败（${this._errorCode}）：${this._errorText(error)}`
      this._phase = 'error'
      this._progress = 0
      this._message = this._error
      this.logger?.warn?.(`dsh-armament: ${this._error}`)
    }
  }

  async _validateStagedPackage(stage, currentVersion, opts = {}) {
    let pkg
    try {
      pkg = JSON.parse(await readFile(join(stage, 'package.json'), 'utf8'))
    } catch (error) {
      throw new UpdaterError('UPDATE_BAD_PACKAGE', `更新包缺少合法 package.json：${error?.message || error}`)
    }
    if (pkg?.name !== 'dsh-armament') {
      throw new UpdaterError('UPDATE_BAD_PACKAGE', '更新包不是 dsh-armament 插件')
    }
    const version = String(pkg.version || '').trim()
    if (!parseSemver(version)) {
      throw new UpdaterError('UPDATE_BAD_PACKAGE', `更新包版本号不合法：${version || '空'}`)
    }
    const cmp = compareSemver(version, currentVersion)
    const allowSame = opts.allowSameVersionCommit === true
    if (cmp < 0 || (cmp === 0 && !allowSame)) {
      throw new UpdaterError('UPDATE_NOT_NEWER', `远端版本 v${version} 不高于当前版本 v${currentVersion}`)
    }
    for (const rel of REQUIRED_PACKAGE_FILES) {
      if (!existsSync(join(stage, rel))) {
        throw new UpdaterError('UPDATE_BAD_PACKAGE', `更新包缺少必要文件：${rel}`)
      }
    }
    return { version }
  }

  async _copyTree(src, dest, opts = {}) {
    return copyTree(src, dest, { skipNames: opts.skipNames || INSTALL_SKIP_NAMES })
  }

  async _backupCurrent() {
    await mkdir(dirname(this.backupDir), { recursive: true })
    const stamp = `${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`
    const tmpBackup = join(dirname(this.backupDir), `backup.tmp-${stamp}`)
    const oldBackup = join(dirname(this.backupDir), `backup.old-${stamp}`)
    let movedOld = false
    try {
      await rm(tmpBackup, { recursive: true, force: true }).catch(() => {})
      // 1) 先完整复制到临时目录（覆盖实例 _copyTree 抛错时绝不触碰旧 backupDir）
      await this._copyTree(this.packageRoot, tmpBackup, { skipNames: INSTALL_SKIP_NAMES })
      // 2) 校验临时备份文件集合与哈希完整一致
      const srcFiles = await this._listRelFiles(this.packageRoot)
      const tmpFiles = await this._listRelFiles(tmpBackup)
      if (!tmpFiles.length || srcFiles.length !== tmpFiles.length) {
        throw new UpdaterError('UPDATE_BACKUP_VERIFY_FAILED', '临时备份文件数量校验失败，保留原备份')
      }
      for (const rel of srcFiles) {
        const [a, b] = await Promise.all([
          readFile(this._resolveRel(this.packageRoot, rel)),
          readFile(this._resolveRel(tmpBackup, rel)),
        ])
        if (this._sha256Hex(a) !== this._sha256Hex(b)) {
          throw new UpdaterError('UPDATE_BACKUP_VERIFY_FAILED', `临时备份校验不一致：${rel}`)
        }
      }
      // 3) 同卷原子换目录：旧 backupDir -> oldBackup，tmpBackup -> backupDir
      if (existsSync(this.backupDir)) {
        await rm(oldBackup, { recursive: true, force: true }).catch(() => {})
        await rename(this.backupDir, oldBackup)
        movedOld = true
      }
      try {
        await rename(tmpBackup, this.backupDir)
      } catch (swapErr) {
        if (movedOld && !existsSync(this.backupDir)) {
          await rename(oldBackup, this.backupDir).catch(() => {})
          movedOld = false
        }
        throw swapErr
      }
      if (movedOld) {
        await rm(oldBackup, { recursive: true, force: true }).catch(() => {})
        movedOld = false
      }
    } finally {
      await rm(tmpBackup, { recursive: true, force: true }).catch(() => {})
      if (movedOld) {
        // 若换目录中途崩溃导致 backupDir 缺失，尽最大努力还原 oldBackup
        if (!existsSync(this.backupDir)) await rename(oldBackup, this.backupDir).catch(() => {})
        await rm(oldBackup, { recursive: true, force: true }).catch(() => {})
      }
    }
  }

  async _syncTreeExact(sourceDir, targetDir) {
    await mkdir(targetDir, { recursive: true })
    const srcFiles = await this._listRelFiles(sourceDir)
    const srcSet = new Set(srcFiles)
    // a. 原子写入/覆盖源目录全部受管文件
    for (const rel of srcFiles) {
      const from = this._resolveRel(sourceDir, rel)
      const to = this._resolveRel(targetDir, rel)
      await mkdir(dirname(to), { recursive: true })
      const data = await readFile(from)
      const tmpFile = join(dirname(to), `.tmp-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`)
      try {
        await writeFile(tmpFile, data)
        await rename(tmpFile, to)
      } catch {
        await copyFile(from, to)
      } finally {
        await rm(tmpFile, { force: true }).catch(() => {})
      }
    }
    // b. 删除目标目录中源目录已不存在的受管文件（跳过 INSTALL_SKIP_NAMES 与 dataDir）
    const dstFiles = await this._listRelFiles(targetDir)
    const baseAbs = resolve(targetDir)
    for (const rel of dstFiles) {
      if (srcSet.has(rel)) continue
      const abs = this._resolveRel(baseAbs, rel)
      await rm(abs, { force: true }).catch(() => {})
      let cur = dirname(abs)
      while (cur && cur !== baseAbs && cur.startsWith(baseAbs + sep)) {
        try { await rmdir(cur) } catch { break }
        cur = dirname(cur)
      }
    }
  }

  async _replacePackageFiles(sourceDir) {
    await this._syncTreeExact(sourceDir, this.packageRoot)
  }

  async _runRollback() {
    if (!existsSync(this.backupDir)) {
      throw new UpdaterError('UPDATE_NO_BACKUP', '未找到可用备份目录，无法回滚')
    }
    await this._syncTreeExact(this.backupDir, this.packageRoot)
    let backupVersion = ''
    try { backupVersion = JSON.parse(await readFile(join(this.backupDir, 'package.json'), 'utf8')).version || '' } catch {}
    await this._writeLocalManifest(backupVersion, this._appliedCommitSha || '')
    await this._clearTransaction()
    this._phase = 'done'
    this._restartRequired = true
    this._error = ''
    this._errorCode = ''
    this._message = `已从备份回滚恢复 v${backupVersion}，重启 DSH 后生效`
    await this._persistState().catch(() => {})
    return true
  }

  async _extractArchive(archivePath, stage) {
    await mkdir(stage, { recursive: true })
    const tar = await this._resolveTar()
    if (!tar) throw new UpdaterError('UPDATE_TAR_MISSING', '未找到 tar 解压工具，请配置 tarPath')
    try {
      await execFileAsync(tar, ['-xzf', archivePath, '-C', stage, '--strip-components=1'], {
        timeout: 60000,
        windowsHide: true,
        maxBuffer: 8 * 1024 * 1024,
      })
    } catch (error) {
      throw new UpdaterError('UPDATE_EXTRACT_FAILED', `解压更新包失败：${error?.message || error}`)
    }
  }

  async _runApply(opts = {}) {
    const options = opts && typeof opts === 'object' ? opts : {}
    let tempDir = ''
    this._error = ''
    this._errorCode = ''
    this._restartRequired = false
    try {
      const meta = await this._localPackage()
      if (existsSync(join(this.packageRoot, '.git'))) {
        throw new UpdaterError('UPDATE_DEV_CHECKOUT', '当前插件运行自 Git 源码仓库，不走在线覆盖更新；请用 git pull 后重启 DSH')
      }
      await this._ensureLocalManifestBaseline(meta.version)
      const repo = this._repoFrom(meta)
      this._repoSlug = repo.slug
      const token = await this._resolveToken(repo)

      this._message = '正在解析远端固定提交…'
      this._progress = 10
      const commitSha = await this._resolveCommitSha(repo, token)
      this._remoteCommitSha = commitSha

      this._message = '正在获取最新版本信息…'
      this._progress = 15
      const latest = await this._fetchLatestVersion(repo, token, commitSha)
      const localManifest = await this._readLocalManifest()
      const localCommit = String(localManifest?.commit_sha || this._appliedCommitSha || '').trim().toLowerCase()
      const sameVersionNewCommit = compareSemver(latest.version, meta.version) === 0 && commitSha !== localCommit
      this._latest = latest.version
      this._checkedAt = new Date(this.now()).toISOString()
      this._checkedCurrent = meta.version
      this._source = latest.source
      if (compareSemver(latest.version, meta.version) < 0 || (compareSemver(latest.version, meta.version) === 0 && !sameVersionNewCommit)) {
        this._phase = 'up_to_date'
        this._progress = 100
        this._message = `当前已是最新版本 v${meta.version}`
        await this._persistState()
        return
      }

      // 本地修改保护必须在下载 tarball 之前判定
      if (options.allowLocalOverwrite !== true) {
        const diff = await this._detectLocalModifications()
        if (diff.modified.length || diff.untracked.length) {
          const list = [...diff.modified.map(f => `修改:${f}`), ...diff.untracked.map(f => `新增:${f}`)].slice(0, 8).join('，')
          throw new UpdaterError(
            'UPDATE_LOCAL_MODIFIED',
            `检测到本地修改或未受管源码文件（${list}${diff.modified.length + diff.untracked.length > 8 ? ' 等' : ''}），默认拒绝覆盖；确认覆盖请勾选「我确认覆盖本地修改」后重试`,
          )
        }
      }

      await this._writeTransaction('downloading', { target_version: latest.version, commit_sha: commitSha })
      this._message = `正在从 GitHub 下载 v${latest.version}（${commitSha.slice(0, 7)}）…`
      this._progress = 25
      tempDir = await mkdtemp(join(tmpdir(), 'dsh-armament-update-'))
      const archivePath = join(tempDir, 'source.tar.gz')
      const downloadUrls = [
        `https://api.github.com/repos/${repo.slug}/tarball/${commitSha}`,
        `https://codeload.github.com/${repo.slug}/tar.gz/${commitSha}`,
      ]
      let buffer = null
      let downloadError = null
      for (const url of downloadUrls) {
        try {
          const response = await this._request(url, {
            token,
            timeoutMs: 120000,
            headers: { accept: 'application/vnd.github+json' },
          })
          if (response.ok) {
            const data = Buffer.from(await response.arrayBuffer())
            if (!data.length) {
              downloadError = new UpdaterError('UPDATE_DOWNLOAD_FAILED', '下载到的更新包为空')
              continue
            }
            buffer = data
            break
          }
          if (response.status === 401 || response.status === 403) {
            downloadError = new UpdaterError('UPDATE_AUTH_FAILED', 'GitHub 拒绝下载更新包（请检查 Token 权限或 API 限流）')
            continue
          }
          if (response.status === 404) {
            downloadError = new UpdaterError('UPDATE_REPO_NOT_FOUND', `GitHub 仓库或提交不存在：${repo.slug}@${commitSha.slice(0, 7)}`)
            continue
          }
          downloadError = new UpdaterError('UPDATE_DOWNLOAD_FAILED', `下载更新包失败：HTTP ${response.status}`)
        } catch (error) {
          downloadError = error
        }
      }
      if (!buffer) throw downloadError || new UpdaterError('UPDATE_DOWNLOAD_FAILED', '下载更新包失败')
      await writeFile(archivePath, buffer)

      this._message = '正在解压并校验更新包…'
      this._progress = 55
      const stage = join(tempDir, 'stage')
      await mkdir(stage, { recursive: true })
      await this._extractArchive(archivePath, stage)
      const staged = await this._validateStagedPackage(stage, meta.version, { allowSameVersionCommit: sameVersionNewCommit })

      await this._writeTransaction('backing_up', { target_version: staged.version, commit_sha: commitSha })
      this._message = '正在备份当前版本…'
      this._progress = 70
      await this._backupCurrent()
      await this._writeTransaction('backed_up', { target_version: staged.version, commit_sha: commitSha })

      this._message = '正在安装新版本…'
      this._progress = 85
      await this._writeTransaction('syncing', { target_version: staged.version, commit_sha: commitSha })
      try {
        await this._replacePackageFiles(stage)
      } catch (error) {
        let rolled = false
        try { await this._runRollback(); rolled = true } catch {}
        if (rolled) await this._clearTransaction()
        throw new UpdaterError('UPDATE_INSTALL_FAILED', `安装新版本失败（${rolled ? '已回滚恢复' : '已尝试回滚'}）：${error?.message || error}`)
      }

      await this._writeLocalManifest(staged.version, commitSha)
      await this._writeTransaction('done', { target_version: staged.version, commit_sha: commitSha })
      await this._clearTransaction()

      this._latest = staged.version
      this._checkedAt = new Date(this.now()).toISOString()
      this._checkedCurrent = staged.version
      this._phase = 'done'
      this._restartRequired = true
      this._progress = 100
      this._error = ''
      this._errorCode = ''
      this._message = sameVersionNewCommit
        ? `已更新到同版本新提交 ${commitSha.slice(0, 7)}（v${staged.version}），重启 DSH 后生效`
        : `已更新到 v${staged.version}，重启 DSH 后生效`
      await this._persistState()
    } catch (error) {
      this._errorCode = String(error?.code || 'UPDATE_FAILED')
      this._error = `更新失败（${this._errorCode}）：${this._errorText(error)}`
      this._phase = 'error'
      this._progress = 0
      this._restartRequired = false
      this._message = this._error
      const txn = await this._readRawTransaction()
      if (!txn || txn.phase !== 'syncing') await this._clearTransaction()
      this.logger?.warn?.(`dsh-armament: ${this._error}`)
    } finally {
      if (tempDir) await rm(tempDir, { recursive: true, force: true }).catch(() => {})
    }
  }

  _buildStatus(meta, repo, interruptedUpdate = null) {
    const current = meta?.version || ''
    const rawLatest = this._latest || ''
    // 旧缓存可能来自本机升级前的版本（例如当前 v0.7.0、缓存 v0.6.2）。
    // 不允许把低于当前安装版本的缓存当作“最新版本”展示。
    const latestBehindCurrent = Boolean(rawLatest && current && compareSemver(rawLatest, current) < 0)
    const latest = latestBehindCurrent ? current : rawLatest
    const verGt = Boolean(latest && current && compareSemver(latest, current) > 0)
    const localCommit = String(this._appliedCommitSha || '').trim().toLowerCase()
    const remoteCommit = String(this._remoteCommitSha || '').trim().toLowerCase()
    const sameCommitUpdate = Boolean(
      latest && current && compareSemver(latest, current) === 0 && remoteCommit && localCommit && remoteCommit !== localCommit,
    )
    const updateAvailable = verGt || sameCommitUpdate
    const checking = this._checking
    const updating = this._updating
    let phase = this._phase
    if (updating) phase = 'updating'
    else if (checking) phase = 'checking'
    else if (this._error) phase = 'error'
    else if (this._restartRequired) phase = 'done'
    else if (updateAvailable) phase = 'available'
    else if (latest && current && compareSemver(latest, current) <= 0) phase = 'up_to_date'
    else phase = 'idle'
    let message = this._message
    if (!message) {
      if (checking) message = '正在检查最新版本…'
      else if (updating) message = '正在从 GitHub 更新…'
      else if (sameCommitUpdate) message = `当前版本 v${latest} 同版本有新提交（${remoteCommit.slice(0, 7)}）`
      else if (latest) message = verGt ? `发现新版本 v${latest}` : `当前已是最新版本 v${current}`
      else message = '尚未检查最新版本'
    }
    if (latestBehindCurrent && !this._error && !checking && !updating && !this._restartRequired) {
      message = `当前已是最新版本 v${current}`
    }
    if (interruptedUpdate && !this._error && !checking && !updating) {
      message = `${interruptedUpdate.message}；${interruptedUpdate.recovery_hint}`
    }
    const upgradeSummary = [
      latest ? `从 GitHub 官方仓库下载固定提交 ${remoteCommit ? remoteCommit.slice(0, 7) : ''} 对应 v${latest} 源码包，并校验版本号与必要文件` : '从 GitHub 官方仓库下载固定 commit 源码包，并校验版本号与必要文件',
      '安装前原子备份当前版本，安装失败自动回滚，精确镜像同步清理旧版残留文件',
      '只更新插件程序文件，保留项目数据、配置与会话绑定；检测到本地修改需二次确认',
      '安装完成后需完全退出并重启 DSH 才会生效',
    ]
    return {
      ok: true,
      plugin: 'dsh-armament',
      current_version: current,
      latest_version: latest,
      update_available: updateAvailable,
      can_update: updateAvailable && !checking && !updating,
      checking,
      updating,
      phase,
      progress: this._progress || 0,
      message,
      error: this._error || '',
      error_code: this._errorCode || '',
      applied_commit_sha: this._appliedCommitSha || '',
      latest_commit_sha: this._remoteCommitSha || '',
      interrupted_update: interruptedUpdate || null,
      checked_at: this._checkedAt || '',
      stale: this._isStale(current),
      source: this._source || '',
      repo: repo?.slug || this._repoSlug || '',
      repo_url: repo?.webUrl || '',
      restart_required: this._restartRequired === true,
      release_title: this._releaseTitle || '',
      release_date: this._releaseDate || '',
      release_notes: Array.isArray(this._releaseNotes) ? this._releaseNotes : [],
      release_url: this._releaseUrl || (repo ? `${repo.webUrl}/blob/${encodeURIComponent(this.ref)}/CHANGELOG.md` : ''),
      upgrade_summary: upgradeSummary,
      check_ttl_ms: this.checkTtlMs,
    }
  }

  async status() {
    await this._ensureState()
    let meta = null
    let repo = null
    try {
      meta = await this._localPackage()
      repo = parseGitHubRepo(this.repoUrl || meta.repoUrl)
    } catch {}
    const manifest = await this._ensureLocalManifestBaseline(meta?.version || '')
    if (manifest?.commit_sha) this._appliedCommitSha = manifest.commit_sha
    const interruptedUpdate = await this._readInterruptedTransaction()
    return this._buildStatus(meta, repo, interruptedUpdate)
  }

  /** 触发后台检查；返回当前状态（checking=true 表示已开始）。 */
  async startCheck({ force = true } = {}) {
    await this._ensureState()
    if (this._updating || this._checking) return await this.status()
    let currentVersion = ''
    try { currentVersion = (await this._localPackage()).version } catch {}
    if (!force && !this._isStale(currentVersion)) return await this.status()
    this._checking = true
    this._phase = 'checking'
    this._progress = 5
    this._error = ''
    this._errorCode = ''
    this._message = '正在检查最新版本…'
    this._checkPromise = this._runCheck().catch(() => {}).finally(() => {
      this._checking = false
      this._checkPromise = null
    })
    return await this.status()
  }

  /** 等待一次检查完成（主要供测试与脚本使用）。 */
  async check({ force = true } = {}) {
    await this.startCheck({ force })
    if (this._checkPromise) await this._checkPromise
    return await this.status()
  }

  /** 触发后台安装；返回当前状态（updating=true 表示已开始）。 */
  async startApply(opts = {}) {
    await this._ensureState()
    if (this._updating || this._checking) return await this.status()
    this._updating = true
    this._phase = 'updating'
    this._progress = 5
    this._error = ''
    this._errorCode = ''
    this._restartRequired = false
    this._message = '正在从 GitHub 拉取新版本…'
    this._applyPromise = this._runApply(opts || {}).catch(() => {}).finally(() => {
      this._updating = false
      this._applyPromise = null
    })
    return await this.status()
  }

  /** 等待一次更新完成（主要供测试与脚本使用）。 */
  async apply(opts = {}) {
    await this.startApply(opts)
    if (this._applyPromise) await this._applyPromise
    return await this.status()
  }
}
