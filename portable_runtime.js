/**
 * Portable 运行时路径解析与便携执行辅助（纯函数，无 DSH 依赖）。
 *
 * 目标：不要求目标机器安装 WSL / Kali / 全局 Python，即可让 Worker 通过
 * 统一的 POSIX bash 执行器运行命令。
 *
 * 运行时目录约定（按优先级）：
 *   1) 环境变量 ARMAMENT_PORTABLE_RUNTIME / ARMAMENT_RUNTIME_DIR
 *   2) <package>/runtime/<platform>-<arch>/    （随插件包分发）
 *   3) <dataDir>/runtime/<platform>-<arch>/    （安装器默认位置，跨版本保留）
 *   4) 本机已安装的 Git for Windows / MSYS2 bash（兼容回退）
 *
 * runtime 目录内支持两种布局：
 *   runtime/<platform>-<arch>/git/...       PortableGit / Git for Windows 根目录
 *   runtime/<platform>-<arch>/python/...    venv（Scripts/python.exe）或便携 Python
 */
import { existsSync } from 'node:fs'
import { delimiter, dirname, join, resolve } from 'node:path'

export function platformKey(platform = process.platform, arch = process.arch) {
  return `${platform}-${arch}`
}

/** 返回按优先级排列的 portable runtime 根目录候选（可能尚未存在）。 */
export function runtimeRoots({
  frameworkDir = '',
  dataDir = '',
  env = process.env,
  platform = process.platform,
  arch = process.arch,
} = {}) {
  const out = []
  const add = (value) => {
    const raw = String(value || '').trim()
    if (!raw) return
    const p = resolve(raw)
    if (!out.includes(p)) out.push(p)
  }
  const key = platformKey(platform, arch)
  for (const envKey of ['ARMAMENT_PORTABLE_RUNTIME', 'ARMAMENT_RUNTIME_DIR']) {
    const raw = String(env[envKey] || '').trim()
    if (!raw) continue
    add(raw)
    add(join(raw, 'runtime', key))
  }
  if (frameworkDir) {
    add(join(frameworkDir, 'runtime', key))
    if (platform === 'win32' && arch !== 'x64') add(join(frameworkDir, 'runtime', 'win32-x64'))
    add(join(frameworkDir, 'runtime'))
  }
  if (dataDir) {
    add(join(dataDir, 'runtime', key))
    if (platform === 'win32' && arch !== 'x64') add(join(dataDir, 'runtime', 'win32-x64'))
    add(join(dataDir, 'runtime'))
  }
  return out
}

/** runtime 根目录内的 Python 解释器候选位置。 */
export function pythonCandidatesInRoot(root, platform = process.platform) {
  const base = String(root || '').trim()
  if (!base) return []
  if (platform === 'win32') {
    return [
      join(base, 'python', 'Scripts', 'python.exe'),
      join(base, 'python', 'python.exe'),
      join(base, 'Scripts', 'python.exe'),
      join(base, 'python.exe'),
      join(base, 'venv', 'Scripts', 'python.exe'),
    ]
  }
  return [
    join(base, 'python', 'bin', 'python3'),
    join(base, 'python', 'bin', 'python'),
    join(base, 'bin', 'python3'),
    join(base, 'python3'),
    join(base, 'venv', 'bin', 'python3'),
  ]
}

function existingDir(path) {
  try {
    return Boolean(path) && existsSync(path)
  } catch {
    return false
  }
}

function gitRootFromBash(bashPath) {
  let dir = dirname(bashPath)
  const name = dir.split(/[\\/]/).pop()?.toLowerCase() || ''
  if (name === 'bin') {
    const parent = dirname(dir)
    const parentName = parent.split(/[\\/]/).pop()?.toLowerCase() || ''
    if (parentName === 'usr') return dirname(parent)
    return parent
  }
  return dir
}

function bashCandidatesInRoot(root, platform) {
  if (platform === 'win32') {
    return [
      join(root, 'git', 'bin', 'bash.exe'),
      join(root, 'git', 'usr', 'bin', 'bash.exe'),
      join(root, 'bin', 'bash.exe'),
      join(root, 'usr', 'bin', 'bash.exe'),
      join(root, 'bash.exe'),
      join(root, 'bash', 'bin', 'bash.exe'),
    ]
  }
  return [
    join(root, 'git', 'bin', 'bash'),
    join(root, 'bin', 'bash'),
    join(root, 'bash'),
    join(root, 'bash', 'bin', 'bash'),
  ]
}

function standardGitRoots(env, platform) {
  if (platform !== 'win32') return []
  const roots = []
  const push = (p) => {
    const raw = String(p || '').trim()
    if (raw) roots.push(raw)
  }
  const pf = env.ProgramFiles || env.PROGRAMFILES || 'C:\\Program Files'
  const pfx = env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)'
  const local = env.LOCALAPPDATA || join(env.USERPROFILE || '', 'AppData', 'Local')
  const user = env.USERPROFILE || ''
  const programData = env.ProgramData || 'C:\\ProgramData'
  push(join(pf, 'Git'))
  push(join(pfx, 'Git'))
  push(join(local, 'Programs', 'Git'))
  push(join(user, 'scoop', 'apps', 'git', 'current'))
  push(join(programData, 'chocolatey', 'lib', 'git', 'tools'))
  return roots
}

function pathGitRoots(env, platform) {
  if (platform !== 'win32') return []
  const out = []
  const seen = new Set()
  const push = (p) => {
    const key = String(p || '').toLowerCase()
    if (!p || seen.has(key)) return
    seen.add(key)
    out.push(p)
  }
  for (const rawDir of String(env.PATH || '').split(delimiter)) {
    const dir = String(rawDir || '').trim().replace(/^"|"$/g, '')
    if (!dir) continue
    const lower = dir.toLowerCase()
    // C:\Windows\System32\bash.exe 是 WSL 启动器，不是便携 POSIX shell。
    if (lower.includes('\\windows\\system32') || lower.includes('\\windows\\syswow64')) continue
    const dirName = dir.split(/[\\/]/).pop()?.toLowerCase() || ''
    if (dirName === 'cmd' || dirName === 'bin') {
      const root = dirname(dir)
      if (existingDir(join(root, 'usr', 'bin')) || existingDir(join(root, 'mingw64'))) push(root)
    }
    if (existingDir(join(dir, 'usr', 'bin')) || existingDir(join(dir, 'mingw64'))) push(dir)
  }
  return out
}

/**
 * 定位便携 POSIX bash：显式环境变量 > runtime 根目录 > 本机 Git for Windows。
 * @returns {{path:string, root:string, kind:string, source:string}|null}
 */
export function findBash({
  roots = [],
  env = process.env,
  platform = process.platform,
} = {}) {
  const explicit = String(env.ARMAMENT_PORTABLE_BASH || '').trim()
  if (explicit && existsSync(explicit)) {
    return {
      path: explicit,
      root: gitRootFromBash(explicit),
      kind: platform === 'win32' ? 'msys-bash' : 'posix-bash',
      source: 'env:ARMAMENT_PORTABLE_BASH',
    }
  }
  for (const root of roots) {
    for (const candidate of bashCandidatesInRoot(root, platform)) {
      if (!existsSync(candidate)) continue
      return {
        path: candidate,
        root: gitRootFromBash(candidate),
        kind: platform === 'win32' ? 'msys-bash' : 'posix-bash',
        source: root,
      }
    }
  }
  if (platform === 'win32') {
    for (const root of [...standardGitRoots(env, platform), ...pathGitRoots(env, platform)]) {
      for (const candidate of bashCandidatesInRoot(root, platform)) {
        if (!existsSync(candidate)) continue
        return {
          path: candidate,
          root: gitRootFromBash(candidate),
          kind: 'msys-bash',
          source: root,
        }
      }
    }
    return null
  }
  for (const candidate of ['/bin/bash', '/usr/bin/bash']) {
    if (existsSync(candidate)) {
      return { path: candidate, root: '/', kind: 'posix-bash', source: 'system' }
    }
  }
  return null
}

/** 定位 mitmdump：APF_MITMDUMP > Python 解释器同目录/venv Scripts/bin > PATH。 */
export function findMitmdump({
  python = '',
  env = process.env,
  platform = process.platform,
} = {}) {
  const explicit = String(env.APF_MITMDUMP || '').trim()
  if (explicit && existsSync(explicit)) return explicit
  const names = platform === 'win32' ? ['mitmdump.exe', 'mitmdump'] : ['mitmdump', 'mitmdump.exe']
  const dirs = []
  const addDir = (d) => {
    const raw = String(d || '').trim()
    if (raw && !dirs.includes(raw)) dirs.push(raw)
  }
  if (python) {
    const pd = dirname(python)
    addDir(pd)
    addDir(join(pd, 'Scripts'))
    addDir(join(pd, 'bin'))
    addDir(join(dirname(pd), 'Scripts'))
    addDir(join(dirname(pd), 'bin'))
  }
  for (const d of dirs) {
    for (const name of names) {
      const p = join(d, name)
      if (existsSync(p)) return p
    }
  }
  for (const rawDir of String(env.PATH || '').split(delimiter)) {
    const d = String(rawDir || '').trim().replace(/^"|"$/g, '')
    if (!d) continue
    for (const name of names) {
      const p = join(d, name)
      if (existsSync(p)) return p
    }
  }
  return ''
}

/** Windows 路径转 MSYS/POSIX 路径：D:\a\b -> /d/a/b。 */
export function toShellPath(path, platform = process.platform) {
  const raw = String(path || '').replace(/\\/g, '/')
  if (platform !== 'win32') return raw
  const m = raw.match(/^([A-Za-z]):\/(.*)$/)
  if (m) return `/${m[1].toLowerCase()}/${m[2]}`
  return raw
}

/** curl 在 Windows 原生构建里可直接接受正斜杠盘符路径。 */
export function toCurlPath(path, platform = process.platform) {
  const raw = String(path || '').replace(/\\/g, '/')
  if (platform !== 'win32') return raw
  return raw
}

/** 解析 capture.py 写出的 proxy.env（export KEY='value' 行）。 */
export function parseProxyEnvText(text) {
  const out = {}
  for (const line of String(text || '').split(/\r?\n/)) {
    const m = line.match(/^\s*export\s+([A-Za-z_][A-Za-z0-9_]*)=(.*)$/)
    if (!m) continue
    let value = m[2].trim()
    if ((value.startsWith("'") && value.endsWith("'")) || (value.startsWith('"') && value.endsWith('"'))) {
      value = value.slice(1, -1)
    }
    value = value.replace(/'\\''/g, "'")
    out[m[1]] = value
  }
  return out
}

function curlEscape(value) {
  return String(value ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/[\r\n]/g, ' ')
}

/** 生成一次性的 curlrc：代理 + CA + 三个租约头，不落盘到目标目录。 */
export function buildCurlrc({ proxyUrl, caCert = '', headers = {}, platform = process.platform } = {}) {
  const lines = [
    '# APF armament_exec ephemeral curlrc (deleted after this command)',
    `proxy = "${curlEscape(proxyUrl)}"`,
    'noproxy = ""',
  ]
  if (caCert) lines.push(`cacert = "${curlEscape(toCurlPath(caCert, platform))}"`)
  if (platform === 'win32') lines.push('ssl-no-revoke')
  for (const [key, value] of Object.entries(headers || {})) {
    if (!key || value === undefined || value === null) continue
    lines.push(`header = "${curlEscape(key)}: ${curlEscape(value)}"`)
  }
  return `${lines.join('\n')}\n`
}

export const PORTABLE_SITECUSTOMIZE = `# APF armament_exec ephemeral sitecustomize (deleted after this command)
import json as _apf_json
import os as _apf_os

try:
    _apf_headers = _apf_json.loads(_apf_os.environ.get("APF_LEASE_HEADERS_JSON") or "{}")
except Exception:
    _apf_headers = {}

if isinstance(_apf_headers, dict) and _apf_headers:
    try:
        import requests as _apf_requests
        _apf_orig_request = _apf_requests.sessions.Session.request

        def _apf_request(self, method, url, **kwargs):
            headers = dict(kwargs.get("headers") or {})
            low = set(str(k).lower() for k in headers.keys())
            for key, value in _apf_headers.items():
                if str(key).lower() not in low:
                    headers[key] = value
            kwargs["headers"] = headers
            return _apf_orig_request(self, method, url, **kwargs)

        _apf_requests.sessions.Session.request = _apf_request
    except Exception:
        pass
`

/** 生成送入 bash 的脚本包装：先切到目标目录，再执行 Worker 脚本体。 */
export function buildExecScript(script) {
  return [
    '# generated by armament_exec',
    'cd "${ARMAMENT_EXEC_CWD:-$ARMAMENT_TARGET_DIR}" || { echo "armament_exec: cannot enter work directory: ${ARMAMENT_EXEC_CWD:-$ARMAMENT_TARGET_DIR}" >&2; exit 97; }',
    String(script ?? '').replace(/\r\n/g, '\n'),
    '',
  ].join('\n')
}

export function redactSecrets(text, headers = {}) {
  let out = String(text ?? '')
  for (const [key, value] of Object.entries(headers || {})) {
    if (!/fencing|token|secret|password|authorization/i.test(key)) continue
    const secret = String(value ?? '')
    if (secret.length < 4) continue
    out = out.split(secret).join('***')
  }
  return out
}

export function runtimeManifestSummary({
  bash,
  python,
  mitmdump,
  pythonVersion = '',
} = {}) {
  return {
    ok: Boolean(bash?.path && python && mitmdump),
    bash: bash?.path || '',
    bash_kind: bash?.kind || '',
    bash_source: bash?.source || '',
    python: python || '',
    python_version: pythonVersion || '',
    mitmdump: mitmdump || '',
    missing: [
      !bash?.path ? 'bash' : '',
      !python ? 'python' : '',
      !mitmdump ? 'mitmdump' : '',
    ].filter(Boolean),
  }
}