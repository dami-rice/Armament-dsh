/**
 * Portable 运行时路径解析与便携执行辅助（纯函数，无 DSH 依赖）。
 *
 * 目标：目标机器无需 WSL / Kali / 全局 Python，Worker 通过统一 POSIX bash
 * 执行器直接发包（默认走全局代理池选定出口，也可显式直连）。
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
    const key = String(p).toLowerCase()
    if (!p || seen.has(key)) return
    seen.add(key)
    out.push(p)
  }
  for (const rawDir of String(env.PATH || '').split(delimiter)) {
    const dir = String(rawDir || '').trim().replace(/^"|"$/g, '')
    if (!dir) continue
    const lower = dir.toLowerCase()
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

/** 定位便携 POSIX bash：显式环境变量 > runtime 根目录 > 本机 Git for Windows。 */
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

function curlEscape(value) {
  return String(value ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/[\r\n]/g, ' ')
}

/** 生成一次性的 curlrc：仅代理配置，不写 CA/租约头。无代理时显式直连。 */
export function buildCurlrc({ proxyUrl = '', platform = process.platform } = {}) {
  const lines = [
    '# Armament armament_exec ephemeral curlrc (deleted after this command)',
  ]
  if (proxyUrl) {
    lines.push(`proxy = "${curlEscape(proxyUrl)}"`)
    lines.push('noproxy = ""')
  } else {
    lines.push('noproxy = "*"')
  }
  if (platform === 'win32') lines.push('ssl-no-revoke')
  return `${lines.join('\n')}\n`
}

/** 生成送入 bash 的脚本包装：mktemp 预检 + EXIT trap 回收后台任务 + 切入目标目录后执行脚本体。 */
export function buildExecScript(script) {
  return [
    '# generated by armament_exec',
    'set +e',
    'trap \'__apf_rc=$?; _apf_jobs=$(jobs -pr 2>/dev/null || true); if [ -n "$_apf_jobs" ]; then kill $_apf_jobs 2>/dev/null || true; fi; exit $__apf_rc\' EXIT',
    'cd "${ARMAMENT_EXEC_CWD:-$ARMAMENT_TARGET_DIR}" || { echo "armament_exec: cannot enter work directory: ${ARMAMENT_EXEC_CWD:-$ARMAMENT_TARGET_DIR}" >&2; exit 97; }',
    '_apf_mkt_probe=$(mktemp "${TMPDIR:-/tmp}/armament-pf-chk.XXXXXX" 2>/dev/null) || { echo "armament_exec: mktemp preflight failed in ${TMPDIR:-/tmp}" >&2; exit 98; }',
    'rm -f "$_apf_mkt_probe" 2>/dev/null || true',
    'unset _apf_mkt_probe',
    String(script ?? '').replace(/\r\n/g, '\n'),
    '',
  ].join('\n')
}

export function redactSecrets(text) {
  let out = String(text ?? '')
  out = out.replace(/(https?:\/\/)[^/@\s]+@/gi, '$1***@')
  return out
}

export function runtimeManifestSummary({
  bash,
  python,
  pythonVersion = '',
} = {}) {
  return {
    ok: Boolean(bash?.path && python),
    bash: bash?.path || '',
    bash_kind: bash?.kind || '',
    bash_source: bash?.source || '',
    python: python || '',
    python_version: pythonVersion || '',
    missing: [
      !bash?.path ? 'bash' : '',
      !python ? 'python' : '',
    ].filter(Boolean),
  }
}