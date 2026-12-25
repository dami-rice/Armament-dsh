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
# 自动为 Python 出网库（urllib / requests / httpx）强制走 mproxy 并注入当前租约头；
# 任何调用方伪造/残留/大小写重复的 x-apf-* 头先被剥离再由权威租约重写；绝不绕过代理。
import json as _apf_json
import os as _apf_os
import socket as _apf_socket
import urllib.request as _apf_urllib_request

def _lease_map():
    out = {}
    try:
        data = _apf_json.loads(_apf_os.environ.get("APF_LEASE_HEADERS_JSON") or "{}")
    except Exception:
        data = {}
    if isinstance(data, dict):
        low = {}
        for k, v in data.items():
            if v is not None and str(v).strip():
                low[str(k).lower()] = str(v).strip()
        for canon in ("X-APF-Intent", "X-APF-Attempt", "X-APF-Fencing"):
            if low.get(canon.lower()):
                out[canon] = low[canon.lower()]
    pairs = (
        ("X-APF-Intent", ("APF_INTENT", "APF_INTENT_ID")),
        ("X-APF-Attempt", ("APF_ATTEMPT", "APF_ATTEMPT_ID")),
        ("X-APF-Fencing", ("APF_FENCING", "APF_FENCING_TOKEN")),
    )
    for canon, names in pairs:
        if canon not in out:
            for n in names:
                v = (_apf_os.environ.get(n) or "").strip()
                if v:
                    out[canon] = v
                    break
    return out

import sys as _apf_sys

def _load_http_lease():
    d = (_apf_os.environ.get("APF_HTTP_LEASE_DIR") or "").strip()
    if d and _apf_os.path.isdir(d) and d not in _apf_sys.path:
        _apf_sys.path.insert(0, d)
    import http_lease as _hl
    return _hl

def _merge_mapping(headers):
    # 优先委托 skills/_shared/http_lease.py 的 lease_headers，消除租约解析多份实现漂移。
    src = {}
    if headers is not None:
        try:
            for k, v in list(headers.items()):
                if v is not None:
                    src[str(k)] = v
        except Exception:
            src = {}
    try:
        return _load_http_lease().lease_headers(src, env=_apf_os.environ)
    except Exception:
        out = {}
        for k, v in src.items():
            lk = k.lower()
            if lk.startswith("x-apf-") or lk == "proxy-authorization":
                continue
            out[k] = v
        out.update(_lease_map())
        return out

class _APFNoBypassProxyHandler(_apf_urllib_request.ProxyHandler):
    def proxy_bypass(self, host):
        return False

    def proxy_open(self, req, proxy, type):
        import base64 as _b64
        from urllib.parse import unquote as _unquote
        orig_type = req.type
        proxy_type, user, password, hostport = _apf_urllib_request._parse_proxy(proxy)
        if proxy_type is None:
            proxy_type = orig_type
        if user and password:
            creds = _b64.b64encode((_unquote(user) + ":" + _unquote(password)).encode("ascii")).decode("ascii")
            req.add_header("Proxy-authorization", "Basic " + creds)
        req.set_proxy(_unquote(hostport), proxy_type)
        if orig_type == proxy_type or orig_type == "https":
            return None
        return self.parent.open(req, timeout=req.timeout)

def _no_bypass_proxy_handler():
    proxy = (_apf_os.environ.get("HTTP_PROXY") or _apf_os.environ.get("http_proxy")
             or _apf_os.environ.get("HTTPS_PROXY") or _apf_os.environ.get("https_proxy") or "").strip()
    if proxy:
        return _APFNoBypassProxyHandler({"http": proxy, "https": proxy})
    return None

_apf_orig_build_opener = _apf_urllib_request.build_opener

def _apf_build_opener(*handlers):
    hs = list(handlers)
    has_proxy = False
    for h in hs:
        if isinstance(h, _apf_urllib_request.ProxyHandler):
            has_proxy = True
        elif isinstance(h, type) and issubclass(h, _apf_urllib_request.ProxyHandler):
            has_proxy = True
    if not has_proxy:
        nb = _no_bypass_proxy_handler()
        if nb is not None:
            hs.insert(0, nb)
    return _apf_orig_build_opener(*hs)

_apf_urllib_request.build_opener = _apf_build_opener

_apf_orig_request_init = _apf_urllib_request.Request.__init__

def _apf_request_init(self, url, data=None, headers=None, origin_req_host=None, unverifiable=False, method=None):
    _apf_orig_request_init(self, url, data=data, headers=headers or {},
                           origin_req_host=origin_req_host, unverifiable=unverifiable, method=method)
    caller = {}
    for k, v in list(self.headers.items()) + list(getattr(self, "unredirected_hdrs", {}).items()):
        caller[str(k)] = v
    merged = _merge_mapping(caller)
    self.headers = {}
    self.unredirected_hdrs = {}
    for k, v in merged.items():
        self.add_header(k, v)

_apf_urllib_request.Request.__init__ = _apf_request_init

_apf_orig_urllib_open = _apf_urllib_request.OpenerDirector.open

def _apf_urllib_open(self, fullurl, data=None, timeout=_apf_socket._GLOBAL_DEFAULT_TIMEOUT, *args, **kwargs):
    if isinstance(fullurl, _apf_urllib_request.Request):
        merged = _merge_mapping(fullurl.header_items())
        fullurl.headers = {}
        fullurl.unredirected_hdrs = {}
        fullurl.headers.update(merged)
        return _apf_orig_urllib_open(self, fullurl, data, timeout, *args, **kwargs)
    if isinstance(fullurl, str):
        req = _apf_urllib_request.Request(fullurl, data=data, headers=_merge_mapping(None))
        return _apf_orig_urllib_open(self, req, None, timeout, *args, **kwargs)
    return _apf_orig_urllib_open(self, fullurl, data, timeout, *args, **kwargs)

_apf_urllib_request.OpenerDirector.open = _apf_urllib_open

try:
    import requests as _apf_requests
    _apf_orig_session_request = _apf_requests.sessions.Session.request

    def _apf_requests_session_request(self, method, url, **kwargs):
        kwargs["headers"] = _merge_mapping(kwargs.get("headers"))
        return _apf_orig_session_request(self, method, url, **kwargs)

    _apf_requests.sessions.Session.request = _apf_requests_session_request
except Exception:
    pass

try:
    import httpx as _apf_httpx
    _apf_orig_send_single_request = _apf_httpx.Client._send_single_request

    def _apf_httpx_send_single_request(self, request):
        request.headers = _apf_httpx.Headers(_merge_mapping(dict(request.headers)))
        return _apf_orig_send_single_request(self, request)

    _apf_httpx.Client._send_single_request = _apf_httpx_send_single_request
except Exception:
    pass
`

/** 生成送入 bash 的脚本包装：mktemp 预检 + EXIT trap 回收后台任务 + 切入目标目录后执行脚本体。 */
export function buildExecScript(script) {
  return [
    '# generated by armament_exec',
    'set +e',
    'trap \'__apf_rc=$?; _apf_jobs=$(jobs -pr 2>/dev/null || true); if [ -n "$_apf_jobs" ]; then kill $_apf_jobs 2>/dev/null || true; fi; exit $__apf_rc\' EXIT',
    'cd "${ARMAMENT_EXEC_CWD:-$ARMAMENT_TARGET_DIR}" || { echo "armament_exec: cannot enter work directory: ${ARMAMENT_EXEC_CWD:-$ARMAMENT_TARGET_DIR}" >&2; exit 97; }',
    '_apf_mkt_probe=$(mktemp "${TMPDIR:-/tmp}/apf-pf-chk.XXXXXX" 2>/dev/null) || { echo "armament_exec: mktemp preflight failed in ${TMPDIR:-/tmp}" >&2; exit 98; }',
    'rm -f "$_apf_mkt_probe" 2>/dev/null || true',
    'unset _apf_mkt_probe',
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
  out = out.replace(/(X-APF-Fencing\s*:\s*)[^\s"']+/gi, '$1***')
  out = out.replace(/("fencing_token"\s*:\s*")[^"]*(")/gi, '$1***$2')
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