/**
 * Outbound HTTP policy for DSH Armament Workers.
 *
 * DSH 子代理是进程内 spawn，宿主只把进程级环境传给 shell，且 `web_fetch` 使用
 * 启动期全局 dispatcher（loopback 还固定直连），插件无法按 session/intent 注入
 * 单次调用的代理环境。因此这里在 `tools/pre-execute` 做静态出站闸门：
 *   1) 目标范围内 URL 的 `web_fetch` 直接拒绝（无法走 mproxy）；
 *   2) shell / cua_run_code 中出现内联 HTTP 客户端 + 目标 URL 时，必须显式
 *      加载 proxy-env / `capture.py run` / 指向当前 mproxy 端口，否则拒绝；
 *   3) 出现 `--noproxy`、`-NoProxy`、清空代理变量等绕过行为一律拒绝。
 *
 * 纯函数模块（不依赖 DSH），便于 Node 单元测试；真正的 tools/pre-execute 监听
 * 在 tools.js 中注册，只作用于 armament-worker preset。
 */

import { urlInScope as scopeV4UrlInScope } from './scope_v4.js'

const SHELL_TOOLS = new Set(['pwsh', 'bash', 'shell', 'terminal'])
const CUA_TOOLS = new Set(['cua_run_code'])

const URL_RE = /https?:\/\/[^\s"'`<>)\]]+/gi
const DIRECT_HTTP_CLIENT_RE = new RegExp(
  [
    '(?:^|[\\s;|&(])(?:curl(?:\\.exe)?|wget(?:\\.exe)?)(?=\\s|$)',
    '\\bInvoke-WebRequest\\b', '\\bInvoke-RestMethod\\b', '\\biwr\\b', '\\birm\\b',
    '\\bStart-BitsTransfer\\b', '\\bSystem\\.Net\\.WebClient\\b', '\\bHttpClient\\b',
    '\\brequests\\.(?:get|post|put|patch|delete|head|options|request|Session)\\s*\\(',
    '\\bhttpx\\.(?:get|post|put|patch|delete|head|options|request|Client|AsyncClient)',
    '\\burllib\\.request\\.urlopen\\b', '\\burlopen\\s*\\(', '\\baiohttp\\.',
    '\\bhttp\\.client\\.', '\\baxios(?:\\.(?:get|post|put|patch|delete|request))?\\s*\\(',
    '\\bfetch\\s*\\(', '\\bhttps?\\.request\\s*\\(', '\\bgot\\s*\\(', '\\bsuperagent\\b',
    '\\bWebRequest\\b',
  ].join('|'),
  'i',
)
const SCRIPT_RUN_RE = /(?:^|[\s;|&])(?:python\d?|py|node|pwsh|powershell|bash|sh)\b[^\n]*\.(?:py|js|mjs|cjs|ps1|sh)\b/i
const BYPASS_RE = new RegExp(
  [
    '--noproxy(?:\\s+|=)["\']?(?:\\*|[^\\s"\']+)',
    '(?:^|\\s)-NoProxy\\b',
    '(?:Remove-Item|ri|del)\\s+(?:Env:)?(?:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY)\\b',
    '\\b(?:unset|env\\s+-u)\\s+(?:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|http_proxy|https_proxy|all_proxy|NO_PROXY|no_proxy)\\b',
    '\\$env:NO_PROXY\\s*=\\s*["\']\\*["\']',
    '(?:^|[\\s;])(?:NO_PROXY|no_proxy)\\s*=',
    // 把代理变量/代理参数显式置空（armament_exec 已自动注入，无需也不允许覆盖）
    '(?:^|[\\s;])(?:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|http_proxy|https_proxy|all_proxy)=(?:\\s|["\']{2}|[;&|]|$)',
    '(?:^|\\s)(?:--proxy|-x)(?:\\s+|=)(?:["\']{2}|(?=[\\s;]|$))',
  ].join('|'),
  'i',
)
const PROXY_ACTIVATION_RE = /proxy-env\.ps1|proxy-env\.cmd|proxy\.env\b|capture\.py\b[^\n]*\brun\b/i
const PROXY_ENV_RE = /\$env:(?:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY)|(?:Set-Item|SetEnvironmentVariable)\s+(?:Env:)?(?:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY)|(?:^|[\s;])(?:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|http_proxy|https_proxy|all_proxy)\s*=/i
const PROXY_FLAG_RE = /(?:^|\s)(?:-Proxy|--proxy|-x)\s+\S+/i
const PROXY_WORD_RE = /\bprox(?:y|ies)\b/i

function normHost(host) {
  return String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '')
}

function isLoopbackHost(host) {
  const h = normHost(host)
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '0.0.0.0' || /^127\./.test(h)
}

function parseScopeEntry(raw) {
  let s = String(raw || '').trim().toLowerCase()
  if (!s) return null
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split('/')[0]
  let wildcard = false
  if (s.startsWith('*.')) {
    wildcard = true
    s = s.slice(2)
  }
  let host = s
  let port = 0
  if (s.startsWith('[')) {
    const end = s.indexOf(']')
    if (end > 0) {
      host = s.slice(1, end)
      const rest = s.slice(end + 1)
      if (rest.startsWith(':')) port = Number(rest.slice(1)) || 0
    }
  } else if (s.includes(':') && s.split(':').length === 2) {
    const [h, p] = s.split(':')
    host = h
    port = Number(p) || 0
  }
  host = normHost(host)
  if (!host) return null
  return { host, port, wildcard }
}

function parseScopeHosts(scopeHosts) {
  const rawList = Array.isArray(scopeHosts) ? scopeHosts : String(scopeHosts || '').split(/[\s,，]+/)
  const out = []
  for (const raw of rawList) {
    let value = raw
    if (value && typeof value === 'object') {
      value = value.host ?? value.endpoint ?? value.url ?? ''
    }
    const parsed = parseScopeEntry(value)
    if (parsed) out.push(parsed)
  }
  return out
}

export function extractUrls(text) {
  const out = []
  const src = String(text || '')
  URL_RE.lastIndex = 0
  let m
  while ((m = URL_RE.exec(src)) !== null) {
    let url = m[0].replace(/[.,;:!?]+$/, '')
    while (url.endsWith(')') && !url.includes('(')) url = url.slice(0, -1)
    if (url && !out.includes(url)) out.push(url)
  }
  return out
}

function _unquote(value) {
  const s = String(value ?? '').trim()
  if (s.length >= 2 && ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")))) {
    return s.slice(1, -1)
  }
  return s
}

function _normProxyUrl(value) {
  const raw = String(value || '').trim()
  if (!raw) return ''
  try {
    const u = new URL(raw)
    const port = u.port || (u.protocol === 'https:' ? '443' : '80')
    return `${u.protocol.toLowerCase()}//${u.hostname.toLowerCase()}:${port}`
  } catch {
    return raw.replace(/\/+$/, '').toLowerCase()
  }
}

/**
 * Whether text contains an explicit proxy-bypass pattern.
 * @param {string} text
 * @param {{allowedProxyUrl?: string}} [options] allowedProxyUrl：当前项目 mproxy 地址；
 *   显式 `-x`/`--proxy` 等于该地址时允许，指向其它地址（或未传 allowedProxyUrl 时的任意显式代理）判为绕过。
 */
export function hasProxyBypass(text, options = {}) {
  const rawSrc = String(text || '')
  if (!rawSrc.trim()) return false
  const allowedProxyUrl = String(options?.allowedProxyUrl || '').trim()
  const allowedNorm = _normProxyUrl(allowedProxyUrl)

  // 去掉 echo 输出的说明性字符串，避免 `echo "说明: NO_PROXY= ..."` 被误判为环境变量赋值。
  const src = rawSrc.replace(/\becho\s+(?:"[^"]*"|'[^']*'|[^\n;]*)/gi, ' ')

  // 1) NO_PROXY：空值 NO_PROXY="" / NO_PROXY='' 不是豁免（相当于清空）；非空值（含 * / localhost）判绕过。
  const noProxyRe = /(?:^|[\s;])NO_PROXY\s*=\s*("[^"]*"|'[^']*'|[^\s;&|]*)/gi
  for (const m of src.matchAll(noProxyRe)) {
    if (_unquote(m[1]).trim() !== '') return true
  }
  if (/\$env:NO_PROXY\s*=\s*["']?\*["']?/i.test(src)) return true

  // 2) 显式清空 HTTP_PROXY 等代理变量 / unset / Remove-Item env:...
  const clearEnvRe = new RegExp(
    [
      '(?:^|[\\s;])(?:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|http_proxy|https_proxy|all_proxy)\\s*=\\s*(?:""|\'\'|(?=\\s|$|[;&|]))',
      '(?:Remove-Item|ri|del)\\s+(?:Env:)?(?:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY)\\b',
      '\\b(?:unset|env\\s+-u)\\s+(?:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|http_proxy|https_proxy|all_proxy|NO_PROXY|no_proxy)\\b',
    ].join('|'),
    'i',
  )
  if (clearEnvRe.test(src)) return true

  // 3) --noproxy / -NoProxy
  if (/--noproxy(?:\s+|=)["']?(?:\*|[^\s"']+)/i.test(src) || /(?:^|\s)-NoProxy\b/i.test(src)) {
    return true
  }

  // 4) Python requests 的 proxies={...} 字典（proxies={} 或 proxies={'http': None} 均为绕过）
  if (/\bproxies\s*=\s*\{/i.test(src)) return true

  // 5) curl -x / --proxy：空值一律绕过；非空值仅在等于 allowedProxyUrl 时允许。
  //    必须区分大小写：小写 -x 是代理参数，大写 -X 是 curl 指定 HTTP 方法参数（如 -X POST），绝不可用 /i 误伤 -X。
  const flagRe = /(?:^|\s)(--proxy|-x)(?:\s*=\s*|\s+)("[^"]*"|'[^']*'|[^\s;&|]*)/g
  for (const m of src.matchAll(flagRe)) {
    const val = _unquote(m[2]).trim()
    if (!val) return true
    if (!allowedNorm || _normProxyUrl(val) !== allowedNorm) return true
  }
  // 紧凑写法 -xhttp://...
  for (const m of src.matchAll(/(?:^|\s)-x([^\s;|&=]+)/g)) {
    const val = String(m[1] || '').trim()
    if (!val || !allowedNorm || _normProxyUrl(val) !== allowedNorm) return true
  }
  return false
}

/** Whether a URL host[:port] falls inside the target scope list or scope/v4 object. */
export function urlInScope(url, scopeHosts, method = 'GET') {
  if (scopeHosts && typeof scopeHosts === 'object' && !Array.isArray(scopeHosts)) {
    return scopeV4UrlInScope(url, scopeHosts, method)
  }
  const entries = parseScopeHosts(scopeHosts)
  if (!entries.length) return false
  let u
  try {
    u = new URL(String(url || ''))
  } catch {
    return false
  }
  const host = normHost(u.hostname)
  const port = Number(u.port) || (u.protocol === 'https:' ? 443 : 80)
  for (const entry of entries) {
    if (entry.port && entry.port !== port) continue
    if (entry.wildcard) {
      if (host.endsWith(`.${entry.host}`)) return true
      continue
    }
    if (host === entry.host) return true
  }
  return false
}

/** Detect whether a command explicitly activates or points at the active mproxy. */
export function detectProxyMarker(command, activeProxyPort = 0) {
  const text = String(command || '')
  if (PROXY_ACTIVATION_RE.test(text)) return { trusted: true, kind: 'activation' }
  const port = Number(activeProxyPort) || 0
  if (port > 0 && text.includes(`:${port}`) && (
    PROXY_ENV_RE.test(text) || PROXY_FLAG_RE.test(text) || PROXY_WORD_RE.test(text)
  )) {
    return { trusted: true, kind: 'active_proxy_port' }
  }
  return { trusted: false, kind: '' }
}

function deny(code, reason, fix, extra = {}) {
  return { allowed: false, code, reason, fix, ...extra }
}

/**
 * Evaluate a plain command/code string for direct HTTP to in-scope hosts.
 * @param {string} text
 * @param {{scopeHosts?: string[], activeProxyPort?: number}} options
 */
export function analyzeCommandText(text, { scopeHosts = [], activeProxyPort = 0 } = {}) {
  const src = String(text || '')
  if (!src.trim()) return { allowed: true, reason: 'empty', urls: [] }
  const urls = extractUrls(src)
  const hasClient = DIRECT_HTTP_CLIENT_RE.test(src)
  const scriptRun = SCRIPT_RUN_RE.test(src)
  const potential = hasClient || (scriptRun && urls.length > 0)
  if (!potential) return { allowed: true, reason: 'no_inline_http', urls }
  const scopeKnown = parseScopeHosts(scopeHosts).length > 0
  const inScopeUrls = urls.filter(u => urlInScope(u, scopeHosts))
  const targetUrls = scopeKnown ? inScopeUrls : urls
  if (!targetUrls.length) return { allowed: true, reason: 'no_in_scope_url', urls }

  if (BYPASS_RE.test(src)) {
    return deny(
      'PROXY_BYPASS_DENIED',
      '检测到绕过代理的参数（--noproxy / -NoProxy / 清空代理变量），违反“目标 HTTP 必须走 mproxy”规则。',
      '删除绕过参数，先执行 `. <目标目录>\\inventory\\proxy-logs\\proxy-env.ps1` 或使用 `python capture.py --target <T> run -- <命令>`，并带 X-APF-Intent/X-APF-Attempt/X-APF-Fencing 请求头。',
      { urls: targetUrls, scope_known: scopeKnown },
    )
  }
  const proxy = detectProxyMarker(src, activeProxyPort)
  if (!proxy.trusted) {
    return deny(
      'DIRECT_HTTP_NOT_PROXIED',
      `检测到直连目标 HTTP（未显式加载 mproxy）：${targetUrls[0]}`,
      '在同一条 pwsh 命令内先加载 `. <目标目录>\\inventory\\proxy-logs\\proxy-env.ps1`（POSIX: source inventory/proxy-logs/proxy.env），或使用 `python capture.py --target <T> run -- <命令>`；并带 X-APF-Intent/X-APF-Attempt/X-APF-Fencing 请求头。',
      { urls: targetUrls, scope_known: scopeKnown },
    )
  }
  return { allowed: true, reason: 'proxied', proxy_kind: proxy.kind, urls: targetUrls }
}

/**
 * Evaluate one DSH tool call before dispatch.
 * @param {{toolName?: string, tool?: string, args?: object, scopeHosts?: string[], activeProxyPort?: number}} input
 */
export function evaluateOutboundToolCall({ toolName, tool, args, scopeHosts = [], activeProxyPort = 0 } = {}) {
  const name = String(toolName ?? tool ?? '').trim()
  const a = args && typeof args === 'object' ? args : {}
  if (!name || name.startsWith('armament_')) return { allowed: true, reason: 'not_http_tool' }

  if (name === 'web_fetch') {
    const url = String(a.url || '').trim()
    if (!url) return { allowed: true, reason: 'empty_url' }
    if (urlInScope(url, scopeHosts)) {
      return deny(
        'WEB_FETCH_NOT_PROXIED',
        `DSH 原生 web_fetch 使用宿主启动期全局代理策略，无法绑定当前 intent 与 mproxy，且 loopback 始终直连；目标范围 URL 禁止用 web_fetch 访问：${url}`,
        '改用 pwsh 或 cua_run_code：先加载 proxy-env.ps1 或 `python capture.py --target <T> run -- <命令>`，并带 X-APF-Intent/X-APF-Attempt/X-APF-Fencing 请求头。',
        { urls: [url], scope_known: parseScopeHosts(scopeHosts).length > 0 },
      )
    }
    return { allowed: true, reason: 'out_of_scope_web_fetch' }
  }

  if (SHELL_TOOLS.has(name)) {
    const command = String(a.command ?? a.cmd ?? a.script ?? a.code ?? '')
    return analyzeCommandText(command, { scopeHosts, activeProxyPort })
  }

  if (CUA_TOOLS.has(name)) {
    const code = String(a.code ?? a.program ?? a.script ?? a.input ?? '')
    if (!code) return { allowed: true, reason: 'empty_code' }
    const analysis = analyzeCommandText(code, { scopeHosts, activeProxyPort })
    if (!analysis.allowed) {
      return {
        ...analysis,
        fix: 'cua_run_code 中若用 requests/urllib/http.client 等直接访问目标，请改用页面导航（浏览器走系统 PAC）或把 HTTP 代码放进 `capture.py run`；不要直接内联 HTTP 客户端访问目标。',
      }
    }
    // 浏览器页面动作（page.goto/click 等）走系统 PAC，交由 mproxy 捕获。
    return { allowed: true, reason: 'cua_allowed', urls: analysis.urls || [] }
  }

  return { allowed: true, reason: 'unmonitored_tool' }
}