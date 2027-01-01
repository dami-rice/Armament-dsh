/**
 * scope_v4.js —— scope/v4 的 JavaScript 实现，与 Python scope_schema.py 逐函数同构。
 * 共享向量：schemas/scope_v4_vectors.json（url_vectors / subset_vectors / normalize_invalid / migrate_vectors）。
 */
import net from 'node:net'

export const SCHEMA_VERSION = 'scope/v4'
export const DEFAULT_METHODS = ['GET', 'HEAD', 'OPTIONS']
export const ALLOWED_METHODS_VOCAB = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE']
const VOCAB_SET = new Set(ALLOWED_METHODS_VOCAB)
const FORBIDDEN_METHODS = new Set(['TRACE', 'TRACK', 'CONNECT'])
const PCT_BAD_RE = /%(?![0-9A-Fa-f]{2})/
const STRICT_DECODER = new TextDecoder('utf-8', { fatal: true })

export class ScopeSchemaError extends Error {}

function fail(msg) {
  throw new ScopeSchemaError(msg)
}

function hasBadUrlChars(s) {
  for (const ch of s) {
    const o = ch.codePointAt(0)
    if (o < 32 || o === 127 || ch === '\\') return true
  }
  return false
}

function cleanHost(rawHost) {
  if (typeof rawHost !== 'string') fail('endpoint.host 必须是字符串')
  let h = rawHost.trim().toLowerCase()
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1)
  if (h.endsWith('.')) h = h.slice(0, -1)
  if (!h || h.includes('*')) fail('endpoint.host 为空或含 *')
  if (h.startsWith('.') || h.includes('..')) fail('endpoint.host 含空标签')
  for (const ch of h) {
    const o = ch.codePointAt(0)
    if (o < 33 || o === 127 || '/\\@?#'.includes(ch)) fail('endpoint.host 含非法字符')
  }
  return h
}

export function normalizePathPrefix(raw) {
  if (typeof raw !== 'string' || !raw) fail('路径前缀必须是非空字符串')
  if (!raw.startsWith('/')) fail(`路径前缀必须以 / 开头：${raw}`)
  if (hasBadUrlChars(raw)) fail('路径前缀含反斜杠或控制字符')
  if (PCT_BAD_RE.test(raw)) fail('路径前缀含非法百分号编码')

  // 收集字节：%XX 转单字节，其余字符按 UTF-8 编码 -> 整体严格 UTF-8 解码（与 Python unquote_to_bytes().decode('utf-8') 完全一致）
  const bytes = []
  for (let i = 0; i < raw.length; ) {
    if (raw[i] === '%') {
      const hex = raw.slice(i + 1, i + 3)
      bytes.push(parseInt(hex, 16))
      i += 3
    } else {
      const cp = raw.codePointAt(i)
      const chStr = String.fromCodePoint(cp)
      for (const b of Buffer.from(chStr, 'utf8')) bytes.push(b)
      i += chStr.length
    }
  }
  let decoded
  try {
    decoded = STRICT_DECODER.decode(Uint8Array.from(bytes))
  } catch {
    fail('路径前缀百分号解码后非合法 UTF-8')
  }
  if (hasBadUrlChars(decoded) || decoded.includes('%')) {
    fail('路径前缀解码后含反斜杠/控制字符/二次编码 %')
  }
  const segsOut = []
  for (const seg of decoded.split('/')) {
    if (seg === '') continue
    if (seg === '.' || seg === '..') fail('路径前缀解码后含 . 或 .. 段')
    segsOut.push(seg)
  }
  return segsOut.length ? '/' + segsOut.join('/') : '/'
}

function urlParts(url) {
  if (typeof url !== 'string' || !url) return null
  if (hasBadUrlChars(url)) return null
  const m = /^(https?):\/\/([^/?#]*)([^?#]*)(?:[?#][\s\S]*)?$/i.exec(url)
  if (!m) return null
  const scheme = m[1].toLowerCase()
  if (scheme !== 'http' && scheme !== 'https') return null
  let u
  try {
    u = new URL(url)
  } catch {
    return null
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null
  let host = String(u.hostname || '').toLowerCase()
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1)
  if (host.endsWith('.')) host = host.slice(0, -1)
  if (!host || host.includes('*') || host.startsWith('.') || host.includes('..')) return null
  const port = u.port ? Number(u.port) : (scheme === 'https' ? 443 : 80)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null
  let cpath
  try {
    cpath = normalizePathPrefix(m[3] || '/')
  } catch {
    return null
  }
  return { scheme, host, port, cpath }
}

function normMethods(raw, def = DEFAULT_METHODS) {
  if (raw === undefined || raw === null || (Array.isArray(raw) && raw.length === 0)) return [...def]
  if (!Array.isArray(raw)) fail('allowed_methods 必须是数组')
  const out = []
  for (const item of raw) {
    if (typeof item !== 'string') fail('allowed_methods 元素必须是字符串')
    const m = item.trim().toUpperCase()
    if (!VOCAB_SET.has(m) || FORBIDDEN_METHODS.has(m)) fail(`不允许或未知的 HTTP 方法：${item}`)
    if (!out.includes(m)) out.push(m)
  }
  return out.length ? out : [...def]
}

function normPathList(raw, isInclude) {
  if (raw === undefined || raw === null || (Array.isArray(raw) && raw.length === 0)) {
    return isInclude ? ['/'] : []
  }
  if (!Array.isArray(raw)) fail('include_paths/exclude_paths 必须是数组')
  const out = []
  for (const item of raw) {
    const p = normalizePathPrefix(item)
    if (!out.includes(p)) out.push(p)
  }
  out.sort()
  if (isInclude && !out.length) return ['/']
  return out
}

function normEndpoint(ep, globalMethods, scopeScheme = null) {
  if (!ep || typeof ep !== 'object' || Array.isArray(ep)) fail('endpoint 必须是对象')
  let scheme = String(ep.scheme || scopeScheme || 'http').trim().toLowerCase()
  if (scheme !== 'http' && scheme !== 'https') fail(`非法 endpoint.scheme：${scheme}`)
  const host = cleanHost(ep.host)
  const defaultPort = scheme === 'https' ? 443 : 80
  const port = ep.port !== undefined && ep.port !== null ? ep.port : defaultPort
  if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535) {
    fail(`非法 endpoint.port：${String(port)}`)
  }
  const subdomains = ep.subdomains === undefined ? false : ep.subdomains
  if (typeof subdomains !== 'boolean') fail('endpoint.subdomains 必须是布尔值')
  if (subdomains && net.isIP(host) !== 0) fail(`IP 字面地址不能开启 subdomains：${host}`)
  const allPorts = ep.all_ports === undefined ? false : ep.all_ports
  if (typeof allPorts !== 'boolean') fail('endpoint.all_ports 必须是布尔值')
  const inc = normPathList(ep.include_paths, true)
  const exc = normPathList(ep.exclude_paths, false)
  const emethods = (ep.allowed_methods === undefined || ep.allowed_methods === null || (Array.isArray(ep.allowed_methods) && ep.allowed_methods.length === 0))
    ? [...globalMethods]
    : normMethods(ep.allowed_methods, globalMethods)
  const gmSet = new Set(globalMethods)
  for (const m of emethods) {
    if (!gmSet.has(m)) fail('endpoint.allowed_methods 超出全局 allowed_methods')
  }
  const out = { scheme, host, port, subdomains, include_paths: inc, exclude_paths: exc, allowed_methods: emethods }
  // 与 Python 侧一致：all_ports=false 不写键，避免改变旧签名 canonical JSON。
  if (allPorts) out.all_ports = true
  return out
}

export function normalizeScope(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) fail('scope 必须是 JSON 对象')
  if (raw.schema_version !== SCHEMA_VERSION) fail(`normalizeScope 只接受 schema_version='scope/v4'`)
  let ver = raw.version === undefined || raw.version === null ? 1 : raw.version
  if (typeof ver !== 'number' || !Number.isInteger(ver) || ver < 1) fail('version 必须是 >=1 的整数')
  const gm = normMethods(raw.allowed_methods, DEFAULT_METHODS)
  const epsRaw = raw.endpoints === undefined || raw.endpoints === null ? [] : raw.endpoints
  if (!Array.isArray(epsRaw)) fail('endpoints 必须是数组')
  const eps = []
  const seen = new Set()
  for (const e of epsRaw) {
    const ne = normEndpoint(e, gm, raw.scheme)
    const k = stableJson(ne)
    if (!seen.has(k)) {
      seen.add(k)
      eps.push(ne)
    }
  }
  eps.sort((a, b) => {
    const ka = [a.scheme, a.host, a.port, Boolean(a.all_ports), stableJson(a.include_paths), stableJson(a.exclude_paths), stableJson(a.allowed_methods)]
    const kb = [b.scheme, b.host, b.port, Boolean(b.all_ports), stableJson(b.include_paths), stableJson(b.exclude_paths), stableJson(b.allowed_methods)]
    for (let i = 0; i < ka.length; i++) {
      if (ka[i] < kb[i]) return -1
      if (ka[i] > kb[i]) return 1
    }
    return 0
  })
  const out = {
    schema_version: SCHEMA_VERSION,
    version: ver,
    endpoints: eps,
    allowed_methods: gm,
    kill_switch: Boolean(raw.kill_switch || false),
  }
  if (raw.rate_limit && typeof raw.rate_limit === 'object' && Object.keys(raw.rate_limit).length) {
    out.rate_limit = JSON.parse(JSON.stringify(raw.rate_limit))
  }
  if (raw.intent_budget !== undefined && raw.intent_budget !== null) {
    const ib = Number(raw.intent_budget)
    if (!Number.isInteger(ib)) fail('intent_budget 必须是整数')
    out.intent_budget = ib
  }
  if (raw.constraints && (Array.isArray(raw.constraints) ? raw.constraints.length : Object.keys(raw.constraints).length)) {
    out.constraints = JSON.parse(JSON.stringify(raw.constraints))
  }
  return out
}

function stableJson(obj) {
  if (Array.isArray(obj)) return '[' + obj.map(stableJson).join(',') + ']'
  if (obj && typeof obj === 'object') {
    return '{' + Object.keys(obj).sort().map((k) => JSON.stringify(k) + ':' + stableJson(obj[k])).join(',') + '}'
  }
  return JSON.stringify(obj)
}

function under(p, q) {
  if (q === '/' || p === q) return true
  return p.startsWith(q + '/')
}

function inPathSet(path, inc, exc) {
  for (const x of exc || []) if (under(path, x)) return false
  for (const a of inc || []) if (under(path, a)) return true
  return false
}

export function pathSetSubset(aInc, aExc, bInc, bExc) {
  const ai = (aInc && aInc.length ? aInc : ['/'])
  const ae = aExc || []
  const bi = (bInc && bInc.length ? bInc : ['/'])
  const be = bExc || []
  const all = [...ai, ...ae, ...bi, ...be]
  const splitP = all.map((p) => String(p).split('/').filter((s) => s !== ''))
  const dMax = Math.max(1, ...splitP.map((s) => s.length))
  const trie = {}
  for (const segs of splitP) {
    let node = trie
    for (const s of segs) {
      if (!Object.prototype.hasOwnProperty.call(node, s)) node[s] = {}
      node = node[s]
    }
  }
  const queue = [[]]
  while (queue.length) {
    const u = queue.shift()
    const pathStr = u.length ? '/' + u.join('/') : '/'
    if (inPathSet(pathStr, ai, ae) && !inPathSet(pathStr, bi, be)) return false
    if (u.length >= dMax) continue
    let node = trie
    for (const s of u) node = (node && Object.prototype.hasOwnProperty.call(node, s)) ? node[s] : {}
    const branches = node && typeof node === 'object' ? Object.keys(node) : []
    branches.push('__apf_sentinel_seg__')
    for (const b of branches) queue.push([...u, b])
  }
  return true
}

function hostCoveredBy(childEp, parentEp) {
  const ch = childEp.host
  const ph = parentEp.host
  if (!parentEp.subdomains) return !childEp.subdomains && ch === ph
  return ch === ph || ch.endsWith('.' + ph)
}

function subsetViolationsNorm(c, p) {
  const out = []
  const pgm = new Set(p.allowed_methods)
  const extraMethods = c.allowed_methods.filter((m) => !pgm.has(m))
  if (extraMethods.length) {
    out.push({ code: 'INTENT_SCOPE_NOT_SUBSET', endpoint: '*', offending_methods: extraMethods, reason: '全局方法超集' })
  }
  for (const ce of c.endpoints) {
    let ok = false
    let why = ''
    for (const pe of p.endpoints) {
      if (pe.scheme !== ce.scheme) continue
      if (!pe.all_ports && (ce.all_ports || pe.port !== ce.port)) continue
      if (!hostCoveredBy(ce, pe)) continue
      if (!pathSetSubset(ce.include_paths, ce.exclude_paths, pe.include_paths, pe.exclude_paths)) {
        why = '路径范围超出'
        continue
      }
      const pems = new Set(pe.allowed_methods)
      if (!ce.allowed_methods.every((m) => pems.has(m))) {
        why = '端点方法超出'
        continue
      }
      ok = true
      break
    }
    if (!ok) {
      out.push({ code: 'INTENT_SCOPE_NOT_SUBSET', endpoint: { ...ce }, host: ce.host, reason: why || '无匹配父端点' })
    }
  }
  return out
}

export function isSubset(child, parent) {
  return subsetViolationsNorm(asCanonicalScope(child), asCanonicalScope(parent)).length === 0
}

export function subsetViolations(child, parent) {
  return subsetViolationsNorm(asCanonicalScope(child), asCanonicalScope(parent))
}

function endpointFromString(s, defaultScheme = 'http') {
  s = String(s || '').trim()
  if (!s) fail('空 endpoint 字符串')
  if (/^https?:\/\//i.test(s)) {
    const parts = urlParts(s)
    if (!parts) fail(`非法 URL endpoint：${s}`)
    return { scheme: parts.scheme, host: parts.host, port: parts.port, include_paths: [parts.cpath] }
  }
  let port = null
  let host = s
  if (s.startsWith('[')) {
    const idx = s.indexOf(']:')
    if (idx >= 0) {
      host = s.slice(1, idx)
      port = Number(s.slice(idx + 2))
    } else {
      host = s.slice(1, -1)
    }
  } else if (s.split(':').length === 2) {
    const [h, ps] = s.split(':')
    host = h
    port = Number(ps)
  }
  const e = { host }
  if (port !== null && Number.isFinite(port)) e.port = port
  return e
}

export function migrateScopeToV4(oldDoc) {
  if (!oldDoc || typeof oldDoc !== 'object') fail('legacy scope 必须是对象')
  if (oldDoc.schema_version === SCHEMA_VERSION) return normalizeScope(oldDoc)
  let gm = []
  if (Array.isArray(oldDoc.allowed_methods)) {
    for (const m of oldDoc.allowed_methods) {
      const mu = String(m || '').trim().toUpperCase()
      if (VOCAB_SET.has(mu) && !FORBIDDEN_METHODS.has(mu) && !gm.includes(mu)) gm.push(mu)
    }
  }
  if (!gm.length) gm = [...DEFAULT_METHODS]
  const defaultScheme = String(oldDoc.scheme || 'http').toLowerCase()
  const schemeByHost = {}
  for (const [k, v] of Object.entries(oldDoc.scheme_by_host || {})) {
    schemeByHost[String(k).trim().toLowerCase()] = String(v || defaultScheme).toLowerCase()
  }
  const hp = oldDoc.host_policies && typeof oldDoc.host_policies === 'object' ? oldDoc.host_policies : {}
  let rawEps = []
  if (Array.isArray(oldDoc.endpoints) && oldDoc.endpoints.length) {
    rawEps = oldDoc.endpoints.map((e) => (typeof e === 'string' ? endpointFromString(e, defaultScheme) : { ...e }))
  } else {
    for (const h of oldDoc.hosts || []) {
      if (h && typeof h === 'object') rawEps.push({ scheme: defaultScheme, ...h })
      else rawEps.push(endpointFromString(String(h), defaultScheme))
    }
  }
  const eps = []
  for (const e of rawEps) {
    const e2 = { ...e }
    const hk = String(e2.host || '').trim().toLowerCase().replace(/^\[|\]$/g, '')
    let scheme = e2.scheme || schemeByHost[hk] || defaultScheme
    const preScheme = (scheme === 'https') ? 'https' : scheme
    const port = e2.port || (preScheme === 'https' ? 443 : 80)
    const epKey = hk.includes(':') ? `[${hk}]:${port}` : `${hk}:${port}`
    scheme = e2.scheme || schemeByHost[epKey] || schemeByHost[hk] || defaultScheme
    if (scheme !== 'http' && scheme !== 'https') scheme = defaultScheme === 'https' ? 'https' : 'http'
    e2.scheme = scheme
    e2.port = port
    const pol = hp[epKey] || hp[hk] || {}
    if (e2.include_paths === undefined && Array.isArray(pol.include_paths) && pol.include_paths.length) e2.include_paths = pol.include_paths
    if (e2.exclude_paths === undefined && Array.isArray(pol.exclude_paths)) e2.exclude_paths = pol.exclude_paths
    const pm = e2.allowed_methods || pol.methods || pol.allowed_methods
    if (Array.isArray(pm) && pm.length) {
      const emClean = pm.map((m) => String(m).toUpperCase()).filter((m) => VOCAB_SET.has(m) && gm.includes(m))
      if (emClean.length) e2.allowed_methods = emClean
    }
    eps.push(e2)
  }
  let ver = Number(oldDoc.version || 1)
  if (!Number.isInteger(ver) || ver < 1) ver = 1
  const doc = {
    schema_version: SCHEMA_VERSION, version: ver, endpoints: eps, allowed_methods: gm, kill_switch: Boolean(oldDoc.kill_switch),
  }
  if (oldDoc.rate_limit && typeof oldDoc.rate_limit === 'object' && Object.keys(oldDoc.rate_limit).length) doc.rate_limit = oldDoc.rate_limit
  if (oldDoc.intent_budget !== undefined && oldDoc.intent_budget !== null) doc.intent_budget = Number(oldDoc.intent_budget)
  if (oldDoc.constraints) doc.constraints = oldDoc.constraints
  return normalizeScope(doc)
}

export function asCanonicalScope(doc) {
  if (doc && typeof doc === 'object' && doc.schema_version === SCHEMA_VERSION) return normalizeScope(doc)
  return migrateScopeToV4(doc || {})
}

function hostMatchesEp(ep, urlHost) {
  const eh = ep.host
  if (urlHost === eh) return true
  if (ep.subdomains && urlHost.endsWith('.' + eh)) {
    const prefix = urlHost.slice(0, -(eh.length + 1))
    if (prefix && !prefix.startsWith('.') && !prefix.endsWith('.')) return true
  }
  return false
}

function pathMatchesEp(ep, cpath) {
  for (const x of ep.exclude_paths || []) if (under(cpath, x)) return false
  for (const inc of ep.include_paths || ['/']) if (under(cpath, inc)) return true
  return false
}

export function endpointMatchesUrl(ep, url, method = null) {
  if (!ep || typeof ep !== 'object') return false
  const parts = urlParts(url)
  if (!parts) return false
  const scheme = parts.scheme
  const host = parts.host
  const port = parts.port
  const cpath = parts.cpath
  const escheme = String(ep.scheme || 'http').toLowerCase()
  const eport = ep.port || (escheme === 'https' ? 443 : 80)
  let ehost = String(ep.host || '').replace(/^\[|\]$/g, '').toLowerCase()
  if (ehost.endsWith('.')) ehost = ehost.slice(0, -1)
  if (scheme !== escheme || (!ep.all_ports && port !== eport)) return false
  const cleanEp = {
    host: ehost,
    subdomains: Boolean(ep.subdomains),
    include_paths: (ep.include_paths || ['/']).map((p) => normalizePathPrefix(p)),
    exclude_paths: (ep.exclude_paths || []).map((p) => normalizePathPrefix(p)),
  }
  if (!hostMatchesEp(cleanEp, host)) return false
  if (!pathMatchesEp(cleanEp, cpath)) return false
  if (method !== null && method !== undefined && String(method).trim() !== '') {
    const m = String(method).trim().toUpperCase()
    const em = ep.allowed_methods || DEFAULT_METHODS
    if (!em.includes(m)) return false
  }
  return true
}

function matchedEndpoints(norm, url) {
  const parts = urlParts(url)
  if (!parts) return null
  const matched = []
  for (const ep of norm.endpoints) {
    if (ep.scheme !== parts.scheme || (!ep.all_ports && ep.port !== parts.port)) continue
    if (!hostMatchesEp(ep, parts.host)) continue
    if (!pathMatchesEp(ep, parts.cpath)) continue
    matched.push(ep)
  }
  return matched
}

export function checkEndpointScope(url, scopeDoc) {
  let norm
  try {
    norm = asCanonicalScope(scopeDoc)
  } catch (err) {
    return { allowed: false, code: 'SCOPE', reason: `scope 结构非法：${err.message}` }
  }
  const matched = matchedEndpoints(norm, url)
  if (!matched || !matched.length) {
    return { allowed: false, code: 'SCOPE', reason: `URL 不在 scope/v4 授权范围内：${String(url).slice(0, 160)}` }
  }
  return { allowed: true, code: 'ALLOW', reason: 'endpoint 范围匹配' }
}

export function checkScope(url, scopeDoc, method = 'GET') {
  let norm
  try {
    norm = asCanonicalScope(scopeDoc)
  } catch (err) {
    return { allowed: false, code: 'SCOPE', reason: `scope 结构非法：${err.message}` }
  }
  const matched = matchedEndpoints(norm, url)
  if (!matched || !matched.length) {
    return { allowed: false, code: 'SCOPE', reason: `URL 不在 scope/v4 授权范围内：${String(url).slice(0, 160)}` }
  }
  const m = String(method || 'GET').trim().toUpperCase()
  if (!VOCAB_SET.has(m) || FORBIDDEN_METHODS.has(m)) return { allowed: false, code: 'METHOD', reason: `禁止或未知的 HTTP 方法：${m}` }
  if (!norm.allowed_methods.includes(m)) return { allowed: false, code: 'METHOD', reason: `方法 ${m} 不在全局 allowed_methods` }
  if (!matched.some((ep) => ep.allowed_methods.includes(m))) {
    return { allowed: false, code: 'METHOD', reason: `方法 ${m} 不在匹配 endpoint 的 allowed_methods` }
  }
  return { allowed: true, code: 'ALLOW', reason: 'scope 与方法均允许' }
}

export function urlInScope(url, scopeDoc, method = 'GET') {
  return Boolean(checkScope(url, scopeDoc, method).allowed)
}
