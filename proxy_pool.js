/**
 * 全局共享代理池（不依赖 DSH 运行时，便于单测）。
 *
 * 代理池保存在 dataDir/proxy-pool.json，所有项目/会话共享。
 * 默认出口由 default_id 指定：某个代理 id，或 'direct'（直连不出口）。
 * 代理池为空或默认代理被禁用时，执行器回退直连并附带提示。
 */
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import net from 'node:net'
import { dirname } from 'node:path'
import { randomBytes } from 'node:crypto'

export const DIRECT_ID = 'direct'

function text(value, max = 500) {
  if (value === undefined || value === null) return ''
  return String(value).trim().slice(0, max)
}

function parseProxyUrl(raw) {
  const value = text(raw, 2000)
  if (!value) throw new Error('代理地址不能为空')
  let u
  try {
    u = new URL(value)
  } catch {
    throw new Error('代理地址格式不正确，示例：http://user:pass@1.2.3.4:8080 或 socks5://1.2.3.4:1080')
  }
  const protocol = u.protocol.replace(':', '').toLowerCase()
  if (!['http', 'https', 'socks5', 'socks5h', 'socks4'].includes(protocol)) {
    throw new Error('仅支持 http/https/socks5/socks5h/socks4 代理')
  }
  if (!u.hostname) throw new Error('代理地址缺少主机名')
  if (!u.port) throw new Error('代理地址缺少端口')
  const port = Number(u.port)
  if (!(port >= 1 && port <= 65535)) throw new Error('代理端口无效')
  return {
    protocol,
    host: u.hostname.replace(/^\[|\]$/g, ''),
    port,
    username: decodeURIComponent(u.username || ''),
    password: decodeURIComponent(u.password || ''),
    has_auth: Boolean(u.username || u.password),
    normalized: u.toString().replace(/\/$/, ''),
  }
}

export function maskProxyUrl(raw) {
  try {
    const u = new URL(text(raw, 2000))
    if (u.username || u.password) {
      u.username = '***'
      u.password = ''
    }
    return u.toString().replace(/\/$/, '')
  } catch {
    return ''
  }
}

function proxyHostPort(raw) {
  try {
    const u = new URL(raw)
    return `${u.hostname}:${u.port}`
  } catch {
    return ''
  }
}

function proxyForBrowser(raw) {
  // Chrome --proxy-server 不支持在 URL 中携带认证凭据；带认证的代理在受管浏览器中仅传 host:port。
  try {
    const u = new URL(raw)
    const scheme = u.protocol.replace(':', '').toLowerCase()
    if (scheme === 'socks5h') return `socks5://${u.hostname}:${u.port}`
    return `${scheme}://${u.hostname}:${u.port}`
  } catch {
    return ''
  }
}

export function publicProxy(item, defaultId = '') {
  const raw = text(item?.url, 2000)
  return {
    id: text(item?.id, 80),
    name: text(item?.name, 120),
    protocol: text(item?.protocol, 20),
    host: text(item?.host, 240),
    port: Number(item?.port) || 0,
    display_url: maskProxyUrl(raw),
    has_auth: Boolean(item?.has_auth),
    enabled: item?.enabled !== false,
    is_default: text(item?.id, 80) === text(defaultId, 80),
    note: text(item?.note, 300),
    created_at: text(item?.created_at, 60),
    last_check_at: text(item?.last_check_at, 60),
    last_check_ok: item?.last_check_ok === true,
    last_check_ms: Number(item?.last_check_ms) || 0,
    last_check_error: text(item?.last_check_error, 300),
  }
}

export class ProxyPool {
  constructor(file) {
    this.file = file
    this._cache = null
  }

  _normalize(raw) {
    const o = raw && typeof raw === 'object' ? raw : {}
    const proxies = Array.isArray(o.proxies) ? o.proxies.filter(p => p && typeof p === 'object').map((p) => {
      const url = text(p.url, 2000)
      let parsed = null
      try { parsed = parseProxyUrl(url) } catch {}
      return {
        id: text(p.id, 80),
        name: text(p.name, 120) || (parsed ? `${parsed.host}:${parsed.port}` : '未命名代理'),
        url,
        protocol: parsed?.protocol || text(p.protocol, 20),
        host: parsed?.host || text(p.host, 240),
        port: parsed?.port || Number(p.port) || 0,
        has_auth: parsed ? parsed.has_auth : Boolean(p.has_auth),
        enabled: p.enabled !== false,
        note: text(p.note, 300),
        created_at: text(p.created_at, 60),
        last_check_at: text(p.last_check_at, 60),
        last_check_ok: p.last_check_ok === true,
        last_check_ms: Number(p.last_check_ms) || 0,
        last_check_error: text(p.last_check_error, 300),
      }
    }).filter(p => p.id && p.url) : []
    const ids = new Set(proxies.map(p => p.id))
    let defaultId = text(o.default_id, 80) || DIRECT_ID
    if (defaultId !== DIRECT_ID && !ids.has(defaultId)) defaultId = DIRECT_ID
    return { version: 1, default_id: defaultId, proxies, updated_at: text(o.updated_at, 60) }
  }

  async load({ force = false } = {}) {
    if (this._cache && !force) return this._cache
    try {
      const raw = JSON.parse(await readFile(this.file, 'utf8'))
      this._cache = this._normalize(raw)
    } catch (error) {
      if (error?.code !== 'ENOENT') {
        // 损坏文件不应让面板崩溃：回退空池，等用户重新保存。
      }
      this._cache = this._normalize({})
    }
    return this._cache
  }

  async _save(data) {
    const normalized = this._normalize({ ...data, updated_at: new Date().toISOString() })
    await mkdir(dirname(this.file), { recursive: true })
    const tmp = `${this.file}.${randomBytes(4).toString('hex')}.tmp`
    await writeFile(tmp, JSON.stringify(normalized, null, 2) + '\n', 'utf8')
    await rename(tmp, this.file)
    this._cache = normalized
    return normalized
  }

  async snapshot() {
    const data = await this.load()
    return {
      default_id: data.default_id,
      default_label: data.default_id === DIRECT_ID
        ? '直连（不走代理）'
        : (data.proxies.find(p => p.id === data.default_id)?.name || '直连（不走代理）'),
      proxies: data.proxies.map(p => publicProxy(p, data.default_id)),
      updated_at: data.updated_at,
    }
  }

  async add({ name, url, note } = {}) {
    const parsed = parseProxyUrl(url)
    const data = await this.load({ force: true })
    const id = `px_${randomBytes(4).toString('hex')}`
    const item = {
      id,
      name: text(name, 120) || `${parsed.host}:${parsed.port}`,
      url: parsed.normalized,
      protocol: parsed.protocol,
      host: parsed.host,
      port: parsed.port,
      has_auth: parsed.has_auth,
      enabled: true,
      note: text(note, 300),
      created_at: new Date().toISOString(),
      last_check_at: '',
      last_check_ok: false,
      last_check_ms: 0,
      last_check_error: '',
    }
    data.proxies.push(item)
    if (data.default_id === DIRECT_ID && data.proxies.length === 1) data.default_id = id
    await this._save(data)
    return publicProxy(item, data.default_id)
  }

  async update(id, patch = {}) {
    const data = await this.load({ force: true })
    const item = data.proxies.find(p => p.id === text(id, 80))
    if (!item) throw new Error('代理不存在')
    if (patch.name !== undefined) item.name = text(patch.name, 120) || item.name
    if (patch.note !== undefined) item.note = text(patch.note, 300)
    if (patch.enabled !== undefined) item.enabled = patch.enabled !== false
    if (patch.url !== undefined && text(patch.url, 2000)) {
      const parsed = parseProxyUrl(patch.url)
      Object.assign(item, {
        url: parsed.normalized,
        protocol: parsed.protocol,
        host: parsed.host,
        port: parsed.port,
        has_auth: parsed.has_auth,
      })
    }
    await this._save(data)
    return publicProxy(item, data.default_id)
  }

  async remove(id) {
    const data = await this.load({ force: true })
    const pid = text(id, 80)
    const before = data.proxies.length
    data.proxies = data.proxies.filter(p => p.id !== pid)
    if (data.proxies.length === before) throw new Error('代理不存在')
    if (data.default_id === pid) data.default_id = DIRECT_ID
    await this._save(data)
    return { removed: pid, default_id: data.default_id }
  }

  async setDefault(id) {
    const data = await this.load({ force: true })
    const target = text(id, 80) || DIRECT_ID
    if (target !== DIRECT_ID) {
      const item = data.proxies.find(p => p.id === target)
      if (!item) throw new Error('代理不存在')
      if (item.enabled === false) throw new Error('代理已禁用，不能设为默认出口')
    }
    data.default_id = target
    await this._save(data)
    return { default_id: target }
  }

  async resolve(requested) {
    const data = await this.load({ force: true })
    const req = text(requested, 80)
    if (req === 'direct' || req === '直连') {
      return { mode: 'direct', id: DIRECT_ID, label: '直连（不走代理）', proxy_url: '', browser_proxy: '', env: {}, warning: '' }
    }
    let chosen = null
    let warning = ''
    if (req) {
      chosen = data.proxies.find(p => p.id === req || p.name === req)
      if (!chosen) {
        throw new Error(`未找到指定代理：${req}`)
      }
      if (chosen.enabled === false) throw new Error(`代理「${chosen.name}」已禁用`)
    } else if (data.default_id !== DIRECT_ID) {
      chosen = data.proxies.find(p => p.id === data.default_id && p.enabled !== false) || null
      if (!chosen) warning = '默认代理不可用，本次回退直连'
    } else {
      warning = data.proxies.length ? '当前默认出口为直连' : '代理池为空，本次直连'
    }
    if (!chosen) {
      return { mode: 'direct', id: DIRECT_ID, label: '直连（不走代理）', proxy_url: '', browser_proxy: '', env: {}, warning }
    }
    const env = {
      HTTP_PROXY: chosen.url,
      HTTPS_PROXY: chosen.url,
      ALL_PROXY: chosen.url,
      http_proxy: chosen.url,
      https_proxy: chosen.url,
      all_proxy: chosen.url,
    }
    return {
      mode: 'proxy',
      id: chosen.id,
      label: chosen.name,
      proxy_url: chosen.url,
      browser_proxy: proxyForBrowser(chosen.url),
      env,
      warning,
    }
  }

  async test(id, { timeoutMs = 2500 } = {}) {
    const data = await this.load({ force: true })
    const item = data.proxies.find(p => p.id === text(id, 80))
    if (!item) throw new Error('代理不存在')
    const started = Date.now()
    const ok = await new Promise((resolve) => {
      let settled = false
      let sock = null
      const done = (value) => {
        if (settled) return
        settled = true
        try { sock?.destroy() } catch {}
        resolve(value)
      }
      try {
        sock = net.createConnection({ host: item.host, port: item.port })
        sock.setTimeout(Math.max(300, Math.min(10000, Number(timeoutMs) || 2500)))
        sock.once('connect', () => done(true))
        sock.once('timeout', () => done(false))
        sock.once('error', () => done(false))
      } catch {
        done(false)
      }
    })
    const ms = Date.now() - started
    item.last_check_at = new Date().toISOString()
    item.last_check_ok = ok
    item.last_check_ms = ms
    item.last_check_error = ok ? '' : 'TCP 连接失败或超时'
    await this._save(data)
    return publicProxy(item, data.default_id)
  }
}

export function proxyEnvFor(entry) {
  return entry && entry.mode === 'proxy' ? { ...(entry.env || {}) } : {}
}

export function proxyHostPortOf(raw) {
  return proxyHostPort(raw)
}