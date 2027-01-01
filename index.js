/**
 * dsh-armament Host half: owns the bridge service and its loopback HTTP routes.
 * The Client half (client.js) renders the Armament view; the tools half
 * (tools.js) is mounted inside the Armament presets.
 */
import { join, resolve } from 'node:path'
import { ArmamentService, BridgeError, normalizeTargets } from './service.js'
import { AutoDispatchManager } from './autodispatch.js'
import { PACKAGE_ROOT, defaultArmamentDataDir } from './dashboard_host.js'
import { PluginUpdater } from './updater.js'
import { LlmGrader } from './llm_grader.js'

export const name = 'armament'
export const inject = ['webServer']

export function apply(ctx, config = {}) {
  const dataDir = resolve(String(config.dataDir || defaultArmamentDataDir()))
  const llmGrader = new LlmGrader({ ctx, logger: ctx.logger })
  const service = new ArmamentService({
    // 不写死外部仪表盘：未配置时由插件按需拉起内置 Armament 仪表盘（默认 8799，占用则换空闲端口）。
    dashboardUrl: config.dashboardUrl,
    autoStartDashboard: config.autoStartDashboard !== false,
    dashboardPort: config.dashboardPort,
    dashboardStartTimeoutMs: config.dashboardStartTimeoutMs,
    workspace: config.workspace ?? config.workspaceDir,
    dataDir,
    requestTimeoutMs: config.requestTimeoutMs ?? 15000,
    cacheMs: config.cacheMs ?? 1200,
    allowControl: config.allowControl !== false,
    auditFile: config.auditFile,
    bindingsFile: config.bindingsFile,
    workersFile: config.workersFile,
    frameworkDir: config.frameworkDir,
    pythonPath: config.pythonPath,
    projectTimeoutMs: config.projectTimeoutMs,
    attachTimeoutMs: config.attachTimeoutMs,
    llmGrader,
    logger: ctx.logger,
  })
  const autoDispatch = new AutoDispatchManager({
    service,
    getSchedule: () => (typeof ctx.get === 'function' ? ctx.get('schedule') : undefined) ?? ctx.schedule,
    file: config.autoDispatchFile || join(dataDir, 'auto-dispatch.json'),
    pollMs: config.autoDispatchPollMs,
    logger: ctx.logger,
  })
  service.autoDispatch = autoDispatch

  const updater = new PluginUpdater({
    packageRoot: PACKAGE_ROOT,
    dataDir,
    repoUrl: config.updateRepo || config.repoUrl,
    ref: config.updateRef,
    token: config.githubToken,
    gitPath: config.gitPath,
    tarPath: config.tarPath,
    checkTtlMs: config.updateCheckTtlMs,
    logger: ctx.logger,
  })
  service.updater = updater

  ctx.provide('armament', service)

  const sendJson = (res, status, payload) => {
    if (res.headersSent || res.destroyed) return
    const body = JSON.stringify(payload)
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'content-length': Buffer.byteLength(body),
    })
    res.end(body)
  }

  const sendError = (res, error) => {
    if (error instanceof BridgeError) {
      sendJson(res, error.status ?? 502, { ok: false, error: error.code, message: error.message })
      return
    }
    ctx.logger?.warn?.(`dsh-armament: request failed: ${error?.stack ?? error}`)
    sendJson(res, 500, { ok: false, error: 'INTERNAL_ERROR', message: String(error?.message ?? error) })
  }

  const readJsonBody = (req, limit = 32 * 1024) => new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    req.on('data', (chunk) => {
      size += chunk.length
      if (size > limit) {
        reject(new BridgeError('BODY_TOO_LARGE', `请求体超过 ${limit} 字节限制`, 413))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim()
      if (!raw) return resolve({})
      try {
        const parsed = JSON.parse(raw)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(new BridgeError('BAD_REQUEST', '请求体必须是 JSON 对象', 400))
          return
        }
        resolve(parsed)
      } catch {
        reject(new BridgeError('BAD_REQUEST', '请求体不是合法 JSON', 400))
      }
    })
    req.on('error', (error) => reject(new BridgeError('BAD_REQUEST', `读取请求体失败：${error?.message ?? error}`, 400)))
  })

  const register = (route, label) => {
    const disposer = ctx.webServer.register(route)
    if (typeof ctx.effect === 'function') ctx.effect(() => disposer, label)
    return disposer
  }

  register({
    kind: 'exact',
    path: '/api/armament/health',
    auth: 'required',
    async handler(req, res) {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.setHeader?.('allow', 'GET, HEAD')
        sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 GET' })
        return
      }
      try {
        const payload = await service.health()
        sendJson(res, 200, payload)
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/health')

  register({
    kind: 'exact',
    path: '/api/armament/targets',
    auth: 'required',
    async handler(req, res) {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.setHeader?.('allow', 'GET, HEAD')
        sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 GET' })
        return
      }
      try {
        const fresh = new URL(req.url ?? '/', 'http://dsh.invalid').searchParams.get('fresh') === '1'
        sendJson(res, 200, await service.targets({ fresh }))
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/targets')

  register({
    kind: 'exact',
    path: '/api/armament/target/delete',
    auth: 'required',
    async handler(req, res) {
      if (req.method !== 'POST') {
        res.setHeader?.('allow', 'POST')
        sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 POST' })
        return
      }
      try {
        const body = await readJsonBody(req)
        const target = typeof body.target === 'string' ? body.target.trim() : ''
        if (!target) {
          sendJson(res, 400, { ok: false, error: 'INVALID_PARAMS', message: '缺少 target' })
          return
        }
        sendJson(res, 200, await service.deleteTarget(target))
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/target/delete')

  register({
    kind: 'exact',
    path: '/api/armament/targets/delete',
    auth: 'required',
    async handler(req, res) {
      if (req.method !== 'POST') {
        res.setHeader?.('allow', 'POST')
        sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 POST' })
        return
      }
      try {
        const body = await readJsonBody(req)
        const targets = Array.isArray(body.targets)
          ? body.targets
          : (typeof body.target === 'string' ? [body.target] : [])
        if (!targets.length) {
          sendJson(res, 400, { ok: false, error: 'INVALID_PARAMS', message: '缺少 targets（项目名数组）' })
          return
        }
        sendJson(res, 200, await service.deleteTargets(targets))
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/targets/delete')

  register({
    kind: 'exact',
    path: '/api/armament/session',
    auth: 'required',
    async handler(req, res) {
      if (req.method === 'GET' || req.method === 'HEAD') {
        try {
          const url = new URL(req.url ?? '/', 'http://dsh.invalid')
          const sessionId = url.searchParams.get('session') ?? ''
          if (!sessionId.trim()) {
            sendJson(res, 400, { ok: false, error: 'NO_SESSION', message: '缺少 session 参数' })
            return
          }
          sendJson(res, 200, { ok: true, ...(await service.sessionInfo(sessionId)) })
        } catch (error) {
          sendError(res, error)
        }
        return
      }
      if (req.method !== 'POST') {
        res.setHeader?.('allow', 'GET, HEAD, POST')
        sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 GET/POST' })
        return
      }
      try {
        const body = await readJsonBody(req)
        const sessionId = typeof body.session === 'string' ? body.session : ''
        const target = typeof body.target === 'string' ? body.target : ''
        if (!sessionId.trim()) {
          sendJson(res, 400, { ok: false, error: 'NO_SESSION', message: '缺少 session' })
          return
        }
        if (!target.trim()) {
          sendJson(res, 400, { ok: false, error: 'INVALID_PARAMS', message: '缺少 target' })
          return
        }
        const bound = await service.bindSession(sessionId, target)
        await autoDispatch.syncTarget(sessionId, bound.target || target).catch(() => {})
        sendJson(res, 200, { ok: true, ...bound })
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/session')

  register({
    kind: 'exact',
    path: '/api/armament/autodispatch',
    auth: 'required',
    async handler(req, res) {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.setHeader?.('allow', 'GET, HEAD')
        sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 GET' })
        return
      }
      try {
        const url = new URL(req.url ?? '/', 'http://dsh.invalid')
        const sessionId = url.searchParams.get('session') ?? ''
        if (!sessionId.trim()) {
          sendJson(res, 400, { ok: false, error: 'NO_SESSION', message: '缺少 session 参数' })
          return
        }
        const withState = url.searchParams.get('state') === '1'
        sendJson(res, 200, await autoDispatch.status(sessionId, { withState }))
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/autodispatch')

  register({
    kind: 'exact',
    path: '/api/armament/update',
    auth: 'required',
    async handler(req, res) {
      if (req.method === 'GET' || req.method === 'HEAD') {
        try {
          sendJson(res, 200, await updater.status())
        } catch (error) {
          sendError(res, error)
        }
        return
      }
      if (req.method !== 'POST') {
        res.setHeader?.('allow', 'GET, HEAD, POST')
        sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 GET/POST' })
        return
      }
      try {
        const body = await readJsonBody(req)
        const action = typeof body.action === 'string' ? body.action.trim() : ''
        if (action === 'check') {
          sendJson(res, 200, await updater.startCheck({ force: body.force !== false }))
          return
        }
        if (action === 'apply') {
          sendJson(res, 200, await updater.startApply({ allowLocalOverwrite: body.allowLocalOverwrite === true }))
          return
        }
        sendJson(res, 400, { ok: false, error: 'INVALID_PARAMS', message: 'action 仅支持 check 或 apply' })
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/update')

  register({
    kind: 'exact',
    path: '/api/armament/snapshot',
    auth: 'required',
    async handler(req, res) {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.setHeader?.('allow', 'GET, HEAD')
        sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 GET' })
        return
      }
      try {
        const url = new URL(req.url ?? '/', 'http://dsh.invalid')
        const target = url.searchParams.get('t') ?? undefined
        const sessionId = url.searchParams.get('session') ?? ''
        const fresh = url.searchParams.get('fresh') === '1'
        sendJson(res, 200, { ok: true, snapshot: await service.snapshot(target, { fresh, sessionId }) })
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/snapshot')

  // POST action routes must use a Node handler: `resource` only admits GET/HEAD.
  register({
    kind: 'exact',
    path: '/api/armament/action',
    auth: 'required',
    async handler(req, res) {
      if (req.method !== 'POST') {
        res.setHeader?.('allow', 'POST')
        sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 POST' })
        return
      }
      try {
        const body = await readJsonBody(req)
        const target = typeof body.target === 'string' ? body.target.trim() : ''
        const action = typeof body.action === 'string' ? body.action.trim() : ''
        const params = (body.params && typeof body.params === 'object' && !Array.isArray(body.params)) ? body.params : {}
        const reason = typeof body.reason === 'string' ? body.reason.trim().slice(0, 400) : ''
        const sessionId = typeof body.sessionId === 'string' ? body.sessionId : undefined
        if (body.preview === true) {
          // 面板弹窗预览（只生成摘要，不执行）
          if (!target || !action) {
            sendJson(res, 400, { ok: false, error: 'INVALID_PARAMS', message: '缺少 target 或 action' })
            return
          }
          const preview = await service.previewAction({ target, action, params, sessionId })
          delete preview.endpoint
          delete preview.target_path
          sendJson(res, 200, { ok: true, preview })
          return
        }
        if (body.confirm !== true) {
          sendJson(res, 403, {
            ok: false,
            error: 'APPROVAL_REQUIRED',
            message: '控制操作必须在面板弹窗由用户确认（confirm: true）后才能执行。',
          })
          return
        }
        if (!target || !action) {
          sendJson(res, 400, { ok: false, error: 'INVALID_PARAMS', message: '缺少 target 或 action' })
          return
        }
        const outcome = await service.executeAction({
          target, action, params, actor: typeof body.actor === 'string' ? body.actor : 'panel', reason, sessionId,
        })
        sendJson(res, 200, outcome)
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/action')

  // 全局共享代理池：面板管理入口（列表 / 添加 / 修改 / 删除 / 设默认 / 测试）。
  register({
    kind: 'exact',
    path: '/api/armament/proxy-pool',
    auth: 'required',
    async handler(req, res) {
      try {
        if (req.method === 'GET' || req.method === 'HEAD') {
          sendJson(res, 200, { ok: true, ...(await service.proxyPoolSnapshot()) })
          return
        }
        if (req.method !== 'POST') {
          res.setHeader?.('allow', 'GET, HEAD, POST')
          sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 GET/POST' })
          return
        }
        const body = await readJsonBody(req)
        const op = String(body.op || '').trim().toLowerCase()
        let out
        if (op === 'add') out = await service.proxyPoolAdd(body.proxy || body)
        else if (op === 'update') out = await service.proxyPoolUpdate(String(body.id || ''), body.patch || body)
        else if (op === 'delete' || op === 'remove') out = await service.proxyPoolDelete(String(body.id || ''))
        else if (op === 'set_default' || op === 'default') out = await service.proxyPoolSetDefault(String(body.id || ''))
        else if (op === 'test') out = await service.proxyPoolTest(String(body.id || ''))
        else {
          sendJson(res, 400, { ok: false, error: 'INVALID_OP', message: 'op 只允许 add/update/delete/set_default/test' })
          return
        }
        sendJson(res, 200, out)
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/proxy-pool')

  // 评分手册（仅本地数据目录存储，不随 git/npm 包分发）：面板管理与导入导出入口。
  register({
    kind: 'exact',
    path: '/api/armament/rubrics',
    auth: 'required',
    async handler(req, res) {
      try {
        if (req.method === 'GET' || req.method === 'HEAD') {
          const url = new URL(req.url ?? '/', 'http://dsh.invalid')
          const id = (url.searchParams.get('id') ?? '').trim()
          if (id) sendJson(res, 200, await service.rubricGet(id))
          else sendJson(res, 200, await service.rubricSnapshot())
          return
        }
        if (req.method !== 'POST') {
          res.setHeader?.('allow', 'GET, HEAD, POST')
          sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 GET/POST' })
          return
        }
        const body = await readJsonBody(req, 1024 * 1024)
        const op = String(body.op || '').trim().toLowerCase()
        let out
        if (op === 'create') out = await service.rubricCreate(body.rubric || body)
        else if (op === 'update') out = await service.rubricUpdate(String(body.id || '').trim(), body.patch || body.rubric || body)
        else if (op === 'delete' || op === 'remove') out = await service.rubricDelete(String(body.id || '').trim())
        else if (op === 'duplicate') out = await service.rubricDuplicate(String(body.id || '').trim())
        else if (op === 'set_default' || op === 'default') out = await service.rubricSetDefault(String(body.id || '').trim())
        else if (op === 'import') out = await service.rubricImport(body.rubric ?? body.data ?? body, { overwrite: body.overwrite === true })
        else if (op === 'export') out = await service.rubricExport(String(body.id || '').trim())
        else {
          sendJson(res, 400, { ok: false, error: 'INVALID_OP', message: 'op 只允许 create/update/delete/duplicate/set_default/import/export' })
          return
        }
        sendJson(res, 200, out)
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/rubrics')

  // AI 评级：使用 DSH 宿主已配置模型独立识别，结果覆盖 finding 的正式严重等级并锁定。
  register({
    kind: 'exact',
    path: '/api/armament/grade',
    auth: 'required',
    async handler(req, res) {
      if (req.method !== 'POST') {
        res.setHeader?.('allow', 'POST')
        sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 POST' })
        return
      }
      try {
        const body = await readJsonBody(req)
        const findingId = String(body.finding_id || body.findingId || '').trim()
        if (!findingId) {
          sendJson(res, 400, { ok: false, error: 'INVALID_PARAMS', message: '缺少 finding_id' })
          return
        }
        const out = await service.gradeFinding({
          target: String(body.target || '').trim(),
          findingId,
          rubricId: String(body.rubric_id || body.rubricId || '').trim(),
          sessionId: String(body.sessionId || body.session_id || '').trim(),
        })
        sendJson(res, 200, out)
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/grade')

  // AI 继续确认弹窗回传：用户在面板选择 继续 / 换方向 / 停止。
  register({
    kind: 'exact',
    path: '/api/armament/continue',
    auth: 'required',
    async handler(req, res) {
      if (req.method !== 'POST') {
        res.setHeader?.('allow', 'POST')
        sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 POST' })
        return
      }
      try {
        const body = await readJsonBody(req)
        const id = String(body.id || body.request_id || '').trim()
        if (!id) {
          sendJson(res, 400, { ok: false, error: 'INVALID_PARAMS', message: '缺少 id' })
          return
        }
        const out = await service.resolveContinue(id, body.decision, body.note || '', 'panel')
        sendJson(res, 200, out)
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/continue')

  // 插件面板专用：用户已在面板确认弹窗点击确认后，由面板直接发起 campaign 控制。
  // 走 service.prepareAction + executeActionRef 的一次性 actionRef 审计链，actor=panel。
  register({
    kind: 'exact',
    path: '/api/armament/campaign',
    auth: 'required',
    async handler(req, res) {
      if (req.method !== 'POST') {
        res.setHeader?.('allow', 'POST')
        sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 POST' })
        return
      }
      try {
        const body = await readJsonBody(req)
        const target = typeof body.target === 'string' ? body.target.trim() : ''
        const action = typeof body.action === 'string' ? body.action.trim() : ''
        const allowed = ['campaign_start', 'campaign_resume', 'campaign_stop', 'campaign_extend']
        if (!target) {
          sendJson(res, 400, { ok: false, error: 'TARGET_REQUIRED', message: '缺少 target' })
          return
        }
        if (!allowed.includes(action)) {
          sendJson(res, 400, { ok: false, error: 'INVALID_ACTION', message: '不支持的 campaign 动作' })
          return
        }
        const params = (body.params && typeof body.params === 'object' && !Array.isArray(body.params)) ? body.params : {}
        const reason = typeof body.reason === 'string' ? body.reason.trim().slice(0, 400) : ''
        const outcome = await service.executeAction({
          target,
          action,
          params,
          actor: 'panel',
          reason,
          sessionId: typeof body.sessionId === 'string' ? body.sessionId : undefined,
        })
        sendJson(res, 200, outcome)
      } catch (error) {
        sendError(res, error)
      }
    },
  }, 'armament: /api/armament/campaign')

  register({
    kind: 'exact',
    path: '/api/armament/stream',
    auth: 'required',
    handler(req, res) {
      if (req.method !== 'GET') {
        res.setHeader?.('allow', 'GET')
        sendJson(res, 405, { ok: false, error: 'METHOD_NOT_ALLOWED', message: '仅支持 GET' })
        return
      }
      const url = new URL(req.url ?? '/', 'http://dsh.invalid')
      const target = url.searchParams.get('t') ?? undefined
      const sessionId = url.searchParams.get('session') ?? ''
      const requested = Number(url.searchParams.get('interval') ?? 2000)
      const intervalMs = Number.isFinite(requested) ? Math.min(10000, Math.max(1000, Math.floor(requested))) : 2000
      res.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-transform',
        connection: 'keep-alive',
        'x-accel-buffering': 'no',
      })
      res.flushHeaders?.()
      let closed = false
      let busy = false
      let timer = null
      let kickoff = null
      const send = (event, data) => {
        if (closed || res.destroyed) return
        res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`)
      }
      const cleanup = () => {
        if (closed) return
        closed = true
        if (timer) clearInterval(timer)
        if (kickoff) clearTimeout(kickoff)
        if (!res.destroyed) res.end()
      }
      req.on('close', cleanup)
      res.on('close', cleanup)
      send('hello', { ok: true, plugin: 'dsh-armament', interval_ms: intervalMs, session_id: sessionId })
      const tick = async () => {
        if (closed || busy) return
        busy = true
        try {
          const snapshot = await service.snapshot(target, { sessionId })
          send('snapshot', {
            ok: true,
            generated_at: snapshot.generated_at,
            target_name: snapshot.target_name,
            session_id: snapshot.session_id || sessionId,
            source_schema: snapshot.source_schema,
            banner: snapshot.banner,
            project: snapshot.project,
            finding_counts: snapshot.finding_counts,
            intent_counts: snapshot.intent_counts,
            intents: snapshot.intents || [],
            roles: snapshot.roles,
            proxy_pool: snapshot.proxy_pool || null,
            pending_continue: snapshot.pending_continue || [],
            dsh_workers: snapshot.dsh_workers || [],
            debug: snapshot.debug,
          })
        } catch (error) {
          if (error instanceof BridgeError && error.status === 403) {
            send('error', { ok: false, error: error.code, message: error.message })
            cleanup()
            return
          }
          send('error', { ok: false, error: error instanceof BridgeError ? error.code : 'INTERNAL_ERROR', message: error?.message ?? String(error) })
        } finally {
          busy = false
        }
      }
      kickoff = setTimeout(() => { void tick() }, 100)
      timer = setInterval(() => { void tick() }, intervalMs)
    },
  }, 'armament: /api/armament/stream')

  if (typeof ctx.effect === 'function') {
    ctx.effect(() => () => service.dispose(), 'armament: dashboard host')
    ctx.effect(() => {
      autoDispatch.start()
      return () => autoDispatch.stop()
    }, 'armament: auto-dispatch')
  } else {
    autoDispatch.start()
  }

  // Keep normalizeTargets exported from this module's import graph for tests.
  void normalizeTargets
}