/**
 * Preset-scoped Armament tools. Mounted by the armament-router and
 * armament-worker presets via the `dsh-armament/tools` subpath export.
 */
import { defineTool } from '@deepseek-ai/dsh-tools'
import { formatAutoDispatchText } from './autodispatch.js'
import {
  BridgeError,
  formatHealthText,
  formatIntentBriefText,
  formatSnapshotText,
  formatTargetsText,
} from './service.js'

export const name = 'armament-tools'
export const inject = ['tools', 'armament']

function errorText(error) {
  if (error instanceof BridgeError) {
    const details = error.details === undefined ? '' : ` ${JSON.stringify(error.details)}`
    return `[${error.code}] ${error.message}${details}`
  }
  return String(error?.message ?? error)
}

function parseJsonObject(raw) {
  if (raw === undefined || raw === null) return {}
  if (typeof raw === 'object' && !Array.isArray(raw)) return raw
  const text = String(raw).trim()
  if (!text) return {}
  let parsed
  try {
    parsed = JSON.parse(text)
  } catch {
    throw new BridgeError('INVALID_PARAMS', 'params 不是合法 JSON 对象', 400)
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new BridgeError('INVALID_PARAMS', 'params 必须是 JSON 对象', 400)
  }
  return parsed
}

/** DSH conversation/session id of the calling agent, used for per-conversation project binding. */
export function sessionIdOf(exec) {
  const agent = exec?.agent ?? {}
  return String(agent.session?.id ?? agent.sessionId ?? exec?.sessionId ?? '').trim()
}

/** Derive a stable, non-secret owner string for the calling DSH Worker. */
export function workerAgentKey(exec) {
  const agent = exec?.agent ?? {}
  const clean = (v, max) => String(v ?? '').trim().replace(/[^A-Za-z0-9_.-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, max)
  const name = clean(agent.name, 44)
  const id = clean(agent.id ?? agent.agentId ?? agent.sessionId, 80)
  if (!name && !id) throw new BridgeError('NO_AGENT_CONTEXT', '缺少调用代理上下文（exec.agent 为空），无法回写 Armament', 400)
  const base = name && id ? `${name}-${id.slice(0, 8)}` : (name || id)
  return `dsh:${base}`.slice(0, 118)
}

function splitList(raw) {
  return Array.isArray(raw) ? raw : String(raw ?? '').split(/[\n,，]+/)
}

export function apply(ctx, config = {}) {
  const svc = ctx.get('armament') ?? ctx.armament
  if (!svc) throw new Error('dsh-armament/tools: armament Host 服务不可用')
  const role = config.role === 'router' ? 'router' : 'worker'
  const registered = []

  const add = (definition) => {
    registered.push(definition.name)
    if (typeof ctx.effect === 'function') {
      ctx.effect(() => ctx.tools.register(defineTool(definition)))
    } else {
      ctx.tools.register(defineTool(definition))
    }
  }

  add({
    name: 'armament_health',
    host: 'independent',
    description: '检查 DSH Armament 插件与本地 Armament 仪表盘的连接状态、版本和控制开关。返回中文摘要。',
    parameters: {},
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute() {
      const health = await svc.health()
      return formatHealthText(health)
    },
  })

  add({
    name: 'armament_targets',
    host: 'independent',
    description: '列出 Armament 工作区中的目标项目及其状态、发现数量与意图预算。',
    parameters: {},
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute() {
      try {
        return formatTargetsText(await svc.targets({ fresh: true }))
      } catch (error) {
        throw new Error(errorText(error))
      }
    },
  })

  add({
    name: 'armament_status',
    host: 'independent',
    description: '读取 Armament 目标的中文态势摘要：横幅、角色在线状态、Worker、发现计数、意图、覆盖、阻塞与下一步提示。默认选择本对话绑定的项目。',
    parameters: {
      target: { type: 'string', description: '目标名称（如 heasec-mall-20261219），省略则使用本对话绑定的项目。' },
      fresh: { type: 'boolean', description: '是否跳过插件 1.2 秒缓存直接读取仪表盘。' },
    },
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute(args, exec) {
      try {
        const snapshot = await svc.snapshot(args.target, { fresh: args.fresh === true, sessionId: sessionIdOf(exec) })
        return formatSnapshotText(snapshot)
      } catch (error) {
        throw new Error(errorText(error))
      }
    },
  })

  add({
    name: 'armament_intent_brief',
    host: 'independent',
    description: '读取指定意图的完整中文简报：摘要、预算、为什么做、证伪条件、验收标准与详细说明。供 Worker 执行前获取上下文。',
    parameters: {
      intent_id: { type: 'string', required: true, description: '意图 id（支持前缀匹配）。' },
      target: { type: 'string', description: '目标名称；省略则使用当前目标。' },
    },
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute(args, exec) {
      try {
        const brief = await svc.intentBrief(args.intent_id, args.target, sessionIdOf(exec))
        return formatIntentBriefText(brief)
      } catch (error) {
        throw new Error(errorText(error))
      }
    },
  })

  if (role === 'worker') {
    add({
      name: 'armament_claim',
      host: 'independent',
      description: '由 DSH 宿主代你在 Armament 中原子领取指定意图（intent），使仪表盘的意图状态、负责人与时间线显示你正在执行。任务带有 intent_id 时必须先调用本工具；返回中文确认与租赁到期时间。',
      parameters: {
        intent_id: { type: 'string', required: true, description: '要领取的 Armament 意图 id（如 intent-d52748193a）。' },
        target: { type: 'string', description: '目标名称（如 heasec-mall-20261219）；省略则使用当前目标。' },
        ttl: { type: 'integer', description: '租赁秒数，60..7200，默认 1800。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const out = await svc.dshClaim({ target: args.target, intentId: args.intent_id, agent, ttl: args.ttl, sessionId: sessionIdOf(exec) })
          return `已在 Armament 领取意图 ${out.intent_id}（目标 ${out.target}，负责人 ${out.owner}，状态 ${out.state}，租约至 ${out.lease_until || '按 TTL'}）。仪表盘现在会显示你在执行该意图。`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_heartbeat',
      host: 'independent',
      description: '为当前 DSH Worker 已领取的 Armament 意图续租，避免执行较久时租约过期。',
      parameters: {
        intent_id: { type: 'string', required: true, description: '已由你领取的意图 id。' },
        target: { type: 'string', description: '目标名称；省略则使用当前目标。' },
        ttl: { type: 'integer', description: '租赁秒数，60..7200，默认 1800。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const out = await svc.dshHeartbeat({ target: args.target, intentId: args.intent_id, agent, ttl: args.ttl, sessionId: sessionIdOf(exec) })
          return `已为意图 ${out.intent_id} 续租（负责人 ${out.owner}，租约至 ${out.lease_until || '按 TTL'}）。`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_record',
      host: 'independent',
      description: '把你在测试中得到的观察/证据正式写入 Armament 证据库（kind=evidence）或事实记录（kind=fact），使其出现在仪表盘时间线与证据数量中。必须由已领取该意图的 DSH Worker 调用；只写真实做过的测试与结果，不写推测或未执行内容。',
      parameters: {
        intent_id: { type: 'string', required: true, description: '你已领取的意图 id。' },
        title: { type: 'string', required: true, description: '证据标题（简短中文，如「I22 时间盲注确认 MySQL 5.x 首字符」）。' },
        summary: { type: 'string', required: true, description: '证据摘要：测试请求、参数、判定阈值、观察结果与结论，尽量附可复核数据。' },
        kind: { type: 'string', description: 'evidence（默认，落证据文件）或 fact（仅事实观察，不进结论账本）。' },
        data: { type: 'string', description: '可选 JSON 对象字符串，补充结构化字段：url、method、param、payload、observation、verdict 等。不要放 Cookie/Token/密码。' },
        target: { type: 'string', description: '目标名称；省略则使用当前目标。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const extra = parseJsonObject(args.data)
          const payload = { ...extra, title: args.title, summary: args.summary }
          const out = await svc.dshRecord({
            target: args.target, intentId: args.intent_id, agent,
            kind: args.kind ?? 'evidence', payload,
            sessionId: sessionIdOf(exec),
          })
          return `已写入 Armament 证据：intent=${out.intent_id}｜kind=${out.kind}｜evidence_id=${out.evidence_id}｜evidence_ref=${out.evidence_ref}。收尾时把 evidence_ref 传给 armament_finish 的 evidence_refs。`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_finish',
      host: 'independent',
      description: '结束你已领取的 Armament 意图并上报结论：state=done 时必须给 verdict 和至少一条 evidence_refs（由 armament_record 返回）；state=blocked 时必须给 reason 与 blocked_by；state=exhausted 时给 tried 或 remaining。调用后仪表盘意图状态与时间线会立即更新。',
      parameters: {
        intent_id: { type: 'string', required: true, description: '你已领取的意图 id。' },
        state: { type: 'string', required: true, description: 'done | exhausted | blocked | stopped。' },
        verdict: { type: 'string', description: 'state=done 时必填：confirmed | ruled_out | open_proof_gap。' },
        reason: { type: 'string', description: '结论或原因摘要（中文，建议包含关键证据数据）。' },
        evidence_refs: { type: 'string', description: '证据引用，多个用换行或英文逗号分隔（复制 armament_record 返回的 evidence_ref）。' },
        tried: { type: 'string', description: '已尝试方向/检查，多个用换行分隔（exhausted 时建议至少 2 条）。' },
        remaining: { type: 'string', description: '未解决缺口或后续建议。' },
        blocked_by: { type: 'string', description: 'state=blocked 时的阻塞原因分类或说明。' },
        target: { type: 'string', description: '目标名称；省略则使用当前目标。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        try {
          const agent = workerAgentKey(exec)
          const out = await svc.dshFinish({
            target: args.target,
            intentId: args.intent_id,
            agent,
            state: args.state,
            verdict: args.verdict,
            reason: args.reason,
            evidence: splitList(args.evidence_refs),
            tried: splitList(args.tried),
            remaining: args.remaining,
            blockedBy: args.blocked_by,
            sessionId: sessionIdOf(exec),
          })
          return `已在 Armament 结束意图 ${out.intent_id}（目标 ${out.target}，状态 ${out.state}，结论 ${out.verdict || '无'}，证据数 ${out.evidence_count}）。仪表盘会显示本次收尾与证据。`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })
  }

  if (role === 'router') {
    add({
      name: 'armament_worker_run',
      host: 'independent',
      description: '派生一个 Armament Worker 子代理（preset=armament-worker）执行指定的侦察/分析任务。子代理在独立上下文中运行，完成后其最终结果会自动回送到当前会话。并发容量不足时会返回 ACTIVATION_LIMIT_REACHED 说明。',
      parameters: {
        description: { type: 'string', required: true, description: '3-8 个中文字的任务短标题，用于界面展示。' },
        prompt: { type: 'string', required: true, description: '完整自足的任务说明：目标、意图 id（如有）、允许的动作边界、证据要求与交付格式。子代理看不到当前对话，必须写清楚。' },
        name: { type: 'string', description: '可选子代理名：1-32 位小写字母、数字、连字符，字母开头，不能是 lead。' },
        target: { type: 'string', description: '可选 Armament 目标名称，会写入任务提示。' },
        intent_id: { type: 'string', description: '可选意图 id，会写入任务提示。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        const subagents = ctx.get('subagents') ?? ctx.subagents
        if (!subagents || typeof subagents.startActivation !== 'function') {
          return '启动失败：当前 DSH 组合没有可用的 subagents 服务，无法派生 Worker。'
        }
        const parent = exec?.agent
        if (!parent) return '启动失败：缺少调用代理上下文（exec.agent 为空），无法建立父子关系。'
        const sessionId = sessionIdOf(exec)
        let resolvedTarget = null
        try {
          resolvedTarget = await svc.resolveTarget(args.target, { sessionId })
        } catch {
          resolvedTarget = null
        }
        const targetName = resolvedTarget?.name || args.target || ''
        let intentId = String(args.intent_id || '').trim()
        if (intentId) {
          const running = (svc.listDshWorkers?.(targetName, sessionId) || []).filter(w => w.status === 'running')
          const duplicate = running.find(w => w.intent_id && (
            w.intent_id === intentId || w.intent_id.startsWith(intentId) || intentId.startsWith(w.intent_id)
          ))
          if (duplicate) {
            return `跳过重复派发：意图 ${intentId} 已有运行中的 DSH Worker（${duplicate.name || duplicate.id}）。`
          }
          let snapshot = null
          try {
            snapshot = await svc.snapshot(targetName, { fresh: true, sessionId })
          } catch {
            snapshot = null
          }
          if (snapshot) {
            const found = (snapshot.intents || []).find(i => i.id === intentId || i.id.startsWith(intentId) || intentId.startsWith(i.id))
            if (!found) return `未派发：目标 ${snapshot.target_name || targetName || '当前目标'} 中找不到意图 ${intentId}。`
            const claimable = ['proposed', 'open', 'pending', 'claimable'].includes(String(found.status || '').toLowerCase()) || found.status_cn === '待领取'
            if (!claimable) {
              return `未派发：意图 ${found.id} 当前状态为「${found.status_cn || found.status || '未知'}」，只有“待领取”意图可以派发；如确需重跑，请先在 Armament 侧恢复或新建意图。`
            }
            intentId = found.id
          }
        }
        const contextLines = []
        if (targetName) contextLines.push(`Armament 目标：${targetName}`)
        if (intentId) contextLines.push(`意图 id：${intentId}`)
        const prompt = [
          '你是 DSH Armament Worker 子代理。开始前先用 armament_intent_brief 读取指定意图简报（如未指定意图，先用 armament_status 了解态势），然后完成下面的任务。',
          '回写纪律：任务给了 intent_id 时，第一步必须调用 armament_claim 领取该意图；测试过程中的真实观察与证据用 armament_record（kind=evidence）写入 Armament；全部完成后必须调用 armament_finish 上报 state/verdict/evidence_refs（证据路径直接用 armament_record 返回的 evidence_ref）。这样 Armament 仪表盘才能看到本次 DSH 测试。',
          targetName ? `目标绑定：调用 armament_intent_brief / armament_claim / armament_heartbeat / armament_record / armament_finish 时请显式传入 target="${targetName}"，不要依赖默认目标。` : '',
          '边界：只执行任务说明允许的操作；除 armament_claim / armament_heartbeat / armament_record / armament_finish 外，不要直接修改 Armament 目录；不要读取目标目录中的 .worker_token、.worker-token、.tokens 或其他凭据文件。',
          contextLines.length ? `任务上下文：\n${contextLines.join('\n')}` : '',
          `任务说明：\n${args.prompt}`,
          '完成后用中文返回：结论、已做检查/证据要点（含 armament_record 返回的 evidence_ref）、意图收尾状态与未解决缺口。',
        ].filter(Boolean).join('\n\n')
        try {
          const started = await subagents.startActivation({
            provider: 'spawn',
            label: args.description,
            ...(args.name ? { name: args.name } : {}),
            prompt: [{ type: 'text', text: prompt }],
            parent,
            agentPreset: 'armament-worker',
            maxDepth: 1,
            signal: exec.signal,
            delivery: 'parent',
          })
          const runId = String(started.childId || started.name || '')
          if (runId) {
            svc.registerDshWorker?.({
              childId: runId,
              name: started.name || args.name || runId,
              label: args.description,
              target: targetName,
              intentId,
              sessionId,
            })
            if (started.result && typeof started.result.then === 'function') {
              started.result.then(
                (result) => svc.settleDshWorker?.(runId, { status: 'done', stopReason: result?.stopReason || '' }),
                () => svc.settleDshWorker?.(runId, { status: 'failed', stopReason: 'error' }),
              )
            }
          }
          return `已启动 Armament Worker 子代理：${started.name}（childId=${started.childId}）。它完成时结果会自动回送到当前会话。`
        } catch (error) {
          const code = error?.code ?? error?.name ?? ''
          const message = error?.message ?? String(error)
          if (code === 'ACTIVATION_LIMIT_REACHED' || /ACTIVATION_LIMIT_REACHED|capacity|容量|上限/i.test(message)) {
            return `启动失败：子代理并发容量已满（ACTIVATION_LIMIT_REACHED）。请等待现有子代理完成或减少并行 Worker 后重试。详情：${message}`
          }
          return `启动失败（${code || 'ERROR'}）：${message}`
        }
      },
    })

    add({
      name: 'armament_autodispatch',
      host: 'independent',
      description: '管理当前对话的 Armament 自动派单：status 查看状态；enable 在用户确认后开启（宿主定期检查待领取意图，有空闲并发时自动唤醒本对话派发 Worker）；disable 关闭并删除宿主定时任务。开启/关闭只在用户明确要求时调用。',
      parameters: {
        action: { type: 'string', required: true, description: 'status | enable | disable' },
        target: { type: 'string', description: '目标名称；省略则使用当前对话绑定的项目。' },
        interval_seconds: { type: 'integer', description: '两次自动唤醒之间的最短秒数，60..3600，默认 60。' },
        max_workers: { type: 'integer', description: '自动派发的并发 DSH Worker 上限，1..6，默认 2。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        const manager = svc.autoDispatch
        if (!manager) return '当前插件没有加载自动派单调度器（autoDispatch 不可用）。'
        const action = String(args.action || '').trim().toLowerCase()
        if (!['status', 'enable', 'disable'].includes(action)) {
          throw new Error(errorText(new BridgeError('INVALID_PARAMS', 'action 只允许 status / enable / disable', 400)))
        }
        const sessionId = sessionIdOf(exec)
        if (!sessionId) throw new Error(errorText(new BridgeError('NO_SESSION', '缺少当前对话 id，无法管理自动派单', 400)))
        const intervalSeconds = Number.isFinite(Number(args.interval_seconds))
          ? Math.max(60, Math.min(3600, Math.floor(Number(args.interval_seconds))))
          : 60
        const maxWorkers = Number.isFinite(Number(args.max_workers))
          ? Math.max(1, Math.min(6, Math.floor(Number(args.max_workers))))
          : 2
        try {
          if (action === 'status') {
            const status = await manager.status(sessionId, { withState: true })
            return formatAutoDispatchText(status)
          }
          if (action === 'disable') {
            const status = await manager.disable(sessionId)
            return `已关闭自动派单。\n${formatAutoDispatchText(status)}`
          }
          let targetLabel = args.target || '当前对话绑定的项目'
          try {
            const resolved = await svc.resolveTarget(args.target, { sessionId })
            targetLabel = resolved.name
          } catch {
            // manager.enable() will report the precise resolution error after confirmation.
          }
          const userQuestions = ctx.get('userQuestions') ?? ctx.userQuestions
          if (!userQuestions || typeof userQuestions.ask !== 'function') {
            return '无法发起确认：当前 DSH 没有可用的原生 userQuestions 服务，自动派单未开启。'
          }
          const allowLabel = '开启自动派单'
          const result = await userQuestions.ask({
            questions: [{
              id: 'armament-autodispatch-confirm',
              header: '开启 Armament 自动派单',
              question: `将为当前对话的项目「${targetLabel}」开启自动派单：宿主发现“待领取”意图且并发未满时，会自动唤醒本对话并派生最多 ${maxWorkers} 个 DSH Worker（两次唤醒至少间隔 ${intervalSeconds} 秒）。是否开启？`,
              options: [
                { label: allowLabel, description: '仅对当前对话生效；可随时在对话里要求关闭。' },
                { label: '取消', description: '不创建自动派单任务，不自动派发 Worker。' },
              ],
              multiSelect: false,
            }],
            ...(exec?.agent ? { agent: exec.agent } : {}),
            signal: exec.signal,
          })
          const answer = result?.answers?.find(item => item.id === 'armament-autodispatch-confirm')
          const approved = Array.isArray(answer?.selected) && answer.selected.includes(allowLabel)
          if (!approved) return '用户未批准，未开启自动派单。'
          const status = await manager.enable(sessionId, { target: args.target, intervalSeconds, maxWorkers })
          return `已开启自动派单。\n${formatAutoDispatchText(status)}`
        } catch (error) {
          throw new Error(errorText(error))
        }
      },
    })

    add({
      name: 'armament_action',
      host: 'independent',
      description: '在用户明确批准后执行一次 Armament 控制动作。动作白名单：intent_budget（追加意图预算）、intent_pause（暂停意图）、worker_add（增加 Worker）、planner_remind（提醒 Planner）、mission_update（更新任务合同）。调用时会通过 DSH 原生提问向用户确认，用户拒绝则不执行任何更改。',
      parameters: {
        action: { type: 'string', required: true, description: '白名单动作之一：intent_budget | intent_pause | worker_add | planner_remind | mission_update。' },
        target: { type: 'string', description: '目标名称；省略则使用当前目标。' },
        params: { type: 'string', description: 'JSON 对象字符串。intent_budget 需要 intent_id、extend(1..10000)、可选 reason/resume；intent_pause 需要 intent_id；worker_add 可给 n(1..10)；planner_remind 可给 message；mission_update 给 mission 对象（goals/scope/forbidden/notes）。' },
        reason: { type: 'string', description: '可选操作原因，会写入确认说明和审计日志。' },
      },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args, exec) {
        let prepared
        try {
          const params = parseJsonObject(args.params)
          prepared = await svc.prepareAction({
            target: args.target,
            action: args.action,
            params,
            actor: exec?.agent?.name ?? 'armament-router',
            reason: args.reason ?? '',
            sessionId: sessionIdOf(exec),
          })
        } catch (error) {
          throw new Error(errorText(error))
        }
        const userQuestions = ctx.get('userQuestions') ?? ctx.userQuestions
        if (!userQuestions || typeof userQuestions.ask !== 'function') {
          svc.discardActionRef?.(prepared.ref)
          return '无法发起确认：当前 DSH 没有可用的原生 userQuestions 服务，操作未执行。'
        }
        const allowLabel = '允许执行一次'
        const cancelLabel = '取消'
        let answer
        try {
          const result = await userQuestions.ask({
            questions: [{
              id: 'armament-confirm',
              header: '确认 Armament 控制操作',
              question: `将对目标「${prepared.target}」执行：${prepared.summary}。是否允许执行这一次？`,
              options: [
                { label: allowLabel, description: '仅本次调用有效；执行结果会写入插件审计日志。' },
                { label: cancelLabel, description: '不向 Armament 仪表盘发送任何写请求。' },
              ],
              multiSelect: false,
            }],
            ...(exec?.agent ? { agent: exec.agent } : {}),
            signal: exec.signal,
          })
          answer = result?.answers?.find(item => item.id === 'armament-confirm')
        } catch (error) {
          svc.discardActionRef?.(prepared.ref)
          const message = error?.message ?? String(error)
          return `未能向用户发起确认（${message}），操作未执行。提示：原生提问不可用于子代理会话，请由 Router 主会话发起。`
        }
        const approved = Array.isArray(answer?.selected) && answer.selected.includes(allowLabel)
        if (!approved) {
          svc.discardActionRef?.(prepared.ref)
          return `用户未批准，已取消：${prepared.summary}。未向 Armament 发送任何写请求。`
        }
        try {
          const outcome = await svc.executeActionRef(prepared.ref)
          const payload = JSON.stringify(outcome.result ?? {}).slice(0, 1200)
          return `已执行：${prepared.summary}\nArmament 返回：${payload}`
        } catch (error) {
          return `已获批准但执行失败：${errorText(error)}`
        }
      },
    })
  }

  svc.noteTools?.(role, registered)
}