/**
 * worker_guidance.js —— Worker 侧 mproxy/硬闸错误码可操作指引（纯函数、零运行时依赖）。
 *
 * 约定：
 * - 所有输出使用中文与正确拼写 actionRef（绝不出现下划线误拼）；
 * - 指引明确告诉 Worker 下一步做什么（停、退避、attach、核对 scope、调 armament_finish），
 *   并明确禁止绕过 mproxy 直连或改请求头绕过拦截；
 * - guidanceFromText 只识别已知硬闸错误码（或 X-APF-Guard 响应头），避免把普通业务 JSON 误报为拦截。
 */

const KNOWN_GUARD_CODES = new Set([
  'SCOPE', 'SCOPE_POLICY', 'SCOPE_POLICY_DENIED', 'SCOPE_CONTROL_PORT', 'METHOD',
  'INTENT_SCOPE', 'SCOPE_ROLLBACK', 'INTENT_BUDGET_EXCEEDED', 'LEASE_EXPIRED',
  'STALE_LEASE', 'ASSIGNMENT_STALE', 'FENCING_REQUIRED', 'LEASE_SIG_INVALID',
  'LEASE_EPOCH_ROLLBACK', 'INTENT_PAUSED', 'RATE', 'BUDGET_BUSY', 'KILL_SWITCH',
  'SCOPE_CHANGE_NEEDS_GRANT', 'ACTION_REF_REQUIRED', 'ACTION_REF_INVALID',
  'ACTION_REF_USED', 'ACTION_REF_EXPIRED', 'ACTION_REF_HASH_MISMATCH',
  'LEASE_REVOKED',
  'GUARD_INTERNAL_ERROR',
  'CAMPAIGN_STATE_UNAVAILABLE',
  'CAMPAIGN_STOPPED',
  'PAUSED_TIME',
  'STALE',
])

function cleanAction(raw) {
  const a = String(raw || '').trim()
  return ['none', 'reattach', 'backoff', 'request_budget', 'stop'].includes(a) ? a : 'none'
}

export function guidanceForGuardBlock(info = {}) {
  const code = String(info?.code || '').trim().toUpperCase()
  const action = cleanAction(info?.action)
  const raNum = Number(info?.retry_after)
  const retryAfter = Number.isFinite(raNum) && raNum >= 0 ? raNum : 1

  let out = ''
  switch (code) {
    case 'SCOPE':
    case 'INTENT_SCOPE':
      out = code === 'INTENT_SCOPE'
        ? '当前请求超出本派单 intent_scope 的收窄授权范围：请先调用 armament_status 或 armament_intent_brief 核对本意图允许的路径，只在本意图范围内发包；需要更大范围由 Planner 重新派单。禁止绕过 mproxy 直连目标或使用 --noproxy 绕过拦截。'
        : '当前请求超出项目授权范围（scope）：请先调用 armament_status 核对当前授权端点与路径，只在授权范围内发包。禁止绕过 mproxy 直连目标或使用 --noproxy 绕过拦截。'
      break
    case 'SCOPE_POLICY':
    case 'SCOPE_POLICY_DENIED':
      out = '请求被 host_policy（授权路径/方法策略）拦截：请核对 scope 中该端点的 host_policy 与 include_paths 路径规则，改用授权路径范围内请求或只读方法，不要绕过代理。'
      break
    case 'SCOPE_CONTROL_PORT':
      out = '目标端口属于控制面保留端口，禁止经代理或直连访问：请只向授权 scope 内的业务端口发包。'
      break
    case 'METHOD':
      out = 'HTTP 方法不在当前 scope 允许的 allowed_methods 内：默认只允许只读方法（GET/HEAD/OPTIONS）。如需写方法请先向用户/Planner 申请 Grant 授权（Scope Grant），未获批前请改用只读方式验证。'
      break
    case 'SCOPE_ROLLBACK':
      out = 'scope.json 完整性校验未通过（疑似手工篡改或旧版本回滚）：请立即停止发包并报告 Planner/用户，由授权流程重新签发合法 scope，切勿手工修改 scope.json 或绕过 mproxy。'
      break
    case 'INTENT_BUDGET_EXCEEDED':
      out = '配额耗尽：当前 intent 预算已用完，请立即停止对该目标的一切发包与重试，调用 armament_finish 结束当前意图并如实报告预算耗尽原因，等待 Planner 申请追加预算后另行派单。'
      break
    case 'LEASE_EXPIRED':
    case 'LEASE_SIG_INVALID':
      out = '租约已过期或租约签名校验失败：请重新调用 armament_attach 重新挂载/续租当前派单（reattach）；若重新挂载仍失败，停止发包并联系 Planner。'
      break
    case 'FENCING_REQUIRED':
    case 'LEASE_REVOKED':
      out = '租约/派单绑定已失效（fencing 或租约吊销）：若派单已被 Planner 关闭或过期，不要反复重试 attach，应调用 armament_finish（或 release）结束当前执行并报告 Planner；仅当插件明确提示可重新 attach 且 armament_attach 可用时，允许重试一次 armament_attach。'
      break
    case 'GUARD_INTERNAL_ERROR':
    case 'CAMPAIGN_STATE_UNAVAILABLE':
      out = 'mproxy 保护性拒绝（fail-closed，守卫内部状态或 campaign 状态暂不可用，HTTP 503）：这不是目标业务响应，不要绕过代理直连目标，也不要盲目连发重试，请报告 Planner 检查代理进程与配置文件/scope 完整性。'
      break
    case 'CAMPAIGN_STOPPED':
    case 'PAUSED_TIME':
    case 'STALE':
      out = 'campaign 状态已停止、暂停（PAUSED_TIME）或时间窗过期（STALE）：请立即停止对目标发包并报告 Planner，通过 armament_status 核实 campaign 状态与窗口后再决定是否继续。'
      break
    case 'STALE_LEASE':
      out = '当前派单已过期或为旧派单（assignment stale）：不要继续使用旧 assignment_id / 旧 token 重试，也不要自行 claim。请停止当前请求，先调用 armament_attach 复核派单状态或报告 Planner 处理。'
      break
    case 'ASSIGNMENT_STALE':
    case 'LEASE_EPOCH_ROLLBACK':
      out = '派单 assignment 已失效或版本回退：请停止发包，调用 armament_attach 复核派单状态或联系 Planner 重新派单（重派）；在拿到新 assignment_id 前不要重试请求。'
      break
    case 'FENCING_REQUIRED':
      out = '请求缺少有效租约/fencing 绑定：尚未 attach 请先调用 armament_attach 完成绑定；若是旧派单被拒绝则停止并报告 Planner，切勿删掉请求头直连。'
      break
    case 'INTENT_PAUSED':
      out = '当前意图已被暂停：请停止对该目标发包，使用 armament_intent_brief 或 armament_status 查看暂停原因，等待 Planner 恢复或另行派单，不要继续重试。'
      break
    case 'KILL_SWITCH':
      out = '项目急停开关 kill_switch 已开启：立即停止所有目标请求并调用 armament_finish 说明情况，等待用户解除急停后再由 Planner 派单。'
      break
    case 'RATE':
      out = `触发目标 host 限速（RATE）：请退避等待约 ${retryAfter} 秒后再重试（backoff），降低并发与发包频率，保持走 mproxy 通道，切勿直连绕过限速。`
      break
    case 'BUDGET_BUSY':
      out = `预算锁暂时繁忙：请退避 ${retryAfter} 秒后重试（backoff），保持请求归因头不变，不要绕过代理。`
      break
    case 'SCOPE_CHANGE_NEEDS_GRANT':
      out = '修改/放宽授权范围需要 Scope Grant 审批：请通过 armament_action 发起变更，引导用户在确认弹窗中确认（或在面板 confirm:true 审批）换取 actionRef 后再执行，切勿直接改 scope.json 或绕过审批。'
      break
    case 'ACTION_REF_REQUIRED':
      out = '该操作需要一次性 actionRef 审批凭据：请先调用 armament_action 申请并让用户确认以生成 actionRef，再凭该 actionRef 执行；不能凭空构造或重复使用。'
      break
    case 'ACTION_REF_INVALID':
    case 'ACTION_REF_HASH_MISMATCH':
      out = 'actionRef 凭据无效或绑定的请求内容不匹配：请重新调用 armament_action 发起操作，由用户确认后生成与本次 payload 一致的新 actionRef。'
      break
    case 'ACTION_REF_USED':
      out = 'actionRef 一次性凭据已被使用（不可重放）：如需再次执行相同操作，请重新调用 armament_action 并请用户重新确认生成新的 actionRef。'
      break
    case 'ACTION_REF_EXPIRED':
      out = 'actionRef 凭据已过期（TTL 不超过 300 秒）：请重新调用 armament_action 申请新的 actionRef 并让用户确认后再执行。'
      break
    default:
      break
  }

  if (!out) {
    if (action === 'request_budget') {
      out = '当前请求因配额/预算被拒：请立即停止重试并调用 armament_finish 报告 Planner 追加预算。'
    } else if (action === 'backoff') {
      out = `当前请求触发退避：请等待约 ${retryAfter} 秒后重试（backoff），保持 mproxy 代理通道。`
    } else if (action === 'reattach') {
      out = '当前租约/绑定不可用：请先调用 armament_attach 重新挂载（reattach）后再试，切勿绕过代理。'
    } else if (action === 'stop') {
      out = '当前请求被硬闸终止性拒绝：请停止重试并报告 Planner，通过 armament_status 核对状态后再决定下一步。'
    } else {
      out = '当前请求被旁路硬闸拦截：请按返回的 reason/fix 修正请求或核对授权范围，不要绕过 mproxy 直连目标。'
    }
  }

  // 最终兜底：绝不泄漏下划线误拼
  return String(out).split('action_ref').join('actionRef')
}

export function guidanceFromText(text) {
  if (text && typeof text === 'object' && typeof text.code === 'string') {
    return KNOWN_GUARD_CODES.has(text.code.toUpperCase()) ? guidanceForGuardBlock(text) : ''
  }
  const s = String(text ?? '')
  if (!s || s.length < 8) return ''

  let headerCode = ''
  const hm = s.match(/X-APF-Guard:\s*([A-Za-z0-9_]+)/i)
  if (hm) headerCode = hm[1].toUpperCase()

  // 提取文本中扁平的 JSON 拦截对象（mproxy block_body 无嵌套大括号）
  const re = /\{[^{}]{0,4000}"code"\s*:\s*"[A-Za-z0-9_]+"[^{}]{0,4000}\}/g
  let m
  let parsedHit = null
  while ((m = re.exec(s)) !== null) {
    try {
      const obj = JSON.parse(m[0])
      if (obj && typeof obj.code === 'string') {
        const c = obj.code.toUpperCase()
        if (KNOWN_GUARD_CODES.has(c) || (headerCode && c === headerCode)) {
          parsedHit = {
            code: c,
            status: obj.status,
            action: obj.action,
            retry_after: obj.retry_after,
          }
          break
        }
      }
    } catch {
      // 跳过非合法 JSON 片段继续匹配
    }
  }

  if (parsedHit) return guidanceForGuardBlock(parsedHit)
  if (headerCode && KNOWN_GUARD_CODES.has(headerCode)) {
    return guidanceForGuardBlock({ code: headerCode })
  }
  return ''
}
