/**
 * Pure builders for the DSH Armament Worker task prompt.
 *
 * Kept free of DSH runtime imports so the prompt contract can be unit-tested
 * without loading the host. The stable Worker persona lives in
 * cordis.patch.yml; this module only renders the per-dispatch task contract.
 */
import { join as joinPath } from 'node:path'

/** Resolve per-target proxy/capture paths so the Worker never has to search old dirs. */
export function targetRuntimePaths(targetPath, frameworkDir = '') {
  const root = String(targetPath || '').trim()
  if (!root) return null
  const proxyDir = joinPath(root, 'inventory', 'proxy-logs')
  const fw = String(frameworkDir || '').trim()
  return {
    targetPath: root,
    proxyEnvPs1: joinPath(proxyDir, 'proxy-env.ps1'),
    proxyEnvSh: joinPath(proxyDir, 'proxy.env'),
    curlrc: joinPath(proxyDir, 'curlrc'),
    captureScript: fw ? joinPath(fw, 'capture.py') : '',
  }
}

export function splitPromptList(raw) {
  return Array.isArray(raw) ? raw : String(raw ?? '').split(/[\n,，]+/)
}

/** Normalize optional skill names to safe, deduplicated slugs. */
export function normalizeSkillList(raw) {
  const out = []
  for (const item of splitPromptList(raw)) {
    const name = String(item ?? '').trim()
    if (!name) continue
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(name)) continue
    if (!out.includes(name)) out.push(name)
  }
  return out.slice(0, 12)
}

export function buildWorkerTaskPrompt({
  taskPrompt = '',
  intentId = '',
  assignmentId = '',
  assignmentAttemptId = '',
  targetName = '',
  targetRuntime = null,
  permissionNote = '',
  skills = [],
  platform = process.platform,
} = {}) {
  const isWin = platform === 'win32'
  const skillList = normalizeSkillList(skills)
  const contextLines = []
  if (targetName) contextLines.push(`Armament 目标：${targetName}`)
  if (targetRuntime) {
    contextLines.push(`Armament 目标目录：${targetRuntime.targetPath}`)
    contextLines.push(`本目标代理环境（PowerShell）：${targetRuntime.proxyEnvPs1}`)
    contextLines.push(`本目标代理环境（POSIX）：${targetRuntime.proxyEnvSh}`)
    contextLines.push(`本目标 curlrc：${targetRuntime.curlrc}`)
    if (targetRuntime.captureScript) contextLines.push(`capture.py：${targetRuntime.captureScript}`)
  }
  if (intentId) contextLines.push(`意图 id：${intentId}`)
  if (assignmentId) contextLines.push(`派单 assignment_id：${assignmentId}（已由 Planner 原子占用，移出待领取池；fencing_token 不在提示词里，由 armament_attach 返回）`)
  if (assignmentAttemptId) contextLines.push(`派单 attempt_id（对照用）：${assignmentAttemptId}`)
  if (permissionNote) contextLines.push(permissionNote)

  const proxyEnvPs1 = targetRuntime?.proxyEnvPs1 || '<目标目录>\\inventory\\proxy-logs\\proxy-env.ps1'
  const proxyEnvSh = targetRuntime?.proxyEnvSh || '<目标目录>/inventory/proxy-logs/proxy.env'
  const curlrcPath = targetRuntime?.curlrc || (isWin ? '<目标目录>\\inventory\\proxy-logs\\curlrc' : '<目标目录>/inventory/proxy-logs/curlrc')
  const captureScript = targetRuntime?.captureScript || (isWin ? '<framework>\\capture.py' : '<framework>/capture.py')
  const targetPathLabel = targetRuntime?.targetPath || '<T>'

  const preflightExample = '调用 armament_exec(script="printf ok > /tmp/arm-preflight.txt && cat /tmp/arm-preflight.txt && rm -f /tmp/arm-preflight.txt") 验证便携 bash 与临时文件读写'

  const skillLine = skillList.length
    ? `必读技能（开始测试前必须逐个调用 skill 工具加载，禁止用文件搜索/旧工具在磁盘上搜索 SKILL.md）：${skillList.map(n => `\`${n}\``).join('、')}。`
    : '技能加载：开始测试前按任务说明调用 skill 工具加载相关技能；不要用文件搜索/旧工具在磁盘上搜索 SKILL.md。'

  const outboundTarget = `本任务目标目录：${targetPathLabel}；代理/采集辅助路径：${isWin ? proxyEnvPs1 : proxyEnvSh}、${curlrcPath}、capture.py=${captureScript}（仅排查用，正常发包不需要手动加载）`
  const outboundLine = `执行方式（portable）：所有 shell 命令统一通过 armament_exec(script="...") 执行（POSIX bash；不要用 pwsh 或裸 shell 直接访问目标）。armament_exec 会自动设置工作目录、注入当前项目 mproxy 代理与 CA，并自动为请求加上 X-APF-Intent / X-APF-Attempt / X-APF-Fencing 三个租约头（curl 临时 curlrc 与 Python requests 均已自动处理）；因此 curl 直接写 \`curl -sS http://...\` 即可，不要手动 source proxy-env，不要使用 \`curl -q\`（会跳过自动注入配置）、\`--noproxy\`、\`-NoProxy\`、\`unset HTTP_PROXY\` 或 \`NO_PROXY=*\`。${outboundTarget}。attach 前 armament_exec 仅用于本地自检，目标请求会被 mproxy 以 409 拒绝；DSH 原生 web_fetch 无法走 mproxy，访问目标范围 URL 会被插件出站闸门直接拒绝。被 mproxy 返回 409 FENCING_REQUIRED/STALE_LEASE 时不要重试旧请求：未 attach 先完成 attach；已是旧派单 token 则停止并报告 Planner 等待显式 requeue，绝不能自行 claim 重领。`

  const targetBindingLine = targetName
    ? `目标绑定：本次派单目标已由系统绑定为「${targetName}」。armament_status / armament_intent_brief / armament_attach / armament_heartbeat / armament_record / armament_finish 均可省略 target（自动使用本次派单目标）；如显式传入 target，必须等于本次派单目标，否则会被拒绝（TARGET_SCOPE_MISMATCH）。`
    : '目标绑定：托管 Worker 的调用目标以本次派单记录为准；如显式传入 target，必须与派单记录一致，否则会被拒绝（TARGET_SCOPE_MISMATCH）。'

  const lines = [
    '你是 DSH Armament Worker 子代理。开始前先调用 armament_intent_brief 读取分配给你的意图简报，并完成必读技能加载（不要用文件搜索在磁盘上搜索 SKILL.md），然后完成下面的任务。',
    skillLine,
    `第一步强制自检：${preflightExample}。成功则调用 armament_preflight(ok=true${intentId ? `, intent_id="${intentId}"` : ''})；若命令执行工具不可用/报错，调用 armament_preflight(ok=false, detail="报错摘要"${intentId ? `, intent_id="${intentId}"` : ''}) 并立即结束；不要调用 armament_claim。`,
    `回写纪律：自检通过后，第二步必须调用 armament_attach(intent_id="${intentId}", assignment_id="${assignmentId}"${targetName ? `, target="${targetName}"` : ''}) 绑定 Planner 的派单（禁止调用 armament_claim，DSH Worker 不允许自行 claim/抢单；不要用别的 assignment_id）。attach 会返回本次派单的 attempt_id 与 fencing_token 并启动自动心跳（每 60 秒，无需手动 heartbeat；正常收尾调用 armament_finish）；未 attach 前不允许发任何目标请求。之后统一用 armament_exec 执行命令并发送测试请求（代理、CA、三租约头自动注入，无需手动处理）；配额唯一扣减来源是 mproxy 旁路记录的实际流量（used_actual），插件按可见工具调用自动估算的请求数只记入 used_reported（不扣配额，仅作对照和漏记提示），可用 armament_note_usage 补记脚本估算但不要用它替代旁路。测试过程中的真实观察与证据用 armament_record（kind=evidence）写入 Armament；发现真实漏洞时再调用 armament_record（kind=finding），data 中给 category、severity、endpoint 与 evidence（前面拿到的 evidence_ref），并用 segments 字段给三段证据 {"entry":"入口/参数/认证上下文","controllability":"可控输入与复现差分","sink":"实际影响/响应证据"}，把发现写成待复核候选并进入控制台漏洞列表（服务端会按 METHOD+path+category 自动去重合并，merged=true 表示已并入已有候选）。DSH 默认漏洞标准要求三段证据齐全、证据文件真实存在且等级不低于 low 才标记可报告；缺段就会停在待补证，不能只写推测。全部完成后必须调用 armament_finish 上报 state/verdict/evidence_refs 与 summary（证据路径直接用 armament_record 返回的 evidence_ref）。这样 Armament 仪表盘才能看到本次 DSH 测试。`,
    outboundLine,
    targetBindingLine,
    '边界：只执行任务说明允许的操作；除 armament_attach / armament_record / armament_finish 外，不要直接修改 Armament 目录；不要读取目标目录中的 .worker_token、.worker-token、.tokens 或其他凭据文件。',
    contextLines.length ? `任务上下文：\n${contextLines.join('\n')}` : '',
    `任务说明：\n${taskPrompt}`,
    '完成后用中文返回：结论、已做检查/证据要点（含 armament_record 返回的 evidence_ref）、意图收尾状态与未解决缺口。',
  ]
  return lines.filter(Boolean).join('\n\n')
}