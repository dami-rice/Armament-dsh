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

  const preflightExample = isWin
    ? "先用你的命令执行工具（pwsh）直接读写一个临时文件：Set-Content -LiteralPath (Join-Path $env:TEMP 'arm-preflight.txt') -Value ok; Get-Content -LiteralPath (Join-Path $env:TEMP 'arm-preflight.txt'); Remove-Item -LiteralPath (Join-Path $env:TEMP 'arm-preflight.txt') -Force"
    : '先用你的命令执行工具（bash）直接读写一个临时文件：printf ok > "${TMPDIR:-/tmp}/arm-preflight.txt" && cat "${TMPDIR:-/tmp}/arm-preflight.txt" && rm -f "${TMPDIR:-/tmp}/arm-preflight.txt"'

  const skillLine = skillList.length
    ? `必读技能（开始测试前必须逐个调用 skill 工具加载，禁止用 glob/pwsh 搜索 SKILL.md）：${skillList.map(n => `\`${n}\``).join('、')}。`
    : '技能加载：开始测试前按任务说明调用 skill 工具加载相关技能；不要用 glob/pwsh 在磁盘上搜索 SKILL.md。'

  const outboundTarget = `本任务目标目录：${targetPathLabel}；代理环境：${isWin ? proxyEnvPs1 : proxyEnvSh}；PowerShell 代理环境：${proxyEnvPs1}；POSIX 代理环境：${proxyEnvSh}；curlrc：${curlrcPath}；capture.py：${captureScript}`
  const outboundLine = isWin
    ? `出站硬规则（WP-1）：所有发往目标的 HTTP 必须经 mproxy，且每条请求带 X-APF-Intent、X-APF-Attempt、X-APF-Fencing 三个请求头（armament_attach 返回 attempt_id 与 fencing_token）。${outboundTarget}。每条 pwsh 命令内先加载本项目代理环境（PowerShell：. "${proxyEnvPs1}"）或统一用 python "${captureScript}" --target "${targetPathLabel}" run -- <命令>；多项目并行时 curl 必须用 curl -q（首参数禁用全局 _curlrc）并加载本项目 proxy-env，或 curl -q -K "${curlrcPath}"，禁止依赖全局 _curlrc/其他项目代理端口；禁止 --noproxy '*' / -NoProxy / 清空代理变量。DSH 原生 web_fetch 无法走 mproxy，访问目标范围 URL 会被插件出站闸门直接拒绝；目标请求请用 pwsh + proxy-env / capture.py run 发送。Windows 下调用 Python 用参数数组或 PowerShell 调用并设 PYTHONUTF8=1，不要拼接含中文用户名的 cmd 命令串。被 mproxy 返回 409 FENCING_REQUIRED/STALE_LEASE 时不要重试旧请求：未 attach 先完成 attach；已是旧派单 token 则停止并报告 Planner 等待显式 requeue，绝不能自行 claim 重领。`
    : `出站硬规则（WP-1）：所有发往目标的 HTTP 必须经 mproxy，且每条请求带 X-APF-Intent、X-APF-Attempt、X-APF-Fencing 三个请求头（armament_attach 返回 attempt_id 与 fencing_token）。${outboundTarget}。每条 bash 命令内先加载本项目代理环境（POSIX：. "${proxyEnvSh}"）或统一用 python3 "${captureScript}" --target "${targetPathLabel}" run -- <命令>；多项目并行时 curl 必须用 curl -q（首参数禁用全局 _curlrc）并加载本项目 proxy-env，或 curl -q -K "${curlrcPath}"，禁止依赖全局 _curlrc/其他项目代理端口；禁止 --noproxy '*' / -NoProxy / 清空代理变量。DSH 原生 web_fetch 无法走 mproxy，访问目标范围 URL 会被插件出站闸门直接拒绝；目标请求请用 bash + proxy-env / capture.py run 发送。被 mproxy 返回 409 FENCING_REQUIRED/STALE_LEASE 时不要重试旧请求：未 attach 先完成 attach；已是旧派单 token 则停止并报告 Planner 等待显式 requeue，绝不能自行 claim 重领。`

  const targetBindingLine = targetName
    ? `目标绑定：本次派单目标已由系统绑定为「${targetName}」。armament_status / armament_intent_brief / armament_attach / armament_heartbeat / armament_record / armament_finish 均可省略 target（自动使用本次派单目标）；如显式传入 target，必须等于本次派单目标，否则会被拒绝（TARGET_SCOPE_MISMATCH）。`
    : '目标绑定：托管 Worker 的调用目标以本次派单记录为准；如显式传入 target，必须与派单记录一致，否则会被拒绝（TARGET_SCOPE_MISMATCH）。'

  const lines = [
    '你是 DSH Armament Worker 子代理。开始前先调用 armament_intent_brief 读取分配给你的意图简报，并完成必读技能加载（不要用 glob/pwsh 在磁盘上搜索 SKILL.md），然后完成下面的任务。',
    skillLine,
    `第一步强制自检：${preflightExample}。成功则调用 armament_preflight(ok=true${intentId ? `, intent_id="${intentId}"` : ''})；若命令执行工具不可用/报错，调用 armament_preflight(ok=false, detail="报错摘要"${intentId ? `, intent_id="${intentId}"` : ''}) 并立即结束；不要调用 armament_claim。`,
    `回写纪律：自检通过后，第二步必须调用 armament_attach(intent_id="${intentId}", assignment_id="${assignmentId}"${targetName ? `, target="${targetName}"` : ''}) 绑定 Planner 的派单（禁止调用 armament_claim，DSH Worker 不允许自行 claim/抢单；不要用别的 assignment_id）。attach 会返回本次派单的 attempt_id 与 fencing_token 并启动自动心跳（每 60 秒，无需手动 heartbeat；正常收尾调用 armament_finish）；未 attach 前不允许发任何目标请求。测试时先用 armament_intent_brief / 已加载技能确认本任务要求的代理与发包规则；配额唯一扣减来源是 mproxy 旁路记录的实际流量（used_actual），必须确保发包请求走 mproxy 并带 X-APF-Intent/X-APF-Attempt/X-APF-Fencing；插件按可见工具调用自动估算的请求数只记入 used_reported（不扣配额，仅作对照和漏记提示），可用 armament_note_usage 补记脚本估算但不要用它替代旁路。测试过程中的真实观察与证据用 armament_record（kind=evidence）写入 Armament；发现真实漏洞时再调用 armament_record（kind=finding），data 中给 category、severity、endpoint 与 evidence（前面拿到的 evidence_ref），并用 segments 字段给三段证据 {"entry":"入口/参数/认证上下文","controllability":"可控输入与复现差分","sink":"实际影响/响应证据"}，把发现写成待复核候选并进入控制台漏洞列表（服务端会按 METHOD+path+category 自动去重合并，merged=true 表示已并入已有候选）。DSH 默认漏洞标准要求三段证据齐全、证据文件真实存在且等级不低于 low 才标记可报告；缺段就会停在待补证，不能只写推测。全部完成后必须调用 armament_finish 上报 state/verdict/evidence_refs 与 summary（证据路径直接用 armament_record 返回的 evidence_ref）。这样 Armament 仪表盘才能看到本次 DSH 测试。`,
    outboundLine,
    targetBindingLine,
    '边界：只执行任务说明允许的操作；除 armament_attach / armament_record / armament_finish 外，不要直接修改 Armament 目录；不要读取目标目录中的 .worker_token、.worker-token、.tokens 或其他凭据文件。',
    contextLines.length ? `任务上下文：\n${contextLines.join('\n')}` : '',
    `任务说明：\n${taskPrompt}`,
    '完成后用中文返回：结论、已做检查/证据要点（含 armament_record 返回的 evidence_ref）、意图收尾状态与未解决缺口。',
  ]
  return lines.filter(Boolean).join('\n\n')
}