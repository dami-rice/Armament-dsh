/**
 * Pure builders for the DSH Armament Worker task prompt.
 *
 * Kept free of DSH runtime imports so the prompt contract can be unit-tested
 * without loading the host. The stable Worker persona lives in
 * cordis.patch.yml; this module only renders the per-dispatch task contract.
 */
import { join as joinPath } from 'node:path'

// <AUTO-GEN:EXEC_RULES>
// @generated-file-sha256: bc00b811448cedc4717dd186a7b0b6e4247785c64ee55edb168da6379d262fb9
export const MANAGED_EXEC_RULES_B3 = "## 统一出站执行与边界规则（B3 单一真源）\n\n### 1. 唯一发包通道：armament_exec 与 mproxy\n- 所有 shell 命令与目标请求统一通过 `armament_exec(script=\"...\")` 执行（POSIX bash，工作目录默认为目标目录）。不要直接用宿主 pwsh、原生 PowerShell 或未注入代理的 shell 访问目标；DSH 原生 `web_fetch` 无法走 mproxy，访问目标范围 URL 会被出站闸门拒绝。\n- 出站默认走当前项目 mproxy（进程内 `HTTP_PROXY` / `HTTPS_PROXY` / `http_proxy` 与 `CURL_HOME` 指向的临时 curlrc 已由执行器自动注入），默认不安装系统代理/PAC 钩子。禁止手动 source 代理环境脚本（禁止加载 `proxy-env.ps1`）、禁止使用 `--noproxy` / `-NoProxy` / `NO_PROXY=*` / 清空 `HTTP_PROXY` 或跳过配置注入的参数绕过代理。\n- 租约三头（`X-APF-Intent` / `X-APF-Attempt` / `X-APF-Fencing`）由执行器自动注入（curl 走临时 curlrc，Python `requests` / `urllib` / `httpx` 走 `http_lease` 自动合并）；正常 curl 直接写 `curl -sS http://...` 即可，无需手写 `-H` 三头。手动调用脚本时也不要覆盖或伪造这三头。\n\n### 2. 启动自检与 attach 顺序\n1. 第一步本地自检（attach 前目标请求会被 mproxy 以 409 拒绝，属预期）：在 `armament_exec` 内执行临时文件 `mktemp` 读写（例如 `P=$(mktemp \"${TMPDIR:-/tmp}/apf-pf.XXXXXX\") && printf ok > \"$P\" && cat \"$P\" && rm -f \"$P\"`），并可用 `curl -sS -m 8 http://apf-control.internal/__selfcheck` 检查 mproxy 是否为本目标实例（自检响应不含上游流量、不计配额）。自检成功调用 `armament_preflight(ok=true)`，失败调用 `armament_preflight(ok=false, detail=\"报错摘要\")` 并结束。\n2. 第二步绑定派单：调用 `armament_attach(intent_id=..., assignment_id=...)` 绑定 Planner 派单（禁止调用 `armament_claim` 自行抢单或重领）。attach 返回 `attempt_id` 与 `fencing_token`（由工具内部自动持有注入，Worker 不要打印、落盘证据或外传）。派单无 TTL 租约，插件每 60 秒自动心跳，正常收尾必须调用 `armament_finish`。\n3. 目标绑定：托管 Worker 可省略工具 `target` 参数（自动使用派单目标）；显式传入必须等于派单目标，否则返回 `TARGET_SCOPE_MISMATCH`。不要在脚本里读取 `.worker_token`、`.tokens` 等凭据文件，不要直接改 Armament 数据目录文件（统一走宿主工具回写）。\n\n### 3. 方法、Scope 与预算边界（与 Scope Grant 机制对齐）\n- 默认仅允许只读 GET/HEAD/OPTIONS；写/上传/删除与扩大 hosts 需 Scope Grant 授权。不要把「面板自动派发」理解为默认可写；是否放行以 mproxy `guard` 实时裁决与当前有效 Scope Grant 为准。\n- 需要扩大 hosts/端口、增加写方法或突破预算时：说明业务理由并申请 Grant（需要人工审批的在面板确认），获批后使用返回的一次性 `actionRef` 凭据执行对应动作（注意正确拼写为 `actionRef`，不是下划线变体），`actionRef` 不得写进证据正文或跨动作复用。\n- 计量口径：`used_actual` 以 mproxy 旁路捕获的实际目标流量为准（唯一扣减配额口径）；`used_reported` 是插件按可见工具调用估算的对照值，不扣配额。脚本内部批量请求同样经 mproxy 自动按实际请求数计量。\n\n### 4. 拦截与错误码处理通则\n遇到拦截先看响应 JSON 的 `code`、`action`、`retry_after` 字段与 `X-APF-Guard` 头（`armament_exec` 也会附带处理指引），严格按 `code` 对应动作执行，禁止绕过代理直连或盲目重试：\n- 配额类（如 `INTENT_BUDGET_EXCEEDED`）：立即停止一切目标请求，调用 `armament_finish`（或向 Planner 报告）申请追加预算，不要换工具或换路径继续打。\n- Scope / 方法类（如 `SCOPE_POLICY_DENIED`、`SCOPE` 越界、`METHOD_DENIED` / `METHOD` 不允许）：停止该 host 或该方法测试；确需继续先申请对应 Scope Grant，不得换编码/改头伪造绕过授权边界。\n- 租约与栅栏类（`LEASE_EXPIRED`、`MISSING_LEASE_HEADERS`）：重新 `armament_attach` 核对当前有效派单；`FENCING_REQUIRED` 按 `action` 提示处理（未 attach 先 attach）；`STALE_LEASE` / `FENCING_MISMATCH` 说明派单已换代或隔离，必须停止旧 token 请求并报告 Planner 等待显式 requeue。\n- 速率/并发类（`BUDGET_BUSY` 等）：按 `retry_after` 秒数退避后重试，不并发硬冲。\n- 浏览器场景票据：需要真实浏览器访问目标时，通过服务接口 `createBrowserSession` 创建带一次性会话票据的隔离浏览器（票据自动注入扩展，URL 不携带令牌，mproxy 兑换票据后按当前实时租约与 scope 裁决；票据过期返回票据失效码，不直接放行也不写污染账本）。\n\n## 常见错误码与标准处理表（action 机读对照）\n\n拦截响应与 `armament_exec` 输出中的 `code`、`action`、`retry_after` 以本表为第一解释口径（与 mproxy `guard` 实时裁决一致）。允许 `action` 枚举仅 5 个：`none`（无需专门处理）、`reattach`（重新 attach 或核对当前派单绑定）、`backoff`（按 `retry_after` 退避后重试）、`request_budget`（停止发包并申请追加预算/Grant）、`stop`（停止该方向并报告，禁止自行绕过或重试旧凭据）。\n\n| code | action | retry_after 建议 | 说明与操作要点 |\n| --- | --- | --- | --- |\n| INTENT_BUDGET_EXCEEDED | request_budget | 0 | 意图实际流量配额耗尽；立即停止一切目标请求，向 Planner/面板申请追加预算，收尾调用 `armament_finish` |\n| BUDGET_BUSY | backoff | 5 | 意图或目标配额并发结算忙/速率窗口排队；按 `retry_after` 秒退避，勿并发重刷 |\n| SCOPE_POLICY_DENIED | stop | 0 | 目标 host/端口/路径超出当前 scope 策略；停止该地址，核对简报，确需测试先申请 Scope Grant（需人工确认的在面板操作） |\n| SCOPE_INVALID | stop | 0 | scope 参数或结构不合法；核对 target 与 scope 定义，不要尝试编码变形绕过 |\n| SCOPE_MISSING | stop | 0 | 缺少有效 scope；先确认项目 scope 已初始化并绑定正确 target |\n| SCOPE_CHANGE_NEEDS_GRANT | request_budget | 0 | 修改/扩大 scope（hosts 或方法）需要有效 Scope Grant；走审批后携带一次性 `actionRef` 执行 |\n| METHOD_DENIED | stop | 0 | HTTP 方法不被当前 scope 允许（默认仅 GET/HEAD/OPTIONS）；不要换方法绕过，写方法须 Scope Grant 授权 |\n| CONNECT_METHOD_DENIED | stop | 0 | CONNECT 隧道目标或方法被拦截；仅允许策略内隧道，勿尝试非授权 CONNECT 直连 |\n| LEASE_EXPIRED | reattach | 0 | 当前租约已过期；重新调用 `armament_attach` 绑定有效派单后再经 `armament_exec` 发包 |\n| LEASE_REVOKED | stop | 0 | 租约/派单已被撤销；停止该派单所有目标流量并报告 Planner，等待新派单 |\n| MISSING_LEASE_HEADERS | reattach | 0 | 请求缺少有效租约头；检查是否绕过 `armament_exec` 或手动破坏了自动注入，重新 attach 并统一走 `armament_exec` |\n| FENCING_REQUIRED | reattach | 0 | 当前请求缺 fencing 凭据（常见于 attach 前访问目标）；先完成 `armament_attach`，自检请用 `apf-control.internal/__selfcheck` |\n| FENCING_MISMATCH | stop | 0 | fencing token 与当前派单代次不符（旧派单）；禁止重试旧 token，报告 Planner 等待显式 requeue |\n| STALE_LEASE | stop | 0 | 过期/陈旧派单租约；旧派单不得继续发请求，等 Planner requeue 生成新代次后再绑定 |\n| FENCING_TOKEN_UNAVAILABLE | reattach | 0 | 本地租约凭据暂不可用；先重新 attach 恢复绑定状态，仍失败则报告 Planner |\n| INTENT_PAUSED | backoff | 15 | 意图处于暂停状态；暂停目标请求，按 `retry_after` 或 Planner 通知恢复后再继续 |\n| PAUSED_CHANNEL | backoff | 15 | 目标通道/项目临时暂停；不要绕开暂停直连，按恢复通知或退避后继续 |\n| TARGET_SCOPE_MISMATCH | stop | 0 | 工具显式传入的 target 与本次派单绑定目标不一致；省略 target 自动用派单目标，或改成完全一致的目标名 |\n| TARGET_OUTSIDE_WORKSPACE | stop | 0 | target 路径不在允许工作区根下；使用项目库内合法目标目录，不要把目录放到系统路径 |\n\n补充说明：`SCOPE` 与 `METHOD` 在 `guard` 响应里可能作为策略阶段标识（`X-APF-Guard` 头/阶段字段）或上述具体 `code` 前缀出现；判断处理方式时以 JSON `code` 列精确匹配上表，查不到精确 `code` 时按对应 `SCOPE*`/`METHOD*` 的 `stop` 原则先停手并核对授权。浏览器会话票据相关失败（如票据过期/被撤销导致的非 2xx）不会写入目标流量账本；需通过服务重新签发会话票据（不要改用 curl 绕开浏览器会话限制）。"
// </AUTO-GEN:EXEC_RULES>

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

  const proxyEnvPs1 = targetRuntime?.proxyEnvPs1 || (isWin ? joinPath('<目标目录>', 'inventory', 'proxy-logs', 'proxy-env.ps1') : joinPath('<目标目录>', 'inventory', 'proxy-logs', 'proxy.env'))
  const proxyEnvSh = targetRuntime?.proxyEnvSh || '<目标目录>/inventory/proxy-logs/proxy.env'
  const curlrcPath = targetRuntime?.curlrc || (isWin ? '<目标目录>\\inventory\\proxy-logs\\curlrc' : '<目标目录>/inventory/proxy-logs/curlrc')
  const captureScript = targetRuntime?.captureScript || (isWin ? '<framework>\\capture.py' : '<framework>/capture.py')
  const targetPathLabel = targetRuntime?.targetPath || '<T>'

  const preflightExample = '调用 armament_exec(script="P=$(mktemp \\"${TMPDIR:-/tmp}/apf-pf.XXXXXX\\") && printf ok > \\"$P\\" && cat \\"$P\\" && rm -f \\"$P\\"") 验证便携 bash 与临时目录 mktemp 可写（也可 curl -sS -m 8 http://apf-control.internal/__selfcheck 探测 mproxy 可达，attach 前返回 409 selfcheck=false 属预期）'

  const skillLine = skillList.length
    ? `必读技能（开始测试前必须逐个调用 skill 工具加载，禁止用文件搜索/旧工具在磁盘上搜索 SKILL.md）：${skillList.map(n => `\`${n}\``).join('、')}。`
    : '技能加载：开始测试前按任务说明调用 skill 工具加载相关技能；不要用文件搜索/旧工具在磁盘上搜索 SKILL.md。'

  const outboundTarget = `本任务目标目录：${targetPathLabel}；代理/采集辅助路径：${isWin ? proxyEnvPs1 : proxyEnvSh}、${curlrcPath}、capture.py=${captureScript}（仅排查用，正常发包不需要手动加载）`
  const outboundLine = `执行方式（portable）：所有 shell 命令统一通过 armament_exec(script="...") 执行（POSIX bash；不要用 pwsh 或裸 shell 直接访问目标）。armament_exec 会自动设置工作目录、注入当前项目 mproxy 代理与 CA，并自动为请求加上 X-APF-Intent / X-APF-Attempt / X-APF-Fencing 三个租约头（curl 临时 curlrc 与 Python requests 均已自动处理）；因此 curl 直接写 \`curl -sS http://...\` 即可，不要手动 source 代理环境脚本，不要使用跳过配置注入的 -q 参数（会丢失自动租约/CA 配置）、\`--noproxy\`、\`-NoProxy\`、\`unset HTTP_PROXY\` 或 \`NO_PROXY=*\`。${outboundTarget}。attach 前 armament_exec 仅用于本地自检，目标请求会被 mproxy 以 409 拒绝；DSH 原生 web_fetch 无法走 mproxy，访问目标范围 URL 会被插件出站闸门直接拒绝。被 mproxy 返回 409 FENCING_REQUIRED/STALE_LEASE 时不要重试旧请求：未 attach 先完成 attach；已是旧派单 token 则停止并报告 Planner 等待显式 requeue，绝不能自行 claim 重领。`

  const targetBindingLine = targetName
    ? `目标绑定：本次派单目标已由系统绑定为「${targetName}」。armament_status / armament_intent_brief / armament_attach / armament_heartbeat / armament_record / armament_finish 均可省略 target（自动使用本次派单目标）；如显式传入 target，必须等于本次派单目标，否则会被拒绝（TARGET_SCOPE_MISMATCH）。`
    : '目标绑定：托管 Worker 的调用目标以本次派单记录为准；如显式传入 target，必须与派单记录一致，否则会被拒绝（TARGET_SCOPE_MISMATCH）。'

  const lines = [
    '你是 DSH Armament Worker 子代理。开始前先调用 armament_intent_brief 读取分配给你的意图简报，并完成必读技能加载（不要用文件搜索在磁盘上搜索 SKILL.md），然后完成下面的任务。',
    skillLine,
    `第一步强制自检：${preflightExample}。成功则调用 armament_preflight(ok=true${intentId ? `, intent_id="${intentId}"` : ''})；若命令执行工具不可用/报错，调用 armament_preflight(ok=false, detail="报错摘要"${intentId ? `, intent_id="${intentId}"` : ''}) 并立即结束；不要调用 armament_claim。`,
    `回写纪律：自检通过后，第二步必须调用 armament_attach(intent_id="${intentId}", assignment_id="${assignmentId}"${targetName ? `, target="${targetName}"` : ''}) 绑定 Planner 的派单（禁止调用 armament_claim，DSH Worker 不允许自行 claim/抢单；不要用别的 assignment_id）。attach 会返回本次派单的 attempt_id 与 fencing_token 并启动自动心跳（每 60 秒，无需手动 heartbeat；正常收尾调用 armament_finish）；未 attach 前不允许发任何目标请求。之后统一用 armament_exec 执行命令并发送测试请求（代理、CA、三租约头自动注入，无需手动处理）；配额唯一扣减来源是 mproxy 旁路记录的实际流量（used_actual），插件按可见工具调用自动估算的请求数只记入 used_reported（不扣配额，仅作对照和漏记提示），可用 armament_note_usage 补记脚本估算但不要用它替代旁路。测试过程中的真实观察与证据用 armament_record（kind=evidence）写入 Armament；发现真实漏洞时再调用 armament_record（kind=finding），data 中给 category、severity、endpoint 与 evidence（前面拿到的 evidence_ref），并用 segments 字段给三段证据 {"entry":"入口/参数/认证上下文","controllability":"可控输入与复现差分","sink":"实际影响/响应证据"}，把发现写成待复核候选并进入控制台漏洞列表（服务端会按 METHOD+path+category 自动去重合并，merged=true 表示已并入已有候选）。DSH 默认漏洞标准要求三段证据齐全、证据文件真实存在且等级不低于 low 才标记可报告；缺段就会停在待补证，不能只写推测。全部完成后必须调用 armament_finish 上报 state/verdict/evidence_refs 与 summary（证据路径直接用 armament_record 返回的 evidence_ref）。这样 Armament 仪表盘才能看到本次 DSH 测试。`,
    outboundLine,
    MANAGED_EXEC_RULES_B3,
    '错误码与拦截处理（mproxy 返回 X-APF-Guard 头与 JSON code）：按返回的错误码 code、action、retry_after 字段以及 armament_exec 附带的处理指引行动，禁止绕过代理直连或盲目重试：遇 SCOPE（越界）停止该地址测试并用 armament_status 核对授权范围；遇 METHOD 只使用 scope 允许的方法或申请带写权限的 Grant；遇 INTENT_BUDGET_EXCEEDED（配额耗尽）必须立即停止一切目标请求并调用 armament_finish 报告 Planner 申请追加预算；遇 RATE / BUDGET_BUSY 按 retry_after 秒数退避；租约失效或派单过期先 armament_attach 复核或报告 Planner。涉及放宽 scope、追加预算等审批动作需用户在面板确认或携带一次性 actionRef 凭据，不要自行构造审批字段。',
    targetBindingLine,
    '边界：只执行任务说明允许的操作；除 armament_attach / armament_record / armament_finish 外，不要直接修改 Armament 目录；不要读取目标目录中的 .worker_token、.worker-token、.tokens 或其他凭据文件。',
    contextLines.length ? `任务上下文：\n${contextLines.join('\n')}` : '',
    `任务说明：\n${taskPrompt}`,
    '完成后用中文返回：结论、已做检查/证据要点（含 armament_record 返回的 evidence_ref）、意图收尾状态与未解决缺口。',
  ]
  return lines.filter(Boolean).join('\n\n')
}