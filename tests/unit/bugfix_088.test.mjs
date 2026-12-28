import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { ArmamentService, normalizeSnapshot, buildControlRequest } from '../../service.js'

test('0.8.8 campaign control actions build the right dashboard requests', () => {
  const start = buildControlRequest('/tmp/camp', 'campaign_start', { max_minutes: 120 })
  assert.equal(start.endpoint, '/api/campaign/start')
  assert.equal(start.body.max_minutes, 120)
  assert.equal(start.body.target, '/tmp/camp')

  const forced = buildControlRequest('/tmp/camp', 'campaign_start', { max_minutes: 60, force: true })
  assert.equal(forced.body.force, true)

  const resume = buildControlRequest('/tmp/camp', 'campaign_resume', { extend_minutes: 60 })
  assert.equal(resume.endpoint, '/api/campaign/resume')
  assert.equal(resume.body.extend_minutes, 60)

  const plainResume = buildControlRequest('/tmp/camp', 'campaign_resume', {})
  assert.equal(plainResume.endpoint, '/api/campaign/resume')
  assert.equal('extend_minutes' in plainResume.body, false)

  const stop = buildControlRequest('/tmp/camp', 'campaign_stop', {})
  assert.equal(stop.endpoint, '/api/campaign/stop')

  const extend = buildControlRequest('/tmp/camp', 'campaign_extend', { minutes: 60 })
  assert.equal(extend.endpoint, '/api/campaign/extend')
  assert.equal(extend.body.minutes, 60)

  assert.throws(() => buildControlRequest('/tmp/camp', 'campaign_extend', { minutes: 0 }),
    (err) => err?.code === 'INVALID_PARAMS')
  assert.throws(() => buildControlRequest('/tmp/camp', 'campaign_resume', { extend_minutes: -1 }),
    (err) => err?.code === 'INVALID_PARAMS')
})

test('0.8.8 normalizeSnapshot keeps campaign timebox, paused reason, banner and blockers', () => {
  const out = normalizeSnapshot({
    project: {
      name: 'camp',
      campaign_present: true,
      campaign_status: 'PAUSED_TIME',
      campaign_status_cn: '时间盒暂停',
      guard_ok: false,
      guard_code: 'CAMPAIGN_PAUSED_TIME',
      guard_reason: '时间盒已到（按 started_ts 实时计算）',
      paused_reason: '超过时间窗：120 分钟',
      timebox: {
        enabled: true,
        max_minutes: 120,
        elapsed_minutes: 121.2,
        remaining_minutes: 0,
        expired: true,
        warning: false,
        warning_code: '',
        warning_message: '',
      },
    },
    banner: {
      kind: 'danger',
      title: '时间盒已到期：全部目标请求被拦截',
      detail: '续期后可恢复发包',
      primary: '续期 60 分钟并恢复',
    },
    blockers: [{
      id: 'campaign-paused-time', kind: 'campaign_paused_time', severity: 'danger',
      title: '时间盒已到期', detail: '已用 121.2 分钟',
      actions: [{ id: 'campaign_resume', label: '续期 60 分钟并恢复', kind: 'primary', extend_minutes: 60 }],
    }],
    capture: { active: true, proxy_port: 18080 },
  }, {})
  assert.equal(out.project.campaign_present, true)
  assert.equal(out.project.campaign_status, 'PAUSED_TIME')
  assert.equal(out.project.paused_reason, '超过时间窗：120 分钟')
  assert.equal(out.project.guard_code, 'CAMPAIGN_PAUSED_TIME')
  assert.equal(out.project.timebox.enabled, true)
  assert.equal(out.project.timebox.max_minutes, 120)
  assert.equal(out.project.timebox.elapsed_minutes, 121.2)
  assert.equal(out.project.timebox.remaining_minutes, 0)
  assert.equal(out.project.timebox.expired, true)
  assert.equal(out.debug.campaign.timebox.max_minutes, 120)
  assert.equal(out.banner.primary, '续期 60 分钟并恢复')
  assert.equal(out.blockers.length, 1)
  assert.equal(out.blockers[0].id, 'campaign-paused-time')
})

test('0.9.0 previewAction + executeAction runs campaign actions after confirmation with audit', async () => {
  const svc = Object.create(ArmamentService.prototype)
  svc.allowControl = true
  svc._snapshotCache = new Map()
  const audits = []
  svc._audit = async (entry) => { audits.push(entry) }
  svc.resolveTarget = async () => ({ name: 'camp', path: '/tmp/camp' })
  const calls = []
  svc._requestJson = async (endpoint, options) => {
    calls.push({ endpoint, options })
    return { ok: true, status: 'RUNNING', max_minutes: 180 }
  }
  const preview = await svc.previewAction({
    target: 'camp', action: 'campaign_resume', params: { extend_minutes: 60 },
  })
  assert.match(preview.summary, /续期 60 分钟/)
  assert.equal(preview.endpoint, '/api/campaign/resume')
  assert.equal(calls.length, 0, '预览不得发送请求')
  const outcome = await svc.executeAction({
    target: 'camp', action: 'campaign_resume', params: { extend_minutes: 60 },
    actor: 'panel', reason: '用户面板手动续期',
  })
  assert.equal(outcome.ok, true)
  assert.equal(outcome.action, 'campaign_resume')
  assert.equal(calls[0].endpoint, '/api/campaign/resume')
  assert.deepEqual(calls[0].options.body, { target: '/tmp/camp', extend_minutes: 60, confirm: true, actor: 'panel' })
  assert.equal(audits.length, 1)
  assert.equal(audits[0].kind, 'control_action')
  assert.equal(audits[0].ok, true)
})

test('0.8.8 createProject bootstraps DSH projects without the 120-minute hard timebox', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'apf-088-create-'))
  try {
    const ws = join(tmp, 'workspace')
    mkdirSync(ws, { recursive: true })
    const projectPath = join(ws, 'camp-default')
    const calls = []
    const svc = Object.create(ArmamentService.prototype)
    svc.workspaceDir = ws
    svc.frameworkDir = process.cwd()
    svc.dataDir = join(tmp, 'data')
    svc.ensureWritable = () => {}
    svc.resolveCallerTarget = async () => null
    svc.targets = async () => ({
      workspace: ws,
      targets: existsSync(join(projectPath, 'target.json'))
        ? [{ name: 'camp-default', base_name: 'camp-default', path: projectPath }] : [],
    })
    svc._resolveTooling = async () => ({ bodyPath: join(process.cwd(), 'body.py'), python: 'python' })
    svc.bindSession = async () => {}
    svc._audit = async () => {}
    svc.autoDispatch = { async syncTarget() {} }
    svc._ensureCaptureViaTool = async () => ({ ok: true, started: false, already_running: true, listen: '127.0.0.1:18080' })
    svc._runTool = async (_python, args) => {
      calls.push(args.map(String))
      mkdirSync(projectPath, { recursive: true })
      if (!existsSync(join(projectPath, 'target.json'))) {
        writeFileSync(join(projectPath, 'target.json'), JSON.stringify({ name: 'camp-default', target: 'http://127.0.0.1:18995/app' }))
      }
      return { stdout: JSON.stringify({ ok: true }) }
    }
    const res = await svc.createProject({ name: 'camp-default', scope: 'http://127.0.0.1:18995/app' }, {})
    assert.ok(res && res.target, 'createProject 应返回目标信息')
    const bootstrap = calls.find(args => args.includes('bootstrap'))
    assert.ok(bootstrap, '应调用 mission bootstrap')
    assert.ok(bootstrap.includes('--no-campaign'),
      `DSH 新建项目默认不得自动启用 120 分钟时间盒：${bootstrap.join(' ')}`)
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
})