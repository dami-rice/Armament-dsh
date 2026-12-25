/**
 * mproxy 空闲自动停 —— service.js 侧活动标记与退出收尾单元测试。
 *  - _touchMproxyActivity：exec_inflight / browser_sessions 计数与 exec_last_at
 *  - dispose()：退出时停掉仍运行的各目标 mproxy（走 _stopProjectCapture），并继续 dispose 仪表盘
 */
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import test from 'node:test'

import { ArmamentService } from '../../service.js'
import { createSandbox } from './_sandbox.mjs'

function mkRunningTarget(dir, { status = 'running', port = 18080 } = {}) {
  const pl = resolve(dir, 'inventory', 'proxy-logs')
  mkdirSync(pl, { recursive: true })
  writeFileSync(resolve(pl, 'recorder.json'), JSON.stringify({
    schema: 'capture-recorder/v2', status, pid: 999999, port, host: '127.0.0.1',
    listen: `127.0.0.1:${port}`, target: dir,
  }), 'utf8')
  return dir
}

test('idle-activity-1: _touchMproxyActivity 维护 exec_inflight / browser_sessions 与 exec_last_at', (t) => {
  const sandbox = createSandbox(t, { prefix: 'apf-idle-activity-' })
  const tDir = resolve(sandbox.workspace, 'proj-act')
  const svc = Object.create(ArmamentService.prototype)

  const a1 = svc._touchMproxyActivity(tDir, { execDelta: 1, markExec: true })
  assert.equal(a1.exec_inflight, 1)
  assert.equal(a1.browser_sessions, 0)
  assert.ok(a1.exec_last_at > 0, 'exec 开始应记录 exec_last_at')
  assert.ok(a1.updated_at > 0)

  svc._touchMproxyActivity(tDir, { execDelta: 1, markExec: true })
  svc._touchMproxyActivity(tDir, { browserDelta: 1 })
  let onDisk = JSON.parse(readFileSync(resolve(tDir, 'inventory', 'proxy-logs', 'activity.json'), 'utf8'))
  assert.equal(onDisk.exec_inflight, 2, '并发 armament_exec 应累加在途计数')
  assert.equal(onDisk.browser_sessions, 1)

  svc._touchMproxyActivity(tDir, { execDelta: -1 })
  svc._touchMproxyActivity(tDir, { execDelta: -1 })
  svc._touchMproxyActivity(tDir, { browserDelta: -1 })
  onDisk = JSON.parse(readFileSync(resolve(tDir, 'inventory', 'proxy-logs', 'activity.json'), 'utf8'))
  assert.equal(onDisk.exec_inflight, 0)
  assert.equal(onDisk.browser_sessions, 0)
  assert.ok(onDisk.exec_last_at > 0, 'exec 结束后 exec_last_at 应保留')

  // 负数下溢保护
  svc._touchMproxyActivity(tDir, { execDelta: -5 })
  const after = svc._readMproxyActivity(tDir)
  assert.equal(after.exec_inflight, 0, '计数不得为负')
  assert.equal(after.browser_sessions, 0)

  // 读损坏文件回退零值
  writeFileSync(resolve(tDir, 'inventory', 'proxy-logs', 'activity.json'), '{bad json', 'utf8')
  assert.deepEqual(svc._readMproxyActivity(tDir), { exec_last_at: 0, exec_inflight: 0, browser_sessions: 0, updated_at: 0 })
})

test('idle-activity-2: dispose() 退出时停止所有运行中的目标 mproxy（含 workspace 兜底扫描）', async (t) => {
  const sandbox = createSandbox(t, { prefix: 'apf-idle-dispose-' })
  const runningA = mkRunningTarget(resolve(sandbox.workspace, 'proj-a'))
  const runningB = mkRunningTarget(resolve(sandbox.workspace, 'proj-b'))
  mkRunningTarget(resolve(sandbox.workspace, 'proj-stopped'), { status: 'stopped' })
  mkdirSync(resolve(sandbox.workspace, 'proj-empty'), { recursive: true })

  const svc = Object.create(ArmamentService.prototype)
  svc.workspaceDir = sandbox.workspace
  svc._dshHeartbeatTimer = null
  svc._dshWatchdogTimer = null
  svc._dshCloseRetryTimer = null
  // targets() 走仪表盘失败 → 应回退扫描 workspaceDir
  svc.targets = async () => { throw new Error('dashboard offline') }
  const stopped = []
  svc._stopProjectCapture = async (p) => { stopped.push(resolve(p)); return true }
  let dashboardDisposed = false
  svc.dashboardHost = { dispose: async () => { dashboardDisposed = true } }

  await svc.dispose()
  assert.deepEqual(stopped.sort(), [resolve(runningA), resolve(runningB)].sort(),
    '只应停止 status=running 的目标；status=stopped / 无 recorder 的目标跳过')
  assert.equal(dashboardDisposed, true, '停完 mproxy 后仍应继续 dispose 仪表盘')
})

test('idle-activity-3: dispose() 优先使用 targets() 清单，且单个目标失败不影响其它目标', async (t) => {
  const sandbox = createSandbox(t, { prefix: 'apf-idle-dispose2-' })
  const runningA = mkRunningTarget(resolve(sandbox.workspace, 'proj-x'))
  const runningB = mkRunningTarget(resolve(sandbox.workspace, 'proj-y'))

  const svc = Object.create(ArmamentService.prototype)
  svc.workspaceDir = resolve(sandbox.workspace, 'no-such-dir')
  svc._dshHeartbeatTimer = null
  svc._dshWatchdogTimer = null
  svc._dshCloseRetryTimer = null
  svc.targets = async () => ({ targets: [{ path: runningA }, { path: runningB }] })
  const stopped = []
  svc._stopProjectCapture = async (p) => {
    stopped.push(resolve(p))
    if (resolve(p) === resolve(runningA)) throw new Error('stop boom')
    return true
  }
  svc.logger = { warn: () => {} }
  svc.dashboardHost = { dispose: async () => {} }

  await svc.dispose()
  assert.deepEqual(stopped.sort(), [resolve(runningA), resolve(runningB)].sort(),
    '一个目标停止失败不应跳过后续目标')
})