import test from 'node:test'
import assert from 'node:assert/strict'

import {
  targetRuntimePaths,
  splitPromptList,
  normalizeSkillList,
  buildWorkerTaskPrompt,
} from '../../worker_prompt.js'

test('targetRuntimePaths only resolves target path (no mproxy/capture artifacts)', () => {
  const paths = targetRuntimePaths('C:\\work\\target-a', 'D:\\arm\\framework')
  assert.ok(paths)
  assert.deepEqual(paths, { targetPath: 'C:\\work\\target-a' })
  assert.equal(targetRuntimePaths(''), null)
})

test('normalizeSkillList splits on commas/newlines, dedupes and rejects unsafe names', () => {
  const skills = normalizeSkillList('payloader-web-attack-manual, pengstrike\npayloader-web-attack-manual，edusrc,rm -rf /')
  assert.deepEqual(skills, ['payloader-web-attack-manual', 'pengstrike', 'edusrc'])
  assert.deepEqual(splitPromptList(['a', 'b']), ['a', 'b'])
})

test('buildWorkerTaskPrompt renders direct-send, proxy pool, attach and continue confirm guidance', () => {
  const runtime = targetRuntimePaths('C:\\work\\target-a', 'D:\\arm\\framework')
  const prompt = buildWorkerTaskPrompt({
    taskPrompt: '测试登录接口 SQL 注入',
    intentId: 'intent-1',
    assignmentId: 'assign-1',
    assignmentAttemptId: 'attempt-1',
    targetName: 'target-a',
    targetRuntime: runtime,
    permissionNote: '权限预检：完全权限（verified_full）。',
    skills: 'payloader-web-attack-manual,pengstrike',
    platform: 'win32',
  })
  assert.match(prompt, /必读技能（开始测试前必须逐个调用 skill 工具加载/)
  assert.match(prompt, /`payloader-web-attack-manual`、`pengstrike`/)
  assert.match(prompt, /目标绑定：本次派单目标已由系统绑定为「target-a」/)
  assert.match(prompt, /TARGET_SCOPE_MISMATCH/)
  assert.match(prompt, /armament_exec\(script="..."/)
  assert.match(prompt, /直接发包/)
  assert.match(prompt, /proxy="direct"/)
  assert.match(prompt, /armament_ask_continue/)
  assert.match(prompt, /armament_attach\(intent_id="intent-1", assignment_id="assign-1", target="target-a"\)/)
  assert.match(prompt, /测试登录接口 SQL 注入/)
  assert.doesNotMatch(prompt, /proxy-env\.ps1|capture\.py|mproxy 代理\/CA/)
})

test('buildWorkerTaskPrompt renders POSIX preflight and default skill guidance', () => {
  const runtime = targetRuntimePaths('/work/target-b')
  const prompt = buildWorkerTaskPrompt({
    taskPrompt: '检查开放端口',
    intentId: 'intent-2',
    assignmentId: 'assign-2',
    targetName: 'target-b',
    targetRuntime: runtime,
    platform: 'linux',
  })
  assert.match(prompt, /armament_exec\(script="..."/)
  assert.match(prompt, /直接发包/)
  assert.match(prompt, /技能加载：开始测试前按任务说明调用 skill 工具加载相关技能/)
  assert.doesNotMatch(prompt, /Set-Content|curl -q -K/)
})