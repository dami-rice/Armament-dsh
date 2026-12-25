/**
 * 任务卡 3-4 红灯测试：PluginUpdater 不可变 commit SHA 钉死、本地改动保护、
 * 原子备份不破坏旧 backupDir、精确镜像同步与回滚镜像删除、同版本新 commit 提示与事务标记。
 *
 * 全部走临时目录 + 覆盖实例 _request / _extractArchive / _copyTree / _resolveToken，不访问外网。
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'

import { PluginUpdater } from '../../updater.js'

const SHA_A = '1111111111111111111111111111111111111111'
const SHA_B = '2222222222222222222222222222222222222222'
const SHA_C = '3333333333333333333333333333333333333333'

function makeTemp(t) {
  const dir = mkdtempSync(join(tmpdir(), 'apf-upd-b3-'))
  t.after(() => { try { rmSync(dir, { recursive: true, force: true }) } catch {} })
  return dir
}

function writePkgFiles(root, version, overrides = {}) {
  const files = {
    'package.json': JSON.stringify({
      name: 'dsh-armament',
      version,
      type: 'module',
      repository: { type: 'git', url: 'https://github.com/acme/dsh-armament.git' },
    }, null, 2),
    'index.js': `export default 'pkg-${version}';\n`,
    'client.js': `export const v = '${version}';\n`,
    'service.js': `export default 'svc-${version}';\n`,
    'updater.js': `export default 'upd-${version}';\n`,
    'dashboard_host.js': 'export default 1;\n',
    'body.py': '# body\n',
    'dashboard/server.py': '# server\n',
    'cordis.patch.yml': 'patches: []\n',
    'proto/bridge.py': '# bridge\n',
    ...overrides,
  }
  for (const [rel, content] of Object.entries(files)) {
    if (content === undefined || content === null) continue
    const p = join(root, rel)
    mkdirSync(dirname(p), { recursive: true })
    writeFileSync(p, content, 'utf8')
  }
}

function makeUpdater(t, { version = '0.8.0' } = {}) {
  const root = makeTemp(t)
  const packageRoot = join(root, 'pkg')
  const dataDir = join(root, 'data')
  mkdirSync(packageRoot, { recursive: true })
  mkdirSync(dataDir, { recursive: true })
  writePkgFiles(packageRoot, version)
  const updater = new PluginUpdater({
    packageRoot,
    dataDir,
    ref: 'main',
    logger: null,
    env: { PATH: process.env.PATH || '' },
    githubToken: 'unit-test-token-no-real-net',
  })
  updater._resolveToken = async () => 'unit-test-token'
  return { updater, root, packageRoot, dataDir }
}

function installMockRemote(updater, { version = '0.9.0', commitSha = SHA_B, remoteOverrides = {} } = {}) {
  const state = { version, commitSha, remoteOverrides, calls: [], tarballUrls: [], pkgUrls: [] }
  updater._request = async (url) => {
    const u = String(url)
    state.calls.push(u)
    const okRes = (text) => ({
      ok: true,
      status: 200,
      text: async () => String(text),
      json: async () => JSON.parse(String(text)),
      arrayBuffer: async () => Buffer.from(String(text), 'utf8').buffer,
    })
    if (u.includes('/commits/')) {
      return okRes(JSON.stringify({ sha: state.commitSha }))
    }
    if (u.includes('/contents/package.json')) {
      state.pkgUrls.push(u)
      return okRes(JSON.stringify({ name: 'dsh-armament', version: state.version }))
    }
    if (u.includes('raw.githubusercontent.com')) {
      state.pkgUrls.push(u)
      return okRes(JSON.stringify({ name: 'dsh-armament', version: state.version }))
    }
    if (u.endsWith('CHANGELOG.md') || u.includes('CHANGELOG.md?')) {
      return okRes('')
    }
    if (u.includes('/tarball/') || u.includes('codeload.github.com')) {
      state.tarballUrls.push(u)
      return {
        ok: true,
        status: 200,
        arrayBuffer: async () => Uint8Array.from([0x1f, 0x8b, 0x08, 0x00]).buffer,
        text: async () => '',
        json: async () => ({}),
      }
    }
    return { ok: false, status: 404, text: async () => 'not found', json: async () => ({}), arrayBuffer: async () => new ArrayBuffer(0) }
  }
  updater._extractArchive = async (archivePath, stage) => {
    mkdirSync(stage, { recursive: true })
    writePkgFiles(stage, state.version, {
      'old_file.js': undefined, // 占位在下面清理
      ...state.remoteOverrides,
    })
    // 允许 remoteOverrides 用 null 表示“此版本已删除该文件”
    for (const [rel, val] of Object.entries(state.remoteOverrides)) {
      if (val === null || val === undefined) {
        try { rmSync(join(stage, rel), { force: true }) } catch {}
      }
    }
    // 包内夹带不应落入安装目录的目录
    mkdirSync(join(stage, 'archive', 'legacy'), { recursive: true })
    writeFileSync(join(stage, 'archive', 'legacy', 'bad.py'), 'x', 'utf8')
    mkdirSync(join(stage, 'runtime'), { recursive: true })
    writeFileSync(join(stage, 'runtime', 'huge.bin'), 'x', 'utf8')
  }
  return state
}

test('3-4-a: 更新钉死 40 位 commit SHA，不出现 refs/heads 或 ref=main 下载链接，记录 applied_commit_sha', async (t) => {
  const { updater, packageRoot } = makeUpdater(t, { version: '0.8.0' })
  const remote = installMockRemote(updater, { version: '0.9.0', commitSha: SHA_A })
  await updater._runApply()
  const st = await updater.status()
  assert.equal(updater._error || st.error, '', `升级应成功，实得错误：${st.error || updater._error}`)
  assert.equal(st.phase, 'done', `升级完成 phase 应为 done，实得 ${st.phase}`)
  assert.ok(remote.pkgUrls.length > 0, '应请求过 package.json')
  for (const u of [...remote.pkgUrls, ...remote.tarballUrls]) {
    assert.ok(u.includes(SHA_A), `下载 URL 必须钉死解析出的 40 位 commit SHA（${SHA_A}）：${u}`)
    assert.ok(!u.includes('refs/heads/'), `不得出现 refs/heads 分支浮动引用：${u}`)
    assert.ok(!/[?&]ref=main\b/.test(u), `不得出现 ref=main 浮动参数：${u}`)
    assert.ok(!u.includes('/tarball/main') && !u.includes('/tar.gz/main'), `tarball 不得按分支名 main 下载：${u}`)
  }
  assert.equal(st.applied_commit_sha, SHA_A, `status().applied_commit_sha 应为 ${SHA_A}，实得 ${st.applied_commit_sha}`)
  assert.ok(existsSync(join(packageRoot, 'index.js')))
  assert.ok(!existsSync(join(packageRoot, 'archive')), 'archive/ 绝不进入安装目录')
})

test('3-4-b: _replacePackageFiles 精确镜像删除多余文件，_runRollback 回滚同样精确删除 new_file.js', async (t) => {
  const { updater, packageRoot, root } = makeUpdater(t, { version: '0.8.0' })
  writeFileSync(join(packageRoot, 'old_file.js'), 'old-content-v1', 'utf8')
  writeFileSync(join(packageRoot, 'index.js'), 'index-v1', 'utf8')
  // 先真实备份 v1 到 backupDir
  await updater._backupCurrent()

  const stageV2 = join(root, 'stage-v2')
  writePkgFiles(stageV2, '0.9.0')
  writeFileSync(join(stageV2, 'new_file.js'), 'new-only-v2', 'utf8')
  writeFileSync(join(stageV2, 'index.js'), 'index-v2', 'utf8')
  // stageV2 故意不放 old_file.js
  await updater._replacePackageFiles(stageV2)
  assert.equal(readFileSync(join(packageRoot, 'index.js'), 'utf8'), 'index-v2', '升级后应替换为 v2 文件')
  assert.equal(existsSync(join(packageRoot, 'new_file.js')), true, 'v2 新文件应存在')
  assert.equal(existsSync(join(packageRoot, 'old_file.js')), false, '升级后已从包中移除的 old_file.js 必须删除')
  assert.equal(existsSync(join(packageRoot, 'archive')), false, '镜像同步跳过 archive/')

  assert.equal(typeof updater._runRollback, 'function', '须提供 _runRollback() 回滚方法')
  await updater._runRollback()
  assert.equal(existsSync(join(packageRoot, 'new_file.js')), false, '回滚后 v2 新增的 new_file.js 必须被删除')
  assert.equal(readFileSync(join(packageRoot, 'old_file.js'), 'utf8'), 'old-content-v1', '回滚后 old_file.js 内容应恢复')
  assert.equal(readFileSync(join(packageRoot, 'index.js'), 'utf8'), 'index-v1', '回滚后 index.js 应恢复 v1')
})

test('3-4-c: _backupCurrent 中途 _copyTree 抛异常时原 backupDir 保持完整、临时备份目录清理', async (t) => {
  const { updater, root } = makeUpdater(t, { version: '0.8.0' })
  await updater._backupCurrent()
  // 给原 backupDir 放入哨兵标记，代表上一份完好备份
  writeFileSync(join(updater.backupDir, 'index.js'), 'SENTINEL-PREVIOUS-VALID-BACKUP', 'utf8')

  let copyCalled = false
  updater._copyTree = async (src, dest, opts) => {
    copyCalled = true
    mkdirSync(dest, { recursive: true })
    writeFileSync(join(dest, 'index.js'), 'PARTIAL-CORRUPT-BACKUP', 'utf8')
    throw new Error('simulated disk failure mid-backup')
  }
  let threw = false
  try {
    await updater._backupCurrent()
  } catch {
    threw = true
  }
  assert.equal(threw, true, '_backupCurrent 在底层复制抛错时须将错误抛出给调用方（不得吞掉后污染 backupDir）')
  assert.equal(copyCalled, true, '备份复制须走实例方法 _copyTree（便于事务化与测试拦截）')
  assert.equal(
    readFileSync(join(updater.backupDir, 'index.js'), 'utf8'),
    'SENTINEL-PREVIOUS-VALID-BACKUP',
    '备份中途失败后旧 backupDir 必须原封不动，绝不能被 rm 或写坏！',
  )
  const siblings = readdirSync(dirname(updater.backupDir))
  assert.ok(!siblings.some(n => n.startsWith('backup.tmp-')), `失败后临时备份目录未清理：${siblings.join(', ')}`)
})

test('3-4-d: 本地受管文件被修改时未传 allowLocalOverwrite 拒绝 UPDATE_LOCAL_MODIFIED 且不改本地文件', async (t) => {
  const { updater, packageRoot } = makeUpdater(t, { version: '0.8.0' })
  // 建立初始本地清单
  await updater.status()
  const manifestPath = join(updater.dataDir, 'update-manifest.json')
  assert.equal(existsSync(manifestPath), true, `首次 status() 应生成本地清单 ${manifestPath}`)

  writeFileSync(join(packageRoot, 'service.js'), '// 人工本地热修\n', 'utf8')
  const remote = installMockRemote(updater, { version: '0.9.0', commitSha: SHA_B })
  await updater._runApply()
  const st = await updater.status()
  const errBlob = `${st.error_code || ''}|${st.error || ''}|${updater._errorCode || ''}|${updater._error || ''}`
  assert.ok(errBlob.includes('UPDATE_LOCAL_MODIFIED'), `本地修改拒绝须报 UPDATE_LOCAL_MODIFIED，实得 ${errBlob}`)
  assert.equal(readFileSync(join(packageRoot, 'service.js'), 'utf8'), '// 人工本地热修\n', '拒绝覆盖时本地修改文件必须保持原样')
  assert.equal(remote.tarballUrls.length, 0, '检测到本地修改应在下载 tarball 之前拒绝')

  // 未受管的新增 .py/.js 源码同样视为本地修改
  writeFileSync(join(packageRoot, 'service.js'), "export default 'svc-0.8.0';\n", 'utf8')
  writeFileSync(join(packageRoot, 'custom-local-plugin.py'), 'print(1)\n', 'utf8')
  await updater._runApply()
  const st2 = await updater.status()
  const errBlob2 = `${st2.error_code || ''}|${st2.error || ''}|${updater._errorCode || ''}|${updater._error || ''}`
  assert.ok(errBlob2.includes('UPDATE_LOCAL_MODIFIED'), `新增本地源码文件未授权覆盖须报 UPDATE_LOCAL_MODIFIED，实得 ${errBlob2}`)
  assert.equal(existsSync(join(packageRoot, 'custom-local-plugin.py')), true)

  // 显式传 allowLocalOverwrite: true 后允许覆盖
  await updater._runApply({ allowLocalOverwrite: true })
  const st3 = await updater.status()
  assert.equal(updater._error || st3.error, '', `allowLocalOverwrite:true 后应允许覆盖成功：${st3.error || updater._error}`)
  assert.equal(st3.phase, 'done')
  assert.equal(existsSync(join(packageRoot, 'custom-local-plugin.py')), false, '显式覆盖时不在新包内的多余本地源码也应按精确镜像清理')
})

test('3-4-e: 版本号相同但 commit SHA 不同 → 仅提示“同版本有新提交(<sha7>)”，check 不下载不覆盖，用户确认 apply 才装', async (t) => {
  const { updater, packageRoot } = makeUpdater(t, { version: '0.8.0' })
  // 先建立 0.8.0 + SHA_A 的已安装基线清单
  if (typeof updater._writeLocalManifest === 'function') {
    await updater._writeLocalManifest('0.8.0', SHA_A)
  }
  const remote = installMockRemote(updater, {
    version: '0.8.0',
    commitSha: SHA_C,
    remoteOverrides: { 'index.js': `export default 'same-version-new-commit-${SHA_C.slice(0, 7)}';\n` },
  })
  const indexBefore = readFileSync(join(packageRoot, 'index.js'), 'utf8')
  const stCheck = await updater.check({ force: true })
  assert.equal(remote.tarballUrls.length, 0, '同版本新提交在 check 阶段绝不自动下载 tarball')
  assert.equal(readFileSync(join(packageRoot, 'index.js'), 'utf8'), indexBefore, 'check 不得覆盖本地文件')
  assert.ok(String(stCheck.message || '').includes('同版本有新提交'),
    `check 提示须包含「同版本有新提交」，实得：${stCheck.message}`)
  assert.ok(String(stCheck.message || '').includes(SHA_C.slice(0, 7)),
    `提示须包含新提交短 SHA ${SHA_C.slice(0, 7)}，实得：${stCheck.message}`)
  assert.equal(stCheck.can_update, true, '用户应可点击确认升级')

  // 用户显式确认 apply
  await updater.apply({ force: true })
  const stAfter = await updater.status()
  assert.equal(stAfter.applied_commit_sha, SHA_C, `用户确认后 applied_commit_sha 应更新为 ${SHA_C}，实得 ${stAfter.applied_commit_sha}`)
  assert.ok(readFileSync(join(packageRoot, 'index.js'), 'utf8').includes(SHA_C.slice(0, 7)),
    '用户显式 apply 后同版本新提交应真正安装到本地')
})

test('3-4-f: 更高版本后台 check 只提示不自动下载安装；事务标记 update-transaction.json 记录并在完成后清理、中断可恢复', async (t) => {
  const { updater, packageRoot, dataDir } = makeUpdater(t, { version: '0.8.0' })
  const remote = installMockRemote(updater, { version: '0.9.0', commitSha: SHA_B })
  const beforeIdx = readFileSync(join(packageRoot, 'index.js'), 'utf8')
  const st = await updater.check({ force: true })
  assert.equal(st.phase, 'available')
  assert.equal(st.can_update, true)
  assert.equal(remote.tarballUrls.length, 0, '仅 check 不得自动下载 tarball')
  assert.equal(readFileSync(join(packageRoot, 'index.js'), 'utf8'), beforeIdx)

  // 模拟事务标记残留（上次升级中断在 syncing 阶段）→ status() 报告 interrupted_update 与恢复提示
  writeFileSync(join(dataDir, 'update-transaction.json'), JSON.stringify({
    schema: 'apf-update-transaction/v1', phase: 'syncing', started_at: new Date().toISOString(),
  }), 'utf8')
  const stInterrupted = await updater.status()
  assert.ok(stInterrupted.interrupted_update && typeof stInterrupted.interrupted_update === 'object',
    `status() 须暴露 interrupted_update 对象，实得 ${JSON.stringify(stInterrupted.interrupted_update)}`)
  const blob = JSON.stringify(stInterrupted)
  assert.ok(/恢复|回滚|中断|backup/.test(blob), '状态须包含恢复/回滚指引')

  // 正常升级完成后清理事务标记
  await updater._runApply()
  assert.equal(existsSync(join(dataDir, 'update-transaction.json')), false,
    '升级完成后 update-transaction.json 必须清理（不可残留让下次误报中断）')
  assert.equal((await updater.status()).interrupted_update, null)
})

test('3-4-g: 并发原子写临时文件唯一且按目标串行——_writeLocalManifest/_writeTransaction 并发零 ENOENT、_persistState 读者不读半文件、零孤儿 tmp', async (t) => {
  const { updater, dataDir } = makeUpdater(t, { version: '0.8.0' })
  const manifestErrors = []
  const txErrors = []
  const stateReadErrors = []

  // 1) _writeTransaction：固定同一进程 pid，16 路并发写事务标记，不得相互删 tmp 导致 ENOENT
  const txResults = await Promise.allSettled(
    Array.from({ length: 16 }, (_, i) => updater._writeTransaction(`phase-${i}`, { seq: i, marker: `tx-${i}-` + 'x'.repeat(2000) })),
  )
  for (const r of txResults) {
    if (r.status === 'rejected') txErrors.push(String(r.reason?.code || r.reason?.message || r.reason))
  }

  // 2) _writeLocalManifest：冻结 Date.now() 模拟同一毫秒并发 check/status，24 路并发写清单
  const realDateNow = Date.now
  Date.now = () => 1798122000000
  try {
    const mResults = await Promise.allSettled(
      Array.from({ length: 24 }, (_, i) => updater._writeLocalManifest(`0.8.${i}`, SHA_A)),
    )
    for (const r of mResults) {
      if (r.status === 'rejected') manifestErrors.push(String(r.reason?.code || r.reason?.message || r.reason))
    }
  } finally {
    Date.now = realDateNow
  }

  // 3) _persistState：先落一份初始状态确保目标已存在，随后写方连续原子替换、读方每次让出事件循环高频读取
  await updater._persistState()
  let stopReading = false
  const reader = (async () => {
    for (let k = 0; k < 8000 && !stopReading; k++) {
      try {
        const txt = readFileSync(updater.stateFile, 'utf8')
        JSON.parse(txt)
      } catch (e) {
        stateReadErrors.push(String(e?.code || e?.message || e))
        break
      }
      await new Promise(r => setImmediate(r))
    }
  })()
  const big = 'y'.repeat(64 * 1024)
  const writers = Promise.all(
    Array.from({ length: 60 }, (_, i) => {
      updater._latest = `0.9.${i}`
      updater._releaseTitle = `${big}-${i}`
      return updater._persistState()
    }),
  )
  await writers
  stopReading = true
  await reader

  assert.deepEqual(txErrors, [], `_writeTransaction 并发出现失败（临时文件同名碰撞）：${txErrors.slice(0, 3).join(' | ')}`)
  assert.deepEqual(manifestErrors, [], `_writeLocalManifest 并发出现失败（Date.now 相同时 tmp 同名）：${manifestErrors.slice(0, 3).join(' | ')}`)
  assert.deepEqual(stateReadErrors, [], `_persistState 非原子裸写导致并发读者读到半文件/空文件：${stateReadErrors.slice(0, 3).join(' | ')}`)

  const manifestOnDisk = JSON.parse(readFileSync(join(dataDir, 'update-manifest.json'), 'utf8'))
  assert.equal(manifestOnDisk.schema, 'apf-update-manifest/v1')
  assert.equal(manifestOnDisk.commit_sha, SHA_A)
  const txOnDisk = JSON.parse(readFileSync(join(dataDir, 'update-transaction.json'), 'utf8'))
  assert.equal(txOnDisk.schema, 'apf-update-transaction/v1')
  const stateOnDisk = JSON.parse(readFileSync(join(dataDir, 'plugin-update.json'), 'utf8'))
  assert.equal(typeof stateOnDisk.release_title, 'string')

  const orphanTmp = readdirSync(dataDir).filter(name => name.includes('.tmp-'))
  assert.deepEqual(orphanTmp, [], `写完后 dataDir 不得残留孤儿 .tmp 文件：${orphanTmp.join(', ')}`)
})

test('3-4-h: 跨进程并发 read-modify-write 同一 JSON 文件不丢更新且不留锁/临时文件', async (t) => {
  const dir = makeTemp(t)
  const targetFile = join(dir, 'shared-manifest.json')
  writeFileSync(targetFile, JSON.stringify({ count: 0 }), 'utf8')

  const updaterModuleUrl = new URL('../../updater.js', import.meta.url).href
  const childCode = [
    "import { readFile } from 'node:fs/promises'",
    'const cfg = JSON.parse(process.argv[1])',
    'const { PluginUpdater } = await import(cfg.updaterModuleUrl)',
    'const u = Object.create(PluginUpdater.prototype)',
    'for (let i = 0; i < cfg.rounds; i++) {',
    '  await u._writeJsonAtomic(cfg.targetFile, async () => {',
    "    let cur = { count: 0 }",
    "    try { cur = JSON.parse(await readFile(cfg.targetFile, 'utf8')) } catch {}",
    '    await new Promise(r => setTimeout(r, 20))',
    '    return { count: Number(cur.count || 0) + 1, lastTag: cfg.tag }',
    '  })',
    '}',
  ].join('\n')

  const { spawn } = await import('node:child_process')
  const { pathToFileURL } = await import('node:url')
  void pathToFileURL
  const runChild = (tag, rounds) => new Promise((resolveP, rejectP) => {
    const cfgJson = JSON.stringify({ updaterModuleUrl, targetFile, tag, rounds })
    const child = spawn(process.execPath, ['--input-type=module', '-e', childCode, cfgJson], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    })
    let stderr = ''
    child.stderr.on('data', d => { stderr += String(d) })
    child.on('error', rejectP)
    child.on('close', code => {
      if (code === 0) resolveP()
      else rejectP(new Error(`子进程 ${tag} exit=${code}: ${stderr.slice(0, 400)}`))
    })
  })

  const perProc = 8
  const procCount = 3
  await Promise.all(Array.from({ length: procCount }, (_, i) => runChild(`p${i}`, perProc)))

  const finalObj = JSON.parse(readFileSync(targetFile, 'utf8'))
  assert.equal(
    finalObj.count, perProc * procCount,
    `跨进程并发自增丢失更新：期望 ${perProc * procCount}，实得 ${finalObj.count}（仅有进程内 Promise 锁无法互斥跨进程 RMW）`,
  )
  const leftovers = readdirSync(dir).filter(name => name.includes('.tmp-') || name.includes('.apf-lock') || name.includes('.lock'))
  assert.deepEqual(leftovers, [], `并发结束后不得残留锁文件或 .tmp 文件：${leftovers.join(', ')}`)
})
