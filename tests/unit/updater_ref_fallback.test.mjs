/**
 * 更新检查：GitHub API 限流/失败时，commit SHA 解析回退到 Git smart HTTP info/refs，
 * 不再因为未认证 API 403 直接报 UPDATE_COMMIT_UNRESOLVED；失败时错误信息带出具体原因。
 */
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import { PluginUpdater, parseGitRefAdvertisement } from '../../updater.js'

const SHA_A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const SHA_B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'

const REPO = { slug: 'dami-rice/Armament-dsh', webUrl: 'https://github.com/dami-rice/Armament-dsh' }

// 真实的 Git smart HTTP 广告片段：刷新 flush + 首行（HEAD + 能力 + NUL）+ refs 行，均带 4 位 pkt-line 长度前缀
const SMART_HTTP_ADV = [
  '001e# service=git-upload-pack\n',
  '0000',
  `0159${SHA_A}HEAD\0multi_ack thin-pack side-band-64k ofs-delta\n`,
  `003d${SHA_A} refs/heads/main\n`,
  `003e${SHA_B} refs/heads/feat/portable-0.8\n`,
  `0039${SHA_B} refs/tags/v0.8.4\n`,
  '0000',
].join('')

function makeUpdater(t, { ref = 'main' } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'apf-upd-fallback-'))
  t.after(() => { try { rmSync(dir, { recursive: true, force: true }) } catch {} })
  const packageRoot = join(dir, 'pkg')
  mkdirSync(packageRoot, { recursive: true })
  const updater = new PluginUpdater({
    packageRoot,
    dataDir: join(dir, 'data'),
    ref,
    logger: null,
    env: {},
  })
  return updater
}

test('updater-ref-a: parseGitRefAdvertisement 解析 pkt-line 广告与 git ls-remote 输出，且只接受精确引用', () => {
  assert.equal(parseGitRefAdvertisement(SMART_HTTP_ADV, 'main'), SHA_A)
  assert.equal(parseGitRefAdvertisement(SMART_HTTP_ADV, 'feat/portable-0.8'), SHA_B)
  assert.equal(parseGitRefAdvertisement(SMART_HTTP_ADV, 'v0.8.4'), SHA_B)
  assert.equal(parseGitRefAdvertisement(SMART_HTTP_ADV, 'refs/heads/main'), SHA_A)
  // 不存在或仅前缀相近的分支不得误匹配（如 main-2、feat）
  assert.equal(parseGitRefAdvertisement(SMART_HTTP_ADV, 'main-2'), '')
  assert.equal(parseGitRefAdvertisement(SMART_HTTP_ADV, 'feat'), '')
  // git ls-remote 输出（tab 分隔）
  const lsRemote = `${SHA_B}\trefs/heads/main\n`
  assert.equal(parseGitRefAdvertisement(lsRemote, 'main'), SHA_B)
  assert.equal(parseGitRefAdvertisement(lsRemote, 'dev'), '')
  assert.equal(parseGitRefAdvertisement('', 'main'), '')
})

test('updater-ref-b: API 403 限流时回退 info/refs 解析 commit SHA', async (t) => {
  const updater = makeUpdater(t)
  const calls = []
  updater._request = async (url, opts = {}) => {
    calls.push({ url: String(url), ua: opts.headers?.['user-agent'] || '' })
    if (String(url).includes('api.github.com')) {
      return {
        ok: false,
        status: 403,
        headers: { get: (name) => (String(name).toLowerCase() === 'x-ratelimit-remaining' ? '0' : null) },
        text: async () => '{"message":"API rate limit exceeded"}',
      }
    }
    if (String(url).includes('/info/refs?service=git-upload-pack')) {
      return { ok: true, status: 200, headers: { get: () => null }, text: async () => SMART_HTTP_ADV }
    }
    return { ok: false, status: 404, headers: { get: () => null }, text: async () => '' }
  }
  const sha = await updater._resolveCommitSha(REPO, '')
  assert.equal(sha, SHA_A)
  assert.equal(calls.length, 2, '应先试 GitHub API，失败后回退 info/refs')
  assert.ok(calls[0].url.includes('api.github.com/repos/dami-rice/Armament-dsh/commits/main'))
  assert.equal(calls[1].url, 'https://github.com/dami-rice/Armament-dsh.git/info/refs?service=git-upload-pack')
  assert.equal(calls[1].ua, 'git/2.45.0', 'info/refs 请求应使用 git user-agent')
})

test('updater-ref-c: API 与 info/refs 均失败时抛 UPDATE_COMMIT_UNRESOLVED 并带出具体原因', async (t) => {
  const updater = makeUpdater(t)
  updater._resolveGit = async () => ''
  updater._request = async (url) => {
    if (String(url).includes('api.github.com')) {
      return {
        ok: false,
        status: 403,
        headers: { get: (name) => (String(name).toLowerCase() === 'x-ratelimit-remaining' ? '0' : null) },
        text: async () => '{"message":"API rate limit exceeded"}',
      }
    }
    return { ok: false, status: 503, headers: { get: () => null }, text: async () => '' }
  }
  await assert.rejects(
    () => updater._resolveCommitSha(REPO, ''),
    (error) => {
      assert.equal(error.code, 'UPDATE_COMMIT_UNRESOLVED')
      assert.match(error.message, /拒绝按浮动分支下载/)
      assert.match(error.message, /限流/)
      assert.match(error.message, /info\/refs HTTP 503/)
      assert.match(error.message, /未找到可用的本机 git/)
      return true
    },
  )
})

test('updater-ref-d: 不因回退逻辑放宽校验——info/refs 中无目标引用时不得返回其它分支 SHA', async (t) => {
  const updater = makeUpdater(t, { ref: 'not-a-branch' })
  updater._resolveGit = async () => ''
  updater._request = async (url) => {
    if (String(url).includes('api.github.com')) {
      return { ok: false, status: 404, headers: { get: () => null }, text: async () => '{}' }
    }
    return { ok: true, status: 200, headers: { get: () => null }, text: async () => SMART_HTTP_ADV }
  }
  await assert.rejects(
    () => updater._resolveCommitSha(REPO, ''),
    (error) => error.code === 'UPDATE_COMMIT_UNRESOLVED' && /info\/refs 未找到 not-a-branch/.test(error.message),
  )
})