import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const HERE = dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = join(HERE, '..', '..')
const VECTORS = JSON.parse(readFileSync(join(REPO_ROOT, 'schemas', 'scope_v4_vectors.json'), 'utf8'))

async function loadScopeV4() {
  try {
    const mod = await import('../../scope_v4.js')
    return mod
  } catch (err) {
    assert.fail(`scope_v4.js 尚未实现或导入失败：${err && err.message}`)
  }
  return null
}

test('2-1/2-2 endpointMatchesUrl / normalizeScope / urlInScope / checkScope 导出与边界语义', async () => {
  const m = await loadScopeV4()
  for (const fn of ['endpointMatchesUrl', 'urlInScope', 'checkScope', 'normalizeScope', 'isSubset']) {
    assert.equal(typeof m[fn], 'function', `scope_v4.js 必须导出函数 ${fn}`)
  }

  // 直接函数级断言（不依赖向量文件）
  const ep = { scheme: 'https', host: 'example.com', port: 443, subdomains: true, include_paths: ['/app'], exclude_paths: ['/app/admin'], allowed_methods: ['GET'] }
  assert.equal(m.endpointMatchesUrl(ep, 'https://example.com/app/a', 'GET'), true)
  assert.equal(m.endpointMatchesUrl(ep, 'https://sub.example.com/app/a', 'GET'), true)
  assert.equal(m.endpointMatchesUrl(ep, 'https://badexample.com/app/a', 'GET'), false, '禁止后缀拼接绕过子域')
  assert.equal(m.endpointMatchesUrl(ep, 'https://example.com.evil.test/app/a', 'GET'), false)
  assert.equal(m.endpointMatchesUrl(ep, 'https://example.com/app/admin/x', 'GET'), false, 'exclude_paths 优先拒绝')
  assert.equal(m.endpointMatchesUrl(ep, 'http://example.com/app/a', 'GET'), false, 'scheme 不同拒绝')
  assert.equal(m.endpointMatchesUrl(ep, 'https://example.com:8443/app/a', 'GET'), false, '端口不同拒绝')

  // 回环三别名互不等价 + IPv6
  const loc = { scheme: 'http', host: '127.0.0.1', port: 80, subdomains: false, include_paths: ['/'], exclude_paths: [], allowed_methods: ['GET'] }
  assert.equal(m.endpointMatchesUrl(loc, 'http://localhost:80/', 'GET'), false, '127.0.0.1 与 localhost 不能互等')
  assert.equal(m.endpointMatchesUrl(loc, 'http://0.0.0.0:80/', 'GET'), false)
  const v6 = { scheme: 'http', host: '::1', port: 8080, subdomains: false, include_paths: ['/'], exclude_paths: [], allowed_methods: ['GET'] }
  assert.equal(m.endpointMatchesUrl(v6, 'http://[::1]:8080/x', 'GET'), true)
  assert.equal(m.endpointMatchesUrl(v6, 'http://[::1]:8080/x', 'POST'), false)

  // 反斜杠 / 制表符 / 双重编码 / 点段穿越不得因 Py/JS URL parser 差异产生分歧
  for (const u of [
    'https://example.com\\evil/path',
    'https://example.com\t@evil.test/app',
    'https://example.com/app/%2e%2e/secret',
    'https://example.com/app/%252e%252e/secret',
    'https://example.com/app\\..\\x',
  ]) {
    assert.equal(m.endpointMatchesUrl({ ...ep, exclude_paths: [] }, u, 'GET'), false, `非法/穿越 URL 必须拒绝：${JSON.stringify(u)}`)
  }

  // endpoint 级方法子集：ep.allowed_methods 不能超出 scope 全局
  assert.throws(() => m.normalizeScope({
    schema_version: 'scope/v4',
    allowed_methods: ['GET'],
    endpoints: [{ scheme: 'http', host: 'a.example', port: 80, allowed_methods: ['POST'] }],
  }), 'endpoint.allowed_methods 超出全局必须抛错')
})

test('2-2 scope_v4.js 与 Python 同源 url_vectors / normalize_invalid 向量全过', async () => {
  const m = await loadScopeV4()
  assert.ok(VECTORS.url_vectors.length >= 100, 'url_vectors 必须 >= 100 条')
  for (const [idx, row] of VECTORS.url_vectors.entries()) {
    const [scopeDoc, url, method, expAllowed, expCode] = row
    const norm = m.normalizeScope(scopeDoc)
    const got = m.checkScope(url, norm, method)
    assert.equal(Boolean(got.allowed), expAllowed, `#${idx} checkScope(${method} ${url}) allowed 期望 ${expAllowed} 实得 ${JSON.stringify(got)}`)
    assert.equal(got.code, expCode, `#${idx} checkScope(${method} ${url}) code 期望 ${expCode} 实得 ${JSON.stringify(got)}`)
    assert.equal(Boolean(m.urlInScope(url, norm, method)), expAllowed, `#${idx} urlInScope(${method} ${url}) 布尔不一致`)
  }
  for (const item of VECTORS.normalize_invalid) {
    assert.throws(() => m.normalizeScope(item.doc), `非法 scope 必须抛错：${item.note}`)
  }
  for (const mv of VECTORS.migrate_vectors) {
    assert.equal(typeof m.migrateScopeToV4, 'function')
    const migrated = m.migrateScopeToV4(mv.old)
    for (const [url, method, expAllowed] of mv.checks) {
      assert.equal(Boolean(m.urlInScope(url, migrated, method)), expAllowed,
        `migrate_vectors ${method} ${url} 期望 ${expAllowed}`)
    }
  }
})

test('2-2 isSubset 共享向量一致 + outbound_policy.urlInScope 不再互等回环别名', async () => {
  const m = await loadScopeV4()
  for (const item of VECTORS.subset_vectors) {
    assert.equal(m.isSubset(item.child, item.parent), item.expected, `JS isSubset 不符：${item.note}`)
  }

  const op = await import('../../outbound_policy.js')
  assert.equal(typeof op.urlInScope, 'function')
  // 既有 legacy 字符串数组入口修复回环互等 bug
  assert.equal(op.urlInScope('http://localhost:8080/', ['127.0.0.1:8080']), false,
    'outbound_policy.urlInScope 不应把 127.0.0.1 与 localhost 互等')
  assert.equal(op.urlInScope('http://127.0.0.1:8080/', ['localhost:8080']), false)
  assert.equal(op.urlInScope('http://0.0.0.0:8080/', ['127.0.0.1:8080']), false)
  assert.equal(op.urlInScope('http://127.0.0.1:8080/', ['127.0.0.1:8080']), true)
  assert.equal(op.urlInScope('https://example.com/', ['example.com:443']), true)
  assert.equal(op.urlInScope('http://example.com/', ['example.com:443']), false, '端口不同不得视为命中')

  // 支持直接传入 v4 scope 对象
  const v4 = m.normalizeScope({
    schema_version: 'scope/v4',
    endpoints: [{ scheme: 'http', host: '127.0.0.1', port: 8080, include_paths: ['/api'] }],
  })
  assert.equal(op.urlInScope('http://127.0.0.1:8080/api/x', v4, 'GET'), true)
  assert.equal(op.urlInScope('http://127.0.0.1:8080/other', v4, 'GET'), false)
})
