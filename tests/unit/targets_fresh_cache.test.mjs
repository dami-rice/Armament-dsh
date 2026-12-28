import assert from 'node:assert/strict'
import { ArmamentService } from '../../service.js'

const svc = Object.create(ArmamentService.prototype)
svc.cacheMs = 2500
svc._targetsCache = { at: 0, value: undefined }
// 模拟创建项目前启动、尚未返回的旧列表请求（会返回不含新项目的旧列表）。
svc._inflightTargets = Promise.resolve({
  ok: true,
  targets: [{ name: 'old', base_name: 'old', path: 'C:/ws/old' }],
  workspace: 'C:/ws',
  has_workspace: true,
  error: '',
  targets_count: 1,
})

const calls = []
svc._requestJson = async (url) => {
  calls.push(url)
  return {
    ok: true,
    targets: [{ name: 'fresh-new', base_name: 'fresh-new', path: 'C:/ws/fresh-new' }],
    workspace: 'C:/ws',
    has_workspace: true,
  }
}

const fresh = await svc.targets({ fresh: true })
assert.deepEqual(calls, ['/api/targets?fresh=1'], 'fresh 应绕过仪表盘缓存并使用 fresh=1')
assert.equal(fresh.targets[0].name, 'fresh-new', 'fresh 不应复用旧的 in-flight 列表')
assert.equal(svc._targetsCache.value.targets[0].name, 'fresh-new', 'fresh 结果应回填插件缓存')

// 非 fresh 在缓存有效期内仍可命中缓存。
const cached = await svc.targets()
assert.equal(cached.targets[0].name, 'fresh-new')
assert.equal(calls.length, 1)

console.log('targets-fresh-cache-ok')