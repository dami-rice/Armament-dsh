import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import { ProxyPool, DIRECT_ID } from '../../proxy_pool.js'
const dir = await mkdtemp(join(tmpdir(), 'arm-pool-'))
try {
  const pool = new ProxyPool(join(dir, 'proxy-pool.json'))
  let snap = await pool.snapshot()
  assert.equal(snap.default_id, DIRECT_ID)
  const a = await pool.add({ name: 'A', url: 'http://user:pass@127.0.0.1:7890', note: 'n' })
  assert.ok(a.id.startsWith('px_'))
  assert.ok(!a.display_url.includes('pass'))
  snap = await pool.snapshot()
  assert.equal(snap.default_id, a.id)
  let r = await pool.resolve()
  assert.equal(r.mode, 'proxy'); assert.equal(r.proxy_url, 'http://user:pass@127.0.0.1:7890')
  r = await pool.resolve('direct')
  assert.equal(r.mode, 'direct')
  await pool.setDefault('direct')
  assert.equal((await pool.snapshot()).default_id, 'direct')
  await pool.update(a.id, { enabled: false })
  await assert.rejects(() => pool.setDefault(a.id), /已禁用/)
  await assert.rejects(() => pool.resolve(a.id), /已禁用/)
  await pool.setDefault('direct')
  await pool.remove(a.id)
  snap = await pool.snapshot()
  assert.equal(snap.default_id, 'direct')
  console.log('proxy-pool-ok')
} finally { await rm(dir, { recursive: true, force: true }) }

