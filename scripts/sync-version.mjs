#!/usr/bin/env node
/**
 * 版本号单源同步：package.json.version 为唯一真源，VERSION 文件由本脚本生成。
 * 默认写入 VERSION；--check 仅校验一致性（不一致返回退出码 1，不写文件）。
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
const version = String(pkg.version || '').trim()
if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
  console.error(`package.json.version 不合法：${version}`)
  process.exit(2)
}
const target = join(ROOT, 'VERSION')
const expected = `${version}\n`
const checkOnly = process.argv.includes('--check')

if (checkOnly) {
  let current = ''
  try {
    current = readFileSync(target, 'utf8')
  } catch {
    console.error('缺少 VERSION 文件，请运行 node scripts/sync-version.mjs')
    process.exit(1)
  }
  if (current !== expected) {
    console.error(`VERSION (${JSON.stringify(current.trim())}) 与 package.json.version (${version}) 不一致，请运行 node scripts/sync-version.mjs`)
    process.exit(1)
  }
  console.log(`VERSION 与 package.json.version 一致：${version}`)
  process.exit(0)
}

writeFileSync(target, expected, 'utf8')
console.log(`已同步 VERSION -> ${version}`)
