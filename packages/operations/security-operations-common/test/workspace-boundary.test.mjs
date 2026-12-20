import assert from 'node:assert/strict'
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import test from 'node:test'
import { PROJECT_WORKSPACE, resolveWorkspacePath } from '../workspace-boundary.mjs'

test('已存在的链接无法解析时拒绝，普通新文件仍可交给工作区工具创建', t => {
  const notFound = Object.assign(new Error('fixture path not found'), { code: 'ENOENT' })
  const link = PROJECT_WORKSPACE + '/missing-target-link'
  const newFile = PROJECT_WORKSPACE + '/new-file'
  const actualLstat = fs.lstatSync
  const actualRealpath = fs.realpathSync
  const lstat = t.mock.method(fs, 'lstatSync', (path, ...args) => {
    if (path === link) return { isSymbolicLink: () => true }
    if (path === newFile) throw notFound
    return actualLstat(path, ...args)
  })
  const realpath = t.mock.method(fs, 'realpathSync', (path, ...args) => {
    if (path === link) throw notFound
    return actualRealpath(path, ...args)
  })
  t.after(() => {
    lstat.mock.restore()
    realpath.mock.restore()
    syncBuiltinESMExports()
  })
  syncBuiltinESMExports()
  const environment = { DSH_WORKSPACE_PATH: PROJECT_WORKSPACE, DSH_PERMISSION_MODE: 'workspace-write' }
  assert.equal(resolveWorkspacePath(link, environment).inside, false)
  assert.equal(resolveWorkspacePath(newFile, environment).inside, true)
})
