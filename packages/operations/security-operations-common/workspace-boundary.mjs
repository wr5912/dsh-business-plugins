import { lstatSync, realpathSync } from 'node:fs'
import { isAbsolute, relative, resolve, sep } from 'node:path'

export const DEFAULT_WORKSPACE = '/work/task'
export const PROJECT_WORKSPACE = '/work/project'

function configuredWorkspace(environment = process.env) {
  const value = environment?.DSH_WORKSPACE_PATH
  return value === PROJECT_WORKSPACE ? PROJECT_WORKSPACE : DEFAULT_WORKSPACE
}

export function workspaceRoot(environment = process.env) {
  return configuredWorkspace(environment)
}

export function workspacePermission(environment = process.env) {
  return configuredWorkspace(environment) === PROJECT_WORKSPACE
    && environment?.DSH_PERMISSION_MODE === 'workspace-write'
    ? 'workspace-write'
    : 'read-only'
}

export function resolveWorkspacePath(value, environment = process.env) {
  const root = configuredWorkspace(environment)
  const target = isAbsolute(value) ? resolve(value) : resolve(root, value)
  // 路径在交给原生工具前不能用词法归并消去可能指向外部的符号链接层。
  if (value.split(sep).includes('..') || !within(root, target)) return { root, target, inside: false }
  let cursor = root
  for (const part of relative(root, target).split(sep).filter(Boolean)) {
    cursor = resolve(cursor, part)
    if (!validComponent(root, cursor)) return { root, target, inside: false }
  }
  return { root, target, inside: true }
}

function within(root, path) {
  return path === root || path.startsWith(root + sep)
}

function validComponent(root, path) {
  let info
  try {
    info = lstatSync(path)
  } catch (error) {
    return error?.code === 'ENOENT' || error?.code === 'ENOTDIR'
  }
  try {
    return !info.isSymbolicLink() || within(root, realpathSync(path))
  } catch {
    return false
  }
}

export function isWorkspacePath(value, environment = process.env) {
  return typeof value === 'string' && resolveWorkspacePath(value, environment).inside
}

export function canWriteWorkspace(environment = process.env) {
  return workspacePermission(environment) === 'workspace-write'
}

const protectedRoots = ['/var/lib/dsh', '/opt/dsh-managed', '/opt/dsh-presets']

export function workspaceToolDenial(tool, args, environment, writable) {
  const input = args && typeof args === 'object' && !Array.isArray(args) ? args : {}
  const paths = ['file_path', 'path', 'directory', 'cwd']
    .map(key => input[key])
    .filter(value => typeof value === 'string')
    .map(value => ({ value, ...resolveWorkspacePath(value, environment) }))
  if (paths.some(({ target, value }) => protectedRoots.some(root => within(root, target))
    || /(?:^|[/\\])\.env(?:$|[/\\.])/u.test(value))) return '不得访问 DSH 数据、凭据或 managed/preset 平面'
  if (paths.some(path => !path.inside)) return '文件能力仅限当前 Candidate workspace'
  if (tool !== 'write' && tool !== 'edit') return
  if (!writable) return '当前运行工作区为只读，只有开发实例的受信项目工作区允许写入'
  if (!paths.length) return '写操作缺少可验证的 workspace 路径'
}
