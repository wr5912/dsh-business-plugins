import { LIMITS } from './zip-reader.mjs'

export const ASSET_WORKBOOK_LIMITS = Object.freeze({
  ...LIMITS,
  maxOutputRows: 200,
  // UTF-8 字节数比字符数更严格；同时限制完整返回对象的实际序列化大小。
  maxOutputBytes: 64 * 1024,
})
// 只供业务运行时在本地核验整份来源，完整结果须另存为受控证据。
export const ASSET_WORKBOOK_MANAGED_LIMITS = Object.freeze({
  ...ASSET_WORKBOOK_LIMITS,
  maxRowsPerSheet: 8192,
  maxOutputRows: 8192,
  maxOutputBytes: 16 * 1024 * 1024,
  maxImportCandidates: 4096,
  maxTotalInputBytes: 32 * 1024 * 1024,
})
export const record = value => value !== null && typeof value === 'object' && !Array.isArray(value)
export const nonempty = value => typeof value === 'string' && value.length > 0
export const fail = (code, message) => { throw new AssetWorkbookError(code, message) }

export class AssetWorkbookError extends Error {
  constructor(code, message, diagnostics) {
    super(message)
    this.name = 'AssetWorkbookError'
    this.code = code
    Object.assign(this, diagnostics)
  }
}

function requireManagedOutputBytes(value, limit) {
  let remaining = limit
  const charge = bytes => {
    remaining -= bytes
    if (remaining < 0) fail('OUTPUT_LIMIT', '工作簿完整结果超过 16 MiB 内部证据上限，请拆分文件。')
  }
  // 逐值核计 JSON，避免重复共享字符串或原始位置在检查前整体展开。
  const visit = item => {
    if (Array.isArray(item)) {
      charge(2 + Math.max(0, item.length - 1))
      for (const member of item) visit(member)
    } else if (record(item)) {
      charge(2)
      let first = true
      for (const [name, member] of Object.entries(item)) {
        if (member === undefined) continue
        charge(Buffer.byteLength(JSON.stringify(name), 'utf8') + (first ? 1 : 2))
        first = false
        visit(member)
      }
    } else charge(Buffer.byteLength(JSON.stringify(item ?? null), 'utf8'))
  }
  visit(value)
}

export function bounded(value, limits = ASSET_WORKBOOK_LIMITS) {
  if (limits === ASSET_WORKBOOK_MANAGED_LIMITS) requireManagedOutputBytes(value, limits.maxOutputBytes)
  else if (Buffer.byteLength(JSON.stringify(value), 'utf8') > limits.maxOutputBytes) {
    fail('OUTPUT_LIMIT', '工作簿完整结果超过 64 KiB 输出预算，不能部分解析或部分导入；请拆分文件。')
  }
  return value
}
