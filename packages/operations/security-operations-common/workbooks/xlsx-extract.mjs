/**
 * 受控 xlsx 提取入口：组装 ZIP 层与 XML 层，输出工作表/单元格原值。
 * 不执行公式、宏、外部链接；全部资源上限见 zip-reader 的 LIMITS。
 */
import { LIMITS, ExtractError, decodeEntities, readZipEntries, indexEntries, readEntry } from './zip-reader.mjs'
import { parseWorkbook, parseSharedStrings, columnToIndex } from './xlsx-xml.mjs'

export { LIMITS, ExtractError }

function cellValue(type, body, sharedStrings, issue) {
  if (type === 'inlineStr') {
    const inline = /<is>([\s\S]*?)<\/is>/.exec(body)?.[1] ?? ''
    return decodeEntities([...inline.matchAll(/<t[^>]*>([\s\S]*?)<\/t>/g)].map(match => match[1]).join(''))
  }
  const raw = /<v>([\s\S]*?)<\/v>/.exec(body)?.[1]
  if (raw === undefined) return null
  const text = decodeEntities(raw)
  if (type === 'b') return text === '1' ? 'TRUE' : 'FALSE'
  if (type !== 's') return text
  const index = Number.parseInt(text, 10)
  if (Number.isInteger(index) && index >= 0 && index < sharedStrings.length) return sharedStrings[index]
  issue('shared_string_out_of_range', `索引 ${text}`)
  return null
}

function readRowCells(xml, sharedStrings, limits, issue) {
  const cells = []
  let lastIndex = -1
  for (const [, attrs, body = ''] of xml.matchAll(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)) {
    const reference = /r="([A-Z]+)(\d+)"/.exec(attrs)
    const index = reference ? columnToIndex(reference[1]) : lastIndex + 1
    if (index >= limits.maxCols) continue
    lastIndex = index
    const type = /t="([^"]*)"/.exec(attrs)?.[1] ?? ''
    const value = cellValue(type, body, sharedStrings, issue)
    if (/<f\b/.test(body)) issue('formula_present', reference?.[0] ?? '未知单元格')
    if (type === 'e') issue('cell_error_value', value ?? '')
    if (value === null) continue
    if (value.length > limits.maxCellLength) issue('cell_truncated', reference?.[0] ?? '')
    cells.push({ index, ref: reference ? reference[1] + reference[2] : undefined, value: value.slice(0, limits.maxCellLength) })
  }
  return cells
}

function parseSheet(buffer, entry, sharedStrings, limits, issues, sheetName) {
  const xml = readEntry(buffer, entry, limits).toString('utf8')
  const rows = []
  let rowNumber = 0
  const rowPattern = /<row\b([^>]*)>([\s\S]*?)<\/row>|<row\b([^>]*)\/>/g
  for (const [, opening, body = '', empty] of xml.matchAll(rowPattern)) {
    if (rows.length >= limits.maxRowsPerSheet) {
      issues.push({ sheet: sheetName, kind: 'rows_truncated', detail: `超过 ${limits.maxRowsPerSheet} 行` })
      return { rows, truncated: true }
    }
    const declared = Number.parseInt(/r="(\d+)"/.exec(opening ?? empty)?.[1] ?? '', 10)
    rowNumber = Number.isFinite(declared) ? declared : rowNumber + 1
    const cells = readRowCells(body, sharedStrings, limits, (kind, detail) => issues.push({ sheet: sheetName, row: rowNumber, kind, detail }))
    if (cells.length) rows.push({ row: rowNumber, cells })
  }
  return { rows, truncated: false }
}

function detectMacroAndLinks(entries, issues) {
  const macro = entries.some(entry => /vbaProject/i.test(entry.name))
  if (macro) issues.push({ kind: 'macro_present', detail: '工作簿包含宏，仅提取单元格缓存值，未执行宏' })
  const externals = entries.filter(entry => /^xl\/externalLinks\//.test(entry.name))
  if (externals.length > 0) issues.push({ kind: 'external_links_present', detail: '工作簿包含外部链接，未解析外部数据' })
  const contentType = entries.find(entry => entry.name === '[Content_Types].xml')
  return { macro, externalLinks: externals.length > 0, contentTypePresent: Boolean(contentType) }
}

export function extractWorkbook(buffer, options = {}) {
  const limits = { ...LIMITS, ...(options.limits ?? {}) }
  if (!Buffer.isBuffer(buffer)) throw new ExtractError('invalid_input', '附件内容必须是内存缓冲区')
  if (buffer.length === 0) throw new ExtractError('invalid_input', '附件为空')
  if (buffer.length > limits.maxBytes) {
    throw new ExtractError('limits', `附件 ${buffer.length} 字节超过上限 ${limits.maxBytes}`)
  }
  const issues = []
  const entries = readZipEntries(buffer, limits)
  const byName = indexEntries(entries)
  const features = detectMacroAndLinks(entries, issues)
  const sheetDefs = parseWorkbook(buffer, byName, limits)
  const sharedStrings = parseSharedStrings(buffer, byName, limits)
  const sheets = []
  for (const def of sheetDefs) {
    const entry = def.path ? byName.get(def.path) : undefined
    if (!entry) {
      issues.push({ sheet: def.name, kind: 'sheet_unreadable', detail: '未找到工作表数据文件' })
      sheets.push({ name: def.name, rows: [], truncated: false })
      continue
    }
    const parsed = parseSheet(buffer, entry, sharedStrings, limits, issues, def.name)
    sheets.push({ name: def.name, rows: parsed.rows, truncated: parsed.truncated })
  }
  return { sheets, issues, features }
}
