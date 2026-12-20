import { isIP } from 'node:net'
import { LIMITS } from './zip-reader.mjs'
import { AssetWorkbookError, ASSET_WORKBOOK_LIMITS, bounded, fail } from './workbook-contract.mjs'
import { assetField, wantsQuarantine, importIpChoices, collectAssetImportRows,
  mergeAssetImportRows, rejectedAssetImportRows } from './asset-import-rows.mjs'

function textSheet(name, records, validateWidth = true, limits = ASSET_WORKBOOK_LIMITS) {
  if (!records.length) fail('EMPTY_WORKBOOK', '清单没有表头或数据。')
  if (records.length > limits.maxOutputRows) fail('OUTPUT_ROW_LIMIT', `清单超过 ${limits.maxOutputRows} 行（含表头），请拆分后导入。`)
  const width = records[0].values.length
  if (width > LIMITS.maxCols) fail('OUTPUT_COL_LIMIT', '清单列数超过读取上限。')
  const rows = records.map(({ row, values }) => {
    if (validateWidth && values.length !== width) fail('COLUMN_COUNT', name + '第' + row + '行的列数与表头不一致。')
    if (values.some(value => value.length > LIMITS.maxCellLength)) fail('CELL_LIMIT', name + '第' + row + '行有单元格超过读取上限。')
    return { row, cells: values.map((value, index) => ({ index, value })) }
  })
  return { sheets: [{ name, rows }], row_count: rows.length }
}

function decodeCsv(buffer) {
  let input
  try { input = new TextDecoder('utf-8', { fatal: true }).decode(buffer) }
  catch { fail('UNSUPPORTED_ENCODING', 'CSV 需要有效的 UTF-8 编码，可使用带 BOM 的文件。') }
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/u.test(input)) fail('INVALID_CSV', 'CSV 包含不能作为清单读取的控制字符。')
  return input.replace(/\r\n?/gu, '\n')
}

function readQuotedField(input, start, row) {
  let value = '', lineBreaks = 0
  for (let index = start + 1; index < input.length; index++) {
    const char = input[index]
    if (char === '"') {
      if (input[index + 1] !== '"') return { value, lineBreaks, end: index + 1 }
      index++
    }
    if (char === '\n') lineBreaks++
    value += char
  }
  fail('INVALID_CSV', 'CSV第' + row + '行有未闭合引号。')
}

function readCsvField(input, start, row) {
  if (input[start] === '"') return readQuotedField(input, start, row)
  let end = start
  while (end < input.length && input[end] !== ',' && input[end] !== '\n') {
    if (input[end] === '"') fail('INVALID_CSV', 'CSV第' + row + '行的引号不匹配。')
    end++
  }
  return { value: input.slice(start, end), lineBreaks: 0, end }
}

export function parseAssetCsv(buffer, validateWidth, limits) {
  const input = decodeCsv(buffer)
  const records = []
  let values = [], line = 1, row = 1
  for (let start = 0; start <= input.length;) {
    const { value, lineBreaks, end } = readCsvField(input, start, row)
    const separator = input[end]
    if (separator !== undefined && separator !== ',' && separator !== '\n') {
      fail('INVALID_CSV', 'CSV第' + row + '行的引号不匹配。')
    }
    if (values.length >= LIMITS.maxCols) fail('OUTPUT_COL_LIMIT', 'CSV第' + row + '行的列数超过读取上限。')
    if (value.length > LIMITS.maxCellLength) fail('CELL_LIMIT', 'CSV第' + row + '行有单元格超过读取上限。')
    values.push(value)
    line += lineBreaks
    start = end + 1
    if (separator === ',') continue
    if (values.length > 1 || values[0].trim()) records.push({ row, values })
    if (records.length > limits.maxOutputRows) fail('OUTPUT_ROW_LIMIT', `CSV 超过 ${limits.maxOutputRows} 行（含表头），请拆分。`)
    values = []
    row = ++line
  }
  return textSheet('CSV', records, validateWidth, limits)
}

export function assetMarkdownCells(line) {
  const value = line.trim()
  const cells = ['']
  for (let index = 0; index < value.length; index++) {
    const char = value[index]
    if (char === '\\' && ['\\', '|'].includes(value[index + 1])) {
      cells[cells.length - 1] += value[++index]
    } else if (char === '|') cells.push('')
    else cells[cells.length - 1] += char
  }
  if (value.startsWith('|')) cells.shift()
  if (cells.length > 1 && cells.at(-1) === '') cells.pop()
  return cells.map(cell => cell.trim())
}

export function assetMarkdownTableIndex(input) {
  const lines = input.replace(/\r\n?/gu, '\n').split('\n')
  return lines.findIndex((line, index) => line.includes('|') && lines[index + 1]?.includes('|')
    && assetMarkdownCells(lines[index + 1]).every(value => /^:?-{3,}:?$/u.test(value)))
}

function markdownTable(input) {
  if (typeof input !== 'string' || Buffer.byteLength(input, 'utf8') > ASSET_WORKBOOK_LIMITS.maxOutputBytes)
    fail('OUTPUT_LIMIT', 'Markdown 资产表超过读取上限。')
  const lines = input.replace(/\r\n?/gu, '\n').split('\n')
  const index = assetMarkdownTableIndex(input)
  if (index < 0) fail('INVALID_MARKDOWN_TABLE', '请提供带表头和分隔行的 Markdown 资产表。')
  const header = assetMarkdownCells(lines[index])
  if (header.length !== assetMarkdownCells(lines[index + 1]).length) fail('COLUMN_COUNT', 'Markdown第' + (index + 2) + '行的分隔列与表头不一致。')
  const records = [{ row: index + 1, values: header }]
  let end = index + 2
  for (; end < lines.length && lines[end].trim(); end++) {
    if (/^\s*[\x60~]{3,}/u.test(lines[end])) break
    if (!lines[end].includes('|')) fail('COLUMN_COUNT', 'Markdown第' + (end + 1) + '行缺少表格分隔。')
    records.push({ row: end + 1, values: assetMarkdownCells(lines[end]) })
  }
  if (assetMarkdownTableIndex(lines.slice(index + 2).join('\n')) >= 0) fail('MULTIPLE_MARKDOWN_TABLES', '消息内有多张 Markdown 表格，请单独提供要纳管的表。')
  return { records, header, headerRow: index + 1, end, lines }
}

function requireContinuousTable({ header, headerRow, end, lines }, choices, source) {
  const choice = choices.find(item => item.filename === source.filename && item.sheet === 'Markdown' && item.row === headerRow)
  const ipColumn = choice ? choice.column - 1 : header.findIndex(label => assetField(label) === 'ip')
  const detached = lines.slice(end).findIndex(line => line.includes('|')
    && (line.trimStart().startsWith('|') || isIP(assetMarkdownCells(line)[ipColumn] ?? '') === 4))
  if (detached >= 0) fail('AMBIGUOUS_MARKDOWN_ROWS', 'Markdown第' + (end + detached + 1) + '行疑似资产表数据，请将资产行连续放在同一张表内。')
}

export function parseAssetMarkdown(input, options) {
  const skipInvalidRows = wantsQuarantine(options)
  const table = markdownTable(input)
  const choices = importIpChoices(options)
  const source = { filename: 'Markdown' }
  requireContinuousTable(table, choices, source)
  const parsed = textSheet('Markdown', table.records)
  const rowErrors = [], rowsByIp = new Map()
  collectAssetImportRows(parsed, source, rowsByIp, rowErrors, choices)
  const merged = mergeAssetImportRows(rowsByIp)
  const { importCandidates, importRows, conflicts, duplicateRows } = merged
  if (!skipInvalidRows) {
    if (rowErrors.length) throw new AssetWorkbookError(rowErrors[0].code, rowErrors[0].error, { row_errors: rowErrors })
    const repeated = (conflicts[0] ?? duplicateRows[0])?.locations
    if (repeated) throw new AssetWorkbookError('DUPLICATE_ASSET_IP', 'Markdown第' + repeated[1].row + '行的 IP 与第' + repeated[0].row + '行重复，请先核对。', { conflicts })
    return bounded({ ...parsed, import_candidates: importCandidates, import_rows: importRows.map(({ sheet, row }) => ({ sheet, row })) })
  }
  const rejection = rejectedAssetImportRows(merged, rowErrors, skipInvalidRows)
  if (rejection) throw rejection
  return bounded({ ...parsed, import_candidates: importCandidates, import_rows: importRows,
    import_audit: { skip_invalid_rows: skipInvalidRows, skipped_rows: rowErrors, duplicate_rows: duplicateRows } })
}
