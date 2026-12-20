import { isIP } from 'node:net'
import { AssetWorkbookError, fail, nonempty, record } from './workbook-contract.mjs'

const ASSET_HEADERS = {
  ip: ['ip', 'ip地址', '设备ip', '资产ip', 'ipv4', 'ipv4地址', '设备地址', '资产地址',
    '管理地址', '管理ip', '管理ip地址', '业务地址', '业务ip', '业务ip地址'],
  hostname: ['hostname', 'name', '名称', '主机名', '设备名称', '资产名称', '终端名称', '设备名', '资产名', '终端名'],
  assetType: ['assettype', 'type', '类型', '设备类型', '资产类型', '设备类别', '资产类别', '类别'],
  os: ['os', '操作系统', '系统'],
  deployForm: ['deployform', '部署形态', '部署方式'],
  modelId: ['modelid', '型号id'],
  hostAssetId: ['hostassetid', '宿主id', '宿主资产id'],
}
const importTypes = { 交换机: 'switch', 路由器: 'router', 防火墙: 'firewall', 主机: 'host', 服务器: 'server' }
// 与资产预览的可写文本校验保持一致；保留未知但有效的用户自定义文本。
const IMPORT_TEXT_LIMITS = {
  hostname: { limit: 255, label: '主机名' },
  assetType: { limit: 255, label: '资产类型' },
  os: { limit: 255, label: '操作系统' },
  deployForm: { limit: 64, label: '部署形态' },
}
export const assetField = label => Object.entries(ASSET_HEADERS).find(([, names]) =>
  names.includes(String(label).normalize('NFKC').trim().toLowerCase().replace(/[\s_-]/gu, '')))?.[0]

function columnsWithIpValues(rows) {
  const ipValues = new Set()
  for (const row of rows) {
    for (const cell of row.cells) {
      if (isIP(String(cell.value ?? '').trim()) === 4) ipValues.add(cell.index)
    }
  }
  return ipValues
}

function selectedIpLocation(sheet, header, source, choices, rows) {
  const ipHeaders = header.cells.filter(cell => assetField(cell.value) === 'ip')
  const ipValues = ipHeaders.length ? undefined : columnsWithIpValues(rows)
  const possible = ipValues ? header.cells.filter(cell => ipValues.has(cell.index)
    && String(cell.value).trim() && !assetField(cell.value)) : ipHeaders
  const locations = possible.map(cell => ({ ...source, sheet, row: header.row, column: cell.index + 1, label: String(cell.value) }))
  const selected = locations.find(location => choices.some(choice =>
    ['attachment_id', 'filename', 'sheet', 'row', 'column', 'label'].every(key => location[key] === choice[key])))
  if (locations.length && !selected && ipHeaders.length !== 1) {
    const columns = locations.map(location => `第 ${location.column} 列「${location.label}」`).join('、')
    const reason = ipHeaders.length ? '有多列地址' : '未识别到明确的 IP 表头，以下列含有效 IPv4 地址'
    throw new AssetWorkbookError('AMBIGUOUS_IP_HEADER',
      `${source.filename && source.filename !== sheet ? source.filename + ' ' : ''}${sheet} 第 ${header.row} 行${reason}：${columns}。请指定哪一列作为纳管 IP。`,
      { ip_header_choices: locations })
  }
  return selected
}

function assetColumns(sheet, header, source = {}, choices = [], rows = []) {
  const selected = selectedIpLocation(sheet, header, source, choices, rows)
  const fields = new Map()
  for (const cell of header.cells) {
    const field = selected?.column === cell.index + 1 ? 'ip' : assetField(cell.value)
    if (!field || (field === 'ip' && selected && selected.column !== cell.index + 1)) continue
    if ([...fields.values()].includes(field)) fail('DUPLICATE_HEADER', sheet + '第' + header.row + '行有重复的资产字段。')
    fields.set(cell.index, field)
  }
  return {
    fields,
    ipColumn: [...fields].find(([, field]) => field === 'ip')?.[0],
    lastColumn: Math.max(...header.cells.map(cell => cell.index)),
  }
}

function fieldValue(field, value, at) {
  if (field === 'modelId' || field === 'hostAssetId') {
    const id = Number(value)
    if (!/^[1-9]\d*$/u.test(value) || !Number.isSafeInteger(id)) fail('INVALID_ASSET_FIELD', at + '的标识必须是可精确读取的正整数。')
    return id
  }
  return field === 'assetType' && Object.hasOwn(importTypes, value) ? importTypes[value] : value
}

function hasRowData(row) {
  return row.cells.some(cell => String(cell.value ?? '').trim())
}

function assetCandidate(sheet, row, { fields, lastColumn }, rectangular = false) {
  const at = sheet + '第' + row.row + '行'
  if (rectangular && row.cells.length !== lastColumn + 1) fail('COLUMN_COUNT', at + '的列数与表头不一致。')
  const candidate = {}
  for (const cell of row.cells) {
    const field = fields.get(cell.index), value = String(cell.value ?? '').trim()
    if (cell.index > lastColumn) fail('COLUMN_COUNT', at + '有超出表头的列。')
    if (!field || !value) continue
    candidate[field] = fieldValue(field, value, at)
  }
  if (!hasRowData(row)) return undefined
  if (isIP(candidate.ip ?? '') !== 4) fail('INVALID_ASSET_IP', at + '需要有效且明确的 IPv4 地址。')
  return candidate
}

function appendUniqueAssets(sheet, rows, columns, locations, result) {
  for (const row of rows) {
    const at = sheet + '第' + row.row + '行'
    const candidate = assetCandidate(sheet, row, columns)
    if (!candidate) continue
    if (locations.has(candidate.ip)) fail('DUPLICATE_ASSET_IP', at + '的 IP 与' + locations.get(candidate.ip) + '重复，请先核对。')
    locations.set(candidate.ip, at)
    result.import_candidates.push(candidate)
    result.import_rows.push({ sheet, row: row.row })
  }
}

export function mapImportSheets(sheets, strict = true, source) {
  const result = { import_candidates: [], import_rows: [] }
  const locations = new Map()
  for (const sheet of sheets) {
    const [header, ...rows] = sheet.rows
    if (!header) continue
    const columns = assetColumns(sheet.name, header, source)
    if (columns.ipColumn === undefined) {
      if (!strict) return {}
      fail('UNKNOWN_HEADER', sheet.name + '第' + header.row + '行需要有明确的 IP 表头。')
    }
    appendUniqueAssets(sheet.name, rows, columns, locations, result)
  }
  if (!result.import_candidates.length && strict) fail('EMPTY_WORKBOOK', '清单只有表头或空行，没有可确认的资产。')
  return result.import_candidates.length ? result : {}
}

export function wantsQuarantine(options) {
  if (options !== undefined && (!record(options) || (options.skipInvalidRows !== undefined && typeof options.skipInvalidRows !== 'boolean'))) {
    fail('INVALID_IMPORT_OPTIONS', '跳过独立错误行必须使用明确的布尔选项。')
  }
  return options?.skipInvalidRows === true && Object.hasOwn(options, 'skipInvalidRows')
}

export function importIpChoices(options) {
  const choices = options?.ipColumns ?? (options?.ipColumn ? [options.ipColumn] : [])
  if (!Array.isArray(choices) || choices.some(choice => !record(choice)
    || !Number.isSafeInteger(choice.column) || choice.column < 1
    || !Number.isSafeInteger(choice.row) || choice.row < 1
    || ![choice.filename, choice.sheet, choice.label].every(nonempty))) {
    fail('INVALID_IMPORT_OPTIONS', '地址列选择必须对应原表的文件、工作表、行号和列号。')
  }
  return choices
}

function parseRowIp(sheet, row, ipColumn) {
  const rawIP = String(row.cells.find(cell => cell.index === ipColumn)?.value ?? '').trim()
  if (isIP(rawIP) === 4) return rawIP
  const labels = row.cells.map(cell => assetField(cell.value)).filter(Boolean)
  if (assetField(rawIP) === 'ip' || (labels.includes('ip') && new Set(labels).size > 1)) {
    fail('AMBIGUOUS_HEADER', sheet + '第' + row.row + '行含另一个可能的资产表头，无法核实单一列映射。')
  }
}

function validateTextFields(candidate, { sheet, row }) {
  for (const [field, { limit, label }] of Object.entries(IMPORT_TEXT_LIMITS)) {
    const value = candidate[field]
    if (value && (value.length > limit || /[\u0000-\u001f]/u.test(value))) {
      fail('INVALID_ASSET_FIELD', sheet + '第' + row + '行的' + label + '长度超限或含控制字符。')
    }
  }
}

function collectImportRow(row, location, columns, rectangular, rowsByIp, rowErrors) {
  const ip = parseRowIp(location.sheet, row, columns.ipColumn)
  let candidate
  try {
    const values = assetCandidate(location.sheet, row, columns, rectangular)
    validateTextFields(values, location)
    candidate = values
  } catch (error) {
    if (!(error instanceof AssetWorkbookError)) throw error
    rowErrors.push({ ...location, code: error.code, error: error.message })
  }
  if (!ip) return
  if (!rowsByIp.has(ip)) rowsByIp.set(ip, [])
  rowsByIp.get(ip).push({ candidate, location })
}

export function collectAssetImportRows(parsed, source, rowsByIp, rowErrors, choices) {
  let hasData = false
  for (const sheet of parsed.sheets) {
    const [header, ...rows] = sheet.rows
    if (!header) continue
    const columns = assetColumns(sheet.name, header, source, choices, rows)
    if (columns.ipColumn === undefined) fail('UNKNOWN_HEADER', sheet.name + '第' + header.row + '行需要有明确的 IP 表头。')
    for (const row of rows) {
      if (!hasRowData(row)) continue
      hasData = true
      const location = { ...source, sheet: sheet.name, row: row.row }
      collectImportRow(row, location, columns, parsed.import_format === 'csv', rowsByIp, rowErrors)
    }
  }
  if (!hasData) fail('EMPTY_WORKBOOK', '清单只有表头或空行，没有可确认的资产。')
}

export function mergeAssetImportRows(rowsByIp) {
  const importCandidates = [], importRows = [], duplicateRows = [], conflicts = []
  const fields = Object.keys(ASSET_HEADERS)
  for (const [ip, entries] of rowsByIp) {
    const [{ candidate, location }] = entries
    if (entries.length > 1) {
      const locations = entries.map(entry => entry.location)
      if (!candidate || entries.some(entry => !entry.candidate || fields.some(field => entry.candidate[field] !== candidate[field]))) {
        conflicts.push({ ip, locations })
        continue
      }
      duplicateRows.push({ ip, locations })
    }
    if (candidate) {
      importCandidates.push(candidate)
      importRows.push(location)
    }
  }
  return { importCandidates, importRows, duplicateRows, conflicts }
}

export function rejectedAssetImportRows({ importCandidates, conflicts }, rowErrors, skipInvalidRows) {
  const diagnostics = { row_errors: rowErrors }
  if (conflicts.length) return new AssetWorkbookError('CONFLICTING_ASSET_IP', '同一 IP 在所选清单中的资产字段有冲突，请核对原来源。', { ...diagnostics, conflicts })
  if (rowErrors.length && !skipInvalidRows) return new AssetWorkbookError('INVALID_ASSET_ROWS', '所选清单含错误行，请修正来源，或明确选择跳过这些独立错误行。', diagnostics)
  if (!importCandidates.length) return new AssetWorkbookError('EMPTY_WORKBOOK', '所选清单没有可确认的资产。', diagnostics)
}
