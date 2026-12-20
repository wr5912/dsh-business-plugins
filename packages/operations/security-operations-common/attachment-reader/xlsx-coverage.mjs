import { ExtractError } from './xlsx-extract.mjs'
import { columnToIndex, parseWorkbookSheets } from './xlsx-xml.mjs'
import { LIMITS, readZipEntries, readEntry, zipDirectoryEnd } from './zip-reader.mjs'
import { ASSET_WORKBOOK_LIMITS, fail, nonempty, record, bounded } from './workbook-contract.mjs'

/** ZIP 路径不得借正规化隐藏歧义；去重同时覆盖大小写和 Unicode 等价名。 */
export function canonicalZipPath(name) {
  if (!nonempty(name) || /[\\:\u0000-\u001f\u007f]/u.test(name) || name.startsWith('/')) {
    fail('UNSAFE_ZIP_PATH', '附件包含非正规或不安全的 ZIP 路径。')
  }
  const leaf = name.endsWith('/') ? name.slice(0, -1) : name
  if (!leaf || leaf.split('/').some(part => !part || part === '.' || part === '..')) {
    fail('UNSAFE_ZIP_PATH', '附件包含目录穿越或非正规 ZIP 路径。')
  }
  return leaf.normalize('NFC').toLowerCase()
}

function requireExtraFields(buffer, start, length) {
  const end = start + length
  let cursor = start
  while (cursor < end) {
    if (cursor + 4 > end) fail('INVALID_ZIP', 'ZIP 扩展字段损坏。')
    const tag = buffer.readUInt16LE(cursor)
    const size = buffer.readUInt16LE(cursor + 2)
    if (tag === 0x0001) fail('UNSUPPORTED_ZIP', '不支持 ZIP64 工作簿。')
    cursor += 4 + size
    if (cursor > end) fail('INVALID_ZIP', 'ZIP 扩展字段越界。')
  }
}

function checkedDirectory(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 22) fail('INVALID_ZIP', '附件不是有效的 xlsx 工作簿。')
  if (buffer.length > LIMITS.maxBytes) fail('FILE_LIMIT', '附件超过 5 MiB 读取上限。')
  const eocd = zipDirectoryEnd(buffer)
  if (eocd < 0) fail('INVALID_ZIP', 'ZIP 结尾记录不完整。')
  const count = buffer.readUInt16LE(eocd + 10)
  const centralSize = buffer.readUInt32LE(eocd + 12)
  const centralStart = buffer.readUInt32LE(eocd + 16)
  if (buffer.readUInt16LE(eocd + 4) !== 0 || buffer.readUInt16LE(eocd + 6) !== 0
    || buffer.readUInt16LE(eocd + 8) !== count || count === 0 || count > LIMITS.maxEntries
    || count === 0xffff || centralSize === 0xffffffff || centralStart === 0xffffffff
    || centralStart + centralSize !== eocd) {
    fail('ZIP_LIMIT_OR_STRUCTURE', 'ZIP 分卷、条目数量或中央目录不符合受控工作簿要求。')
  }
  return { start: centralStart, end: eocd }
}

function verifyDirectoryEntry(buffer, cursor, end, entry) {
  if (cursor + 46 > end || buffer.readUInt32LE(cursor) !== 0x02014b50) fail('INVALID_ZIP', 'ZIP 中央目录损坏。')
  const flags = buffer.readUInt16LE(cursor + 8)
  const crc = buffer.readUInt32LE(cursor + 16)
  const nameLength = buffer.readUInt16LE(cursor + 28)
  const extraLength = buffer.readUInt16LE(cursor + 30)
  const commentLength = buffer.readUInt16LE(cursor + 32)
  const next = cursor + 46 + nameLength + extraLength + commentLength
  if (next > end || buffer.readUInt16LE(cursor + 34) !== 0) fail('INVALID_ZIP', 'ZIP 条目越界或来自其他分卷。')
  const nameBytes = buffer.subarray(cursor + 46, cursor + 46 + nameLength)
  if (!Buffer.from(entry.name, 'utf8').equals(nameBytes)) fail('UNSUPPORTED_ZIP', 'ZIP 文件名不是规范 UTF-8。')
  if ((flags & ~0x080e) !== 0 || ![0, 8].includes(entry.method)) fail('UNSUPPORTED_ZIP', 'ZIP 含加密或不支持的压缩特性。')
  if (entry.name.endsWith('/') && (entry.compressedSize !== 0 || entry.uncompressedSize !== 0)) {
    fail('INVALID_ZIP', 'ZIP 目录条目不应携带数据。')
  }
  requireExtraFields(buffer, cursor + 46 + nameLength, extraLength)
  return { next, flags, nameBytes, declared: [crc, entry.compressedSize, entry.uncompressedSize] }
}

function verifyDataDescriptor(buffer, end, limit, declared) {
  if (end + 12 > limit) fail('INVALID_ZIP', 'ZIP 数据描述符缺失。')
  const descriptor = buffer.readUInt32LE(end) === 0x08074b50 ? end + 4 : end
  if (descriptor + 12 > limit || declared.some((value, index) => buffer.readUInt32LE(descriptor + index * 4) !== value)) {
    fail('INVALID_ZIP', 'ZIP 数据描述符与中央目录不一致。')
  }
  return descriptor + 12
}

function verifyLocalRange(buffer, limit, entry, { flags, nameBytes, declared }) {
  const local = entry.localOffset
  if (local + 30 > limit || buffer.readUInt32LE(local) !== 0x04034b50) fail('INVALID_ZIP', 'ZIP 本地头损坏。')
  const localNameLength = buffer.readUInt16LE(local + 26)
  const localExtraLength = buffer.readUInt16LE(local + 28)
  const dataStart = local + 30 + localNameLength + localExtraLength
  const end = dataStart + entry.compressedSize
  if (end > limit || buffer.readUInt16LE(local + 6) !== flags
    || buffer.readUInt16LE(local + 8) !== entry.method
    || !buffer.subarray(local + 30, local + 30 + localNameLength).equals(nameBytes)) {
    fail('INVALID_ZIP', 'ZIP 本地头与中央目录不一致或数据越界。')
  }
  requireExtraFields(buffer, local + 30 + localNameLength, localExtraLength)
  const values = [buffer.readUInt32LE(local + 14), buffer.readUInt32LE(local + 18), buffer.readUInt32LE(local + 22)]
  if (values.some((value, index) => value !== declared[index] && (!(flags & 8) || value !== 0))) {
    fail('INVALID_ZIP', 'ZIP 本地大小或校验字段与中央目录不一致。')
  }
  return { start: local, end: flags & 8 ? verifyDataDescriptor(buffer, end, limit, declared) : end }
}

/** 所有条目先验真实展开大小与配额，不能把中央目录声明当成真实累计。 */
export function validateAssetWorkbookZip(buffer) {
  const { start, end } = checkedDirectory(buffer)
  const entries = readZipEntries(buffer, LIMITS)
  const names = new Set()
  const ranges = []
  let cursor = start
  for (const entry of entries) {
    const attributes = verifyDirectoryEntry(buffer, cursor, end, entry)
    const key = canonicalZipPath(entry.name)
    if (names.has(key)) fail('DUPLICATE_ZIP_PATH', 'ZIP 包含重复或等价路径，不能确定唯一数据。')
    names.add(key)
    ranges.push(verifyLocalRange(buffer, start, entry, attributes))
    cursor = attributes.next
  }
  if (cursor !== end) fail('INVALID_ZIP', 'ZIP 中央目录长度不一致。')
  ranges.sort((left, right) => left.start - right.start)
  for (let index = 1; index < ranges.length; index++) {
    if (ranges[index].start < ranges[index - 1].end) fail('OVERLAPPING_ZIP_ENTRIES', 'ZIP 条目数据存在重叠或重复引用。')
  }
  const contents = new Map()
  let total = 0
  for (const entry of entries) {
    const bytes = readEntry(buffer, entry, LIMITS)
    if (bytes.length > LIMITS.maxEntryUncompressed || bytes.length !== entry.uncompressedSize) {
      fail('ZIP_SIZE_MISMATCH', 'ZIP 实际展开大小与声明不一致或超过单条 16 MiB 上限。')
    }
    total += bytes.length
    if (total > LIMITS.maxTotalUncompressed) fail('ZIP_TOTAL_LIMIT', 'ZIP 实际展开总量超过 32 MiB。')
    contents.set(entry.name, bytes)
  }
  return { entries, contents, total_uncompressed_bytes: total }
}

function verifyXmlCharacters(xml) {
  for (const match of xml.matchAll(/&#(\d+|x([\da-fA-F]+));/g)) {
    const point = match[2] === undefined ? Number(match[1]) : Number.parseInt(match[2], 16)
    if (!Number.isSafeInteger(point) || point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)
      || (point < 32 && ![9, 10, 13].includes(point)) || point === 0xfffe || point === 0xffff) {
      fail('INVALID_XML', '工作簿含无效 XML 字符引用。')
    }
  }
}

function verifyXmlElement(tag, stack) {
  const name = /^<\/?([\w:.-]+)/.exec(tag)[1]
  if (tag.startsWith('</')) {
    if (!/^<\/[\w:.-]+\s*>$/.test(tag) || stack.pop() !== name) fail('INVALID_XML', 'XML 标签不匹配。')
    return 0
  }
  const root = stack.length === 0 ? 1 : 0
  const attributes = [...tag.matchAll(/\s([\w:.-]+)\s*=/g)].map(item => item[1])
  if (new Set(attributes).size !== attributes.length) fail('INVALID_XML', 'XML 属性重复。')
  if (!tag.endsWith('/>')) stack.push(name)
  if (stack.length > 64) fail('XML_DEPTH_LIMIT', 'XML 嵌套深度超过安全上限。')
  return root
}

function verifyXmlStructure(xml) {
  const stack = []
  const tokens = /<\?xml\b[^>]*\?>|<\/?[A-Za-z_][\w:.-]*(?:\s+[\w:.-]+\s*=\s*"[^"<]*")*\s*\/?>/g
  let cursor = 0
  let roots = 0
  for (const match of xml.matchAll(tokens)) {
    const gap = xml.slice(cursor, match.index)
    if (gap.includes('<') || (!stack.length && gap.trim())) fail('INVALID_XML', '工作簿 XML 结构不完整。')
    const tag = match[0]
    if (tag.startsWith('<?')) {
      if (roots || cursor !== 0) fail('INVALID_XML', 'XML 声明位置无效。')
    } else {
      roots += verifyXmlElement(tag, stack)
    }
    cursor = match.index + tag.length
  }
  if (stack.length || roots !== 1 || xml.slice(cursor).trim()) fail('INVALID_XML', '工作簿 XML 不完整。')
}

/** 预检能完整保留的 XML 表示。 */
function checkedXml(bytes, theme) {
  const xml = bytes.toString('utf8')
  const unsupportedEntity = theme ? /&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[\da-fA-F]+);)/u : /&(?!(?:amp|lt|gt|quot|apos|#\d+);)/u
  if (!Buffer.from(xml, 'utf8').equals(bytes) || /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/u.test(xml)
    || /<!|\s[\w:.-]+\s*=\s*'/i.test(xml)
    || /<\?xml\b[^>]*encoding="(?!utf-8"|utf8")[^"]*"/i.test(xml)
    || unsupportedEntity.test(xml)) {
    fail('UNSUPPORTED_XML', '工作簿含当前解析器不支持的 XML 表示；请另存为标准 xlsx 后重试。')
  }
  verifyXmlCharacters(xml)
  verifyXmlStructure(xml)
  if (/<\/?[\w.-]+:(?:sheet|Relationship|row|c|si|t|v|is)\b/.test(xml)
    || /<(?:si|v|is)\s+/.test(xml) || /<si\/>/.test(xml) || /<(?:rPh|phoneticPr)\b/.test(xml)) {
    fail('UNSUPPORTED_XML', '工作簿含当前解析器不能完整保留的表格表示。')
  }
  return xml
}

function requireXmlRoot(xml, name) {
  const content = xml.replace(/^\s*(?:<\?xml\b[^>]*\?>)?\s*/, '')
  if (!new RegExp(`^<${name}(?:\\s|>|/)`).test(content)) fail('INVALID_WORKBOOK', '工作簿 XML 根元素与文件用途不一致。')
}

function cellHasValue(attrs, body) {
  const type = /\bt="([^"]*)"/.exec(attrs)?.[1] ?? ''
  const raw = /<v>([\s\S]*?)<\/v>/.exec(body)?.[1]
  if (!['', 'n', 's', 'str', 'inlineStr', 'b', 'd'].includes(type)
    || (type === 's' && (raw === undefined || !/^\d+$/.test(raw)))
    || (type === 'b' && !['0', '1'].includes(raw))) {
    fail('UNSUPPORTED_CELL', '工作表含无效或不能完整保留的单元格类型。')
  }
  if (type === 'inlineStr' || raw !== undefined) return true
  if (/<(?:t|is)\b/.test(body)) fail('UNSUPPORTED_CELL', '单元格表示与声明类型不一致。')
  return false
}

function rowCoverage(body, rowNumber) {
  const cells = [...body.matchAll(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)]
  if (cells.length !== (body.match(/<c\b/g) ?? []).length) fail('UNSUPPORTED_XML', '无法完整识别所有单元格。')
  let previousColumn = -1
  let values = 0
  for (const [, attrs, value = ''] of cells) {
    const reference = /\br="([A-Z]+)([1-9]\d*)"/.exec(attrs)
    const column = columnToIndex(reference?.[1] ?? '')
    if (!reference || Number(reference[2]) !== rowNumber || column <= previousColumn || column >= LIMITS.maxCols) {
      fail('COLUMN_LIMIT_OR_REFERENCE', '工作表含重复、无效单元格引用或超过 64 列。')
    }
    previousColumn = column
    if (cellHasValue(attrs, value)) values++
  }
  return { count: cells.length, values }
}

function worksheetCoverage(xml, maxRowsPerSheet) {
  requireXmlRoot(xml, 'worksheet')
  const containers = [...xml.matchAll(/<sheetData\b[^>]*?(?:\/>|>([\s\S]*?)<\/sheetData>)/g)]
  if (containers.length !== 1) fail('UNSUPPORTED_XML', '工作表必须有唯一可完整识别的数据区。')
  const data = containers[0][1] ?? ''
  const rows = [...data.matchAll(/<row\b([^>]*?)(?:\/>|>([\s\S]*?)<\/row>)/g)]
  if (rows.length !== (xml.match(/<row\b/g) ?? []).length) fail('UNSUPPORTED_XML', '无法完整识别所有工作表行。')
  if (rows.length > maxRowsPerSheet) fail('ROW_LIMIT', '工作表超过受控解析行数。')
  const expected = []
  let previousRow = 0
  let allCells = 0
  for (const [, attrs, body = ''] of rows) {
    const rowNumber = Number(/\br="([1-9]\d*)"/.exec(attrs)?.[1])
    if (!Number.isSafeInteger(rowNumber) || rowNumber <= previousRow || rowNumber > 1048576) {
      fail('AMBIGUOUS_ROWS', '工作表含缺失、重复或乱序行号。')
    }
    previousRow = rowNumber
    const { count, values } = rowCoverage(body, rowNumber)
    allCells += count
    if (values > 0) expected.push({ row: rowNumber, cells: values })
  }
  if (allCells !== (xml.match(/<c\b/g) ?? []).length) fail('UNSUPPORTED_XML', '数据区外存在不能完整归属到行的单元格。')
  return expected
}

function checkedParts(archive) {
  const xmls = new Map()
  for (const [path, bytes] of archive.contents) {
    if (/(?:vbaProject|vbaData|macrosheets|dialogsheets|activeX|embeddings)/i.test(path)
      || /^xl\/(?:externalLinks(?:\/|$)|queryTables\/|connections\.xml$)/i.test(path)) fail('ACTIVE_CONTENT', '含宏、嵌入内容或外部链接的工作簿不能用于导入。')
    if (!/\.(?:xml|rels)$/i.test(path)) continue
    // 主题不参与表格值提取。主题中的标准十六进制字符引用仍须经过码点检查。
    const xml = checkedXml(bytes, /^xl\/theme\/[^/]+\.xml$/u.test(path))
    if (/<(?:[\w.-]+:)?(?:f|formula1|formula2|calculatedColumnFormula|totalsRowFormula|definedName)(?:\s|>|\/)/i.test(xml) || /macroEnabled|vbaProject/i.test(xml)
      || /\bTargetMode\s*=\s*"External"/i.test(xml)) {
      fail('ACTIVE_CONTENT', '工作簿包含公式、宏或外链；未执行这些内容，也不能进入导入。')
    }
    xmls.set(path, xml)
  }
  return xmls
}

/** 按唯一关系定位工作表，并验证解析器可以覆盖的行列。 */
export function validateAssetWorkbookXml(archive, limits = ASSET_WORKBOOK_LIMITS) {
  const xmls = checkedParts(archive)
  const workbook = xmls.get('xl/workbook.xml')
  const rels = xmls.get('xl/_rels/workbook.xml.rels')
  if (!workbook || !rels || !xmls.has('[Content_Types].xml')) fail('INVALID_WORKBOOK', '工作簿缺少必要的 xlsx 元数据。')
  requireXmlRoot(workbook, 'workbook')
  requireXmlRoot(rels, 'Relationships')
  requireXmlRoot(xmls.get('[Content_Types].xml'), 'Types')
  if (xmls.has('xl/sharedStrings.xml')) requireXmlRoot(xmls.get('xl/sharedStrings.xml'), 'sst')
  let defs
  try {
    defs = parseWorkbookSheets(workbook, rels, LIMITS.maxSheets)
  } catch (error) {
    if (error instanceof ExtractError) fail(error.code, error.message)
    throw error
  }
  const paths = new Set()
  const names = new Set()
  return defs.map(({ name, path }) => {
    const nameKey = name.normalize('NFC').toLowerCase()
    if (!name || !path || names.has(nameKey)) fail('AMBIGUOUS_SHEETS', '工作簿含无效或重复工作表名称、引用。')
    const key = canonicalZipPath(path)
    if (!/^xl\/worksheets\/[^/]+\.xml$/.test(path) || paths.has(key) || !xmls.has(path)) {
      fail('AMBIGUOUS_SHEETS', '工作表引用重复、越界、不受支持或数据缺失。')
    }
    names.add(nameKey)
    paths.add(key)
    return worksheetCoverage(xmls.get(path), limits.maxRowsPerSheet)
  })
}

/** 所有 sheet 的原行（含表头）必须完整处于同一个预算内。 */
export function validateAssetWorkbookOutput(extracted, expectedRows, limits = ASSET_WORKBOOK_LIMITS) {
  if (!record(extracted) || !Array.isArray(extracted.sheets) || !Array.isArray(extracted.issues)
    || extracted.issues.length || extracted.features?.macro || extracted.features?.externalLinks
    || !extracted.features?.contentTypePresent || extracted.sheets.length !== expectedRows.length) {
    fail('INCOMPLETE_WORKBOOK', '工作簿存在公式、外链、错误、截断或不能完整解析的内容，禁止部分导入。')
  }
  let rowCount = 0
  for (const [index, sheet] of extracted.sheets.entries()) {
    const expected = expectedRows[index]
    if (sheet.truncated || !Array.isArray(sheet.rows) || sheet.rows.length !== expected.length
      || sheet.rows.some((row, at) => row.row !== expected[at].row || row.cells.length !== expected[at].cells)) {
      fail('INCOMPLETE_WORKBOOK', '工作表解析覆盖不完整，不能部分导入。')
    }
    rowCount += sheet.rows.length
  }
  if (rowCount === 0) fail('EMPTY_WORKBOOK', '工作簿没有可提取的表头或数据行。')
  if (rowCount > limits.maxOutputRows) fail('OUTPUT_ROW_LIMIT', `所有工作表合计超过 ${limits.maxOutputRows} 行（含表头），请拆分文件；不能部分导入。`)
  bounded({ sheets: extracted.sheets }, limits)
  return rowCount
}
