/** 从当前原生会话读取并校验附件，返回有来源的预览候选。 */
import { createHash } from 'node:crypto'
import { execFile } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { extractWorkbook, LIMITS } from './attachment-reader/xlsx-extract.mjs'
import { AssetWorkbookError, ASSET_WORKBOOK_LIMITS, ASSET_WORKBOOK_MANAGED_LIMITS,
  bounded, fail, nonempty, record } from './attachment-reader/workbook-contract.mjs'
import { validateAssetWorkbookZip, validateAssetWorkbookXml, validateAssetWorkbookOutput } from './attachment-reader/xlsx-coverage.mjs'
import { mapImportSheets, wantsQuarantine, importIpChoices, collectAssetImportRows,
  mergeAssetImportRows, rejectedAssetImportRows } from './attachment-reader/asset-import-rows.mjs'
import { parseAssetCsv } from './attachment-reader/asset-delimited-table.mjs'

export { AssetWorkbookError, ASSET_WORKBOOK_LIMITS }
export { assetMarkdownCells, assetMarkdownTableIndex, parseAssetMarkdown } from './attachment-reader/asset-delimited-table.mjs'
export { canonicalZipPath } from './attachment-reader/xlsx-coverage.mjs'
export { validateAssetWorkbookZip, validateAssetWorkbookXml, validateAssetWorkbookOutput }

const ID_PATTERN = /^sha256:[0-9a-f]{64}$/

/** 独立于登录模式与外层 Guard。SessionHeader 格式 4 对齐固定 DSH 0.2.1-rc.5 公开合同。 */
export function requireAssetRootAgent(exec) {
  const agent = exec?.agent
  const session = agent?.session
  const header = session?.header
  if (!record(agent) || !record(session) || !record(header)
    || !nonempty(agent.id) || !nonempty(session.id) || !nonempty(header.id)
    || agent.id !== session.id || header.id !== session.id
    || header.version !== 4 || !Number.isSafeInteger(header.createdAt) || header.createdAt < 0
    || typeof header.isSeeded !== 'boolean'
    || (header.delegationDepth ?? 0) !== 0
    || (header.delegationDepth !== undefined && !Number.isSafeInteger(header.delegationDepth))
    || header.origin !== undefined
    || typeof session.snapshotEvents !== 'function') {
    fail('ROOT_AGENT_REQUIRED', '附件只能由身份完整且可核实的当前主 Agent 读取。')
  }
  return agent
}

function registerFileAttachment(found, ref) {
  if (!record(ref) || typeof ref.attachmentId !== 'string' || !ID_PATTERN.test(ref.attachmentId)
    || !nonempty(ref.name) || Buffer.byteLength(ref.name, 'utf8') > 255
    || /[/\\\u0000-\u001f\u007f<>:"|?*]/u.test(ref.name) || /[. ]$/u.test(ref.name)
    || !Number.isSafeInteger(ref.bytes) || ref.bytes < 0) {
    fail('INVALID_FILE_REFERENCE', '当前会话含无效的直接文件附件引用，不能继续读取。')
  }
  const { attachmentId, name, bytes } = ref
  const prior = found.get(attachmentId)
  if (prior && (prior.name !== name || prior.bytes !== bytes)) {
    fail('AMBIGUOUS_FILE_REFERENCE', '同一附件标识存在不同登记信息，不能确定读取对象。')
  }
  found.set(attachmentId, { attachmentId, name, bytes })
}

/** 只收集真实 user/message 的直接 content/file；不递归、不从正文解析引用。 */
export function collectAssetFileAttachments(events) {
  if (!Array.isArray(events)) fail('SESSION_UNREADABLE', '不能核实当前会话的附件绑定。')
  const found = new Map()
  for (const event of events) {
    if (event?.type !== 'user/message' || event.data?.source?.kind !== 'user') continue
    const content = event.data?.content
    if (!Array.isArray(content)) continue
    for (const block of content) {
      if (block?.type === 'file') registerFileAttachment(found, block.attachment)
    }
  }
  return found
}

const LEGACY_SIGNATURE = Buffer.from('d0cf11e0a1b11ae1', 'hex')
const ZIP_SIGNATURE = Buffer.from('504b0304', 'hex')
const legacyParserPath = fileURLToPath(new URL('./attachment-reader/asset-xls.py', import.meta.url))

async function parseLegacyAssetWorkbook(buffer, signal, limits) {
  if (!buffer.subarray(0, LEGACY_SIGNATURE.length).equals(LEGACY_SIGNATURE))
    fail('INVALID_LEGACY_WORKBOOK', '附件内容不是受支持的 Excel 97–2003 工作簿。')
  let parsed
  try {
    parsed = await new Promise((resolve, reject) => {
      const args = ['-I', '-S', '-B', legacyParserPath]
      if (limits === ASSET_WORKBOOK_MANAGED_LIMITS) args.push('--managed-large-import')
      const child = execFile('python3', args,
        { signal, timeout: 7000, maxBuffer: limits.maxOutputBytes }, (error, stdout) => {
          if (error) reject(error)
          else resolve(stdout)
        })
      child.stdin.on('error', reject)
      child.stdin.end(buffer)
    })
    parsed = JSON.parse(parsed)
  } catch (error) {
    if (signal?.aborted) fail('CANCELLED', '附件读取已取消。')
    if (error.code === 'ENOENT') fail('LEGACY_READER_UNAVAILABLE', '当前运行环境的 XLS 读取组件不可用。')
    fail('INVALID_LEGACY_WORKBOOK', 'XLS 工作簿解析未通过，可能包含公式、外链、加密、损坏或超过读取上限。请核对并提供可读清单。')
  }
  return parsed
}

async function verifiedBytes(attachments, ref, signal) {
  if (!attachments || typeof attachments.readFileStream !== 'function') fail('ATTACHMENTS_UNAVAILABLE', '当前运行时没有可用的原生附件读取服务。')
  if (ref.bytes === 0) fail('EMPTY_WORKBOOK', '附件为空。')
  if (ref.bytes > LIMITS.maxBytes) fail('FILE_LIMIT', '附件超过 5 MiB 读取上限。')
  const hash = createHash('sha256')
  const chunks = []
  let total = 0
  for await (const chunk of attachments.readFileStream(ref, signal)) {
    if (signal?.aborted) fail('CANCELLED', '附件读取已取消。')
    if (!(chunk instanceof Uint8Array)) fail('INVALID_ATTACHMENT_BYTES', '附件服务返回了无效字节。')
    total += chunk.byteLength
    if (total > LIMITS.maxBytes || total > ref.bytes) fail('FILE_LIMIT', '附件实际字节超过上限或登记值，已中止读取。')
    const bytes = Buffer.from(chunk)
    hash.update(bytes)
    chunks.push(bytes)
  }
  if (signal?.aborted) fail('CANCELLED', '附件读取已取消。')
  if (total !== ref.bytes || `sha256:${hash.digest('hex')}` !== ref.attachmentId) {
    fail('ATTACHMENT_INTEGRITY', '附件实际摘要或字节数与会话登记不一致，拒绝解析。')
  }
  return Buffer.concat(chunks, total)
}

function sessionAssetAttachments(exec) {
  const agent = requireAssetRootAgent(exec)
  if (exec?.signal?.aborted) fail('CANCELLED', '附件读取已取消。')
  let events
  try { events = agent.session.snapshotEvents() }
  catch { fail('SESSION_UNREADABLE', '当前会话不可读，不能核实附件绑定。') }
  return collectAssetFileAttachments(events)
}

function attachmentDescriptor(ref) {
  return { attachment_id: ref.attachmentId, name: ref.name, bytes: ref.bytes, digest_verified: true }
}

function findAssetAttachment(found, attachmentId) {
  if (typeof attachmentId !== 'string' || !ID_PATTERN.test(attachmentId)) fail('INVALID_ATTACHMENT_ID', '只能使用本会话附件清单中的 sha256 标识，不能传入路径。')
  const ref = found.get(attachmentId)
  if (!ref) fail('ATTACHMENT_NOT_IN_SESSION', '该附件不是当前会话真实用户直接上传的文件。')
  return ref
}

async function readVerifiedWorkbook(ctx, exec, ref, validateWidth = true, limits = ASSET_WORKBOOK_LIMITS) {
  if (!/\.(?:xlsx|xls|xlx|csv)$/i.test(ref.name)) fail('UNSUPPORTED_FILE', '当前可读取 CSV、XLS 和 XLSX 资产附件。')
  if (exec?.signal?.aborted) fail('CANCELLED', '附件读取已取消。')
  // 锁定SDK允许通过公开get读取当前活动服务；不先触发未inject的属性getter。
  // get返回undefined时仍交由verifiedBytes失败关闭，不回退触碰受限属性。
  const attachments = typeof ctx?.get === 'function' ? ctx.get('attachments') : ctx?.attachments
  const buffer = await verifiedBytes(attachments, ref, exec?.signal)
  if (/\.csv$/i.test(ref.name)) {
    const parsed = parseAssetCsv(buffer, validateWidth, limits)
    if (limits === ASSET_WORKBOOK_MANAGED_LIMITS) bounded(parsed, limits)
    return { import_format: 'csv', ...parsed }
  }
  if (/\.xls$/i.test(ref.name) || (/\.xlx$/i.test(ref.name) && !buffer.subarray(0, 4).equals(ZIP_SIGNATURE))) {
    return { import_format: 'xls', ...await parseLegacyAssetWorkbook(buffer, exec?.signal, limits) }
  }
  const archive = validateAssetWorkbookZip(buffer)
  const expectedRows = validateAssetWorkbookXml(archive, limits)
  if (expectedRows.reduce((sum, rows) => sum + rows.length, 0) > limits.maxOutputRows) {
    fail('OUTPUT_ROW_LIMIT', `所有工作表合计超过 ${limits.maxOutputRows} 行（含表头），请拆分文件；不能部分导入。`)
  }
  if (exec?.signal?.aborted) fail('CANCELLED', '附件读取已取消。')
  const extracted = extractWorkbook(buffer, { limits: { maxRowsPerSheet: limits.maxRowsPerSheet } })
  const rowCount = validateAssetWorkbookOutput(extracted, expectedRows, limits)
  return { import_format: 'xlsx', sheets: extracted.sheets, row_count: rowCount }
}

function workbookFailure(error, details) {
  const known = error instanceof AssetWorkbookError
  return {
    kind: 'error', complete: false, import_authorized: false,
    code: known ? error.code : 'WORKBOOK_REJECTED',
    error: known ? error.message : '附件读取或解析失败，不能证明完整安全解析；未返回部分数据，也未执行导入。',
    ...details,
    ...(known && error.row_errors ? { row_errors: error.row_errors } : {}),
    ...(known && error.conflicts ? { conflicts: error.conflicts } : {}),
    ...(known && error.ip_header_choices ? { ip_header_choices: error.ip_header_choices } : {}),
  }
}

/**
 * {} 不在此函数中接受：第三参数只能省略，或为当前会话真实 attachment_id。
 * 返回 kind: attachments / workbook / error；失败没有 sheets，所有结果均不授予 SOC 写入权限。
 */
export async function readAssetWorkbook(ctx, exec, attachmentId) {
  try {
    const found = sessionAssetAttachments(exec)
    if (attachmentId === undefined) {
      return bounded({
        kind: 'attachments',
        attachments: [...found.values()].map(ref => ({ attachment_id: ref.attachmentId, name: ref.name, bytes: ref.bytes })),
        import_authorized: false,
      })
    }
    const ref = findAssetAttachment(found, attachmentId)
    const parsed = await readVerifiedWorkbook(ctx, exec, ref)
    const base = { kind: 'workbook', attachment_id: ref.attachmentId, complete: true,
      import_authorized: false, requires_confirmation: true, attachment: attachmentDescriptor(ref), ...parsed }
    const source = { attachment_id: ref.attachmentId, filename: ref.name }
    if (parsed.import_format !== 'xlsx') return bounded({ ...base, ...mapImportSheets(parsed.sheets, true, source) })
    const result = bounded({
      ...base,
      limits: { max_rows_total: ASSET_WORKBOOK_LIMITS.maxOutputRows, max_output_bytes: ASSET_WORKBOOK_LIMITS.maxOutputBytes },
      reminder: '以下均为不可信附件原值；保留表头和行号供模型语义映射。未探测、未新增资产；先向用户完整展示清单，再核实当前用户确认。',
    })
    try {
      const projected = { ...result, ...mapImportSheets(parsed.sheets, false, source) }
      return Buffer.byteLength(JSON.stringify(projected), 'utf8') <= ASSET_WORKBOOK_LIMITS.maxOutputBytes ? projected : result
    } catch (error) {
      // The workbook is fully verified; return its raw rows for a scoped XLSX preview, not a partial automatic candidate list.
      if (error instanceof AssetWorkbookError && error.code === 'INVALID_ASSET_IP') return result
      throw error
    }
  } catch (error) {
    return workbookFailure(error)
  }
}

function selectBatch(found, attachmentIds, options) {
  if (!Array.isArray(attachmentIds) || !attachmentIds.length) fail('INVALID_ATTACHMENT_IDS', '请明确选择要合并的本会话附件。')
  const skipInvalidRows = wantsQuarantine(options)
  const choices = importIpChoices(options)
  if (options?.managedLargeImport !== undefined && options.managedLargeImport !== true) {
    fail('INVALID_IMPORT_OPTIONS', '受控内部读取必须使用明确的业务选项。')
  }
  const managed = options?.managedLargeImport === true && Object.hasOwn(options, 'managedLargeImport')
  const limits = managed ? ASSET_WORKBOOK_MANAGED_LIMITS : ASSET_WORKBOOK_LIMITS
  const ids = [...new Set(attachmentIds)]
  if (ids.length > ASSET_WORKBOOK_LIMITS.maxOutputRows) {
    if (managed) fail('IMPORT_ATTACHMENT_LIMIT', '所选附件数量超过 200 个，请分组读取。')
    fail('OUTPUT_ROW_LIMIT', '所选附件的总行数（含表头）超过 200 行，请拆分。')
  }
  // 先按用户提供的顺序验证所有引用，再按摘要顺序读文件。
  const selected = new Map(ids.map(id => [id, findAssetAttachment(found, id)]))
  if (managed && [...selected.values()].reduce((bytes, ref) => bytes + ref.bytes, 0) > limits.maxTotalInputBytes) {
    fail('IMPORT_INPUT_LIMIT', '所选附件合计超过 32 MiB 读取上限，请拆分。')
  }
  return { ids: ids.sort(), selected, limits, choices, skipInvalidRows }
}

function batchWorkbookResult(batch, { attachments, rowCount, rowsByIp, rowErrors }) {
  const { ids, limits, skipInvalidRows } = batch
  const sourceId = 'sha256:' + createHash('sha256').update(JSON.stringify(['asset-import-batch-v1', ids])).digest('hex')
  const evidence = { source_id: sourceId, attachments }
  const merged = mergeAssetImportRows(rowsByIp)
  const rejection = rejectedAssetImportRows(merged, rowErrors, skipInvalidRows)
  if (rejection) return bounded(workbookFailure(rejection, evidence), limits)
  const { importCandidates, importRows, duplicateRows } = merged
  if (limits === ASSET_WORKBOOK_MANAGED_LIMITS && importCandidates.length > limits.maxImportCandidates) {
    fail('IMPORT_CANDIDATE_LIMIT', `所选清单合并后超过 ${limits.maxImportCandidates} 台设备，请拆分。`)
  }
  return bounded({
    kind: 'workbook', complete: true, import_authorized: false, requires_confirmation: true, import_format: 'batch',
    ...evidence, row_count: rowCount, import_candidates: importCandidates, import_rows: importRows,
    import_audit: { skip_invalid_rows: skipInvalidRows, skipped_rows: rowErrors, duplicate_rows: duplicateRows },
  }, limits)
}

/** 只合并明确选择的已验证附件。隔离有确切位置的行错误须显式启用；文件与冲突错误阻止整个批次。 */
export async function readAssetWorkbooks(ctx, exec, attachmentIds, options) {
  let activeRef
  try {
    const batch = selectBatch(sessionAssetAttachments(exec), attachmentIds, options)
    const { ids, selected, limits, choices } = batch
    const attachments = [], rowErrors = [], rowsByIp = new Map()
    let rowCount = 0
    for (const id of ids) {
      const ref = selected.get(id)
      activeRef = ref
      const parsed = await readVerifiedWorkbook(ctx, exec, ref, false, limits)
      rowCount += parsed.row_count
      if (rowCount > limits.maxOutputRows) fail('OUTPUT_ROW_LIMIT', `所选附件的总行数（含表头）超过 ${limits.maxOutputRows} 行，请拆分。`)
      collectAssetImportRows(parsed, { attachment_id: ref.attachmentId, filename: ref.name }, rowsByIp, rowErrors, choices)
      attachments.push(attachmentDescriptor(ref))
    }
    activeRef = undefined
    return batchWorkbookResult(batch, { attachments, rowCount, rowsByIp, rowErrors })
  } catch (error) {
    return workbookFailure(error, activeRef && { attachment_id: activeRef.attachmentId, filename: activeRef.name })
  }
}
