import { constants } from 'node:fs'
import { open, realpath } from 'node:fs/promises'
import { createHash, randomUUID } from 'node:crypto'
import { isAbsolute, join, resolve } from 'node:path'
import { resultReader } from './runtime-require.mjs'
import { isAuthorizedScheduledThreatSubmission } from './threat-admission.mjs'
import { originalThreatReport, threatDeliveryFields, threatDeliveryHeading, threatVerdicts } from './threat-result-delivery.mjs'

export const REPORT_ROUTE = '/api/threat-analysis/reports'
const SESSION_REPORT_ROUTE = '/api/threat-analysis/session-report'
const GROUP = 'threat-compositions'
const SUBMIT = 'submit_threat_judgement'
const HISTORY = 'get_threat_judgement_report'
const ARTIFACT = 'get_composition_artifact'
const RUN_SEGMENTS = ['run', '[0-9a-f]{8}', '[0-9a-f]{4}', '4[0-9a-f]{3}', '[89ab][0-9a-f]{3}', '[0-9a-f]{12}']
const RUN = new RegExp(`^${RUN_SEGMENTS.join('-')}$`)
const PUBLIC_RUN_IDS = new RegExp(RUN_SEGMENTS.join(String.raw`\\?-`), 'giu')
const RUN_LABELS = ['failed_run_id', 'run_id', '运行号', '运行编号', '提交运行', '运行 ID', '运行ID']
const PUBLIC_RUN_LABELS = new RegExp(RUN_LABELS.join('|'), 'giu')
const labelPrefixes = RUN_LABELS.flatMap(label => Array.from({ length: label.length - 1 }, (_, i) => label.slice(0, i + 1)))
const PARTIAL_INTERNAL_ID = new RegExp(String.raw`(?:run\\?-[a-f0-9\\-]{0,40}|run\\|${labelPrefixes.join('|')})$`, 'iu')
const INCIDENT = /^INC-\d{8}-\d{6}$/
const THREAT_REQUEST = /\bINC-\d{8}-\d{6}\b|威胁(?:事件|研判)/iu
const SHA256 = /^[0-9a-f]{64}$/
const JUDGEMENT = /^(?!\.{1,2}$)[^\s\x00-\x1f\x7f/\\?#%]+$/u
const LIMIT = 1024 * 1024
const MIME = 'text/html; charset=utf-8'
const verdicts = new Set(threatVerdicts)
const writebackLabels = new Map([['saved', '已确认保存'], ['failed', '保存失败'], ['unknown', '是否保存未知'], ['not_configured', '未配置']])
const digest = bytes => createHash('sha256').update(bytes).digest('hex')
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const valid = (pattern, value) => typeof value === 'string' && pattern.test(value) && !value.endsWith('\n')
const fail = () => { throw new Error('ThreatReportUnverified') }

async function boundedFile(path, limit) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const info = await handle.stat()
    if (!info.isFile() || info.size > limit) throw new Error('InvalidReportFile')
    const bytes = Buffer.alloc(limit + 1)
    let total = 0
    while (total < bytes.length) {
      const read = await handle.read(bytes, total, bytes.length - total, null)
      if (!read.bytesRead) break
      total += read.bytesRead
    }
    if (total > limit) throw new Error('ReportSizeExceeded')
    return bytes.subarray(0, total)
  } finally { await handle.close() }
}

async function readLocalReport(home, runId) {
  if (typeof home !== 'string' || !home || !RUN.test(runId ?? '')) throw new Error('InvalidReportIdentity')
  const root = resolve(home, 'threat-analysis')
  const directory = join(root, runId)
  // DSH_HOME 可能是宿主挂载的符号链接；允许根目录别名，但禁止运行目录被替换到别处。
  const canonicalRoot = await realpath(root)
  const canonicalDirectory = await realpath(directory)
  if (canonicalDirectory !== join(canonicalRoot, runId)) throw new Error('InvalidReportDirectory')
  const record = JSON.parse((await boundedFile(join(directory, 'result.json'), 8 * LIMIT)).toString('utf8'))
  const state = record?.delivery?.storage?.report
  if (record.run_id !== runId || !INCIDENT.test(record.incident_id ?? '') || record.status !== 'completed'
    || state?.status !== 'saved' || state.storage !== 'local' || state.id !== runId
    || state.relative_path !== 'report.html' || state.content_type !== 'text/html'
    || !/^[a-f0-9]{64}$/.test(state.sha256 ?? '') || !Number.isInteger(state.size_bytes)) throw new Error('ReportBindingMismatch')
  const filename = `${record.incident_id}-${runId}.html`
  if (state.file_name !== filename) throw new Error('ReportFilenameMismatch')
  const bytes = await boundedFile(join(directory, 'report.html'), LIMIT)
  if (bytes.length !== state.size_bytes || digest(bytes) !== state.sha256) throw new Error('ReportContentMismatch')
  return { record, directory, bytes, filename }
}

export function createReportHandler(home, rejection = () => undefined) {
  return async (request, response) => {
    const reject = (status, text) => {
      response.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store',
        ...(status === 405 ? { allow: 'GET, HEAD' } : {}) })
      response.end(request.method === 'HEAD' ? undefined : text)
    }
    const denied = rejection(request)
    if (denied) return reject(denied, 'Unauthorized')
    if (!['GET', 'HEAD'].includes(request.method)) return reject(405, 'Method not allowed')
    const raw = request.url ?? ''
    if (/[\\%]/.test(raw)) return reject(404, 'Report not found')
    const pathname = new URL(raw, 'http://report.invalid').pathname
    const match = new RegExp(`^${REPORT_ROUTE}/(run-[a-f0-9-]+)/download$`).exec(pathname)
    if (!match || !RUN.test(match[1])) return reject(404, 'Report not found')
    let report
    try { report = await readLocalReport(home, match[1]) }
    catch { return reject(404, 'Report not found') }
    sendReport(request, response, report.filename, report.bytes)
  }
}

function sendReport(request, response, filename, bytes, disposition = 'attachment') {
  response.writeHead(200, {
    'content-type': MIME, 'content-length': String(bytes.length),
    'content-disposition': `${disposition}; filename="${filename}"`,
    'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
    'content-security-policy': "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:",
  })
  response.end(request.method === 'HEAD' ? undefined : bytes)
}

async function findPresentedReport(sessionQuery, sessionId, params) {
  const path = params.get('path')
  if (path !== null) {
    if (!/^\/var\/lib\/dsh\/attachments\/v1\/files\/[a-f0-9]{2}\/[a-f0-9]{64}\/[A-Za-z0-9_-]+\.html$/.test(path)) fail()
    const { events, inheritedEventCount } = await sessionQuery.readSession(sessionId)
    for (let offset = events.length - 1; offset >= inheritedEventCount; offset--) {
      const event = events[offset]
      if (event.type !== 'deliverables/presented') continue
      const file = event.data.files.find(file => file.path === path && file.threatReport)
      if (file) return file
    }
    fail()
  }
  const seq = Number(params.get('seq')), index = Number(params.get('index'))
  if (!/^\d+$/.test(params.get('seq') ?? '') || !Number.isSafeInteger(seq)
    || !/^\d$/.test(params.get('index') ?? '')) fail()
  const { target, inheritedEventCount } = await sessionQuery.readEvent({ sessionId, seq, before: 0, after: 0 })
  if (target.type !== 'deliverables/presented' || seq < inheritedEventCount) fail()
  return target.data.files[index]
}

export function createSessionReportHandler(sessionQuery, attachments) {
  return async (request, response, context) => {
    if (!['GET', 'HEAD'].includes(request.method)) {
      response.writeHead(405, { allow: 'GET, HEAD', 'cache-control': 'no-store' }).end()
      return
    }
    const params = new URL(request.url, 'http://report.invalid').searchParams
    const sessionId = context.scope.sessionId
    try {
      const file = await findPresentedReport(sessionQuery, sessionId, params)
      const ref = file?.threatReport
      if (!ref || !/^sha256:[a-f0-9]{64}$/.test(ref.attachmentId)
        || !/^[A-Za-z0-9_-]+\.html$/.test(ref.name)
        || !Number.isSafeInteger(ref.bytes) || ref.bytes < 1 || ref.bytes > LIMIT
        || attachments.fileHostPath(ref) !== file.path) fail()
      const chunks = []
      let length = 0
      for await (const chunk of attachments.readFileStream(ref)) {
        length += chunk.length
        if (length > ref.bytes) fail()
        chunks.push(chunk)
      }
      const bytes = Buffer.concat(chunks, length)
      if (length !== ref.bytes || `sha256:${digest(bytes)}` !== ref.attachmentId) fail()
      sendReport(request, response, ref.name, bytes, params.get('view') === 'preview' ? 'inline' : 'attachment')
    } catch {
      if (!response.headersSent) response.writeHead(404, { 'cache-control': 'no-store' }).end()
      else response.destroy()
    }
  }
}

function unwrap(value) {
  if (!record(value) || value.isError === true) fail()
  if (record(value.structuredContent)) value = value.structuredContent
  else if (Array.isArray(value.content) && value.content.length === 1 && value.content[0]?.type === 'text') {
    value = JSON.parse(value.content[0].text)
  } else fail()
  if (!record(value) || value.ok !== true || !record(value.result) || value.result.isError === true) fail()
  return value.result
}

function sourceOf(exec, operation, preset) {
  const { agent } = exec, session = agent?.session
  if (!session?.id || session.id !== agent.id || session.header?.id !== session.id
    || session.header.agentPreset !== preset || (session.header.delegationDepth ?? 0) !== 0
    || session.header.origin === 'subagent' || exec.parent !== undefined || exec.rootCallId !== exec.callId) fail()
  const events = session.snapshotEvents()
  const start = events.findLast(event => event.type === 'turn/start')
  const end = events.findLast(event => event.type === 'turn/end')
  const step = events.findLast(event => event.type === 'step/start' || event.type === 'step/end')
  const calls = events.filter(event => event.type === 'tool/call' && event.data.callId === exec.callId)
  const call = calls[0]
  if (!start || end?.seq >= start.seq || step?.type !== 'step/start' || step.seq <= start.seq
    || calls.length !== 1 || call.seq <= step.seq || call.data.step !== step.data.step
    || call.data.turn !== start.data.turn || call.data.turn !== step.data.turn || call.data.name !== exec.name) fail()
  const input = events.findLast(event => event.type === 'user/message' && event.seq > start.seq
    && ['user', 'schedule'].includes(event.data.source?.kind))
  if (input?.data.role !== 'user' || input.seq >= call.seq || (input.data.source.kind !== 'user'
    && (operation !== SUBMIT || !isAuthorizedScheduledThreatSubmission(exec, input.data.id)))) fail()
  const assertCurrent = () => {
    exec.signal.throwIfAborted()
    const current = session.snapshotEvents()
    if (agent.session !== session || current.findLast(event => event.type === 'turn/start')?.seq !== start.seq
      || current.findLast(event => event.type === 'turn/end')?.seq >= start.seq
      || current.some(event => event.seq > call.seq && event.type === 'user/message'
        && ['user', 'schedule'].includes(event.data.source?.kind))) fail()
  }
  return { session, call, assertCurrent }
}

function expectHistory(value, args) {
  if (!valid(INCIDENT, args?.incident_id) || !valid(JUDGEMENT, args?.judgement_id) || [...args.judgement_id].length > 256
    || value.incident_id !== args.incident_id || value.judgement_id !== args.judgement_id) fail()
}

function resultRow(value, operation, args, runId) {
  if (!record(value) || value.run_id !== runId) fail()
  if (operation === HISTORY) {
    if (value.status !== 'completed' || value.complete !== true) fail()
    const summary = value.summary
    if (summary?.artifact_id !== 'report' || summary.filename !== 'threat-judgement-report.html'
      || summary.content_type !== MIME || (summary.soc_report_bytes !== undefined && summary.soc_report_bytes !== summary.bytes)) fail()
    return { incident_id: value.incident_id, judgement_id: value.judgement_id, status: 'completed', report: { id: summary.artifact_id,
      filename: summary.filename, contentType: summary.content_type, bytes: summary.bytes, sha256: summary.sha256 } }
  }
  if (!['completed', 'failed', 'partial', 'unknown'].includes(value.status) || value.prepare_run_id !== args.run_id
    || !Array.isArray(value.results) || value.results.length !== 1) fail()
  const [row] = value.results
  if (!record(row) || !valid(INCIDENT, row.incident_id) || typeof row.status !== 'string'
    || !valid(RUN, row.run_id) || row.run_id === runId || row.run_id !== args.run_id
    || !['claimed', 'rejected', 'unknown', 'not_attempted'].includes(row.claim_status)) fail()
  return row
}

function reportDescriptor(row, operation) {
  const descriptor = row.report
  if (!record(descriptor)) fail()
  if (operation !== HISTORY && (descriptor.id !== `report-${row.run_id}`
    || descriptor.filename !== `${row.incident_id}-${row.run_id}.html`)) fail()
  if (![MIME, 'text/html'].includes(descriptor.contentType) || !Number.isSafeInteger(descriptor.bytes)
    || descriptor.bytes < 1 || descriptor.bytes > LIMIT || !valid(SHA256, descriptor.sha256)) fail()
  return descriptor
}

function verifiedBytes(value, descriptor, runId) {
  if (value.filename !== descriptor.filename || value.contentType !== descriptor.contentType
    || typeof value.body !== 'string' || !value.body.isWellFormed() || value.body.length > descriptor.bytes
    || !/^\s*(?:<!doctype\s+html|<html)(?=[\s>])/iu.test(value.body)
    || [['run_id', runId], ['id', descriptor.id], ['artifactId', descriptor.id], ['bytes', descriptor.bytes], ['sha256', descriptor.sha256]]
      .some(([key, expected]) => value[key] !== undefined && value[key] !== expected)) fail()
  const data = Buffer.from(value.body, 'utf8')
  if (data.byteLength !== descriptor.bytes || digest(data) !== descriptor.sha256) fail()
  return data
}

function qualifies(row) {
  return row.status === 'completed' && (row.claim_status === undefined || row.claim_status === 'claimed')
}

function rowStatus(row) {
  if (row.claim_status === 'unknown' || row.status === 'unknown') return '结果未知'
  if (row.claim_status === 'not_attempted') return '未尝试研判'
  if (row.status === 'skipped_claim_rejected') return '认领被拒，已跳过'
  if (row.claim_status === 'rejected' || row.status === 'claim_failed') return '认领未通过'
  return qualifies(row) ? '已形成研判结果' : '未完成'
}

function archiveStatus(row, descriptor) {
  if (descriptor) return '原报告已生成，但回读或会话附件未核验，未提供该附件'
  if (row.report_status === 'not_saved') return '未归档可核验的报告，未提供附件'
  if (row.delivery?.storage?.report?.status === 'saved') return '组合报告归档未核验，未提供附件'
  if (row.delivery?.storage?.report?.status === 'failed') return '报告保存失败，未提供附件'
  return '报告状态未知，未提供该附件'
}

function compactText(value, max) {
  if (typeof value !== 'string' || !value.isWellFormed()) return ''
  const text = publicText(value).replace(/[\p{Cc}\p{Cf}]/gu, ' ').replace(/\s+/gu, ' ').trim()
  const points = [...text]
  const short = points.length <= max ? text : `${points.slice(0, max - 1).join('')}…`
  // Each value is one literal Markdown field, not a link, heading or new field.
  return short.replace(/[&<>`*_[\]\\|~()]/g, char => `&#${char.charCodeAt(0)};`)
}

function validationStatus(row, summary) {
  const values = [row.validation?.status, summary?.validation?.status].filter(value => value !== undefined)
  return values.every(value => value === values[0]) ? values[0] : undefined
}

const fastSources = new Map([['alert_whitelist', '告警白名单'], ['intel_whitelist', '情报白名单'], ['intel_blacklist', '情报黑名单']])

function summaryVerdict(row, validation, summary) {
  if (summary && verdicts.has(summary.verdict)) return summary.verdict + (summary.is_fast ? '（名单快判）' : '')
  if (qualifies(row)) return validation === 'failed' ? '未通过校验，需人工复核' : '尚无可核验的结论'
  if (row.status === 'evidence_failed') return '取证未完成，未形成结论'
  if (row.status === 'model_failed') return '未形成可用的研判结论'
  return rowStatus(row)
}

function summarySynopsis(summary) {
  if (!summary) return '未提供'
  if (!summary.is_fast) return compactText(summary.reasoning_summary, 240) || '未提供'
  const matches = Array.isArray(summary.matches) ? summary.matches : []
  const sources = [...new Set(matches.map(match => fastSources.get(match?.source)).filter(Boolean))]
  return `按名单规则生成${matches.length ? `，命中 ${matches.length} 条名单记录` : ''}${sources.length ? `（${sources.join('、')}）` : ''}；未进行完整行为研判。`
}

function summaryDetails(summary, includeFindingDescription) {
  if (!summary) return ['未提供', '未提供']
  if (summary.is_fast) return ['不适用', '未评估']
  const score = summary.confidence_score
  const confidence = Number.isFinite(score) && score >= 0 && score <= 1 ? String(score) : '未提供'
  const { findings } = summary
  if (!Array.isArray(findings) || findings.length > 8) return [confidence, '详见原报告']
  if (!findings.length) return [confidence, '无']
  if (findings.some(row => !['已确认攻击', '可疑异常'].includes(row?.nature)
    || !compactText(row.type, 30) || !compactText(row.description, 800))) return [confidence, '详见原报告']
  return [confidence, findings.map(row => {
    const label = `${row.nature} · ${compactText(row.type, 30)}`
    return includeFindingDescription ? `${label}：${compactText(row.description, 800)}` : label
  }).join('；')]
}

function pageSummary(row, report, includeFindingDescription) {
  const summary = row.delivery?.summary
  const matched = summary?.unified_event_id === row.incident_id && summary.run_id === row.run_id ? summary : undefined
  const completed = qualifies(row)
  const check = validationStatus(row, matched)
  const verified = completed && (matched?.is_fast === true && check === 'not_applicable_fast_classification'
    || matched?.is_fast === false && ['passed', 'passed_with_warnings'].includes(check)) ? matched : undefined
  const verdict = summaryVerdict(row, check, verified)
  const storage = row.delivery?.storage?.summary?.status
  const writeback = writebackLabels.get(storage)
  const status = storage !== 'saved' && (completed || writeback)
    ? `；${completed ? '研判结果' : '失败状态'}回写：${writeback ?? '待核验'}` : ''
  const [confidence, findings] = summaryDetails(verified, includeFindingDescription)
  return [
    row.incident_id, verdict + status, summarySynopsis(verified), confidence, findings, report,
  ].map((value, index) => `**${threatDeliveryFields[index]}：** ${value}`).join('\n\n')
}

const historyFailure = ({ status, summary } = {}) => {
  if (summary?.connection === 'ai-soc-correlate' && [
    'get_correlate_incident_judgements', 'get_correlate_incident_judgement_report',
  ].includes(summary.operation)) {
    if (summary.dispatch_status === 401 || summary.business_code === '401') return '读取历史记录或原报告时未通过身份校验。'
    if (summary.dispatch_status === 403 || summary.business_code === '403') return '当前权限不允许读取请求的历史记录或原报告。'
    const messages = {
      no_saved_report: '已核对指定研判记录，记录中的报告字节数为零。',
      report_size_mismatch: '取回的 HTML 与指定研判记录的字节数不符，未归档。',
      report_too_large: '历史报告超过可交付的大小上限，未截断。',
      invalid_report_size: '指定研判记录中的报告字节数无效。',
      receipt_truncated: '历史查询回执被截断，不能核验原件。',
      list_incomplete: '没有取得可核验的完整研判记录列表。',
      incident_mismatch: '返回的研判记录与指定事件不一致。',
      connection_changed: '查询期间来源发生变化，未改用其他来源。',
      timeout: '历史报告查询超时，未自动重试。',
    }
    if (typeof summary.code === 'string' && Object.hasOwn(messages, summary.code)) return messages[summary.code]
  }
  return status === 'not_found' ? '可见研判记录未匹配这次指定的研判号。'
    : status === 'blocked' ? '历史报告查询受阻。' : '历史报告查询失败。'
}

const asText = text => [{ type: 'text', text }]
const unknownReport = '本次报告状态未知，未提供附件。请按事件编号核对原研判记录。'

const publicText = text => text.replace(PUBLIC_RUN_IDS, '（内部编号已省略）')
  .replace(PUBLIC_RUN_LABELS, label => label === '提交运行' ? '提交回执' : '回执')

function splitPublicText(text) {
  const redacted = publicText(text)
  // 标识可能跨多个模型分片；只保留可能尚未收全的尾部。
  const split = redacted.search(PARTIAL_INTERNAL_ID)
  return split < 0 ? [redacted, ''] : [redacted.slice(0, split), redacted.slice(split)]
}

async function* publicAssistantText(stream) {
  const partial = new Map()
  for await (const chunk of stream) {
    if (chunk.type === 'text-delta') {
      const [ready, tail] = splitPublicText((partial.get(chunk.index) ?? '') + chunk.text)
      partial.set(chunk.index, tail)
      if (ready) yield { ...chunk, text: ready }
      continue
    }
    if (chunk.type === 'block-end' && chunk.block.type === 'text') {
      const tail = partial.get(chunk.index)
      if (tail) yield { type: 'text-delta', index: chunk.index, text: tail }
      partial.delete(chunk.index)
      yield { ...chunk, block: { ...chunk.block, text: publicText(chunk.block.text) } }
      continue
    }
    yield chunk
  }
}

function executionFailure(operation, error) {
  const code = error?.info?.code
  if (operation === SUBMIT) {
    if (['THREAT_SUBMISSION_BLOCKED', 'THREAT_OUTCOME_FORMAT', 'THREAT_SUBMIT_INPUT_INVALID'].includes(code)) return error.message
    if (code === 'INVALID_ARGS' || error?.message?.startsWith('组合输入无效：')) {
      return '提交参数校验未通过，尚未启动提交编排。请停止本轮提交，保留原取证记录和已有结论。'
    }
    return '未取得可核对的提交回执。请停止本轮提交，按事件编号核对原研判记录。'
  }
  if (['ABORTED_BEFORE_DISPATCH', 'APPROVAL_REJECTED', 'APPROVAL_CANCELLED', 'APPROVAL_UNAVAILABLE', 'INVALID_ARGS', 'UNKNOWN_TOOL'].includes(code)) {
    return '历史报告查询未发出，未提供附件。'
  }
  return '未取得可核对的历史报告查询回执，未提供附件。'
}

export function applyThreatReportDelivery(ctx, options) {
  const home = process.env.DSH_HOME
  if (!home) throw new Error('MissingReportHome')
  // 仅兼容历史回执里的既有按钮；新报告不会写入此路由的存储，也不生成下载地址。
  ctx.effect(() => ctx.webServer.register({ kind: 'prefix', path: REPORT_ROUTE, auth: 'required',
    handler: createReportHandler(home) }))
  ctx.inject(['businessRuntime', 'sessionQuery', 'attachments'], inner => {
    inner.effect(() => inner.get('businessRuntime').registerSessionApiRoute(SESSION_REPORT_ROUTE,
      createSessionReportHandler(inner.get('sessionQuery'), inner.get('attachments'))))
  })
  ctx.inject(['mcpSessionManager'], inner => registerDelivery(inner, options))
}

function registerPublicThreatStream(ctx, preset, resolveTool) {
  const active = new Map()
  ctx.on('agent/pre-step', ({ agent, turn, signal }, next) => {
    if (agent.session.header.agentPreset === preset && !agent.session.header.delegationDepth) {
      active.set(agent.id, { session: agent.session, turn, signal })
    }
    return next()
  })
  ctx.on('agent/disposed', ({ agent }) => active.delete(agent.id))
  ctx.on('llm/stream', (request, next) => {
    const step = active.get(request.sessionId)
    if (!step || request.purpose || step.signal !== request.signal) return next()
    const events = step.session.snapshotEvents()
    const start = events.findLast(event => event.type === 'turn/start')
    if (start?.data.turn !== step.turn) return next()
    const names = new Set(['prepare_threat_evidence', SUBMIT, HISTORY, 'get_composition_run', 'get_composition_details']
      .map(resolveTool).filter(Boolean))
    const inThreatTurn = events.some(event => event.seq > start.seq && (
      (event.type === 'tool/call' && event.data.turn === step.turn && names.has(event.data.name))
      || (event.type === 'user/message' && ['user', 'schedule'].includes(event.data.source?.kind)
        && event.data.content?.some(block => block.type === 'text' && THREAT_REQUEST.test(block.text)))
    ))
    return inThreatTurn ? publicAssistantText(next()) : next()
  })
}

function reportAccess(ctx, exec, operation, source, operationOf, runId) {
  const groupDigest = () => ctx.mcpSessionManager.currentGroup?.(GROUP, 2)?.targetDigest
  const originalDigest = groupDigest()
  const reader = resultReader(ctx, GROUP)
  const assertCurrent = () => {
    source.assertCurrent()
    if (groupDigest() !== originalDigest || operationOf(exec) !== operation) fail()
  }
  const readReport = async artifactId => {
    assertCurrent()
    if (!reader) fail()
    const signal = AbortSignal.any([exec.signal, AbortSignal.timeout(30_000)])
    const reply = await reader.read(ARTIFACT, { run_id: runId, artifactId },
      { callId: 'threat-report:' + randomUUID(), agent: exec.agent, signal })
    assertCurrent()
    return unwrap(reply)
  }
  return { assertCurrent, readReport }
}

async function archiveReport(row, judgement, store, operation, runId, { assertCurrent, readReport }) {
  let descriptor
  try {
    assertCurrent()
    descriptor = reportDescriptor(row, operation)
    if (typeof store?.saveFile !== 'function' || typeof store?.fileHostPath !== 'function') fail()
    const artifact = await readReport(descriptor.id)
    const data = verifiedBytes(artifact, descriptor, runId)
    assertCurrent()
    const filename = judgement ? `${row.incident_id}-${judgement}.html` : `${row.incident_id}.html`
    const ref = await store.saveFile({ name: filename, data })
    const path = store.fileHostPath(ref)
    assertCurrent()
    if (ref.name !== filename || ref.bytes !== descriptor.bytes || ref.attachmentId !== `sha256:${descriptor.sha256}`
      || typeof path !== 'string' || !isAbsolute(path)) fail()
    const file = { path, threatReport: ref, description: `威胁研判原报告 · ${row.incident_id} · ${descriptor.bytes} 字节` }
    return { file, report: originalThreatReport }
  } catch {
    assertCurrent()
    return { report: archiveStatus(row, descriptor) }
  }
}

async function renderDelivery(ctx, exec, operation, source, operationOf, value, includeFindingDescription) {
  const runId = value.run_id
  if (!valid(RUN, runId)) fail()
  const access = reportAccess(ctx, exec, operation, source, operationOf, runId)
  access.assertCurrent()
  if (operation === HISTORY) {
    expectHistory(value, exec.arguments)
    if (['not_found', 'blocked', 'failed'].includes(value.status) && value.complete === false) {
      return { text: `${value.incident_id}：${historyFailure(value)} 未提供附件，也未发起研判。`, assertCurrent: access.assertCurrent }
    }
  }
  const row = resultRow(value, operation, exec.arguments, runId)
  const store = ctx.get('attachments')
  const judgement = valid(/^[A-Za-z0-9_-]{1,120}$/, row.judgement_id) ? row.judgement_id : undefined
  const { file, report } = qualifies(row) ? await archiveReport(row, judgement, store, operation, runId, access)
    : { report: '未交付新报告' }
  const text = operation === HISTORY ? `- ${row.incident_id}：已找到指定历史研判记录${judgement ? `（${judgement}）` : ''}；${report}。`
    : pageSummary(row, report, includeFindingDescription)
  return { file, text, assertCurrent: access.assertCurrent }
}

function registerDelivery(ctx, options) {
  const resolveTool = raw => ctx.mcpSessionManager.resolveTool?.(GROUP, raw)
  const actual = (exec, raw) => {
    if (resolveTool(raw) !== exec.name) return false
    const tool = ctx.tools.get(exec.name, exec.agent)
    return !!tool && (!exec.toolStep || exec.toolStep.declares(tool))
  }
  const operationOf = exec => actual(exec, SUBMIT) ? SUBMIT : actual(exec, HISTORY) ? HISTORY : undefined
  const pendingFiles = new WeakMap()
  registerPublicThreatStream(ctx, options.preset, resolveTool)

  // 正文只允许本插件按本次调用核验后的制品 ID 在原生执行管线内取回。普通模型调用（包括程序子调用）不能读正文。
  ctx.tools.guard(exec => {
    if (!actual(exec, ARTIFACT)) return
    return '完整研判报告由原生交付自动提取。请按事件和研判记录查看报告。'
  })

  ctx.on('tools/post-execute', async (exec, result, next) => {
    const decision = await next()
    if (decision.kind !== 'accept' || Object.hasOwn(decision, 'value')) return decision
    const operation = operationOf(exec)
    if (!operation || exec.signal.aborted) return decision
    if (result.isError) return { ...decision, content: asText(executionFailure(operation, result.error)) }
    try {
      // 调用来源失配时不消费结果、也不暴露原始组回执。
      const source = sourceOf(exec, operation, options.preset)
      const value = unwrap(result.value)
      if (operation === SUBMIT && !value.results) return decision
      const { file, text, assertCurrent } = await renderDelivery(ctx, exec, operation, source, operationOf,
        value, options.includeFindingDescription)
      assertCurrent()
      if (file) pendingFiles.set(exec, { source, files: [file], assertCurrent })
      const header = operation === HISTORY ? '历史威胁报告' : threatDeliveryHeading
      return { ...decision, content: asText(`${header}\n\n${text}`) }
    } catch {
      return { ...decision, content: asText(unknownReport) }
    }
  }, { prepend: true })

  // 原生文件交付与现有工具回执同一 Session、同一 Turn；没有另一个附件入口或模型可见的路径。
  ctx.on('tools/result', (exec, result) => {
    const delivery = pendingFiles.get(exec)
    pendingFiles.delete(exec)
    if (!delivery || result.isError) return
    const { source, files, assertCurrent } = delivery
    try { assertCurrent() } catch { return }
    source.session.append('deliverables/presented', { turn: source.call.data.turn, callId: exec.callId, files })
  })
}
