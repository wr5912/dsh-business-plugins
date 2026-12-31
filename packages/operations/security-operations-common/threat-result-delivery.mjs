/** 最终回复只交付当前人工/定时请求中可配对的原提交结果，不派发工具。 */
export const threatDeliveryHeading = '本次威胁研判'
export const originalThreatReport = '原件已核验，见下方下载地址和按钮'
export const threatDeliveryFields = Object.freeze(['事件 ID', '研判结论', '推理摘要', '结论置信度', '攻击与异常行为发现', '报告下载地址'])
export const threatVerdicts = Object.freeze(['真实告警', '误报', '可疑', '疑似', '不确定', '证据不足'])
const formalVerdict = new RegExp(`^(?:${threatVerdicts.join('|')})(?:（名单快判）)?(?:；研判结果回写：[^\\n]+)?$`, 'u')
const incidentPattern = /^INC-\d{8}-\d{6}$/u
const namedBatch = /^(?:请\s*|帮我\s*)?(?:依次\s*|分别\s*)?研判\s*(?:(?:以下\s*)?(?:威胁\s*)?事件\s*)?[:：]?\s*(INC-\d{8}-\d{6}(?:\s*(?:[、,，]|和|与|及)\s*INC-\d{8}-\d{6}){1,9})[。.!！]?$/u

// 只解析纯研判指令用于最终排序；不将编号、引用或附加处置动作解释成新增授权。
export function namedThreatDeliveryOrder(text) {
  const ids = namedBatch.exec(text)?.[1].match(/INC-\d{8}-\d{6}/gu)
  if (ids && ids.length === new Set(ids).size) return ids
}

const readsJson = value => {
  if (typeof value !== 'string') return value
  try { return JSON.parse(value) } catch { return undefined }
}

const receiptText = result => {
  const content = result?.data.message?.content
  return content?.length === 1 && content[0]?.type === 'text' && typeof content[0].text === 'string' ? content[0].text : undefined
}

// 回执必须来自实际注册名对应的调用，且与唯一的一次原生调用在同轮、同一步配对。
export function threatDeliveryLedger({ events, boundary, user }, prepareName, submitName) {
  const turn = boundary.data.turn
  const relevant = events.filter(event => event.seq > user.seq && event.data?.turn === turn)
  const calls = relevant.filter(event => event.type === 'tool/call')
  const results = relevant.filter(event => event.type === 'tool/result')
  const files = relevant.filter(event => event.type === 'deliverables/presented')
  const pair = call => {
    const { callId, step } = call.data
    if (!callId || !Number.isSafeInteger(step) || calls.filter(event => event.data.callId === callId).length !== 1) return
    const matching = results.filter(event => event.data.message?.toolCallId === callId
      || event.data.message?.source?.callId === callId || event.sourceEventSeqs?.includes(call.seq))
    if (matching.length !== 1) return
    const result = matching[0], { message } = result.data
    if (result.seq > call.seq && result.surfaceOp === 'append' && result.data.step === step
      && result.sourceEventSeqs?.length === 1 && result.sourceEventSeqs[0] === call.seq
      && message?.role === 'tool' && message.source?.kind === 'tool'
      && message.source.callId === callId && message.toolCallId === callId) return result
  }
  return {
    preparations: collectPreparations(calls.filter(call => call.data.name === prepareName), pair),
    submissions: collectSubmissions(calls.filter(call => call.data.name === submitName), pair),
    files,
  }
}

function collectPreparations(calls, pair) {
  const preparations = new Map()
  for (const call of calls) {
    const id = readsJson(call.data.arguments)?.incident_id
    if (typeof id !== 'string' || !incidentPattern.test(id) || preparations.has(id)) continue
    const receipt = pair(call)
    const response = reliablePayload(receipt)
    const result = response?.result?.incident_id === id ? response.result : undefined
    const run = result?.claim_status === 'claimed' && ['full', 'fast', 'failure'].includes(result.status) ? result.run_id : undefined
    preparations.set(id, { receipt, result, run })
  }
  return preparations
}

function collectSubmissions(calls, pair) {
  const submissions = new Map()
  for (const call of calls) {
    const run = readsJson(call.data.arguments)?.run_id
    if (typeof run !== 'string' || !run) continue
    if (!submissions.has(run)) submissions.set(run, [])
    submissions.get(run).push({ call, receipt: pair(call) })
  }
  return submissions
}

function reliablePayload(receipt) {
  if (receipt?.data.message?.isError !== false) return
  const payload = readsJson(receiptText(receipt))
  if (payload?.ok === true) return payload
}

function receiptWithFields(receipt, id) {
  if (receipt?.data.message?.isError !== false) return
  const [header, ...parts] = receiptText(receipt)?.split('\n\n') ?? []
  if (header !== threatDeliveryHeading || parts.length !== threatDeliveryFields.length) return
  const values = parts.map((part, index) => {
    const prefix = `**${threatDeliveryFields[index]}：** `
    return part.startsWith(prefix) && !part.includes('\n') ? part.slice(prefix.length) : ''
  })
  return values[0] === id && values.every(Boolean) ? { parts, values } : undefined
}

function deliveredReport(files, { call, receipt }, id) {
  const matching = files.filter(event => event.data.callId === call.data.callId)
  if (matching.length !== 1) return false
  const delivery = matching[0], report = delivery.data.files?.[0]?.threatReport
  return delivery.seq > call.seq && delivery.seq < receipt.seq && delivery.data.files?.length === 1
    && /^sha256:[a-f0-9]{64}$/u.test(report?.attachmentId) && Number.isSafeInteger(report.bytes) && report.bytes > 0
    && typeof report.name === 'string' && /^[A-Za-z0-9_-]+\.html$/u.test(report.name)
    && (report.name === `${id}.html` || report.name.startsWith(`${id}-`))
}

const stop = (id, reason) => `**事件 ID：** ${id}\n\n${reason}`

// 正常回执原样使用；只有报告声明与原生附件记录冲突才降级，不改写业务事实。
export function threatDeliveryRow(ledger, id, run, after = 0) {
  if (!incidentPattern.test(id)) return
  const attempts = ledger.submissions.get(run)?.filter(item => item.call.seq > after) ?? []
  for (const attempt of attempts) {
    const page = receiptWithFields(attempt.receipt, id)
    if (page) return renderDeliveryPage(ledger.files, attempt, page, id)
  }
  if (!attempts.length) return
  return submissionStop(attempts.at(-1).receipt, id, run)
}

function renderDeliveryPage(files, attempt, { parts, values }, id) {
  const verifiedReport = values[5] === originalThreatReport && deliveredReport(files, attempt, id)
  if (!formalVerdict.test(values[1])) {
    const report = verifiedReport ? `${originalThreatReport}。` : '未交付可核验的报告。'
    return { body: stop(id, `${values[1]}。${report}`), final: true }
  }
  if (values[5] === originalThreatReport && !verifiedReport) parts[5] = '**报告下载地址：** 未找到与本次提交匹配的已核验附件。'
  return { body: parts.join('\n\n'), final: true, verifiedReport }
}

function submissionStop(last, id, run) {
  const code = last?.data.error?.code
  const result = reliablePayload(last)?.result
  const reason = result?.status === 'validation_failed' && result.prepare_run_id === run
    ? '结论未通过校验，未发起结果回写。'
    : ['THREAT_SUBMIT_INPUT_INVALID', 'THREAT_OUTCOME_FORMAT', 'INVALID_ARGS'].includes(code)
      ? '提交参数未通过校验，未启动该次提交。'
      : '未取得可核验的提交结果，请按事件编号核对原记录。'
  return { body: stop(id, `${reason}未交付可核验的报告。`) }
}

function pendingRow(ledger, id, ownedRuns) {
  const prep = ledger.preparations.get(id)
  if (typeof prep?.run === 'string' && prep.run && (!ownedRuns || ownedRuns.get(prep.run) === id)) {
    return threatDeliveryRow(ledger, id, prep.run, prep.receipt.seq)
      ?? { body: stop(id, '已认领取证，尚未取得正式提交结果；未交付报告。') }
  }
  let reason = '本轮未尝试取证，未交付报告。'
  if (prep?.result?.claim_status === 'rejected' || prep?.result?.status === 'rejected') reason = '认领未通过，未交付报告。'
  else if (prep?.receipt?.data.error?.code === 'THREAT_PREPARE_NOT_STARTED') reason = '取证未启动，未交付报告。'
  else if (prep) reason = '未取得可核验的取证结果，请按事件编号核对原记录；未交付报告。'
  return { body: stop(id, reason) }
}

export function threatBatchDelivery(ledger, ids, ownedRuns) {
  const cases = ids.map(id => pendingRow(ledger, id, ownedRuns))
  return { text: threatDeliveryText(cases.map(row => row.body)), done: cases.every(row => row.final === true) }
}

export function threatDeliveryText(bodies) {
  return `${threatDeliveryHeading}\n\n${bodies.join('\n\n---\n\n')}`
}

// 部分完成时仍让模型选择合法的下一步工具。只在正常停止、没有工具声明时替换文字，
// 原生推理、用量、工具参数和错误终止照常保留，不广播被替换的摘要。
const isBlock = (chunk, type) => chunk.type === 'block-start' && chunk.blockType === type
  || chunk.type === 'block-end' && chunk.block.type === type
const isTool = chunk => chunk.type === 'tool-call-delta' || isBlock(chunk, 'tool-call')
const holdForDelivery = chunk => chunk.type === 'text-delta' || chunk.type === 'usage' || isBlock(chunk, 'text')

export async function* closeThreatBatch(stream, text, signal) {
  const held = []
  let lastIndex = -1, tool = false
  for await (const chunk of stream) {
    signal?.throwIfAborted()
    if ('index' in chunk) lastIndex = Math.max(lastIndex, chunk.index)
    if (isTool(chunk)) tool = true
    if (tool && held.length) yield* held.splice(0)
    if (!tool && holdForDelivery(chunk)) { held.push(chunk); continue }
    if (chunk.type === 'finish') {
      yield* finishDelivery(chunk, held, tool, text, lastIndex + 1)
      return
    }
    yield chunk
  }
  yield* held
}

function* finishDelivery(chunk, held, tool, text, index) {
  if (tool || chunk.reason.kind !== 'stop') {
    yield* held
    yield chunk
    return
  }
  yield { type: 'block-start', index, blockType: 'text' }
  yield { type: 'text-delta', index, text }
  yield { type: 'block-end', index, block: { type: 'text', text } }
  yield* held.filter(part => part.type === 'usage')
  yield { type: 'finish', reason: chunk.reason }
}
