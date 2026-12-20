import { isRecord, nativeMessageText as textOf } from './security-operations-access.mjs'

export function hasQueuedHuman(agent) {
  return [...(agent.inbox?.nextTurn ?? []), ...(agent.inbox?.nextStep ?? [])].some(item => item?.source?.kind === 'user')
}

export const ORDERED_THREAT_REQUEST = '按待研判队列顺序办理一件威胁事件'
export const THREAT_SUBMIT = 'mcp__threat-compositions__submit_threat_judgement'
export const THREAT_QUERY = 'mcp__threat-compositions__get_correlate_incident'
export const UNBOUND_THREAT_SELECTION = '没有可核对的已展示待研判顺序，本轮未认领。请直接提供事件编号，或单独发送「待研判事件有哪些」重新查询，再按新列表选择。'
export const THREAT_PREPARE = 'mcp__threat-compositions__prepare_threat_evidence'
export const THREAT_ARTIFACT = 'mcp__threat-compositions__get_composition_artifact'
export const THREAT_CONTRACT = '/var/lib/dsh/skills/threat-analysis/references/tool-contract.md'
const THREAT_OUTCOME_FORMAT = 'THREAT_OUTCOME_FORMAT'
export const THREAT_SUBMIT_INPUT_INVALID = 'THREAT_SUBMIT_INPUT_INVALID'
const authorizedScheduledSubmissions = new WeakMap()

export function specifiedThreatIncident(text) {
  return /^(?:请\s*)?研判(?:(?:以下)?(?:威胁)?事件)?\s*[:：]?\s*(INC-\d{8}-\d{6})[。.!！]?$/u.exec(text.trim())?.[1]
}

export function decodeThreatOutcome(value) {
  if (typeof value !== 'string') return value
  try { return JSON.parse(value) } catch { /* 保留现有对象校验。 */ }
  // 仅修复两类已观察到的完整 result_v2 边界：末尾多一个 }，或规则建议对象完整但根对象少一个 }。
  // 不补业务字段、不搜索 JSON 片段，也不尝试修复截断的字段值。仍走原有准入与编排校验。
  if (value.length > 16_384) return value
  const trimmed = value.replace(/[ \t\r\n]+$/u, '')
  const missingRoot = trimmed.endsWith(']}')
  const candidate = missingRoot ? `${trimmed}}` : trimmed.endsWith('}}') ? trimmed.slice(0, -1) : undefined
  if (candidate === undefined) return value
  try {
    const parsed = JSON.parse(candidate)
    if (isRecord(parsed) && parsed.kind === 'result_v2' && isRecord(parsed.decision)
      && (!missingRoot || Object.keys(parsed).at(-1) === 'suggestions' && isRecord(parsed.suggestions)
        && Object.keys(parsed.suggestions).at(-1) === 'items' && Array.isArray(parsed.suggestions.items))) return parsed
  } catch { /* 仍不是完整单对象，按原无效参数拒绝。 */ }
  return value
}

export function submitInputRejected(receipt) {
  return [THREAT_OUTCOME_FORMAT, THREAT_SUBMIT_INPUT_INVALID].includes(receipt?.error?.code ?? receipt?.error?.info?.code)
}

export function authorizeScheduledThreatSubmission(exec, messageId) {
  authorizedScheduledSubmissions.set(exec, messageId)
}

export function isAuthorizedScheduledThreatSubmission(exec, messageId) {
  return typeof messageId === 'string' && authorizedScheduledSubmissions.get(exec) === messageId
}

export function threatBlocked(message, code = 'THREAT_SUBMISSION_BLOCKED') {
  return { isError: true, error: { message, info: { code } },
    content: [{ type: 'text', text: message }] }
}

function threatReferenceProblem(outcome) {
  const fields = outcome.kind === 'result_v2' ? outcome.decision
    : outcome.kind === 'repair_v2' ? outcome.patch?.decision ?? outcome.patch : undefined
  if (!isRecord(fields)) return
  const facts = Array.isArray(fields.facts) ? fields.facts.map(fact => fact?.ref) : []
  const path = Array.isArray(fields.path) ? fields.path.flatMap(node => Array.isArray(node?.refs) ? node.refs : []) : []
  const chain = Array.isArray(fields.chain_support_refs) ? fields.chain_support_refs : []
  const count = new Set([...facts, ...path, ...chain].filter(ref => typeof ref === 'string')).size
  if (count > 8) return `facts、path、chain_support_refs 去重合计引用了 ${count} 个证据编号，最多 8 个`
}

function threatSubmissionInputBlock(outcome, hasPrior) {
  if (!isRecord(outcome)) return hasPrior
    ? threatBlocked('本轮提交参数仍无效，请停止提交，按事件编号说明当前进度。')
    : threatBlocked('outcome 必须是 JSON 对象，尚未启动提交编排。请重新构造调用：outcome 为对象，decision 也为对象。沿用同案取证和已有判断，只带必填判断、支撑结论的证据编号及必要的不确定性；省略其余可选字段。请勿重发原字符串，只纠正一次。', THREAT_OUTCOME_FORMAT)
  const problem = outcome.kind === 'result_v2' && !isRecord(outcome.decision)
    ? 'outcome.decision 必须是 JSON 对象'
    : outcome.kind === 'repair_v2' && (!isRecord(outcome.patch)
      || Object.hasOwn(outcome.patch, 'decision') && !isRecord(outcome.patch.decision))
      ? 'outcome.patch 和其中的 decision 必须是 JSON 对象' : threatReferenceProblem(outcome)
  if (problem) return hasPrior
    ? threatBlocked(`${problem}。这次未启动提交编排；请停止本案提交，保留原取证。`)
    : threatBlocked(`${problem}。尚未启动提交编排。请沿用原取证、保留支撑结论的证据，只纠正一次。`, THREAT_SUBMIT_INPUT_INVALID)
}

function threatRepairReferenceBlock(call, field, changed) {
  const raw = call?.data.arguments
  const previous = decodeThreatOutcome((typeof raw === 'string' ? JSON.parse(raw) : raw)?.outcome)
  if (previous?.kind !== 'result_v2' || !isRecord(previous.decision)) return
  const decision = field === 'decision' ? changed : { ...previous.decision, [field]: changed }
  const problem = threatReferenceProblem({ kind: 'result_v2', decision })
  if (problem) return threatBlocked(`${problem}。本次未启动修正编排，请停止本案提交，保留原取证。`)
}

function submissionUsesRun(event, canonicalName, run) {
  if (event.type !== 'tool/call' || canonicalName(event.data.name) !== THREAT_SUBMIT) return false
  try {
    const args = event.data.arguments
    return (typeof args === 'string' ? JSON.parse(args) : args)?.run_id === run
  } catch { return false }
}

function receiptForCall(past, call) {
  return call && past.find(event => event.type === 'tool/result' && event.seq > call.seq
    && event.data.message?.role === 'tool' && event.data.message.source?.kind === 'tool'
    && event.data.message.source.callId === call.data.callId && event.data.message.toolCallId === call.data.callId)?.data
}

function repairDetails(receipt, run) {
  if (receipt?.role !== 'tool' || receipt.isError) return
  const value = JSON.parse(textOf(receipt))
  const result = value.result
  if (value.ok === true && result?.status === 'validation_failed' && result.prepare_run_id === run
    && typeof result.run_id === 'string' && typeof result.repair_field === 'string') {
    return { runId: result.run_id, field: result.repair_field }
  }
}

function repairDecision(exec, outcome, previous, details) {
  const { runId, field } = details
  const patch = outcome.patch
  if (outcome.kind === 'repair_v2' && runId === outcome.failed_run_id && isRecord(patch)
    && Object.keys(patch).length === 1 && Object.hasOwn(patch, field)) {
    return { refusal: threatRepairReferenceBlock(previous, field, patch[field]) }
  }
  if (outcome.kind !== 'result_v2') return
  const source = ['decision', 'suggestions'].includes(field) ? outcome : outcome.decision
  const changed = isRecord(source) && Object.hasOwn(source, field) ? source[field] : undefined
  if (changed === undefined) return
  const refusal = threatRepairReferenceBlock(previous, field, changed)
  if (refusal) return { refusal }
  // 编排从原回执恢复其他字段，只转交有明确修正许可的字段。
  exec.arguments = { ...exec.arguments, outcome: {
    kind: 'repair_v2', failed_run_id: runId, patch: { [field]: changed },
  } }
  return {}
}

function checkRepair(exec, outcome, previous, receipt, run) {
  try {
    const details = repairDetails(receipt, run)
    const decision = details && repairDecision(exec, outcome, previous, details)
    if (decision) return decision.refusal
  } catch { /* 缺少可核实的校验回执时拒绝修正。 */ }
  return threatBlocked('修正须匹配本轮同案校验回执及允许字段。请停止提交，按事件编号说明当前进度。')
}

export function threatSubmissionBlock(exec, canonicalName, turn) {
  const { run_id: run, outcome } = exec.arguments ?? {}
  if (typeof run !== 'string' || !run) {
    return threatBlocked('缺少本案取证回执，尚未启动提交。请停止本轮提交，按事件编号说明当前进度。')
  }
  const current = turn.events.find(event => event.type === 'tool/call' && event.data.callId === exec.callId)
  const past = turn.events.filter(event => event.seq > turn.user.seq && (!current || event.seq < current.seq))
  const prior = past.filter(event => submissionUsesRun(event, canonicalName, run))
  const inputBlock = threatSubmissionInputBlock(outcome, prior.length > 0)
  if (inputBlock) return inputBlock
  // 首次编排未启动并且原生回执明确指出参数问题时，允许纠正一次。
  const first = receiptForCall(past, prior[0])
  const attempts = first?.message?.isError === true && submitInputRejected(first)
    ? prior.slice(1) : prior
  if (!attempts.length && outcome.kind !== 'repair_v2') return
  if (attempts.length > 1) return threatBlocked('本轮已尝试提交及修正。请停止提交，按事件编号说明当前进度。')
  return checkRepair(exec, outcome, attempts[0], receiptForCall(past, attempts[0])?.message, run)
}

export function toolPayload(reply) {
  if (!reply || reply.isError || reply.error) return
  const value = isRecord(reply.value) ? reply.value : reply
  const structured = value.structuredContent
  if (isRecord(structured) && !Array.isArray(structured.contents)) return structured
  try {
    return JSON.parse((value.content ?? reply.content)?.filter(block => block.type === 'text').map(block => block.text).join(''))
  } catch { return }
}

export function threatToolFailure(reply, step, impact) {
  if (!reply?.isError) return
  const error = reply.error?.message ?? reply.content?.find(block => block.type === 'text')?.text ?? ''
  if (/Connection terminated due to connection timeout|timeout exceeded when trying to connect/u.test(error)) {
    return `${step}时，平台数据库连接超时，未取得本环节回执。${impact}`
  }
  if (/timed?\s*out|timeout|超时/iu.test(error)) return `${step}时，请求等待超时，未取得本环节回执。${impact}`
}
