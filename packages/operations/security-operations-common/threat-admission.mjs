import { createRequire } from 'node:module'
import { runtimeRequire } from './runtime-require.mjs'
import { isRecord, nativeMessageText as textOf } from './security-operations-access.mjs'

export function hasQueuedHuman(agent) {
  return [...(agent.inbox?.nextTurn ?? []), ...(agent.inbox?.nextStep ?? [])].some(item => item?.source?.kind === 'user')
}

export const ORDERED_THREAT_REQUEST = '按待研判队列顺序办理一件威胁事件'
export const THREAT_SUBMIT = 'mcp__threat-compositions__submit_threat_judgement'
export const THREAT_QUERY = 'mcp__threat-compositions__get_correlate_incident_judge_pending'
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
  if (value.length > 16_384) return
  try {
    const outcome = JSON.parse(value)
    const objects = []
    for (const [token] of value.matchAll(/"(?:[^"\\]|\\.)*"(?:\s*:)?|[{}]/gu)) {
      if (token === '{') objects.push(new Set())
      else if (token === '}') objects.pop()
      else if (token.endsWith(':')) {
        const key = JSON.parse(token.slice(0, -1))
        const fields = objects.at(-1)
        if (fields.has(key)) return
        fields.add(key)
      }
    }
    return outcome
  } catch { return }
}

const validators = new WeakMap()

function schemaIssues(schema, input) {
  let validator = validators.get(schema)
  if (!validator) {
    const client = createRequire(runtimeRequire().resolve('@deepseek-ai/dsh-mcp-client'))
    validator = client('zod').fromJSONSchema(schema)
    validators.set(schema, validator)
  }
  return validator.safeParse(input).error?.issues ?? []
}

function schemaProblem(exec) {
  const schema = exec.definition?.parameters
  const branch = schema?.properties?.outcome?.oneOf?.find(choice => choice.properties?.kind?.const === exec.arguments.outcome.kind)
  if (!branch) return { problem: 'outcome.kind 须采用当前提交工具声明的类型', unavailable: !schema }
  try {
    const issues = schemaIssues(branch, exec.arguments.outcome).map(issue => ({ ...issue, path: ['outcome', ...issue.path] }))
    if (!issues.length) issues.push(...schemaIssues(schema, exec.arguments))
    const paths = issues.flatMap(issue => {
      const path = issue.path.filter(key => typeof key === 'number' || /^[a-z_][a-z0-9_]*$/iu.test(key)).join('.')
      return [path || '提交参数']
    })
    return { problem: paths.length ? `请按当前工具 Schema 核对 ${[...new Set(paths)].slice(0, 6).join('、')}` : undefined }
  } catch { return { unavailable: true } }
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
  const fields = outcome.kind === 'result_v3' ? outcome.decision
    : outcome.kind === 'repair_v3' ? outcome.patch?.decision ?? outcome.patch : undefined
  if (!isRecord(fields)) return
  const facts = Array.isArray(fields.facts) ? fields.facts.map(fact => fact?.ref) : []
  const path = Array.isArray(fields.path) ? fields.path.flatMap(node => Array.isArray(node?.refs) ? node.refs : []) : []
  const chain = Array.isArray(fields.chain_support_refs) ? fields.chain_support_refs : []
  const count = new Set([...facts, ...path, ...chain].filter(ref => typeof ref === 'string')).size
  if (count > 8) return `facts、path、chain_support_refs 去重合计引用了 ${count} 个证据编号，最多 8 个`
}

function threatSubmissionInputBlock(exec, hasPrior) {
  const raw = exec.arguments?.outcome
  const outcome = decodeThreatOutcome(raw)
  if (!isRecord(outcome)) return hasPrior
    ? threatBlocked('本轮提交参数仍无效，请停止提交，按事件编号说明当前进度。')
    : threatBlocked('outcome 必须是完整、字段无重名的 JSON 对象。尚未启动提交编排。请沿用本案取证和已有判断，只纠正一次。', THREAT_OUTCOME_FORMAT)
  if (outcome !== raw) exec.arguments = { ...exec.arguments, outcome }
  const { problem, unavailable } = schemaProblem(exec)
  if (unavailable) return threatBlocked('无法核对当前提交工具的输入合同，本次未启动提交。')
  const detail = problem ?? threatReferenceProblem(outcome)
  if (detail) return hasPrior
    ? threatBlocked(`${detail}。这次未启动提交编排，请停止提交并保留原取证。`)
    : threatBlocked(`${detail}。尚未启动提交编排。请沿用原取证和判断，只纠正一次。`, THREAT_SUBMIT_INPUT_INVALID)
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

function checkRepair(exec, previous, receipt, run) {
  try {
    const details = repairDetails(receipt, run)
    const outcome = exec.arguments.outcome
    const raw = previous?.data.arguments
    const original = decodeThreatOutcome((typeof raw === 'string' ? JSON.parse(raw) : raw)?.outcome)
    if (details && original?.kind === 'result_v3' && outcome.kind === 'repair_v3'
      && outcome.failed_run_id === details.runId && Object.keys(outcome.patch).length === 1
      && Object.hasOwn(outcome.patch, details.field)) {
      const decision = details.field === 'decision' ? outcome.patch.decision : { ...original.decision, ...outcome.patch }
      const problem = threatReferenceProblem({ kind: 'result_v3', decision })
      return problem ? threatBlocked(`${problem}。本次未启动修正编排，请保留原取证。`) : undefined
    }
  } catch { /* 缺少可核实的校验回执时拒绝修正。 */ }
  return threatBlocked('修正须匹配本轮同案校验回执及允许字段。请停止提交，按事件编号说明当前进度。')
}

export function threatSubmissionBlock(exec, canonicalName, turn) {
  const { run_id: run } = exec.arguments ?? {}
  if (typeof run !== 'string' || !run) {
    return threatBlocked('缺少本案取证回执，尚未启动提交。请停止本轮提交，按事件编号说明当前进度。')
  }
  const current = turn.events.find(event => event.type === 'tool/call' && event.data.callId === exec.callId)
  const past = turn.events.filter(event => event.seq > turn.user.seq && (!current || event.seq < current.seq))
  const prior = past.filter(event => submissionUsesRun(event, canonicalName, run))
  const inputBlock = threatSubmissionInputBlock(exec, prior.length > 0)
  const outcome = exec.arguments?.outcome
  if (inputBlock) return inputBlock
  // 首次编排未启动并且原生回执明确指出参数问题时，允许纠正一次。
  const first = receiptForCall(past, prior[0])
  const attempts = first?.message?.isError === true && submitInputRejected(first)
    ? prior.slice(1) : prior
  if (!attempts.length && outcome.kind !== 'repair_v3') return
  if (attempts.length > 1) return threatBlocked('本轮已尝试提交及修正。请停止提交，按事件编号说明当前进度。')
  return checkRepair(exec, attempts[0], receiptForCall(past, attempts[0])?.message, run)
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
