import { randomUUID } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { currentTurn, delegationDepth, isRecord, nativeMessageText, userText } from './security-operations-access.mjs'
import {
  defaultPendingThreatQuery, isDefiniteThreatOrdinalRequest, pendingThreatQueryArgs, renderPendingThreatCandidates,
  resolveThreatCandidateSelection,
} from './threat-candidate-selection.mjs'
import {
  closeThreatBatch, namedThreatDeliveryOrder, threatBatchDelivery, threatDeliveryLedger, threatDeliveryRow, threatDeliveryText,
} from './threat-result-delivery.mjs'
import {
  authorizeScheduledThreatSubmission, decodeThreatOutcome, hasQueuedHuman, ORDERED_THREAT_REQUEST,
  specifiedThreatIncident, submitInputRejected, THREAT_ARTIFACT, THREAT_CONTRACT, THREAT_PREPARE, THREAT_QUERY,
  THREAT_SUBMIT, THREAT_SUBMIT_INPUT_INVALID, threatBlocked, threatSubmissionBlock, threatToolFailure,
  toolPayload, UNBOUND_THREAT_SELECTION,
} from './threat-admission.mjs'

export function toolReceipt(turn, call) {
  return call && turn.events.find(event => event.seq > call.seq
    && event.type === 'tool/result' && event.data.message?.toolCallId === call.data.callId
    && event.data.message.source?.kind === 'tool' && event.data.message.source.callId === call.data.callId)?.data.message
}

function contractReceipt(turn, id) {
  const call = id && turn.events.find(event => event.seq > turn.user.seq && event.type === 'tool/call' && event.data.callId === id)
  const result = toolReceipt(turn, call)
  return result && !result.isError && Boolean(nativeMessageText(result))
}

function contractStep(state, turn, call, say) {
  if (!state.skillCall) return call('skill', { name: 'threat-analysis' }, 'skillCall')
  if (!contractReceipt(turn, state.skillCall)) return say('未能加载威胁研判技能，本次停止提交。请按事件编号核对原取证。')
  if (!state.contractCall) return call('read', { file_path: THREAT_CONTRACT }, 'contractCall')
  if (!contractReceipt(turn, state.contractCall)) return say('未能读取威胁研判工具合同，本次停止提交。请按事件编号核对原取证。')
}

function allowContractRead(exec) {
  return exec.name === 'read' && !exec.parent && delegationDepth(exec.agent) === 0
    && isDeepStrictEqual(exec.arguments, { file_path: THREAT_CONTRACT })
}

function activeStepDenial(exec, state, tool) {
  if (tool === 'read' || tool !== state.allowed
    || tool === 'skill' && (exec.callId !== state.skillCall || exec.arguments?.name !== 'threat-analysis')) {
    return '本轮只允许调用待研判流程的当前环节'
  }
}

function restrictFullReview(ctx, exec, state, reply, actualName, reviewTool) {
  if (state?.allowed !== 'read' || state.contractCall !== exec.callId || state.mode !== 'full' || reply?.isError || state.unrestrict) return
  const submit = actualName(THREAT_SUBMIT)
  if (!submit) return
  const allow = [submit, actualName(THREAT_ARTIFACT), reviewTool].filter(Boolean)
  // 正文读取仍由原生交付守卫核验。
  try { state.unrestrict = exec.agent.ctx?.tools?.restrict({ allow }) }
  catch (error) { ctx.logger?.warn?.(`unable to restrict threat model tools: ${error.message}`) }
}

function blockedEvent() {
  return threatBlocked('请按本轮指定的事件及实际回执办理研判。')
}

function preparationBlock(args, state, { ordered, text, batchIds }) {
  const id = args?.incident_id
  if (ordered) {
    if (state.phase !== 'new' || !isDeepStrictEqual(args, { next_pending: true })) return blockedEvent()
  } else if (typeof id !== 'string' || args?.next_pending !== undefined
    || state.specified && id !== state.specified) return blockedEvent()
  const specified = text?.match(/\bINC-\d{8}-\d{6}\b/gu)
  if (specified && !specified.includes(id)) return threatBlocked('本轮用户请求未指定该事件，本次未认领。')
  if (state.seen.has(id)) return state.seen.get(id) ?? threatBlocked('本轮已请求该事件取证。请依据实际回执确认受理状态，受理状态待核实时按事件编号说明。')
  if (state.specified && state.phase !== 'specified') return blockedEvent()
  if (state.seen.size >= 10) return threatBlocked('本轮最多研判 10 件，请先核对已受理事件。')
  if (state.batch) return threatBlocked('请先结束当前案件的提交或核对状态，再取证下一件。')
  if (batchIds && batchIds[state.seen.size] !== id) {
    return threatBlocked('请按用户选择的已展示顺序逐件研判，不另选事件；本次未认领。')
  }
}

function claimedPreparation(result) {
  return ['full', 'fast', 'failure'].includes(result.status)
    && result.claim_status === 'claimed' && typeof result.run_id === 'string'
}

function recordBatchPreparation(state, result, id, direct) {
  if (direct && result && result.incident_id === id && claimedPreparation(result) && result.run_id) {
    state.claimedRuns.set(result.run_id, id)
    state.batch = { run: result.run_id, mode: result.status, attempts: 0 }
  } else state.batch = undefined
}

function recordSinglePreparation(state, result, id, ordered, reportClaimConflict) {
  if (!result || (ordered
    ? result.incident_id != null && !/^INC-\d{8}-\d{6}$/.test(result.incident_id)
    : result.incident_id !== id)) return
  state.incidentId = result.incident_id
  if (state.incidentId && claimedPreparation(result)) {
    state.runId = result.run_id
    state.mode = result.status
    state.phase = 'claimed'
    return
  }
  const stopped = ['unknown', 'rejected', 'empty', 'select_failed'].includes(result.status)
    || reportClaimConflict && result.status === 'claim_conflict'
  if (stopped && typeof result.delivery?.markdown === 'string') state.stopReason = result.delivery.markdown
}

async function prepareThreat(args, state, scope, next, reportClaimConflict) {
  const refusal = preparationBlock(args, state, scope)
  if (refusal) return refusal
  const { single, direct, ordered } = scope
  const id = args?.incident_id
  state.seen.set(id, undefined)
  if (!single && direct) state.batch = { attempts: 0 }
  if (single) {
    state.phase = 'stopped'
    state.incidentId = id
  }
  const reply = await next()
  const error = reply?.error?.message ?? reply?.content?.find(block => block.type === 'text')?.text
  if (reply?.isError && /^(?:Error: )?固定组合(?:实现已变化|合同摘要不一致)/u.test(error ?? '')) {
    const label = id ? `事件 ${id}` : '待研判请求'
    const message = `${label}的编排版本校验未通过，尚未启动取证。`
    state.stopReason = message
    const stopped = threatBlocked(message, 'THREAT_PREPARE_NOT_STARTED')
    state.seen.set(id, stopped)
    if (!single) state.batch = undefined
    return stopped
  }
  const value = toolPayload(reply)
  const result = value?.ok === true ? value.result : undefined
  if (single) {
    state.stopReason = threatToolFailure(reply, '准备研判证据', id ? `请按事件编号 ${id} 核对 SOC 认领状态。` : '本轮无法确认认领状态。')
    recordSinglePreparation(state, result, id, ordered, reportClaimConflict)
  } else recordBatchPreparation(state, result, id, direct)
  return reply
}

function submissionScopeBlock(args, state, turn, { single, batchIds }, batch) {
  if (single && (state.phase !== 'claimed' || args?.run_id !== state.runId)) return blockedEvent()
  if (state.selection && !state.claimedRuns.has(args?.run_id)) {
    return threatBlocked('提交须使用该案原取证回执，不是失败提交回执；本次未启动提交编排。')
  }
  if (batchIds && state.batch?.run !== args?.run_id) return blockedEvent()
  const mode = single ? state.mode : batch?.mode
  if (mode === 'full' && !contractReceipt(turn, state.contractCall)) {
    return threatBlocked('未取得本轮威胁研判工具合同，本次未启动提交。')
  }
  if (batchIds && mode === 'full' && decodeThreatOutcome(args?.outcome)?.kind === 'fast') return blockedEvent()
}

function verifiedActions(actions) {
  return Array.isArray(actions) && actions.length > 2 && actions.length <= 8 && actions.every(action => isRecord(action)
    && typeof action.action === 'string' && typeof action.reason === 'string'
    && typeof action.target_ref === 'string' && /^T\d{3}$/u.test(action.target_ref)
    && ['P1', 'P2', 'P3'].includes(action.priority))
}

function normalizeSubmission(exec) {
  const args = exec.arguments
  let outcome = args?.outcome
  if (typeof outcome === 'string') {
    const decoded = decodeThreatOutcome(outcome)
    if (isRecord(decoded)) {
      outcome = decoded
      exec.arguments = { ...args, outcome }
    }
  }
  if (outcome?.kind !== 'result_v2') return
  const decision = isRecord(outcome.decision) ? { ...outcome.decision } : outcome.decision
  outcome = { ...outcome, decision }
  const { suggestions } = outcome
  const actions = decision?.actions
  if (verifiedActions(actions)) decision.actions = actions.toSorted((a, b) => a.priority.localeCompare(b.priority)).slice(0, 2)
  if (['可疑', '误报'].includes(decision?.verdict)) delete decision.secondary
  if (Array.isArray(outcome.claims) && isDeepStrictEqual(outcome.claims, decision?.claims)) delete outcome.claims
  if (isRecord(suggestions) && Object.keys(suggestions).length === 1 && Object.hasOwn(suggestions, 'no_suggestion_reason')) {
    outcome.suggestions = { ...suggestions, items: [] }
  }
  exec.arguments = { ...args, outcome }
}

function finishBatch(state, batch, keep) {
  if (!batch) return
  if (keep) batch.submitting = false
  else state.batch = undefined
}

function recordSubmissionRefusal(refusal, state, batch, run, single) {
  finishBatch(state, batch, batch?.attempts === 1 && submitInputRejected(refusal))
  const incident = single ? state.incidentId : state.claimedRuns?.get(run)
  if (single) state.stopReason ??= `事件 ${incident} 已在 SOC 认领。${refusal.error.message}`
  if (!incident || single) return refusal
  return threatBlocked(`事件 ${incident}：${refusal.error.message} 请单独说明本案进度，不把其他案件一起标为失败。`,
    refusal.error.info.code)
}

function recordSingleSubmission(state, exec, reply, result) {
  state.stopReason = threatToolFailure(reply, '提交研判', `请按事件编号 ${state.incidentId} 核对 SOC 记录。`)
  if (result?.status !== 'validation_failed' || result.prepare_run_id !== state.runId) return
  if (typeof result.repair_field === 'string') state.repairCall = exec.callId
  const cause = typeof result.error === 'string' ? `原因：${result.error}。` : ''
  state.stopReason = `事件 ${state.incidentId} 已在 SOC 认领，结论未通过业务校验，未发起结果回写。${cause}原取证保留。`
}

function submissionSchemaProblem(reply, exec) {
  const prefix = '组合输入无效：'
  const message = reply?.error?.message
  if (!reply?.isError || exec.signal?.aborted || !message?.startsWith(prefix)) return
  // 平台在创建执行记录前完成输入校验，只保留字段路径。
  const diagnostics = message.slice(prefix.length).split('；')
  const concrete = diagnostics.filter(entry => entry !== '/outcome/kind must be equal to constant')
  const paths = (concrete.length ? concrete : diagnostics).flatMap(entry => {
    const match = /^(\/[\w-]+(?:\/[\w-]+)*)(?: must have required property '([\w-]+)'|(?=[: ]))/u.exec(entry)
    return match ? [match[2] ? `${match[1]}/${match[2]}` : match[1]] : []
  })
  const branch = exec.arguments.outcome.kind
  const relevant = branch === 'result_v2' ? paths.filter(path => /^\/outcome\/(?:decision|suggestions)(?:\/|$)/u.test(path))
    : branch === 'repair_v2' ? paths.filter(path => /^\/outcome\/(?:failed_run_id|patch)(?:\/|$)/u.test(path)) : []
  const fields = [...new Set(relevant.length ? relevant : paths)]
  const detail = fields.length ? `（${fields.join('、')}）` : ''
  return `提交参数校验未通过${detail}，尚未启动提交编排。首次失败时沿用本案取证回执和已有结论，按工具 Schema 纠正一次。再次失败时停止提交并报告当前进度。`
}

async function submitThreat(exec, state, turn, scope, canonicalName, next) {
  const { single, direct } = scope
  const run = exec.arguments?.run_id
  const batch = state.batch?.run === run ? state.batch : undefined
  const scopeBlock = submissionScopeBlock(exec.arguments, state, turn, scope, batch)
  if (scopeBlock) return scopeBlock
  normalizeSubmission(exec)
  if (batch?.submitting) return blockedEvent()
  const refusal = threatSubmissionBlock(exec, canonicalName, turn)
  if (batch) {
    batch.submitting = true
    batch.attempts++
  }
  if (refusal) return recordSubmissionRefusal(refusal, state, batch, run, single)
  if (!direct) authorizeScheduledThreatSubmission(exec, turn.user.data.id)
  const reply = await next()
  const value = toolPayload(reply)
  const result = value?.ok === true ? value.result : undefined
  if (single) recordSingleSubmission(state, exec, reply, result)
  const explanation = submissionSchemaProblem(reply, exec)
  if (explanation) {
    if (single) state.stopReason = `事件 ${state.incidentId} 已在 SOC 认领。${explanation}`
    finishBatch(state, batch, batch?.attempts === 1)
    return threatBlocked(explanation, THREAT_SUBMIT_INPUT_INVALID)
  }
  if (!result?.status || result.status === 'unknown') return reply
  finishBatch(state, batch, exec.arguments?.outcome?.kind === 'result_v2' && result.status === 'validation_failed'
    && result.prepare_run_id === run && typeof result.repair_field === 'string')
  return reply
}

function createTurnState(ctx, session, turn, signal, actualName) {
  const direct = turn.user.data.source?.kind === 'user'
  const specified = direct ? specifiedThreatIncident(userText(turn.user)) : undefined
  const authorization = direct ? Promise.resolve({ kind: 'direct' })
    : Promise.resolve().then(() => ctx.get?.('businessRuntime')?.authorizeCurrentRequest?.(session.id, turn.user.data, signal, { reportFailure: true }))
  const state = { turn: turn.boundary.seq, message: turn.user.data.id, authorization, seen: new Map(), phase: 'new' }
  if (specified) Object.assign(state, { specified, phase: 'specified' })
  if (direct) {
    state.selection = resolveThreatCandidateSelection(turn, actualName(THREAT_QUERY))
    state.claimedRuns = new Map()
  }
  return state
}

async function executeThreatTurn(exec, next, tool, { stateFor, canonicalName, reportClaimConflict }) {
  const { agent, signal, arguments: args } = exec
  const turn = currentTurn(agent)
  const missing = () => threatBlocked(tool === THREAT_SUBMIT ? '没有可核对的本轮用户请求，本次未提交研判。'
    : '没有可核对的本轮用户请求，本次未发起研判。')
  const queued = () => threatBlocked('收到新的用户消息，请先处理改参或取消。本次未发起研判。')
  if (!turn || exec.parent || delegationDepth(agent) !== 0) return missing()
  if (hasQueuedHuman(agent)) return queued()
  const state = stateFor(agent, turn, signal)
  const direct = turn.user.data.source?.kind === 'user'
  const request = await state.authorization
  const current = currentTurn(agent)
  if (request?.kind !== (direct ? 'direct' : 'deferred')
    || current?.user.data.id !== state.message || current.boundary.seq !== state.turn) return missing()
  if (hasQueuedHuman(agent)) return queued()
  if (state.selection && !state.selection.ids.length) return threatBlocked(UNBOUND_THREAT_SELECTION)
  const text = direct ? userText(turn.user) : request.text
  const ordered = text?.trim() === ORDERED_THREAT_REQUEST
  const single = ordered || Boolean(state.specified)
  const batchIds = !single && direct ? state.selection?.ids ?? namedThreatDeliveryOrder(text) : undefined
  const scope = { direct, text, ordered, single, batchIds }
  if (tool === THREAT_SUBMIT) return submitThreat(exec, state, turn, scope, canonicalName, next)
  return prepareThreat(args, state, scope, next, reportClaimConflict)
}

function verifiedDelivery(text, readDelivery) {
  if (!/继续|恢复|续办/u.test(text) || !text.includes('研判')) return
  const incidents = new Set(text.match(/\bINC-\d{8}-\d{6}\b/gu))
  if (incidents.size !== 1) return
  const [id] = incidents
  const ledger = readDelivery()
  for (const run of ledger.submissions.keys()) {
    const row = threatDeliveryRow(ledger, id, run)
    if (row?.verifiedReport) return threatDeliveryText([row.body])
  }
}

function pendingThreatList({ step, turn, say, available, emit }, query) {
  if (hasQueuedHuman(step.agent)) return say('收到新的用户消息，本轮待研判列表查询已停止。')
  if (step.step !== 1) {
    return say(renderPendingThreatCandidates(turn, query, step.step)
      ?? '未取得完整、可核对的待研判查询回执。本轮没有可按序选择的候选，未认领事件。')
  }
  if (!available(query)) return say('当前会话缺少待研判查询工具，未列出候选。')
  return emit(query, pendingThreatQueryArgs)
}

function batchThreatStream({ turn, state, text, readDelivery, call, say, signal }, next, reviewStep, ordinal) {
  const ids = ordinal ? state.selection?.ids : namedThreatDeliveryOrder(text)
  if (!ids?.length && state.batch?.mode !== 'full') return
  const delivery = ids?.length && threatBatchDelivery(readDelivery(), ids, ordinal ? state.claimedRuns : undefined)
  if (delivery?.done) return say(delivery.text)
  const stop = message => say(delivery ? `${delivery.text}\n\n${message}` : message)
  if (state.batch?.submitting) return stop('提交结果待核实，本轮已停止继续认领。请按事件编号核对 SOC 记录。')
  if (state.batch?.mode === 'full') {
    const step = contractStep(state, turn, call, stop) ?? reviewStep?.(turn, state.batch.run, call, stop)
    if (step) return step
  }
  state.allowed = undefined
  return delivery ? closeThreatBatch(next(), delivery.text, signal) : next()
}

function singleThreatReceiptStep({ state, turn, say, call, readDelivery }, submitName, canonicalName) {
  const calls = turn.events.filter(event => event.seq > turn.user.seq && event.type === 'tool/call')
  const lastSubmit = submitName && calls.findLast(event => event.data.name === submitName)
  if (!lastSubmit) {
    if (state.mode === 'full') return
    const outcome = state.mode === 'fast' ? { kind: 'fast' } : { kind: 'failure', reason: 'EvidenceUnavailable' }
    return call(THREAT_SUBMIT, { run_id: state.runId, outcome })
  }
  const row = threatDeliveryRow(readDelivery(), state.incidentId, state.runId)
  if (row?.final) return say(threatDeliveryText([row.body]))
  const receipt = turn.events.find(event => event.seq > lastSubmit.seq
    && event.type === 'tool/result' && event.data.message?.toolCallId === lastSubmit.data.callId)?.data
  const first = calls.filter(event => canonicalName(event.data.name) === THREAT_SUBMIT).length === 1
  const repair = state.repairCall === lastSubmit.data.callId || (first && submitInputRejected(receipt))
  if (state.mode !== 'full' || !repair) {
    return say(state.stopReason ?? `事件 ${state.incidentId} 未取得可交付的研判回执。请按事件编号核对 SOC 记录。`)
  }
}

function deliveryFailure(authorization) {
  if (authorization?.kind === 'denied' && authorization.reason === 'confirmation_timeout') {
    return '定时提醒已送达，但投递确认超时。本轮未开始研判，不会自动重试本次投递。'
  }
  if (authorization?.kind === 'denied' && authorization.reason === 'confirmation_unavailable') {
    return '定时提醒已送达，但未收到可核验的投递确认。本轮未开始研判。'
  }
  return '无法核验本轮任务投递，本轮未办理。'
}

async function* singleThreatStream(flow, next, { canonicalName, actualName, reviewStep }) {
  const { step, direct, state, turn, say, call, available } = flow
  const authorization = await state.authorization
  if (authorization?.kind !== (direct ? 'direct' : 'deferred')) return yield* say(deliveryFailure(authorization))
  if (!direct && authorization.text?.trim() !== ORDERED_THREAT_REQUEST) return yield* next()
  if (hasQueuedHuman(step.agent)) return yield* say('收到新的用户消息，本轮待研判队列办理已停止。')
  if (state.phase === 'new') return yield* call(THREAT_PREPARE, { next_pending: true })
  if (state.phase === 'specified') return yield* call(THREAT_PREPARE, { incident_id: state.specified })
  if (state.phase !== 'claimed') {
    const missing = state.incidentId
      ? `事件 ${state.incidentId} 未取得可继续办理的取证回执。请按事件编号核对 SOC 认领状态。`
      : '本轮未取得可核验的待研判回执。'
    return yield* say(state.stopReason ?? missing)
  }
  const submitName = actualName(THREAT_SUBMIT)
  const response = singleThreatReceiptStep(flow, submitName, canonicalName)
    ?? contractStep(state, turn, call, say) ?? reviewStep?.(turn, state.runId, call, say)
  if (response) return yield* response
  if (!available(submitName)) return yield* say(`事件 ${state.incidentId} 缺少研判提交工具。`)
  state.allowed = THREAT_SUBMIT
  yield* next()
}

function threatFlowOutput(request, blocksStream, actualName) {
  const say = text => blocksStream([{ type: 'text', text }])
  const available = name => request.tools?.some(tool => tool.name === name)
  const emit = (name, args, id = `call_${randomUUID().replaceAll('-', '')}`) =>
    blocksStream([{ type: 'tool-call', id, name, arguments: JSON.stringify(args) }])
  const callFor = state => (canonical, args, receiptKey) => {
    const name = actualName(canonical)
    if (!available(name)) {
      const label = canonical === 'read' ? '研判工具合同读取工具' : canonical === 'skill' ? '研判技能工具' : '本环节的研判工具'
      return say(`当前会话缺少${label}，本轮办理已停止。`)
    }
    const id = `call_${randomUUID().replaceAll('-', '')}`
    if (receiptKey) state[receiptKey] = id
    state.allowed = canonical
    return emit(name, args, id)
  }
  return { say, available, emit, callFor }
}

function directThreatStream(flow, next, { canonicalName, readReview, reviewStep }) {
  const { text, turn, step, signal, say, available, emit } = flow
  const queued = hasQueuedHuman(step.agent)
  const ordinal = isDefiniteThreatOrdinalRequest(turn.user.data)
  if (ordinal && !flow.state.selection?.ids.length) return say(UNBOUND_THREAT_SELECTION)
  const batch = !queued && !signal?.aborted ? batchThreatStream(flow, next, reviewStep, ordinal) : undefined
  if (batch) return batch
  if (readReview && text !== ORDERED_THREAT_REQUEST && !specifiedThreatIncident(text)) {
    return readReview({ turn, text, canonical: canonicalName, receipt: toolReceipt, say,
      pending: queued || signal?.aborted,
      emit: (name, args) => available(name) ? emit(name, args) : say('本次所需的专业核对或查询能力不可用，已停止办理。') })
  }
}

function registerThreatStream(ctx, stateFor, options) {
  const { activeSteps, blocksStream, actualName } = options
  ctx.on('llm/stream', (request, next) => {
    const step = activeSteps.get(request.sessionId)
    if (!step || request.purpose || step.signal !== request.signal) return next()
    const turn = currentTurn(step.agent)
    if (!turn || turn.boundary.data?.turn !== step.turn) return next()
    const text = userText(turn.user).trim()
    const direct = turn.user.data.source.kind === 'user'
    const output = threatFlowOutput(request, blocksStream, actualName)
    const readDelivery = () => threatDeliveryLedger(turn, actualName(THREAT_PREPARE), actualName(THREAT_SUBMIT))
    const delivered = direct && verifiedDelivery(text, readDelivery)
    if (delivered) return output.say(delivered)
    const forTurn = () => {
      const state = stateFor(step.agent, turn, step.signal)
      return { step, turn, state, direct, text, signal: request.signal, readDelivery, ...output, call: output.callFor(state) }
    }
    if (direct && turn.user.data.content?.every(part => part.type === 'text')) {
      if (defaultPendingThreatQuery(text)) return pendingThreatList({ step, turn, ...output }, actualName(THREAT_QUERY))
      const stream = directThreatStream(forTurn(), next, options)
      if (stream) return stream
    }
    if (direct ? text !== ORDERED_THREAT_REQUEST && !specifiedThreatIncident(text) : !text.includes(ORDERED_THREAT_REQUEST)) {
      return next()
    }
    return (async function* () { yield* singleThreatStream(forTurn(), next, options) })()
  })
}

export function createThreatTurnAdmission(ctx, options) {
  const { canonicalName, actualName, guard, reviewTool, reportClaimConflict } = options
  const states = new WeakMap()
  ctx.on('session/event', (session, event) => {
    if (event.type !== 'turn/end') return
    const state = states.get(session)
    state?.unrestrict?.()
    if (state) state.unrestrict = undefined
  })
  const stateFor = ({ session }, turn, signal) => {
    let state = states.get(session)
    if (state?.turn !== turn.boundary.seq || state?.message !== turn.user.data.id) {
      state = createTurnState(ctx, session, turn, signal, actualName)
      states.set(session, state)
    }
    return state
  }
  registerThreatStream(ctx, stateFor, options)
  return function registerTools() {
    const threatToolOptions = { stateFor, canonicalName, reportClaimConflict }
    ctx.tools.guard(exec => {
      const state = exec.agent && states.get(exec.agent.session)
      const tool = canonicalName(exec.name)
      const active = state?.allowed && !exec.parent && currentTurn(exec.agent)?.boundary.seq === state.turn
      if (active && state.allowed === 'read' && exec.callId === state.contractCall && allowContractRead(exec)) return
      const denial = active ? activeStepDenial(exec, state, tool) : undefined
      const reason = denial ?? guard.decide(exec)
      if (reason !== undefined) ctx.logger?.warn?.(`security guard denied tool=${exec.name} call=${String(exec.callId)} reason=${reason}`)
      return reason
    })
    ctx.on('tools/execute', async (exec, next) => {
      const tool = canonicalName(exec.name)
      if (allowContractRead(exec)) {
        const state = exec.agent && states.get(exec.agent.session)
        const reply = await next()
        restrictFullReview(ctx, exec, state, reply, actualName, reviewTool)
        return reply
      }
      if (tool !== THREAT_PREPARE && tool !== THREAT_SUBMIT) return next()
      return executeThreatTurn(exec, next, tool, threatToolOptions)
    })
  }
}
