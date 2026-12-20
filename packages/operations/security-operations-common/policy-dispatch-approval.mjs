import { isDeepStrictEqual } from 'node:util'
import { isSingleIpPair, policyAddresses } from './policy-addresses.mjs'
import { candidateTool, draftOnly, isFirewallChoice, previewOnly, steeredUser } from './policy-dispatch-turn.mjs'

const runId = /^run-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u
const policyOperation = 'policy_change'
const policyGroup = 'policy-response-acceptance'
const looksLikePolicyTool = /^mcp__.+__policy_change$/u
const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const parse = value => {
  try { return JSON.parse(value) } catch { return undefined }
}
const messageText = data => data?.content?.filter(block => block.type === 'text').map(block => block.text).join('\n') ?? ''

function currentRequest(agent) {
  const events = agent?.session?.snapshotEvents?.() ?? []
  const boundary = events.findLast(e => e.type === 'turn/start' || e.type === 'turn/end')
  const user = events.findLast(e => e.type === 'user/message' && e.data.source?.kind === 'user')
  if (boundary?.type !== 'turn/start' || !(user?.seq > boundary.seq)) return
  const current = events.filter(event => event.seq > user.seq)
  if (current.some(steeredUser)) return
  if ([...(agent.inbox?.nextTurn ?? []), ...(agent.inbox?.nextStep ?? [])].some(message => message?.source?.kind === 'user')) return
  const previousEnd = events.findLast(e => e.type === 'turn/end' && e.seq < boundary.seq)
  const previousReply = previousEnd?.data.reason?.kind === 'completed' ? events.filter(e => e.type === 'assistant/message'
    && e.data.turn === previousEnd.data.turn && e.seq < previousEnd.seq && e.data.message?.interrupted !== true)
    .map(e => messageText(e.data.message)).join('\n') : undefined
  return { events: current, user: user.data, previousReply }
}

function receiptFor(events, call) {
  if (!call) return
  const { callId, step, turn } = call.data
  const matches = events.filter(e => e.type === 'tool/result' && e.data.message?.toolCallId === callId)
  const found = matches[0], message = found?.data.message
  if (matches.length !== 1 || found.seq <= call.seq || found.data.step !== step || found.data.turn !== turn
    || !found.sourceEventSeqs?.includes(call.seq) || message.role !== 'tool'
    || message.source?.kind !== 'tool' || message.source.callId !== callId || message.isError !== false) return
  if (message.content?.length !== 1 || message.content[0]?.type !== 'text') return
  return { seq: found.seq, value: parse(message.content[0].text) }
}

function namesFirewall(text, target, addresses) {
  const isEndpoint = target.ip && Object.values(addresses).some(values => values.some(value => value.split('/')[0] === target.ip))
  return [target.name, target.deviceId, isEndpoint ? undefined : target.ip].some(value => value
    && new RegExp(`(?<![A-Za-z0-9_.-])${RegExp.escape(value)}(?![A-Za-z0-9_./-])`, 'u').test(text))
}

function selectedExplicitly(user, previousReply, target, addresses) {
  const text = messageText(user)
  if (namesFirewall(text, target, addresses)) return true
  const ordinals = [...text.matchAll(/(?:刚才|上一轮)(?:列出|的)?第([1-9][0-9]*|[一二三四五六七八九十])台/gu)]
  if (ordinals.length !== 1 || !previousReply) return false
  const token = ordinals[0][1]
  const number = /^[0-9]/u.test(token) ? token : String('一二三四五六七八九十'.indexOf(token) + 1)
  const entries = previousReply.split('\n').filter(line => line.trimStart().startsWith(`${number}. `))
  return entries.length === 1 && namesFirewall(entries[0], target, addresses)
}

function chosenCandidate(events, question, found, candidates, selected) {
  if (!question || question.seq <= found.seq) return false
  const label = item => {
    const base = row => row.name && row.ip ? `${row.name}（${row.ip}）` : row.name || row.ip || row.deviceId
    return candidates.filter(row => base(row) === base(item)).length > 1
      ? `${base(item)}（设备标识：${item.deviceId}）` : base(item)
  }
  const choices = parse(question.data.arguments)?.questions?.filter(isFirewallChoiceItem)
  const answers = receiptFor(events, question)?.value?.answers?.filter(isFirewallChoiceItem)
  const options = choices?.[0]?.options?.map(option => option.label) ?? []
  const selectedLabel = answers?.[0]?.selected
  return choices?.length === 1 && answers?.length === 1 && choices[0].multi_select !== true
    && options.includes(label(selected)) && new Set(options).size === options.length
    && options.every(option => candidates.some(row => label(row) === option))
    && !Object.hasOwn(answers[0], 'custom') && isDeepStrictEqual(selectedLabel, [label(selected)])
}

const isFirewallChoiceItem = item => item?.id === 'policy-firewall-choice'

async function verifyDevice(manager, exec, changes, turn, { policyCandidateInput, verifyPolicyFirewall }) {
  const { events, user, previousReply } = turn
  const discovery = events.findLast(e => e.type === 'tool/call' && e.data.name === candidateTool)
  const question = events.findLast(isFirewallChoice)
  const addresses = policyAddresses(changes)
  if (!discovery && !question) {
    const target = await verifyPolicyFirewall(manager, changes.deviceId, exec)
    return Boolean(target && selectedExplicitly(user, previousReply, target, addresses))
  }
  const found = receiptFor(events, discovery)
  const value = found?.value
  if (value?.schema_version !== 'policy-firewall-candidates/v1' || !Array.isArray(value.candidates)) return false
  const { candidates } = value
  const { protocol, destinationPort } = changes
  const request = policyCandidateInput({ ...addresses, protocol, port: destinationPort })
  const discoveryArgs = parse(discovery.data.arguments)
  if (!discoveryArgs || !isDeepStrictEqual(request, policyCandidateInput(discoveryArgs))) return false
  const eligible = candidates.filter(c => c.deviceId === changes.deviceId && c.assetType === 'firewall'
    && c.online === 'online' && c.supportedOperation?.configKind === 'ACL' && c.supportedOperation.operation === 'ADD')
  if (eligible.length !== 1) return false
  const pointToPoint = isSingleIpPair(addresses)
  if (pointToPoint && value.status === 'recommended_unique' && candidates.length === 1 && !question) return true
  if (value.status !== 'fallback_manual' && !(pointToPoint && ['recommended_unique', 'recommended_multiple'].includes(value.status))) return false
  return chosenCandidate(events, question, found, candidates, eligible[0])
}

function approvalPreview(exec, turn) {
  const args = exec.arguments
  if (!isRecord(args) || Object.keys(args).length !== 2 || !runId.test(args.run_id ?? '')
    || previewOnly(messageText(turn.user))) return
  const current = turn.events.findLast(event => event.type === 'tool/call'
    && event.data.callId === exec.callId && event.data.name === exec.name)
  if (!current || !isDeepStrictEqual(parse(current.data.arguments), args)) return
  const attempts = turn.events.filter(event => event.type === 'tool/call' && event.data.name === exec.name && event.seq < current.seq)
  if (attempts.some(event => isDeepStrictEqual(parse(event.data.arguments), args))) return
  const latest = attempts.findLast(event => parse(event.data.arguments)?.stop === 'preview')
  const receipt = receiptFor(turn.events, latest)
  const result = receipt?.value?.result
  if (receipt?.value?.ok !== true || result?.run_id !== args.run_id || result.stop !== 'preview'
    || result.proceed !== false || !isRecord(result.approvalPreview) || !Array.isArray(result.approvalPreview.items)
    || !result.approvalPreview.items.length || !Number.isSafeInteger(result.approvalExpiresAt)
    || result.approvalExpiresAt <= Date.now()) return
  if (turn.events.some(event => event.seq > receipt.seq && event.seq < current.seq
    && (isFirewallChoice(event) || event.type === 'tool/call' && event.data.name === candidateTool))) return
  return result.approvalPreview
}

function formatDraft(draft) {
  const title = draft.requiresRiskAcceptance ? '核对并接受以下预检风险后允许一次' : '核对策略变更后允许一次'
  const detail = JSON.stringify(draft, null, 2)
  if (detail.length > 15_000) return
  return `${title}。允许后由 SOC 服务身份办理审批，审批通过后执行。
${detail}`
}

export function policyDispatchRules(ctx, canonicalName, candidate) {
  const tool = exec => {
    const name = canonicalName(exec.name)
    return looksLikePolicyTool.test(name) ? name : undefined
  }
  function applyDraft(exec) {
    const turn = currentRequest(exec.agent)
    return turn && approvalPreview(exec, turn)
  }
  return {
    denies(exec) {
      if (!tool(exec) || exec.arguments?.stop !== 'apply') return false
      return exec.parent !== undefined || exec.name !== ctx.mcpSessionManager.resolveTool(policyGroup, policyOperation)
        || !applyDraft(exec)
    },
    async beforeExecute(exec, next) {
      if (!tool(exec)) return next()
      const args = exec.arguments
      const turn = currentRequest(exec.agent)
      if (args?.stop === 'draft' && (!turn || exec.parent !== undefined || !draftOnly(messageText(turn.user)))) {
        return { kind: 'deny', reason: '只在本轮用户明确要求保存草稿时才允许创建 SOC 草稿。' }
      }
      if (args?.stop === 'preview' && isRecord(args.changes)) {
        try {
          if (!turn || exec.parent !== undefined || !await verifyDevice(ctx.mcpSessionManager, exec, args.changes, turn, candidate)
            || currentRequest(exec.agent)?.user.id !== turn.user.id) {
            return { kind: 'deny', reason: '本轮执行设备尚未核实或已变化。' }
          }
        } catch {
          return { kind: 'deny', reason: '无法核实本轮设备选择和策略范围。' }
        }
      }
      if (args?.stop !== 'apply') return next()
      const draft = applyDraft(exec)
      const display = draft && formatDraft(draft)
      if (!display || this.denies(exec)) return { kind: 'deny', reason: '没有本轮同一设备的有效预览，未请求下发。' }
      const other = await next()
      if (other.kind !== 'allow' && other.kind !== 'ask') return other
      return { kind: 'ask', reason: '确认已冻结的策略草案',
        displayReason: { en: display, zh: display } }
    },
  }
}
