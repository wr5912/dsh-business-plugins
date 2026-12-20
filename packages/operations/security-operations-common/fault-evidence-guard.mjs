import { randomUUID } from 'node:crypto'
import { nativeMessageText as textOf, userText } from './security-operations-access.mjs'
import { guardEchoViolations as echoViolations, structuredSummary as structuredEchoSummary } from './inspection-report-card/advice.mjs'

/** 两类故障回显校验：只读结论与文本，不触碰 Run/HTML/证据。 */
const FAULT_KINDS = new Set(['business-access', 'device-offline'])

function deepFindConclusion(value, depth = 0) {
  if (!value || typeof value !== 'object' || depth > 12) return undefined
  if (value.unified_conclusion && typeof value.unified_conclusion === 'object') return value.unified_conclusion
  for (const entry of Object.values(value)) {
    const found = deepFindConclusion(entry, depth + 1)
    if (found) return found
  }
  return undefined
}

function receiptConclusion(message) {
  const text = textOf(message)
  if (!text.includes('unified_conclusion')) return
  try {
    const conclusion = deepFindConclusion(JSON.parse(text))
    if (conclusion && FAULT_KINDS.has(conclusion.kind)) return conclusion
  } catch { /* 非 JSON 回执不参与校验。 */ }
}

/** 取最近一次两类故障组合结果的统一结论与本轮最后一条助手文本。 */
export function faultEchoContext(events) {
  let conclusion, assistant = ''
  for (const event of events ?? []) {
    const message = event?.data?.message
    if (event?.type === 'tool/result') conclusion = receiptConclusion(message) ?? conclusion
    if (event?.type === 'assistant/message') {
      const text = textOf(message)
      if (text.trim()) assistant = text
    }
  }
  return { conclusion, assistant }
}

export { echoViolations, structuredEchoSummary }

function hasNativeFaultReport(events, sessionId, runId) {
  if (!sessionId || !runId) return false
  const boundary = events.findLast(event => event.type === 'user/message' && event.data?.source?.kind === 'user')?.seq ?? 0
  const calls = new Map(events.filter(event => event.type === 'tool/call' && event.seq > boundary
    && event.data?.name === 'export_security_report').map(event => [event.data.callId, event]))
  return events.some(event => {
    const message = event.data?.message, call = calls.get(message?.source?.callId), meta = event.data?.meta
    if (event.type !== 'tool/result' || !call || event.seq <= call.seq || message?.role !== 'tool'
      || message.source.kind !== 'tool' || message.toolCallId !== call.data.callId
      || message.isError === true || event.data.isError === true || event.data.error) return false
    const report = meta?.resources?.report
    return meta?.schema_version === 'security-report/v1' && meta.kind === 'fault' && meta.session_id === sessionId
      && meta.source?.run_id === runId && meta.status === 'static' && typeof meta.html === 'string' && meta.html.length > 0
      && meta.presentation?.schema === 'fault-chat/v1' && meta.presentation.renderer === 'dsh-ui-html'
      && meta.presentation.readonly === true && meta.presentation.run_id === runId
      && typeof meta.file_path === 'string' && meta.file_path.startsWith('/')
      && Number.isSafeInteger(meta.bytes) && meta.bytes > 0 && /^[a-f0-9]{64}$/i.test(meta.sha256 ?? '')
      && report?.session_id === sessionId && report.file_path === meta.file_path
      && report.bytes === meta.bytes && report.sha256 === meta.sha256
  })
}

export function shortBusinessSymptom(request) {
  return /^\s*(?:请\s*)?(?:帮我\s*)?(?:排查\s*)?(?:(?:刚才|最近[^，。\n]{1,12}?)[，,\s]*)?[\p{L}\p{N}·_-]{0,20}(?:业务(?:服务)?|服务)\s*(?:访问不通|不通|不可用|时好时坏|时通时断|间歇(?:异常|失败|不可用))(?!常)/u.test(request)
}

export function asksForRecoveryCandidates(request) {
  return /列|找|查询|查看|筛选/u.test(request) && /(?:访问|连接)(?:异常|失败|不通)/u.test(request)
    && /恢复/u.test(request) && /候选|选择|让我选|先不要修改|仅只读/u.test(request)
}

export function relativeFaultWindow(event) {
  const digits = '零一二三四五六七八九'
  const digit = value => value === '两' ? 2 : digits.indexOf(value)
  const duration = value => {
    if (value === '半') return 0.5
    if (/^\d/u.test(value)) return Number(value)
    if (!value.includes('十')) return digit(value)
    const [tens, units] = value.split('十')
    return (tens ? digit(tens) : 1) * 10 + (units ? digit(units) : 0)
  }
  const intervals = [...userText(event).matchAll(/(?:最近|过去|近)\s*(\d+(?:\.\d+)?|[一二两三四五六七八九]?十[一二三四五六七八九]?|[零一二两三四五六七八九半])\s*(?:个?\s*)?(小时|分钟|天)/gu)]
    .map(([, value, unit]) => duration(value) * { 分钟: 60, 小时: 3600, 天: 86400 }[unit] * 1000)
  if (!intervals.length) return
  const [length] = intervals
  const to = event.time
  const from = to - length
  if (intervals.some(value => value !== length) || !Number.isSafeInteger(length) || length <= 0
    || !Number.isSafeInteger(to) || !Number.isFinite(new Date(to).getTime()) || !Number.isFinite(new Date(from).getTime())) {
    throw new Error('无法从当前用户消息确认唯一历史时间窗口，请明确查询时段')
  }
  return { from: new Date(from).toISOString(), to: new Date(to).toISOString() }
}

export function registerFaultEchoGuard(ctx) {
  // 两类故障回显：本轮结束前校验，违规时注入结构化摘要要求更正；不拦截工具、不改 Run/HTML/证据。
  const echoChecked = new WeakMap()
  ctx.on('agent/turn-stopping', async ({ agent, turn }) => {
    const checked = echoChecked.get(agent) ?? new Set()
    if (checked.has(turn)) return
    let events = []
    try { events = agent.session?.snapshotEvents?.() ?? [] } catch { return }
    const { conclusion, assistant } = faultEchoContext(events)
    if (!conclusion || !assistant) return
    if (hasNativeFaultReport(events, agent.id, conclusion.runId)) return
    const violations = echoViolations(conclusion, assistant)
    if (!violations.length) return
    checked.add(turn)
    echoChecked.set(agent, checked)
    try {
      agent.steer({ id: randomUUID(), role: 'user', source: { kind: 'fault-echo-guard', form: 'correction' },
        content: [{ type: 'text', text: `上一条回显与本次故障结论不一致（${violations.join('、')}）。请仅按以下结构化摘要原样复述，不新增、不改写事实、不重新取证：\n${structuredEchoSummary(conclusion)}` }] })
    } catch { /* 会话不可写入时保持原回显，不阻断 */ }
  })
}
