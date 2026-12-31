import { nativeMessageText as textOf } from './security-operations-access.mjs'
/** 序号只指向相邻已完成用户轮的最终可见候选；此模块不读取外部状态，也不授予研判权限。 */
import { isDeepStrictEqual } from 'node:util'

const batchLimit = 10
const incidentId = /^INC-\d{8}-\d{6}$/u
const queryName = /^mcp__[^\s]+__get_correlate_incident_judge_pending$/u
const heading = '待研判候选（按显示顺序）'
const displayLimit = 20
const limitNotice = '一次最多展示 20 条待研判记录，请指定页码或缩小范围。'
const number = '[0-9零〇一二两三四五六七八九十百千万]+'
const unit = '(?:条|个|项|件|起)(?:威胁事件|事件)?'
const referring = '(?:(?:刚才|上面|上述|这批|该批|上一轮|列表中)(?:的)?)*'
const prefix = new RegExp(`^${referring}前(${number})${unit}$`, 'u')
const single = new RegExp(`^${referring}第(${number})${unit}$`, 'u')
const itemList = new RegExp(`^${referring}第?(${number})(?:${unit})?$`, 'u')
const hasReference = new RegExp(`(?:第|最前|最后|倒数|头|前|后|这|那)${number}(?:${unit}|号|[、,，和与及至到~–-]|[。.!！?？]*$)`, 'u')
const vagueReference = /(?:第[几多少]|(?:前|后|最前|最后)(?:几|若干|部分|面|边)?|首|这几?|那几?|上述|上面)[条个项件起]|(?:倒数|从后往前)|(?:top|#)\d+|(?:^|研判)[1-9]\d*(?:到|至|和|、|,|~|-)[1-9]\d*/iu
const requestStart = /^(?:请(?:你|您)?|麻烦(?:你|您)?|帮我|给我|先|分别|依次|按顺序|按显示顺序)*(?:研判(?:一下)?|判一下)/u
const chineseNumbers = ['零', '一', '二', '三', '四', '五', '六', '七', '八', '九', '十',
  '十一', '十二', '十三', '十四', '十五', '十六', '十七', '十八', '十九', '二十']

function ordinal(value) {
  if (value === '两') return 2
  return /^(?:[1-9]\d*)$/u.test(value) ? Number(value) : chineseNumbers.indexOf(value)
}

// 仅完整、无附加动作的序号请求可映射成 ID。歧义或否定不映射为任何选择。
function requestedOrdinals(message) {
  const text = textOf(message).normalize('NFKC').replace(/\s+/gu, '')
  if (!/(?:研判|判一下)/u.test(text)) return
  // 纯事件编号和固定队列命令不走序号解析；编号和序号混写仍需澄清。
  const withoutIds = text.replace(/INC-\d{8}-\d{6}(?!\d)/gu, '')
  if (!hasReference.test(withoutIds) && !vagueReference.test(withoutIds)) return
  if (text !== withoutIds) return []
  const directive = requestStart.exec(text)
  if (!directive) return []
  const target = text.slice(directive[0].length)
    .replace(/(?:好吗|可以吗|行吗|吧|一下|谢谢)?[。.!！?？]*$/u, '')
  const first = prefix.exec(target)
  if (first) {
    const count = ordinal(first[1])
    return count > 0 && count <= batchLimit ? Array.from({ length: count }, (_, i) => i + 1) : []
  }
  const one = single.exec(target)
  const parts = target.split(/(?:、|和|与|及|跟|,|，)/u)
  const ordinals = one ? [ordinal(one[1])]
    : parts.length > 1 && parts.length <= batchLimit && target.startsWith('第')
      && new RegExp(`${unit}$`, 'u').test(target) && parts.map(part => itemList.exec(part))
      .map(match => match ? ordinal(match[1]) : -1)
  return ordinals && ordinals.every(value => value > 0 && value <= Number.MAX_SAFE_INTEGER)
    && new Set(ordinals).size === ordinals.length ? ordinals : []
}

const source = event => event.data?.source?.kind
const turnEdge = event => event.type === 'turn/start' || event.type === 'turn/end'
const request = event => event.type === 'user/message' && ['user', 'schedule'].includes(source(event))
const append = event => event.surfaceOp === 'append'
const validNumber = value => Number.isSafeInteger(value) && value > 0
const parse = text => { try { return JSON.parse(text) } catch { return undefined } }
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value)

function previousUserTurn({ events, boundary, user }) {
  if (!Array.isArray(events) || boundary?.type !== 'turn/start' || user?.type !== 'user/message'
    || source(user) !== 'user' || user.data.role !== 'user' || !user.data.id) return
  const current = events.findLastIndex(turnEdge)
  if (current < 2 || events[current].type !== 'turn/start' || events[current].seq !== boundary.seq
    || events[current].data?.turn !== boundary.data?.turn) return
  const previousEnd = events.findLastIndex((event, i) => i < current && turnEdge(event))
  if (previousEnd < 1 || events[previousEnd].type !== 'turn/end') return
  const previousStart = events.findLastIndex((event, i) => i < previousEnd && turnEdge(event))
  if (previousStart < 0 || events[previousStart].type !== 'turn/start') return
  const start = events[previousStart], end = events[previousEnd]
  const turn = start.data?.turn
  if (!validNumber(turn) || end.data?.turn !== turn || boundary.data?.turn !== turn + 1
    || end.data.reason?.kind !== 'completed') return
  // 缺事件、替换投影、人工插话或批量投递时，不从较旧候选猜用户指代。
  const window = events.slice(previousStart)
  if (!validNumber(start.seq) || window.some((event, i) => event.seq !== start.seq + i
    || event.surfaceOp !== undefined && !append(event)
    || event.type === 'agent/inbox/spliced' && event.data?.target === 'next-step'
      && event.data.inserted?.some(item => item.source?.kind === 'user'))) return
  const currentUsers = events.slice(current + 1).filter(request)
  if (currentUsers.length !== 1 || currentUsers[0].seq !== user.seq || currentUsers[0].data.id !== user.data.id) return
  const prior = events.slice(previousStart + 1, previousEnd)
  const priorUsers = prior.filter(request)
  const owner = priorUsers[0]
  if (priorUsers.length !== 1 || source(owner) !== 'user' || !owner.data.id || owner.data.role !== 'user'
    || !append(owner) || !append(currentUsers[0])) return
  return { prior, owner, turn }
}

function isFinalAssistant(event, turn) {
  const { message, stream, step } = event.data ?? {}
  if (event.data?.turn !== turn || !validNumber(step) || !append(event) || message?.role !== 'assistant'
    || message.source?.kind !== 'model' || message.interrupted === true || !Array.isArray(message.content)
    || message.content.some(block => block?.type !== 'reasoning' && (block?.type !== 'text' || typeof block.text !== 'string'))) return false
  // 原生流若已记录结束原因，只接受正常收尾，不接受长度上限或中断。
  if (stream !== undefined) {
    if (!Array.isArray(stream)) return false
    const finishes = stream.filter(entry => entry?.type === 'chunk' && entry.chunk?.type === 'finish')
    if (finishes.length !== 1 || finishes[0].chunk.reason?.kind !== 'stop') return false
  }
  return true
}

function candidateDeclarationMatches(event, call, args) {
  const { name, callId, step, turn } = call.data
  const message = event.data?.message
  const block = message?.content?.[0]
  return event.type === 'assistant/message' && event.seq < call.seq && event.data.turn === turn
    && event.data.step === step && append(event) && message.role === 'assistant' && message.source?.kind === 'model'
    && message.interrupted !== true && message.content.length === 1 && block?.type === 'tool-call'
    && block.id === callId && block.name === name
    && isDeepStrictEqual(args, typeof block.arguments === 'string' ? parse(block.arguments) : block.arguments)
}

function candidateReceipt(receipt, turn, call) {
  const { callId, step } = call.data
  const message = receipt.data?.message
  if (receipt.type !== 'tool/result' || receipt.seq <= call.seq || receipt.data?.turn !== turn || receipt.data.step !== step
    || !append(receipt) || !Array.isArray(receipt.sourceEventSeqs)
    || receipt.sourceEventSeqs.length !== 1 || receipt.sourceEventSeqs[0] !== call.seq
    || message?.role !== 'tool' || message.source?.kind !== 'tool' || message.source.callId !== callId
    || message.toolCallId !== callId || message.isError !== false || receipt.data.isError === true || receipt.data.error !== undefined
    || !Array.isArray(message.content) || message.content.length !== 1 || message.content[0]?.type !== 'text'
    || typeof message.content[0].text !== 'string') return
  return message.content[0].text
}

// 仅拦截无筛选、无附加动作的明确列表请求；带时间或其他范围条件仍走原查询路线。
export function defaultPendingThreatQuery(text) {
  const request = text.trim().normalize('NFKC').replace(/\s+/gu, '').replace(/[。.!?]+$/u, '')
  return /^(?:请|帮我)?(?:(?:查(?:询|一下)?|看(?:看|一下)?|查看|列出|列一下|展示|显示)?(?:当前)?(?:正式)?待研判(?:的)?(?:威胁)?(?:事件|候选|队列)(?:列表|有哪些)?|(?:当前)?有哪些(?:需要|待)研判(?:的)?(?:威胁)?事件)$/u.test(request)
}

export const pendingThreatQueryArgs = Object.freeze({ pageNum: 1, pageSize: 5, previewPriority: false })
const { pageSize } = pendingThreatQueryArgs
const noListing = '未取得完整、可核对的待研判队列回执，本轮没有可按序选择的候选。'

function queueRange(text) {
  if (defaultPendingThreatQuery(text)) return { start: 1, count: pageSize, explicit: true }
  const input = text.normalize('NFKC').replace(/\s+/gu, '').replace(/[。.!?]+$/u, '')
    .replace(/^(?:请|麻烦)?(?:给我|帮我)?(?:暂时|先)?(?:展示|显示|查看|看看|列出|查询|查一下|看一下|看)?/u, '')
  const range = /(?:前([1-9]\d*|[一二两三四五六七八九十]|十[一二三四五六七八九]|二十)条|第([1-9]\d*|[一二两三四五六七八九十])页|下一页)/u.exec(input)
  if (!range) return
  const subject = input.replace(range[0], '').replace(/^[,，的]|[,，的]$/gu, '')
  if (subject && !defaultPendingThreatQuery(subject)) return
  const start = range[1] ? 1 : range[2] ? ordinal(range[2]) : undefined
  return { start, count: range[1] ? ordinal(range[1]) : pageSize, explicit: Boolean(subject) }
}

function queuePage(text, pageNum) {
  const value = parse(text)
  const data = value?.data
  const { total, rows } = data ?? {}
  if (value?.code !== 200 || value.ok === false || value.success === false || value.error
    || value.truncated || data?.truncated || data?.previewPriority === true
    || data?.pageNum !== pageNum || data.pageSize !== pageSize || !Number.isSafeInteger(total) || total < 0
    || !Array.isArray(rows) || rows.length !== Math.max(0, Math.min(pageSize, total - (pageNum - 1) * pageSize))
    || rows.some(row => !object(row) || typeof row.incidentId !== 'string' || !incidentId.test(row.incidentId) || row.truncated
      || row.queueMode !== 'ENFORCE' || row.queueState !== 'ELIGIBLE' || row.previewPriority === true)) return
  return { total, rows }
}

function queuePages(prior, owner, turn, name, start, final) {
  const events = prior.filter(event => event.seq !== final.seq
    && ['assistant/message', 'tool/call', 'tool/result'].includes(event.type))
  const count = final.data.step - 1
  if (!queryName.test(name ?? '') || !Number.isInteger(count) || count < 0 || count > displayLimit / pageSize
    || events.length !== 3 * count || events.some(event => event.seq <= owner.seq || event.seq >= final.seq)) return
  const rows = [], ids = new Set(), calls = new Set()
  let total
  for (let i = 0; i < count; i++) {
    const [declaration, call, receipt] = events.slice(3 * i, 3 * i + 3)
    const args = call.data?.arguments
    const parsed = typeof args === 'string' ? parse(args) : args
    const pageNum = start + i
    if (call.type !== 'tool/call' || call.data?.step !== i + 1
      || call.data.turn !== turn || call.data.name !== name || typeof call.data.callId !== 'string'
      || !call.data.callId || calls.has(call.data.callId)
      || !isDeepStrictEqual(parsed, { ...pendingThreatQueryArgs, pageNum })
      || !candidateDeclarationMatches(declaration, call, parsed)) return
    const page = queuePage(candidateReceipt(receipt, turn, call), pageNum)
    if (!page || i && (!page.rows.length || total !== page.total)) return
    calls.add(call.data.callId)
    total = page.total
    for (const row of page.rows) {
      if (ids.has(row.incidentId)) return
      ids.add(row.incidentId)
      rows.push(row)
    }
  }
  return { total, rows, count }
}

function renderQueue({ count, total, rows }, start, limit) {
  const shown = rows.slice(0, limit)
  const pageLabel = count === 1 ? `第 ${start} 页` : `第 ${start} 至 ${start + count - 1} 页`
  const summary = `正式待研判队列共 ${total} 条，${pageLabel}，每页 ${pageSize} 条，本次展示 ${shown.length} 条。\n\n`
  if (!shown.length) return summary + '本页没有可按序选择的待研判候选。'
  const cell = value => typeof value === 'string' && /^[\p{L}\p{N}_ .:+()-]{1,64}$/u.test(value) ? value : '—'
  const entries = shown.map((item, i) => {
    const status = cell(item.judgeStatus) + (item.queueReason === 'LEASE_RECOVERY' ? '（租约恢复）' : '')
    return `| ${i + 1} | ${item.incidentId} | ${status} | ${cell(item.incidentType)} | ${cell(item.severity ?? item.riskLevel)} | ${cell(item.createdTime)} |`
  })
  return summary + [heading, '', '| 序号 | 事件 ID | 研判状态 | 事件类型 | 严重级别 | 创建时间 |',
    '|---:|---|---|---|---|---|', ...entries].join('\n')
}

function queueListing({ prior, owner, turn }, name) {
  const final = prior.findLast(event => event.type === 'assistant/message')
  const range = queueRange(textOf(owner.data))
  const first = prior.find(event => event.type === 'tool/call')
  const raw = first?.data?.arguments
  const start = (typeof raw === 'string' ? parse(raw) : raw)?.pageNum
  if (!range || range.count > displayLimit || !validNumber(start) || range.start && range.start !== start
    || !final || !isFinalAssistant(final, turn)) return
  const pages = queuePages(prior, owner, turn, name, start, final)
  if (!pages || !pages.count || pages.count !== Math.max(1,
    Math.ceil(Math.min(range.count, pages.total - (start - 1) * pageSize) / pageSize))
    || textOf(final.data.message) !== renderQueue(pages, start, range.count)) return
  return { ids: pages.rows.slice(0, range.count).map(item => item.incidentId), end: start + pages.count - 1 }
}

function earlierTurn(turn, owner) {
  const events = turn.events.filter(event => event.seq <= owner.seq)
  return previousUserTurn({ events, boundary: events.findLast(turnEdge), user: owner })
}

function previousQueuePage(turn, name) {
  const previous = previousUserTurn(turn)
  if (!previous) return
  const listed = queueListing(previous, name)
  if (listed) return listed.end
  const range = queueRange(textOf(previous.owner.data))
  const final = previous.prior.findLast(event => event.type === 'assistant/message')
  if (!(range?.count > displayLimit) || !toolFreeAnswer(previous, final, limitNotice)) return
  if (range.explicit) return 1
  const earlier = earlierTurn(turn, previous.owner)
  return earlier && queueListing(earlier, name)?.end
}

function toolFreeAnswer(previous, final, text) {
  return final && isFinalAssistant(final, previous.turn) && textOf(final.data.message) === text
    && !previous.prior.some(event => event.type === 'tool/call' || event.type === 'tool/result')
}

export function pendingListStep(turn, name, text, step) {
  const range = queueRange(text)
  if (!range) return
  const previous = range.explicit && range.start ? undefined : previousQueuePage(turn, name)
  if (!range.explicit && !previous || !range.start && !previous) return
  const start = range.start ?? previous + 1
  if (range.count > displayLimit || start > 2147483647) return { text: limitNotice }
  const prior = turn.events.filter(event => event.seq > turn.boundary.seq)
  const pages = prior.filter(request).length === 1
    && queuePages(prior, turn.user, turn.boundary.data.turn, name, start, { seq: Infinity, data: { step } })
  if (!pages) return { text: noListing }
  if (step === 1 || pages.rows.length < range.count && (start + pages.count - 1) * pageSize < pages.total) {
    return { args: { ...pendingThreatQueryArgs, pageNum: start + pages.count } }
  }
  return { text: renderQueue(pages, start, range.count) }
}

export function pendingThreatQueryArgsValid(args) {
  return validNumber(args?.pageNum) && args.pageNum <= 2147483647
    && isDeepStrictEqual(args, { ...pendingThreatQueryArgs, pageNum: args.pageNum })
}

const ambiguousDays = new RegExp(`^前(${number})(?:天|日)[。.!?？]*$`, 'u')
const datedScope = new RegExp(`^(?:(?:最近|过去|近|前|过去的|最近的)?${number}(?:天|日|小时|周|个月)|今天|昨天|前天|本周|上周|本月|上月|[0-9]{4}[-年])`, 'u')

export function threatTimeScope(message) {
  const text = textOf(message).normalize('NFKC').replace(/\s+/gu, '')
  const directive = requestStart.exec(text)
  const target = directive && text.slice(directive[0].length)
  if (!target || !datedScope.test(target)) return
  const days = ambiguousDays.exec(target)?.[1]
  return { clarification: days && `您是要研判刚才列表中的前${days}条，还是按前${days}天的时间范围查询事件？请回复「研判前${days}条」或说明具体时间范围。` }
}

export function isDefiniteThreatOrdinalRequest(message) {
  return Boolean(requestedOrdinals(message)?.length)
}

export function resolveThreatCandidateSelection(turn, actualQueryName) {
  if (turn?.user?.type !== 'user/message' || source(turn.user) !== 'user') return
  const ordinals = requestedOrdinals(turn.user.data)
  if (!ordinals) return
  const previous = ordinals.length && previousUserTurn(turn)
  let shown = previous && queueListing(previous, actualQueryName)?.ids
  if (previous && !shown) {
    const question = threatTimeScope(previous.owner.data)?.clarification
    const final = previous.prior.findLast(event => event.type === 'assistant/message')
    if (question && toolFreeAnswer(previous, final, question)) {
      const earlier = earlierTurn(turn, previous.owner)
      shown = earlier && queueListing(earlier, actualQueryName)?.ids
    }
  }
  return { ids: shown && ordinals.every(n => n <= shown.length) ? ordinals.map(n => shown[n - 1]) : [] }
}
