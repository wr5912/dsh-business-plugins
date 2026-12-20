/** 序号只指向相邻已完成用户轮的最终可见候选；此模块不读取外部状态，也不授予研判权限。 */
import { isDeepStrictEqual } from 'node:util'

const batchLimit = 10
const incidentId = /^INC-\d{8}-\d{6}$/u
const queryName = /^mcp__[^\s]+__get_correlate_incident$/u
const pending = new Set([null, 'NONE', 'PENDING'])
const heading = /^(?:#{1,6} )?(?:待研判候选（按显示顺序）|\*\*待研判候选（按显示顺序）\*\*)$/u
const row = /^([1-9]\d*)\. +(?:`(INC-\d{8}-\d{6})`|(INC-\d{8}-\d{6}))(?: +[—–-] +\S.*| *（[^（）]+）)?$/u
const number = '[0-9零〇一二两三四五六七八九十百千万]+'
const unit = '(?:条|个|项|件|起)(?:威胁事件|事件)?'
const referring = '(?:(?:刚才|上面|上述|这批|该批|上一轮|列表中)(?:的)?)*'
const prefix = new RegExp(`^${referring}前(${number})${unit}$`, 'u')
const single = new RegExp(`^${referring}第(${number})${unit}$`, 'u')
const itemList = new RegExp(`^${referring}第(${number})(?:${unit})?$`, 'u')
const hasReference = new RegExp(`(?:第|最前|最后|倒数|头|前|后|这|那)${number}(?:${unit}|号|[、,，和与及至到~–-]|[。.!！?？]*$)`, 'u')
const vagueReference = /(?:第[几多少]|(?:前|后|最前|最后)(?:几|若干|部分|面|边)?|首|这几?|那几?|上述|上面)[条个项件起]|(?:倒数|从后往前)|(?:top|#)\d+|(?:^|研判)[1-9]\d*(?:到|至|和|、|,|~|-)[1-9]\d*/iu
const requestStart = /^(?:请(?:你|您)?|麻烦(?:你|您)?|帮我|给我|先|分别|依次|按顺序|按显示顺序)*(?:研判(?:一下)?|判一下)/u
const chineseNumbers = ['零', '一', '二', '三', '四', '五', '六', '七', '八', '九', '十']

function ordinal(value) {
  if (value === '两') return 2
  return /^(?:[1-9]\d*)$/u.test(value) ? Number(value) : chineseNumbers.indexOf(value)
}

function textOf(message) {
  const { content } = message ?? {}
  if (Array.isArray(content)) return content.filter(block => block?.type === 'text' && typeof block.text === 'string')
    .map(block => block.text).join('')
  return typeof content === 'string' ? content : ''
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
    : parts.length > 1 && parts.length <= batchLimit && parts.map(part => itemList.exec(part))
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

function displayedIds(text) {
  // 不把代码围栏、HTML（包括注释）和缩进代码中的字样当作可见正文标题。
  if (/(?:^ {0,3}(?:`{3,}|~{3,})|<[!?/A-Za-z])/mu.test(text)) return
  const lines = text.split(/\r?\n/u)
  const headers = lines.flatMap((line, i) => heading.test(line) ? [i] : [])
  if (headers.length !== 1) return
  let i = headers[0] + 1
  while (i < lines.length && /^[ \t]*$/u.test(lines[i])) i++
  const first = i
  const ids = []
  while (i < lines.length) {
    const match = row.exec(lines[i])
    if (!match) break
    const id = match[2] ?? match[3]
    if (match[1] !== String(ids.length + 1) || ids.includes(id)
      || /INC-\d/iu.test(lines[i].slice(lines[i].indexOf(id) + id.length))) return
    ids.push(id)
    i++
  }
  // 其它编号行、非连续项目或紧邻的非约定行都可能改变移动端渲染或序号指代。
  if (!ids.length || i < lines.length && !/^[ \t]*$/u.test(lines[i])
    || lines.some((line, j) => (j < first || j >= i) && /^\s*\d+[.．、)）]/u.test(line))) return
  return ids
}

function candidateCall(prior, owner, turn, final, actualQueryName) {
  const calls = prior.filter(event => event.type === 'tool/call' && queryName.test(event.data?.name ?? ''))
  if (calls.length !== 1) return
  const call = calls[0], { name, callId, step, arguments: raw } = call.data
  if (name !== actualQueryName || call.seq <= owner.seq || call.data.turn !== turn
    || !validNumber(step) || step >= final.data.step || typeof callId !== 'string' || !callId) return
  const args = typeof raw === 'string' ? parse(raw) : raw
  if (!object(args) || Object.hasOwn(args, 'judgeStatus') && !pending.has(args.judgeStatus)) return

  if (!candidateDeclarationMatches(prior, owner, call, args)) return
  return call
}

function candidateDeclarationMatches(prior, owner, call, args) {
  const { name, callId, step, turn } = call.data
  // 只信原生模型声明、执行记录及回执的配对；回执正文和其它工具名都不能自证来源。
  const declared = prior.flatMap(event => event.type === 'assistant/message' && Array.isArray(event.data?.message?.content)
    ? event.data.message.content.filter(block => block?.type === 'tool-call'
      && (block.id === callId || queryName.test(block.name ?? ''))).map(block => ({ event, block })) : [])
  if (declared.length !== 1) return
  const [{ event, block }] = declared
  if (event.seq <= owner.seq || event.seq >= call.seq || event.data.turn !== turn || event.data.step !== step
    || !append(event) || event.data.message.role !== 'assistant' || event.data.message.source?.kind !== 'model'
    || event.data.message.interrupted === true || block.id !== callId || block.name !== name
    || !isDeepStrictEqual(args, typeof block.arguments === 'string' ? parse(block.arguments) : block.arguments)) return
  return true
}

function candidateReceipt(prior, turn, call, final) {
  const { callId, step } = call.data
  const matchingCalls = prior.filter(item => item.type === 'tool/call' && item.data?.callId === callId)
  if (matchingCalls.length !== 1) return
  const receipts = prior.filter(item => item.type === 'tool/result' && (item.data?.message?.toolCallId === callId
    || item.data?.message?.source?.callId === callId
    || Array.isArray(item.sourceEventSeqs) && item.sourceEventSeqs.includes(call.seq)))
  if (receipts.length !== 1) return
  const receipt = receipts[0], message = receipt.data?.message
  if (receipt.seq <= call.seq || receipt.seq >= final.seq || receipt.data?.turn !== turn || receipt.data.step !== step
    || !append(receipt) || !Array.isArray(receipt.sourceEventSeqs)
    || receipt.sourceEventSeqs.length !== 1 || receipt.sourceEventSeqs[0] !== call.seq
    || message?.role !== 'tool' || message.source?.kind !== 'tool' || message.source.callId !== callId
    || message.toolCallId !== callId || message.isError !== false || receipt.data.isError === true || receipt.data.error !== undefined
    || !Array.isArray(message.content) || message.content.length !== 1 || message.content[0]?.type !== 'text'
    || typeof message.content[0].text !== 'string'
    || prior.some(item => item.seq > receipt.seq && (item.type === 'tool/call' || item.type === 'tool/result'))) return
  return message.content[0].text
}

function eligibleResult(text) {
  // 接受完整的实际分页回执，不从截断 JSON、汇总、兜底字段或任意嵌套形状提取 ID。
  const value = parse(text)
  if (value?.code !== 200 || value.truncated === true || value.data?.truncated === true
    || !Array.isArray(value.data?.rows)) return
  const rows = new Map(), seen = new Set()
  for (const item of value.data.rows) {
    if (!object(item) || typeof item.incidentId !== 'string' || !incidentId.test(item.incidentId)
      || seen.has(item.incidentId)) return
    seen.add(item.incidentId)
    if (Object.hasOwn(item, 'judgeStatus') && pending.has(item.judgeStatus)
      && (item.judgeLeaseUntil == null || item.judgeLeaseUntil === '')
      && !item.latestJudgementId && !item.judgeTime && !item.judgeVerdict
      && !item.judgeSummary && item.judgeBasedEvidenceVersion == null) rows.set(item.incidentId, item)
  }
  return { rows, pageCount: value.data.rows.length, total: value.data.total }
}

// 仅拦截无筛选、无附加动作的明确列表请求；带时间或其他范围条件仍走原查询路线。
export function defaultPendingThreatQuery(text) {
  const request = text.trim().normalize('NFKC').replace(/\s+/gu, '').replace(/[。.!?]+$/u, '')
  return /^(?:请|帮我)?(?:(?:查(?:询|一下)?|看(?:看|一下)?|查看|列出|列一下)(?:当前)?待研判(?:的)?(?:威胁)?(?:事件|候选)(?:列表)?|(?:当前)?(?:待研判(?:的)?(?:威胁)?(?:事件|候选)有哪些|有哪些(?:需要|待)研判(?:的)?(?:威胁)?事件))$/u.test(request)
}

export const pendingThreatQueryArgs = Object.freeze({ judgeStatus: 'NONE', pageNum: 1, pageSize: 10 })

export function isDefiniteThreatOrdinalRequest(message) {
  return Boolean(requestedOrdinals(message)?.length)
}

// 从同一个已配对回执生成最终可见序号；不从工具文本或历史列表补造候选。
export function renderPendingThreatCandidates({ events, boundary, user }, actualQueryName, step) {
  const prior = events.filter(event => event.seq > boundary.seq)
  if (prior.filter(request).length !== 1) return
  const turn = boundary.data.turn, final = { seq: Infinity, data: { step } }
  const call = candidateCall(prior, user, turn, final, actualQueryName)
  if (!call || !isDeepStrictEqual(parse(call.data.arguments), pendingThreatQueryArgs)
    && !isDeepStrictEqual(call.data.arguments, pendingThreatQueryArgs)) return
  const payload = candidateReceipt(prior, turn, call, final)
  const result = payload && eligibleResult(payload)
  if (!result) return
  const { rows, pageCount, total } = result
  const { pageSize } = pendingThreatQueryArgs
  if (pageCount > pageSize || !Number.isSafeInteger(total) || total < pageCount || pageCount !== Math.min(total, pageSize)) return
  const criteria = `查询条件：未研判，第 1 页，每页 ${pageSize} 条，未指定时间范围；按查询回执顺序展示。`
  if (!rows.size) return `${criteria}\n\n查询总量 ${total} 条，本页没有可按序选择的待研判候选。`
  const shown = [...rows.values()].map(({ incidentId: id, createdTime }, index) => {
    const time = typeof createdTime === 'string' && /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$/u.test(createdTime)
      ? ` — ${createdTime.slice(0, 19).replace('T', ' ')}` : ''
    return `${index + 1}. ${id}${time}`
  })
  const counts = `本页展示 ${shown.length} 条可选候选。${Number.isSafeInteger(total) && total >= rows.size ? `查询总量 ${total} 条。` : ''}`
  return `${criteria}\n${counts}\n\n待研判候选（按显示顺序）\n\n${shown.join('\n')}`
}

function eligibleIds({ prior, owner, turn }, actualQueryName) {
  const final = prior.findLast(event => event.type === 'assistant/message')
  if (!final || final.seq <= owner.seq || !isFinalAssistant(final, turn)) return
  const call = candidateCall(prior, owner, turn, final, actualQueryName)
  const text = call && candidateReceipt(prior, turn, call, final)
  const result = text && eligibleResult(text)
  if (!result) return
  const shown = displayedIds(textOf(final.data.message))
  if (shown?.every(id => result.rows.has(id))) return shown
}

/**
 * @param {{events: Array, boundary: object, user: object}} turn 当前原生会话快照及边界、人工请求
 * @param {string | undefined} actualQueryName 调用方从受信目录解析的当前 threat-compositions 实际注册名
 * @returns {{ids: string[]} | undefined} 非序号请求为 undefined；序号不唯一或证据不足为 {ids: []}
 */
export function resolveThreatCandidateSelection(turn, actualQueryName) {
  if (turn?.user?.type !== 'user/message' || source(turn.user) !== 'user') return
  const ordinals = requestedOrdinals(turn.user.data)
  if (!ordinals) return
  const prior = typeof actualQueryName === 'string' && queryName.test(actualQueryName) && ordinals.length
    && previousUserTurn(turn)
  const shown = prior && eligibleIds(prior, actualQueryName)
  return { ids: shown && ordinals.every(n => n <= shown.length) ? ordinals.map(n => shown[n - 1]) : [] }
}
