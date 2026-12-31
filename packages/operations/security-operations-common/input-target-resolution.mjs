import { createHash } from 'node:crypto'
import { isIP, isIPv4 } from 'node:net'
import { readScopedDeviceStatus, renderDeviceStatus } from './device-status-runtime.mjs'

export const TARGET_RESOLUTION = 'resolve_secops_asset_targets'
const GROUP = 'soc-readonly'
const LIST = 'list_soc_asset'
const SERVICE_LIST = 'list_soc_biz_system'
const LAYER_LIST = 'list_soc_layer'
const PAGE_SIZE = 50
const PAGE_LIMIT = 3
const VISIBLE_CHOICES = 4
const NONE = '以上都不是'
const labels = { source: '源端设备', target: '目的设备', device: '目标设备', service: '目的业务', region: '巡检区域' }
const roles = Object.keys(labels)
const activeTargets = new WeakMap()
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const displayText = value => typeof value === 'string' && value.length <= 120 && !/[\u0000-\u001f\u007f]/u.test(value) ? value.trim() : ''
const id = value => Number.isSafeInteger(value) && value > 0
  || typeof value === 'string' && /^[1-9]\d{0,19}$/u.test(value)

function assetIdentity(row) {
  const assetId = row?.assetId ?? row?.id
  const primaryIp = isIPv4(row?.primary_ip ?? '') ? row.primary_ip : undefined
  const ip = isIP(row?.ip ?? '') ? row.ip : primaryIp
  if (!id(assetId) || !ip) return
  const asset = { assetId, hostname: displayText(row.hostname), ip, ...(primaryIp && { primaryIp }) }
  for (const key of ['assetType', 'layerName', 'deptName', 'regionName', 'vlanName']) {
    const value = displayText(row[key])
    if (value) asset[key] = value
  }
  return asset
}

function lookupFailure(error) {
  const status = Number(error?.status ?? error?.statusCode ?? error?.code)
  return status === 401 || status === 403 ? { state: 'denied' } : { state: 'failed' }
}

function appendUniqueRecords(records, rows, identity) {
  for (const row of rows) {
    const record = identity(row)
    if (!record) return false
    const key = String(record.assetId ?? record.bizId)
    if (records.has(key)) return false
    records.set(key, record)
  }
  return true
}

async function pages(read, filters, identity) {
  const records = new Map()
  let expected
  for (let pageNum = 1; pageNum <= PAGE_LIMIT; pageNum++) {
    let page
    try { page = await read({ ...filters, pageNum, pageSize: PAGE_SIZE }) }
    catch (error) { return lookupFailure(error) }
    if (!Array.isArray(page?.rows) || !Number.isSafeInteger(page.total) || page.total < 0) return { state: 'failed' }
    expected ??= page.total
    if (page.total !== expected || page.rows.length !== Math.min(PAGE_SIZE, Math.max(0, expected - (pageNum - 1) * PAGE_SIZE))) {
      return { state: 'incomplete', total: expected }
    }
    if (!appendUniqueRecords(records, page.rows, identity)) return { state: 'incomplete', total: expected }
    if (records.size === expected) return { state: 'complete', records: [...records.values()] }
  }
  return { state: 'incomplete', total: expected }
}

function candidateResult(candidates) {
  if (!candidates.length) return { state: 'not_found' }
  return { state: 'needs_selection', candidates: candidates.slice(0, VISIBLE_CHOICES), total: candidates.length }
}

export async function findAssetTarget(query, read) {
  if (!query || query !== displayText(query)) return { state: 'invalid' }
  const ip = isIP(query)
  if (!ip && /^\d{1,3}(?:\.\d{1,3}){2,}$/u.test(query)) return { state: 'invalid' }
  const needle = ip ? query : query.toLowerCase()
  const exactPage = await pages(read, { [ip ? 'ip' : 'hostname']: needle }, assetIdentity)
  if (exactPage.state !== 'complete') return exactPage
  const exact = exactPage.records.filter(asset => (ip ? asset.ip : asset.hostname.toLowerCase()) === needle)
  if (exact.length === 1) return { state: 'confirmed', selected: exact[0] }
  if (exact.length > 1 || ip) return candidateResult(exact)

  const fuzzyPage = await pages(read, { keyword: query }, assetIdentity)
  if (fuzzyPage.state !== 'complete') return fuzzyPage
  return candidateResult(fuzzyPage.records.filter(asset => asset.hostname.toLowerCase().includes(needle)))
}

function accessEndpoint(value) {
  if (typeof value !== 'string') return
  const parsed = /^(tcp|udp):\/\/(\[[0-9a-f:.]+\]|[\d.]+):(\d{1,5})$/iu.exec(value.trim())
  if (!parsed) return
  const ip = parsed[2].replace(/[[\]]/gu, ''), port = Number(parsed[3])
  if (isIP(ip) && port > 0 && port <= 65535) return { ip, protocol: parsed[1].toUpperCase(), port }
}

function serviceIdentity(row) {
  if (!row || !id(row.bizId) || !displayText(row.bizName)) return
  const endpoint = row.status === 'active' ? accessEndpoint(row.externalEndpoint) : undefined
  return {
    bizId: row.bizId,
    name: displayText(row.bizName),
    code: displayText(row.bizCode),
    environment: displayText(row.runtimeEnv),
    ...(endpoint && { endpoint }),
  }
}

function matchNamedRecords(query, records, matchText, soften = value => value.toLocaleLowerCase()) {
  const exact = records.filter(record => matchText(record).includes(query))
  if (exact.length === 1) return { state: 'confirmed', selected: exact[0] }
  if (exact.length) return candidateResult(exact)
  const needle = soften(query)
  return candidateResult(records.filter(record => needle && matchText(record).some(name => soften(name).includes(needle))))
}

export async function findServiceTarget(query, read) {
  const byName = await pages(read, { filter: { bizName: query } }, serviceIdentity)
  if (byName.state !== 'complete') return byName
  const byCode = await pages(read, { filter: { bizCode: query } }, serviceIdentity)
  if (byCode.state !== 'complete') return byCode
  const records = new Map(byName.records.map(row => [String(row.bizId), row]))
  for (const row of byCode.records) {
    const previous = records.get(String(row.bizId))
    if (previous && JSON.stringify(previous) !== JSON.stringify(row)) return { state: 'incomplete' }
    records.set(String(row.bizId), row)
  }
  return matchNamedRecords(query, [...records.values()], row => [row.name, row.code])
}

function regionScope(row, category) {
  if (category === 'ip_range') {
    const cidr = /^([^/]+)\/(\d{1,3})$/u.exec(row.cidr ?? '')
    const family = isIP(cidr?.[1] ?? '')
    if (family && Number(cidr[2]) <= (family === 4 ? 32 : 128)) return { cidrs: [row.cidr] }
    return
  }
  if (category === 'dept') {
    const deptId = Number(row.deptId)
    if (Number.isSafeInteger(deptId) && deptId > 0) return { deptIds: [deptId] }
    return
  }
  return { layerIds: [String(row.id)] }
}

export async function findRegionTarget(query, read) {
  let rows
  try { rows = await read({}) }
  catch (error) { return lookupFailure(error) }
  if (!Array.isArray(rows)) return { state: 'failed' }
  const regions = new Map()
  for (const row of rows) {
    if (!row || !id(row.id) || !displayText(row.name) || regions.has(String(row.id))) return { state: 'incomplete' }
    const category = displayText(row.category)
    regions.set(String(row.id), {
      layerId: String(row.id), name: displayText(row.name), code: displayText(row.code), category, scope: regionScope(row, category),
    })
  }
  return matchNamedRecords(query, [...regions.values()], row => [row.name, row.code],
    name => name.toLocaleLowerCase().replace(/(?:区域|图层|网段|部门|区|层|部)$/u, ''))
}

export function targetQuestions(binding, targets) {
  return Object.entries(targets).flatMap(([role, result]) => {
    if (result.state !== 'needs_selection') return []
    const digest = createHash('sha256').update(JSON.stringify([binding, role, result.candidates])).digest('hex').slice(0, 24)
    const options = result.candidates.map((candidate, index) => {
      const { hostname, name, ip, assetId, code, environment, layerName, regionName, deptName, vlanName, assetType, scope } = candidate
      return {
        label: `${index + 1}. ${hostname || name || '未命名设备'}${ip ? `（${ip}）` : ''}`,
        description: [layerName, regionName, deptName, vlanName, assetType, code, environment, scope?.cidrs?.[0],
          assetId && `资产 ${assetId}`].filter(Boolean).join(' · '),
      }
    })
    return [{
      id: `secops-target-${role}-${digest}`,
      header: labels[role],
      question: result.total > result.candidates.length
        ? `查到 ${result.total} 个相似的${labels[role]}，请选择对应项，或补充准确名称。`
        : `你指的是哪个${labels[role]}？`,
      options: [...options, { label: NONE, description: '补充准确名称或 IP 后再核对。' }],
      multiSelect: false,
    }]
  })
}

export function acceptTargetChoices(targets, questions, answer) {
  const resolved = { ...targets }
  for (const question of questions) {
    const role = question.id.split('-')[2]
    const original = targets[role]
    const items = answer?.answers?.filter(item => item?.id === question.id) ?? []
    if (items.length !== 1) continue
    const [item] = items
    if (item.custom?.trim()) {
      const index = /^(?:第)?([1-4])(?:台|个|号)?$/u.exec(item.custom.trim())
      const candidates = original.candidates.filter((candidate, position) => candidate.ip === item.custom.trim()
        || position + 1 === Number(index?.[1]))
      if (candidates.length === 1) resolved[role] = { state: 'confirmed', query: original.query, selected: candidates[0] }
      continue
    }
    if (!Array.isArray(item.selected) || item.selected.length !== 1) continue
    if (item.selected[0] === NONE) { resolved[role] = { state: 'needs_input', query: original.query }; continue }
    const index = question.options.findIndex(option => option.label === item.selected[0])
    if (index >= 0 && index < original.candidates.length) {
      resolved[role] = { state: 'confirmed', query: original.query, selected: original.candidates[index] }
    }
  }
  return resolved
}

function userMessages(agent) {
  const events = agent?.session?.snapshotEvents?.()
  if (!Array.isArray(events)) return []
  const own = events.slice(events.findLastIndex(event => event.type === 'session/end-seed' && event.data?.inherited === true) + 1)
  return own.filter(event => event.type === 'user/message' && event.data?.source?.kind === 'user').map(event => event.data)
}
const currentUser = agent => userMessages(agent).at(-1)
const messageText = message => message?.content?.filter?.(part => part.type === 'text').map(part => part.text).join('\n') ?? ''

const stopAccess = /^(?:请\s*)?(?:取消|停止)(?:本次|这次|当前)?(?:排故|排查|诊断)?[。！!\s]*$|^(?:先不查了?|不用查了?|先别排查|暂不排查)[。！!\s]*$/u
const transportField = /^(?:(?:访问)?协议(?:是|为|[:：])?\s*)?(TCP|UDP)(?:\s*[/／:：]?\s*(\d{1,5}))?$/iu
const addressField = /^(?:(?:实际)?(?:访问地址|目的(?:端)?(?:地址|IP)|目标(?:地址|IP)|入口(?:地址)?|地址)(?:是|为|[：:])?\s*)(\S+)$/iu
const portField = /^(?:(?:目的|目标|服务)?端口(?:号)?(?:是|为|[:：])?\s*)?(\d{1,5})$/u
const accessMissing = { ip: '实际访问地址', protocol: '协议', port: '端口' }
const accessFieldList = new Intl.ListFormat('zh-CN')
const accessQualifier = /^\s*(?:(?:(?:并|请)\s*)?(?:交付|生成|给出)(?:本次)?(?:排故|排查)报告|(?:不|不要|别|禁止)(?:发起|发)?(?:主动)?探测|(?:只|仅)(?:看|查|查询|读取)\s*(?:(?:已有|现有)?记录|SOC\b)|SOC.{0,16}(?:无记录|证据不足)|请按这两个\s*IP\s*继续|允许(?:安全运营|从)?实例)/u
const historicalQualifier = /^\s*(?:回看|查询历史|查看日志|时间窗口|最近|过去)/u
const accessName = value => value.trim().replace(/^(?:「(.+)」|『(.+)』|“(.+)”|【(.+)】)$/u, (_all, ...groups) => groups.slice(0, 4).find(Boolean))

function primaryAccessClause(request, allowHistorical) {
  const [primary, ...qualifiers] = request.trim().split(/[，,；;]/u)
  if (qualifiers.some(clause => !(accessQualifier.test(clause) || allowHistorical && historicalQualifier.test(clause))
    || /\b(?:\d{1,3}\.){3}\d{1,3}\b|(?:取消|停止|不要|不再)\s*(?:排查|排故|诊断)|(?:改为|换成)/u.test(clause))) return
  return primary
}

function connectionField(part) {
  const address = part.match(addressField)?.[1] ?? part
  if (isIP(address)) return { ip: address }
  const transport = part.match(transportField)
  if (transport) return { protocol: transport[1].toUpperCase(), ...(transport[2] && { port: Number(transport[2]) }) }
  const port = portField.exec(part)
  if (port) return { port: Number(port[1]) }
}

function mergeConnectionFields(fields, supplied) {
  if (!supplied) return true
  if (supplied.conflict || Object.entries(supplied).some(([key, value]) => fields[key] !== undefined && fields[key] !== value)) return false
  Object.assign(fields, supplied)
  return true
}

function connectionAnswer(request) {
  const value = request.trim().replace(/[。！!]+$/gu, '').trim()
  if (!value || value.length > 200) return
  const fields = {}
  for (const part of value.replace(/([\d.]+)\s+(?=(?:TCP|UDP)(?:\b|\d))/iu, '$1，').split(/[，,；;\n]/u)) {
    const supplied = connectionField(part.trim())
    if (!supplied) return /^(?:TCP|UDP|协议|(?:目的|目标|服务)?端口|(?:实际)?(?:目的|目标|访问|入口|地址)|\d)/iu.test(value)
      ? { conflict: true } : undefined
    if (supplied.port !== undefined && !(supplied.port > 0 && supplied.port <= 65535)
      || !mergeConnectionFields(fields, supplied)) return { conflict: true }
  }
  return fields
}

function parseAccessEndpoints(text) {
  if (/^(?:请\s*)?(?:帮我\s*)?(?:不要|别|先别|取消|暂不|如何|怎么|什么是|能否|只看)/u.test(text)) return
  const normalized = text
    .replace(/\s*(?:为什么|为何)\s*(?:不能|无法)\s*((?:访问|连接)(?:到)?.+?)[。！!？?\s]*$/u, ' $1 为什么不通')
    .replace(/\b(TCP|UDP)\s*端口\s*[：:]?\s*(\d{1,5})\b/giu, '$1/$2')
    .replace(/\b(\d{1,5})\s*[/／]\s*(TCP|UDP)\b/giu, '$2/$1')
  const match = /^(?:(?:请\s*)?(?:帮我\s*)?(?:只读\s*)?(?:排查|诊断|查一下|查下|查查)\s*)?(?:从\s*)?([^，。！；？!?;\n]{1,80}?)\s*(?:访问到|连接到|访问|连接|到|→|->)\s*([^，。！；？!?;\n]{1,80}?)\s*(?:为什么|为何|为啥)?\s*(?:不通|连不上|访问失败|连接失败|时通时断)[。！!？?\s]*$/u.exec(normalized)
  if (!match) return
  const source = accessName(match[1])
  const destination = match[2].trim()
  const details = /^(.*?)\s*(?:的\s*)?(\b(?:TCP|UDP)\s*(?:[/／:：]\s*|\s+)\d{1,5})(?:\s*服务)?$/iu.exec(destination)
    ?? /^(.*?)(?:\s*的\s*|\s+)((?:TCP|UDP)\d+)(?:\s*服务)?$/iu.exec(destination)
    ?? /^(.*?)\s*(?:的\s*)?((?:目的|目标|服务)?端口(?:号)?\s*[：:]?\s*\d{1,5})$/u.exec(destination)
  const target = accessName((details?.[1] ?? match[2]).trim().replace(/的$/u, ''))
  if (!source || !target || /[\/／]|端口|协议|\b(?:TCP|UDP)\b/iu.test(target) || target.includes(':') && !isIP(target)) return
  return { source, target, ...(details && { parameters: connectionAnswer(details[2]) }) }
}

export function namedAccessEndpoints(request) {
  const endpoints = accessRequestDirection(request)
  return endpoints && !(isIP(endpoints.source) && isIP(endpoints.target)) ? endpoints : undefined
}

export function literalAccessParameters(request) {
  const primary = primaryAccessClause(request, false)
  if (!primary) return
  const qualifiers = request.trim().split(/[，,；;]/u).slice(1)
  if (qualifiers.some(clause => /(?:最近|过去|历史窗口)\s*\d/u.test(clause))) return
  const normalized = primary
    .replace(/^((?:(?:请|帮我|只读|排查|诊断|查一下|查下|查查|从)\s*)*)源(?:端)?(?:地址|IP)\s*/iu, '$1')
    .replace(/((?:访问|连接)(?:到)?\s*)(?:目的|目标)(?:端)?(?:地址|IP)\s*/iu, '$1')
  const value = parseAccessEndpoints(normalized)
  if (isIP(value?.source ?? '') && isIP(value?.target ?? '') && value.parameters?.protocol && value.parameters?.port) {
    const mentioned = qualifiers.join(' ').matchAll(/\b(TCP|UDP)\s*[/／:：]?\s*(\d{1,5})\b/giu)
    if ([...mentioned].some(([, protocol, port]) => protocol.toUpperCase() !== value.parameters.protocol || Number(port) !== value.parameters.port)) return
    return { source: { ip: value.source }, target: { ip: value.target }, protocol: value.parameters.protocol.toLowerCase(), port: value.parameters.port }
  }
}

export function accessRequestDirection(request) {
  const text = request.trim()
  if (/(?:不要|先别|暂不|取消|停止)\s*(?:排查|排故|诊断|启动|执行)/u.test(text)) return
  const clause = primaryAccessClause(text, true)
  return clause ? parseAccessEndpoints(clause) : undefined
}

function policyEndpointDirection(request) {
  const clause = /(?:^|[，,。；;\n])\s*(?:请(?:为|将)?\s*)?(?:(?:允许|放行|阻断|拒绝)\s*(?:从\s*)?|从\s*)([^，,。；;\n]{1,80}?)\s*(?:访问|到)\s*([^，,。；;\n]{1,80}?)\s*(?:的\s*)?(TCP|UDP)\s*(?:端口\s*|[/／:：]\s*)?(\d{1,5})(?![\w/-])/iu.exec(request)
  if (clause) return { source: accessName(clause[1]), target: accessName(clause[2]),
    protocol: clause[3].toUpperCase(), port: Number(clause[4]) }
}

const policyAddress = value => isIPv4(value.split('/')[0])
  && /^(?:\d{1,3}\.){3}\d{1,3}(?:\/(?:[0-9]|[12][0-9]|3[0-2]))?$/u.test(value)

export function policyTargetBindingProblem(agent, flow) {
  const user = currentUser(agent)
  const direction = policyEndpointDirection(messageText(user))
  if (!direction) return
  const record = activeTargets.get(agent)
  const targets = record?.userId === user?.id ? record?.targets : undefined
  for (const [role, addresses] of [['source', flow.sourceAddresses], ['target', flow.destinationAddresses]]) {
    const query = direction[role]
    const selected = targets?.[role]
    let expected = query
    if (!policyAddress(query)) {
      if (selected?.state !== 'confirmed' || selected.query !== query)
        return `请先通过当前 SOC 台账核对${labels[role]}。`
      expected = selected.selected.primaryIp ?? selected.selected.ip
      if (!isIPv4(expected)) return `${labels[role]}缺少已核实的 IPv4 地址。`
    }
    if (addresses?.length !== 1 || addresses[0] !== expected)
      return `${labels[role]}地址与本次已核实的策略范围不一致。`
  }
  if (direction.protocol !== String(flow.protocol).toUpperCase() || direction.port !== flow.port)
    return '协议或端口与本次指定的策略范围不一致。'
}

export function inspectionLookup(request) {
  const inquiry = /^(?:(?:请|帮我)\s*)*(?:只读\s*)?(?:查看|查询|看看|看一下|查一下|查查)\s*([^，。！？；,!?:;\n]{1,100}?)[。！？!?]*$/u.exec(request.trim())?.[1]
  if (!inquiry) return
  const region = /^(.+?(?:区域|图层|部门|网段|区|层|部))(?:内|里|中)?(?:的)?(?:所有|全部)?(?:已纳管|纳管)?(?:设备|资产)$/u.exec(inquiry)?.[1]
    ?? /^(.+?)(?:内|里|中)?的(?:所有|全部)?(?:已纳管|纳管)?(?:设备|资产)$/u.exec(inquiry)?.[1]
  if (region) return { role: 'region', query: region.trim() }
  const device = /^(?:设备\s+)?(.+?)(?:\s+(?:这台)?(?:设备|主机)|这台设备|这台主机)?(?:的)?(?:在线状态|设备状态|状态)$/u.exec(inquiry)?.[1]
  if (device?.trim()) return { role: 'device', query: device.trim() }
}

function currentAnswers(agent, message) {
  const messages = userMessages(agent)
  if (message?.id && messages.at(-1)?.id !== message.id) messages.push(message)
  return messages
}

function confirmedTarget(target, query) {
  if (target?.state === 'confirmed' && target.query === query) return target.selected
}

function collectAccessAnswers(record, replies, initial, fields) {
  const firstValid = mergeConnectionFields(fields, initial)
  const nativeValid = mergeConnectionFields(fields, record.nativeAccessAnswer)
  let conflict = !firstValid || !nativeValid
  for (const reply of replies) {
    const text = messageText(reply)
    if (stopAccess.test(text) || reply.id === record.cancelledBy) {
      record.cancelledBy = reply.id
      continue
    }
    const answer = connectionAnswer(text)
    if (!answer) return
    if (!mergeConnectionFields(fields, answer)) conflict = true
  }
  return { fields, conflict }
}

function resolvedAccess(originId, targets, source, target, fields) {
  if (!source) {
    const sourceState = targets.source?.state
    return { originId, state: 'needs_source', ...(sourceState && { sourceState }),
      ...(targets.source?.candidates && { candidates: targets.source.candidates }) }
  }
  if (targets.target?.state === 'needs_selection' || targets.service?.state === 'needs_selection') {
    return { originId, state: 'needs_target', candidates: targets.target?.candidates ?? targets.service?.candidates }
  }
  const missing = Object.entries(accessMissing).filter(([key]) => fields[key] === undefined).map(([, label]) => label)
  if (missing.length) return { originId, state: 'needs_parameters', missing, missingText: accessFieldList.format(missing) }
  return { originId, state: 'ready', args: {
    source: { ip: source.ip, ...(source.assetId !== undefined && { assetId: source.assetId }) },
    target: { ip: fields.ip, ...(target?.ip === fields.ip && { assetId: target.assetId }) },
    protocol: fields.protocol, port: fields.port,
  } }
}

export function namedAccessProgress(agent, message) {
  const record = activeTargets.get(agent)
  if (!record) return
  const messages = currentAnswers(agent, message)
  const index = messages.findIndex(item => item.id === record.userId)
  if (index < 0) return
  const named = namedAccessEndpoints(messageText(messages[index]))
  if (!named) return
  const { targets, userId: originId } = record
  const source = isIP(named.source) ? { ip: named.source } : confirmedTarget(targets.source, named.source)
  const registered = confirmedTarget(targets.service, named.target)?.endpoint
  const target = confirmedTarget(targets.target, named.target)
  const targetIp = isIP(named.target) ? named.target : target?.ip
  const fixed = { ...(targetIp && { ip: targetIp }), ...registered }
  const answers = collectAccessAnswers(record, messages.slice(index + 1), named.parameters, fixed)
  if (!answers) return
  if (record.cancelledBy || record.nativeAccessCancelled) return { originId, state: 'cancelled' }
  if (record.accessSubmitted) return { originId, state: 'submitted' }
  if (answers.conflict) return { originId, state: 'conflict' }
  return resolvedAccess(originId, targets, source, target, answers.fields)
}

export function markNamedAccessSubmitted(agent, originId) {
  const record = activeTargets.get(agent)
  if (record?.userId === originId) record.accessSubmitted = true
}

export function selectedAssetTargets(agent) {
  const record = activeTargets.get(agent)
  if (!record) return
  const access = namedAccessProgress(agent)
  if (access) return { ...record.targets, access }
  if (record.userId === currentUser(agent)?.id) return record.targets
}

export function namedInventoryTarget(request) {
  const match = /^(?:请问\s*|请\s*)?([^，。；？!?;\n]{1,80}?)\s*(?:已经|已)?纳管(?:了)?吗[。？?\s]*$/u.exec(request.trim())
  const target = match?.[1]?.trim()
  if (target && !/是否|怎么|如何|哪些|这(?:批|些|台)|那(?:批|些|台)|这个|那个|范围|附件|表格|清单/u.test(target)) return target
}

export function inventoryTargetForTurn(agent, message = currentUser(agent)) {
  const request = messageText(message).trim()
  const direct = namedInventoryTarget(request)
  if (direct) return direct
  const previous = currentAnswers(agent, message).at(-2)
  const record = activeTargets.get(agent)
  if (!record || record.userId !== previous?.id || !record.targets.device
    || record.targets.device.state === 'confirmed' || !namedInventoryTarget(messageText(previous))) return
  const identity = /^(?:(?:准确)?(?:设备名|主机名|名称|IP)(?:是|为|[:：]))\s*(.+)$/iu.exec(request)?.[1]?.trim()
  if (identity === displayText(identity)) return identity
  if (isIP(request)) return request
}

export function inventoryResolutionText(result) {
  if (result?.state === 'confirmed') {
    const { hostname, ip } = result.selected
    return `SOC 台账已登记${hostname ? `「${hostname}」` : '该设备'}，IP 为 ${ip}。`
  }
  if (result?.state === 'not_found') return 'SOC 台账没有匹配到这项输入。请给出准确设备名或 IP，我再核对。'
  if (result?.state === 'denied') return '当前权限无法读取这项 SOC 台账记录，暂时无法确认纳管状态。'
  if (result?.state === 'incomplete') return 'SOC 台账结果未读全，暂时无法确认纳管状态。可以提供准确设备名或 IP 缩小范围。'
  if (['failed', 'unavailable'].includes(result?.state)) return 'SOC 台账查询没有完成，暂时无法确认纳管状态。'
  return '还不能确认你指的是哪台设备。请给出准确设备名或 IP。'
}

function sameEndpoint(expected, actual) {
  return expected && actual?.ip === expected.ip
    && (expected.assetId === undefined || actual?.assetId !== undefined && String(actual.assetId) === String(expected.assetId))
}

const transportMismatch = '协议或端口与本次指定的访问参数不一致。'
const missingTransport = '本次排故仍需补充实际协议或端口。'

function sameTransport(expected, args) {
  return expected.protocol === String(args?.protocol).toUpperCase() && expected.port === args?.port
}

function confirmedAccessProblem(access, args) {
  switch (access.state) {
    case 'cancelled': return '本次排故已取消。'
    case 'submitted': return '原排故已提交一次，请沿原回执查询。'
    case 'conflict': return '访问参数有冲突，请重新明确要排查的连接。'
    case 'needs_source': return '请先用当前 SOC 台账核对源端设备。'
    case 'needs_target': return '请先从候选中确认目的端设备。'
    case 'ready': break
    default: return '本次排故仍需补充实际访问参数。'
  }
  const frozen = access.args
  if (!sameEndpoint(frozen.source, args?.source) || !sameEndpoint(frozen.target, args?.target) || !sameTransport(frozen, args)) {
    return '排故参数与原已确认的源端、目的或访问参数不一致。'
  }
}

function directedAccessProblem(direction, args) {
  if (!sameEndpoint({ ip: direction.source }, args?.source)) return '源端与本次已核实的访问方向不一致。请先按用户原话核对源端。'
  if (!sameEndpoint({ ip: direction.target }, args?.target)) return '目的端与本次已核实的访问方向不一致。请先按用户原话核对目的端。'
  const transport = direction.parameters ?? {}
  if (transport.conflict || transport.protocol && transport.protocol !== String(args?.protocol).toUpperCase()
    || transport.port !== undefined && transport.port !== args?.port) return transportMismatch
  if (!transport.protocol || transport.port === undefined) return missingTransport
}

function selectedAssetProblem(named, args, targets) {
  for (const role of ['source', 'target']) {
    const resolved = targets?.[role]
    if (!resolved) continue
    const actual = args?.[role]
    const literalMiss = resolved.state === 'not_found' && named && isIP(named[role])
      && resolved.query === named[role] && actual?.ip === named[role] && actual.assetId === undefined
    if (!literalMiss && (resolved.state !== 'confirmed' || !sameEndpoint(resolved.selected, actual))) {
      return `请先确认本次${labels[role]}，再沿所选设备继续排查。`
    }
  }
}

function directoryAccessProblem(named, args, targets) {
  if (named?.parameters && (isIP(named.target) || targets?.target?.query === named.target)) {
    if (!named.parameters.protocol || named.parameters.port === undefined) return missingTransport
    if (named.parameters.conflict || !sameTransport(named.parameters, args)) return transportMismatch
    return
  }
  const service = targets?.service
  if (named && !isIP(named.target) && service?.query !== named.target) {
    return '请先查询当前业务目录，核实这个业务的实际访问入口。'
  }
  if (!service && !named) return
  const endpoint = service?.selected?.endpoint
  if (service?.state !== 'confirmed' || !sameEndpoint(endpoint, args?.target) || !sameTransport(endpoint, args)) {
    return '请先核实实际业务访问地址、协议和端口，再沿同一连接排查。'
  }
}

function namedAccessProblem(named, args, targets) {
  if (!isIP(named.source) && targets?.source?.query !== named.source) {
    return '请先用当前 SOC 台账核对源端设备，只有范围明确后才能排查。'
  }
  if (isIP(named.source) && named.source !== args?.source?.ip) return '源端地址与用户所报地址不一致。'
  if (isIP(named.target) && named.target !== args?.target?.ip) return '目的地址与用户所报地址不一致。'
}

export function targetBindingProblem(request, args, targets, offline) {
  if (offline) {
    const device = targets?.device
    if (device && (device.state !== 'confirmed' || !sameEndpoint(device.selected, args?.asset))) {
      return '请先确认本次排查的设备，再按该设备的已核实身份排查。'
    }
    return
  }
  if (targets?.access) return confirmedAccessProblem(targets.access, args)
  const literal = literalAccessParameters(request)
  if (literal) {
    if (!sameEndpoint(literal.source, args?.source)) return '源端地址与用户所报地址不一致。'
    if (!sameEndpoint(literal.target, args?.target)) return '目的地址与用户所报地址不一致。'
    if (literal.protocol !== String(args?.protocol).toLowerCase() || literal.port !== args?.port) return transportMismatch
    return
  }
  const named = accessRequestDirection(request)
  if (named && isIP(named.source) && isIP(named.target)) return directedAccessProblem(named, args)
  return (named && namedAccessProblem(named, args, targets))
    ?? selectedAssetProblem(named, args, targets) ?? directoryAccessProblem(named, args, targets)
}

function socValue(result) {
  const fail = code => Object.assign(new Error('SOC 资产台账查询失败'), { code })
  if (result?.isError) throw fail(result.error?.status ?? result.error?.code)
  let value = result?.value ?? result
  if (value?.structuredContent) value = value.structuredContent
  if (!value?.rows && !value?.contents && Array.isArray(value?.content)) {
    value = JSON.parse(value.content.filter(item => item.type === 'text').map(item => item.text).join(''))
  }
  if (Array.isArray(value?.contents) && value.contents.length === 1) value = JSON.parse(value.contents[0].text)
  if (value?.ok === false || value?.code !== undefined && !['0', '200'].includes(String(value.code))) throw fail(value?.code ?? value?.status)
  return value?.data ?? value?.result ?? value
}

async function socBindings(ctx, { agent, signal, toolStep }) {
  const manager = ctx.get('mcpSessionManager')
  const current = manager?.currentGroup?.(GROUP, 2)
  const findTool = name => {
    const tool = ctx.tools.get(name, agent)
    return tool && (!toolStep || toolStep.declares(tool)) ? tool : undefined
  }
  if (!current?.targetDigest || !manager?.listGroupTools) {
    return Object.fromEntries([LIST, SERVICE_LIST, LAYER_LIST].flatMap(operation => {
      const name = manager?.resolveTool?.(GROUP, operation)
      const tool = name && findTool(name)
      if (!tool?.parameters?.properties) return []
      const assertCurrent = () => {
        if (manager.resolveTool(GROUP, operation) !== name || findTool(name) !== tool) {
          throw Error('当前 SOC 台账工具来源已变化')
        }
      }
      return [[operation, { name, properties: tool.parameters.properties, assertCurrent }]]
    }))
  }
  const catalog = await manager.listGroupTools(GROUP, 2, signal)
  const target = catalog?._meta?.['io.deepseek.dsh/mcp-group-target']
  const assertCurrent = () => {
    if (current.targetDigest !== manager.currentGroup(GROUP, 2)?.targetDigest) throw Error('当前 SOC 查询来源已变化')
  }
  assertCurrent()
  if (target?.version !== 2 || target.digest !== current.targetDigest || catalog.nextCursor) return
  return Object.fromEntries([LIST, SERVICE_LIST, LAYER_LIST].flatMap(operation => {
    const tools = (catalog.tools ?? []).filter(tool => {
      const owner = tool?._meta?.['io.deepseek.dsh/mcp-group-tool']
      if (owner?.serverId !== 'ai-soc-master' || owner.sourceName !== operation) return false
      return owner.kind === 'tool' || operation === LAYER_LIST && owner.kind === 'resource'
        && tool.annotations?.readOnlyHint === true && /(?:^|\/)soc\/layer\/list$/u.test(owner.sourceUri ?? '')
    })
    if (tools.length !== 1) return []
    const [tool] = tools
    const name = manager.resolveTool?.(GROUP, operation) ?? `mcp__${GROUP}__${tool.name}`
    return findTool(name) ? [[operation, { name, properties: tool.inputSchema?.properties ?? {}, assertCurrent }]] : []
  }))
}

async function askForAccessParameters(ctx, agent, signal, active, userId, access) {
  const id = `secops-access-parameters-${userId}`
  try {
    const provider = ctx.get('userQuestions')
    if (!provider?.ask) return
    const response = await provider.ask({ agent, signal, questions: [{
      id, header: '补充访问参数', question: `请补充本次排故的${access.missingText}。`,
      options: [], multiSelect: false,
    }] })
    const answers = response?.answers?.filter(item => item?.id === id) ?? []
    if (answers.length !== 1 || typeof answers[0].custom !== 'string') return
    const answer = answers[0].custom.trim()
    if (!answer) return
    if (stopAccess.test(answer)) active.nativeAccessCancelled = true
    else active.nativeAccessAnswer = connectionAnswer(answer) ?? { conflict: true }
  } catch { signal?.throwIfAborted() }
}

function alternateAccessRole(lookup, targets) {
  if (lookup.some(([role]) => role === 'service') && !targets.target
    && ['not_found', 'unavailable'].includes(targets.service?.state)) return 'target'
  if (lookup.some(([role]) => role === 'target') && !targets.service
    && targets.target?.state === 'not_found') return 'service'
}

async function readTargetCandidates(ctx, readTool, exec, { request, inspection, targets, lookup }) {
  const { signal } = exec
  let directory, lookupError
  try { directory = await socBindings(ctx, exec) }
  catch (error) { lookupError = lookupFailure(error) }
  signal?.throwIfAborted()
  const read = (binding, suffix) => async filters => {
    signal?.throwIfAborted()
    binding.assertCurrent()
    if (Object.keys(filters).some(field => !Object.hasOwn(binding.properties, field))) {
      throw Error('当前台账查询不支持所需名称或分页字段')
    }
    const value = await readTool(binding.name, filters, `${exec.callId}:${suffix}`, exec)
    binding.assertCurrent()
    return socValue(value)
  }
  const resolve = async (role, query, phase = role) => {
    const binding = directory?.[role === 'service' ? SERVICE_LIST : role === 'region' ? LAYER_LIST : LIST]
    if (!binding) return { ...(lookupError ?? { state: 'unavailable' }), query }
    let sequence = 0
    const find = role === 'service' ? findServiceTarget : role === 'region' ? findRegionTarget : findAssetTarget
    return { ...await find(query, filters => read(binding, `${phase}:${++sequence}`)(filters)), query }
  }
  await Promise.all(lookup.map(async ([role, query]) => {
    targets[role] = await resolve(role, query)
  }))
  if (inspection?.role === 'device' && targets.device?.state === 'not_found' && /(?:设备|主机)$/u.test(inspection.query)) {
    const shorter = inspection.query.replace(/(?:设备|主机)$/u, '').trim()
    if (shorter) {
      const similar = await resolve('device', shorter, 'device-shorter')
      if (similar.state === 'confirmed') {
        targets.device = { ...candidateResult([similar.selected]), query: inspection.query }
      } else if (similar.state !== 'not_found') targets.device = { ...similar, query: inspection.query }
    }
  }
  const named = namedAccessEndpoints(request)
  const fallbackRole = named && alternateAccessRole(lookup, targets)
  if (fallbackRole) targets[fallbackRole] = await resolve(fallbackRole, named.target)
  signal?.throwIfAborted()
  const pending = Object.fromEntries(lookup.map(([role]) => [role, targets[role]]))
  if (fallbackRole) pending[fallbackRole] = targets[fallbackRole]
  return { directory, read, pending }
}

async function chooseTargetCandidates(ctx, { agent, signal }, targets, questions) {
  if (!questions.length) return targets
  try {
    const provider = ctx.get('userQuestions')
    if (provider?.ask) return acceptTargetChoices(targets, questions, await provider.ask({ questions, agent, signal }))
  } catch { signal?.throwIfAborted() }
  return targets
}

function targetRequestProblem(request, args, entries, inspection, direction) {
  if (!entries.length || entries.some(([role, query]) => !roles.includes(role) || !displayText(query) || !request.includes(query))) {
    return '请使用用户本次实际给出的设备名称或 IP。'
  }
  if (inspection && (entries.length !== 1 || args[inspection.role] !== inspection.query)) {
    return '请按本次填写的设备名或区域名查询。'
  }
  if (direction && entries.some(([role, query]) => {
    const expected = direction[role === 'service' ? 'target' : role]
    return expected !== undefined && query !== expected
  })) {
    return `请按用户说的方向查询：源端「${direction.source}」，目的端「${direction.target}」。`
  }
}

async function resolvedTargetDetails(ctx, { agent, signal }, active, inspection, { directory, read }) {
  const selected = active.targets[inspection?.role]
  const binding = directory?.[LIST]
  if (selected?.state === 'confirmed' && binding) {
    const deviceStatus = await readScopedDeviceStatus(inspection.role, selected.selected, binding.properties,
      (filters, page) => read(binding, `status:${page}`)(filters), signal)
    return { deviceStatus }
  }
  const access = namedAccessProgress(agent)
  if (access?.state !== 'needs_parameters' || active.offeredAccessQuestion) return access ? { access } : {}
  active.offeredAccessQuestion = true
  await askForAccessParameters(ctx, agent, signal, active, active.userId, access)
  const progress = namedAccessProgress(agent)
  return progress ? { access: progress } : {}
}

async function resolveInputTargets(ctx, readTool, bindPolicyTargets, args, exec) {
  const { agent, signal } = exec
  const current = currentUser(agent)
  if (!current?.id || (agent?.session?.header?.delegationDepth ?? 0) !== 0 || !object(args)) return { state: 'disallowed' }
  const request = messageText(current)
  const inspection = inspectionLookup(request)
  const policy = bindPolicyTargets ? policyEndpointDirection(request) : undefined
  const entries = Object.entries(args)
  const message = targetRequestProblem(request, args, entries, inspection, accessRequestDirection(request) ?? policy)
  if (message) return { state: 'invalid', message }
  const previous = activeTargets.get(agent)
  const record = previous?.userId === current.id ? previous : undefined
  const targets = { ...record?.targets }
  const lookup = entries.filter(([role, query]) => targets[role]?.query !== query && !(policy && policyAddress(query)))
  if (!lookup.length) return { state: 'resolved', targets }
  const candidates = await readTargetCandidates(ctx, readTool, exec, { request, inspection, targets, lookup })
  if (currentUser(agent)?.id !== current.id) return { state: 'superseded' }
  const questions = targetQuestions(`${agent.session.id}:${current.id}`, candidates.pending)
  const resolved = await chooseTargetCandidates(ctx, exec, targets, questions)
  signal?.throwIfAborted()
  if (currentUser(agent)?.id !== current.id) return { state: 'superseded' }
  const bindings = Object.values(candidates.directory ?? {})
  for (const binding of bindings) binding.assertCurrent()
  const active = { ...record, userId: current.id, targets: resolved }
  activeTargets.set(agent, active)
  const details = await resolvedTargetDetails(ctx, exec, active, inspection, candidates)
  signal?.throwIfAborted()
  if (currentUser(agent)?.id !== current.id) return { state: 'superseded' }
  for (const binding of bindings) binding.assertCurrent()
  return { state: 'resolved', targets: resolved, ...details }
}

export function registerInputTargetResolution(ctx, readTool, { bindPolicyTargets = false } = {}) {
  const targetInput = { type: 'string', minLength: 1, maxLength: 120 }
  ctx.tools.register({
    name: TARGET_RESOLUTION,
    description: '只读核对当前 SOC 的真实设备、巡检区域或业务服务。传用户原文中的 source 源端、target 目的设备、device 单个设备、region 现有区域名称、service 实际业务或服务名称。歧义项合并为一次候选选择。工具只查询，不能发起巡检、诊断、扫描或登记。',
    parameters: { type: 'object', properties: Object.fromEntries(roles.map(role => [role, targetInput])), additionalProperties: false, minProperties: 1 },
    isConcurrencySafe: () => false,
    output: {
      schema: { type: 'object', additionalProperties: true },
      render: (_args, value) => {
        const { deviceStatus, ...result } = value
        return [{ type: 'text', text: JSON.stringify({ ...result, ...(deviceStatus && { listed: deviceStatus.listed }) }) }]
      },
      presentationMeta: (_args, value) => value.deviceStatus ? {
        v: 1, status: 'static', html: renderDeviceStatus(value.deviceStatus), title: '设备状态查询结果',
        description: '查看所选设备或区域在 SOC 中的状态。', waitForInteraction: false, deviceStatus: value.deviceStatus,
      } : {},
    },
    execute: (args, exec) => resolveInputTargets(ctx, readTool, bindPolicyTargets, args, exec),
  })
}
