import { isIPv4 } from 'node:net'
import { addressFields, isSingleIpPair, policyAddresses } from './policy-addresses.mjs'
import { candidateTool } from './policy-dispatch-turn.mjs'

export const name = 'policy-candidate-runtime'
export const inject = ['tools', 'mcpSessionManager']

const TARGET = 'io.deepseek.dsh/mcp-group-target'
const OWNER = 'io.deepseek.dsh/mcp-group-tool'
const GRAPH = { group: 'soc-readonly', server: 'ai-soc-graph', operation: 'get_graph_path_query' }
const CATALOG = { group: 'policy-response', server: 'ai-soc-ingest', operation: 'get_ingest_dispatch_dispatchable_devices',
  uri: /^(?:https?:\/\/[^/?#]+)?\/admin\/ingest\/dispatch\/dispatchable-devices\{\?configKind,operation\}$/u }
const DETAIL = { group: 'soc-readonly', server: 'ai-soc-master', operation: 'get_soc_asset_by_asset_id',
  uri: /^(?:https?:\/\/[^/?#]+)?\/soc\/asset\/\{assetId\}$/u }
const CAPABILITY = { configKind: 'ACL', operation: 'ADD' }
const SCHEMA_VERSION = 'policy-firewall-candidates/v1'
const STATUS = ['recommended_unique', 'recommended_multiple', 'fallback_manual', 'no_candidates', 'fallback_unavailable']
const MAX_DETAILS = 80
const DETAIL_CONCURRENCY = 4
const protocolPattern = '^[A-Za-z0-9][A-Za-z0-9-]{0,31}$'
const ipv4 = { type: 'string' }
const legacyAddresses = ['srcIp', 'dstIp']
// DSH 原生工具使用 JSON Schema 子集；一对地址字段的互斥、非空及地址格式由执行入口校验。
const parameters = { type: 'object', additionalProperties: false, properties: {
  ...addressFields,
  srcIp: { ...ipv4, description: '旧形态兼容：须与 dstIp 配对，且不传地址数组。' },
  dstIp: { ...ipv4, description: '旧形态兼容：须与 srcIp 配对，且不传地址数组。' },
  protocol: { type: 'string', description: '已知的协议名，未知时省略。' },
  port: { type: 'integer', description: '已知的目的端口（1–65535），未知时省略。' },
} }
const catalogOnlyField = { type: 'boolean', const: true, description: '仅查看设备目录时单独传 true。' }
const catalogParameters = { ...parameters, properties: { ...parameters.properties, catalogOnly: catalogOnlyField } }
const output = {
  schema: { type: 'object', additionalProperties: false, required: ['schema_version', 'status', 'candidates', 'diagnostics'], properties: {
    schema_version: { type: 'string', const: SCHEMA_VERSION }, status: { type: 'string', enum: STATUS },
    candidates: { type: 'array', items: { type: 'object', additionalProperties: false,
      required: ['assetId', 'deviceId', 'assetType', 'online', 'supportedOperation'], properties: {
        assetId: { type: 'string' }, deviceId: { type: 'string' }, name: { type: 'string' }, ip: ipv4,
        assetType: { type: 'string', const: 'firewall', description: '已由 SOC 资产详情核对。' },
        online: { type: 'string', const: 'online', description: '已由 SOC 资产详情核对。' },
        supportedOperation: { type: 'object', additionalProperties: false, required: ['configKind', 'operation'], properties: {
          configKind: { type: 'string', const: CAPABILITY.configKind }, operation: { type: 'string', const: CAPABILITY.operation },
        }, description: '已由 SOC 能力目录和唯一设备映射核对。' },
      } } },
    diagnostics: { type: 'object', additionalProperties: true },
  } },
  render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }],
}

const object = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const assetKey = value => typeof value === 'number' && Number.isSafeInteger(value) && value > 0 ? String(value)
  : typeof value === 'string' && /^[1-9]\d{0,18}$/u.test(value) ? value : undefined
const deviceKey = value => typeof value === 'string' && value.length <= 128 && value.trim()
  && !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value) ? value : undefined
const text = item => typeof item?.text === 'string' && item.text.length > 0
const isIp = value => typeof value === 'string' && isIPv4(value)
const fault = code => Object.assign(new Error(code), { code })

export function policyCandidateInput(input, allowCatalogOnly = false) {
  const contract = allowCatalogOnly ? catalogParameters : parameters
  if (!object(input) || Object.keys(input).some(key => !Object.hasOwn(contract.properties, key))) {
    throw new Error('只接受已声明的流量地址、协议和目的端口。')
  }
  if (Object.hasOwn(input, 'catalogOnly')) {
    if (input.catalogOnly !== true || Object.keys(input).length !== 1) throw new Error('仅查目录时须单独传 catalogOnly: true。')
    return { catalogOnly: true }
  }
  const addresses = policyAddresses(input, legacyAddresses)
  const { protocol, port } = input
  if (protocol !== undefined && (typeof protocol !== 'string' || !new RegExp(protocolPattern, 'u').test(protocol))) throw new Error('协议名格式无效。')
  if (port !== undefined && (!Number.isInteger(port) || port < 1 || port > 65535)) throw new Error('目的端口必须是 1 到 65535 的整数。')
  return { ...addresses, ...(protocol === undefined ? {} : { protocol }), ...(port === undefined ? {} : { port }) }
}

// 一次工具调用固定各组的真实 V2 目录和目标摘要；不读取连接地址或凭据。
function readThrough(manager, exec) {
  const groups = new Map()
  async function groupDirectory(group) {
    if (!groups.has(group)) groups.set(group, (async () => {
      let list
      try { list = await manager.listGroupTools(group, 2, exec.signal) }
      catch { exec.signal.throwIfAborted(); throw fault('group_directory_failed') }
      const target = list?._meta?.[TARGET]
      if (!Array.isArray(list?.tools) || list.nextCursor || target?.version !== 2 || !/^[0-9a-f]{64}$/u.test(target.digest ?? '')) {
        throw fault('group_directory_contract_unverified')
      }
      return { tools: list.tools, digest: target.digest }
    })())
    return groups.get(group)
  }
  return async (source, buildArgs) => {
    exec.signal.throwIfAborted()
    const directory = await groupDirectory(source.group)
    const matches = directory.tools.filter(tool => {
      const owner = tool?._meta?.[OWNER]
      return owner?.serverId === source.server && owner.sourceName === source.operation
        && owner.kind === (source.uri ? 'template' : 'tool')
        && (!source.uri || typeof owner.sourceUri === 'string' && source.uri.test(owner.sourceUri))
    })
    const tool = matches[0]
    if (matches.length !== 1 || typeof tool.name !== 'string' || !/^[A-Za-z0-9_.-]+$/u.test(tool.name)
      || directory.tools.filter(entry => entry?.name === tool.name).length !== 1 || tool.annotations?.readOnlyHint === false) {
      throw fault('source_binding_unverified')
    }
    const schema = tool.inputSchema
    if (schema?.type !== 'object' || !object(schema.properties)) throw fault('source_input_schema_unverified')
    const args = buildArgs(schema.properties)
    const required = schema.required ?? []
    if (!Array.isArray(required) || required.some(key => !Object.hasOwn(args, key)) || Object.keys(args).some(key => !Object.hasOwn(schema.properties, key))) {
      throw fault('source_input_schema_unverified')
    }
    exec.signal.throwIfAborted()
    let reply
    try { reply = await manager.callGroupTool(source.group, 2, tool.name, args, { [TARGET]: { version: 2, digest: directory.digest } }, exec) }
    catch { exec.signal.throwIfAborted(); throw fault('source_read_failed') }
    exec.signal.throwIfAborted()
    return decode(reply)
  }
}

function decode(reply) {
  if (!object(reply) || reply.isError) throw fault('source_read_failed')
  let value = reply.structuredContent
  try {
    if (value === undefined) {
      if (reply.content?.length !== 1 || reply.content[0].type !== 'text' || !text(reply.content[0])) throw Error()
      value = JSON.parse(reply.content[0].text)
    }
    if (object(value) && Object.hasOwn(value, 'contents')) {
      if (!Array.isArray(value.contents) || value.contents.length !== 1 || !text(value.contents[0])) throw Error()
      value = JSON.parse(value.contents[0].text)
    }
  } catch { throw fault('source_response_unverified') }
  if (!object(value) || !Object.hasOwn(value, 'data') || !['0', '200'].includes(String(value.code))) throw fault('source_response_unverified')
  return value
}

function expectTypes(properties, expected) {
  if (Object.entries(expected).some(([key, type]) => properties[key]?.type !== type)) throw fault('source_input_schema_unverified')
}

function pathCandidates(paths) {
  if (!Array.isArray(paths)) throw fault('path_response_unverified')
  if (!paths.length) return { ids: [], status: 'no_path' }
  const missingIds = paths.some(path => !Array.isArray(path?.firewallVids))
  const ids = paths.flatMap(path => Array.isArray(path?.firewallVids) ? path.firewallVids : []).map(vid =>
    typeof vid === 'string' && vid.startsWith('asset:') ? assetKey(vid.slice('asset:'.length)) : undefined)
  const incomplete = paths.some(path => path?.complete === false)
  const verified = [...new Set(ids.filter(Boolean))]
  if (missingIds || ids.includes(undefined)) {
    return { ids: verified, incomplete, status: 'path_unverified', reason: 'path_firewall_id_unverified' }
  }
  return { ids: verified, incomplete, status: verified.length ? 'path_candidates' : 'no_firewall_ids' }
}

async function lookupPath(read, input) {
  try {
    const { data } = await read(GRAPH, props => {
      expectTypes(props, { srcIp: 'string', dstIp: 'string', includeNetworkPath: 'boolean',
        ...(input.port === undefined ? {} : { port: 'integer' }), ...(input.protocol === undefined ? {} : { protocol: 'string' }) })
      return { ...input, includeNetworkPath: true, ...(props.includeTrafficEvidence?.type === 'boolean' ? { includeTrafficEvidence: false } : {}) }
    })
    if (!object(data) || !Object.hasOwn(data, 'networkPath')) throw fault('path_response_unverified')
    if (data.networkPath === null) return { ids: [], status: 'no_path' }
    return pathCandidates(data.networkPath.candidates)
  } catch (error) { return { ids: [], status: 'path_failed', reason: error.code } }
}

function mayHaveMore(value, count) {
  return [value, value.pagination].some(page => object(page) && (
    Boolean(page.nextCursor || page.nextPage) || page.hasMore === true || page.hasNext === true || page.complete === false
    || (page.total != null && (!Number.isSafeInteger(page.total) || page.total !== count))))
}

function catalogIndex(rows) {
  const byAsset = new Map(), byDevice = new Map()
  for (const row of rows) {
    const asset = assetKey(row?.assetId), device = deviceKey(row?.deviceId)
    if (!asset || !device) throw fault('catalog_identity_unverified')
    if (!byAsset.has(asset)) byAsset.set(asset, new Set())
    if (!byDevice.has(device)) byDevice.set(device, new Set())
    byAsset.get(asset).add(device)
    byDevice.get(device).add(asset)
  }
  const devices = new Map(), ambiguous = new Set()
  for (const [asset, ids] of byAsset) {
    const [device] = ids
    if (ids.size === 1 && byDevice.get(device).size === 1) devices.set(asset, device)
    else ambiguous.add(asset)
  }
  return { status: 'read', devices, ambiguous }
}

async function lookupCatalog(read) {
  try {
    const reply = await read(CATALOG, props => {
      expectTypes(props, { configKind: 'string', operation: 'string' })
      return { ...CAPABILITY }
    })
    if (!Array.isArray(reply.data)) throw fault(object(reply.data) && mayHaveMore(reply.data, 0) ? 'catalog_incomplete' : 'catalog_response_unverified')
    if (mayHaveMore(reply, reply.data.length)) throw fault('catalog_incomplete')
    return catalogIndex(reply.data)
  } catch (error) { return { status: 'unavailable', reason: error.code } }
}

const knownOtherAssetTypes = new Set(['host', 'server', 'switch', 'router', 'database', 'middlebox'])
async function checkAsset(read, asset, device) {
  try {
    const { data } = await read(DETAIL, props => {
      expectTypes(props, { assetId: 'integer' })
      const assetId = Number(asset)
      if (assetKey(assetId) !== asset) throw fault('asset_id_not_representable')
      return { assetId }
    })
    if (assetKey(data?.assetId) !== asset) throw fault('asset_identity_unverified')
    if (knownOtherAssetTypes.has(data.assetType)) return { assetId: asset, reason: 'not_firewall' }
    if (data.assetType !== 'firewall') throw fault('asset_type_unverified')
    if (object(data.stateEvidence) && Object.hasOwn(data.stateEvidence, 'online') && data.stateEvidence.online !== data.online) {
      throw fault('asset_online_conflict')
    }
    if (data.online === 'offline') return { assetId: asset, reason: 'offline' }
    if (data.online !== 'online') throw fault('asset_online_unverified')
    return { candidate: { assetId: asset, deviceId: device, assetType: data.assetType, online: data.online,
      supportedOperation: { ...CAPABILITY },
      ...(typeof data.hostname === 'string' && data.hostname.trim() ? { name: data.hostname.trim().slice(0, 160) } : {}),
      ...(isIp(data.ip) ? { ip: data.ip } : {}) } }
  } catch (error) { return { assetId: asset, reason: error.code, unverified: true } }
}

// 给单条预览复用同一身份与在线校验，不在显式选设备的路径另做寻路。
export async function verifyPolicyFirewall(manager, deviceId, exec) {
  if (!deviceKey(deviceId)) return false
  const read = readThrough(manager, exec)
  const catalog = await lookupCatalog(read)
  exec.signal.throwIfAborted()
  if (catalog.status !== 'read') return false
  for (const [asset, mapped] of catalog.devices) {
    if (mapped !== deviceId) continue
    const detail = await checkAsset(read, asset, mapped)
    exec.signal.throwIfAborted()
    return detail.candidate
  }
  return false
}

function candidateDetails(read, catalog, signal) {
  const details = new Map()
  return async ids => {
    let cursor = 0
    const todo = ids.filter(id => catalog.devices.has(id) && !details.has(id)).slice(0, Math.max(0, MAX_DETAILS - details.size))
    await Promise.all(Array.from({ length: Math.min(todo.length, DETAIL_CONCURRENCY) }, async () => {
      while (cursor < todo.length) {
        signal.throwIfAborted()
        const id = todo[cursor++]
        details.set(id, await checkAsset(read, id, catalog.devices.get(id)))
      }
    }))
    signal.throwIfAborted()
    const candidates = [], excluded = [], unverified = []
    for (const id of ids) {
      const detail = details.get(id)
      if (detail?.candidate) candidates.push(detail.candidate)
      else if (detail) (detail.unverified ? unverified : excluded).push({ assetId: id, reason: detail.reason })
      else if (catalog.ambiguous.has(id)) unverified.push({ assetId: id, reason: 'asset_device_mapping_ambiguous' })
      else if (!catalog.devices.has(id)) excluded.push({ assetId: id, reason: 'not_in_acl_add_catalog' })
      else unverified.push({ assetId: id, reason: 'asset_detail_limit' })
    }
    return { candidates, excluded, unverified }
  }
}

function candidatePath(read, input) {
  const { catalogOnly, sourceAddresses, destinationAddresses, ...service } = input
  if (catalogOnly) return { ids: [], status: 'not_queried', reason: 'catalog_only' }
  if (!isSingleIpPair(input)) return { ids: [], status: 'not_queried', reason: 'address_range_outside_single_ip_contract' }
  return lookupPath(read, { srcIp: sourceAddresses[0], dstIp: destinationAddresses[0], ...service })
}

function candidateDiagnostics(path, catalog) {
  return { path: { status: path.status, firewallCount: path.ids.length,
    ...(path.incomplete === undefined ? {} : { incomplete: path.incomplete }), ...(path.reason ? { reason: path.reason } : {}) },
    catalog: { status: catalog.status, ...(catalog.reason ? { reason: catalog.reason } : {}) } }
}

async function recommendFromPath(path, check, diagnostics) {
  if (path.status !== 'path_candidates') return
  const { candidates, excluded, unverified } = await check(path.ids)
  const status = unverified.length ? 'path_unverified' : candidates.length ? 'verified' : 'no_eligible_path_candidates'
  Object.assign(diagnostics, { status, excluded, unverified })
  if (!unverified.length && candidates.length) {
    return { status: candidates.length === 1 ? 'recommended_unique' : 'recommended_multiple', candidates }
  }
}

async function candidateSearch(manager, input, exec) {
  const read = readThrough(manager, exec)
  const path = await candidatePath(read, input)
  exec.signal.throwIfAborted()
  const catalog = await lookupCatalog(read)
  exec.signal.throwIfAborted()
  const diagnostics = candidateDiagnostics(path, catalog)
  const result = (status, candidates = []) => {
    if (input.catalogOnly) diagnostics.catalog = { excluded: [], unverified: [], ...diagnostics.catalog, checkedAt: new Date().toISOString() }
    return { schema_version: SCHEMA_VERSION, status, candidates, diagnostics }
  }
  if (catalog.status !== 'read') return result('fallback_unavailable')
  const check = candidateDetails(read, catalog, exec.signal)

  const recommendation = await recommendFromPath(path, check, diagnostics.path)
  if (recommendation) return result(recommendation.status, recommendation.candidates)
  const { candidates, excluded, unverified } = await check([...catalog.devices.keys(), ...catalog.ambiguous])
  Object.assign(diagnostics.catalog, { status: unverified.length ? 'verification_incomplete' : 'verified', excluded, unverified })
  if (candidates.length) return result('fallback_manual', candidates)
  return result(unverified.length ? 'fallback_unavailable' : 'no_candidates')
}

export function apply(ctx, config = {}) {
  const allowCatalogOnly = config?.catalogOnly === true
  const description = '未指定执行防火墙时，按已解析的流量地址只读查候选。两端各为一个单 IPv4 才查路径；含网段或多个地址时只列在线 ACL 新增设备。目录候选须人工选定。不预览、不建单、不执行。'
  ctx.tools.register({
    name: candidateTool,
    description: allowCatalogOnly ? '只读查看清单时仅传 catalogOnly: true。' + description : description,
    parameters: allowCatalogOnly ? catalogParameters : parameters, output, timeoutMs: 120_000, isConcurrencySafe: () => true,
    execute(args, exec) {
      const input = policyCandidateInput(args, allowCatalogOnly)
      if (!exec?.agent?.session?.id || !exec.callId || !exec.signal) throw new Error('缺少原生工具调用身份。')
      return candidateSearch(ctx.mcpSessionManager, input, exec)
    },
  })
}
