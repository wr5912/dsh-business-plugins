import {createHash} from 'node:crypto'
import {BlockList, isIP} from 'node:net'
import {displayBusinessTime} from './business-html.mjs'

const escape=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))
const json=v=>JSON.stringify(v,null,2)
const sha=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex')
const state=row=>['online','offline','unknown'].includes(row.online)?row.online:'missing'
const label={online:'在线',offline:'离线',unknown:'SOC未采集到状态数据',missing:'未返回状态',failed:'读取失败'}
const observed=row=>row.stateEvaluatedAt??row.stateEvidence?.evaluatedAt??null
const displayTime=value=>displayBusinessTime(value??'未记录')
function facts(row){
 const keys=['assetId','hostAssetId','hostname','ip','online','onlineBasis','stateEvaluatedAt','lastSeenAt','lastProbeAt','probeState','source','stateEvidence']
 return Object.fromEntries(keys.filter(k=>Object.hasOwn(row,k)).map(k=>[k,row[k]]))
}
function assetPage(result){
 if(result.isError)throw Error('SOC设备状态页读取失败')
 let value=result.value??result
 if(value.structuredContent)value=value.structuredContent
 if(Array.isArray(value.content))value=JSON.parse(value.content.filter(p=>p.type==='text').map(p=>p.text).join(''))
 if(value.ok===false||value.isError||value.code!==undefined&&String(value.code)!=='200')throw Error('SOC设备状态查询返回失败')
 if(value.ok===true&&value.result)value=value.result
 if(value.data&&!value.rows)value=value.data
 if(!Array.isArray(value.rows)||!Number.isSafeInteger(value.total)||value.total<0)throw Error('SOC设备目录未返回有效分页')
 return value
}
async function binding(ctx,agent){
 const manager=ctx.get('mcpSessionManager')
 if(typeof manager?.currentGroup!=='function'||typeof manager?.listGroupTools!=='function')throw Error('设备状态查询不可用：DSH MCP分组服务未就绪')
 const group='soc-readonly',current=manager.currentGroup(group,2)
 const catalog=await manager.listGroupTools(group,2)
 const target=catalog?._meta?.['io.deepseek.dsh/mcp-group-target']
 if(!current?.targetDigest||target?.version!==2||target.digest!==current.targetDigest)throw Error('设备状态查询目录来源不一致')
 const tool=catalog.tools?.find(t=>{const o=t?._meta?.['io.deepseek.dsh/mcp-group-tool'];return o?.kind==='tool'&&o.serverId==='ai-soc-master'&&o.sourceName==='list_soc_asset'})
 const name=tool&&`mcp__${group}__${tool.name}`
 if(!name||!ctx.tools.get(name,agent))throw Error('当前没有受信SOC设备状态只读入口')
 const assertCurrent=()=>{if(manager.currentGroup(group,2)?.targetDigest!==current.targetDigest)throw Error('设备状态查询来源已变化')}
 assertCurrent();return{name,assertCurrent}
}

function deviceStatusScope(role, selected, properties) {
 if (role === 'device') {
  return {
   filters: properties.ip ? { ip: selected.ip } : {},
   matches: row => String(row.assetId) === String(selected.assetId) && row.ip === selected.ip,
  }
 }
 if (selected.scope?.layerIds?.length === 1) {
  const [layerId] = selected.scope.layerIds
  const filters = properties.layerId ? { layerId: /^\d+$/u.test(layerId) ? Number(layerId) : layerId } : {}
  return { filters, matches: row => String(row.layerId) === layerId }
 }
 if (selected.scope?.deptIds?.length === 1 && properties.deptId) {
  const [deptId] = selected.scope.deptIds
  return { filters: { deptId }, matches: row => row.deptId == null || String(row.deptId) === String(deptId) }
 }
 if (selected.scope?.cidrs?.length === 1) {
  const [address, bits] = selected.scope.cidrs[0].split('/')
  const family = isIP(address)
  const type = family === 4 ? 'ipv4' : 'ipv6'
  const range = new BlockList()
  range.addSubnet(address, Number(bits), type)
  return { filters: {}, matches: row => isIP(row.ip ?? '') === family && range.check(row.ip, type) }
 }
 return {}
}

function appendScopedRows(rows, identities, records, matches) {
 for (const row of records) {
  const id = String(row?.assetId ?? '')
  if (!/^[1-9]\d*$/u.test(id) || identities.has(id)) throw Error('设备清单包含重复或无法核实的记录')
  identities.add(id)
  if (matches(row)) rows.push(facts(row))
 }
}

function pageEvidence(pageNum, { rows, total }) {
 return { pageNum, count: rows.length, total, sha256: sha(rows) }
}

function statusCounts(rows) {
 const counts = { online: 0, offline: 0, unknown: 0, missing: 0, failed: 0 }
 for (const row of rows) counts[state(row)]++
 return counts
}

async function readScopedPages(read, filters, matches, singleDevice, signal) {
 const rows = [], pages = [], errors = [], identities = new Set()
 let total = null
 if (!matches) return { rows, pages, errors: ['本次未取得所选区域的设备范围。'], matched: false }
 for (let pageNum = 1; pageNum <= 100; pageNum++) {
  try {
   signal?.throwIfAborted()
   const page = assetPage(await read({ ...filters, pageNum, pageSize: 100 }, pageNum))
   total ??= page.total
   const expectedCount = Math.min(100, Math.max(0, total - (pageNum - 1) * 100))
   if (page.total !== total || page.rows.length !== expectedCount) {
    errors.push('查询期间设备清单发生了变化，只显示已核对的结果。')
    break
   }
   pages.push(pageEvidence(pageNum, page))
   appendScopedRows(rows, identities, page.rows, matches)
   if (singleDevice && rows.length || identities.size === total) break
  } catch {
   signal?.throwIfAborted()
   errors.push('读取 SOC 设备清单失败，只显示已核对的结果。')
   break
  }
 }
 return { rows, pages, errors, matched: singleDevice ? rows.length === 1 : total !== null && identities.size === total }
}

export async function readScopedDeviceStatus(role, selected, properties, read, signal) {
 const singleDevice = role === 'device'
 const scopeName = singleDevice ? `${selected.hostname || '所选设备'}（${selected.ip}）` : selected.name
 const { filters, matches } = deviceStatusScope(role, selected, properties)
 const { rows, pages, errors, matched } = await readScopedPages(read, filters, matches, singleDevice, signal)
 const complete = errors.length === 0 && matched
 if (!complete && !errors.length) errors.push(singleDevice
  ? '本次未查到与所选设备一致的记录。' : '设备清单未全部读完，只显示已核对的结果。')
 return { status: complete ? 'completed' : 'partial', scopeName, rows, counts: statusCounts(rows), total: complete ? rows.length : null,
  listed: rows.length, unread: 0, pages, errors }
}

export function renderDeviceStatus(result){
 const {rows,counts,total,listed,unread,pages,errors}=result
 const metric=(name,n)=>`<div><strong>${n}</strong><span>${name}</span></div>`
 const scopeName = escape(result.scopeName ?? '全部纳管资产')
 const records=rows.map(row=>`<tr data-asset-id="${escape(row.assetId)}" data-online="${state(row)}"><td><strong>${escape(row.hostname||'未命名设备')}</strong>${row.hostAssetId!=null?`<small>宿主资产 ${escape(row.hostAssetId)}</small>`:''}</td><td>${escape(row.ip||'未返回IP')}<small>资产 ${escape(row.assetId)}</small></td><td><span class="status ${state(row)}">${label[state(row)]}</span></td><td><details><summary>状态依据</summary><dl><dt>SOC 设备状态</dt><dd>${label[state(row)]}</dd><dt>状态判定时间</dt><dd>${escape(displayTime(observed(row)))}</dd><dt>来源</dt><dd>SOC 资产台账</dd></dl><details><summary>展开原始记录</summary><pre>${escape(json(facts(row)))}</pre></details></details></td></tr>`).join('')
 return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>
*{box-sizing:border-box}body{margin:0;color:var(--dsw-alias-label-primary,#263344);background:var(--dsw-alias-bg-base,#fff);font:14px/1.65 system-ui,sans-serif}main{padding:18px}h2{font-size:19px;margin:0 0 5px}p{margin:7px 0}header{border-bottom:1px solid #dce4ed;padding-bottom:12px}.muted,small,dt{color:var(--dsw-alias-label-secondary,#627184)}.metrics{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px;margin:16px 0}.metrics div{border:1px solid #dce4ed;border-radius:8px;padding:10px}.metrics strong,.metrics span,small{display:block}.metrics strong{font-size:23px}.metrics span{font-size:12px}section.advice{padding:10px 13px;border-left:3px solid #7c9abb;background:#f3f7fb;margin-bottom:15px}details{border-top:1px solid #dce4ed;margin-top:10px}summary{padding:12px 0;cursor:pointer;font-weight:600;min-height:44px}summary:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid #2868b0;outline-offset:2px}.filters{display:flex;gap:8px;margin:0 0 10px}input,select{font:inherit;padding:8px;border:1px solid #bdcbd9;border-radius:5px;min-width:0}input{flex:1}.device-scroll{max-height:520px;overflow:auto}table{border-collapse:collapse;width:100%;table-layout:fixed}th,td{text-align:left;vertical-align:top;border-bottom:1px solid #e2e8ef;padding:9px 6px;overflow-wrap:anywhere}th{font-size:12px;color:#627184}th:nth-child(1){width:26%}th:nth-child(2){width:28%}th:nth-child(3){width:19%}th:nth-child(4){width:27%}.status{font-weight:600}.offline{color:#a63138}.online{color:#285b4b}.unknown,.missing{color:#80631e}td details{margin:0;border:0}td summary{padding:0;min-height:30px}dl{margin:7px 0}dd{margin:0 0 7px;overflow-wrap:anywhere}pre{font:11px/1.5 ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0;background:#f5f7fa;padding:8px}footer{font-size:12px;color:#627184;margin-top:12px}@media(max-width:480px){main{padding:12px}.metrics{grid-template-columns:repeat(3,minmax(0,1fr))}.metrics div{padding:8px}td,th{padding:8px 3px}body{font-size:13px}.filters{flex-wrap:wrap}.filters input{flex-basis:100%}}@media print{.device-scroll{max-height:none;overflow:visible}.filters{display:none}details>*,details:not([open])>*{display:block!important}tr{break-inside:avoid}}
</style></head><body><main data-inspection-kind="status"><header><h2>${result.scopeName ? '设备状态查询结果' : '设备状态巡检结果'}</h2><p>范围：${scopeName}</p><p>${result.status==='completed'?`已完整读取 ${listed} 台设备`:`部分结果：已读取 ${listed} / ${total??'未知'} 台设备`} · 仅读取已有SOC状态</p></header><section class="metrics" aria-label="状态汇总">${metric('设备总数',total??'未知')}${metric('在线',counts.online)}${metric('离线',counts.offline)}${metric('未采集 / 未返回',counts.unknown+counts.missing)}${metric('读取失败 / 未读取',counts.failed+unread)}</section>${counts.offline?`<section class="advice" aria-label="重点建议"><strong>${counts.offline} 台离线设备待核对</strong><p>请核对对应设备的SOC状态、最近观测和维护记录；本次未执行探测或修复。</p></section>`:''}${errors.length?`<p>${errors.map(escape).join('；')}</p>`:''}<details id="status-devices"${result.scopeName ? ' open' : ''}><summary>查看全部设备结果（${listed}台）</summary><div class="filters"><input id="status-search" aria-label="按设备名称、IP或资产ID筛选" placeholder="搜索设备名称、IP或资产ID"><select id="status-filter" aria-label="按设备状态筛选"><option value="all">全部状态</option>${Object.entries(label).map(([k,v])=>`<option value="${k}">${v}</option>`).join('')}</select></div><p id="status-filter-count" class="muted">显示 ${listed} / ${listed} 台</p><div class="device-scroll"><table><thead><tr><th>设备</th><th>IP / 资产ID</th><th>状态</th><th>证据</th></tr></thead><tbody>${records}</tbody></table></div></details><details id="status-source"><summary>范围与来源</summary><p>${scopeName}。已读取 ${pages.length} 页，显示 ${listed} 台${unread?`，尚未读取 ${unread} 台`:''}。页面时间显示到秒，原始时间见每台设备的记录。</p><details><summary>查看查询凭据</summary><pre>${escape(json(pages))}</pre></details></details><footer>本次未执行扫描、修复、配置变更或处置；完整设备结果与证据均在本条回复内。</footer></main><script>const rows=[...document.querySelectorAll('[data-asset-id]')],search=document.getElementById('status-search'),filter=document.getElementById('status-filter');function apply(){const q=search.value.trim().toLowerCase();let n=0;for(const r of rows){r.hidden=!(filter.value==='all'||r.dataset.online===filter.value)||!r.textContent.toLowerCase().includes(q);if(!r.hidden)n++;else r.querySelectorAll('details').forEach(d=>d.open=false)}document.getElementById('status-filter-count').textContent='显示 '+n+' / '+rows.length+' 台'}search.addEventListener('input',apply);filter.addEventListener('change',apply);</script></body></html>`
}
function appendDirectoryRows(rows, records) {
 for (const row of records) {
  if (!Number.isSafeInteger(row?.assetId) || row.assetId <= 0) throw Error('设备目录包含无法核验的资产身份')
  rows.set(String(row.assetId), facts(row))
 }
}

async function readDeviceDirectory(ctx, readTool, exec, userMessageId) {
 const tool = await binding(ctx, exec.agent)
 const rows = new Map(), pages = [], errors = []
 let total = null
 for (let pageNum = 1; pageNum <= 100; pageNum++) {
  try {
   tool.assertCurrent()
   exec.signal?.throwIfAborted()
   const response = await readTool(tool.name, { pageNum, pageSize: 100 }, `${exec.callId}:assets:${pageNum}`, exec)
   exec.signal?.throwIfAborted()
   const page = assetPage(response)
   total ??= page.total
   if (page.total !== total) errors.push('设备范围在分页读取期间发生变化')
   pages.push(pageEvidence(pageNum, page))
   appendDirectoryRows(rows, page.rows)
   if (pageNum * 100 >= page.total || page.rows.length === 0) break
  } catch (error) {
   exec.signal?.throwIfAborted()
   errors.push(`第${pageNum}页读取失败：${error.message}`)
   break
  }
 }
 tool.assertCurrent()
 const listed = rows.size, unread = total === null ? 0 : Math.max(0, total - listed)
 if (total !== null && listed !== total && !errors.length) errors.push('分页结果与目录总数不一致')
 const values = [...rows.values()]
 return {
  status: errors.length || unread || total === null ? 'partial' : 'completed', total, listed, unread,
  counts: statusCounts(values), rows: values, pages, errors,
  source: { group: 'soc-readonly', server: 'ai-soc-master', tool: 'list_soc_asset', sessionId: exec.agent.id, userMessageId },
 }
}

export function registerDeviceStatus(ctx,readTool){
 const cache=new WeakMap()
 ctx.tools.register({name:'inspect_device_status',description:'一次读取全部纳管设备的已有SOC状态，程序完整分页、计数并直接在回复中展示可展开的设备状态面板。仅用于未指定范围或明确全部资产的设备状态巡检；不运行常规/深度、基线、漏洞或可达性组合，不扫描或处置。不需再调用show_ui或手工重写HTML。',parameters:{type:'object',properties:{},additionalProperties:false},isConcurrencySafe:()=>false,
  output:{schema:{type:'object'},render:(_args,v)=>[{type:'text',text:json({status:v.status,total:v.total,listed:v.listed,counts:v.counts,unread:v.unread,message:'设备状态完整面板已由dsh-ui-html展示在本条回复中；无需转抄HTML或再调用show_ui。'})}],presentationMeta:(_args,v)=>({v:1,status:'static',html:renderDeviceStatus(v),title:'设备状态巡检结果',description:'展开查看本次全部设备及逐设备SOC状态证据。',waitForInteraction:false,deviceStatus:v})},
  async execute(args,exec){
   if(!args||Object.keys(args).length)throw Error('设备状态完整面板仅接受默认全部纳管范围')
   const agent=exec.agent,session=agent?.session
   if(!agent?.id||session?.id!==agent.id||(session.header?.delegationDepth??0)!==0)throw Error('设备状态面板仅供真实主会话使用')
   const request=session.snapshotEvents().findLast(e=>e.type==='user/message'&&e.data?.source?.kind==='user')
   if(!request?.data?.id)throw Error('缺少真实设备状态请求')
   if(cache.get(agent)?.messageId===request.data.id)return cache.get(agent).promise
   const promise = readDeviceDirectory(ctx, readTool, exec, request.data.id)
   cache.set(agent, { messageId: request.data.id, promise })
   return promise
  }
 })
}
