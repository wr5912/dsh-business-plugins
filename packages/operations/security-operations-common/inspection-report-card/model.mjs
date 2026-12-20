/**
 * 巡检报告卡模型：只读、纯函数，浏览器与 Node 测试共用。
 * 事实源是巡检组合返回的结构化结果；建议文案来自共享 advice.mjs。
 */
import { buildAdvice, codeLabel, failureReason, findingCount, safeText, EXECUTION_BOUNDARY } from './advice.mjs'
export { codeLabel, EXECUTION_BOUNDARY }
const obj = value => value && typeof value === 'object' && !Array.isArray(value) ? value : {}
const text = value => ['string', 'number', 'boolean'].includes(typeof value) ? String(value) : ''
const id = value => { const v = text(value).trim(); return /^\d+$/.test(v) && v !== '0' ? v : '' }
const nameOf = item => text(obj(item).hostname ?? obj(item).assetName ?? obj(item).asset_name ?? obj(item).name)
const ipOf = item => text(obj(item).ip ?? obj(item).primary_ip)
const label = (item, fallback) => {
  const name = safeText(nameOf(item)), ip = ipOf(item), asset = id(obj(item).assetId ?? obj(item).asset_id)
  return [name || safeText(fallback) || '未命名资产', ip, asset ? `资产 ${asset}` : ''].filter(Boolean).join('／')
}
const STATUS = { normal: '正常', abnormal: '异常', unknown: '未知', failed: '读取失败', not_applicable: '不适用', partial: '部分完成', incomplete: '未完成' }
const statusText = value => STATUS[text(value)] ?? '结论待核实'
const REASON = {
  NO_TEMPLATE: '设备未绑定基线模板', NO_DATA: 'SOC未采集到基线数据', SOC_STATUS_UNKNOWN: 'SOC未采集到状态数据',
  NO_MATCHING_PAIRS: '本次范围无匹配对象/无适用检查对', NO_MATCHING_RULES: '本次范围无匹配对象/无适用检查对', NO_APPLICABLE_PAIRS: '本次范围无匹配对象/无适用检查对',
}
const NO_MATCH = new Set(['NO_MATCHING_PAIRS', 'NO_MATCHING_RULES', 'NO_APPLICABLE_PAIRS'])
const FAILED = new Set(['failed', 'incomplete', 'partial', 'not_executed', 'not_checked'])
const READ_ERROR = /读取失败|未执行|未完整|不完整|超时|timeout|error|失败/i

function sections(result) {
  const raw = obj(result)
  if (raw.checks && typeof raw.checks === 'object' && !Array.isArray(raw.checks)) {
    return Object.entries(raw.checks).map(([kind, value]) => ({ kind: text(obj(value).kind) || kind, source: obj(value) }))
  }
  return [{ kind: text(raw.kind) || 'inspection', source: raw }]
}
function signal(item) {
  const raw = obj(item), facts = obj(raw.facts), report = obj(facts.report), ready = obj(facts.readiness), run = obj(report.run)
  return {
    status: text(raw.status), error: raw.error ?? facts.error ?? report.error ?? ready.error,
    reason: text(raw.reasonCode ?? raw.not_checked ?? raw.notCheckedReason ?? run.notCheckedReason ?? ready.coverageReason ?? facts.reasonCode),
    message: text(raw.message ?? raw.error),
    online: text(raw.online ?? facts.online),
  }
}
function isReadFailure(item) {
  const s = signal(item)
  return !!s.error || FAILED.has(s.status) || READ_ERROR.test(s.message) && !s.reason
}
function isRealGap(kind, item) {
  const s = signal(item)
  if (isReadFailure(item)) return true
  if (kind === 'baseline' && (s.reason === 'NO_TEMPLATE' || s.reason === 'NO_DATA')) return false
  if (kind === 'status' && s.online === 'unknown') return false
  if (kind === 'reachability' && NO_MATCH.has(s.reason)) return false
  if (s.status === 'normal' || s.status === 'abnormal' || s.status === 'not_applicable') return false
  if (kind === 'vulnerabilities' && s.status === 'unknown') return true
  return s.status === 'unknown' || !s.status
}
function vulnerabilitySummary(item, { status, message }) {
  if (isReadFailure(item)) {
    const detail = failureReason(item)
    const description = message && detail && !message.includes(detail) ? `${message}：${detail}` : message || detail || '读取未完成'
    return `漏洞读取失败：${safeText(description)}`
  }
  const count = findingCount(item)
  if (count) return `历史漏洞 ${count} 条，当前待复核`
  return status === 'normal' ? '没有漏洞' : '漏洞结论待核实'
}

function reachabilitySummary(item, { reason, status, message }) {
  if (NO_MATCH.has(reason)) return REASON.NO_MATCHING_PAIRS
  if (status === 'abnormal') return `规则异常：${safeText(message) || '连接不符合要求'}`
  if (status === 'normal') return '规则正常'
  return safeText(failureReason(item)) || safeText(message) || '规则结论待核实'
}

const onlineSummary = { offline: '离线', online: '在线' }
const baselineSummary = { normal: '基线通过', abnormal: '基线不达标' }

function checkSummary(kind, item, outcome) {
  switch (kind) {
    case 'status':
      if (isReadFailure(item)) return `SOC状态读取失败：${safeText(failureReason(item)) || '未提供原因'}`
      return Object.hasOwn(onlineSummary, outcome.online) ? onlineSummary[outcome.online] : REASON.SOC_STATUS_UNKNOWN
    case 'baseline':
      if (isReadFailure(item)) return `基线读取失败：${safeText(failureReason(item)) || '未提供原因'}`
      return REASON[outcome.reason] || (Object.hasOwn(baselineSummary, outcome.status) ? baselineSummary[outcome.status] : '基线结论待核实')
    case 'reachability':
      return reachabilitySummary(item, outcome)
    case 'vulnerabilities':
      return vulnerabilitySummary(item, outcome)
    default:
      return safeText(failureReason(item)) || outcome.message || statusText(outcome.status)
  }
}

function observeRule(item, rules, addGap) {
  const s = signal(item)
  const asset = obj(item)
  const facts = obj(obj(asset.facts).rule)
  const ruleId = text(asset.ruleId ?? asset.rule_id ?? facts.id) || `connection:${rules.size + 1}`
  const rule = rules.get(ruleId) ?? {
    ruleId, name: safeText(text(asset.ruleName ?? facts.name)) || '未命名规则',
    requirement: text(asset.ruleType ?? facts.ruleType) === 'FORBIDDEN' ? '应阻断'
      : text(asset.ruleType) === 'REQUIRED' ? '应允许' : '规则要求待核实',
    checks: [], status: 'normal', noMatch: true, abnormal: false, realGap: false,
  }
  const label = `${rule.name}（规则 ${ruleId}）`
  const guidance = buildAdvice('reachability', item, label)
  rule.checks.push(observation('reachability', asset, s, guidance))
  rule.noMatch &&= NO_MATCH.has(s.reason) || s.status === 'not_applicable'
  const gap = isRealGap('reachability', item)
  if (s.status === 'abnormal') {
    rule.abnormal = true
    rule.status = 'abnormal'
  } else if (gap) {
    rule.realGap = true
    if (rule.status !== 'abnormal') rule.status = 'unknown'
  }
  rules.set(ruleId, rule)
  if (gap) addGap('规则', ruleId, label, s.message || s.reason || '规则读取或连接证据不完整', guidance.advice, guidance.verification)
}

function observation(kind, asset, outcome, guidance) {
  return {
    status: outcome.status, reason: outcome.reason, message: checkSummary(kind, asset, outcome),
    evidence: asset, observedAt: text(asset.observed_at), advice: guidance.advice,
    verification: guidance.verification, executionBoundary: guidance.executionBoundary, evidenceSummary: guidance.evidenceSummary,
  }
}

function deviceGroup(kind, device, outcome, item) {
  if (kind === 'status') {
    device.online = outcome.online || 'unknown'
    if (device.online === 'offline') return 'offline'
    if (device.online !== 'online') return 'soc_unknown'
  } else if (kind === 'baseline') {
    device.baseline = outcome.reason === 'NO_TEMPLATE' || outcome.reason === 'NO_DATA' ? outcome.reason : outcome.status
    if (outcome.reason === 'NO_TEMPLATE') return 'no_template'
    if (outcome.reason === 'NO_DATA') return 'no_data'
  } else if (kind === 'vulnerabilities') {
    device.vulnerabilities += findingCount(item)
    if (device.vulnerabilities > 0) return 'vulnerabilities'
  }
}

const deviceGapReasons = {
  status: 'SOC状态读取失败或未执行', baseline: '基线读取失败或结论缺失',
  vulnerabilities: '漏洞数据读取失败或未执行',
}

function observeDevice(kind, item, device, addGroup, addGap) {
  const asset = obj(item)
  const s = signal(item)
  const guidance = buildAdvice(kind, item, device.label)
  device.checks.push({ kind, ...observation(kind, asset, s, guidance) })
  const group = deviceGroup(kind, device, s, item)
  if (group) addGroup(group, item, kind)
  if (group === 'no_template' || group === 'no_data' || !isRealGap(kind, item)) return
  const assetKey = asset.assetId ?? asset.asset_id ?? ipOf(item)
  addGap('设备', assetKey, device.label, s.message || deviceGapReasons[kind] || '检查读取失败或结论缺失', guidance.advice, guidance.verification)
}

function observationStore() {
  const devices = new Map()
  const rules = new Map()
  const groups = new Map([
    ['offline', []], ['soc_unknown', []], ['no_template', []], ['no_data', []], ['vulnerabilities', []], ['interconnect', []], ['real_gap', []],
  ])
  const realGaps = []
  const seenGap = new Set()
  const addGap = (kindName, objectKey, labelText, reason, advice, verification) => {
    const key = `${kindName}:${objectKey}`
    if (seenGap.has(key)) return
    seenGap.add(key)
    realGaps.push({ kind: kindName, label: labelText, reason: reason || '读取失败或结论缺失', advice: advice || '请核查具体读取失败、未执行或缺失证据。', verification: verification || '取得明确的成功结果或具体失败原因；不能用空结果或正常结论替代。' })
  }
  const ensureDevice = item => {
    const asset = id(obj(item).assetId ?? obj(item).asset_id) || `ip:${ipOf(item) || nameOf(item) || 'unknown'}`
    if (!devices.has(asset)) devices.set(asset, { assetId: asset.startsWith('ip:') ? '' : asset, label: label(item), name: safeText(nameOf(item)), ip: ipOf(item), checks: [], vulnerabilities: 0, online: '', baseline: '', rules: [] })
    return devices.get(asset)
  }
  const addGroup = (group, item, kindName) => {
    const listValue = groups.get(group)
    const key = `${kindName}:${id(obj(item).assetId ?? obj(item).asset_id) || ipOf(item) || nameOf(item) || listValue.length}`
    if (!listValue.some(entry => entry.key === key)) listValue.push({ key, label: label(item, kindName === 'reachability' ? text(item.ruleName) : ''), item })
  }
  return { devices, rules, groups, realGaps, addGap, ensureDevice, addGroup }
}

function collectObservations(raw) {
  const { devices, rules, groups, realGaps, addGap, ensureDevice, addGroup } = observationStore()
  let missingSections = 0
  for (const { kind: kindName, source } of sections(raw)) {
    if (!Array.isArray(source.items)) {
      missingSections++
      addGap('维度', kindName, '检查维度', '未返回检查明细数组')
      continue
    }
    for (const item of source.items) {
      const asset = obj(item)
      if (kindName === 'reachability' || asset.ruleId != null || asset.rule_id != null) {
        observeRule(item, rules, addGap)
      } else {
        observeDevice(kindName, item, ensureDevice(item), addGroup, addGap)
      }
    }
  }

  for (const rule of rules.values()) {
    if (rule.abnormal) addGroup('interconnect', { ruleName: rule.name, ip: '', hostname: `${rule.name} · 规则 ${rule.ruleId}` }, 'reachability')
  }
  if (missingSections) realGaps.push({ kind: '维度', label: `${missingSections} 个检查维度未返回明细`, reason: '未返回检查明细数组', advice: '请核查缺失检查维度的读取条件后重试。', verification: '取得完整检查明细或具体失败原因；不能用空结果替代。' })
  for (const gap of realGaps) groups.get('real_gap').push({ key: `gap:${gap.kind}:${gap.label}`, label: gap.label, item: { hostname: gap.label, ip: '' } })
  return { devices, rules, groups, realGaps }
}

function groupGuidance(key, items, realGaps, noMatchRules) {
  const first = items[0]
  switch (key) {
    case 'offline':
      return {
        advice: '按A1核对资产身份、维护计划和离线／心跳时间；地址无效时先核实真实地址。',
        verification: '取得新的在线和持续采集记录，受影响业务复测通过。',
      }
    case 'soc_unknown': {
      const { advice, verification } = buildAdvice('status', first?.item)
      return { advice, verification }
    }
    case 'no_template':
    case 'no_data': {
      const { advice, verification } = buildAdvice('baseline', first?.item)
      return { advice, verification }
    }
    case 'vulnerabilities':
      return {
        advice: 'A2：核实本机软件、版本与部署方式，逐项复核历史漏洞适用性。',
        verification: '完成逐条复核并取得处置或接受风险记录；本次未执行扫描或修复。',
      }
    case 'interconnect':
      return {
        advice: first ? 'A4：核对规则要求、源目的服务及实际路径／策略证据。'
          : noMatchRules ? '当前范围无适用检查对；无需修改规则或补充图层，如需继续核查请提供适用对象/范围。' : '本次无规则异常。',
        verification: first ? '应允许的业务可用，应阻断的访问被阻断。' : '新增对象或范围变化时重新匹配。',
      }
    case 'real_gap':
      return {
        advice: realGaps[0]?.advice || '核对具体读取失败、未执行或缺失证据。',
        verification: realGaps[0]?.verification || '在授权范围内重试后取得明确成功结果或具体拒绝原因；不能用空结果或正常结论替代。',
      }
  }
}

const groupDefinitions = [
  ['offline', '设备离线', 'danger'],
  ['soc_unknown', 'SOC未采集到状态数据', 'warning'],
  ['no_template', '设备未绑定基线模板', 'warning'],
  ['no_data', 'SOC未采集到基线数据', 'warning'],
  ['vulnerabilities', '历史漏洞待复核', 'warning'],
  ['interconnect', '互联规则异常', 'danger'],
  ['real_gap', '真实执行缺口', 'danger'],
]

function buildReportGroups(groups, realGaps, noMatchRules) {
  return groupDefinitions.map(([key, title, tone]) => {
    const items = groups.get(key)
    const guidance = groupGuidance(key, items, realGaps, noMatchRules)
    return { key, title, tone, ...guidance, count: items.length, items }
  })
}

function inspectionCounts({ devices, rules, groups }, scopeCount, realGapCount) {
  return {
    devices: devices.size || scopeCount || 0, scopeCount,
    offline: groups.get('offline').length, socUnknown: groups.get('soc_unknown').length,
    noTemplate: groups.get('no_template').length, noData: groups.get('no_data').length,
    vulnerabilities: [...devices.values()].reduce((sum, d) => sum + d.vulnerabilities, 0),
    vulnerabilityDevices: groups.get('vulnerabilities').length,
    rules: rules.size, abnormalRules: [...rules.values()].filter(r => r.abnormal).length,
    noMatchRules: [...rules.values()].filter(r => r.noMatch).length,
    realGapCount,
  }
}

export function buildInspectionCard(result) {
  const raw = obj(result)
  const runId = text(raw.run_id ?? raw.runId)
  const kind = text(raw.kind)
  const script = ({ deep: '全面巡检', routine: '常规巡检', baseline: '基线检查', vulnerabilities: '漏洞检查', reachability: '可达性检查', status: '设备状态巡检' })[kind] || '巡检'
  const scope = obj(raw.scope)
  const scopeCount = Number.isFinite(Number(scope.count)) ? Number(scope.count) : null

  const collected = collectObservations(raw)
  const { devices, rules, groups, realGaps } = collected
  const counts = inspectionCounts(collected, scopeCount, realGaps.length)
  const statusText = codeLabel(raw.status) || '未提供'
  const events = {
    schema: 'inspection-report-event/v1',
    runId,
    actions: ['view_problems', 'view_devices', 'view_rules', 'view_vulnerabilities', 'show_markdown', 'download_report', 'follow_up'],
  }
  return {
    schema: 'inspection-report-card/v1', runId, kind, script,
    execution: { status: text(raw.status), statusText, complete: raw.complete !== false && text(raw.status) === 'completed' },
    counts, groups: buildReportGroups(groups, realGaps, counts.noMatchRules),
    devices: [...devices.values()], rules: [...rules.values()],
    realGaps, events,
    initial: { evidenceVisible: false, deviceRows: 0, rawJsonVisible: false, showGroups: true, showActions: true },
  }
}

export function eventFor(model, action, target) {
  return {
    type: 'inspection_report_event', schema: model.events.schema, runId: model.runId, action,
    ...(target ? { target } : {}),
  }
}

const esc = value => String(value ?? '').replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char])
/** 首屏概览 HTML：只含概览、问题分组与入口，不含设备全量、原始JSON或证据。 */
export function renderOverviewHtml(model) {
  const metric = (labelText, value) => `<div class="metric"><b>${esc(value ?? '—')}</b><span>${esc(labelText)}</span></div>`
  const groups = model.groups.filter(group => group.count > 0).map(group => `<button type="button" class="group ${esc(group.tone)}" data-view="${esc(group.key)}"><strong>${esc(group.title)}</strong><span>${esc(group.count)}</span><small>${esc(group.advice || group.items.slice(0, 3).map(item => item.label).join('；') || '无')}</small></button>`).join('')
  return `<div class="head"><h3>巡检概览（30秒速读）</h3><span class="tag">${esc(model.script)}</span><span class="tag">${esc(model.execution.complete ? '执行完成' : `执行状态：${model.execution.statusText || model.execution.status || '未提供'}`)}</span>${model.runId ? `<span class="tag">${esc(model.runId)}</span>` : ''}</div>
${model.execution.complete ? '' : '<p class="warning">执行尚未完成；以下只展示已取得结果，缺失不代表正常。</p>'}
<div class="metrics">${metric('冻结设备', model.counts.scopeCount ?? model.counts.devices)}${metric('真实执行缺口', model.counts.realGapCount)}${metric('设备离线', model.counts.offline)}${metric('SOC未采集状态', model.counts.socUnknown)}${metric('未绑定模板', model.counts.noTemplate)}${metric('未采集基线', model.counts.noData)}</div>
<div class="groups">${groups}</div>
<div class="actions"><button type="button" data-view="problems">查看主要问题</button><button type="button" data-view="devices">查看设备明细</button><button type="button" data-view="rules">查看规则</button><button type="button" data-view="vulnerabilities">查看漏洞</button><button type="button" data-view="evidence">展开证据</button><button type="button" class="primary" data-action="download_report">下载同Run报告</button><button type="button" data-action="follow_up">继续追问当前Run</button></div>
<p class="muted">业务结论与真实执行缺口分开；未采集、未绑定、无适用检查对不计为缺口。</p><p class="muted">${esc(EXECUTION_BOUNDARY)}</p>`
}


/** 把报告卡按钮事件写入输入机并提交；只接受本卡事件，失败不吞掉原因。 */
export function dispatchEventToInput(inputActions, event) {
  if (!event || event.type !== 'inspection_report_event' || !event.runId) return false
  inputActions.setDraft(JSON.stringify(event))
  inputActions.submit()
  return true
}


/** 巡检工具在聊天中的实际 wire 名为 mcp__inspection-compositions__<name>，同时兼容短名。 */
export const INSPECTION_TOOL_NAMES = ['inspection_deep', 'inspection_routine', 'inspection_status', 'inspection_baseline', 'inspection_vulnerabilities', 'inspection_reachability']
export function toolViewKeys() {
  return INSPECTION_TOOL_NAMES.flatMap(name => [name, `mcp__inspection-compositions__${name}`])
}
/** 解析 tool.call.toolview 回执内容；只接受文本JSON或meta对象，不联网。 */
export function inspectionPayloadOf(block) {
  if (!block || block.isError) return null
  const content = Array.isArray(block.content) ? block.content : []
  const part = content.find(item => item && item.type === 'text' && typeof item.text === 'string')
  let value
  try { value = part ? JSON.parse(part.text) : block.meta } catch { return null }
  if (value && value.ok === true && value.result) value = value.result
  if (value && value.data && !value.kind && !value.checks) value = value.data
  return value
}
