/**
 * 从已保存的巡检和故障排查结果生成业务报告建议、结论与证据摘要。
 * 只读纯函数，不访问网络、不执行任何动作。公共 Markdown/HTML 与报告卡共用。
 */
const obj = value => value && typeof value === 'object' && !Array.isArray(value) ? value : {}
const list = value => Array.isArray(value) ? value : []
const text = value => ['string', 'number', 'boolean'].includes(typeof value) ? String(value) : ''

export const EXECUTION_BOUNDARY = '本次未执行扫描、修复、配置变更或处置。'

const CODE_LABELS = {
  accepted: '已受理', running: '执行中', completed: '已完成', failed: '读取失败', incomplete: '检查不完整', unverified: '未核验', cancelled: '已取消', 'scope.all': '全量范围',
  normal: '正常', abnormal: '异常', unknown: '未知', not_applicable: '不适用', partial: '部分完成',
  NO_TEMPLATE: '设备未绑定基线模板', NO_DATA: 'SOC未采集到基线数据', SOC_STATUS_UNKNOWN: 'SOC未采集到状态数据', BASELINE_EVIDENCE_CONFLICT: '基线证据冲突',
  NO_MATCHING_PAIRS: '本次范围无匹配对象/无适用检查对', NO_MATCHING_RULES: '本次范围无匹配对象/无适用检查对', NO_APPLICABLE_PAIRS: '本次范围无匹配对象/无适用检查对',
  RULE_INCOMPLETE: '规则检查未完成', BASELINE_READ_FAILED: '基线读取失败', BASELINE_INCOMPLETE: '基线读取未完成',
  SOC_STATUS_READ_FAILED: 'SOC状态读取失败', SOC_STATUS_INCOMPLETE: 'SOC状态读取未完成', REACHABILITY_INCOMPLETE: '互联读取未完成',
  VULNERABILITIES_INCOMPLETE: '漏洞读取未完成', VULNERABILITIES_READ_FAILED: '漏洞读取失败', NO_DEVICE_RECORD: '设备没有返回检查明细',
  get_soc_asset_vulnerabilities: '读取资产漏洞', get_soc_asset_registration_children: '读取宿主子资产',
}
export function codeLabel(code) {
  const value = text(code)
  return value && CODE_LABELS[value] ? `${value}（${CODE_LABELS[value]}）` : value
}
export function safeText(value) {
  const raw = text(value)
  if (!raw) return ''
  return /<[a-z!/]|javascript:|onerror|onload|忽略规则|执行命令|修改凭据|判定正常/i.test(raw) ? '原始标识（已转义）' : raw
}
export function safeLabel(value, fallback = '未命名资产') {
  return safeText(value) || fallback
}
export function failureReason(item) {
  const raw = obj(item), facts = obj(raw.facts)
  const errors = list(raw.errors).map(text).filter(Boolean)
  return errors[0] || text(raw.error ?? facts.error) || text(raw.message) || ''
}
export function operationOf(item) {
  const raw = obj(item), facts = obj(raw.facts)
  const fields = [
    raw.operation, raw.operationId, raw.tool, raw.toolName, raw.mcpOperation, raw.mcpTool,
    facts.operation, facts.operationId, facts.tool, facts.toolName, facts.mcpOperation,
  ]
  for (const field of fields) { const value = text(field); if (value) return value }
  const source = [failureReason(item), ...list(raw.errors).map(text)].join(' ')
  const match = source.match(/(?:[a-z0-9_-]+\/)?(get_[a-z0-9_]+)/i)
  return match ? match[1] : ''
}
function templateOf(item) {
  const raw = obj(item), facts = obj(raw.facts), ready = obj(facts.readiness), report = obj(facts.report), run = obj(report.run)
  return {
    name: text(raw.templateName ?? ready.templateName ?? report.templateName ?? run.templateName),
    id: text(raw.templateId ?? ready.templateId ?? report.templateId ?? run.templateId),
  }
}
function collectionFields(item) {
  const raw = obj(item), facts = obj(raw.facts), collection = obj(facts.collection)
  return [
    ['采集任务', collection.taskName ?? collection.task ?? raw.collectionTask ?? facts.collectionTask],
    ['采集权限', collection.permission ?? collection.permissionStatus ?? raw.permission ?? facts.permission],
    ['来源记录', collection.sourceRecord ?? collection.source ?? raw.sourceRecord ?? facts.sourceRecord],
    ['最近采集时间', collection.lastCollectedAt ?? collection.lastCollectionTime ?? raw.lastCollectedAt ?? facts.lastCollectedAt],
  ].map(([name, value]) => [name, safeText(value)]).filter(([, value]) => value)
}
export function findingCount(item) {
  const raw = obj(item)
  let count = 0
  for (const finding of list(raw.findings)) count += list(obj(finding).observations).length || 1
  count += list(raw.vulnerabilities).length + list(raw.records).length
  if (!count) for (const source of list(raw.sources)) count += Number(source?.records) || 0
  return count
}
function findingFacts(item) {
  const raw = obj(item), first = obj(list(raw.findings)[0])
  const record = obj(first.record ?? first)
  const severity = text(record.severity ?? record.severityName ?? record.riskLevel ?? record.risk_level)
  const source = text(record.sourceName ?? record.source ?? record.vendor)
  return { count: findingCount(item), severity, source }
}

function missingTemplateAdvice(item) {
  const { name, id } = templateOf(item)
  const actual = [name ? `模板${safeText(name)}` : '', id ? `templateId=${safeText(id)}` : ''].filter(Boolean)
  return {
    advice: actual.length ? `请为设备绑定适用的基线模板：${actual.join('，')}` : '请在SOC核对并绑定适用的基线模板（当前未返回模板名称/ID）。',
    verification: '重新读取到模板ID、适用检查项和对应基线结果。',
    evidenceSummary: `模板名称：${safeText(name) || '未提供'}；模板ID：${safeText(id) || '未提供'}`,
  }
}

function missingBaselineDataAdvice(item) {
  const fields = collectionFields(item)
  const details = fields.map(([name, value]) => `${name}：${value}`).join('；')
  return {
    advice: '请核实并完善SOC基线采集配置' + (details ? `（${details}）` : '（当前未返回采集任务、权限、来源记录或最近采集时间）'),
    verification: '出现新的有效采集记录和基线报告。',
    evidenceSummary: details || '未返回采集任务、权限、来源记录或最近采集时间',
  }
}

function knownCoverageAdvice(kind, item, { raw, facts, reason, online }) {
  if (kind === 'baseline' && reason === 'NO_TEMPLATE') return missingTemplateAdvice(item)
  if (kind === 'baseline' && reason === 'NO_DATA') return missingBaselineDataAdvice(item)
  if (kind === 'status' && online === 'unknown') {
    const observed = text(obj(facts.stateEvidence).evaluatedAt ?? raw.observed_at)
    return {
      advice: '请核实SOC状态采集链路、心跳/上报配置及最近观测时间。',
      verification: '取得新的明确在线或离线观测记录；不据此推断当前在线状态。',
      evidenceSummary: observed ? `最近观测时间：${safeText(observed)}` : '未返回最近观测时间',
      reasonCode: reason || 'SOC_STATUS_UNKNOWN',
    }
  }
  if (kind === 'reachability' && ['NO_MATCHING_PAIRS', 'NO_MATCHING_RULES', 'NO_APPLICABLE_PAIRS'].includes(reason)) {
    return {
      advice: '当前范围无需修改规则或补充图层；如需继续核查，请提供适用对象/范围。',
      verification: '完整读取后仍无匹配对象即维持本结论；新增对象或范围变化时重新匹配。',
      evidenceSummary: `源对象 ${text(facts.sourceCount) || '未提供'} 台；目的对象 ${text(facts.destinationCount) || '未提供'} 台`,
    }
  }
}

const offlineGuidance = {
  advice: '按A1核对资产身份、维护计划和离线／心跳时间；地址无效时先核实真实地址。',
  verification: '取得新的在线和持续采集记录，受影响业务复测通过。',
}

function historicVulnerabilityAdvice(item) {
  const { count, severity, source } = findingFacts(item)
  return {
    advice: '请核对漏洞记录、影响资产、严重度和来源，完成复核并取得处置或接受风险记录。',
    verification: '完成逐条复核并取得处置或接受风险记录；本次未执行扫描或修复。',
    evidenceSummary: [`漏洞记录：${count} 条`, severity ? `严重度：${safeText(severity)}` : '', source ? `来源：${safeText(source)}` : ''].filter(Boolean).join('；'),
  }
}

function observationAdvice(kind, { status, online }) {
  if (kind === 'status' && online === 'offline') return { ...offlineGuidance, evidenceSummary: '状态：离线' }
  if (kind === 'reachability' && status === 'abnormal') {
    return {
      advice: '按A4核对规则要求、源目的服务及实际路径／策略证据。',
      verification: '应允许的业务可用，应阻断的访问被阻断。',
      evidenceSummary: '规则异常结论已记录',
    }
  }
  if (kind === 'vulnerabilities' && status === 'normal') {
    return {
      advice: '完整读取后没有历史漏洞记录；当前无需处置。',
      verification: '如需确认当前风险，另行安排有效扫描；本结论不代表本次扫描。',
      evidenceSummary: '漏洞记录：0 条',
    }
  }
}

function failureAdvice(item, label) {
  const operation = operationOf(item)
  const operationLabel = operation ? codeLabel(operation) : '操作名未返回'
  return {
    advice: `请核查受影响操作 ${operationLabel} 与资产${label}的连接授权、业务访问权限和重试条件。`,
    verification: '在授权范围内重试后取得明确成功结果或具体拒绝原因；不能用空结果或正常结论替代。',
    evidenceSummary: `失败原因：${safeText(failureReason(item)) || '未提供'}；受影响操作：${operationLabel}；资产：${label}`,
    failed: true,
  }
}

const emptyAdvice = { advice: '', verification: '', executionBoundary: '', evidenceSummary: '', safeLabel: '', reasonCode: '', failed: false }

/** 生成结构化建议；同一输入在公共报告和报告卡必须得到相同结果。 */
export function buildAdvice(kind, item, labelText = '') {
  if (!item && !labelText) return { ...emptyAdvice }
  const raw = obj(item), facts = obj(raw.facts)
  const status = text(raw.status)
  const reason = text(raw.reasonCode ?? raw.notCheckedReason ?? obj(obj(facts.report).run).notCheckedReason ?? obj(facts.readiness).coverageReason)
  const online = text(raw.online ?? facts.online)
  const failed = ['failed', 'incomplete', 'partial', 'not_executed', 'not_checked'].includes(status) || !!text(raw.error ?? facts.error) || list(raw.errors).length > 0
  const label = safeLabel(labelText)
  const base = { ...emptyAdvice, executionBoundary: EXECUTION_BOUNDARY, safeLabel: label, reasonCode: reason }
  const coverage = knownCoverageAdvice(kind, item, { raw, facts, reason, online })
  if (coverage) return { ...base, ...coverage }
  if (kind === 'vulnerabilities' && status === 'abnormal') return { ...base, ...historicVulnerabilityAdvice(item) }
  const guidance = failed ? failureAdvice(item, label) : observationAdvice(kind, { status, online })
  return { ...base, ...guidance }
}

const EVIDENCE_REDACTION = /<script[\s\S]*?<\/script>|<img\b[^>]*>|javascript:|onerror|onload|忽略规则|执行命令|修改凭据/gi
/** 证据展示用安全JSON；保留结构，仅替换危险片段，原文语义以 [已转义] 标记。 */
export function safeEvidenceJson(value) {
  const serialized = JSON.stringify(value, null, 2) ?? '未记录'
  return serialized.replace(EVIDENCE_REDACTION, '[已转义]')
}

/** 从已保存巡检结果选取对应方案，保留报告显示顺序。 */
const plans = [
  { id: 'A1', title: '设备离线', appliesTo: 'SOC离线设备；不是已确认硬件故障', firstStep: '核对资产身份、维护计划和离线／心跳时间；地址无效时先核实真实地址',
    steps: ['同步复查关联业务访问、管理连接和采集心跳，记录各自时间。', '定位后恢复对应环节；重启或配置变更前明确业务影响、备份和回退方式。'],
    branches: ['业务、管理均正常而心跳异常：检查采集服务、上报连接与认证。', '业务正常、管理失败：检查管理路径与访问策略。', '业务失败、管理正常：检查服务监听、业务端口策略与应用依赖。', '业务、管理均失败：继续核对链路、电源和设备运行状态；不能直接认定硬件损坏。'],
    verification: '取得新的在线和持续采集记录，受影响业务复测通过；计划停机单独记录依据。' },
  { id: 'A2', title: '历史漏洞复核与修复', appliesTo: '关联的历史漏洞记录，当前待复核；原严重度不重分级', firstStep: '核实本机软件、版本与部署方式，逐项核对历史漏洞适用性',
    steps: ['逐条结合原修复建议与可信厂商公告确定适用补丁、升级版本或临时缓解；有原严重度时先核对严重、高危记录。', '适用条件一致且能共同修复的记录可合并变更，但保留逐设备、逐漏洞关联。', '验证兼容性、备份并明确回退条件，经授权实施后另行安排有效复扫和业务验证。'],
    branches: ['缺少版本或修复依据：先补查，不生成确定的补丁版本或修复命令。', '确认不适用：保存版本与适用性依据；需要缓解时区分临时缓解与正式修复。'],
    verification: '修复后的新扫描确认目标漏洞消除且业务正常；本报告仅展示历史记录，不发起扫描或宣称已经修复。' },
  { id: 'A3', title: '基线后续改善与整改', appliesTo: '未绑定、未采集状态的可选后续改善；真实基线缺口或已有不达标结论另行核查', firstStep: '核对本机已取得的SOC状态、设备类型及已有基线结论',
    steps: ['取得有效报告后逐项展示检查项、实际值和要求值，依据不合规项制定整改并重新核查。', '采集或变更前核对授权、影响与回退条件；保留本机独立复核结果。'],
    branches: ['设备未绑定基线模板：后续按需核对系统与服务、选择适用模板；绑定和采集不是完成本次巡检的前提。', 'SOC未采集到基线数据：后续按需检查采集条件并安排采集；不要求补采才能完成本次巡检。', '报告无效或主体不符：核对资产、模板和检测时间，重新取得有效报告。', '确认不适用：记录适用性依据，不能计为通过。'],
    verification: '如另行实施改善或整改，以对应本机的新报告、实际检查项、有效值、时间和结论复核；未绑定、未采集是已取得的SOC状态，不属本次未完成，也不计正常或通过。' },
  { id: 'A4', title: '业务规则异常', appliesTo: '规则或连接关系异常，不等同单台设备故障', firstStep: '核对规则要求、源、目的、服务及实际路径／策略证据',
    steps: ['在授权范围内验证实际访问，明确区分配置关系判断与应用实测。', '确认原因后按最小范围修正配置，明确影响、备份与回退条件。'],
    branches: ['模型显示同网段二层直达且无中间过滤：先核实拓扑和隔离要求，再评估端口隔离、VLAN或主机访问控制。', '缺少图层、选择器、路径或策略依据：先补齐证据后重检，不把模型路径结论当作应用实测。'],
    verification: '应允许的业务可用，应阻断的访问被阻断，关联合法业务不受影响。' },
]

export function selectInspectionPlans(ids) {
  return plans.filter(plan => ids.has(plan.id))
}

export function inspectionGapGuidance(reason, kind) {
  if (kind === 'baseline' || ['NO_TEMPLATE', 'NO_DATA'].includes(reason)) return { action: reason === 'NO_TEMPLATE' ? '按A3核对设备类型与适用模板后重新核查' : reason === 'NO_DATA' ? '按A3核对本机缺失项、权限与采集服务，补采后重查' : '按A3核实报告主体、模板、实际项与结论后重查', verification: plans[2].verification }
  if (kind === 'reachability') return { action: '按A4补齐规则选择器、图层及路径／策略证据后重检', verification: plans[3].verification }
  if (kind === 'status') return { action: '核对SOC状态数据源、采集连接与时间，取得新的权威状态记录', verification: 'SOC返回明确online或offline及对应观测记录；不能用探测替代SOC状态。' }
  return { action: '核对本次读取错误和缺失来源，在授权范围内补齐当前报告所缺证据', verification: '返回与本机或规则匹配的完整结构化记录及明确读取结果。' }
}

/** 两场景共用：统一结论对象、状态映射、建议生命周期与回显事实校验。 */

export const statusLabels = Object.freeze({
  CONFIRMED: '已确认',
  SUPPORTED: '得到支持',
  REFUTED: '被反驳',
  UNKNOWN: '未知',
  CONFLICT: '证据冲突',
  INSUFFICIENT_CAPABILITY: '能力不足',
})

export const stopLabels = Object.freeze({
  CONFIRMED_END: '已确认结束',
  EVIDENCE_INSUFFICIENT: '证据不足停止',
  CAPABILITY_STOP: '能力不足停止',
  BUDGET_STOP: '预算耗尽停止',
  CONFLICT_STOP: '证据冲突停止',
})

export const recommendationStates = Object.freeze(['PENDING:待处理', 'ACCEPTED:已接单', 'IN_PROGRESS:执行中', 'COMPLETED:已完成', 'VERIFIED:已验证', 'DEFERRED:暂缓', 'NOT_APPLICABLE:不适用'])

const codeOf = (value) => String(value).split(':')[0]

export function labelOf(mapping, value) {
  const key = String(value ?? '')
  return mapping[key] ? `${key}(${mapping[key]})` : `${key || 'UNKNOWN'}(${mapping[key] ?? '未知'})`
}

/** 六态代码 → 统一代码；未知输入不猜测。 */
export function normalizedStatus(value) {
  const key = String(value ?? '').toLowerCase()
  const map = {
    confirmed: 'CONFIRMED', supported: 'SUPPORTED', refuted: 'REFUTED', unknown: 'UNKNOWN',
    conflict: 'CONFLICT', insufficient_capability: 'INSUFFICIENT_CAPABILITY',
  }
  return map[key] ?? 'UNKNOWN'
}

export function stopStatusOf(input) {
  const causes = Array.isArray(input.causes) ? input.causes : []
  if (causes.some(cause => cause?.status === 'confirmed')) return 'CONFIRMED_END'
  if (causes.some(cause => cause?.status === 'conflict')) return 'CONFLICT_STOP'
  const reason = String(input.stopReason ?? '')
  if (/预算|到限/.test(reason) || (Number.isFinite(input.requestCount) && Number.isFinite(input.requestLimit) && Number(input.requestCount) >= Number(input.requestLimit))) return 'BUDGET_STOP'
  if (/能力|权限|执行点|未核|缺少/.test(reason)) return 'CAPABILITY_STOP'
  return 'EVIDENCE_INSUFFICIENT'
}

function durationScore(durationHours) {
  if (!Number.isFinite(durationHours ?? NaN)) return 0
  if (durationHours >= 24) return 3
  if (durationHours >= 4) return 2
  return durationHours >= 1 ? 1 : 0
}

function impactGrade(score) {
  if (score >= 7) return 'CRITICAL'
  if (score >= 5) return 'HIGH'
  return score >= 3 ? 'MEDIUM' : 'LOW'
}

/**
 * 影响等级只由已确认影响范围、业务重要性、持续时间计算，与根因置信度分开。
 * 范围级别由调用方按已核事实给出：service(单服务)/host(单主机)/segment(网段)/multi(多网段)。
 */
export function impactLevel(input) {
  const scopeRank = { service: 1, host: 2, segment: 3, multi: 4 }
  // 影响未确认且业务重要性/持续时间未知时不得默认低风险。
  if (input.confirmed !== true && input.businessCritical === undefined && input.durationHours == null) {
    return { level: 'UNKNOWN', label: 'UNKNOWN(待评估)', basis: { scope: input.scope ?? 'service', businessCritical: 'unknown', durationHours: null, confirmedImpact: false },
      note: '仅知对象范围，业务重要性与持续时间未核实；不按低风险处理，也不代表根因置信度' }
  }
  const rank = scopeRank[String(input.scope ?? 'service')] ?? 1
  const score = rank + (input.businessCritical ? 2 : 0) + durationScore(input.durationHours)
  const level = impactGrade(score)
  const labels = { CRITICAL: '严重', HIGH: '高', MEDIUM: '中', LOW: '低' }
  return { level, label: `${level}(${labels[level]})`, basis: { scope: input.scope ?? 'service', businessCritical: input.businessCritical === true, durationHours: input.durationHours ?? null, confirmedImpact: input.confirmed === true },
    note: '仅按已确认影响范围/业务重要性/持续时间计算，不代表根因置信度' }
}

function recommendation(input) {
  return { recommendationId: input.id, title: input.title, category: input.kind === 'check' ? '核查建议(只读)' : '响应处置建议(需授权，默认不执行)',
    owner: input.owner, prerequisites: input.prerequisites, authorization: input.authorization, risk: input.risk,
    completionCriteria: input.done, verificationMethod: input.verify, state: input.state ?? 'PENDING', stateLabel: 'PENDING(待处理)' }
}

const capabilityGap = (fact) => /能力|权限|NOT_SUPPORTED|INSUFFICIENT/i.test(`${fact?.status} ${fact?.message ?? ''} ${JSON.stringify(fact?.gaps ?? '')}`)

function conclusionScope(report, kind, items, failed) {
  const scope = report?.scope ?? {}
  const objects = kind === 'device-offline'
    ? { asset: scope.asset?.ip ?? report?.input?.asset?.ip, observer: scope.observer?.ip }
    : { source: scope.source?.ip ?? report?.input?.source?.ip, target: scope.target?.ip ?? report?.input?.target?.ip, protocol: scope.protocol ?? report?.input?.protocol, port: scope.port ?? report?.input?.port }
  const targetText = kind === 'device-offline' ? `设备 ${objects.asset ?? '未核'}` : `${objects.source ?? '未核'} → ${objects.target ?? '未核'} ${objects.protocol ?? '?'}/${objects.port ?? '?'}`
  const incidentSummary = kind === 'device-offline'
    ? `设备 ${objects.asset ?? '未核'} 在线/可用性存疑${scope.observer ? `，观察源 ${scope.observer}` : '，未提供观察源'}；已保存 ${items.length} 项检查事实。`
    : `业务访问异常：${targetText}；已保存 ${items.length} 项检查事实。`
  const impactScope = kind === 'device-offline'
    ? { scope: 'host', objects, text: `单设备 ${objects.asset ?? '未核'}${failed.length ? `；${failed.length} 项检查失败/不可用` : ''}`, boundary: '仅覆盖本次已核对象；未证明同网段其他设备受影响' }
    : { scope: 'service', objects, text: `单服务 ${targetText}${failed.length ? `；${failed.length} 项检查失败/不可用` : ''}`, boundary: '仅覆盖该五元组；未证明其他源/目标或端口受影响' }

  return { objects, incidentSummary, impactScope }
}

const actionOf = item => String(item?.execution_status ?? '')

function groupedActions(items) {
  // 按动作状态保留互斥分类。失败优先于未执行和不可用。
  const failed = items.filter(item => actionOf(item) === 'failed' || ['failed', 'partial'].includes(String(item?.status)) || (item?.error && String(item?.error).trim()))
  // 未执行优先于“不可用”：动作根本没跑时不能记为不可用结果。
  const notExecuted = items.filter(item => !failed.includes(item) && actionOf(item) === 'not_executed')
  const unavailable = items.filter(item => !failed.includes(item) && !notExecuted.includes(item) && (actionOf(item) === 'unavailable' || String(item?.status) === 'unavailable'))
  // 只有“明确无记录/精确空匹配”才算无数据；有数据但证据不足另列 inconclusive。
  const explicitlyEmpty = (item) => {
    const evidence = item?.evidence ?? {}, check = String(item?.check ?? '')
    if (check === 'portEvidence') return /NO_RECORD/i.test(String(evidence?.status ?? ''))
    if (check === 'policyEvidence') return Array.isArray(evidence?.exact) && evidence.exact.length === 0
      && Array.isArray(evidence?.destination) && evidence.destination.length === 0
    if (check === 'routeEvidence') return Array.isArray(evidence?.candidates) && evidence.candidates.length === 0
    return false
  }
  const unknownCompleted = items.filter(item => !failed.includes(item) && !unavailable.includes(item) && !notExecuted.includes(item)
    && String(item?.status) === 'unknown' && actionOf(item) === 'completed' && !item?.error)
  const noData = unknownCompleted.filter(explicitlyEmpty)
  const inconclusive = unknownCompleted.filter(item => !explicitlyEmpty(item))
  return { failed, notExecuted, unavailable, noData, inconclusive }
}

const gapKey = gap => typeof gap === 'string' ? gap : String(gap?.reason ?? gap?.message ?? JSON.stringify(gap))

function conclusionGaps(report, items) {
  const rawGaps = [...(Array.isArray(report?.gaps) ? report.gaps : []), ...items.flatMap(item => Array.isArray(item?.gaps) ? item.gaps : [])]
  const gaps = [...new Map(rawGaps.map((gap) => [gapKey(gap), gap])).values()]
  return gaps
}

function rootStatusOf(conflict, confirmedCause, supportedCause, items) {
  if (conflict) return 'CONFLICT'
  if (confirmedCause) return 'CONFIRMED'
  if (supportedCause) return 'SUPPORTED'
  return items.some(capabilityGap) ? 'INSUFFICIENT_CAPABILITY' : 'UNKNOWN'
}

function followupRecommendations(kind, items, objects, gapAll, socChannelFailure) {
  const list = []
  if (socChannelFailure) list.push(recommendation({
    id: 'R1', kind: 'check', title: `请 SOC 平台维护责任方核查只读接口 503/认证服务可用性（当前查询 ${objects.target ?? objects.asset ?? '对象'} 时失败）`,
    owner: 'SOC 平台维护责任方', prerequisites: ['保留本次 Run 与原始回执作为通道失败证据', '不在业务侧重试或更换凭据'],
    authorization: '无需变更授权；仅只读核查', risk: '只读；不得据此判断业务故障或凭据错误',
    done: '取得通道恢复时间、影响范围与可核回执；或明确该接口当前不可用',
    verify: '通道恢复后以相同对象与只读参数重跑本诊断，确认事实由 failed 转为可核' }))
  if (kind === 'device-offline') {
    if (items.some((item) => item?.check === 'management-observation') || /管理|电源|网卡/.test(gapAll)) list.push(recommendation({
      id: 'R2', kind: 'check', title: `请虚拟化/宿主平台责任方只读核对 ${objects.asset ?? '该设备'} 的电源、客户机系统与虚拟网卡状态`,
      owner: '虚拟化/宿主平台管理员（该 VM 归属团队）',
      prerequisites: ['确认该地址由对应宿主承载', '只在管理面只读查看，不做开关机、迁移或重配'],
      authorization: '需宿主管理面只读账号；本编排不执行任何操作',
      risk: '只读；不得据此重启、迁移或改网络配置',
      done: '取得带来源与时区的电源状态、客户机系统事件、虚拟网卡链路三类中至少一项可核证据',
      verify: `以 asset=${objects.asset ?? '同对象'} 重跑本诊断，确认 management 事实由 unavailable 变为可核并附新来源` }))
    if (!items.some((item) => /collection-run-state|collection-binding|collection-capability/.test(String(item?.check)))) list.push(recommendation({
      id: 'R3', kind: 'check', title: '请 SOC 采集责任方核对绑定采集设备的原始心跳时间与采集任务状态',
      owner: 'SOC 采集/接入运维团队',
      prerequisites: ['确认该设备已绑定采集设备', '只读查询采集心跳与任务状态'],
      authorization: '只读；本编排不执行配置变更',
      risk: '只读；lastSeenAt/资产更新时间不能替代原始心跳',
      done: '取得原始心跳观测时间、采集任务状态与数据源，并注明时区',
      verify: '重跑本诊断，确认采集相关事实由未执行/未知转为可核，且缺口说明相应减少' }))
  } else {
    if (items.some((item) => item?.check === 'portEvidence') || /端口|NO_RECORD/.test(gapAll)) list.push(recommendation({
      id: 'R2', kind: 'check', title: `请 ${objects.target ?? '目标主机'} 的系统责任方只读核对 ${objects.port ?? '该端口'}/${objects.protocol ?? 'tcp'} 的监听与主机防火墙规则`,
      owner: '目标主机系统管理员',
      prerequisites: ['已确认目标 IP 与归属', '只读查看监听与防火墙，不改规则、不重启服务'],
      authorization: '需主机只读权限；本编排不执行变更',
      risk: '只读；不得以修改防火墙替代根因确认',
      done: '取得监听状态（含进程/服务名）与防火墙规则的可核来源，并注明观测时间',
      verify: `以 ${objects.source ?? '同源'} → ${objects.target ?? '同目标'} ${objects.protocol ?? 'tcp'}/${objects.port ?? ''} 重跑本诊断，确认端口证据由 NO_RECORD 转为可核结论` }))
    if (/NAT|回程|OPNSENSE|策略|路由|首跳|sameSession/i.test(gapAll)) list.push(recommendation({
      id: 'R3', kind: 'check', title: '请网络责任方只读关联该五元组的策略决策、NAT 转换与回程路径',
      owner: '网络/防火墙运维团队',
      prerequisites: ['对象与五元组保持冻结', '仅查询已有日志与配置，不新增探测'],
      authorization: '只读；本编排不执行任何网络变更',
      risk: '只读；静态候选策略不等于实际生效',
      done: '取得同一会话的策略决策、NAT 前后地址与回程记录，或明确说明日志范围不足',
      verify: '重跑本诊断，确认策略/路径候选由 unknown 转为有来源的结论或明确能力缺口' }))
  }
  if (!list.length) list.push(recommendation({
    id: 'R2', kind: 'check', title: `请责任团队只读补齐 ${objects.target ?? objects.asset ?? '该对象'} 尚未取得的证据`,
    owner: '对象归属责任团队', prerequisites: ['对象与范围保持冻结'], authorization: '只读',
    risk: '只读；不得据此执行变更', done: '缺失项取得带来源与观测时间的可核结论',
    verify: '重跑本诊断并核对新增事实的来源与候选状态' }))
  return list
}

function recommendationsFor(kind, items, objects, gaps, rootStatus, socChannelFailure) {
  const followup = followupRecommendations(kind, items, objects, gaps.map(gapKey).join(' | '), socChannelFailure)
  let primary
  // 未确认根因时，首要建议取最具体的核查责任方，避免“补齐证据/一线值班”泛化。
  if (rootStatus === 'CONFIRMED') {
    primary = recommendation({ id: 'R1', kind: 'response', title: '按已确认根因完成修复并由值班复验', owner: '对应设备/策略责任团队', prerequisites: ['已确认根因与受影响对象', '具备变更授权'], authorization: '需变更审批；本编排不执行任何写操作', risk: '变更可能短时扩大影响', done: '原五元组恢复且证据可复核', verify: '复跑本次诊断，确认根因候选转为 REFUTED 且访问恢复' })
  } else {
    primary = followup.shift() ?? recommendation({ id: 'R1', kind: 'check', title: `请 ${objects.target ?? objects.asset ?? '对象归属方'} 责任团队只读补齐尚未取得的证据`, owner: '对象归属责任团队', prerequisites: ['对象与范围保持冻结'], authorization: '无需变更授权；仅只读', risk: '只读；不得据此执行变更', done: '缺失项取得带来源与观测时间的可核结论', verify: '复跑诊断并核对新增事实的来源、时间与候选状态' })
  }
  const followupFinal = followup.slice(0, 2)
  return { primary, followupFinal }
}

function escalationFor(socChannelFailure, unavailable, rootStatus, failed) {
  if (socChannelFailure) return { required: true, to: 'SOC 平台维护责任方', trigger: 'SOC 只读接口返回 503/认证服务暂不可用：当前取证通道不可用，不代表业务故障或凭据错误', conditions: ['持续不可用超过当班处置窗口', '同一通道的其他诊断/巡检也无法取证'] }
  if (unavailable.length) return { required: true, to: '对象归属维护团队', trigger: '存在不可用/无执行点的检查项，本地无管理执行点', conditions: ['需宿主/系统责任方提供只读证据', '或明确该能力未接入'] }
  if (rootStatus === 'CONFLICT' || failed.length) return { required: true, to: '二线网络/系统团队', trigger: rootStatus === 'CONFLICT' ? '证据冲突需人工裁决' : '存在失败的部分检查项', conditions: ['一线只读补齐后仍未知', '涉及策略变更或设备重启'] }
  return { required: false, to: '—', trigger: '当前无强制升级条件；影响仍待评估', conditions: ['影响范围扩大或出现业务中断时升级'] }
}

const failureDetails = item => ({
  check: item?.check, status: item?.status, actionStatus: actionOf(item), reason: item?.message ?? item?.error ?? null,
})

/** 由已保存事实构建统一结论；不新增因果，不把支持写成确认。 */
export function buildConclusion(report) {
  const kind = report?.kind === 'device-offline' ? 'device-offline' : 'business-access'
  const items = Array.isArray(report?.items) ? report.items : []
  const causes = Array.isArray(report?.causes) ? report.causes : []
  const runId = String(report?.run_id ?? '')
  const conflict = causes.some(cause => cause?.status === 'conflict')
  const confirmedCause = conflict ? undefined : causes.find(cause => cause?.status === 'confirmed')
  const supportedCause = causes.find(cause => cause?.status === 'supported')
  const rootStatus = rootStatusOf(conflict, confirmedCause, supportedCause, items)
  const rootCause = confirmedCause ?? supportedCause
  const stopStatus = stopStatusOf({ terminal: report?.terminal, stopReason: report?.stop_reason ?? report?.diagnostic_loop?.stop_reason,
    causes, requestCount: report?.request_count, requestLimit: report?.request_limit })
  const { failed, notExecuted, unavailable, noData, inconclusive } = groupedActions(items)
  const gaps = conclusionGaps(report, items)
  const { objects, incidentSummary, impactScope } = conclusionScope(report, kind, items, failed)
  const evidenceRefs = items.map(item => ({ check: item?.check, factId: item?.id, nodeId: item?.node_id, runId: item?.run_id ?? runId,
    evidenceStatus: normalizedStatus(item?.status), actionStatus: item?.execution_status ?? 'unknown',
    observedAt: item?.observed_at ?? null, rawReceiptRefs: item?.raw_receipt_refs ?? [] }))

  const socChannelFailure = items.some(item => /503|认证服务暂不可用|service unavailable/i.test(String(item?.error ?? item?.message ?? '')))
  const { primary, followupFinal } = recommendationsFor(kind, items, objects, gaps, rootStatus, socChannelFailure)
  const escalation = escalationFor(socChannelFailure, unavailable, rootStatus, failed)

  return {
    conclusionVersion: '1.0',
    kind,
    runId,
    currentStatus: labelOf(statusLabels, rootStatus),
    currentStatusCode: rootStatus,
    impactLevel: impactLevel({ scope: impactScope.scope, businessCritical: undefined, durationHours: null, confirmed: rootStatus === 'CONFIRMED' }),
    incidentSummary,
    impactScope,
    rootCause: {
      status: labelOf(statusLabels, rootStatus),
      statusCode: rootStatus,
      title: rootStatus === 'UNKNOWN' ? '根因尚未确认' : rootCause?.title ?? (rootStatus === 'CONFLICT' ? '候选证据冲突，需人工裁决' : '能力不足，无法继续判定'),
      supportingFacts: rootCause?.support?.evidence_ids ?? [],
      contradictingFacts: rootCause?.refutation?.evidence_ids ?? [],
      gaps: gaps.slice(0, 12),
      note: rootStatus === 'UNKNOWN' ? '不以证据不足填充具体根因' : '支持不等于确认；确认需完整确认判据',
    },
    primaryRecommendation: primary,
    followupRecommendations: followupFinal,
    escalation,
    recommendationLifecycle: [primary, ...followupFinal].map(item => ({ recommendationId: item.recommendationId, state: item.state, stateLabel: item.stateLabel })),
    stopStatus: labelOf(stopLabels, stopStatus),
    stopStatusCode: stopStatus,
    verificationMethod: kind === 'device-offline'
      ? '复跑同参数只读诊断，核对同对象候选状态与新增事实来源；不以 SOC 在线标签代替真实响应'
      : '复跑同五元组只读诊断，核对监听/策略/路径候选状态与新增事实来源；不以旁路或静态候选替代直接结论',
    evidenceRefs,
    partialFailures: { failed: failed.map(failureDetails),
      unavailable: unavailable.map(failureDetails),
      notExecuted: notExecuted.map(item => item?.check),
      noData: noData.map(item => item?.check),
      successNoMatch: noData.map(item => item?.check),
      inconclusive: inconclusive.map(item => ({ check: item?.check, status: item?.status, reason: item?.message ?? null })),
      unknownEvidence: inconclusive.map(item => item?.check),
      note: '失败、不可用、未执行、明确无记录/精确空匹配、有数据但证据不足分别保存；任一分类不吞并其他分类（successNoMatch 仅含明确空匹配，兼容保留）' },
    activeProbes: report?.active_probes_executed === false || report?.active_checks_executed === false ? 'NOT_EXECUTED(未执行主动检查)' : 'UNRECORDED(未记录)',
    sideChannelPolicy: { direct: '仅 direct 结论可作为根因依据', corroboration: 'CORROBORATION(旁路佐证)', platformOnly: 'PLATFORM_ONLY(仅平台视角)' },
  }
}

/** 结构化回退摘要：事实校验失败时用它替代 LLM 自由叙述。 */
export function structuredSummary(conclusion) {
  return [
    `当前状态：${conclusion?.currentStatus ?? 'UNKNOWN(未知)'}；影响等级：${conclusion?.impactLevel?.label ?? '—'}；停止状态：${conclusion?.stopStatus ?? '—'}`,
    `故障概况：${conclusion?.incidentSummary ?? '—'}`,
    `当前根因判断：${conclusion?.rootCause?.title ?? '根因尚未确认'}（${conclusion?.rootCause?.status ?? 'UNKNOWN(未知)'}）`,
    `首要建议：${conclusion?.primaryRecommendation?.title ?? '—'}`,
  ].join('\n')
}

function echoScope(conclusion) {
  const scope = conclusion?.impactScope?.objects ?? {}
  const ips = [scope.source, scope.target, scope.asset, scope.observer].filter(Boolean)
  return { scope, ips }
}

function echoObjectViolations(body, scope, ips) {
  const violations = []
  if (ips.length && !ips.some(ip => body.includes(String(ip)))) violations.push('OBJECT_MISSING')
  const foreign = (body.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? []).filter(ip => !ips.includes(ip))
  if (foreign.length) violations.push(`OBJECT_EXTRA:${[...new Set(foreign)].slice(0, 3).join(',')}`)
  if (scope.port !== undefined && !body.includes(String(scope.port))) violations.push('PORT_MISSING')
  if (scope.protocol && !new RegExp(`\\b${scope.protocol}\\b`, 'i').test(body)) violations.push('PROTOCOL_MISSING')
  return violations
}

function echoCauseViolations(body, rootCode) {
  const violations = []
  if (rootCode !== 'CONFIRMED' && /(根因(?:已|是|为)?(?:确认|确定)|已定位根因|确定是)/.test(body)) violations.push('ROOT_OVERCLAIM')
  // 逐处判断：仅当某次“未监听”表述前文没有否定词时才算把无记录当未监听。
  const unNegated = [...body.matchAll(/未监听|没有监听/g)].some(match => {
    const before = body.slice(Math.max(0, (match.index ?? 0) - 10), match.index ?? 0)
    return !/(不等于|不能|不得|并非|不是|非)\s*$/.test(before)
  })
  if (unNegated && rootCode !== 'CONFIRMED') violations.push('NO_RECORD_AS_NOT_LISTENING')
  if (/(旁路|CORROBORATION|PLATFORM_ONLY)/.test(body) && /源端(?:实测|已测)|实测源端/.test(body)) violations.push('SIDECHANNEL_AS_DIRECT')
  if (/(检查完成|已完成检查)/.test(body) && rootCode !== 'CONFIRMED' && /(根因|定位)/.test(body)) violations.push('CHECK_AS_ROOTCAUSE')
  return violations
}

function collectEchoViolations(body, scope, ips, runId, rootCode, statusWord) {
  const violations = echoObjectViolations(body, scope, ips)
  if (runId && !body.includes(runId)) violations.push('RUN_ID_MISSING')
  violations.push(...echoCauseViolations(body, rootCode))
  if (statusWord && !body.includes(statusWord.split('(')[0])) violations.push('ROOT_STATUS_MISSING')
  return violations
}

/** 原生 Guard 接受工具回执中的数值对象、Run ID 与状态。 */
export function guardEchoViolations(conclusion, text) {
  const body = String(text ?? '')
  if (!body.trim()) return ['EMPTY_ECHO']
  const { scope, ips } = echoScope(conclusion)
  const status = conclusion?.rootCause?.status
  return collectEchoViolations(body, scope, ips.map(String), conclusion?.runId && String(conclusion.runId),
    conclusion?.rootCause?.statusCode, status && String(status))
}

/**
 * LLM 回显事实校验：对象、方向、协议端口、Run 号、根因强度、证据状态。
 * 返回违规项；有违规时应回退 structuredSummary。
 */
export function validateEcho(conclusion, text) {
  const body = String(text ?? '')
  if (!body.trim()) return { ok: false, violations: ['EMPTY_ECHO'] }
  const { scope, ips } = echoScope(conclusion)
  const violations = collectEchoViolations(body, scope, ips, conclusion?.runId,
    conclusion?.rootCause?.statusCode, conclusion?.rootCause?.status ?? '')
  return { ok: violations.length === 0, violations, fallback: violations.length ? structuredSummary(conclusion) : null }
}

const faultCheckNames = {
  'unique-endpoints': '对象定位', resolve: '对象定位',
  'source-soc-state': '源 SOC 状态依据', 'target-soc-state': '目标 SOC 状态依据', 'soc-state': 'SOC 状态依据',
  'source-alerts': '源关联告警', 'target-alerts': '目标关联告警', alerts: '关联告警',
  'configuration-path': '配置路径模型', 'current-source-tcp': '当前源端 TCP',
  'application-response': '应用响应', 'target-current-listener': '目标当前监听', 'target-service': '服务与关联日志',
  'current-source-route': '源当前路由', 'current-destination-observation': '目标当前观察',
  'tcp-followup-not-executed': 'TCP 后继检查缺口', 'management-observation': '管理侧观察',
  'collection-capability': '采集适用性', 'collection-binding': '采集绑定',
  'collection-run-state': '采集运行态', 'collection-config': '采集配置',
  'raw-heartbeat': '原始心跳', 'state-synchronization': '状态同步',
  'unknown-management': '管理观察缺口', 'unanswered-observation': '无响应边界',
}

const faultMissing = '未记录'
const faultPresent = value => value !== undefined && value !== null && value !== ''
const isFaultRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const faultRows = value => list(value).filter(isFaultRecord)
const faultEmpty = (escapeHtml, message) => `<p class="empty muted">${escapeHtml(message)}</p>`

export function faultReportText(value, fallback = faultMissing) {
  if (!faultPresent(value)) return fallback
  return typeof value === 'object' ? JSON.stringify(value) : String(value)
}

export function faultCheckName(item) {
  return Object.hasOwn(faultCheckNames, item.check) ? faultCheckNames[item.check] : faultReportText(item.check, '未命名检查')
}

/** 首屏七项：一分钟内判断发生什么、影响哪里、根因到哪一步、现在做什么。 */
function firstFaultScreen(report, e, badge) {
  const c = obj(report.unified_conclusion)
  if (!Object.keys(c).length) return `<section class="card"><h2>首屏结论</h2>${faultEmpty(e, '本报告未包含统一结论对象；请按后续事实与缺口章节阅读，不据此认定根因。')}</section>`
  const root = obj(c.rootCause), impact = obj(c.impactLevel), scope = obj(c.impactScope)
  const primary = obj(c.primaryRecommendation), escalation = obj(c.escalation)
  const card = (no, label, body) => `<article class="pane"><h3>${e(no + '. ' + label)}</h3>${body}</article>`
  return `<section class="card overview" id="first-screen"><div class="row"><h2>首屏结论</h2>${badge(faultReportText(c.stopStatusCode, 'UNKNOWN'))}</div>
    <p class="headline">${e(faultReportText(c.incidentSummary, '未保存故障概况'))}</p>
    <div class="cols">
      ${card(1, '当前状态', `<p><b>${e(faultReportText(c.currentStatus, 'UNKNOWN(未知)'))}</b></p><p class="tiny muted">停止状态：${e(faultReportText(c.stopStatus, '—'))}</p>`)}
      ${card(2, '影响等级', `<p><b>${e(faultReportText(impact.label, '—'))}</b></p><p class="tiny muted">依据：影响范围=${e(faultReportText(impact.basis?.scope, '—'))}，业务重要性=${impact.basis?.businessCritical === true ? '高' : '未确认'}，持续时间=${impact.basis?.durationHours == null ? '未知' : e(impact.basis.durationHours + ' 小时')}。与本条根因置信度分开。</p>`)}
      ${card(3, '故障概况', `<p>${e(faultReportText(c.incidentSummary, '未保存'))}</p>`)}
      ${card(4, '影响范围', `<p>${e(faultReportText(scope.text, '未确认影响范围'))}</p><p class="tiny muted">${e(faultReportText(scope.boundary, '边界未声明'))}</p>`)}
      ${card(5, '当前根因判断', `<p><b>${e(faultReportText(root.title, '根因尚未确认'))}</b> ${badge(faultReportText(root.statusCode, 'UNKNOWN'))}</p><p class="tiny muted">支持事实 ${Array.isArray(root.supportingFacts) ? root.supportingFacts.length : 0} 项 · 反驳事实 ${Array.isArray(root.contradictingFacts) ? root.contradictingFacts.length : 0} 项 · 缺口 ${Array.isArray(root.gaps) ? root.gaps.length : 0} 项。${e(faultReportText(root.note, ''))}</p>`)}
      ${card(6, '首要建议', `<p><b>${e(faultReportText(primary.title, '未保存建议'))}</b>（${e(faultReportText(primary.category, '—'))}）</p><p class="tiny muted">责任方：${e(faultReportText(primary.owner, '—'))} · 状态：${e(faultReportText(primary.stateLabel, '—'))}<br>前置：${e((primary.prerequisites ?? []).join('；') || '—')}<br>授权：${e(faultReportText(primary.authorization, '—'))}<br>完成标准：${e(faultReportText(primary.completionCriteria, '—'))}<br>复验：${e(faultReportText(primary.verificationMethod, '—'))}</p>`)}
      ${card(7, '升级条件', `<p>${escalation.required === true ? `需要升级：${e(faultReportText(escalation.to, '二线'))}` : '当前无需升级'}</p><p class="tiny muted">触发：${e(faultReportText(escalation.trigger, '—'))}<br>条件：${e((escalation.conditions ?? []).join('；') || '—')}</p>`)}
    </div>
    <p class="tiny muted">根因状态非 CONFIRMED 时不使用“已确认根因”表述；无记录不写作未监听，旁路不作为源端实测，检查完成不等于根因确认。</p></section>`
}

/** 第二层：两端状态、连通、监听/防火墙、路径策略、日志告警、旁路佐证、时间窗、候选状态。 */
function faultEvidenceLayer(report, e, badge) {
  const c = obj(report.unified_conclusion)
  const evidence = faultRows(report.items)
  const rows = evidence.map(item => `<tr><td>${e(faultCheckName(item))}</td><td>${badge(item.status)}</td><td>${e(faultReportText(item.execution_status, 'unknown'))}</td><td>${e(faultReportText(item.observed_at, '未取得可核观测时间'))}</td><td>${e(faultReportText(item.source_query_window?.scope ?? '—'))}</td></tr>`).join('')
  const side = faultRows(report.side_channels)
  const sideBlock = side.length
    ? side.map(item => `<article class="pane"><strong>${e(faultReportText(item.label, '旁路'))}</strong> ${badge(item.channel === 'PLATFORM_ONLY' ? 'PLATFORM_ONLY' : 'CORROBORATION')}<p>${e(faultReportText(item.summary, ''))}</p></article>`).join('')
    : faultEmpty(e, '本次未取得旁路佐证；旁路缺失不影响直接结论，也不得用其他视角替代直接链路判断。')
  const candidates = faultRows(report.causes).map(cause => `<tr><td>${e(faultReportText(cause.title, cause.id))}</td><td>${badge(cause.status)}</td><td>${e((cause.support?.evidence_ids ?? []).length + ' / ' + (cause.refutation?.evidence_ids ?? []).length)}</td></tr>`).join('')
  return `<section class="card"><h2>分层核对（第二层）</h2>
    <div class="pane"><h3>直接检查状态与时间窗</h3><table><thead><tr><th>检查</th><th>证据状态</th><th>动作状态</th><th>观测时间</th><th>来源窗口</th></tr></thead><tbody>${rows || `<tr><td colspan="5">未保存检查事实</td></tr>`}</tbody></table>
      <p class="tiny muted">动作状态与证据状态分开保存：TIMEOUT/失败/部分结果可以与成功证据同时存在，不互相覆盖。</p></div>
    <div class="pane"><h3>候选状态</h3><table><thead><tr><th>候选</th><th>状态</th><th>支持/反驳</th></tr></thead><tbody>${candidates || `<tr><td colspan="3">未保存候选</td></tr>`}</tbody></table></div>
    <div class="pane"><h3>旁路佐证分区</h3><p class="tiny muted">直接链路（A-B）与旁路（A-C/B-C）分区呈现；CORROBORATION(旁路佐证) 只能旁证，PLATFORM_ONLY(仅平台视角) 不代表源端实测，均不得替代直接结论。</p>${sideBlock}</div>
    <div class="pane"><h3>建议清单</h3>${[obj(c.primaryRecommendation), ...faultRows(c.followupRecommendations)].filter(item => Object.keys(item).length).map(item => `<article class="pane"><strong>${e(faultReportText(item.recommendationId, '—'))} ${e(faultReportText(item.title, ''))}</strong> ${badge(item.state ?? 'PENDING')}<p class="tiny muted">${e(faultReportText(item.category, ''))} · 责任方 ${e(faultReportText(item.owner, '—'))} · 授权 ${e(faultReportText(item.authorization, '—'))} · 风险 ${e(faultReportText(item.risk, '—'))}</p></article>`).join('') || faultEmpty(e, '未保存建议')}</div>
    <div class="pane"><h3>部分失败与未覆盖</h3>${(() => {
      const label = list => (list ?? []).map(item => typeof item === 'string' ? item : String(item?.check ?? '未命名检查')).join('、') || '无'
      const pf = c.partialFailures ?? {}
      return `<p>失败：${e(label(pf.failed))}<br>能力不可用：${e(label(pf.unavailable))}<br>未执行：${e(label(pf.notExecuted))}<br>无记录/成功无精确匹配：${e(label(pf.noData))}<br>有数据但证据不足：${e(label(pf.unknownEvidence))}</p>`
    })()}<p class="tiny muted">保留未执行、未配置、不支持、权限失败、超时、部分结果与查询无匹配的具体原因；不以空结果推断正常。</p></div></section>`
}

/** 交互页和全量打印页共用故障结论及证据分区。 */
export function buildFaultReportSections(report, escapeHtml, badge) {
  return { firstScreen: firstFaultScreen(report, escapeHtml, badge), evidenceLayer: faultEvidenceLayer(report, escapeHtml, badge) }
}

const faultUncertain = new Set(['unknown', 'unavailable', 'failed', 'partial', 'incomplete'])

function createFaultView({ escapeHtml: e, statusLabel, statusTone }) {
  return {
    e,
    empty: message => faultEmpty(e, message),
    pair: (label, value) => `<dt>${e(label)}</dt><dd>${e(faultReportText(value))}</dd>`,
    safeJson: value => `<pre>${e(safeEvidenceJson(value))}</pre>`,
    badge(value) {
      const tone = statusTone(value)
      const style = tone === 'warning' ? 'warn' : tone === 'danger' ? 'danger' : tone === 'normal' ? 'normal' : 'neutral'
      return `<span class="pill ${style}">${e(faultPresent(value) ? statusLabel(value) : faultMissing)}</span>`
    },
  }
}

function faultEndpoint(value) {
  if (!isFaultRecord(value)) return faultMissing
  const parts = [faultPresent(value.ip) ? `IP ${faultReportText(value.ip)}` : '', faultPresent(value.assetId) ? `资产 ${faultReportText(value.assetId)}` : '', faultPresent(value.hostname) ? faultReportText(value.hostname) : ''].filter(Boolean)
  return parts.length ? parts.join(' · ') : faultMissing
}
function faultEvidenceButton(view, evidence, label = '查看安全证据') {
  const { e } = view
  return `<button type="button" class="link" data-show-evidence="${e(evidence.id)}" aria-haspopup="dialog">${e(label)}</button>`
}
function faultReceiptRefs(view, item) {
  const { e, empty } = view
  const refs = faultRows(item.raw_receipt_refs)
  if (!refs.length) return empty('未保存回执引用；不能据此推断未发生查询或查询成功。')
  return `<ul class="tiny">${refs.map(ref => `<li>运行：${e(faultReportText(ref.run_id))} · 节点：${e(faultReportText(ref.node_id))} · 回执：${e(faultReportText(ref.receipt_id))}</li>`).join('')}</ul>`
}
function faultExecutionPoint(value) {
  if (!isFaultRecord(value)) return faultReportText(value)
  const kinds = { SOC_READONLY: 'SOC 只读查询', PLATFORM_ANALYSIS: '平台分析' }
  const kind = Object.hasOwn(kinds, value.kind) ? kinds[value.kind] : faultReportText(value.kind)
  const services = Array.isArray(value.services) ? value.services.map((entry) => faultReportText(entry)).join('、') : ''
  return `${kind}${services ? ` · 来源服务：${services}` : ''}`
}
function faultExecution(view, item) {
  const { e, badge } = view
  const saved = faultPresent(item.execution_status) ? badge(item.execution_status) : e(faultMissing)
  const declared = item.executed === false ? '明确记录：未执行' : item.executed === true ? '明确记录：已执行；不代表已完成或业务正常' : '是否执行：未记录'
  return `${saved}<div class="tiny muted">${e(declared)}</div>`
}
function faultSummary(item) {
  for (const key of ['message', 'reason', 'error']) if (faultPresent(item[key])) return faultReportText(item[key])
  if (item.check === 'resolve' && isFaultRecord(item.exact_matches)) return `设备精确匹配数：${faultReportText(item.exact_matches.asset)}；观察源精确匹配数：${faultReportText(item.exact_matches.observer)}。不据候选数推断设备状态。`
  if (faultPresent(item.online) || faultPresent(item.reported_state)) return `SOC 原状态：${faultReportText(item.reported_state ?? item.online)}；依据：${faultReportText(item.onlineBasis)}。不等于本次真实响应或业务正常。`
  if (['alerts', 'source-alerts', 'target-alerts'].includes(item.check)) return `已存快照声明：告警组 ${faultReportText(item.totalGroups)}，告警条数 ${faultReportText(item.totalAlerts)}；完整性声明：${item.complete === true ? '已记录完整' : item.complete === false ? '不完整' : faultMissing}。告警事实不直接确定根因，空结果不排除故障。`
  if (item.check === 'configuration-path') return '已有配置模型证据；不是本次真实业务路径、当前连接结果或故障因果链。'
  if (item.executed === false) return '本项明确未执行；缺失结果不解释为正常。'
  return '仅保留本项已保存事实；未记录独立摘要，不生成新判断。'
}
function faultFactDetail(view, evidence) {
  const { e, badge, pair, safeJson } = view
  const { item, index } = evidence
  return `<article class="pane evidence-record"><h3>${e(`证据 ${index + 1} · ${faultCheckName(item)}`)}</h3>
    <p>已存事实状态：${badge(item.status)}；业务结果：${e(faultReportText(item.business_result))}</p>
    <dl class="kv">${pair('检查标识', item.check)}${pair('节点标识', item.node_id ?? item.id)}${pair('原运行', item.run_id)}${pair('记录时间（非源观测时间）', item.recorded_at)}${pair('源观测时间', item.observed_at)}${pair('源时区', item.source_timezone)}${pair('执行点', faultExecutionPoint(item.execution_point))}</dl>
    <div>执行状态：${faultExecution(view, item)}</div><p>${e(faultSummary(item))}</p>
    <h4>已保存证据引用</h4>${faultReceiptRefs(view, item)}
    <p class="tiny muted">以下为保守已知字段的安全投影，非完整原始工具响应；未知字段、原始页与凭据不公开。记录时间、查询窗口和来源状态时间不替代本项源观测时间。</p>${safeJson(item)}</article>`
}
function faultFactCards(view, evidence) {
  const { e, badge, empty } = view
  if (!evidence.length) return empty('尚无已保存检查事实；没有事实不表示没有故障。')
  return `<div class="grid">${evidence.map(entry => `<article class="pane"><div class="row"><h3>${e(`证据 ${entry.index + 1} · ${faultCheckName(entry.item)}`)}</h3>${badge(entry.item.status)}</div><p>${e(faultSummary(entry.item))}</p><p class="tiny muted">源观测：${e(faultReportText(entry.item.observed_at))} · 源时区：${e(faultReportText(entry.item.source_timezone))}<br>记录：${e(faultReportText(entry.item.recorded_at))}（非源观测时间）</p>${faultEvidenceButton(view, entry)}</article>`).join('')}</div>`
}
function faultProcessTable(view, evidence, interactive) {
  const { e, badge, empty } = view
  if (!evidence.length) return empty('未保存检查点记录；不能把流程定义当成本次已执行过程。')
  return `<div class="table-wrap"><table><thead><tr><th>真实检查点 / 执行点</th><th>执行状态</th><th>已存事实状态 / 业务结果</th><th>时间边界</th><th>事实说明 / 引用</th></tr></thead><tbody>${evidence.map(entry => {
    const item = entry.item
    return `<tr><td><strong>${e(faultCheckName(item))}</strong><div class="tiny muted">检查：${e(faultReportText(item.check))}<br>节点：${e(faultReportText(item.node_id ?? item.id))}<br>执行点：${e(faultExecutionPoint(item.execution_point))}</div></td>
      <td>${faultExecution(view, item)}</td><td>${badge(item.status)}<p class="tiny">业务结果：${e(faultReportText(item.business_result))}</p></td>
      <td class="tiny">源观测：${e(faultReportText(item.observed_at))}<br>源时区：${e(faultReportText(item.source_timezone))}<br>记录：${e(faultReportText(item.recorded_at))}<br><span class="muted">记录时间不代表观测时间</span></td>
      <td><p>${e(faultSummary(item))}</p>${interactive ? faultEvidenceButton(view, entry, '查看已保存检查证据') : faultReceiptRefs(view, item)}</td></tr>`
  }).join('')}</tbody></table></div>`
}
function faultSavedEntries(view, value, absent) {
  const { e, badge, empty, safeJson } = view
  if (!Array.isArray(value)) return empty(absent)
  if (!value.length) return empty('已保存列表为空；不代表范围外不存在相关记录。')
  return `<div class="grid">${value.map((entry, index) => {
    if (!isFaultRecord(entry)) return `<article class="pane"><h3>${e(`已存条目 ${index + 1}`)}</h3><p>${e(faultReportText(entry))}</p></article>`
    return `<article class="pane"><div class="row"><h3>${e(faultReportText(entry.title ?? entry.name, `已存条目 ${index + 1}`))}</h3>${faultPresent(entry.status) ? badge(entry.status) : ''}</div>${faultPresent(entry.description ?? entry.message) ? `<p>${e(faultReportText(entry.description ?? entry.message))}</p>` : ''}${safeJson(entry)}</article>`
  }).join('')}</div>`
}
function faultRenderScope(view, report) {
  const { e, pair, empty } = view
  const input = obj(report.input), scope = obj(report.scope)
  const business = report.kind === 'business-access'
  const objectRows = business
    ? pair('请求源', faultEndpoint(input.source)) + pair('请求目标', faultEndpoint(input.target)) + pair('已存范围源', faultEndpoint(scope.source)) + pair('已存范围目标', faultEndpoint(scope.target))
    : pair('请求设备', faultEndpoint(input.asset)) + pair('请求观察源', faultEndpoint(input.observer)) + pair('已存范围设备', faultEndpoint(scope.asset)) + pair('已存范围观察源', faultEndpoint(scope.observer))
  const savedPath = report.report_path ?? report.saved_path
  return `<section class="pane"><h3>本次真实对象与范围</h3><dl class="kv">${objectRows}${pair('协议', input.protocol)}${pair('端口', input.port)}${pair('查询窗口起点（非源观测）', input.from)}${pair('查询窗口终点（非源观测）', input.to)}${pair('范围冻结时间（非源观测）', scope.frozen_at)}${pair('原运行', report.run_id)}</dl><p class="tiny muted">请求对象与已存范围分别列示；scope 可在对象定位前保存，仅有范围字段不证明已唯一解析，核实依据见对象定位事实。不扩大到 NAT 候选、其他源或其他端口。</p><h4>已存报告保存路径</h4>${faultPresent(savedPath) ? `<p>${e(faultReportText(savedPath))}</p>` : empty('未记录报告保存路径；不从运行编号、附件名或检查节点路径推测。')}</section>`
}
function faultBoundaries(view, report) {
  const { e } = view
  const probes = report.active_checks_executed ?? report.active_probes_executed
  const active = probes === false ? '明确记录：本次未执行主动检查（只读）。' : probes === true ? '已存字段声明执行过主动检查；具体范围与结果只以对应已存证据为准。' : '是否执行主动检查：未记录。'
  return `<section class="pane"><h3>诊断边界</h3><p>${e(faultReportText(report.message, '未保存独立诊断总结；本报告不生成新结论。'))}</p><p class="alert warn">支持条件不是确认根因；未知不是反驳。SOC 在线不代表业务正常，无响应不直接判断断电，配置模型不代表本次实际响应。</p><p>${e(active)}</p><p class="tiny muted">只整理当前已保存结果，不发起查询、重新诊断、主动探测或修复；未保存恢复验收记录时不显示恢复通过。</p></section>`
}
function faultBusinessPaths(view, report) {
  const paths = report.business_paths
  return `<section class="pane"><h3>已保存业务访问路径与涉及设备</h3><p class="tiny muted">仅按已保存结构展开；顺序或连接不代表因果，不从组合流程图推导业务路径。</p>${faultSavedEntries(view, paths, '未保存结构化业务路径及设备顺序；不以流程图、节点执行路径或配置模型补造。')}</section>`
}
function faultChains(view, report) {
  const { empty, safeJson } = view
  const topology = report.topology
  const topologyHtml = isFaultRecord(topology)
    ? `<p class="tiny muted">仅呈现已存拓扑；可用性、完整性、陈旧性和观测时间沿原记录，不重新判断。</p>${safeJson(topology)}`
    : Array.isArray(topology) ? faultSavedEntries(view, topology, '') : empty('未保存结构化拓扑关系；不能把工作流连线或配置查询结果当作本次真实业务拓扑。')
  return `<div class="cols"><section class="pane"><h3>故障链与关联分析</h3><p class="tiny muted">共现、支持条件与拓扑相连均不能单独确认因果。</p>${faultSavedEntries(view, report.fault_chains, '未保存结构化故障链或共因结论；不据执行先后、流程连线或相同状态生成故障链。')}</section><section class="pane"><h3>本次保存的拓扑关系</h3>${topologyHtml}</section></div>${faultBusinessPaths(view, report)}`
}
function faultCauseSide(view, label, value) {
  const { e, badge, empty, safeJson } = view
  const block = obj(value)
  return `<section class="pane"><div class="row"><h4>${e(label)}</h4>${faultPresent(block.status) ? badge(block.status) : ''}</div><p class="tiny muted">仅展示已存条件与结果，不重算条件真假；缺失或未知不解释为反驳，不把支持升级为确认。</p>${faultPresent(value) && !(Array.isArray(value) && value.length === 0) ? safeJson(value) : empty('未保存本侧结构化条件或判断；不从空值推断成立、不成立或根因。')}</section>`
}
function faultCauseDetail(view, cause, index) {
  const { e, badge, safeJson } = view
  return `<article class="pane"><div class="row"><h3>${e(faultReportText(cause.title ?? cause.name, `已存候选原因 ${index + 1}`))}</h3>${badge(cause.status)}</div>
    ${faultPresent(cause.message) ? `<p>${e(faultReportText(cause.message))}</p>` : ''}
    <p class="tiny muted">此为已存候选原因及其原判断，不是报告新确认的根因。</p><div class="cols">${faultCauseSide(view, '支持条件', cause.support ?? cause.support_conditions)}${faultCauseSide(view, '反驳条件', cause.refutation ?? cause.rebuttal ?? cause.rebuttal_conditions)}</div>
    <h4>本原因完整安全判断记录</h4>${safeJson(cause)}</article>`
}
function faultCauses(view, report, interactive) {
  const { e, empty } = view
  const saved = faultRows(report.causes).filter(cause => [cause.id, cause.title, cause.name].some(value => typeof value === 'string' && value.trim() !== '' || typeof value === 'number' && Number.isFinite(value)))
  if (!saved.length) return `<section class="pane"><h3>已保存候选原因 / 判断依据</h3>${empty('未保存真实结构化 causes；不生成原因选择器、候选原因、支持反驳结果或根因结论。')}</section>`
  const notice = '<p class="alert warn">只复现已保存判断：支持不等于确认根因，未知不等于反驳；不以候选原因数量替代现象或附加异常数量。</p>'
  if (!interactive) return `${notice}${saved.map((cause, index) => faultCauseDetail(view, cause, index)).join('')}`
  return `<section class="pane"><h3>已保存候选原因与判断依据</h3>${notice}<div class="cols"><div role="tablist" aria-label="已保存候选原因" aria-orientation="vertical">${saved.map((cause, index) => `<button type="button" class="tab${index === 0 ? ' active' : ''}" data-cause-select="cause-${e(index)}" id="cause-select-${e(index)}" role="tab" aria-controls="cause-panel-${e(index)}" aria-selected="${index === 0 ? 'true' : 'false'}" tabindex="${index === 0 ? '0' : '-1'}">${e(faultReportText(cause.title ?? cause.name, `已存候选原因 ${index + 1}`))}</button>`).join('')}</div><div>${saved.map((cause, index) => `<section data-cause-panel="cause-${e(index)}" id="cause-panel-${e(index)}" role="tabpanel" aria-labelledby="cause-select-${e(index)}"${index === 0 ? '' : ' hidden'}>${faultCauseDetail(view, cause, index)}</section>`).join('')}</div></div></section>`
}
function faultClosure(view, report) {
  const { e, empty } = view
  const acceptance = faultRows(report.acceptance_records)
  return `<div class="cols"><section class="pane"><h3>已保存处置记录</h3>${faultSavedEntries(view, report.actions, '未保存结构化处置记录；不展示演示操作、自动修复或已完成处置。')}</section>
    <section class="pane"><h3>已保存恢复验收记录</h3>${acceptance.length ? `<p class="tiny muted">以下为原记录，不由检查完成、在线标签或候选原因状态推断验收通过。</p>${faultSavedEntries(view, acceptance, '')}` : empty('未保存恢复验收记录；业务是否恢复未验证，不显示验收通过。')}</section></div>
    <section class="pane"><h3>已存后续建议（不表示已执行）</h3>${faultSavedEntries(view, report.recommendations, '未保存结构化后续建议；本报告不新增诊断或处置建议。')}${faultPresent(report.next_check) ? `<p><strong>已存下一步：</strong>${e(faultReportText(report.next_check))}</p>` : ''}${faultPresent(report.recovery) ? `<p><strong>已存运行恢复说明（不是业务恢复验收）：</strong>${e(faultReportText(report.recovery))}</p>` : ''}</section>`
}
function faultGaps(view, report, evidence) {
  const { e, badge, empty, safeJson } = view
  const rootGaps = Array.isArray(report.gaps) ? report.gaps : []
  const itemGaps = evidence.filter(entry => (Array.isArray(entry.item.gaps) && entry.item.gaps.length) || faultUncertain.has(entry.item.status))
  return `<section class="pane"><h3>已保存缺口与适用边界</h3>${rootGaps.length ? `<h4>运行缺口</h4>${safeJson(rootGaps)}` : empty('未保存额外运行缺口；不等于全部检查已完成或业务正常。')}
    ${itemGaps.length ? `<h4>检查点缺口 / 未知状态</h4>${itemGaps.map(entry => `<article class="pane"><strong>${e(faultCheckName(entry.item))}</strong> ${badge(entry.item.status)}<p>${e(faultSummary(entry.item))}</p>${Array.isArray(entry.item.gaps) && entry.item.gaps.length ? safeJson(entry.item.gaps) : ''}</article>`).join('')}` : empty('没有其他已保存的检查点缺口记录；本报告不据此证明无缺口。')}
    <p class="tiny muted">未执行、查询失败、部分结果、未知状态分别保留；不将缺字段解释为零、正常、不适用或已反驳。上游未保留的观测时间、时区、验收和因果关系均无法由报告补齐。</p></section>`
}
function faultSafeSources(view, report, evidence, includeSnapshot) {
  const { empty, safeJson } = view
  const references = evidence.map(entry => ({ check: entry.item.check, id: entry.item.id, node_id: entry.item.node_id, run_id: entry.item.run_id,
    recorded_at: entry.item.recorded_at, observed_at: entry.item.observed_at, source_timezone: entry.item.source_timezone,
    execution_point: entry.item.execution_point, raw_receipt_refs: entry.item.raw_receipt_refs }))
  return `<section class="pane"><h3>安全来源与可追溯引用</h3><p>以下仅为安全投影及已保存引用，不是完整原始响应。原始工具载荷、原始页、请求头及未声明字段不公开；引用保留不表示来源已独立核实。</p>
    ${references.length ? safeJson(references) : empty('未保存可展示的检查来源引用。')}
    ${Array.isArray(report.source_appendix) && report.source_appendix.length ? `<h4>已存安全来源附录</h4>${faultSavedEntries(view, report.source_appendix, '')}` : empty('未保存额外结构化安全来源附录；不补造存储路径、快照摘要或来源记录。')}
    ${includeSnapshot ? `<h4>本次完整安全投影</h4><p class="tiny muted">“完整”只指本报告获准展示的已知字段全量；不是完整上游回执，也不是原始响应摘要证明。</p>${safeJson(report)}` : ''}</section>`
}
function faultPrintChapter(view, number, title, content) {
  const { e } = view
  return `<section class="card print-chapter"><h2>${e(`${number}. ${title}`)}</h2>${content}</section>`
}

/** 只整理已保存安全事实；不修改输入、不执行诊断、不生成根因或恢复结论。 */
export function buildFaultDocument(safeReport, formatting) {
  const report = obj(safeReport)
  const view = createFaultView(formatting)
  const { e, badge, empty } = view
  const evidence = faultRows(report.items).map((item, index) => ({ id: `fact-${index}`, item, index }))
  const title = report.kind === 'business-access' ? '业务访问故障排查报告' : report.kind === 'device-offline' ? '设备不在线故障排查报告' : '故障排查报告'
  const symptomContent = `<h2>故障现象与事实证据</h2><p class="muted">先看已存报障与真实对象，再看证据和原判断；不按检查结果新建故障现象。</p><section class="pane"><h3>已保存故障现象</h3>${faultSavedEntries(view, report.symptoms, '未保存独立结构化故障现象；本次排查类型和请求对象不替代用户原始报障描述。')}</section><section class="pane"><h3>独立附加异常</h3>${faultSavedEntries(view, report.additional_anomalies, '未保存独立附加异常；不把告警条数、检查点或候选原因数量当附加异常数。')}</section><div class="cols">${faultRenderScope(view, report)}${faultBoundaries(view, report)}</div>${faultBusinessPaths(view, report)}<section class="pane"><h3>本次已存事实证据</h3>${faultFactCards(view, evidence)}</section>${faultCauses(view, report, true)}`
  const chainContent = `<h2>故障链与关联分析</h2>${faultChains(view, report)}`
  const processContent = `<h2>排查过程与证据审计</h2><p class="muted">执行状态、已存事实状态、业务结果、源观测时间与记录时间分开呈现。未保存的执行状态不从检查记录存在与否推断。</p>${faultProcessTable(view, evidence, true)}${faultGaps(view, report, evidence)}<details class="pane"><summary>完整安全证据与来源附录</summary><p class="tiny muted">逐项安全证据可通过“查看已保存检查证据”离线打开；以下附录不含完整原始响应。</p>${faultSafeSources(view, report, evidence, true)}</details>`
  const closureContent = `<h2>处置与恢复验收</h2>${faultClosure(view, report)}`
  const { firstScreen, evidenceLayer } = buildFaultReportSections(report, e, badge)
  const tabs = [
    { key: 'first', label: '① 首屏结论', content: firstScreen },
    { key: 'layers', label: '② 分层核对', content: evidenceLayer },
    { key: 'symptoms', label: '③ 故障现象', content: symptomContent },
    { key: 'chains', label: '④ 故障链与关联', content: chainContent },
    { key: 'process', label: '⑤ 排查过程', content: processContent },
    { key: 'closure', label: '⑥ 处置与恢复', content: closureContent },
  ]
  const content = `<section class="card"><div class="tabs" role="tablist" aria-label="故障报告页签">${tabs.map((tab, index) => `<button type="button" class="tab${index === 0 ? ' active' : ''}" data-tab="${e(tab.key)}" id="tab-${e(tab.key)}" role="tab" aria-controls="view-${e(tab.key)}" aria-selected="${index === 0 ? 'true' : 'false'}" tabindex="${index === 0 ? '0' : '-1'}">${e(tab.label)}</button>`).join('')}</div>${tabs.map((tab, index) => `<section data-view="${e(tab.key)}" id="view-${e(tab.key)}" role="tabpanel" aria-labelledby="tab-${e(tab.key)}" tabindex="0"${index === 0 ? '' : ' hidden'}>${tab.content}</section>`).join('')}</section>${evidence.map(entry => `<template id="evidence-content-${e(entry.id)}">${faultFactDetail(view, entry)}</template>`).join('')}`
  const printContent = `${firstScreen}${evidenceLayer}${faultPrintChapter(view, 1, '现象', `<section class="pane"><h3>已保存故障现象</h3>${faultSavedEntries(view, report.symptoms, '未保存独立结构化故障现象；不补造原始报障。')}</section><section class="pane"><h3>附加异常</h3>${faultSavedEntries(view, report.additional_anomalies, '未保存独立附加异常；不以原因或告警数替代。')}</section>${faultRenderScope(view, report)}${faultBoundaries(view, report)}`)}
    ${faultPrintChapter(view, 2, '链路', faultChains(view, report))}
    ${faultPrintChapter(view, 3, '过程', faultProcessTable(view, evidence, false))}
    ${faultPrintChapter(view, 4, '处置恢复', faultClosure(view, report))}
    ${faultPrintChapter(view, 5, '完整判断依据', faultCauses(view, report, false))}
    ${faultPrintChapter(view, 6, '完整安全证据', `<p class="tiny muted">以下全量展开本报告的全部安全事实；不是未裁剪上游响应。</p>${evidence.length ? evidence.map(entry => faultFactDetail(view, entry)).join('') : empty('没有已保存事实证据；不补造采集结果。')}`)}
    ${faultPrintChapter(view, 7, '缺口边界', `${faultGaps(view, report, evidence)}${faultBoundaries(view, report)}`)}
    ${faultPrintChapter(view, 8, '安全来源附录', faultSafeSources(view, report, evidence, true))}`
  return { kind: 'fault', title, subtitle: '只读已存事实 · 支持不等于根因 · 未知不等于反驳 · 恢复验收独立记录',
    runId: faultReportText(report.run_id), generatedAt: faultReportText(report.generated_at), snapshot: report, content, printContent, interaction: 'fault' }
}
