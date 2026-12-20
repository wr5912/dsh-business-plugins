import { canWriteWorkspace, workspaceToolDenial } from './workspace-boundary.mjs'
import { POLICY_COMPOSITION, permanentlyDeniedToolNames } from './security-operations-roles.mjs'
import { createResponsePlanningGate } from './response-plan-contract.mjs'

const permanentlyDenied = new Set(permanentlyDeniedToolNames)
const emptyTools = Object.freeze([])
const exampleRun = /^run-00000000-0000-[04]000-[08]000-000000000000$/iu
const compositionRead = /^mcp__(?:inspection|troubleshooting)-compositions__get_composition_(?:run|artifact|details)$/u
const inventoryRecovery = /^mcp__policy-response(?:-acceptance)?__|^mcp__troubleshooting-compositions__diagnose_/u
const previousFault = /^(?:请)?\s*(?:继续(?:排查|排故|诊断|查)?|我先从哪里查|现在查到什么了)[。？?!！\s]*$/u

export const isRecord = value => typeof value === 'object' && value !== null && !Array.isArray(value)

export function delegationDepth(agent) {
  const value = agent?.session?.header?.delegationDepth
  return Number.isSafeInteger(value) && value >= 0 ? value : 0
}

export function currentTurn(agent, accepts = event => ['user', 'schedule'].includes(event.data?.source?.kind)) {
  const events = agent?.session?.snapshotEvents?.() ?? []
  const boundary = events.findLast(event => event.type === 'turn/start' || event.type === 'turn/end')
  const user = events.findLast(event => event.type === 'user/message' && accepts(event))
  if (boundary?.type === 'turn/start' && typeof user?.data?.id === 'string' && user.seq > boundary.seq) {
    return { events, boundary, user }
  }
}

export const activeUserTurn = agent => currentTurn(agent, event => event.data?.source?.kind === 'user')
export const userText = event => event?.data?.content?.filter(part => part.type === 'text').map(part => part.text).join('\n') ?? ''

export function nativeMessageText(message) {
  const content = message?.content
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return ''
  return content.filter(block => block?.type === 'text' && typeof block.text === 'string').map(block => block.text).join('')
}

export function visibleRoleTools(routes) {
  const root = Object.freeze([
    ...routes.resources, ...routes.workspace, ...routes.attachment, ...routes.assetOnboarding,
    ...routes.crossModuleEvidence, ...routes.readonly, ...routes.policyResponse, ...routes.schedule,
    ...routes.inspection, ...routes.troubleshooting, ...routes.threatAnalysis, ...routes.delegates,
  ])
  const child = Object.freeze([...routes.resources, ...routes.faultAnalysis])
  return depth => depth === 0 ? root : depth === 1 ? child : emptyTools
}

function pathQueryDenial(exec, { deviceOfflineRequest, offlinePathEndpoints }) {
  const turn = activeUserTurn(exec.agent)
  const request = userText(turn?.user)
  const continuation = previousFault.test(request)
  const previous = continuation && turn?.events.findLast(event =>
    event.seq < turn.boundary.seq && event.type === 'user/message' && event.data?.source?.kind === 'user')
  const original = continuation ? userText(previous) : request
  if (!deviceOfflineRequest(original)) return
  const { source, target } = offlinePathEndpoints(original)
  if (!source || exec.arguments?.srcIp !== source) return '未核实路径查询的源端，请使用离线诊断中有证据的观察点'
  if (!target || exec.arguments?.dstIp !== target) return '路径查询的目的端与所指设备不一致'
}

function requestDenial(exec, tool, intent) {
  if (!exec.parent && compositionRead.test(tool) && exampleRun.test(exec.arguments?.run_id ?? exec.arguments?.runId ?? '')) {
    return '请使用本会话真实运行的标识，示例运行标识不能用于回查'
  }
  if (tool === 'mcp__soc-readonly__get_graph_path_query' || tool === 'mcp__sec-ops__get_graph_path_query') {
    return pathQueryDenial(exec, intent)
  }
  if (!exec.parent && /^mcp__(?:inspection|troubleshooting)-compositions__get_composition_artifact$/u.test(tool)
    && /^(?:report|chat|details)(?:\.(?:html|json))?$/iu.test(exec.arguments?.artifactId ?? '')) {
    return '完整报告请用 export_security_report 交付同一 Run。核对具体事实时按真实节点分页读取明细'
  }
  if (inventoryRecovery.test(tool) && intent.asksForRecoveryCandidates(userText(activeUserTurn(exec.agent)?.user))) {
    return '恢复候选需要同一异常连接的真实现状与时间证据。当前轮仅允许只读核对连接事实'
  }
}

function scheduleDenial(exec, tool, depth, { inspectionIntent, isOrdinaryRoutine }) {
  if (depth !== 0) return '自动化任务只允许主 Agent 调用'
  if (tool !== 'schedule_create' && tool !== 'schedule_create_interval') return
  const turn = activeUserTurn(exec.agent)
  if (tool === 'schedule_create_interval' && !turn) return '创建固定间隔任务需要当前轮的人工请求'
  const request = userText(turn?.user)
  if (isOrdinaryRoutine(request)) return '本轮要求即时常规巡检，不能创建定时任务'
  const intent = inspectionIntent(request)
  if (intent === 'results' || /巡检|业务互联/u.test(request) && intent === 'preview') {
    return '本轮仅允许读取已有巡检结果、预览、咨询或取消，不能创建定时任务'
  }
}

function roleDenials(routes, responseTool) {
  return new Map([
    ...routes.attachment.map(tool => [tool, '附件读取工具只允许主 Agent 调用']),
    ...routes.troubleshooting.map(tool => [tool, '故障只读组合及原结果查询只能由主 Agent 调用']),
    ...routes.readonly.map(tool => [tool, '简单事实查询由主 Agent 直接办理']),
    ...routes.assetOnboarding.map(tool => [tool, '资产纳管只允许主 Agent 调用']),
    ...routes.crossModuleEvidence.filter(tool => tool !== responseTool).map(tool => [tool, '跨模块会话证据只允许主 Agent 读取']),
    ['show_ui', '业务HTML与设备状态面板仅由主 Agent 发起'],
    ['inspect_device_status', '业务HTML与设备状态面板仅由主 Agent 发起'],
    ['ask_user_question', '原生用户提问仅由主 Agent 发起'],
    ['skill', '角色子 Agent 不得加载额外 Skill 扩大能力'],
  ])
}

function inspectionDenial(checks) {
  return (exec, depth, tool) => {
    if (depth !== 0) return '巡检工具只能由主 Agent 调用'
    if (tool.startsWith('mcp__inspection-compositions__inspection_') && !checks.trustedRuntime(exec, 'inspection')) {
      return '巡检工具未通过运行插件校验，请核对当前实例的插件版本和加载状态'
    }
  }
}

function managedAssetDenial(checks) {
  return (exec, depth, tool) => {
    if (tool === 'mcp__asset-management__discover_assets' && depth === 0 && checks.discoveryAdmission(exec)) return
    return '资产管理分组接口只允许受信纳管流程使用，模型不能绕过清单和确认'
  }
}

function threatDenial(checks) {
  return (exec, depth, tool) => {
    if (depth !== 0) return '威胁研判编排及原结果回查只允许主 Agent 调用'
    if (!checks.registeredMcp(exec, tool)) return '当前会话未注册所需的威胁研判编排工具'
  }
}

function roleRules(routes, responseTool, intent, plan, checks) {
  const rules = new Map()
  const bind = (tools, rule) => {
    for (const tool of tools) rules.set(tool, rule)
  }
  for (const [tool, reason] of roleDenials(routes, responseTool)) {
    rules.set(tool, (_exec, depth) => depth !== 0 ? reason : undefined)
  }
  bind(routes.policyResponse, (_exec, depth) => depth !== 0 ? '策略、应急与目标查询由主 Agent 调用' : undefined)
  bind(routes.delegates, (exec, _depth, tool) => tool === 'delegate_response_planning' ? plan.recordInput(exec) : undefined)
  bind(routes.schedule, (exec, depth, tool) => scheduleDenial(exec, tool, depth, intent))
  bind(routes.resources, (_exec, depth) => depth > 1 ? '资源工具只允许当前主 Agent 或子 Agent 调用' : undefined)
  bind(routes.faultAnalysis, (_exec, depth) => depth !== 1 ? 'SOC 故障取证工具只能由故障分析子 Agent 调用' : undefined)
  bind(routes.inspection, inspectionDenial(checks))
  bind(routes.assetOnboardingSoc, managedAssetDenial(checks))
  bind(routes.threatAnalysis, threatDenial(checks))
  rules.set(responseTool, (exec, depth) => depth === 0 && !exec.parent ? undefined : '事件处置准备仅由主会话直接办理')
  return rules
}

function decideRoleAccess(exec, tool, depth, config) {
  const { routes, options, rules, environment, writableWorkspace } = config
  if (routes.workspace.includes(tool) && tool !== 'skill') {
    return workspaceToolDenial(tool, exec.arguments, environment, writableWorkspace)
  }
  if (tool === POLICY_COMPOSITION || /^mcp__.+__policy_change$/u.test(tool)) {
    if (depth !== 0) return '策略变更由主 Agent 调用'
    if (options.denyManagedPolicyWrite(exec)) return '本轮预览不可用于策略执行。'
  }
  const decide = rules.get(tool)
  if (decide) return decide(exec, depth, tool)
  if (tool.startsWith('mcp__')) {
    if (depth === 0 && options.registeredMcp(exec)) return
    return '未列入本角色真实注册目录，或不属于当前子角色的MCP工具被拒绝'
  }
  return `未列入 ${config.agentId} 显式工具集合的能力被拒绝`
}

export function createSecurityOperationsAccess({ agentId, routes, responseTool, intent }, options = {}) {
  const environment = options.environment ?? process.env
  const canonicalName = options.canonicalName ?? (name => name)
  const plan = createResponsePlanningGate(environment)
  const boundChecks = {
    trustedRuntime: options.trustedRuntime ?? (() => false),
    registeredMcp: options.registeredMcp ?? (() => false),
    discoveryAdmission: options.discoveryAdmission ?? (() => false),
    denyManagedPolicyWrite: options.denyManagedPolicyWrite ?? (() => false),
  }
  const config = { agentId, routes, options: boundChecks, environment, writableWorkspace: canWriteWorkspace(environment),
    rules: roleRules(routes, responseTool, intent, plan, boundChecks) }
  function decide(exec) {
    const tool = canonicalName(exec?.name)
    if (typeof tool !== 'string') return '缺少有效工具身份'
    if (permanentlyDenied.has(tool)) return `该能力在 ${agentId} 中永久禁用`
    if (!isRecord(exec.agent)) return '模型工具调用缺少 Agent 运行身份'
    const depth = delegationDepth(exec.agent)
    if (depth > 0 && routes.delegates.includes(tool)) return '子 Agent 不得再次委派'
    return requestDenial(exec, tool, intent) ?? decideRoleAccess(exec, tool, depth, config)
  }
  return { decide, validateResponseResult: plan.validateResult }
}
