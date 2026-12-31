// 只禁止原始策略动作；同组的 GET dry-run、原任务回读及应急不属于这条限制。
// 同时识别组工具原名、旧组成员别名及原来源直连名，由真实注册目录解析实际名称。
export const POLICY_COMPOSITION = 'mcp__policy-response-acceptance__policy_change'
const RAW_POLICY_MCP_TOOLS = Object.entries({
  'ai-soc-ingest': [
    'preview_admin_dispatch_task', 'create_admin_dispatch_task', 'precheck_admin_dispatch_task',
    'submit_admin_dispatch_task', 'execute_admin_dispatch_task', 'rollback_admin_dispatch_task',
  ],
  'ai-soc-framework': ['approve_workflow_task'],
}).flatMap(([source, operations]) => operations.flatMap(operation => [
  `mcp__policy-response__${operation}`,
  `mcp__policy-response__${source}__${operation}`,
  `mcp__policy-response__mcp__${source}__${operation}`,
  `mcp__${source}__${operation}`,
]))

const baseRoutes = Object.freeze({
  workspace: Object.freeze([
    'read',
    'write',
    'edit',
    'glob',
    'grep',
    'skill',
  ]),
  attachment: Object.freeze(['read_attachment_table']),
  policyResponse: Object.freeze([
    'discover_policy_firewalls',
    POLICY_COMPOSITION,
    'mcp__policy-response-acceptance__emergency_action',
    'mcp__policy-response__execute_resp_agent_actions',
    'mcp__policy-response__search_graph_assets',
    'mcp__policy-response__get_graph_resolve_ip_host',
    'mcp__policy-response__get_resp_action_defs',
    'mcp__policy-response__get_admin_dispatch_task',
    'mcp__policy-response__get_ingest_dispatch_dispatchable_devices',
    'mcp__policy-response__get_admin_dispatch_task_by_id',
    'mcp__policy-response__get_admin_dispatch_task_tracking',
    'mcp__policy-response__dry_run_admin_dispatch_task',
    'mcp__policy-response__get_admin_dispatch_task_policy_configs',
    'mcp__policy-response__get_admin_dispatch_task_input_fields',
    'mcp__policy-response__get_dispatch_task_by_workflow_tracking',
    'mcp__policy-response__get_resp_action_defs_by_action_key',
    'mcp__policy-response__get_resp_agent_actions_executions',
    'mcp__policy-response__get_resp_actions_target_candidates',
    'mcp__policy-response__get_resp_actions_recommend',
    'mcp__policy-response__get_resp_actions_executions',
    'mcp__policy-response__get_resp_actions_executions_by_id',
    'mcp__policy-response__get_resp_actions_device_agents',
    'mcp__policy-response__get_resp_actions_by_workflow_tracking',
  ]),
  resources: Object.freeze([
    'list_mcp_resources',
    'list_mcp_resource_templates',
    'read_mcp_resource',
  ]),
  assetOnboarding: Object.freeze(['asset_onboarding']),
  crossModuleEvidence: Object.freeze([]),
  // 分组和直连来源均保留给受信纳管运行时，主会话只调用 asset_onboarding。
  assetOnboardingSoc: Object.freeze(['asset-management', 'ai-soc-master'].flatMap(source => [
    'create_soc_asset_probe',
    'create_soc_discovery_identify',
    'create_soc_discovery_tasks',
    'start_soc_discovery_tasks',
    'create_soc_discovery_tasks_adopt',
    'create_soc_asset',
  ].map(operation => `mcp__${source}__${operation}`)).concat(
    'mcp__asset-management__discover_assets',
    'mcp__asset-management__list_soc_asset',
    'mcp__asset-management__get_soc_asset_by_asset_id',
  )),
  readonly: Object.freeze([
    'mcp__soc-readonly__search_graph_assets',
    'mcp__soc-readonly__get_graph_resolve_ip_host',
    'mcp__soc-readonly__get_soc_asset_by_asset_id',
    'mcp__soc-readonly__list_soc_asset',
    'mcp__soc-readonly__get_soc_asset_vulnerabilities',
    'mcp__soc-readonly__get_admin_baseline_report_latest',
    'mcp__soc-readonly__get_graph_path_query',
  ]),
  schedule: Object.freeze([
    'schedule_create',
    'schedule_create_interval',
    'schedule_list',
    'schedule_view',
    'schedule_edit',
  ]),
  inspection: Object.freeze([
    'mcp__inspection-compositions__inspection_baseline',
    'mcp__inspection-compositions__inspection_vulnerabilities',
    'mcp__inspection-compositions__inspection_reachability',
    'mcp__inspection-compositions__inspection_routine',
    'mcp__inspection-compositions__inspection_deep',
    // 同次巡检或故障结果的本地HTML导出；来源仍由工具自身核验。
    'export_security_report',
  ]),
  troubleshooting: Object.freeze([
    'collect_secops_access_evidence',
    'mcp__troubleshooting-compositions__diagnose_business_access',
    'mcp__troubleshooting-compositions__diagnose_device_offline',
  ]),
  faultAnalysis: Object.freeze([
    'mcp__sec-ops__search_graph_assets',
    'mcp__sec-ops__get_graph_resolve_ip_host',
    'mcp__sec-ops__get_soc_asset_by_asset_id',
    'mcp__sec-ops__list_soc_asset',
    'mcp__sec-ops__get_soc_asset_biz_systems',
    'mcp__sec-ops__get_soc_asset_vulnerabilities',
    'mcp__sec-ops__get_ingest_devices_by_asset_by_asset_id',
    'mcp__sec-ops__get_graph_node_detail',
    'mcp__sec-ops__get_graph_path_query',
    'mcp__sec-ops__get_reachability_path_by_ip',
    'mcp__sec-ops__get_graph_flow_host_pair_ports',
    'mcp__sec-ops__get_reachability_cross_signal',
    'mcp__sec-ops__get_graph_compliance_violations',
    'mcp__sec-ops__get_graph_coverage',
    'mcp__sec-ops__get_event_by_id',
  ]),
  threatAnalysis: Object.freeze([
    'mcp__threat-compositions__get_correlate_incident',
    'mcp__threat-compositions__get_correlate_incident_judge_pending',
    'mcp__threat-compositions__prepare_threat_evidence',
    'mcp__threat-compositions__submit_threat_judgement',
    'mcp__threat-compositions__get_threat_judgement_report',
  ]),
  delegates: Object.freeze([
    'delegate_fault_analysis',
    'delegate_response_planning',
  ]),
  deniedThreatWrites: Object.freeze(['ai-soc-correlate', 'threat-compositions'].flatMap(source => [
    'create_incident_judgement_claim',
    'update_incident_judgement_result',
    'create_correlate_incident_judgement_fail',
  ].map(operation => `mcp__${source}__${operation}`))),
  denied: Object.freeze([
    ...RAW_POLICY_MCP_TOOLS,
    'mcp__troubleshooting__list_troubleshooting_playbooks',
    'mcp__troubleshooting__start_diagnosis',
    'mcp__troubleshooting__get_diagnosis_result',
    'mcp__sec-ops__select_policy_configuration_candidate',
    'mcp__sec-ops__decide_policy_configuration',
  ]),
})

export function securityOperationsRoutes(crossModuleEvidence, specialistTools = []) {
  return Object.freeze({
    ...baseRoutes,
    crossModuleEvidence: Object.freeze([...crossModuleEvidence]),
    delegates: Object.freeze([...specialistTools, ...baseRoutes.delegates]),
  })
}

export const permanentlyDeniedToolNames = Object.freeze([
  'bash',
  'pwsh',
  'run_code',
  'web_search',
  'web_fetch',
  'subagent',
  'subagent_fork',
  'send_message',
  'interrupt_agent',
  'list_agents',
  'mcp__sec-ops__prepare_policy_configuration',
  'mcp__sec-ops__get_policy_configuration_status',
  'mcp__sec-ops__get_policy_configuration_result',
  'mcp__policy-configuration__confirm_policy_configuration',
  'mcp__policy-configuration__decide_policy_configuration',
  'mcp__emergency-action__confirm_emergency_action',
  'mcp__emergency-action__submit_emergency_action',
  // 保留历史识别，不允许旧委派、本地执行器或 MCP 写接口绕过手工研判编排。
  'delegate_threat_analysis',
  'analyze_threat_incident',
  ...baseRoutes.deniedThreatWrites,
  ...baseRoutes.denied,
])
