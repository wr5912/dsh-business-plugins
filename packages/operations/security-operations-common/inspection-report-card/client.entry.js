import { buildInspectionCard, eventFor, renderOverviewHtml, dispatchEventToInput, inspectionPayloadOf, toolViewKeys, codeLabel, EXECUTION_BOUNDARY } from './model.mjs'
import { safeEvidenceJson } from './advice.mjs'

const eventName = 'dsh-inspection-report-event'

function emit(model, action, target) {
  window.dispatchEvent(new CustomEvent(eventName, { detail: eventFor(model, action, target) }))
}

function installStyle() {
  if (document.getElementById('dsh-inspection-report-card-style')) return
  const node = document.createElement('style')
  node.id = 'dsh-inspection-report-card-style'
  node.textContent = `
.dsh-inspection-card{border:1px solid var(--dsw-alias-border-secondary,#dbe7f5);border-radius:12px;background:var(--dsw-alias-bg-primary,#fff);padding:14px 16px;margin:8px 0;font-size:13px;color:var(--dsw-alias-text-primary,#172b45)}
.dsh-inspection-card h3{margin:0;font-size:15px}
.dsh-inspection-card .head{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
.dsh-inspection-card .tag{font-size:11px;padding:2px 7px;border-radius:6px;background:#edf3fb;color:#31557d}
.dsh-inspection-card .metrics{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:8px;margin:10px 0}
.dsh-inspection-card .metric{border:1px solid #e2e9f2;border-radius:8px;padding:7px 9px;background:#f8fbff}
.dsh-inspection-card .metric b{display:block;font-size:18px;line-height:1.3}
.dsh-inspection-card .metric span{font-size:11px;color:#5d7692}
.dsh-inspection-card .groups{display:grid;gap:6px;margin:10px 0}
.dsh-inspection-card button{font:inherit;cursor:pointer}
.dsh-inspection-card .group{text-align:left;border:1px solid #e2e9f2;border-radius:8px;background:#fff;padding:7px 9px;display:grid;grid-template-columns:1fr auto;gap:2px 8px}
.dsh-inspection-card .group small{grid-column:1/-1;color:#657a92;font-size:11px;line-height:1.5}
.dsh-inspection-card .group.danger strong{color:#b12839}
.dsh-inspection-card .group.warning strong{color:#925c0a}
.dsh-inspection-card .actions{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
.dsh-inspection-card .actions button{border:1px solid #cbd9e9;border-radius:7px;background:#fff;color:#29496d;padding:6px 9px;font-size:12px}
.dsh-inspection-card .actions button.primary{background:#2468ce;border-color:#2468ce;color:#fff}
.dsh-inspection-card .detail{margin-top:12px;border-top:1px solid #e7eef7;padding-top:10px}
.dsh-inspection-card .detail h4{margin:8px 0 6px;font-size:13px}
.dsh-inspection-card .row{border:1px solid #e6edf6;border-radius:8px;padding:7px 9px;margin:5px 0;background:#fbfdff}
.dsh-inspection-card .row summary{cursor:pointer;font-weight:600}
.dsh-inspection-card .row p{margin:5px 0;line-height:1.6}
.dsh-inspection-card .muted{color:#6a8099}
.dsh-inspection-card .danger{color:#b12839;font-weight:700}
.dsh-inspection-card .warning{color:#925c0a}
.dsh-inspection-card input[type=search]{width:100%;border:1px solid #cbd9e9;border-radius:7px;padding:6px 8px;margin:4px 0 8px;font:inherit}
.dsh-inspection-card pre{white-space:pre-wrap;word-break:break-word;background:#122641;color:#dbe7fa;border-radius:7px;padding:8px;max-height:260px;overflow:auto;font-size:11px}
.dsh-inspection-card .empty{padding:8px;color:#657a92;border:1px dashed #cbd7e7;border-radius:7px}
@media(max-width:720px){.dsh-inspection-card .metrics{grid-template-columns:repeat(3,minmax(0,1fr))}}
`
  document.head.appendChild(node)
}

function evidenceBlock(h, rows) {
  return h('details', null, h('summary', null, '展开证据'), h('pre', null, safeEvidenceJson(rows)))
}

function checkGuidance(h, check) {
  return [
    check.advice ? h('p', { className: 'muted' }, `建议：${check.advice}`) : null,
    check.verification ? h('p', { className: 'muted' }, `验证：${check.verification}`) : null,
    check.evidenceSummary ? h('p', { className: 'muted' }, `证据摘要：${check.evidenceSummary}`) : null,
    check.executionBoundary ? h('p', { className: 'muted' }, check.executionBoundary) : null,
  ]
}

function kindLabel(kind) {
  const labels = { status: '设备在线状态', baseline: '基线核查', vulnerabilities: '漏洞观测', reachability: '互联规则' }
  return labels[kind] || codeLabel(kind) || '检查项'
}

function deviceDetails(h, model, query, setQuery) {
  const search = query.trim().toLowerCase()
  const devices = model.devices.filter(device => !search || device.label.toLowerCase().includes(search))
  return h('div', { className: 'detail' }, h('h4', null, `设备明细（${model.devices.length} 台）`),
    h('input', { type: 'search', placeholder: '按设备、IP 或资产筛选', value: query, onChange: event => setQuery(event.target.value) }),
    devices.length ? devices.map(device => renderDevice(h, model, device)) : h('p', { className: 'empty' }, '没有匹配设备'))
}

function renderDevice(h, model, device) {
  const online = device.online === 'offline' ? '离线' : device.online === 'online' ? '在线' : 'SOC未采集到状态数据'
  const checks = device.checks.map((check, index) => h('div', { key: index, className: 'row' },
    h('p', null, `${kindLabel(check.kind)}：${check.message}${check.reason ? ` · ${codeLabel(check.reason)}` : ''}`),
    ...checkGuidance(h, check)))
  return h('details', { className: 'row', key: device.assetId || device.label },
    h('summary', null, `${device.label} · ${online}`),
    checks.length ? checks : h('p', { className: 'muted' }, '无检查记录'),
    device.vulnerabilities ? h('p', null, `历史漏洞记录：${device.vulnerabilities} 条，当前待复核`) : null,
    h('div', { className: 'actions' }, h('button', {
      type: 'button', onClick: () => emit(model, 'show_markdown', { assetId: device.assetId }),
    }, '查看同Run Markdown')),
    evidenceBlock(h, device.checks))
}

function renderRule(h, rule) {
  const status = rule.noMatch ? '无适用检查对' : rule.abnormal ? '异常' : codeLabel(rule.status) || '待核实'
  const checks = rule.checks.map((check, index) => {
    const reason = check.reason ? ` · ${codeLabel(check.reason)}` : ''
    const time = check.observedAt ? `（${check.observedAt}）` : ''
    return h('div', { key: index, className: 'row' },
      h('p', { className: check.status === 'abnormal' ? 'danger' : '' }, `${check.message}${reason}${time}`),
      ...checkGuidance(h, check))
  })
  return h('details', { className: 'row', key: rule.ruleId },
    h('summary', null, `${rule.name} · 规则 ${rule.ruleId} · ${status}`),
    h('p', null, `${rule.requirement}；检查 ${rule.checks.length} 项`),
    checks, evidenceBlock(h, rule.checks))
}

function renderDetails(h, model, view, query, setQuery) {
  switch (view) {
    case 'problems':
      return h('div', { className: 'detail' }, h('h4', null, '主要问题分组'),
        model.groups.map(group => h('div', { className: `row ${group.tone}`, key: group.key },
          h('p', null, `${group.title}：${group.count} 项`),
          h('p', { className: 'muted' }, `建议：${group.advice}`),
          h('p', { className: 'muted' }, `验证：${group.verification || '未提供'}`),
          h('p', { className: 'muted' }, EXECUTION_BOUNDARY),
          h('p', { className: 'muted' }, group.items.length ? group.items.map(item => item.label).join('；') : '无'))))
    case 'devices':
      return deviceDetails(h, model, query, setQuery)
    case 'rules':
      return h('div', { className: 'detail' }, h('h4', null, `互联规则（${model.rules.length} 条）`),
        model.rules.length ? model.rules.map(rule => renderRule(h, rule)) : h('p', { className: 'empty' }, '本次没有规则结果'))
    case 'vulnerabilities': {
      const items = model.groups.find(group => group.key === 'vulnerabilities')?.items ?? []
      return h('div', { className: 'detail' }, h('h4', null, `漏洞结果（${model.counts.vulnerabilityDevices} 台 / ${model.counts.vulnerabilities} 条）`),
        items.length ? items.map(item => h('p', { className: 'row', key: item.key }, item.label))
          : h('p', { className: 'empty' }, '本次没有已读漏洞记录'))
    }
    case 'evidence':
      return h('div', { className: 'detail' }, h('h4', null, '三层证据与同 Run 交付'),
        h('p', null, '原子证据在各设备、规则展开项中；以下是同 Run 级操作。'),
        h('div', { className: 'actions' },
          h('button', { type: 'button', onClick: () => emit(model, 'show_markdown') }, '查看同Run Markdown'),
          h('button', { type: 'button', onClick: () => emit(model, 'download_report') }, '下载同Run报告')),
        h('p', { className: 'muted' }, `运行：${model.runId || '未提供'}；所有操作沿用此运行，不重新巡检。`))
    default:
      return null
  }
}

function expandReportContainer(node) {
  // 首次挂载报告时展开包含它的执行过程层。
  for (let parent = node.parentElement; parent; parent = parent.parentElement) {
    if (parent.getAttribute('hidden') !== 'until-found') continue
    parent.removeAttribute('hidden')
    parent.style.height = 'auto'
    parent.style.maxHeight = 'none'
    parent.style.overflow = 'visible'
  }
}

function bindReportActions(node, model, setView) {
  const handler = event => {
    const target = event.target?.closest?.('[data-action],[data-view]')
    if (!target) return
    const action = target.getAttribute('data-action')
    if (action === 'download_report' || action === 'follow_up') {
      emit(model, action)
      return
    }
    const view = target.getAttribute('data-view')
    if (view) setView(['problems', 'devices', 'rules', 'vulnerabilities', 'evidence'].includes(view) ? view : 'problems')
  }
  node.addEventListener('click', handler)
  return () => node.removeEventListener('click', handler)
}

function InspectionTool({ react, toolName, phase, block }) {
  const h = react.createElement
  const payload = react.useMemo(() => inspectionPayloadOf(block), [block])
  const model = react.useMemo(() => {
    try { return payload ? buildInspectionCard(payload) : null } catch { return null }
  }, [payload])
  const [view, setView] = react.useState('overview')
  const [query, setQuery] = react.useState('')
  const cardRef = react.useRef(null)
  react.useEffect(installStyle, [])
  react.useEffect(() => {
    const node = cardRef.current
    if (!node || !model) return
    expandReportContainer(node)
    return bindReportActions(node, model, setView)
  }, [model, phase])

  if (phase !== 'result') return h('div', { className: 'dsh-inspection-card' }, h('p', null, `正在执行${toolName.endsWith('inspection_deep') ? '全面巡检' : '巡检'}…`))
  if (!model) return h('details', { className: 'dsh-inspection-card' },
    h('summary', null, '巡检结果暂未识别为报告卡，展开原始回执'),
    h('pre', null, safeEvidenceJson(block?.content ?? block?.meta ?? null)))
  return h('section', { className: 'dsh-inspection-card', 'data-run-id': model.runId || '', ref: cardRef },
    h('div', { dangerouslySetInnerHTML: { __html: renderOverviewHtml(model) } }),
    renderDetails(h, model, view, query, setQuery))
}

// 常规巡检与深度巡检的提交只返回进度，完整报告由同 Run 的报告交付入口提供。
function InspectionProgress({ react, toolName, phase, block }) {
  const title = toolName.endsWith('inspection_deep') ? '深度巡检' : '常规巡检'
  const state = phase !== 'result' ? '正在提交请求'
    : block?.isError || block?.error ? '请求失败，请查看原始回执'
    : codeLabel(inspectionPayloadOf(block)?.status) || '状态未提供，请查看原始回执'
  return react.createElement('div', { role: 'status', style: { fontSize: 13, lineHeight: 1.6, color: 'var(--dsw-alias-label-secondary)' } }, `${title}：${state}`)
}

function EventBridge({ react, inputActions }) {
  react.useEffect(() => {
    const listener = event => {
      const detail = event?.detail
      if (!detail || detail.type !== 'inspection_report_event') return
      try { dispatchEventToInput(inputActions, detail) } catch { /* 输入机忙时保留当前草稿。 */ }
    }
    window.addEventListener(eventName, listener)
    return () => window.removeEventListener(eventName, listener)
  }, [inputActions])
  return null
}

function suppressDuplicateCards() {
  const hidden = new Map()
  const refresh = () => {
    const runs = new Set(Array.from(document.querySelectorAll('[data-presentation-ref]')).map(node => node.getAttribute('data-presentation-ref')))
    for (const [node, display] of hidden) if (!runs.has(node.getAttribute('data-run-id'))) {
      node.style.setProperty('display', display.value, display.priority)
      hidden.delete(node)
    }
    for (const node of document.querySelectorAll('.dsh-inspection-card[data-run-id]')) {
      const run = node.getAttribute('data-run-id')
      if (run && runs.has(run) && !hidden.has(node)) {
        hidden.set(node, { value: node.style.getPropertyValue('display'), priority: node.style.getPropertyPriority('display') })
        node.style.setProperty('display', 'none', 'important')
      }
    }
  }
  const observer = new MutationObserver(refresh)
  observer.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ['data-presentation-ref'] })
  refresh()
  return () => {
    observer.disconnect()
    for (const [node, display] of hidden) node.style.setProperty('display', display.value, display.priority)
  }
}

window.__ModuleLoader__.load({
  id: 'dsh-inspection-report-card',
  factory(require) {
    const react = require('react')
    function apply(ctx) {
      ctx.effect(suppressDuplicateCards, 'inspection-report-card: prefer native same-Run report')
      for (const toolName of toolViewKeys()) {
        const View = /(?:^|__)inspection_(?:routine|deep)$/.test(toolName) ? InspectionProgress : InspectionTool
        ctx.effect(() => ctx.slots.inject('tool.call.toolview', () => ctx.slots.register(
          { name: 'tool.call.toolview', key: toolName }, props => react.createElement(View, { ...props, react }),
        )), `inspection-report-card: ${toolName} view`)
      }
      ctx.effect(() => ctx.slots.inject('conversation.input.dock', () => ctx.slots.register(
        { name: 'conversation.input.dock', id: 'inspection-report-card-bridge', order: 110 },
        props => react.createElement(EventBridge, { ...props, react }),
      )), 'inspection-report-card: event bridge')
    }
    return { apply, inject: ['slots'] }
  },
})
