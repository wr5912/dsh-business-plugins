// Record numeric usage and identities without recording generated content.
export const name = 'model-output-budget'
const threatMaxTokens = 32768
const skills = new Set(['security-inspection', 'fault-analysis', 'asset-onboarding', 'threat-analysis'])
const assetActions = new Set(['status', 'inventory', 'inventory_lookup', 'inventory_evidence', 'attachments', 'read_excel',
  'read_files', 'read_markdown', 'discover', 'resume', 'query', 'compound_review', 'preview', 'ui_event', 'commit', 'receipt', 'cancel'])
const compositionModules = {
  'inspection-compositions': 'security-inspection',
  'troubleshooting-compositions': 'fault-analysis',
  'threat-compositions': 'threat-analysis',
}
const reportModules = { inspection: 'security-inspection', fault: 'fault-analysis' }
const usageFields = new Set(['inputTokens', 'outputTokens', 'totalTokens', 'cacheReadTokens', 'cacheWriteTokens', 'reasoningTokens'])

function callPosition({ name: tool, arguments: raw } = {}) {
  let args
  try { args = JSON.parse(raw ?? '{}') ?? {} } catch { args = {} }
  if (tool === 'skill' && skills.has(args.name)) return { module: args.name, operation: tool }
  if (tool === 'asset_onboarding') return { module: 'asset-onboarding', operation: assetActions.has(args.action) ? args.action : null }
  if (tool === 'inspect_device_status') return { module: 'security-inspection', operation: tool }
  if (tool === 'export_security_report' && Object.hasOwn(reportModules, args.kind)) {
    return { module: reportModules[args.kind], operation: tool }
  }
  const [type, group] = (tool ?? '').split('__')
  if (type === 'mcp' && Object.hasOwn(compositionModules, group) && tool.startsWith('mcp__' + group + '__')) {
    return { module: compositionModules[group], operation: tool.split('__').at(-1) }
  }
}

function position(events) {
  let module = null, previousModule = null, operation = null, context_window = null
  for (const event of events) {
    if (event.type === 'turn/start') { previousModule = module ?? previousModule; module = null; operation = null }
    if (event.type === 'request/context') context_window = event.data?.contextWindow ?? context_window
    if (event.type !== 'tool/call') continue
    const call = callPosition(event.data)
    if (call) ({ module, operation } = call)
  }
  return { module, previousModule, operation: typeof operation === 'string' ? operation.slice(0, 80) : null, context_window }
}

function accumulate(metrics, chunk, started) {
  switch (chunk.type) {
    case 'text-delta':
      metrics.delta_counts.text++
      metrics.text_bytes += Buffer.byteLength(chunk.text ?? '')
      break
    case 'reasoning-delta':
      metrics.delta_counts.reasoning++
      metrics.reasoning_bytes += Buffer.byteLength(chunk.text ?? '')
      break
    case 'tool-call-delta':
      metrics.delta_counts.tool_call++
      break
    case 'usage':
      metrics.usage = Object.fromEntries(Object.entries(chunk.usage ?? {})
        .filter(([key, value]) => usageFields.has(key) && Number.isFinite(value)))
      return
    case 'finish':
      metrics.finish_reason = chunk.reason.kind
      return
    default:
      return
  }
  metrics.first_delta_ms ??= Math.round(performance.now() - started)
}

export function apply(ctx) {
  const active = new Map()
  ctx.on('agent/request', async ({ agent, turn, step, signal }, next) => {
    const config = await next()
    const current = { agent, turn, step, signal }
    const previous = active.get(agent.id)?.budget
    active.set(agent.id, current)
    let isThreat = false
    try {
      const { module, previousModule } = position(agent.session.snapshotEvents())
      isThreat = (module ?? previousModule) === 'threat-analysis'
    } catch { /* Session can be disposed before the request. */ }
    const usesQwen = config.provider === 'local-qwen' && config.model === 'Qwen3.8-27B'
    // DSH persists explicit request controls in its header, so restore the previous value when leaving this route.
    if (previous && config.maxTokens === threatMaxTokens) {
      if (isThreat && usesQwen) {
        current.budget = previous
        return config
      }
      const restored = { ...config, maxTokens: previous.maxTokens }
      if (restored.maxTokens === undefined) delete restored.maxTokens
      return restored
    }
    if (isThreat && usesQwen && (config.maxTokens ?? Infinity) > threatMaxTokens) {
      current.budget = { maxTokens: config.maxTokens }
      return { ...config, maxTokens: threatMaxTokens }
    }
    return config
  })
  ctx.on('agent/disposed', ({ agent }) => active.delete(agent.id))
  ctx.on('llm/stream', (request, next) => {
    const current = active.get(request.sessionId)
    if (!current || current.signal !== request.signal) return next()
    let context = { module: null, operation: null, context_window: null }
    try { context = position(current.agent.session.snapshotEvents()) } catch { /* Observation is optional. */ }
    return (async function* () {
      const started = performance.now()
      const metrics = { usage: null, finish_reason: 'consumer-closed', first_delta_ms: null, text_bytes: 0,
        reasoning_bytes: 0, delta_counts: { reasoning: 0, text: 0, tool_call: 0 } }
      try {
        for await (const chunk of next()) {
          accumulate(metrics, chunk, started)
          yield chunk
        }
      } catch (error) {
        metrics.finish_reason = request.signal?.aborted ? 'aborted' : 'error'
        throw error
      } finally {
        try {
          ctx.logger?.info?.(JSON.stringify({ schema: 'model-output-budget/v1', session_id: request.sessionId,
            turn: current.turn, step: current.step, module: context.module, operation: context.operation,
            provider: request.provider ?? null, model: request.model ?? null,
            requested_max_tokens: request.maxTokens ?? null, context_window: context.context_window,
            ...metrics,
            duration_ms: Math.round(performance.now() - started) }))
        } catch { /* Diagnostic delivery cannot interrupt the business stream. */ }
      }
    })()
  })
}
