import { canonicalToolName } from './mcp-tool-identity.mjs'
import { policyDispatchRules } from './policy-dispatch-approval.mjs'
import { delegationDepth } from './security-operations-access.mjs'
import { permanentlyDeniedToolNames } from './security-operations-roles.mjs'

const retiredProviders = new Set(['threat-analysis-automation', 'threat-analysis-delivery'])

function toolNames(manager, routes) {
  const sources = {}
  for (const name of [...Object.values(routes).flat(), ...permanentlyDeniedToolNames]) {
    if (typeof name !== 'string' || !name.startsWith('mcp__')) continue
    const split = name.indexOf('__', 5)
    const source = name.slice(5, split)
    ;(sources[source] ??= []).push(name.slice(split + 2))
  }
  return {
    canonicalName(name) {
      const canonical = canonicalToolName(manager, name, sources)
      // 新绑定的来源也要通过当前会话已注册工具检查。
      if (canonical === '__unbound_mcp_tool__' && typeof name === 'string' && name.startsWith('mcp__')) return name
      return canonical
    },
    actualName(name) {
      if (!name.startsWith('mcp__')) return name
      const split = name.indexOf('__', 5)
      return manager?.resolveTool?.(name.slice(5, split), name.slice(split + 2))
    },
  }
}

function restoreNativeRoute(agent) {
  if (!retiredProviders.has(agent.model?.current()?.provider)) return
  const native = route => route?.model && route.provider && !retiredProviders.has(route.provider)
  const route = agent.session.snapshotEvents().findLast(event =>
    event.type === 'request/header' && native(event.data?.header?.config))?.data.header.config
    ?? (native(agent.options) ? agent.options : undefined)
  if (route) agent.model.select(route)
}

function restrictSessionTools(ctx, routes, actualName, visibleTools) {
  const restrictions = new WeakMap()
  const activeSteps = new Map()
  const manager = ctx.mcpSessionManager
  const hiddenRoot = [...permanentlyDeniedToolNames, ...routes.assetOnboardingSoc, ...routes.faultAnalysis]
  const release = agent => {
    const dispose = restrictions.get(agent)
    restrictions.delete(agent)
    dispose?.()
  }
  function restrict(agent) {
    release(agent)
    const depth = delegationDepth(agent)
    const root = depth === 0
    const selected = root ? hiddenRoot : visibleTools(depth)
    const allowsDiscovery = root && typeof ctx.get?.('assetDiscoveryAdmission')?.allows === 'function'
    const names = selected.filter(tool => !allowsDiscovery || tool !== 'mcp__asset-management__discover_assets')
      .map(actualName).filter(tool => tool && ctx.tools.get(tool, agent) !== undefined)
    if (root && !names.length) return
    try {
      restrictions.set(agent, agent.ctx.tools.restrict(root ? { deny: names } : { allow: names }))
    } catch (error) {
      // 仍由逐调用 Guard 拒绝，原生目录在下一个 Step 重新收紧。
      ctx.logger?.warn?.(`security guard tool restriction unavailable: ${error?.message ?? error}`)
    }
  }
  ctx.on('agent/created', ({ agent }) => {
    restoreNativeRoute(agent)
    if (delegationDepth(agent) === 0 && (typeof manager?.resolveTool !== 'function' || typeof manager?.sourceStatus !== 'function')) {
      ctx.logger?.warn?.('security guard deferred creation restriction: MCP mount APIs unavailable')
      return
    }
    restrict(agent)
  })
  ctx.on('agent/pre-step', async ({ agent, step, turn, signal }, next) => {
    if (agent.session.id && delegationDepth(agent) === 0) activeSteps.set(agent.session.id, { agent, turn, step, signal })
    restrict(agent)
    return next()
  })
  ctx.on('agent/disposed', ({ agent }) => {
    release(agent)
    if (activeSteps.get(agent.session.id)?.agent === agent) activeSteps.delete(agent.session.id)
  })
  return activeSteps
}

export function bindSecurityOperationsSession(ctx, routes, visibleTools, createGuard, candidate) {
  const { canonicalName, actualName } = toolNames(ctx.mcpSessionManager, routes)
  const policy = policyDispatchRules(ctx, canonicalName, candidate)
  const guard = createGuard({
    canonicalName,
    registeredMcp: (exec, expected) => (!expected || actualName(expected) === exec.name) && Boolean(ctx.tools.get(exec.name, exec.agent)),
    discoveryAdmission: exec => ctx.get?.('assetDiscoveryAdmission')?.allows(exec) === true,
    denyManagedPolicyWrite: exec => policy.denies(exec),
    trustedRuntime: (exec, domain) => ctx.tools.get(exec.name, exec.agent)?.[Symbol.for(`security-operations.${domain}.runtime`)] === true,
  })
  const activeSteps = restrictSessionTools(ctx, routes, actualName, visibleTools)
  return { canonicalName, actualName, policy, guard, activeSteps }
}
