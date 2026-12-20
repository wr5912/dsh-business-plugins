import { createRequire } from 'node:module'

export function runtimeRequire() {
  if (process.env.DSH_MCP_CLIENT_ANCHOR) return createRequire(process.env.DSH_MCP_CLIENT_ANCHOR)
  const local = createRequire(import.meta.url)
  try { local.resolve('@deepseek-ai/dsh-mcp-client'); return local }
  catch (error) {
    if (error.code !== 'MODULE_NOT_FOUND') throw error
    // 原生 DSH 镜像为外置 managed 插件提供依赖；宿主开发使用仓库锁定依赖。
    return createRequire('/opt/dsh/packages/mcp/mcp-client/package.json')
  }
}

/** 只允许原生主循环的同一请求信号领取本步业务输出。 */
export function ownsLoopRequest(request, signal) {
  return Boolean(signal && !signal.aborted && request?.signal === signal && !request.purpose
    && runtimeRequire()('@deepseek-ai/dsh-llm').isAgentLoopRequest(request))
}

const kinds = new Map([['get_composition_run', 'run'], ['get_composition_details', 'details'], ['get_composition_artifact', 'artifact']])

export function resultReader(ctx, groupId) {
  const service = ctx.get?.('businessCompositionResults') ?? ctx.businessCompositionResults
  if (!service?.supports?.(groupId) || typeof service.read !== 'function') return
  return {
    pageBytes: service.pageBytes,
    async read(operation, args, execution) {
      const kind = kinds.get(operation)
      if (!kind || !service.supports(groupId)) throw Error('原组合结果读取未授权')
      const { run_id: runId, node_id: nodeId, artifactId, offset, limit } = args
      const selector = kind === 'run' ? {} : kind === 'details' ? { nodeId, offset, limit } : { artifactId, offset, limit }
      execution.signal.throwIfAborted()
      const reply = await service.read({ groupId, runId, kind, ...selector }, execution)
      execution.signal.throwIfAborted()
      if (!service.supports(groupId)) throw Error('原组合结果读取权限已变化')
      return reply
    },
  }
}
