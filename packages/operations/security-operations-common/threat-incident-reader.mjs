import { runtimeRequire as resolveRuntimeRequire } from './runtime-require.mjs'

const GROUP_TARGET_META_KEY = 'io.deepseek.dsh/mcp-group-target'
const runtimeRequire = resolveRuntimeRequire()
const { UriTemplate } = runtimeRequire('@modelcontextprotocol/client')

async function defaultClientFactory(options) {
  const { Client, StreamableHTTPClientTransport } = runtimeRequire('@modelcontextprotocol/client')
  const client = new Client({ name: 'threat-compositions', version: '0.1.0' }, { versionNegotiation: { mode: 'auto' } })
  const transport = new StreamableHTTPClientTransport(new URL(options.groupUrl), {
    fetch: options.fetch,
  })
  try {
    await client.connect(transport, { signal: options.signal, timeout: options.requestTimeoutMs })
    return client
  } catch (error) {
    await client.close().catch(() => undefined)
    throw error
  }
}
function parseText(text) {
  if (!text) return {}
  try { return JSON.parse(text) } catch { return text }
}
function resourcePayload(result) {
  const text = result?.contents?.find(item => typeof item?.text === 'string')?.text
  return typeof text === 'string' ? parseText(text) : result?.contents ?? {}
}
export async function createIncidentResourceReader(options) {
  const url = new URL(options.groupUrl)
  const match = /(?:^|\/)mcp\/groups\/([A-Za-z0-9_-]{1,32})\/v2\/?$/.exec(url.pathname)
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || !match) {
    throw new Error('invalid platform MCP group v2 URL')
  }
  const timeout = options.requestTimeoutMs ?? 5000
  const lifetime = new AbortController()
  const signal = options.signal ? AbortSignal.any([lifetime.signal, options.signal]) : lifetime.signal
  const requestSignal = () => AbortSignal.any([signal, AbortSignal.timeout(timeout)])
  const client = await (options.clientFactory ?? defaultClientFactory)({ ...options, signal, requestTimeoutMs: timeout })
  try {
    const listed = await client.listResourceTemplates(undefined, { signal: requestSignal(), timeout })
    const target = listed?._meta?.[GROUP_TARGET_META_KEY]
    if (target?.version !== 2 || !/^[a-f0-9]{64}$/.test(target.digest ?? '')) throw new Error('threat_connection_conflict')
    const prefix = `mcp-group:/${match[1]}/ai-soc-correlate/t/`
    const requiredTemplate = name => {
      const matches = (listed.resourceTemplates ?? []).filter(item =>
        item?.name === name && typeof item.uriTemplate === 'string'
        && item.uriTemplate.startsWith(prefix) && /^[-_A-Za-z0-9]+\{\?incidentId\}$/.test(item.uriTemplate.slice(prefix.length)))
      if (matches.length !== 1) throw new Error('incident resource unavailable')
      return new UriTemplate(matches[0].uriTemplate)
    }
    const template = requiredTemplate('get_correlate_incident_by_incident_id')
    const read = async (selected, incidentId) => {
      const uri = selected.expand({ incidentId })
      const _meta = { [GROUP_TARGET_META_KEY]: { digest: target.digest } }
      return resourcePayload(await client.readResource({ uri, _meta }, { signal: requestSignal(), timeout }))
    }
    return {
      targetDigest: target.digest,
      read: incidentId => read(template, incidentId),
      ...(options.includeJudgements ? {
        readJudgements: incidentId => read(requiredTemplate('get_correlate_incident_judgements'), incidentId),
      } : {}),
      close: () => { lifetime.abort(); return client.close() },
    }
  } catch (error) {
    lifetime.abort()
    await client.close().catch(() => undefined)
    throw error
  }
}
