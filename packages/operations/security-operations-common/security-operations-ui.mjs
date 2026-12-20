import { createHash } from 'node:crypto'
import { AsyncLocalStorage } from 'node:async_hooks'
import { createNatsSubscriber } from './notification-subscriber.mjs'
import { DELEGATE_ROLES } from './security-operations-ui/delegation.ts'
import { createIncidentStateCache } from './security-operations-ui/incident-state.mjs'
import { incidentCardKey, projectNotificationCards, nextIncidentActivity } from './security-operations-ui/notification-feed.ts'

export const name = 'dsh-security-operations-ui'
export const inject = ['storageDomain', 'sessionController', 'webServer', 'mcpSessionManager']

const roles = Object.entries(DELEGATE_ROLES)
const roleNames = new Set(Object.keys(DELEGATE_ROLES))

function overviewCallSchema(roleNames) {
  return { parse(value) {
    if (!value || typeof value !== 'object' || !roleNames.has(value.role)
      || typeof value.callId !== 'string' || typeof value.parentSessionId !== 'string'
      || typeof value.startedAt !== 'number' || !['running', 'completed', 'failed', 'no_child'].includes(value.status)) {
      throw new Error('invalid overview call record')
    }
    return value
  } }
}

const activitySchema = { parse(value) {
  if (!value || typeof value !== 'object' || typeof value.sessionId !== 'string'
    || typeof value.at !== 'number' || ![0, 1].includes(value.toolCalls)
    || ![0, 1].includes(value.skillLoads)) {
    throw new Error('invalid overview activity record')
  }
  return value
} }
const notificationSchema = { parse(value) {
  if (!value || typeof value !== 'object' || typeof value.eventKey !== 'string'
    || typeof value.topic !== 'string' || typeof value.type !== 'string'
    || !Array.isArray(value.userNames) || value.userNames.some(item => typeof item !== 'string')
    || typeof value.receivedAt !== 'number' || !value.payload || typeof value.payload !== 'object') {
    throw new Error('invalid security notification record')
  }
  return value
} }
const readSchema = { parse(value) {
  if (!value || typeof value !== 'object' || typeof value.userKey !== 'string'
    || typeof value.eventKey !== 'string' || typeof value.readAt !== 'number') {
    throw new Error('invalid security notification read record')
  }
  return value
} }
const incidentActivitySchema = { parse(value) {
  if (!value || typeof value.userKey !== 'string' || typeof value.incidentId !== 'string'
    || typeof value.signature !== 'string' || !Number.isFinite(value.updatedAt)) {
    throw new Error('invalid incident notification activity')
  }
  return value
} }

const TYPE_LABELS = {
  INCIDENT_JUDGEMENT: '威胁研判状态更新',
  INCIDENT_ACTIVITY: '威胁活动更新',
  INCIDENT_STATE: '威胁状态变化',
  INCIDENT_TIMEOUT: '威胁事件超时',
  AI_INVESTIGATION_READY: '威胁研判完成',
  LM_INCIDENT: '横向移动事件',
  NODE_STATE: '节点状态变化',
  COLLECTION_ALERT: '采集告警',
  'discovery.task.changed': '发现任务变化',
}
const DEFAULT_SUBJECTS = ['notify.ws.incident']
const MAX_NOTIFICATION_BODY = 16 * 1024
const MAX_TEXT = 4000
const THREAT_GROUP = 'threat-compositions'
const THREAT_PREPARE = 'prepare_threat_evidence'
const THREAT_SUBMIT = 'submit_threat_judgement'
const incidentId = id => typeof id === 'string' && id.length === 19 && /^INC-\d{8}-\d{6}$/.test(id)

function threatRefreshId(ctx, exec, result) {
  if (typeof exec.name !== 'string') return undefined
  const registered = name => exec.name.startsWith('mcp__') && ctx.mcpSessionManager?.resolveTool?.(THREAT_GROUP, name) === exec.name
  if (registered(THREAT_PREPARE)) return exec.arguments?.incident_id
  if (registered(THREAT_SUBMIT)) return result?.value?.structuredContent?.result?.results?.[0]?.incident_id
}

function readBody(req, limit = MAX_NOTIFICATION_BODY) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    req.on('data', chunk => {
      size += chunk.length
      if (size > limit) {
        reject(new Error('request body too large'))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

function stableEventKey(topic, payload) {
  return createHash('sha256').update(JSON.stringify({ topic, payload })).digest('hex')
}

function safeText(value, fallback = '', limit = MAX_TEXT) {
  if (typeof value !== 'string') return fallback
  const text = value.trim()
  return text.length > limit ? `${text.slice(0, limit)}…` : text
}

function safeLink(value) {
  if (typeof value !== 'string' || !value.trim()) return undefined
  try {
    const parsed = new URL(value)
    return ['http:', 'https:'].includes(parsed.protocol) ? parsed.href : undefined
  } catch { return undefined }
}

function safeLinks(payload) {
  const values = [payload.link, ...(Array.isArray(payload.links) ? payload.links : [])]
  return [...new Set(values.map(value => typeof value === 'object' && value ? value.url ?? value.href : value)
    .map(safeLink).filter(Boolean))]
}

const optionalString = value => value === undefined ? undefined : String(value)

function notificationSummary(type, payload, { incidentId, incidentIds, severity }) {
  const incident = incidentId ?? '未知事件'
  switch (type) {
    case 'INCIDENT_ACTIVITY':
      return `有 ${incidentIds.length || '新的'} 个威胁事件发生活动变化。`
    case 'INCIDENT_STATE':
      return `${incident}：${safeText(payload.from_status, '未知')} → ${safeText(payload.to_status, '未知')}`
    case 'INCIDENT_TIMEOUT':
      return `${incident} 已超时${severity ? `，严重性：${severity}` : ''}。`
    case 'AI_INVESTIGATION_READY':
      return safeText(payload.summary, '威胁事件研判结果已就绪。')
    case 'LM_INCIDENT':
      return `${incident}：账号 ${safeText(payload.account, '未知')}，边数 ${payload.edge_cnt ?? '未知'}。`
    case 'NODE_STATE':
      return `${incident} 的节点 ${safeText(payload.node_id, '未知')} 状态：${safeText(payload.status, '未知')}。`
    case 'COLLECTION_ALERT':
      return `采集绑定 ${safeText(payload.binding_id, '未知')} 的判定：${safeText(payload.verdict, '未知')}。`
    default:
      return '收到一条 SOC 威胁通知。'
  }
}

function normalizeNotification(row, isRead) {
  const payload = row.payload
  const incidentIds = Array.isArray(payload.incident_ids)
    ? payload.incident_ids.map(String).filter(Boolean)
    : []
  const incidentId = optionalString(payload.incident_id)
  const eventId = optionalString(payload.event_id)
  const alertId = optionalString(payload.alert_id)
  const type = String(payload.type ?? row.type)
  const incidentName = safeText(payload.incident_name) || safeText(payload.title)
  const incidentDescription = safeText(payload.incident_description) || safeText(payload.description) || safeText(payload.summary)
  const severity = safeText(payload.severity)
  const link = safeLink(payload.link)
  const label = TYPE_LABELS[type] ?? 'SOC 威胁通知'
  const title = type === 'AI_INVESTIGATION_READY' && payload.title ? safeText(payload.title, label) : label
  const summary = notificationSummary(type, payload, { incidentId, incidentIds, severity })
  return {
    eventKey: row.eventKey, type, label, receivedAt: row.receivedAt,
    eventId, alertId, incidentId, incidentIds, incidentName, incidentDescription, severity, title,
    summary, status: safeText(payload.to_status ?? payload.status),
    fromStatus: safeText(payload.from_status), toStatus: safeText(payload.to_status),
    confidence: optionalString(payload.confidence),
    conclusion: safeText(payload.conclusion), investigation: safeText(payload.investigation),
    alertDetail: payload.alert_detail && typeof payload.alert_detail === 'object' ? payload.alert_detail : undefined,
    affectedAssetId: optionalString(payload.alert_detail?.affected_asset_id),
    account: safeText(payload.account), edgeCount: payload.edge_cnt,
    hopCount: payload.hop_cnt, compromisedCount: payload.compromised_cnt,
    implant: optionalString(payload.implant),
    nodeId: safeText(payload.node_id), instanceId: safeText(payload.instance_id),
    bindingId: safeText(payload.binding_id), pluginId: safeText(payload.plugin_id),
    verdict: safeText(payload.verdict), recovered: payload.recovered,
    links: safeLinks(payload), link, isRead,
    refreshRequired: type === 'INCIDENT_ACTIVITY',
  }
}

function sendJson(res, status, value) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' })
  res.end(JSON.stringify(value))
}

function identityFor(businessRuntime, anonymousUserName) {
  if (!businessRuntime) return anonymousUserName
  try {
    // 匿名模式沿用配置的通知归属。需要认证的模式按当前主体过滤。
    if (businessRuntime.requiresAuthentication?.() === false) return anonymousUserName
    const identity = businessRuntime.currentIdentity?.() ?? businessRuntime.currentContext?.()?.subject
    if (identity?.id && !identity.shared && identity.identitySource !== 'gateway-shared') return String(identity.id)
  } catch { /* 无法核对模式或身份时省略通知。 */ }
  return ''
}

async function openStores(ctx, initializing, roleNames) {
  const overviewDomain = await ctx.storageDomain.open({
    name: 'security_operations_overview', version: 1,
    tables: { calls: { valueSchema: overviewCallSchema(roleNames) }, activities: { valueSchema: activitySchema } },
  })
  initializing.defer(() => overviewDomain.close())
  const notificationDomain = await ctx.storageDomain.open({
    name: 'security_operations_notifications', version: 1,
    tables: { events: { valueSchema: notificationSchema }, reads: { valueSchema: readSchema } },
  })
  initializing.defer(() => notificationDomain.close())
  const activityDomain = await ctx.storageDomain.open({
    name: 'security_operations_notification_activity', version: 1,
    tables: { incidents: { valueSchema: incidentActivitySchema } },
  })
  initializing.defer(() => activityDomain.close())
  const calls = overviewDomain.table('calls')
  const activities = overviewDomain.table('activities')
  const events = notificationDomain.table('events')
  const reads = notificationDomain.table('reads')
  const incidentActivity = activityDomain.table('incidents')
  return { calls, activities, events, reads, incidentActivity }
}

function createWriteQueue(logger) {
  let pending = Promise.resolve()
  const unhealthy = new Set()
  return {
    enqueue(scope, update) {
      pending = pending.then(update).catch(error => {
        unhealthy.add(scope)
        logger.error('security-operations-ui ' + scope + ' storage failed', error)
      })
      return pending
    },
    wait: () => pending,
    async ready(scope) {
      await pending
      if (unhealthy.has(scope)) throw new Error(scope + ' storage unavailable')
    },
  }
}

function registerOverviewHooks(ctx, initializing, { calls, activities }, writes, roleNames, hours, invalidateAfterThreatActivity) {
  const context = new AsyncLocalStorage()
  const runIds = new Map()
  let lastPruned = 0
  const enqueue = update => writes.enqueue('overview', update)
  const patch = (key, fields) => enqueue(async () => {
    const old = calls.get(key)
    if (old) await calls.put(key, { ...old, ...fields })
  })
  const recordActivity = (key, value) => enqueue(async () => {
    await activities.put(key, value)
    if (value.at - lastPruned < 3_600_000) return
    lastPruned = value.at
    for (const [oldKey, row] of activities.entries()) {
      if (row.at < value.at - hours * 3_600_000) await activities.delete(oldKey)
    }
  })
  initializing.defer(ctx.on('tools/execute', async (exec, next) => {
    invalidateAfterThreatActivity(exec)
    if (!roleNames.has(exec.name)) return next()
    const key = `${exec.agent?.session?.id ?? 'unknown'}:${exec.callId}`
    await enqueue(() => calls.put(key, {
      role: exec.name, callId: String(exec.callId),
      parentSessionId: String(exec.agent?.session?.id ?? 'unknown'),
      startedAt: Date.now(), status: 'running',
    }))
    return context.run(key, next)
  }))
  initializing.defer(ctx.on('subagent/start', info => {
    const key = context.getStore()
    if (!key) return
    runIds.set(String(info.runId), key)
    void patch(key, { childSessionId: String(info.id), runId: String(info.runId) })
  }))
  initializing.defer(ctx.on('subagent/end', info => {
    const key = runIds.get(String(info.runId))
    if (!key) return
    runIds.delete(String(info.runId))
    void enqueue(async () => {
      const old = calls.get(key)
      if (old) await calls.put(key, { ...old, stopReason: String(info.stopReason),
        ...(old.endedAt ? { status: old.status === 'failed' || info.stopReason !== 'completed' ? 'failed' : 'completed' } : {}) })
    })
  }))
  initializing.defer(ctx.on('tools/result', (exec, result) => {
    const sessionId = exec.agent?.session?.id
    if (sessionId) void recordActivity(`${sessionId}:tool:${exec.callId}`, {
      sessionId: String(sessionId), at: Date.now(), toolCalls: 1,
      skillLoads: exec.name === 'skill' && !result.isError ? 1 : 0,
    })
    invalidateAfterThreatActivity(exec, result)
    if (!roleNames.has(exec.name)) return
    const key = `${exec.agent?.session?.id ?? 'unknown'}:${exec.callId}`
    void enqueue(async () => {
      const old = calls.get(key)
      const row = old ?? {
        role: exec.name, callId: String(exec.callId),
        parentSessionId: String(exec.agent?.session?.id ?? 'unknown'), startedAt: Date.now(),
      }
      await calls.put(key, {
        ...row, endedAt: Date.now(),
        status: row.childSessionId
          ? result.isError || row.stopReason && row.stopReason !== 'completed' ? 'failed'
            : row.stopReason === 'completed' ? 'completed' : 'running'
          : 'no_child',
      })
    })
  }))
  initializing.defer(ctx.on('session/event', (session, event) => {
    if (event.type !== 'user/message' || event.data.source.kind !== 'skill-invocation') return
    void recordActivity(`${session.id}:skill:${event.seq}`, {
      sessionId: String(session.id), at: event.time, toolCalls: 0, skillLoads: 1,
    })
  }))
}

function notificationState(ctx, { events, reads, incidentActivity }, writes) {
  const incidentStates = createIncidentStateCache()
  const activityKey = (userKey, incidentId) => JSON.stringify([userKey, incidentId])
  const enqueueNotification = update => writes.enqueue('notification', update)
  const incidentIdsOf = row => [...new Set([row?.incidentId, ...(row?.incidentIds ?? [])].filter(Boolean))]
  const invalidateAfterThreatActivity = (exec, result) => {
    const id = threatRefreshId(ctx, exec, result)
    if (!incidentId(id)) return
    // 仅标记既有卡片需要重新读取；不以工具回执写研判状态，不改变归属或已读规则。
    const known = [...events.entries()].some(([, row]) => incidentIdsOf(normalizeNotification(row, false)).includes(id))
    if (known) incidentStates.invalidate(new Set([id]))
  }
  const pruneNotifications = async now => {
    for (const [index, [key, row]] of [...events.entries()].sort((a, b) => b[1].receivedAt - a[1].receivedAt).entries()) {
      if (row.receivedAt < now - 7 * 86_400_000 || index >= 200) await events.delete(key)
    }
    const live = new Set([...events.entries()].flatMap(([key, row]) => [key,
      ...incidentIdsOf(normalizeNotification(row, false)).map(incidentCardKey)]))
    for (const [key, row] of reads.entries()) if (!live.has(row.eventKey)) await reads.delete(key)
    const visibleIncidents = new Set([...events.entries()].flatMap(([, row]) =>
      row.userNames.flatMap(userKey => incidentIdsOf(normalizeNotification(row, false)).map(id => activityKey(userKey, id)))))
    for (const [key] of incidentActivity.entries()) if (!visibleIncidents.has(key)) await incidentActivity.delete(key)
  }
  const visibleRows = userKey => {
    if (!userKey) return []
    const userReads = [...reads.entries()].filter(([, row]) => row.userKey === userKey).map(([, row]) => row)
    const readKeys = new Set(userReads.map(row => row.eventKey))
    const rows = [...events.entries()].map(([, row]) => row)
      .filter(row => row.userNames.includes(userKey))
      .sort((a, b) => b.receivedAt - a.receivedAt)
      .map(row => normalizeNotification(row, readKeys.has(row.eventKey)))
    const updates = new Map([...incidentActivity.entries()].map(([, row]) => row)
      .filter(row => row.userKey === userKey).map(row => [row.incidentId, row.updatedAt]))
    return projectNotificationCards(rows, updates, new Map(userReads.map(row => [row.eventKey, row.readAt])))
  }
  const notificationSnapshot = userKey => {
    const items = visibleRows(userKey)
    return { items, unreadCount: items.filter(item => !item.isRead).length }
  }
  const receiveNotification = async message => {
    if (typeof message !== 'string' || Buffer.byteLength(message, 'utf8') > 1_048_576) return
    let payload
    try { payload = JSON.parse(message) } catch (error) { ctx.logger.error('security notification JSON invalid', error); return }
    if (!payload || typeof payload !== 'object' || typeof payload.type !== 'string' || !Array.isArray(payload.user_names)
      || payload.user_names.some(value => typeof value !== 'string' || !value.trim())) return
    const userNames = [...new Set(payload.user_names.map(String))]
    const topic = 'notify.ws.incident'
    const eventKey = stableEventKey(topic, payload)
    // A duplicate activity still signals changed SOC state; card/read dedup is separate.
    incidentStates.invalidate(incidentIdsOf(normalizeNotification({ eventKey, topic, type: payload.type,
      userNames, receivedAt: Date.now(), payload }, false)))
    await enqueueNotification(async () => {
      if (events.get(eventKey)) return
      await events.put(eventKey, { eventKey, topic, type: payload.type, userNames,
        receivedAt: Date.now(), payload })
      await pruneNotifications(Date.now())
    })
  }
  return { incidentIdsOf, invalidateAfterThreatActivity, visibleRows, notificationSnapshot, receiveNotification, incidentStates, activityKey, enqueueNotification }
}

function registerOverviewRoutes(ctx, registerApiRoute, initializing, { calls, activities }, writes, roles, hours, config) {
  initializing.defer(registerApiRoute({ kind: 'exact', path: '/api/security-operations/ui-config', handler: async (req, res) => {
    if (req.method !== 'GET') { res.writeHead(405, { allow: 'GET' }); res.end(); return }
    // Expose only presentation settings, never the plugin's connection configuration.
    const value = config.icons ?? {}
    const icon = input => typeof input === 'string' && input.length <= 2000 ? input.trim() : ''
    const dictionary = input => Object.fromEntries(Object.entries(input && typeof input === 'object' ? input : {})
      .filter(([key]) => /^[A-Za-z0-9_-]{1,128}$/.test(key)).map(([key, value]) => [key, icon(value)]))
    sendJson(res, 200, { icons: { hero: icon(value.hero), mainAgent: icon(value.mainAgent),
      childAgents: dictionary(value.childAgents), employees: dictionary(value.employees) } })
  }}))
  initializing.defer(registerApiRoute({ kind: 'exact', path: '/api/security-operations/overview', handler: async (req, res) => {
    if (req.method !== 'GET') { res.writeHead(405, { allow: 'GET' }); res.end(); return }
      try {
        await writes.ready('overview')
        const { items } = await ctx.sessionController.list({}, new AbortController().signal)
        const since = Date.now() - hours * 3_600_000
        const allCalls = [...calls.entries()].map(([, row]) => row)
        const recent = allCalls.filter(row => row.startedAt >= since)
        const sessions = new Map(items.map(item => [String(item.sessionId), item]))
        const parent = items.filter(item => !item.parentSessionId && !item.blank)
        const activeParent = parent.filter(item => item.running)
        const activity = [...activities.entries()].map(([, row]) => row).filter(row => row.at >= since)
        const counts = ids => activity.reduce((sum, row) => {
          if (ids.has(row.sessionId)) {
            sum.toolCalls += row.toolCalls
            sum.skillLoads += row.skillLoads
          }
          return sum
        }, { toolCalls: 0, skillLoads: 0 })
        const roleSummaries = roles.map(([id, title]) => {
          const rows = recent.filter(row => row.role === id).sort((a, b) => b.startedAt - a.startedAt)
          const children = new Set(allCalls.filter(row => row.role === id && row.childSessionId).map(row => row.childSessionId))
          const active = rows.filter(row => row.status === 'running' && sessions.get(row.childSessionId)?.running).length
          const unknown = rows.filter(row => row.status === 'running' && !sessions.get(row.childSessionId)?.running).length
          return {
            id, title, state: active ? 'running' : unknown ? 'unknown' : 'idle',
            ...counts(children),
            active, completed: rows.filter(row => row.status === 'completed').length,
            failed: rows.filter(row => row.status === 'failed').length,
            noChild: rows.filter(row => row.status === 'no_child').length,
            unknown, recent: rows.slice(0, 5),
          }
        })
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
        res.end(JSON.stringify({
          windowHours: hours, asOf: Date.now(),
          parent: { state: activeParent.length ? 'running' : 'idle', active: activeParent.length,
            sessions: parent.length, recentSessionId: parent[0]?.sessionId ?? null,
            ...counts(new Set(parent.map(item => String(item.sessionId)))) },
          roles: roleSummaries,
        }))
      } catch (error) {
        ctx.logger.error('security-operations-ui overview unavailable', error)
        res.writeHead(503, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
        res.end(JSON.stringify({ error: 'overview unavailable' }))
      }
    },
  }))
}

function incidentStateHandler(ctx, config, businessRuntime, dependencies, { incidentActivity }, writes, notifications, identityFor) {
  const { visibleRows, incidentIdsOf, activityKey, incidentStates, enqueueNotification } = notifications
  return async (req, res) => {
    if (req.method !== 'POST') { res.writeHead(405, { allow: 'POST' }); res.end(); return }
    let readerPromise
    try {
      let body
      try { body = JSON.parse(await readBody(req)) }
      catch { sendJson(res, 400, { error: 'invalid request body' }); return }
      if (!Array.isArray(body?.incidentIds) || body.incidentIds.length > 50 || !body.incidentIds.length
        || body.incidentIds.some(id => typeof id !== 'string' || !/^INC-[A-Za-z0-9_-]{1,100}$/.test(id))
        || (body.refresh !== undefined && typeof body.refresh !== 'boolean')) {
        sendJson(res, 400, { error: 'invalid incidentIds or refresh' }); return
      }
      await writes.ready('notification')
      const userKey = identityFor()
      const visible = new Set(visibleRows(userKey).flatMap(incidentIdsOf))
      const ids = [...new Set(body.incidentIds)]
      if (ids.some(id => !visible.has(id))) { sendJson(res, 404, { error: 'incident not found' }); return }
      const runtime = businessRuntime ?? ctx.mcpSessionManager
      const groupId = config.runtimeGroupId ?? THREAT_GROUP
      if (!runtime?.groupUrl || !runtime?.groupFetch) throw new Error('trusted incident transport unavailable')
      const groupUrl = runtime.groupUrl(groupId)
      const scope = JSON.stringify([userKey, runtime.binding, groupId, groupUrl])
      const read = async id => {
        if (!readerPromise) readerPromise = (async () => {
          const createReader = dependencies.createIncidentResourceReader
            ?? (await import('./threat-incident-reader.mjs')).createIncidentResourceReader
          return createReader({ groupUrl, fetch: runtime.groupFetch(groupId), requestTimeoutMs: 15000 })
        })()
        return (await readerPromise).read(id)
      }
      const items = await Promise.all(ids.map(id => incidentStates.get(scope, id, body.refresh === true, read)))
      await enqueueNotification(async () => {
        for (const state of items) {
          const key = activityKey(userKey, state.incidentId)
          const previous = incidentActivity.get(key)
          const next = nextIncidentActivity(previous, userKey, state, Date.now(), value => createHash('sha256').update(value).digest('hex'))
          if (next && next !== previous) await incidentActivity.put(key, next)
        }
      })
      sendJson(res, 200, { items: items.map(state => ({ ...state,
        updatedAt: incidentActivity.get(activityKey(userKey, state.incidentId))?.updatedAt ?? 0 })), queriedAt: Date.now() })
    } catch (error) {
      ctx.logger.error('incident state query unavailable', error)
      sendJson(res, 503, { error: 'incident state unavailable' })
    } finally {
      if (readerPromise) await readerPromise.then(reader => reader.close()).catch(() => undefined)
    }
  }
}

function registerNotificationRoutes(ctx, registerApiRoute, initializing, { reads }, writes, notifications, identityFor, stateHandler) {
  const { visibleRows, notificationSnapshot, enqueueNotification } = notifications
  initializing.defer(registerApiRoute({ kind: 'exact', path: '/api/security-operations/notifications', handler: async (req, res) => {
    if (req.method !== 'GET') { res.writeHead(405, { allow: 'GET' }); res.end(); return }
    try {
      await writes.ready('notification')
      sendJson(res, 200, notificationSnapshot(identityFor()))
    } catch (error) {
      ctx.logger.error('security-operations-ui notifications unavailable', error)
      sendJson(res, 503, { error: 'notifications unavailable', items: [], unreadCount: 0 })
    }
  }}))
  initializing.defer(registerApiRoute({ kind: 'exact', path: '/api/security-operations/incidents/state', handler: stateHandler }))
  initializing.defer(registerApiRoute({ kind: 'exact', path: '/api/security-operations/notifications/read', handler: async (req, res) => {
    if (req.method !== 'POST') { res.writeHead(405, { allow: 'POST' }); res.end(); return }
    try {
      const userKey = identityFor()
      const body = JSON.parse(await readBody(req))
      const eventKey = typeof body?.eventKey === 'string' ? body.eventKey : ''
      if (body?.updatedAt !== undefined && (!Number.isFinite(body.updatedAt) || body.updatedAt < 0)) {
        sendJson(res, 400, { error: 'invalid updatedAt' }); return
      }
      await writes.wait()
      const row = visibleRows(userKey).find(item => item.eventKey === eventKey)
      if (!eventKey || !row) { sendJson(res, 404, { error: 'notification not found' }); return }
      // Only acknowledge the displayed revision; a concurrent newer update stays unread.
      const readAt = Math.min(body.updatedAt ?? row.updatedAt, row.updatedAt)
      await enqueueNotification(() => {
        const key = `${userKey}:${eventKey}`
        return reads.put(key, { userKey, eventKey, readAt: Math.max(readAt, reads.get(key)?.readAt ?? 0) })
      })
      await writes.wait()
      sendJson(res, 200, notificationSnapshot(userKey))
    } catch (error) {
      ctx.logger.error('security-operations-ui notification read failed', error)
      sendJson(res, 400, { error: 'notification read failed' })
    }
  }}))
}

async function mountUi(ctx, config, dependencies) {
  await using initializing = new AsyncDisposableStack()
  const hours = 24
  const stores = await openStores(ctx, initializing, roleNames)
  const writes = createWriteQueue(ctx.logger)
  initializing.defer(writes.wait)
  const notifications = notificationState(ctx, stores, writes)

  let businessRuntime
  try { businessRuntime = ctx.get('businessRuntime') } catch { businessRuntime = undefined }
  const registerApiRoute = options => businessRuntime?.registerApiRoute
    ? businessRuntime.registerApiRoute(options.path, options.handler)
    : ctx.webServer.register(options)
  const anonymousUserName = typeof config?.anonymousUserName === 'string' && config.anonymousUserName.trim()
    ? config.anonymousUserName.trim() : 'admin'
  const identity = () => identityFor(businessRuntime, anonymousUserName)
  registerOverviewHooks(ctx, initializing, stores, writes, roleNames, hours, notifications.invalidateAfterThreatActivity)
  registerOverviewRoutes(ctx, registerApiRoute, initializing, stores, writes, roles, hours, config)
  const stateHandler = incidentStateHandler(ctx, config, businessRuntime, dependencies, stores, writes, notifications, identity)
  registerNotificationRoutes(ctx, registerApiRoute, initializing, stores, writes, notifications, identity, stateHandler)

  const nats = config?.nats
  if (typeof nats?.url === 'string' && nats.url) {
    const subjects = Array.isArray(nats.subjects) && nats.subjects.length
      ? nats.subjects.filter(value => typeof value === 'string' && value.trim()) : DEFAULT_SUBJECTS
    initializing.defer(createNatsSubscriber({ url: nats.url, subjects, onMessage: notifications.receiveNotification, logger: ctx.logger }))
  }
  const mounted = initializing.move()
  return () => mounted.disposeAsync()
}

export async function apply(ctx, config = {}, dependencies = {}) {
  await ctx.effect(() => mountUi(ctx, config, dependencies))
}
