const text = value => typeof value === 'string' ? value.trim().slice(0, 12000) : ''
const states = { PENDING: 'pending', IN_PROGRESS: 'running', DONE: 'completed', FAILED: 'failed', STALE: 'stale' }

export function normalizeIncidentState(payload, incidentId, checkedAt = Date.now()) {
  if (!payload || typeof payload !== 'object' || (payload.code !== undefined && Number(payload.code) !== 200)) {
    throw new Error('incident query rejected')
  }
  const row = payload.data ?? payload
  if (row.incidentId !== incidentId) throw new Error('incident response mismatch')
  const judgeStatus = text(row.judgeStatus).toUpperCase()
  // Lifecycle NEW and the legacy investigationStatus never establish eligibility.
  const state = Object.hasOwn(row, 'judgeStatus') && row.judgeStatus === null ? 'pending' : states[judgeStatus] ?? 'unknown'
  const neverStarted = state === 'pending' && !row.latestJudgementId && !row.judgeTime && !row.judgeLeaseUntil
    && !row.judgeSummary && !row.judgeVerdict && row.judgeBasedEvidenceVersion == null
  return { incidentId, state, judgeStatus, canDraft: neverStarted, fresh: true, checkedAt,
    incidentName: text(row.incidentName), incidentDescription: text(row.incidentDescription ?? row.description),
    lifecycleStatus: text(row.status), investigationStatus: text(row.investigationStatus),
    summary: text(row.judgeSummary), verdict: text(row.judgeVerdict),
    confidence: typeof row.judgeConfidence === 'number' ? row.judgeConfidence : null,
    judgeTime: text(row.judgeTime), leaseUntil: text(row.judgeLeaseUntil), retryAt: text(row.judgeRetryAt),
    failureReason: text(row.judgeFailureReason ?? row.judgeError),
    validationStatus: text(row.judgeValidationStatus), latestJudgementId: text(row.latestJudgementId),
    stateVersion: Number.isSafeInteger(row.judgeStateVersion) && row.judgeStateVersion >= 0 ? row.judgeStateVersion : null,
    evidenceVersion: row.judgeEvidenceVersion ?? null, basedEvidenceVersion: row.judgeBasedEvidenceVersion ?? null,
    severity: text(row.severity), affectedAssetId: text(row.affectedAssetId),
    sourceIp: text(row.sourceIp), targetIp: text(row.targetIp),
    reportUrl: /^https?:\/\//i.test(text(row.judgeReportUrl)) ? text(row.judgeReportUrl) : '',
  }
}

/** Per-instance cache; callers supply the trusted identity and transport scope. */
export function createIncidentStateCache({ now = Date.now, ttl = 5000, limit = 4 } = {}) {
  const cache = new Map()
  const inflight = new Map()
  const generations = new Map()
  let active = 0
  const waiting = []
  async function limited(task) {
    if (active >= limit) await new Promise(resolve => waiting.push(resolve))
    else active++
    try { return await task() }
    finally { const next = waiting.shift(); if (next) next(); else active-- }
  }
  return {
    invalidate(ids) {
      for (const id of ids) {
        generations.set(id, (generations.get(id) ?? 0) + 1)
        for (const [key, row] of cache) if (row.incidentId === id) cache.set(key, { ...row, invalidated: true })
      }
    },
    async get(scope, incidentId, refresh, read) {
      const key = JSON.stringify([scope, incidentId])
      const previous = cache.get(key)
      if (!refresh && previous && !previous.invalidated && now() - previous.checkedAt < ttl) return { ...previous, fresh: true }
      if (inflight.has(key)) return inflight.get(key)
      const generation = generations.get(incidentId) ?? 0
      const pending = limited(async () => {
        try {
          const value = normalizeIncidentState(await read(incidentId), incidentId, now())
          if ((generations.get(incidentId) ?? 0) !== generation) return { ...value, fresh: false, canDraft: false, error: 'state_changed' }
          if (previous?.stateVersion != null && value.stateVersion != null && value.stateVersion < previous.stateVersion)
            return { ...previous, fresh: false, canDraft: false, error: 'older_state', attemptedAt: now() }
          cache.set(key, value)
          // Bound memory even when users and incidents change over time.
          if (cache.size > 2000) cache.delete(cache.keys().next().value)
          return value
        } catch {
          return { ...(previous ?? { incidentId, state: 'unknown', judgeStatus: '', checkedAt: 0 }),
            canDraft: false, fresh: false, error: 'query_unavailable', attemptedAt: now() }
        }
      }).finally(() => inflight.delete(key))
      inflight.set(key, pending)
      return pending
    },
  }
}
