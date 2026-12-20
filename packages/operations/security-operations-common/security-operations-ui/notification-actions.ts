export type IncidentNotification = {
  type: string
  incidentId?: string
  incidentIds?: readonly string[]
  incidentName?: string
  incidentDescription?: string
  title?: string
  summary?: string
  status?: string
  severity?: string
  receivedAt?: number
  updatedAt?: number
}

/** 仅消费当前用户可见通知；未收到完成通知并不证明事件尚未研判。 */
export function notificationIncidentIds(item: IncidentNotification): string[] {
  const values: unknown[] = [item.incidentId, ...(Array.isArray(item.incidentIds) ? item.incidentIds : [])]
  return [...new Set(values.filter((id): id is string => typeof id === 'string' && !!id.trim()).map(id => id.trim()))]
}

export function notificationList<T extends IncidentNotification & { isRead: boolean }>(items: readonly T[], showWithoutId = false) {
  const visible = showWithoutId ? items : items.filter(item => notificationIncidentIds(item).length > 0)
  return { items: [...visible].sort((a, b) => (b.updatedAt ?? b.receivedAt ?? 0) - (a.updatedAt ?? a.receivedAt ?? 0)), unreadCount: visible.filter(item => !item.isRead).length, hiddenCount: items.length - visible.length }
}

export const investigationStateLabels = { pending: '待研判', running: '研判中', completed: '已研判', failed: '研判失败', stale: '待复核', unknown: '状态待确认' }
export type IncidentState = {
  incidentId: string; state: keyof typeof investigationStateLabels; judgeStatus: string
  canDraft: boolean; fresh: boolean; checkedAt: number; error?: string
  incidentName?: string; incidentDescription?: string; lifecycleStatus?: string; investigationStatus?: string
  summary?: string; verdict?: string; confidence?: number | null; judgeTime?: string; leaseUntil?: string; retryAt?: string
  failureReason?: string; validationStatus?: string; latestJudgementId?: string
  stateVersion?: number | null; updatedAt?: number
  evidenceVersion?: number | null; basedEvidenceVersion?: number | null; reportUrl?: string
  severity?: string; affectedAssetId?: string; sourceIp?: string; targetIp?: string
}
export type IncidentStates = Record<string, IncidentState>

export type IncidentTone = 'danger' | 'warning' | 'safe' | 'neutral' | 'pending' | 'running' | 'failed' | 'stale'

/** 与业务结论含义一致；未知值不推测为攻击，也不直接显示内部枚举。 */
export function investigationConclusion(verdict?: string): { label: string; tone: IncidentTone } {
  const value = verdict?.trim().toUpperCase()
  switch (value) {
    case 'TRUE_POSITIVE': case '真实告警': return { label: '真实告警', tone: 'danger' }
    case 'ATTACK': case '攻击': return { label: '攻击', tone: 'danger' }
    case 'MALICIOUS': case '恶意': return { label: '恶意', tone: 'danger' }
    case 'SUSPICIOUS': case '可疑': return { label: '可疑', tone: 'warning' }
    case 'SUSPECTED': case '疑似': return { label: '疑似', tone: 'warning' }
    case 'FALSE_POSITIVE': case '误报': return { label: '误报', tone: 'safe' }
    case 'BENIGN': case '正常行为': return { label: '正常行为', tone: 'safe' }
    case 'INCONCLUSIVE': case 'UNKNOWN': case '无法确定': return { label: '无法确定', tone: 'neutral' }
    case undefined: case '': return { label: '未提供结论', tone: 'neutral' }
    default: return { label: '结论待确认', tone: 'neutral' }
  }
}

export function incidentPresentation(state: keyof typeof investigationStateLabels, detail?: IncidentState) {
  const conclusion = investigationConclusion(detail?.verdict)
  const hasConclusion = state === 'completed' || (state !== 'pending' && !!detail?.verdict?.trim())
  return {
    tone: (state === 'completed' ? conclusion.tone : state === 'unknown' ? 'neutral' : state) as IncidentTone,
    conclusion: hasConclusion ? { ...conclusion, prefix: state === 'stale' ? '结论' : state === 'completed' ? '研判结论' : '上次结论' } : undefined,
  }
}

export function notificationAction(item: IncidentNotification, current: IncidentStates) {
  const ids = notificationIncidentIds(item)
  const states = ids.map(id => {
    const detail = current[id]
    return { id, state: detail?.state ?? 'unknown', detail }
  })
  return { ids, states, pendingIds: states.filter(row => row.state === 'pending' && row.detail?.fresh && row.detail.canDraft).map(row => row.id) }
}

/** 通知正文仅作为不可信业务数据；仅填入草稿，由用户核对后发送。 */
export function investigationDraft(item: IncidentNotification, ids: readonly string[], current?: IncidentStates): string {
  if (!ids.length) return ''
  return ids.map(id => {
    const metadata = current ? current[id] : ids.length === 1 ? item : undefined
    const name = metadata?.incidentName?.trim()
    const description = metadata?.incidentDescription?.trim()
    return `请研判以下威胁事件：${id}${name ? `（${name}）` : ''}${description ? `\n事件描述：${description}` : ''}`
  }).join('\n\n')
}

/** 按事件去重；清空草稿后可再次填入，成功填入后三秒内不重复追加。 */
export function draftIncidentIds(ids: readonly string[], draft: string, lastInserted: ReadonlyMap<string, number>, now: number): string[] {
  return ids.filter(id => {
    const escaped = id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const present = new RegExp(`(^|[^A-Za-z0-9_-])${escaped}(?=$|[^A-Za-z0-9_-])`).test(draft)
    return !present && now - (lastInserted.get(id) ?? -Infinity) >= 3000
  })
}
