import { notificationIncidentIds, type IncidentNotification, type IncidentState } from './notification-actions.ts'

type Notification = IncidentNotification & {
  eventKey: string; receivedAt: number; isRead: boolean; links: string[]; updatedAt?: number
}
export type IncidentActivity = {
  userKey: string; incidentId: string; signature: string; updatedAt: number; stateVersion?: number | null
}

export const incidentCardKey = (id: string) => `incident:${id}`

/** Keep transport messages intact; expose one stable, independently readable card per incident. */
export function projectNotificationCards<T extends Notification>(rows: readonly T[], activity: ReadonlyMap<string, number> = new Map(), readAt: ReadonlyMap<string, number> = new Map()) {
  const cards = new Map<string, T & { updatedAt: number }>()
  for (const row of [...rows].sort((a, b) => b.receivedAt - a.receivedAt || a.eventKey.localeCompare(b.eventKey))) {
    const ids = notificationIncidentIds(row)
    if (!ids.length) {
      cards.set(row.eventKey, { ...row, updatedAt: row.receivedAt })
      continue
    }
    for (const id of ids) {
      const key = incidentCardKey(id)
      const previous = cards.get(key)
      // A batch's name/description cannot be attributed to any one of its incidents.
      const incidentName = ids.length === 1 ? row.incidentName : ''
      const incidentDescription = ids.length === 1 ? row.incidentDescription : ''
      if (previous) {
        cards.set(key, { ...previous,
          incidentName: previous.incidentName || incidentName,
          incidentDescription: previous.incidentDescription || incidentDescription,
          severity: previous.severity || row.severity,
          links: [...new Set([...previous.links, ...row.links])],
        })
        continue
      }
      const stateAt = activity.get(id) ?? 0
      const updatedAt = Math.max(row.receivedAt, stateAt)
      cards.set(key, { ...row, eventKey: key, incidentId: id, incidentIds: [id],
        incidentName, incidentDescription, updatedAt,
        isRead: (readAt.get(key) ?? -Infinity) >= updatedAt || (row.isRead && stateAt <= row.receivedAt),
      })
    }
  }
  return [...cards.values()].sort((a, b) => b.updatedAt - a.updatedAt || b.receivedAt - a.receivedAt || a.eventKey.localeCompare(b.eventKey))
}

/** Poll time and temporary query failures are not incident updates. Persist only semantic changes. */
export function nextIncidentActivity(previous: IncidentActivity | undefined, userKey: string, state: IncidentState & { attemptedAt?: number }, now: number, hash: (value: string) => string): IncidentActivity | undefined {
  if (!state.fresh || state.error) return previous
  if (previous?.stateVersion != null && state.stateVersion != null && state.stateVersion < previous.stateVersion) return previous
  const { checkedAt, fresh, error, attemptedAt, updatedAt, ...semantic } = state
  const signature = hash(JSON.stringify(semantic))
  if (previous?.signature === signature) return previous
  return { userKey, incidentId: state.incidentId, signature, stateVersion: state.stateVersion,
    updatedAt: previous ? Math.max(now, previous.updatedAt + 1) : 0 }
}
