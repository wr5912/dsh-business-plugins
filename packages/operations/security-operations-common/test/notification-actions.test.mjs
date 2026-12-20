import assert from 'node:assert/strict'
import { test } from 'node:test'
import { draftIncidentIds, notificationIncidentIds, notificationAction, investigationDraft, notificationList, investigationConclusion, incidentPresentation } from '../security-operations-ui/notification-actions.ts'

const activity = { type: 'INCIDENT_ACTIVITY', incidentId: ' INC-A ', incidentIds: ['INC-A', 'INC-B', '', null, {}], status: 'NEW' }
const completed = { type: 'AI_INVESTIGATION_READY', incidentId: 'INC-A', isRead: true }

test('事件 ID 合并去重，忽略无效值', () => {
  assert.deepEqual(notificationIncidentIds(activity), ['INC-A', 'INC-B'])
})
test('无事件 ID 的采集告警不产生研判草稿', () => {
  const item = { type: 'COLLECTION_ALERT' }
  assert.deepEqual(notificationAction(item, []).ids, [])
  assert.equal(investigationDraft(item, []), '')
})
const current = (state, canDraft = false, fresh = true) => ({ state, canDraft, fresh })
test('旧 NEW 和旧完成通知均服从权威研判状态', () => {
  for (const item of [activity, completed]) {
    for (const state of ['running', 'completed', 'failed', 'stale', 'unknown']) {
      const action = notificationAction(item, { 'INC-A': current(state) })
      assert.equal(action.states[0].state, state)
      assert.deepEqual(action.pendingIds, [])
    }
  }
})
test('混合批量仅填入刚核实且从未研判的事件', () => {
  const states = { 'INC-A': current('completed'), 'INC-B': current('pending', true) }
  assert.deepEqual(notificationAction(activity, states).pendingIds, ['INC-B'])
  assert.deepEqual(notificationAction(activity, { 'INC-B': current('pending', true, false) }).pendingIds, [])
  assert.deepEqual(notificationAction(activity, {}).pendingIds, [])
})
test('业务结论翻译为中文并区分风险，未知结论不冒充安全或攻击', () => {
  for (const [verdict, label, tone] of [
    ['TRUE_POSITIVE', '真实告警', 'danger'], ['攻击', '攻击', 'danger'],
    ['SUSPICIOUS', '可疑', 'warning'], ['疑似', '疑似', 'warning'],
    ['FALSE_POSITIVE', '误报', 'safe'], ['BENIGN', '正常行为', 'safe'],
    ['INCONCLUSIVE', '无法确定', 'neutral'], ['', '未提供结论', 'neutral'],
    ['NEW_UNRECOGNIZED_VALUE', '结论待确认', 'neutral'],
  ]) assert.deepEqual(investigationConclusion(verdict), { label, tone })
})
test('待复核保留独立状态标签和结论文案，进行中的旧结果有明确标记', () => {
  const detail = { ...current('stale'), verdict: 'SUSPICIOUS' }
  assert.deepEqual(incidentPresentation('stale', detail), { tone: 'stale', conclusion: { label: '可疑', tone: 'warning', prefix: '结论' } })
  assert.equal(incidentPresentation('running', detail).conclusion.prefix, '上次结论')
  assert.equal(incidentPresentation('pending', detail).conclusion, undefined)
  assert.equal(incidentPresentation('completed', { ...detail, verdict: 'TRUE_POSITIVE' }).tone, 'danger')
})
test('批量事件各用自己的标签，误报不改变同条通知内其他事件的标签', () => {
  const safe = { ...current('completed'), verdict: 'FALSE_POSITIVE' }
  for (const [other, expectedTone] of [
    [current('running'), 'running'], [current('pending', true), 'pending'],
    [current('failed'), 'failed'], [current('stale'), 'stale'], [undefined, 'neutral'],
    [{ ...current('completed'), verdict: 'TRUE_POSITIVE' }, 'danger'],
  ]) {
    const { states } = notificationAction(activity, { 'INC-A': safe, 'INC-B': other })
    assert.deepEqual(states.map(row => [row.id, incidentPresentation(row.state, row.detail).tone]),
      [['INC-A', 'safe'], ['INC-B', expectedTone]])
  }
})
test('自然文案不使用失败摘要，批量名称和描述各自对应', () => {
  const item = { type: 'INCIDENT', title: 'SOC 威胁通知', summary: '失败的旧摘要' }
  assert.equal(investigationDraft(item, ['INC-X']), '请研判以下威胁事件：INC-X')
  const states = { 'INC-X': { incidentName: '异常登录', incidentDescription: '异地登录。' }, 'INC-Y': { incidentName: '异常进程' } }
  assert.equal(investigationDraft(item, ['INC-X', 'INC-Y'], states), '请研判以下威胁事件：INC-X（异常登录）\n事件描述：异地登录。\n\n请研判以下威胁事件：INC-Y（异常进程）')
})
test('按事件去重，三秒后且草稿已清空才可再次填入', () => {
  const ids = ['INC-A', 'INC-B']
  const lastInserted = new Map([['INC-A', 1000]])
  assert.deepEqual(draftIncidentIds(ids, '', lastInserted, 3999), ['INC-B'])
  assert.deepEqual(draftIncidentIds(ids, '请研判以下威胁事件：INC-A', lastInserted, 5000), ['INC-B'])
  assert.deepEqual(draftIncidentIds(ids, '', lastInserted, 4000), ids)
  assert.deepEqual(draftIncidentIds(['INC-A'], '请研判以下威胁事件：INC-AB', new Map(), 5000), ['INC-A'])
})

test('默认隐藏无事件 ID 消息，计数仅包含当前可见项', () => {
  const noId = { type: 'COLLECTION_ALERT', isRead: false }
  const single = { type: 'INCIDENT_STATE', incidentId: 'INC-A', isRead: false }
  const batch = { type: 'INCIDENT_ACTIVITY', incidentIds: ['INC-B'], isRead: true }
  const result = notificationList([noId, single, batch])
  assert.deepEqual(result.items, [single, batch])
  assert.equal(result.unreadCount, 1)
  assert.equal(result.hiddenCount, 1)
})
test('开启开关后恢复全部消息和未读数，不改变顺序或已读状态', () => {
  const items = Object.freeze([
    Object.freeze({ type: 'COLLECTION_ALERT', isRead: false }),
    Object.freeze({ type: 'INCIDENT_ACTIVITY', incidentIds: ['INC-B'], isRead: true }),
  ])
  const result = notificationList(items, true)
  assert.deepEqual(result.items, items)
  assert.equal(result.unreadCount, 1)
  assert.equal(result.hiddenCount, 0)
  assert.equal(items[0].isRead, false)
})
test('事件流水和告警 ID 不替代威胁事件 ID，空白及无效值仍被隐藏', () => {
  const items = [
    { type: 'COLLECTION_ALERT', eventId: 'EV-A', alertId: 'ALT-A', isRead: false },
    { type: 'INCIDENT_ACTIVITY', incidentId: ' ', incidentIds: ['', null, {}], isRead: false },
    { type: 'INCIDENT_ACTIVITY', incidentIds: [' INC-C '], isRead: false },
  ]
  const result = notificationList(items)
  assert.deepEqual(result.items, [items[2]])
  assert.equal(result.hiddenCount, 2)
  assert.equal(result.unreadCount, 1)
})
test('全部消息被筛选掉时可见总数与未读数均为零', () => {
  const result = notificationList([{ type: 'COLLECTION_ALERT', isRead: false }])
  assert.deepEqual(result.items, [])
  assert.equal(result.unreadCount, 0)
  assert.equal(result.hiddenCount, 1)
  assert.deepEqual(notificationList([]), { items: [], unreadCount: 0, hiddenCount: 0 })
})
