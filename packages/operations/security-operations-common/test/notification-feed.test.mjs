import assert from 'node:assert/strict'
import test from 'node:test'
import { createHash } from 'node:crypto'
import { apply, inject, name } from '@hep-business/security-operations-common/security-operations-ui'
import { nextIncidentActivity, projectNotificationCards } from '#notification-feed'

test('公开工作台入口可装载为原生插件', () => {
  assert.equal(name, 'dsh-security-operations-ui')
  assert.ok(inject.includes('webServer'))
  assert.equal(typeof apply, 'function')
})

const hash = value => createHash('sha256').update(value).digest('hex')
const row = (key, receivedAt, ids, fields = {}) => ({ eventKey: key, receivedAt, type: 'INCIDENT', incidentIds: ids, isRead: false, links: [], ...fields })
const pending = { incidentId: 'INC-A', state: 'pending', judgeStatus: 'PENDING', stateVersion: 1, fresh: true, canDraft: true, checkedAt: 100 }
const observe = (previous, state, at) => nextIncidentActivity(previous, 'admin', state, at, hash)

test('合并活动、状态、完成通知和批量重复 ID，卡片身份稳定且保留事件资料', () => {
  const rows = [row('new', 100, ['INC-A'], { incidentName: '异常登录', incidentDescription: '异地登录', links: ['https://a.test/'] }),
    row('batch', 200, ['INC-B', 'INC-A', ' INC-A '], { incidentName: '批量标题', incidentDescription: '多个事件变化' }),
    row('ready', 300, ['INC-A'], { type: 'AI_INVESTIGATION_READY', verdict: 'ATTACK', links: ['https://b.test/'] })]
  const cards = projectNotificationCards(rows)
  assert.deepEqual(cards.map(card => card.eventKey), ['incident:INC-A', 'incident:INC-B'])
  assert.deepEqual(cards.map(card => card.incidentIds), [['INC-A'], ['INC-B']])
  assert.equal(cards[0].verdict, 'ATTACK')
  assert.equal(cards[0].incidentName, '异常登录')
  assert.equal(cards[0].incidentDescription, '异地登录')
  assert.equal(cards[1].incidentName, '')
  assert.deepEqual(cards[0].links, ['https://b.test/', 'https://a.test/'])
  assert.equal(rows[2].eventKey, 'ready', '不改写通知原始记录')
})

test('状态更新前移原卡片，旧通知晚返回也不倒退更新时间', () => {
  const rows = [row('a', 100, ['INC-A']), row('b', 200, ['INC-B'])]
  const cards = projectNotificationCards(rows, new Map([['INC-A', 300]]))
  assert.deepEqual(cards.map(card => card.incidentId), ['INC-A', 'INC-B'])
  assert.equal(cards[0].updatedAt, 300)
  assert.equal(cards[0].receivedAt, 100)
  assert.deepEqual(projectNotificationCards([...rows].reverse(), new Map([['INC-A', 300]])), cards)
})

test('事件独立已读；新消息与新状态使同一张卡片重新未读', () => {
  const rows = [row('batch', 100, ['INC-A', 'INC-B'])]
  const reads = new Map([['incident:INC-A', 100]])
  assert.deepEqual(projectNotificationCards(rows, undefined, reads).map(card => card.isRead), [true, false])
  assert.equal(projectNotificationCards(rows, new Map([['INC-A', 200]]), reads)[0].isRead, false)
  assert.equal(projectNotificationCards([...rows, row('a-update', 200, ['INC-A'])], undefined, reads)[0].isRead, false)
})

test('兼容历史已读记录，无事件 ID 的消息继续独立展示', () => {
  const cards = projectNotificationCards([row('a', 100, ['INC-A'], { isRead: true }), row('system', 200, [], { isRead: true })])
  assert.deepEqual(cards.map(card => [card.eventKey, card.isRead]), [['system', true], ['incident:INC-A', true]])
  assert.equal(projectNotificationCards([row('a', 100, ['INC-A'], { isRead: true })], new Map([['INC-A', 300]]))[0].isRead, false)
})

test('首次查询只建立基线；普通轮询、读取和错误恢复不会反复前移', () => {
  const initial = observe(undefined, pending, 100)
  assert.equal(initial.updatedAt, 0)
  assert.equal(observe(initial, { ...pending, checkedAt: 200, updatedAt: 999 }, 200), initial)
  assert.equal(observe(initial, { ...pending, fresh: false, error: 'query_unavailable', canDraft: false }, 300), initial)
  assert.equal(observe(initial, { ...pending, checkedAt: 400 }, 400), initial)
})

test('研判状态、中文结论和证据版本的真实变化各更新一次，拒绝旧版本倒退', () => {
  let record = observe(undefined, pending, 100)
  const running = { ...pending, state: 'running', judgeStatus: 'IN_PROGRESS', stateVersion: 2, canDraft: false }
  record = observe(record, running, 200)
  assert.equal(record.updatedAt, 200)
  assert.equal(observe(record, pending, 250), record)
  const done = { ...running, state: 'completed', judgeStatus: 'DONE', stateVersion: 3, verdict: 'ATTACK', summary: '确认攻击。' }
  record = observe(record, done, 300)
  assert.equal(record.updatedAt, 300)
  assert.equal(observe(record, { ...done, checkedAt: 400 }, 400), record)
  record = observe(record, { ...done, evidenceVersion: 2 }, 500)
  assert.equal(record.updatedAt, 500)
  assert.equal(record.signature.length, 64, '持久层仅记录摘要，不复制业务详情')
})
