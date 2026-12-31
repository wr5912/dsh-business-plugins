import assert from 'node:assert/strict'
import test from 'node:test'
import { decodeThreatOutcome } from '../threat-admission.mjs'

test('解码完整研判参数时，区分独立对象的字段并拒绝嵌套重名', () => {
  const outcome = {
    kind: 'result_v3',
    decision: { facts: [{ ref: 'E01', text: '观察到 {"ref":"示例"}' }, { ref: 'E02' }] },
  }
  assert.equal(decodeThreatOutcome(outcome), outcome)
  assert.deepEqual(decodeThreatOutcome(JSON.stringify(outcome)), outcome)
  assert.equal(decodeThreatOutcome(String.raw`{"decision":{"facts":[{"ref":"E01","\u0072ef":"E02"}]}}`), undefined)
  assert.equal(decodeThreatOutcome('{"decision":'), undefined)
})
