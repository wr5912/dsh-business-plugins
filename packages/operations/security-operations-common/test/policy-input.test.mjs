import assert from 'node:assert/strict'
import test from 'node:test'
import { policyAddresses, isSingleIpPair } from '../policy-addresses.mjs'
import { previewOnly } from '../policy-dispatch-turn.mjs'

test('保持完整掩码与输入顺序，并限制同次确认的只读请求', () => {
  const input = { sourceAddresses: ['192.0.2.8/25', '192.0.2.9'], destinationAddresses: ['198.51.100.3'] }
  assert.deepEqual(policyAddresses(input), input)
  assert.equal(isSingleIpPair(input), false)
  assert.equal(previewOnly('先预览。'), true)
  assert.equal(previewOnly('请在预览后交由我确认是否执行'), false)
})
