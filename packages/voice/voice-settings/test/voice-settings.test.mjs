import assert from 'node:assert/strict'
import test from 'node:test'
import { serviceSettingsPayload } from '../src/voice-settings-contract.ts'
import { t } from '../src/strings.ts'
import { stripWakePrefix } from '../src/wakeword.ts'

test('保存和自检使用同一份设置，保留服务地址、摘要模型和提醒选项', () => {
  const value = {
    asrStreamUrl: 'ws://127.0.0.1:8012/v1/asr/stream',
    asrBatchUrl: 'http://127.0.0.1:8002/v1/audio/transcriptions',
    asrModel: 'Qwen3-ASR',
    ttsStreamUrl: 'http://127.0.0.1:8003/tts/stream/cancellable',
    ttsCancelUrl: 'http://127.0.0.1:8003/tts/cancel/{generationId}',
    summaryLength: 42, summaryModel: { provider: 'configured', model: 'summary' }, summaryPrompt: '约 {length} 字',
    alwaysListen: true, wakeWord: ' 你好小D； 小助手;你好小D ', sendCommands: ['旧词'], approvalVoice: false,
  }
  assert.deepEqual(serviceSettingsPayload(value, ' 确认发送;； 提交 '), {
    ...value, wakeWord: '你好小D；小助手；你好小D', sendCommands: ['确认发送', '提交'],
  })
  assert.deepEqual(serviceSettingsPayload(value, '； ').sendCommands, [])
  assert.deepEqual(value.sendCommands, ['旧词'])
})

test('保留 ASR 错误、空闲预警和实际起播遥测文案', () => {
  assert.equal(t('recognitionFail'), '识别失败，请重试')
  assert.equal(t('idleWarn30s'), '30 秒后自动退出（设置里可调空闲时长）')
  assert.equal(t('telFirstPlayed'), '首音')
  assert.equal(stripWakePrefix('你好小D，请继续', '你好小D'), '请继续')
})
