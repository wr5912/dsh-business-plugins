import assert from 'node:assert/strict'
import { test } from 'node:test'
import { AudioFrameReceiver } from '@hep-business/voice-processing/audio-receiver'
import { encodePcm16Wave } from '@hep-business/voice-processing/pcm'

function frame(sentenceId, chunkId, fields = {}) {
  return { sessionId: 'voice', sentenceId, chunkId, audio: 'AgA=', encoding: 'pcm-s16le', sampleRate: 24000, final: false, ...fields }
}

function capture() {
  const played = [], finished = [], reset = []
  const receiver = new AudioFrameReceiver({
    push(frame) { played.push(frame) },
    finish(...args) { finished.push(args) },
    discardSession(id) { reset.push(id) },
  })
  return { receiver, played, finished, reset }
}

test('连续打断与重复终帧均不重开已经结束的句子', () => {
  const { receiver, played, finished } = capture()
  receiver.receive(frame(4, 0))
  receiver.discardPending('voice')
  receiver.discardPending('voice')
  receiver.receive(frame(4, 0))
  receiver.receive(frame(4, 1, { final: true }))
  receiver.receive(frame(5, 0))
  receiver.receive(frame(5, 1, { final: true }))
  receiver.receive(frame(5, 0))
  assert.deepEqual(played.map(frame => frame.seq), [4, 5])
  assert.deepEqual(finished, [['voice', 5]])
})

test('新的合成世代可以从零开始，迟到的帧和取消通知不能改变该世代', () => {
  const { receiver, played, finished, reset } = capture()
  receiver.receive(frame(7, 0, { epoch: 1 }))
  assert.equal(receiver.resetSession('voice', 2), true)
  receiver.receive(frame(0, 0, { epoch: 2 }))
  assert.equal(receiver.resetSession('voice', 1), false)
  assert.equal(receiver.resetSession('voice', 2), false)
  receiver.receive(frame(7, 1, { epoch: 1, final: true }))
  receiver.receive(frame(0, 1, { epoch: 2, final: true }))
  receiver.receive(frame(1, 0, { epoch: 3 }))
  assert.deepEqual(reset, ['voice', 'voice'])
  assert.deepEqual(played.map(frame => frame.seq), [7, 0, 1])
  assert.deepEqual(finished, [['voice', 0]])
})

test('未收到旧句终帧时释放旧队列，晚到的旧句不破坏新句和其他会话', () => {
  const { receiver, played, finished } = capture()
  receiver.receive(frame(0, 0))
  receiver.receive(frame(0, 0, { sessionId: 'other' }))
  receiver.receive(frame(1, 0))
  receiver.receive(frame(0, 1, { final: true }))
  receiver.receive(frame(0, 1, { sessionId: 'other', final: true }))
  receiver.receive(frame(1, 1, { final: true }))
  assert.deepEqual(played.map(({ sessionId, seq }) => [sessionId, seq]), [['voice', 0], ['other', 0], ['voice', 1]])
  assert.deepEqual(finished, [['voice', 0, true], ['other', 0], ['voice', 1]])
})

test('压缩语音按整句组装，坏 PCM 被丢弃后可继续朗读', () => {
  const { receiver, played, finished } = capture()
  const compressed = { encoding: undefined, mime: 'audio/mpeg' }
  receiver.receive(frame(3, 0, { ...compressed, audio: '/wA=' }))
  receiver.receive(frame(3, 1, { ...compressed, audio: 'AQI=' }))
  assert.equal(played.length, 0)
  receiver.receive(frame(3, 2, { ...compressed, final: true }))
  receiver.receive(frame(4, 0, { audio: 'AQ==' }))
  receiver.receive(frame(4, 0))
  receiver.receive(frame(5, 0))
  assert.deepEqual(played.map(frame => frame.seq), [3, 5])
  assert.deepEqual([...played[0].audio], [255, 0, 1, 2])
  assert.equal(played[0].mime, 'audio/mpeg')
  assert.deepEqual(finished, [['voice', 4, true]])
})

test('共用 WAV 编码保留空帧、分块及本地合成采样率', () => {
  const empty = Buffer.from(encodePcm16Wave([], 16000))
  const wave = Buffer.from(encodePcm16Wave([new Uint8Array([1, 0]), new Uint8Array([2, 0])], 22050))
  assert.equal(empty.length, 44)
  assert.equal(empty.readUInt32LE(40), 0)
  assert.equal(wave.readUInt32LE(24), 22050)
  assert.equal(wave.readUInt32LE(28), 44100)
  assert.equal(wave.readUInt32LE(40), 4)
  assert.deepEqual([...wave.subarray(44)], [1, 0, 2, 0])
})
