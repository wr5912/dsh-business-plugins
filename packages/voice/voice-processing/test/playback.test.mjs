import assert from 'node:assert/strict'
import { test } from 'node:test'
import { setImmediate } from 'node:timers/promises'
import { AudioPlayback } from '@hep-business/voice-processing/playback'

function browser(t, Audio, AudioContext) {
  for (const [key, value] of Object.entries({ Audio, window: { AudioContext } })) {
    const before = Object.getOwnPropertyDescriptor(globalThis, key)
    Object.defineProperty(globalThis, key, { value, configurable: true, writable: true })
    t.after(() => before ? Object.defineProperty(globalThis, key, before) : Reflect.deleteProperty(globalThis, key))
  }
}

function frame(seq) {
  return { sessionId: 'voice-session', seq, text: `句子 ${seq}`, audio: new Uint8Array([seq, 0]) }
}

for (const settle of ['resolve', 'reject']) {
  test(`打断后旧句解码 ${settle}，新句仍可调度`, async t => {
    const oldDecode = Promise.withResolvers()
    const decoded = { duration: 1, getChannelData: () => new Float32Array(1), sampleRate: 24000 }
    const scheduled = []
    class Context {
      currentTime = 0
      state = 'running'
      destination = {}

      createGain() { return { gain: {}, connect() {} } }
      async resume() {}
      decodeAudioData(bytes) {
        return new Uint8Array(bytes)[0] === 1 ? oldDecode.promise : Promise.resolve(decoded)
      }
      createBufferSource() {
        return { connect() {}, start: time => scheduled.push(time), stop() {} }
      }
    }

    browser(t, class { pause() {} }, Context)
    const updates = []
    const player = new AudioPlayback({ update: patch => updates.push(patch) })
    t.after(() => player.skip())

    player.push(frame(1))
    player.skip()
    player.push(frame(2))
    oldDecode[settle](settle === 'resolve' ? decoded : new Error('打断后解码失败'))
    await setImmediate()
    assert.equal(scheduled.length, 1)
    assert.equal(updates.at(-1).playingCaption, '句子 2')
  })
}

test('媒体元素降级保持句序，打断后释放当前文件', async t => {
  let audio
  browser(t, class {
    constructor() { audio = this }
    async play() {}
    pause() {}
  })
  const blobs = []
  const released = []
  t.mock.method(URL, 'createObjectURL', blob => 'blob:voice/' + blobs.push(blob))
  t.mock.method(URL, 'revokeObjectURL', url => released.push(url))
  const captions = []
  const player = new AudioPlayback({ update: patch => captions.push(patch.playingCaption) })
  t.after(() => player.skip())

  player.push({ ...frame(1), encoding: 'pcm-s16le', sampleRate: 24000 })
  player.push(frame(2))
  assert.equal(blobs.length, 0)
  player.finish('voice-session', 1)
  assert.equal(blobs[0].type, 'audio/wav')
  const wave = Buffer.from(await blobs[0].arrayBuffer())
  assert.equal(wave.toString('ascii', 0, 4), 'RIFF')
  assert.deepEqual([...wave.subarray(44)], [1, 0])
  const ended = audio.onended
  ended()
  assert.equal(blobs[1].type, 'audio/mpeg')
  assert.deepEqual(captions, ['句子 1', '句子 2'])
  player.skip()
  ended()
  assert.deepEqual(released, ['blob:voice/1', 'blob:voice/2'])
  assert.equal(captions.at(-1), null)
})

test('取消单个会话的已调度音频时保留其他会话', t => {
  const started = [], stopped = []
  class Context {
    currentTime = 0
    state = 'running'
    destination = {}
    async resume() {}
    createGain() { return { gain: {}, connect() {} } }
    createBuffer(_channels, count, sampleRate) {
      const samples = new Float32Array(count)
      return { duration: count / sampleRate, getChannelData: () => samples, sampleRate }
    }
    createBufferSource() {
      return { connect() {}, start() { started.push(this) }, stop() { stopped.push(this) } }
    }
  }
  browser(t, class { pause() {} }, Context)
  const updates = []
  const player = new AudioPlayback({ update: patch => updates.push(patch) })
  t.after(() => player.skip())
  const pcm = { encoding: 'pcm-s16le', sampleRate: 24000 }
  player.push({ ...frame(1), ...pcm })
  player.finish('voice-session', 1)
  player.push({ ...frame(2), ...pcm, sessionId: 'other' })
  player.discardSession('voice-session')
  return setImmediate().then(() => {
    assert.equal(started.length, 2)
    assert.deepEqual(stopped, [started[0]])
    assert.equal(updates.at(-1).playingCaption, '句子 2')
  })
})
