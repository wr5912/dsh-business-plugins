import assert from 'node:assert/strict'
import { test } from 'node:test'
import { MicrophoneCapture, VOICE_SAMPLE_RATE } from '@hep-business/voice-processing/microphone'

function deferred() {
  return Promise.withResolvers()
}

function media(echoCancellation = true) {
  const track = {
    readyState: 'live',
    stops: 0,
    getSettings: () => ({ echoCancellation }),
    stop() { this.readyState = 'ended'; this.stops++ },
  }
  const stream = { getAudioTracks: () => [track], getTracks: () => [track] }
  return { stream, track }
}

class AudioNode {
  connections = new Set()

  connect(node) { this.connections.add(node) }
  disconnect() { this.connections.clear() }
}

function fixture(context, controls = {}) {
  const input = media()
  const frames = [], echo = [], contexts = [], worklets = [], urls = new Set()
  let requests = 0

  class Worklet extends AudioNode {
    port = {
      onmessage: null, closed: false,
      close() { this.closed = true },
    }
    constructor() { super(); worklets.push(this) }
  }

  class AudioContext {
    sampleRate = controls.rate ?? VOICE_SAMPLE_RATE
    destination = new AudioNode()
    closes = 0
    audioWorklet = {
      addModule: async () => controls.addModule?.(),
    }

    constructor() { contexts.push(this) }
    resume() { return controls.resume?.() }
    createMediaStreamSource() { return this.source = new AudioNode() }
    createScriptProcessor() {
      if (controls.fallbackError) throw controls.fallbackError
      return this.processor = new AudioNode()
    }
    async close() { this.closes++ }
  }

  context.mock.method(URL, 'createObjectURL', () => {
    const url = 'blob:microphone-test-' + urls.size
    urls.add(url)
    return url
  })
  context.mock.method(URL, 'revokeObjectURL', url => urls.delete(url))
  const globals = {
    window: { AudioContext },
    AudioWorkletNode: Worklet,
    navigator: { mediaDevices: { getUserMedia: () => {
      requests++
      return controls.getUserMedia?.() ?? Promise.resolve(input.stream)
    } } },
  }
  for (const [key, value] of Object.entries(globals)) {
    const original = Object.getOwnPropertyDescriptor(globalThis, key)
    Object.defineProperty(globalThis, key, { value, configurable: true })
    context.after(() => {
      if (original) Object.defineProperty(globalThis, key, original)
      else Reflect.deleteProperty(globalThis, key)
    })
  }

  const capture = new MicrophoneCapture({
    workletSource: '/* capture fixture */',
    onFrame: audio => frames.push(audio),
    onEchoCancellation: enabled => echo.push(enabled),
  })
  return { capture, input, frames, echo, contexts, worklets, urls, requests: () => requests }
}

test('重复启动共用一次设备授权，退出后丢弃已排队的帧', async context => {
  const f = fixture(context)
  const start = f.capture.start()
  assert.equal(f.capture.start(), start)
  await start
  assert.equal(f.requests(), 1)
  assert.equal(f.capture.active, true)
  assert.deepEqual(f.echo, [true])
  const port = f.worklets[0].port
  const receive = port.onmessage
  receive({ data: Float32Array.of(0.5) })
  await f.capture.stop()
  receive({ data: Float32Array.of(1) })
  assert.equal(f.capture.active, false)
  assert.equal(f.input.track.stops, 1)
  assert.equal(f.contexts[0].source.connections.size, 0)
  assert.equal(f.contexts[0].closes, 1)
  assert.equal(port.onmessage, null)
  assert.equal(port.closed, true)
  assert.equal(f.urls.size, 0)
  assert.deepEqual(f.frames.map(frame => Array.from(frame)), [[0.5]])
})

test('旧授权晚于重启返回，只停止旧授权的音轨', async context => {
  const waiting = deferred(), oldPermission = deferred()
  const old = media(), current = media(false)
  let calls = 0
  const f = fixture(context, { getUserMedia: () => {
    if (calls++) return Promise.resolve(current.stream)
    waiting.resolve()
    return oldPermission.promise
  } })
  const first = f.capture.start()
  await waiting.promise
  await f.capture.stop()
  await f.capture.start()
  oldPermission.resolve(old.stream)
  await first
  assert.equal(f.capture.active, true)
  assert.equal(old.track.stops, 1)
  assert.equal(current.track.stops, 0)
  assert.deepEqual(f.echo, [false])
  await f.capture.stop()
  assert.equal(current.track.stops, 1)
})

test('恢复上下文时退出，关闭已取得的音轨，迟到的恢复结果不再建立音频图', async context => {
  const resuming = deferred(), resume = deferred()
  const f = fixture(context, { resume: () => { resuming.resolve(); return resume.promise } })
  const first = f.capture.start()
  await resuming.promise
  await f.capture.stop()
  assert.equal(f.input.track.stops, 1)
  assert.equal(f.contexts[0].closes, 1)
  resume.resolve()
  await first
  assert.equal(f.contexts[0].source, undefined)
  assert.deepEqual(f.echo, [])
})

test('装载 Worklet 时退出会释放资源，迟到的失败也不会启动回退节点', async context => {
  const loading = deferred(), module = deferred()
  const f = fixture(context, { addModule: () => { loading.resolve(); return module.promise } })
  const first = f.capture.start()
  await loading.promise
  assert.equal(f.urls.size, 1)
  await f.capture.stop()
  assert.equal(f.input.track.stops, 1)
  assert.equal(f.contexts[0].closes, 1)
  assert.equal(f.urls.size, 0)
  module.reject(new Error('deferred module failure'))
  await first
  assert.equal(f.contexts[0].processor, undefined)
  assert.equal(f.worklets.length, 0)
})

test('唤醒传入的活动音轨应立即交给录音器，即使还未初始化就退出', async context => {
  const f = fixture(context)
  const passed = media()
  const first = f.capture.start(passed.stream)
  await f.capture.stop()
  await first
  assert.equal(passed.track.stops, 1)
  assert.equal(f.requests(), 0)
  assert.equal(f.contexts.length, 0)
})

test('Worklet 不可用时，回退采集使用设备的真实采样率，退出清除处理器', async context => {
  const f = fixture(context, { rate: 48000, addModule: () => { throw new Error('worklet unavailable') } })
  await f.capture.start()
  const processor = f.contexts[0].processor
  assert.ok(processor)
  processor.onaudioprocess({ inputBuffer: { getChannelData: () => new Float32Array(480).fill(0.5) } })
  assert.equal(f.frames[0].length, 160)
  assert.equal(f.frames[0][0], 0.5)
  await f.capture.stop()
  assert.equal(processor.onaudioprocess, null)
  assert.equal(processor.connections.size, 0)
})

test('采集初始化失败应释放资源并允许重新请求权限', async context => {
  const error = new Error('processor unavailable')
  const f = fixture(context, { fallbackError: error, addModule: () => { throw error } })
  await assert.rejects(f.capture.start(), { message: error.message })
  assert.equal(f.capture.requested, false)
  assert.equal(f.input.track.stops, 1)
  assert.equal(f.contexts[0].closes, 1)
  assert.equal(f.urls.size, 0)
  await assert.rejects(f.capture.start(), { message: error.message })
  assert.equal(f.requests(), 2)
})
