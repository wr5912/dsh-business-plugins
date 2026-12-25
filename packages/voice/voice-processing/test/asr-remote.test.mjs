import assert from 'node:assert/strict'
import { EventEmitter, once } from 'node:events'
import { createServer } from 'node:http'
import test from 'node:test'
import { createRemoteAsrRuntime, probeAsrStream } from '@hep-business/voice-processing/asr'

class Socket extends EventEmitter {
  OPEN = 1
  readyState = 0
  commands = []
  audio = []

  send(data) {
    if (typeof data !== 'string') {
      this.audio.push(Buffer.from(data))
      return
    }
    const command = JSON.parse(data)
    this.commands.push(command)
    this.emit(command.type, command)
  }

  open() {
    this.readyState = this.OPEN
    this.emit('open')
  }

  message(event) {
    this.emit('message', JSON.stringify(event))
  }

  accept() {
    this.open()
    this.message({ type: 'started', generationId: this.commands[0].generationId })
  }

  close() {
    this.readyState = 3
    this.emit('close')
  }
}

function connectFixture(t, options = {}) {
  const sockets = []
  const runtime = createRemoteAsrRuntime({
    streamUrl: () => 'ws://127.0.0.1/fixture',
    batchUrl: () => assert.fail('本例应使用流式定稿'),
    model: () => 'fixture',
    connect() { const socket = new Socket(); sockets.push(socket); return socket },
    broadcast() {},
    ...options,
  })
  t.after(() => runtime.dispose())
  return { runtime, sockets }
}

test('并发上传在共享握手后发送各自的 PCM，重叠区间只发送一次', { timeout: 4000 }, async t => {
  const { runtime, sockets } = connectFixture(t)
  const first = runtime.feed('session', Float32Array.of(.25, -.25), false, 0, 1)
  const second = runtime.feed('session', Float32Array.of(-.25, .5, -.5), false, 1, 1)
  const socket = sockets[0]
  socket.accept()
  await Promise.all([first, second])
  assert.equal(sockets.length, 1)
  assert.deepEqual(socket.audio.map(bytes => [bytes.readInt16LE(0), bytes.readInt16LE(2)]),
    [[8192, -8192], [16384, -16384]])
  assert.deepEqual(socket.commands.filter(item => item.type === 'audio.append').map(item => item.byteLength), [4, 4])
})

test('新世代接管时取消旧连接，旧帧和重复定稿均不会重复发送', { timeout: 4000 }, async t => {
  const { runtime, sockets } = connectFixture(t)
  const old = runtime.feed('session', Float32Array.of(.4), false, 0, 3)
  const fresh = runtime.feed('session', Float32Array.of(.2), false, 0, 4)
  assert.equal(sockets[0].readyState, 3)
  assert.deepEqual(await old, { text: '', isSpeech: false })
  assert.deepEqual(await runtime.feed('session', Float32Array.of(.4), false, 0, 3), { text: '', isSpeech: false })
  const socket = sockets[1]
  socket.accept()
  await fresh
  const committed = once(socket, 'commit')
  const first = runtime.feed('session', new Float32Array(0), true, 1, 4)
  const repeated = runtime.feed('session', new Float32Array(0), true, 1, 4)
  const [{ generationId }] = await committed
  socket.message({ type: 'asr.final', generationId: 'other', text: '旧结果' })
  socket.message({ type: 'asr.final', generationId, text: '当前结果' })
  assert.equal((await first).text, '当前结果')
  assert.equal((await repeated).text, '当前结果')
  assert.equal(socket.commands.filter(item => item.type === 'commit').length, 1)
  assert.equal(socket.audio.length, 1)
})

test('重置会取消在途的批量回退，旧回执完成后保留新语音段', { timeout: 6000 }, async t => {
  let arrived
  let disconnected
  const batchStarted = new Promise(resolve => { arrived = resolve })
  const batchClosed = new Promise(resolve => { disconnected = resolve })
  const server = createServer(async (request, response) => {
    response.once('close', disconnected)
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    arrived({ path: request.url, body: Buffer.concat(chunks) })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => { server.closeAllConnections(); server.close() })
  const { runtime, sockets } = connectFixture(t, {
    batchUrl: () => 'http://127.0.0.1:' + server.address().port + '/custom-transcribe',
  })

  const old = runtime.feed('session', Float32Array.of(.2), true, 0, 1)
  sockets[0].emit('error', new Error('fixture connect failed'))
  const input = await batchStarted
  assert.equal(input.path, '/custom-transcribe')
  assert.ok(input.body.includes(Buffer.from('RIFF')))
  runtime.reset('session')
  const newPartial = runtime.feed('session', Float32Array.of(.5), false, 0, 2)
  const newSocket = sockets[1]
  newSocket.accept()
  await newPartial
  await batchClosed
  assert.deepEqual(await old, { text: '', isSpeech: false })

  const committed = once(newSocket, 'commit')
  const final = runtime.feed('session', new Float32Array(0), true, 1, 2)
  const [{ generationId }] = await committed
  newSocket.message({ type: 'asr.final', generationId, text: '新的一段' })
  assert.equal((await final).text, '新的一段')
  assert.equal(sockets.length, 2)
})

test('设置页探测复用实际识别的启动帧并关闭连接', { timeout: 4000 }, async () => {
  const socket = new Socket()
  const ready = probeAsrStream('ws://127.0.0.1/fixture', () => socket)
  socket.accept()
  await ready
  assert.equal(socket.commands[0].sessionId, 'voice-service-check')
  assert.deepEqual(socket.commands[0].audio, { encoding: 'pcm_s16le', sampleRate: 16000, channels: 1 })
  assert.equal(socket.readyState, 3)
})

test('连接失败且没有可回退的音频时保留服务故障状态', { timeout: 4000 }, async t => {
  const events = []
  let batchReads = 0
  const { runtime, sockets } = connectFixture(t, {
    broadcast: event => events.push(event),
    batchUrl() { batchReads += 1; return 'http://127.0.0.1/unused' },
  })
  const final = runtime.feed('session', new Float32Array(0), true)
  sockets[0].emit('error', new Error('fixture connect failed'))
  assert.deepEqual(await final, { text: '', isSpeech: false })
  assert.equal(batchReads, 0)
  assert.equal(runtime.modelStatus().asr.ready, false)
  assert.deepEqual(events, ['asr-service-warning'])
})
