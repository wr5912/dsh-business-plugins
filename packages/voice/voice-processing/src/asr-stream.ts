export interface AsrSocket {
  readonly readyState: number
  readonly OPEN: number
  on(event: 'open' | 'close' | 'error', listener: () => void): unknown
  on(event: 'message', listener: (data: unknown) => void): unknown
  send(data: string | Uint8Array): void
  close(): void
}

export type ConnectAsrSocket = (url: string, timeoutMs: number) => AsrSocket

export const ASR_SAMPLE_RATE = 16_000
const chunkBytes = ASR_SAMPLE_RATE * 2

interface StreamEvent {
  type?: string
  generationId?: string
  text?: unknown
  error?: { message?: string; code?: string }
}

function decodeEvent(data: unknown): StreamEvent | undefined {
  try {
    const value: unknown = JSON.parse(String(data))
    if (value && typeof value === 'object' && !Array.isArray(value)) return value as StreamEvent
  } catch { /* 服务可发送与识别无关的消息。 */ }
}

function awaitReply<T>(signal: AbortSignal, timeout: number, message: string) {
  let resolve!: (value: T) => void
  let reject!: (error: unknown) => void
  const promise = new Promise<T>((accept, deny) => { resolve = accept; reject = deny })
  const timer = setTimeout(() => fail(new Error(message)), timeout)
  const abort = () => fail(signal.reason)

  function cleanup() {
    clearTimeout(timer)
    signal.removeEventListener('abort', abort)
  }

  function succeed(value: T) {
    cleanup()
    resolve(value)
  }

  function fail(error: unknown) {
    cleanup()
    reject(error)
  }

  if (signal.aborted) abort()
  else signal.addEventListener('abort', abort, { once: true })
  return { promise, succeed, fail }
}

export class AsrStream {
  readonly ready: Promise<void>
  latest = ''
  private readonly socket: AsrSocket
  private readonly generationId: string
  private readonly signal: AbortSignal
  private error?: Error
  private closed = false
  private readonly started: ReturnType<typeof awaitReply<void>>
  private committed?: ReturnType<typeof awaitReply<string>>

  constructor(socket: AsrSocket, sessionId: string, generationId: string, signal: AbortSignal, startTimeout: number) {
    this.socket = socket
    this.generationId = generationId
    this.signal = signal
    this.started = awaitReply(signal, startTimeout, 'ASR（语音识别）WebSocket（实时连接）超时')
    this.ready = this.started.promise
    socket.on('open', () => this.start(sessionId))
    socket.on('message', raw => this.receive(raw))
    socket.on('error', () => this.fail(new Error('ASR（语音识别）WebSocket（实时连接）不可用')))
    socket.on('close', () => this.fail(new Error('ASR（语音识别）WebSocket（实时连接）在定稿前关闭')))
  }

  private start(sessionId: string) {
    if (this.signal.aborted) return
    try {
      this.socket.send(JSON.stringify({
        type: 'start', requestId: crypto.randomUUID(), sessionId, turnId: crypto.randomUUID(),
        generationId: this.generationId, traceId: crypto.randomUUID(),
        audio: { encoding: 'pcm_s16le', sampleRate: ASR_SAMPLE_RATE, channels: 1 },
      }))
    } catch (error) {
      this.fail(error instanceof Error ? error : new Error(String(error)))
    }
  }

  private receive(raw: unknown) {
    if (this.closed || this.signal.aborted) return
    const event = decodeEvent(raw)
    if (!event || (event.generationId !== undefined && event.generationId !== this.generationId)) return
    if (event.type === 'started') {
      this.started.succeed()
      return
    }
    if (event.type === 'error') {
      this.fail(new Error(event.error?.message ?? event.error?.code ?? 'ASR（语音识别）服务失败'))
      return
    }
    if (event.generationId !== this.generationId) return
    if (event.type === 'asr.partial') this.latest = String(event.text ?? '')
    else if (event.type === 'asr.final') {
      this.latest = String(event.text ?? '').trim()
      this.committed?.succeed(this.latest)
    }
  }

  private fail(error: Error) {
    this.error ??= error
    this.started.fail(this.error)
    this.committed?.fail(this.error)
  }

  private assertOpen() {
    this.signal.throwIfAborted()
    if (this.error) throw this.error
    if (this.closed || this.socket.readyState !== this.socket.OPEN) throw new Error('ASR（语音识别）连接已关闭')
  }

  append(bytes: Uint8Array) {
    this.assertOpen()
    for (let offset = 0; offset < bytes.length; offset += chunkBytes) {
      const chunk = bytes.subarray(offset, offset + chunkBytes)
      this.socket.send(JSON.stringify({ type: 'audio.append', generationId: this.generationId, byteLength: chunk.length }))
      this.socket.send(chunk)
    }
  }

  async commit(): Promise<string> {
    this.assertOpen()
    const committed = awaitReply<string>(this.signal, 8000, 'ASR（语音识别）定稿超时')
    this.committed = committed
    try { this.socket.send(JSON.stringify({ type: 'commit', generationId: this.generationId })) }
    catch (error) { committed.fail(error) }
    return committed.promise
  }

  close(cancel = false) {
    if (this.closed) return
    this.closed = true
    if (cancel && this.socket.readyState === this.socket.OPEN) {
      try { this.socket.send(JSON.stringify({ type: 'cancel', generationId: this.generationId })) }
      catch { /* 已关闭的连接无需定稿。 */ }
    }
    this.socket.close()
  }
}
