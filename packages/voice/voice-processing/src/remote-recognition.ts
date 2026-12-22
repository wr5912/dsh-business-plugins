import { ASR_SAMPLE_RATE, AsrStream, type ConnectAsrSocket } from './asr-stream.ts'
import { encodePcm16Wave } from './pcm.ts'

interface Segment {
  epoch: number
  fed: number
  pcm: Uint8Array<ArrayBuffer>[]
  controller: AbortController
  stream?: AsrStream
  failed?: string
  final?: Promise<Recognition>
}

interface Recognition {
  text: string
  isSpeech: boolean
}

export interface RemoteAsrOptions {
  streamUrl: () => string
  batchUrl: () => string
  model: () => string
  broadcast: (event: string, payload: unknown) => void
  connect: ConnectAsrSocket
}

export async function probeAsrStream(url: string, connect: ConnectAsrSocket): Promise<void> {
  const generationId = crypto.randomUUID().replaceAll('-', '')
  const stream = new AsrStream(connect(url, 8000), 'voice-service-check', generationId, new AbortController().signal, 8000)
  try { await stream.ready }
  finally { stream.close() }
}

export async function requestBatchAsr(url: string, model: string, pcm: readonly Uint8Array[],
  signal: AbortSignal, fileName = 'speech.wav') {
  const form = new FormData()
  form.append('file', new Blob([encodePcm16Wave(pcm, ASR_SAMPLE_RATE)], { type: 'audio/wav' }), fileName)
  form.append('model', model)
  const response = await fetch(url, { method: 'POST', body: form, signal })
  if (!response.ok) throw new Error('批量 ASR（语音识别）HTTP（请求状态）' + response.status)
  return await response.json() as { text?: unknown }
}

function encodePcm16(samples: Float32Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(samples.length * 2)
  const view = new DataView(out.buffer)
  for (let i = 0; i < samples.length; i++) {
    const sample = Math.max(-1, Math.min(1, samples[i] ?? 0))
    view.setInt16(i * 2, Math.round(sample < 0 ? sample * 32768 : sample * 32767), true)
  }
  return out
}

function speechIn(samples: Float32Array): boolean {
  let power = 0
  for (const sample of samples) power += sample * sample
  return samples.length > 0 && Math.sqrt(power / samples.length) > 0.014
}

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : String(error)
}

function emptyRecognition(): Recognition { return { text: '', isSpeech: false } }

class RemoteRecognition {
  private readonly segments = new Map<string, Segment>()
  private readonly options: RemoteAsrOptions
  private lastError: string | null = null

  constructor(options: RemoteAsrOptions) {
    this.options = options
  }

  reset(sessionId: string) {
    const segment = this.segments.get(sessionId)
    if (!segment) return
    this.segments.delete(sessionId)
    segment.controller.abort()
    segment.stream?.close(true)
  }

  private acquire(sessionId: string, epoch: number) {
    const current = this.segments.get(sessionId)
    if (current?.epoch === epoch) return current
    if (current && current.epoch > epoch) return
    this.reset(sessionId)
    const segment: Segment = { epoch, fed: 0, pcm: [], controller: new AbortController() }
    this.segments.set(sessionId, segment)
    return segment
  }

  private collect(segment: Segment, samples: Float32Array, offset: number) {
    const fresh = samples.subarray(Math.max(0, segment.fed - offset))
    const bytes = encodePcm16(fresh)
    if (bytes.length) {
      segment.pcm.push(bytes)
      segment.fed = Math.max(segment.fed, offset + samples.length)
    }
    return { bytes, isSpeech: speechIn(fresh) }
  }

  private async upload(segment: Segment, sessionId: string, bytes: Uint8Array) {
    const { signal } = segment.controller
    if (segment.failed || signal.aborted) return
    try {
      const stream = segment.stream ??= new AsrStream(this.options.connect(this.options.streamUrl(), 5000),
        sessionId, crypto.randomUUID().replaceAll('-', ''), signal, 5000)
      await stream.ready
      if (bytes.length) stream.append(bytes)
    } catch (error) {
      if (signal.aborted || segment.failed) return
      this.lastError = segment.failed = errorMessage(error)
      segment.stream?.close(true)
      this.options.broadcast('asr-service-warning', { message: segment.failed })
    }
  }

  private async finishStream(segment: Segment) {
    if (segment.failed || !segment.stream) return
    try { return await segment.stream.commit() }
    catch (error) {
      segment.failed = errorMessage(error)
      segment.stream.close(true)
    }
  }

  private async finishBatch(segment: Segment) {
    const { signal } = segment.controller
    try {
      const result = await requestBatchAsr(this.options.batchUrl(), this.options.model(), segment.pcm,
        AbortSignal.any([signal, AbortSignal.timeout(30000)]))
      return String(result.text ?? '').trim()
    } catch (error) {
      if (signal.aborted) return
      this.lastError = errorMessage(error)
      this.options.broadcast('asr-service-error', { message: this.lastError })
      throw error
    }
  }

  private async finalize(segment: Segment, sessionId: string, pending: Promise<void>, isSpeech: boolean) {
    const { signal } = segment.controller
    try {
      await pending
      if (signal.aborted) return emptyRecognition()
      let text = await this.finishStream(segment)
      if (!text && !signal.aborted && segment.pcm.length) text = await this.finishBatch(segment)
      if (signal.aborted) return emptyRecognition()
      if (text !== undefined) {
        if (this.lastError) this.options.broadcast('asr-service-restored', { sessionId })
        this.lastError = null
      }
      return { text: text ?? '', isSpeech }
    } finally {
      if (this.segments.get(sessionId) === segment) this.segments.delete(sessionId)
      segment.stream?.close()
    }
  }

  async feed(sessionId: string, samples: Float32Array, final: boolean, offset = 0, epoch = 0) {
    const segment = this.acquire(sessionId, epoch)
    if (!segment) return emptyRecognition()
    if (segment.final) return final ? segment.final : emptyRecognition()
    const { bytes, isSpeech } = this.collect(segment, samples, offset)
    const pending = this.upload(segment, sessionId, bytes)
    if (final) {
      segment.final = this.finalize(segment, sessionId, pending, isSpeech)
      return segment.final
    }
    await pending
    if (segment.controller.signal.aborted) return emptyRecognition()
    return { text: segment.stream?.latest ?? '', isSpeech }
  }

  async detect(_sessionId: string, samples: Float32Array) { return { isSpeech: speechIn(samples) } }

  dispose() {
    for (const id of this.segments.keys()) this.reset(id)
  }

  modelStatus() {
    return {
      asr: { repo: this.options.streamUrl(), ready: !this.lastError, files: [], failLatchMs: 0 },
      vad: { repo: 'browser/energy', ready: true, size: 0, failLatchMs: 0 },
      sense: { repo: this.options.batchUrl(), ready: !this.lastError, size: 0, failLatchMs: 0, enabled: true },
      progress: null,
    }
  }

  async retryModel() { this.lastError = null; return true }
  warmup() {}
  async warmupSense() {}
  markStale() {}
}

export function createRemoteAsrRuntime(options: RemoteAsrOptions) {
  return new RemoteRecognition(options)
}
