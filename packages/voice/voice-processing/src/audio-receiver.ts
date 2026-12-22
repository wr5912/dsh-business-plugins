import type { AudioPlayback } from './playback.ts'
import type { TtsChunkFrame } from './audio-frame.ts'
import { PCM16_SAMPLE_BYTES, TTS_PCM_SAMPLE_RATE } from './pcm.ts'

interface Sentence {
  id: number
  chunks: Uint8Array<ArrayBuffer>[]
  received: number
  compressedBytes: number
  pcm: boolean
}

interface SessionFrames {
  epoch?: number
  settledThrough: number
  next?: Sentence
}

interface ReceiverObserver {
  beforeFrame?(frame: TtsChunkFrame): boolean
  queued?(frame: TtsChunkFrame): void
  dropped?(frame: TtsChunkFrame, received: number): void
}

type Output = Pick<AudioPlayback, 'push' | 'finish' | 'discardSession'>

const sequenceNumber = (value: number): boolean => Number.isSafeInteger(value) && value >= 0

function parseBytes(audio: string): Uint8Array<ArrayBuffer> | undefined {
  if (typeof audio !== 'string') return
  try { return Uint8Array.from(atob(audio), char => char.charCodeAt(0)) }
  catch { return }
}

function completeAudio(sentence: Sentence): Uint8Array<ArrayBuffer> | undefined {
  const audio = new Uint8Array(sentence.compressedBytes)
  let offset = 0
  for (const chunk of sentence.chunks) {
    audio.set(chunk, offset)
    offset += chunk.length
  }
  const wav = audio[0] === 0x52 && audio[1] === 0x49 && audio[2] === 0x46 && audio[3] === 0x46
  if (audio[0] === 0xff || wav) return audio
}

/** 仅接收调用方已经按会话和标签页选定的合成帧。 */
export class AudioFrameReceiver {
  private readonly sessions = new Map<string, SessionFrames>()
  private readonly output: Output
  private readonly observer: ReceiverObserver

  constructor(output: Output, observer: ReceiverObserver = {}) {
    this.output = output
    this.observer = observer
  }

  clear() {
    this.sessions.clear()
  }

  discardPending(sessionId: string) {
    const state = this.sessions.get(sessionId)
    if (state?.next) this.settle(state, state.next.id)
  }

  resetSession(sessionId: string, epoch?: number): boolean {
    if (typeof sessionId !== 'string' || !sessionId) return false
    if (epoch === undefined) {
      this.discardPending(sessionId)
    } else {
      const previousEpoch = this.sessions.get(sessionId)?.epoch
      if (!sequenceNumber(epoch) || (previousEpoch !== undefined && epoch <= previousEpoch)) return false
      this.sessions.set(sessionId, { epoch, settledThrough: -1 })
    }
    this.output.discardSession(sessionId)
    return true
  }

  receive(frame: TtsChunkFrame) {
    if (!frame.sessionId || !sequenceNumber(frame.sentenceId) || !sequenceNumber(frame.chunkId)) return
    const state = this.session(frame)
    if (!state || frame.sentenceId <= state.settledThrough || this.observer.beforeFrame?.(frame) === false) return
    const sentence = this.sentence(state, frame)
    if (!sentence) return
    if (frame.failed || frame.chunkId !== sentence.received) {
      this.drop(state, frame, sentence.received)
    } else if (frame.final) {
      this.finish(state, frame, sentence)
    } else {
      this.chunk(state, frame, sentence)
    }
  }

  private session(frame: TtsChunkFrame) {
    const current = this.sessions.get(frame.sessionId)
    const epoch = frame.epoch
    if (epoch !== undefined && (!sequenceNumber(epoch) || epoch < (current?.epoch ?? -1))) return
    if (current && (epoch === undefined || epoch === current.epoch)) return current
    const fresh = { epoch, settledThrough: -1 }
    this.sessions.set(frame.sessionId, fresh)
    if (current) this.output.discardSession(frame.sessionId)
    return fresh
  }

  private sentence(state: SessionFrames, frame: TtsChunkFrame) {
    const next = state.next
    if (next && frame.sentenceId < next.id) return
    if (next?.id === frame.sentenceId) return next
    if (next) {
      this.settle(state, next.id)
      this.output.finish(frame.sessionId, next.id, true)
    }
    const sentence: Sentence = { id: frame.sentenceId, chunks: [], received: 0, compressedBytes: 0, pcm: false }
    state.next = sentence
    return sentence
  }

  private settle(state: SessionFrames, sentenceId: number) {
    state.settledThrough = Math.max(sentenceId, state.settledThrough)
    state.next = undefined
  }

  private finish(state: SessionFrames, frame: TtsChunkFrame, sentence: Sentence) {
    this.settle(state, frame.sentenceId)
    if (sentence.pcm) {
      this.output.finish(frame.sessionId, frame.sentenceId)
      return
    }
    const audio = completeAudio(sentence)
    if (audio) this.queue(frame, audio)
  }

  private chunk(state: SessionFrames, frame: TtsChunkFrame, sentence: Sentence) {
    const audio = parseBytes(frame.audio)
    const pcm = frame.encoding === 'pcm-s16le'
    const mismatch = sentence.received > 0 && sentence.pcm !== pcm
    const invalidPcm = pcm && (frame.sampleRate !== TTS_PCM_SAMPLE_RATE || !audio?.length || audio.length % PCM16_SAMPLE_BYTES !== 0)
    if (!audio || mismatch || invalidPcm) {
      this.drop(state, frame, sentence.received)
      return
    }
    sentence.received++
    sentence.pcm = pcm
    if (pcm) this.queue(frame, audio)
    else {
      sentence.chunks.push(audio)
      sentence.compressedBytes += audio.length
    }
  }

  private queue(frame: TtsChunkFrame, audio: Uint8Array<ArrayBuffer>) {
    this.observer.queued?.(frame)
    this.output.push({
      sessionId: frame.sessionId, seq: frame.sentenceId, text: frame.text ?? '', audio,
      mime: frame.mime, sourceMessageId: frame.sourceMessageId, encoding: frame.encoding, sampleRate: frame.sampleRate,
    })
  }

  private drop(state: SessionFrames, frame: TtsChunkFrame, received: number) {
    this.settle(state, frame.sentenceId)
    this.output.finish(frame.sessionId, frame.sentenceId, true)
    this.observer.dropped?.(frame, received)
  }
}
