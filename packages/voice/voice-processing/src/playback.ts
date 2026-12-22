const PCM_SAMPLE_RATE = 24_000
const PCM_BYTES_PER_SAMPLE = 2

interface PlaybackFrame {
  sessionId: string
  seq: number
  text: string
  audio: Uint8Array<ArrayBuffer>
  mime?: string
  encoding?: 'pcm-s16le'
  sampleRate?: number
  sourceMessageId?: string
}

interface PlaybackState {
  playing: boolean
  playingCaption: string | null
  ttsNotice: null
}

interface PlaybackObserver {
  update(patch: Partial<PlaybackState>): void
  started?(frame: PlaybackFrame): void
  reference?(pcm: Float32Array, sampleRate: number, startWallMs: number): void
  finished?(): void
}

interface WebAudio {
  context: AudioContext
  gain: GainNode
}

interface ScheduledFrame {
  frame: PlaybackFrame
  startAt: number
  endAt: number
  timer?: ReturnType<typeof setTimeout>
}

const keyOf = ({ sessionId, seq }: Pick<PlaybackFrame, 'sessionId' | 'seq'>) => `${sessionId}:${seq}`

function decodePcm(context: AudioContext, frame: PlaybackFrame): AudioBuffer {
  if (frame.sampleRate !== PCM_SAMPLE_RATE || frame.audio.length % PCM_BYTES_PER_SAMPLE) throw new Error('PCM 音频格式无效')
  const buffer = context.createBuffer(1, frame.audio.length / PCM_BYTES_PER_SAMPLE, PCM_SAMPLE_RATE)
  const view = new DataView(frame.audio.buffer, frame.audio.byteOffset, frame.audio.byteLength)
  const samples = buffer.getChannelData(0)
  for (let index = 0; index < samples.length; index++) {
    samples[index] = view.getInt16(index * PCM_BYTES_PER_SAMPLE, true) / 32768
  }
  return buffer
}

function waveBytes(chunks: PlaybackFrame[]): Uint8Array<ArrayBuffer> {
  const size = chunks.reduce((total, frame) => total + frame.audio.length, 0)
  const wav = new Uint8Array(44 + size)
  const view = new DataView(wav.buffer)
  const encoder = new TextEncoder()
  wav.set(encoder.encode('RIFF'), 0)
  view.setUint32(4, 36 + size, true)
  wav.set(encoder.encode('WAVEfmt '), 8)
  view.setUint32(16, 16, true)
  view.setUint16(20, 1, true)
  view.setUint16(22, 1, true)
  view.setUint32(24, PCM_SAMPLE_RATE, true)
  view.setUint32(28, PCM_SAMPLE_RATE * PCM_BYTES_PER_SAMPLE, true)
  view.setUint16(32, PCM_BYTES_PER_SAMPLE, true)
  view.setUint16(34, PCM_BYTES_PER_SAMPLE * 8, true)
  wav.set(encoder.encode('data'), 36)
  view.setUint32(40, size, true)
  let offset = 44
  for (const { audio } of chunks) {
    wav.set(audio, offset)
    offset += audio.length
  }
  return wav
}

/** 媒体元素负责降级播放和当前文件的 URL 生命周期。 */
class MediaPlayback {
  private readonly audio = new Audio()
  private current?: { frame: PlaybackFrame; url: string }

  get frame() {
    return this.current?.frame
  }

  play(frame: PlaybackFrame, started: () => void, ended: () => void) {
    const type = frame.mime === 'audio/wav' ? 'audio/wav' : 'audio/mpeg'
    const url = URL.createObjectURL(new Blob([frame.audio], { type }))
    this.current = { frame, url }
    const finish = () => {
      if (this.current?.url !== url) return
      this.release()
      ended()
    }
    this.audio.src = url
    this.audio.onplaying = started
    this.audio.onended = finish
    this.audio.onerror = finish
    void this.audio.play().catch(finish)
  }

  stop() {
    this.release()
    this.audio.pause()
  }

  private release() {
    const current = this.current
    this.current = undefined
    this.audio.onplaying = this.audio.onended = this.audio.onerror = null
    if (current) URL.revokeObjectURL(current.url)
  }
}

/** 按句播放合成音频，音频调度、字幕及回声参考使用同一播放队列。 */
export class AudioPlayback {
  private readonly media = new MediaPlayback()
  private readonly observer: PlaybackObserver
  private pending: PlaybackFrame[] = []
  private readonly openStreams = new Set<string>()
  private readonly announced = new Set<string>()
  private readonly scheduled = new Map<AudioBufferSourceNode, ScheduledFrame>()
  private web?: WebAudio
  private streamKey?: string
  private nextEndAt = 0
  private decoding = false
  private useMedia = false

  constructor(observer: PlaybackObserver) {
    this.observer = observer
  }

  warm() {
    if (!this.web) {
      try {
        const Context = window.AudioContext ?? (window as typeof window & { webkitAudioContext?: typeof AudioContext }).webkitAudioContext
        if (!Context) return
        const context = new Context()
        const gain = context.createGain()
        gain.gain.value = 1
        gain.connect(context.destination)
        this.web = { context, gain }
      } catch {
        return
      }
    }
    // 浏览器可在标签页退到后台时挂起音频，入队和用户手势都尝试恢复。
    void this.web.context.resume?.().catch(() => {})
  }

  push(frame: PlaybackFrame) {
    this.warm()
    if (frame.encoding) this.openStreams.add(keyOf(frame))
    this.pending.push(frame)
    this.playQueued()
  }

  finish(sessionId: string, seq: number, failed = false) {
    const key = keyOf({ sessionId, seq })
    this.openStreams.delete(key)
    if (failed) this.dropSentence(key)
    this.clearAnnouncement(key)
    this.playQueued()
    this.completeIfIdle()
  }

  skip() {
    this.pending = []
    this.streamKey = undefined
    this.openStreams.clear()
    this.announced.clear()
    this.media.stop()
    this.stopScheduled()
    this.observer.update({ playing: false, playingCaption: null })
  }

  unduck() {
    if (!this.web) return
    const { context, gain } = this.web
    const now = context.currentTime
    gain.gain.cancelScheduledValues(now)
    gain.gain.setTargetAtTime(1, now, 0.035)
  }

  private playQueued() {
    if (!this.pending.length) return
    if (this.useMedia || !this.web) {
      this.useMedia = true
      this.playMedia()
    } else if (!this.decoding) {
      void this.decodePending(this.web)
    }
  }

  private nextFrame() {
    if (!this.streamKey) return this.pending[0]
    const next = this.pending.find(frame => keyOf(frame) === this.streamKey)
    if (next || this.openStreams.has(this.streamKey)) return next
    this.streamKey = undefined
    return this.pending[0]
  }

  private async decodePending(web: WebAudio) {
    this.decoding = true
    try {
      for (let frame = this.nextFrame(); frame; frame = this.nextFrame()) {
        if (frame.encoding) this.streamKey = keyOf(frame)
        const decoded = await this.decodeAndSchedule(web, frame)
        if (!decoded && this.pending.includes(frame)) {
          this.useMedia = true
          this.stopScheduled()
          this.announced.clear()
          this.playMedia()
          return
        }
      }
    } finally {
      this.decoding = false
    }
  }

  private async decodeAndSchedule(web: WebAudio, frame: PlaybackFrame) {
    try {
      // 解码会转移传入的缓冲区，保留原始字节供媒体元素降级。
      const audio = frame.encoding ? decodePcm(web.context, frame) : await web.context.decodeAudioData(frame.audio.slice().buffer)
      // 迟到的解码结果不应使被打断的句子再次播放。
      if (this.pending.includes(frame)) {
        this.schedule(web, frame, audio)
        this.pending = this.pending.filter(item => item !== frame)
      }
      return true
    } catch {
      return false
    }
  }

  private schedule({ context, gain }: WebAudio, frame: PlaybackFrame, audio: AudioBuffer) {
    const source = context.createBufferSource()
    source.buffer = audio
    source.connect(gain)
    const startAt = Math.max(context.currentTime + 0.02, this.nextEndAt)
    const endAt = startAt + audio.duration
    source.onended = () => this.played(source, frame)
    source.start(startAt)
    const scheduled = { frame, startAt, endAt }
    this.scheduled.set(source, scheduled)
    this.nextEndAt = endAt
    // 输出延迟用于把录音侧的回声参考对齐到声音实际离开设备的时间。
    const delayMs = (startAt + (context.outputLatency ?? 0) - context.currentTime) * 1000
    this.reportReference(audio, performance.now() + delayMs)
    this.announceWhenAudible(source, scheduled, context)
    this.observer.update({ playing: true, playingCaption: this.caption(), ttsNotice: null })
  }

  private announceWhenAudible(source: AudioBufferSourceNode, entry: ScheduledFrame, context: AudioContext) {
    if (!this.scheduled.has(source)) return
    const delayMs = (entry.startAt + (context.outputLatency ?? 0) - context.currentTime) * 1000
    if (context.state === 'running' && delayMs <= 1) {
      this.announce(entry.frame)
      return
    }
    entry.timer = setTimeout(() => this.announceWhenAudible(source, entry, context),
      context.state === 'running' ? Math.max(1, delayMs) : 100)
  }

  private played(source: AudioBufferSourceNode, frame: PlaybackFrame) {
    const entry = this.scheduled.get(source)
    if (!entry) return
    clearTimeout(entry.timer)
    this.scheduled.delete(source)
    this.clearAnnouncement(keyOf(frame))
    this.observer.update({ playingCaption: this.caption() })
    this.completeIfIdle()
  }

  private playMedia() {
    if (this.media.frame) return
    const frame = this.pending[0]
    if (!frame) return
    const key = keyOf(frame)
    if (frame.encoding && this.openStreams.has(key)) return
    const playable = frame.encoding ? this.takeWave(frame, key) : this.pending.shift()!
    this.observer.update({ playing: true, playingCaption: playable.text, ttsNotice: null })
    this.media.play(playable, () => {
      this.announce(playable)
      this.referenceMedia(playable)
    }, () => {
      this.clearAnnouncement(key)
      this.playMedia()
      this.completeIfIdle()
    })
  }

  private takeWave(frame: PlaybackFrame, key: string): PlaybackFrame {
    const chunks = this.pending.filter(item => keyOf(item) === key)
    this.pending = this.pending.filter(item => keyOf(item) !== key)
    return { ...frame, encoding: undefined, audio: waveBytes(chunks), mime: 'audio/wav' }
  }

  private referenceMedia(frame: PlaybackFrame) {
    const context = this.web?.context
    if (!context || !frame.audio.length) return
    try {
      void context.decodeAudioData(frame.audio.slice().buffer).then(audio => {
        if (this.media.frame === frame) this.reportReference(audio, performance.now())
      }).catch(() => {})
    } catch { /* 无法取得参考时继续播放。 */ }
  }

  private announce(frame: PlaybackFrame) {
    const key = keyOf(frame)
    if (this.announced.has(key)) return
    this.announced.add(key)
    try { this.observer.started?.(frame) } catch { /* 记录失败不应中止播放。 */ }
  }

  private reportReference(audio: AudioBuffer, time: number) {
    try { this.observer.reference?.(audio.getChannelData(0), audio.sampleRate, time) } catch { /* 参考不可用时继续播放。 */ }
  }

  private clearAnnouncement(key: string) {
    if (this.openStreams.has(key) || this.pending.some(frame => keyOf(frame) === key)) return
    if ([...this.scheduled.values()].some(({ frame }) => keyOf(frame) === key)) return
    this.announced.delete(key)
  }

  private dropSentence(key: string) {
    this.pending = this.pending.filter(frame => keyOf(frame) !== key)
    this.stopScheduled(key)
    if (this.media.frame && keyOf(this.media.frame) === key) this.media.stop()
    this.observer.update({ playingCaption: this.caption() })
  }

  private stopScheduled(key?: string) {
    for (const [source, entry] of this.scheduled) {
      if (key && keyOf(entry.frame) !== key) continue
      clearTimeout(entry.timer)
      this.scheduled.delete(source)
      try { source.stop() } catch { /* 已结束。 */ }
    }
    this.nextEndAt = this.scheduled.size ? Math.max(...[...this.scheduled.values()].map(({ endAt }) => endAt)) : 0
  }

  private caption() {
    return this.media.frame?.text ?? this.scheduled.values().next().value?.frame.text ?? null
  }

  private completeIfIdle() {
    if (this.pending.length || this.openStreams.size || this.scheduled.size || this.media.frame) return
    this.observer.update({ playing: false, playingCaption: null })
    this.observer.finished?.()
  }
}
