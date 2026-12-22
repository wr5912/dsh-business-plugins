import { resampleLinear } from './resample.ts'

export const VOICE_SAMPLE_RATE = 16000
const BUFFER_SIZE = 1024
const CONSTRAINTS: MediaStreamConstraints = {
  audio: {
    channelCount: 1,
    echoCancellation: true,
    noiseSuppression: true,
    autoGainControl: true,
  },
}

interface CaptureOptions {
  workletSource: string
  onFrame: (samples: Float32Array) => void
  onEchoCancellation: (enabled: boolean) => void
}

interface CaptureAttempt {
  ready: boolean
  started: Promise<void>
  stream?: MediaStream
  context?: AudioContext
  source?: MediaStreamAudioSourceNode
  worklet?: AudioWorkletNode
  workletUrl?: string
  processor?: ScriptProcessorNode
}

function stopTracks(stream?: MediaStream) {
  for (const track of stream?.getTracks() ?? []) track.stop()
}

function disconnectWorklet(worklet?: AudioWorkletNode) {
  if (!worklet) return
  worklet.port.onmessage = null
  worklet.port.close?.()
  worklet.disconnect()
}

function revokeWorkletUrl(attempt: CaptureAttempt) {
  if (!attempt.workletUrl) return
  URL.revokeObjectURL(attempt.workletUrl)
  attempt.workletUrl = undefined
}

async function releaseCapture(attempt: CaptureAttempt) {
  stopTracks(attempt.stream)
  revokeWorkletUrl(attempt)
  attempt.source?.disconnect?.()
  disconnectWorklet(attempt.worklet)
  if (attempt.processor) {
    attempt.processor.onaudioprocess = null
    attempt.processor.disconnect()
  }
  try {
    await attempt.context?.close()
  } catch {
    // 音轨和节点已经释放。浏览器可能已关闭上下文。
  }
}

export class MicrophoneCapture {
  private readonly options: CaptureOptions
  private current?: CaptureAttempt

  constructor(options: CaptureOptions) {
    this.options = options
  }

  get requested() {
    return this.current !== undefined
  }

  get active() {
    return this.current?.ready === true
  }

  start(microphone?: MediaStream): Promise<void> {
    if (this.current) return this.current.started
    const attempt: CaptureAttempt = {
      ready: false,
      stream: microphone?.getAudioTracks().some(track => track.readyState === 'live') ? microphone : undefined,
      started: Promise.resolve().then(() => this.open(attempt)),
    }
    this.current = attempt
    return attempt.started
  }

  async stop(): Promise<void> {
    const attempt = this.current
    this.current = undefined
    if (attempt) await releaseCapture(attempt)
  }

  private async acquire(attempt: CaptureAttempt): Promise<MediaStream | undefined> {
    if (attempt.stream) return attempt.stream
    const stream = await navigator.mediaDevices.getUserMedia(CONSTRAINTS)
    if (this.current !== attempt) {
      stopTracks(stream)
      return
    }
    attempt.stream = stream
    return stream
  }

  private async open(attempt: CaptureAttempt) {
    if (this.current !== attempt) return
    try {
      const stream = await this.acquire(attempt)
      if (!stream || this.current !== attempt) return
      const browser: Window & { webkitAudioContext?: typeof AudioContext } = window
      const Audio = window.AudioContext ?? browser.webkitAudioContext
      if (!Audio) throw new Error('浏览器不支持 Web Audio')
      const context = attempt.context = new Audio({ sampleRate: VOICE_SAMPLE_RATE })
      try {
        await context.resume?.()
      } catch {
        // 部分浏览器会等到用户手势才恢复音频上下文。
      }
      if (this.current !== attempt) return
      const source = attempt.source = context.createMediaStreamSource(stream)
      const hasWorklet = await this.connectWorklet(attempt, context, source)
      if (this.current !== attempt) return
      if (!hasWorklet) this.connectFallback(attempt, context, source)
      this.options.onEchoCancellation(stream.getAudioTracks()[0]?.getSettings().echoCancellation === true)
      attempt.ready = this.current === attempt
    } catch (error) {
      if (this.current !== attempt) return
      this.current = undefined
      await releaseCapture(attempt)
      throw error
    }
  }

  private async connectWorklet(attempt: CaptureAttempt, context: AudioContext, source: MediaStreamAudioSourceNode) {
    if (!context.audioWorklet) return false
    try {
      attempt.workletUrl = URL.createObjectURL(new Blob([this.options.workletSource], { type: 'text/javascript' }))
      await context.audioWorklet.addModule(attempt.workletUrl)
      if (this.current !== attempt) return false
      const worklet = attempt.worklet = new AudioWorkletNode(context, 'voice-capture', {
        numberOfInputs: 1, numberOfOutputs: 1, outputChannelCount: [1],
      })
      worklet.port.onmessage = (event: MessageEvent<Float32Array>) => this.deliver(attempt, event.data)
      source.connect(worklet)
      worklet.connect(context.destination)
      return true
    } catch {
      if (this.current === attempt) {
        source.disconnect?.()
        disconnectWorklet(attempt.worklet)
        attempt.worklet = undefined
      }
      return false
    } finally {
      revokeWorkletUrl(attempt)
    }
  }

  private connectFallback(attempt: CaptureAttempt, context: AudioContext, source: MediaStreamAudioSourceNode) {
    const processor = attempt.processor = context.createScriptProcessor(BUFFER_SIZE, 1, 1)
    processor.onaudioprocess = event => {
      // 浏览器可能按设备频率输出，识别使用统一的 16 kHz PCM。
      const input = new Float32Array(event.inputBuffer.getChannelData(0))
      this.deliver(attempt, resampleLinear(input, context.sampleRate, VOICE_SAMPLE_RATE))
    }
    source.connect(processor)
    processor.connect(context.destination)
  }

  private deliver(attempt: CaptureAttempt, audio: Float32Array) {
    if (this.current === attempt && attempt.ready) this.options.onFrame(audio)
  }
}
