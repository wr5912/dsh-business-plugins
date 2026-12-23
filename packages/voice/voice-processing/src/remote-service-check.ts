import { ASR_SAMPLE_RATE, type ConnectAsrSocket } from './asr-stream.ts'
import { probeAsrStream, requestBatchAsr } from './remote-recognition.ts'

export interface RemoteVoiceServices {
  asrStreamUrl: string
  asrBatchUrl: string
  asrModel: string
  ttsStreamUrl: string
}

interface ConnectionResult {
  ok: boolean
  ms: number
  message: string
}

async function measure(check: () => Promise<string>): Promise<ConnectionResult> {
  const start = Date.now()
  try {
    const message = await check()
    return { ok: true, ms: Date.now() - start, message }
  } catch (error) {
    const fallback = '连接失败，请检查服务地址和运行状态'
    const message = error instanceof Error && ['AbortError', 'TimeoutError', 'TypeError'].includes(error.name)
      ? '连接失败或超时，请检查地址和服务状态'
      : error instanceof Error ? error.message : fallback
    return { ok: false, ms: Date.now() - start, message }
  }
}

async function checkStream(url: string, connect: ConnectAsrSocket): Promise<string> {
  await probeAsrStream(url, connect)
  return 'WebSocket（实时连接）握手和 ASR 启动成功'
}

async function checkBatch({ asrBatchUrl, asrModel }: RemoteVoiceServices): Promise<string> {
  const pcm = new Uint8Array(ASR_SAMPLE_RATE * 2) // 一秒单声道 16 位静音
  const body = await requestBatchAsr(asrBatchUrl, asrModel, [pcm], AbortSignal.timeout(15000), 'check.wav')
  if (typeof body.text !== 'string') throw new Error('服务响应缺少转写文本字段')
  return '转写接口已处理测试音频（静音结果为空属正常）'
}

async function checkTts(url: string): Promise<string> {
  const response = await fetch(url, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ text: '你好，这是语音连接测试。', generationId: crypto.randomUUID().replaceAll('-', '') }),
    signal: AbortSignal.timeout(15000),
  })
  if (!response.ok) throw new Error(`服务返回 HTTP（请求状态）${response.status}`)
  const audio = await response.arrayBuffer()
  if (audio.byteLength < 2 || audio.byteLength % 2) throw new Error('语音合成返回空音频或无效音频')
  return '语音合成接口已返回音频'
}

/** 使用设置页的输入检查识别与合成服务，取消接口由设置校验地址格式。 */
export async function checkRemoteServiceConnections(config: RemoteVoiceServices, connect: ConnectAsrSocket) {
  const [stream, batch, tts] = await Promise.all([
    measure(() => checkStream(config.asrStreamUrl, connect)),
    measure(() => checkBatch(config)),
    measure(() => checkTts(config.ttsStreamUrl)),
  ])
  return { stream, batch, tts }
}
