/** 语音合成帧。PCM 可在终帧到达前播放。 */
export interface TtsChunkFrame {
  sessionId: string
  sentenceId: number
  chunkId: number
  final: boolean
  text?: string
  audio: string
  mime?: string
  sourceMessageId?: string
  epoch?: number
  encoding?: 'pcm-s16le'
  sampleRate?: number
  failed?: boolean
  queueWaitMs?: number
  firstAudioMs?: number
  targetTabId?: string | null
}
