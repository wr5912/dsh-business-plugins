export const TTS_PCM_SAMPLE_RATE = 24_000
export const PCM16_SAMPLE_BYTES = 2

/** 写入单声道、16 位小端 PCM 的 WAV 容器。 */
export function encodePcm16Wave(chunks: readonly Uint8Array[], sampleRate: number): Uint8Array<ArrayBuffer> {
  const size = chunks.reduce((total, bytes) => total + bytes.length, 0)
  const wav = new Uint8Array(44 + size)
  const view = new DataView(wav.buffer)
  const encoder = new TextEncoder()
  wav.set(encoder.encode('RIFF'), 0)
  view.setUint32(4, 36 + size, true)
  wav.set(encoder.encode('WAVEfmt '), 8)
  view.setUint32(16, 16, true)
  view.setUint16(20, 1, true)
  view.setUint16(22, 1, true)
  view.setUint32(24, sampleRate, true)
  view.setUint32(28, sampleRate * PCM16_SAMPLE_BYTES, true)
  view.setUint16(32, PCM16_SAMPLE_BYTES, true)
  view.setUint16(34, PCM16_SAMPLE_BYTES * 8, true)
  wav.set(encoder.encode('data'), 36)
  view.setUint32(40, size, true)
  let offset = 44
  for (const bytes of chunks) {
    wav.set(bytes, offset)
    offset += bytes.length
  }
  return wav
}
