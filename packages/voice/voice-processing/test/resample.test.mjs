/**
 * resampleLinear 单测（离线纯函数）：同率透传 / 降采样 / 升采样 / 边界插值 / 空输入。
 */
import assert from 'node:assert/strict'
import { test as t } from 'node:test'
import { resampleLinear } from '@hep-business/voice-processing/resample'

t('公开采集入口注册 Worklet，连续传输两帧后保留内部缓冲', async context => {
  const frames = []
  const processors = new Map()
  class Worklet {
    port = { postMessage: (samples, transfer) => frames.push(structuredClone(samples, { transfer })) }
  }
  const globals = { sampleRate: 16000, AudioWorkletProcessor: Worklet, registerProcessor: processors.set.bind(processors) }
  for (const [key, value] of Object.entries(globals)) Object.defineProperty(globalThis, key, { value, configurable: true })
  context.after(() => {
    for (const key of Object.keys(globals)) Reflect.deleteProperty(globalThis, key)
  })

  await import('@hep-business/voice-processing/capture-worklet')
  const Capture = processors.get('voice-capture')
  assert.equal(typeof Capture, 'function')
  const processor = new Capture()
  assert.equal(processor.process([[new Float32Array(1024).fill(0.25)]]), true)
  assert.equal(processor.process([[new Float32Array(1024).fill(0.5)]]), true)
  assert.deepEqual(frames.map(frame => [frame.length, frame[0], frame.at(-1)]), [[1024, 0.25, 0.25], [1024, 0.5, 0.5]])
})

t('同采样率 → 原样返回（同一引用，无拷贝开销）', () => {
  const s = new Float32Array([0.1, 0.2, 0.3])
  assert.equal(resampleLinear(s, 16000, 16000), s)
})

t('降采样 3:1（48k→16k）：长度≈1/3，端点采样值对齐', () => {
  const s = Float32Array.from({ length: 6 }, (_, i) => i + 1) // [1..6]
  const out = resampleLinear(s, 48000, 16000)
  assert.equal(out.length, 2)
  assert.ok(Math.abs(out[0] - 1) < 1e-9, `out0=${out[0]}`)
  assert.ok(Math.abs(out[1] - 4) < 1e-9, `out1=${out[1]}`)
})

t('升采样 1:2（16k→32k）：长度翻倍、线性插值中点正确', () => {
  const s = new Float32Array([0, 10])
  const out = resampleLinear(s, 16000, 32000)
  assert.equal(out.length, 4)
  assert.ok(Math.abs(out[1] - 5) < 1e-9, `out1=${out[1]}`)
})

t('非整比插值（44100→16000）：连续性与末点不越界', () => {
  const s = Float32Array.from({ length: 4410 }, (_, i) => Math.sin(i / 100))
  const out = resampleLinear(s, 44100, 16000)
  assert.equal(out.length, 1600)
  let finite = true
  for (let i = 0; i < out.length; i++) if (!Number.isFinite(out[i])) finite = false
  assert.ok(finite, '无 NaN/Infinity')
})

t('空输入 → 返回空数组（不抛错、无 NaN）', () => {
  const out = resampleLinear(new Float32Array(0), 48000, 16000)
  assert.equal(out.length, 0)
})
