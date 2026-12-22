import assert from 'node:assert/strict'
import { test } from 'node:test'
import { VOICE_MODELS } from '@hep-business/voice-model-assets/catalog'
import { prefetchVoiceModels } from '@hep-business/voice-model-assets/prefetch'

test('Kokoro 两种精度引用同一完整语音表，下载版本分别锁定', () => {
  const int8 = VOICE_MODELS.kokoroInt8
  const fp32 = VOICE_MODELS.kokoroFp32
  assert.equal(int8.tree.files, fp32.tree.files)
  assert.notEqual(int8.tree.revision, fp32.tree.revision)
  assert.equal(int8.tree.revision, int8.revision)
  assert.equal(fp32.tree.revision, fp32.revision)
  for (const asset of Object.values(VOICE_MODELS)) {
    assert.match(asset.revision, /^[a-f0-9]{40}$/)
  }
  const entries = new Map(int8.tree.files.map(file => [file.file, file]))
  assert.equal(entries.size, 355)
  assert.equal(entries.size, int8.tree.files.length)
  for (const name of ['phondata', 'phonindex', 'phontab']) {
    assert.ok(entries.has('espeak-ng-data/' + name))
  }
  for (const file of entries.values()) {
    assert.ok(file.file.startsWith('espeak-ng-data/') && file.size > 0)
    if (file.sha256) assert.match(file.sha256, /^[0-9a-f]{64}$/)
    else assert.match(file.gitBlobSha1, /^[0-9a-f]{40}$/)
  }
})

test('模型文件齐备时仍须准备两份语音表，任一失败时不报告预下载完成', async context => {
  const checked = []
  const modelRevisions = new Set()
  context.mock.method(console, 'log', () => {})
  context.mock.method(console, 'error', () => {})
  const success = await prefetchVoiceModels({
    primaryHost: 'https://huggingface.co',
    async ensureModelFile(model) {
      modelRevisions.add(model.revision)
      return true
    },
    async ensureModelTree(tree) {
      checked.push(tree)
      return tree.repo !== VOICE_MODELS.kokoroInt8.repo
    },
  }, ['--cache-dir', 'fixture/cache'])
  assert.equal(success, false)
  assert.equal(modelRevisions.size, Object.keys(VOICE_MODELS).length)
  assert.deepEqual(checked.map(tree => tree.repo), [VOICE_MODELS.kokoroInt8.repo, VOICE_MODELS.kokoroFp32.repo])
  assert.ok(checked.every(tree => tree.files.length === 355 && tree.repoDir.startsWith('fixture')))
})
