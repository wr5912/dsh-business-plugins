import { homedir } from 'node:os'
import { join } from 'node:path'
import { VOICE_MODELS, type ModelFileSpec, type ModelTreeSpec } from './model-catalog.ts'

interface DownloadOptions {
  repo: string
  revision: string
  repoDir: string
  primaryHost: string
  allowCustomHost: boolean
  broadcast(event: string, item: unknown): void
}

interface ModelTransport {
  primaryHost: string
  ensureModelFile(options: DownloadOptions & { spec: ModelFileSpec }): Promise<boolean>
  ensureModelTree(options: DownloadOptions & ModelTreeSpec): Promise<boolean>
}

function defaultCacheDir() {
  const base = process.platform === 'win32'
    ? process.env.LOCALAPPDATA ?? join(homedir(), 'AppData', 'Local')
    : join(homedir(), '.cache')
  return join(base, 'dsh-voice-mode', 'models')
}

function createProgressReporter() {
  const progress = new Map<string, number>()
  return (event: string, item: unknown) => {
    if (!item || typeof item !== 'object' || !('file' in item) || typeof item.file !== 'string') return
    if (event === 'asr-error') {
      console.error('  下载或校验失败 ' + item.file)
      return
    }
    if (event !== 'asr-progress' || !process.stdout.isTTY || !('percent' in item) || typeof item.percent !== 'number') return
    const step = Math.floor(item.percent / 10) * 10
    if (progress.get(item.file) === step) return
    progress.set(item.file, step)
    console.log(`  ${item.file} ${step}%`)
  }
}

export async function prefetchVoiceModels(transport: ModelTransport, args: readonly string[]): Promise<boolean> {
  const argCache = args.indexOf('--cache-dir')
  const cacheDir = (argCache >= 0 ? args[argCache + 1] : undefined) ?? defaultCacheDir()
  let ok = true
  for (const model of Object.values(VOICE_MODELS)) {
    const repoDir = join(cacheDir, model.repo)
    const options = {
      repo: model.repo, revision: model.revision, repoDir, primaryHost: transport.primaryHost,
      allowCustomHost: false, broadcast: createProgressReporter(),
    }
    console.log(`检查模型 ${model.repo}（缓存 ${repoDir}）`)
    for (const spec of model.files) {
      if (!(await transport.ensureModelFile({ ...options, spec }))) ok = false
    }
    if ('tree' in model && !(await transport.ensureModelTree({ ...options, ...model.tree }))) {
      console.error('  语音表未齐备 ' + model.tree.subdir)
      ok = false
    }
  }
  console.log(ok ? '\n语音模型和语音表预下载完成。' : '\n语音模型或语音表预下载未完成，可稍后重试。')
  return ok
}
