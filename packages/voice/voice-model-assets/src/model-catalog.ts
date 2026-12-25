import kokoroTree from './kokoro-espeak-tree.json' with { type: 'json' }

export interface ModelFileSpec {
  file: string
  sha256: string
}

export type ModelTreeFileSpec = { file: string; size: number } & (
  | { sha256: string; gitBlobSha1?: undefined }
  | { gitBlobSha1: string; sha256?: undefined }
)

export interface ModelTreeSpec {
  subdir: string
  revision: string
  files: readonly ModelTreeFileSpec[]
}

export interface VoiceModelSpec {
  repo: string
  revision: string
  files: readonly ModelFileSpec[]
  tree?: ModelTreeSpec
}

const espeakFiles: readonly ModelTreeFileSpec[] = kokoroTree.files
const subdir = 'espeak-ng-data'

const kokoroSharedFiles = [
  { file: 'voices.bin', sha256: 'e64a5a581d8c2a350d848f51c3121657cd83aa07ed6109172177345874a7244c' },
  { file: 'tokens.txt', sha256: '931ab2df2400cd65d580a22402024c2347ced8ae9ea300e545144b1aacc48e14' },
  { file: 'lexicon-us-en.txt', sha256: '7daaab53a181be9885b853a8582bf1838186317e5dadacbcef9c426d6fa0da14' },
  { file: 'lexicon-zh.txt', sha256: '11111d8cd695fba2ace1367a1d0a708b586e6ef5c1f9be91da5d7eef129b651c' },
  { file: 'espeak-ng-data/phontab', sha256: '886f3fa402cb0ba73d483aa8ad000af47a6b7cc06293c75a97913fba68a530f6' },
  { file: 'date-zh.fst', sha256: 'eb8aa079ae3cb81d8f4404992f39d61a0cb990947512b5b8d1e54d1f6980e718' },
  { file: 'number-zh.fst', sha256: '743f402181fcfebf76cc2f0546b71fa26476e626fbe4e460fb7b4c3a7a8bd5bd' },
  { file: 'phone-zh.fst', sha256: '1ac2b6fa56b1442320c4de7db08353bab8963a2b57f365eebcdd3a2d3562f8d7' },
]

export const VOICE_MODELS = {
  zipformer: {
    repo: 'csukuangfj/sherpa-onnx-streaming-zipformer-zh-int8-2025-06-30',
    revision: 'a65c41b60ff6b0a4da38b0e64eabf038861c2318',
    files: [
      { file: 'encoder.int8.onnx', sha256: '5ac51e27981bb4dab01bb9be4958453ba50c3b61c063ddda0eab23fd3671aa4f' },
      { file: 'decoder.onnx', sha256: '06522ad63cec0fdf6809f4e1db9bb4f7d710c34582e3b35db62ac60eccafac7e' },
      { file: 'joiner.int8.onnx', sha256: 'b34584dc6f561089e1d747fedebb3765f2caa72c927ef54d7ca55e5ae40a814b' },
      { file: 'tokens.txt', sha256: '6193c7ea1c96d0d9a1e9652789b40d13a8a913b434a5451e93158f5a09fd6652' },
    ],
  },
  vad: {
    repo: 'csukuangfj/vad',
    revision: 'fba88cd2e921609e7675c3aaf51e0b9b295da4bc',
    files: [
      { file: 'silero_vad.onnx', sha256: 'a35ebf52fd3ce5f1469b2a36158dba761bc47b973ea3382b3186ca15b1f5af28' },
    ],
  },
  senseVoice: {
    repo: 'csukuangfj/sherpa-onnx-sense-voice-zh-en-ja-ko-yue-2024-07-17',
    revision: '2365baeacb507f821a0c8120fcee3d484dba7a07',
    files: [
      { file: 'model.int8.onnx', sha256: 'c71f0ce00bec95b07744e116345e33d8cbbe08cef896382cf907bf4b51a2cd51' },
      { file: 'tokens.txt', sha256: 'f449eb28dc567533d7fa59be34e2abca8784f771850c78a47fb731a31429a1dc' },
    ],
  },
  vits: {
    repo: 'csukuangfj/sherpa-onnx-vits-zh-ll',
    revision: '7ddf37bcacf05ed56afee360d96835be633a5265',
    files: [
      { file: 'model.onnx', sha256: '6c349bdd73dc928234dd7bc86929748bba32cd5264d32d915bf7b7aa0595965b' },
      { file: 'lexicon.txt', sha256: 'b3a82f16b286c424953dea3686039e7ab465fa8e15d87ef8abd0ec69175beb21' },
      { file: 'tokens.txt', sha256: '34b035b9aeb070df6188b022f29c00e0e142c7ade9f25611ced65db5e9cc8402' },
      { file: 'G_multisperaker_latest.json', sha256: 'f31e4bf23827c3528fdf090fd7b6fb8e63333709b80670d40fa864f1fa9fadf3' },
      { file: 'date.fst', sha256: 'eb8aa079ae3cb81d8f4404992f39d61a0cb990947512b5b8d1e54d1f6980e718' },
      { file: 'phone.fst', sha256: '1ac2b6fa56b1442320c4de7db08353bab8963a2b57f365eebcdd3a2d3562f8d7' },
      { file: 'number.fst', sha256: '743f402181fcfebf76cc2f0546b71fa26476e626fbe4e460fb7b4c3a7a8bd5bd' },
    ],
  },
  kokoroInt8: {
    repo: kokoroTree.sources.int8.repo,
    revision: kokoroTree.sources.int8.revision,
    files: [
      { file: 'model.int8.onnx', sha256: 'bda15858163726a492d02a9a727bc263551b86ac77f90812c4b30ff41d380e26' },
      ...kokoroSharedFiles,
    ],
    tree: { subdir, revision: kokoroTree.sources.int8.revision, files: espeakFiles },
  },
  kokoroFp32: {
    repo: kokoroTree.sources.fp32.repo,
    revision: kokoroTree.sources.fp32.revision,
    files: [
      { file: 'model.onnx', sha256: 'acc4adc175b9d9986106cd20060329673ad5a2e12ef3c557d2d3745b694f8b38' },
      ...kokoroSharedFiles,
    ],
    tree: { subdir, revision: kokoroTree.sources.fp32.revision, files: espeakFiles },
  },
} satisfies Record<string, VoiceModelSpec>
