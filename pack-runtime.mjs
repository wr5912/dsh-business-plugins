import assert from 'node:assert/strict'
import { copyFileSync, lstatSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, posix, resolve } from 'node:path'
import { build } from 'esbuild'

const [platform, ...additionalExports] = process.argv.slice(2)
assert.ok(['browser', 'node'].includes(platform), '发布构建须声明 JavaScript 的目标环境')

const manifest = JSON.parse(readFileSync('package.json', 'utf8'))
const { publishConfig, files, exports, imports } = manifest
assert.equal(publishConfig.directory, 'dist')
assert.ok(additionalExports.every(key => Object.hasOwn(exports, key)), '构建入口须已在包内公开')

const entryPoints = new Map()
const shippedFiles = new Set(files)

function publishEntries(entries, kind) {
  return Object.fromEntries(Object.entries(entries).map(([key, source]) => {
    if (!source.endsWith('.ts') && !additionalExports.includes(key)) return [key, source]

    const stem = source.slice(2).replace(/\.(?:mjs|ts)$/u, '')
    const runtime = `./runtime/${stem}.mjs`
    entryPoints.set(stem, source)
    const types = source.endsWith('.ts') ? source : `./${stem}.d.mts`
    const target = kind === 'exports' && shippedFiles.has(types.slice(2)) ? { types, default: runtime } : runtime
    return [key, target]
  }))
}

const publishedExports = publishEntries(exports, 'exports')
const publishedImports = imports && publishEntries(imports, 'imports')
const staging = resolve(publishConfig.directory)
rmSync(staging, { force: true, recursive: true })

try {
  for (const file of files) {
    assert.ok(!file.startsWith('/') && posix.normalize(file) === file && !file.split('/').includes('..'), `制品文件须位于包内 ${file}`)
    assert.ok(lstatSync(file).isFile(), `制品源须为普通文件 ${file}`)
    const target = join(staging, file)
    mkdirSync(dirname(target), { recursive: true })
    copyFileSync(file, target)
  }

  await build({
    entryPoints: Object.fromEntries(entryPoints),
    outdir: join(staging, 'runtime'),
    outExtension: { '.js': '.mjs' },
    bundle: true,
    splitting: true,
    format: 'esm',
    platform,
    target: 'es2022',
  })

  const published = { ...manifest, files: [...files, 'runtime'], exports: publishedExports }
  delete published.scripts
  delete published.devDependencies
  delete published.publishConfig
  if (publishedImports) published.imports = publishedImports
  writeFileSync(join(staging, 'package.json'), JSON.stringify(published, null, 2) + '\n', { flag: 'wx' })
} catch (error) {
  rmSync(staging, { force: true, recursive: true })
  throw error
}
