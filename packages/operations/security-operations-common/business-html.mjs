import { readFileSync, realpathSync } from 'node:fs'
import { dirname, isAbsolute, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

/** Normalize visible timestamps while preserving the source clock reading. */
export function displayBusinessTime(value) {
  return String(value ?? '').replace(/\b(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}|\s+UTC)?(?!\d)/gu, '$1 $2')
}

/** 模板是只读 Harness 资产，调用方传入自身固定的相对路径。 */
export function readBusinessTemplate(relative) {
  if (typeof relative !== 'string' || !relative || isAbsolute(relative) || relative.split(sep).includes('..')) {
    throw new Error('业务模板路径必须位于来源资产目录内')
  }
  const home = process.env.DSH_HOME
  const local = import.meta.url.startsWith('file:') ? dirname(fileURLToPath(import.meta.url)) : null
  const homes = [
    ...(home ? [home] : []),
    ...(local ? [resolve(local, '../../../..')] : []),
  ]
  for (const homeDirectory of new Set(homes)) {
    try {
      const directory = realpathSync(homeDirectory)
      const template = realpathSync(resolve(directory, relative))
      if (!template.startsWith(directory + sep)) throw new Error('业务模板路径必须位于来源资产目录内')
      return readFileSync(template, 'utf8')
    }
    catch (error) { if (!['ENOENT', 'ENOTDIR'].includes(error.code)) throw error }
  }
  throw new Error('业务固定模板未装载，请核对 DSH HOME 挂载路径')
}

/** JSON data islands must not terminate their script or introduce markup. */
export function injectJsonData(template, placeholder, data) {
  const marker = placeholder.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const island = new RegExp(`(<script\\b(?=[^>]*\\btype=["']application/json["'])[^>]*>\\s*)${marker}(\\s*</script>)`, 'gi')
  if ([...template.matchAll(island)].length !== 1) throw new Error('固定模板数据入口无效')
  const json = JSON.stringify(data).replace(/[<>&\u2028\u2029]/g, c => ({
    '<': '\\u003c', '>': '\\u003e', '&': '\\u0026', '\u2028': '\\u2028', '\u2029': '\\u2029',
  }[c]))
  return template.replace(island, (_match, opening, closing) => opening + json + closing)
}
