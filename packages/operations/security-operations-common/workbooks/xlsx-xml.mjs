/**
 * xlsx 的 workbook / sharedStrings 解析（在 zip-reader 之上）。
 */
import { readEntry, decodeEntities, ExtractError, stripMarkup } from './zip-reader.mjs'

export function columnToIndex(letters) {
  let value = 0
  for (const char of letters) {
    value = value * 26 + (char.charCodeAt(0) - 64)
  }
  return value - 1
}

function workbookRelationships(xml) {
  const rels = new Map()
  const tags = [...xml.matchAll(/<Relationship\b[^>]*\/>/g)]
  if (tags.length !== (xml.match(/<Relationship\b/g) ?? []).length) {
    throw new ExtractError('UNSUPPORTED_XML', '工作簿关系表示不受支持。')
  }
  for (const [tag] of tags) {
    const id = /\bId="([^"]+)"/.exec(tag)?.[1]
    const target = /\bTarget="([^"]+)"/.exec(tag)?.[1]
    if (!id || !target || /&/.test(id + target) || rels.has(id)
      || /^[a-z][a-z\d+.-]*:/i.test(target) || /\bTargetMode\s*=\s*"External"/i.test(tag)) {
      throw new ExtractError('INVALID_WORKBOOK', '工作簿关系含重复、外部或无效目标。')
    }
    rels.set(id, target.replace(/^\//, ''))
  }
  return rels
}

function sheetPath(target) {
  if (!target) return ''
  return target.startsWith('xl/') ? target : `xl/${target}`
}

export function parseWorkbook(buffer, byName, limits) {
  const workbookEntry = byName.get('xl/workbook.xml')
  if (!workbookEntry) throw new ExtractError('not_a_zip', '附件缺少 xl/workbook.xml，不是 xlsx 工作簿')
  const workbookXml = readEntry(buffer, workbookEntry, limits).toString('utf8')
  const relsEntry = byName.get('xl/_rels/workbook.xml.rels')
  const relsXml = relsEntry ? readEntry(buffer, relsEntry, limits).toString('utf8') : ''
  return parseWorkbookSheets(workbookXml, relsXml, limits.maxSheets)
}

export function parseWorkbookSheets(workbookXml, relsXml, maxSheets) {
  const rels = workbookRelationships(relsXml)
  const tags = [...workbookXml.matchAll(/<sheet\b[^>]*\/>/g)]
  if (!tags.length || tags.length > maxSheets || tags.length !== (workbookXml.match(/<sheet\b/g) ?? []).length) {
    throw new ExtractError('SHEET_LIMIT_OR_STRUCTURE', '工作表数量或表示不符合受控解析要求。')
  }
  return tags.map(([tag]) => ({
    name: decodeEntities(/\bname="([^"]+)"/.exec(tag)?.[1] ?? ''),
    path: sheetPath(rels.get(/\br:id="([^"]+)"/.exec(tag)?.[1])),
  }))
}

export function parseSharedStrings(buffer, byName, limits) {
  const entry = byName.get('xl/sharedStrings.xml')
  if (!entry) return []
  const xml = readEntry(buffer, entry, limits).toString('utf8')
  const strings = []
  for (const match of xml.matchAll(/<si>([\s\S]*?)<\/si>/g)) {
    let text = ''
    for (const part of match[1].matchAll(/<t[^>]*>([\s\S]*?)<\/t>/g)) text += part[1]
    if (!text) text = stripMarkup(match[1])
    strings.push(decodeEntities(text))
    if (strings.length > limits.maxRowsPerSheet * limits.maxCols) {
      throw new ExtractError('limits', '共享字符串数量超过上限')
    }
  }
  return strings
}
