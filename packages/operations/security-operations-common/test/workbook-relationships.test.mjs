import assert from 'node:assert/strict'
import test from 'node:test'
import { parseWorkbookSheets } from '../attachment-reader/xlsx-xml.mjs'
import { indexEntries } from '../attachment-reader/zip-reader.mjs'

test('同一份工作簿关系提供解码后的名称及相对 ZIP 路径', () => {
  const sheets = '<workbook><sheets><sheet name="现场 &amp; 资产" r:id="rId1"/></sheets></workbook>'
  const rel = '<Relationship Id="rId1" Target="/xl/worksheets/sheet1.xml"/>'
  assert.deepEqual(parseWorkbookSheets(sheets, `<Relationships>${rel}</Relationships>`, 16), [
    { name: '现场 & 资产', path: 'xl/worksheets/sheet1.xml' },
  ])
  assert.throws(() => parseWorkbookSheets(sheets, `<Relationships>${rel}${rel}</Relationships>`, 16),
    { code: 'INVALID_WORKBOOK' })
})

test('工作簿 ZIP 条目的同名和等价名称均不能覆盖已登记条目', () => {
  assert.throws(() => indexEntries([{ name: 'xl/workbook.xml' }, { name: '/xl/workbook.xml' }]),
    { code: 'invalid_input' })
})
