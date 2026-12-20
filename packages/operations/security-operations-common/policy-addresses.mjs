import { isIPv4 } from 'node:net'

export const addressKeys = ['sourceAddresses', 'destinationAddresses']
export const addressFields = Object.fromEntries(addressKeys.map((key, i) => [key, {
  type: 'array', items: { type: 'string' },
  description: `${i === 0 ? '源端' : '目的端'}非空地址数组，每项为完整 IPv4 或 IPv4 CIDR；保留掩码。不得与旧单 IP 字段同时传入。`,
}]))

const isAddress = value => {
  if (typeof value !== 'string') return false
  const [ip, prefix, ...extra] = value.split('/')
  return value.trim() === value && isIPv4(ip) && !extra.length
    && (prefix === undefined || /^(?:[0-9]|[12][0-9]|3[0-2])$/u.test(prefix))
}

// 只归一字段形态；不排序、不合并、不改写地址或掩码。
export function policyAddresses(input, legacyKeys = ['sourceIp', 'destinationIp']) {
  const hasArrays = addressKeys.some(key => Object.hasOwn(input, key))
  const hasLegacy = legacyKeys.some(key => Object.hasOwn(input, key))
  if (hasArrays && hasLegacy) throw new Error(`地址字段不能混传：${addressKeys.join('/')} 与 ${legacyKeys.join('/')} 必须择一。`)
  return Object.fromEntries((hasLegacy ? legacyKeys : addressKeys).map((key, i) => {
    const value = input[key]
    if (hasLegacy) {
      if (typeof value !== 'string' || !isIPv4(value)) throw new Error(`${key} 必须是单个 IPv4 地址。`)
      return [addressKeys[i], [value]]
    }
    if (!Array.isArray(value) || !value.length || !Array.from(value).every(isAddress)) {
      throw new Error(`${key} 必须是非空地址数组，每项为 IPv4 或前缀为 0–32 的 IPv4 CIDR。`)
    }
    return [key, [...value]]
  }))
}

export const isSingleIpPair = ({ sourceAddresses, destinationAddresses }) =>
  sourceAddresses.length === 1 && destinationAddresses.length === 1
    && isIPv4(sourceAddresses[0]) && isIPv4(destinationAddresses[0])

// 与编排公开的 items[].change.payload.match 对齐，确保草案不是与实际预览脱节的输入转述。
export function previewMatchesAddresses(addresses, match) {
  if (match?.source_negated !== false || match.destination_negated !== false) return false
  return [[addresses.sourceAddresses, match.source_addresses], [addresses.destinationAddresses, match.destination_addresses]]
    .every(([expected, actual]) => Array.isArray(actual) && actual.length === expected.length
      && expected.every((value, i) => actual[i]?.value === value && actual[i]?.kind === (isIPv4(value) ? 'ip' : 'cidr')))
}
