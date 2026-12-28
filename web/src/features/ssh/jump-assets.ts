import type { JumpAssetInput } from '../../lib/api'
import { t } from '../../lib/i18n'
import { validateAssetLogin } from './profile'

export const assetBatchLimit = 1000
const columns: (keyof JumpAssetInput)[] = ['asset_id', 'account', 'name', 'address', 'group']
export const assetHeader = columns.join(',')
const aliases = new Map<string, keyof JumpAssetInput>()
for (const [i, group] of [
  ['asset_id', 'asset_uuid', 'uuid', 'id', '资产id', '资产uuid'],
  ['account', 'username', 'user', 'asset_account', '用户名', '账号', '资产账号'],
  [
    'name',
    'alias',
    'nickname',
    'asset_name',
    'hostname',
    '名称',
    '资产名称',
    '主机名',
    '昵称',
    '别名',
  ],
  ['address', 'ip', 'host', 'ip_address', '地址', 'ip地址', '资产地址'],
  ['group', 'group_name', 'node', '分组', '组名', '节点'],
].entries())
  for (const alias of group) aliases.set(alias, columns[i]!)

export function validateAsset(asset: JumpAssetInput, user: string) {
  validateAssetLogin(user, asset.account, asset.asset_id)
  for (const [value, limit] of [
    [asset.name, 128],
    [asset.address, 255],
    [asset.group, 64],
  ] as const) {
    if (
      [...value].length > limit ||
      /[\p{Cc}\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/u.test(value)
    )
      throw new Error(
        t(
          'Check the name (128 characters), address (255) and group (64). Remove control characters.',
        ),
      )
  }
}

// Quoted commas and escaped quotes are supported. Newlines inside fields are
// invalid metadata, so each physical line also gives an accurate error location.
function cells(line: string) {
  const result: string[] = []
  const cell = /(?:\s*"((?:[^"]|"")*)"\s*|([^",]*))(,|$)/y
  let pos = 0
  while (pos <= line.length) {
    cell.lastIndex = pos
    const item = cell.exec(line)
    if (!item) throw new Error(t('Check CSV quotes and separators.'))
    result.push((item[1]?.replaceAll('""', '"') ?? item[2]!).trim())
    if (result.length > columns.length) throw new Error(t('Too many CSV columns.'))
    if (!item[3]) break
    pos = cell.lastIndex
  }
  return result
}

export function parseAssets(csv: string, user: string) {
  const assets: JumpAssetInput[] = []
  const unique = new Set<string>()
  let fields = columns
  let header = false
  for (const [index, line] of csv.split(/\r\n?|\n/).entries()) {
    if (!line.trim()) continue
    try {
      const values = cells(line)
      if (!assets.length && !header) {
        const labels = values.map((label) =>
          aliases.get(
            label
              .toLowerCase()
              .replace(/[\s-]+/g, '_')
              .replace(/^资产_/, '资产'),
          ),
        )
        if (labels.includes('asset_id') && !/^[a-f\d]{8}-/i.test(values[0]!)) {
          if (
            !labels.includes('account') ||
            labels.includes(undefined) ||
            new Set(labels).size !== labels.length
          )
            throw new Error(
              t('Use the CSV template with one asset_id column and one account column.'),
            )
          fields = labels as typeof columns
          header = true
          continue
        }
      }
      if (values.length > fields.length) throw new Error(t('Too many CSV columns.'))
      const asset: JumpAssetInput = { asset_id: '', account: '', name: '', address: '', group: '' }
      values.forEach((value, i) => {
        asset[fields[i]!] = value
      })
      asset.asset_id = asset.asset_id.toLowerCase()
      validateAsset(asset, user)
      const key = asset.asset_id + '#' + asset.account
      if (unique.has(key)) throw new Error(t('This asset and account appear more than once.'))
      unique.add(key)
      assets.push(asset)
      if (assets.length > assetBatchLimit)
        throw new Error(t('Select or import up to 1,000 assets at a time.'))
    } catch (cause) {
      throw new Error(
        t('Line {line} · {error}', { line: index + 1, error: (cause as Error).message }),
        { cause },
      )
    }
  }
  if (!assets.length) throw new Error(t('Enter at least one asset and account.'))
  return assets
}
