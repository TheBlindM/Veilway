import type { JumpAsset } from '../../lib/api'
import { t } from '../../lib/i18n'

export interface AssetFolder {
  key: string
  name: string
  label: string
  kind: 'organization' | 'folder' | 'missing'
  ids: Set<string>
  children: AssetFolder[]
}

function location(org: string, path: string) {
  return [org, path || t('No folder')].filter(Boolean).join(' · ')
}

export function assetLocations(asset: JumpAsset) {
  const paths = asset.node_paths?.length ? [...new Set(asset.node_paths)] : ['']
  return paths.map((path) => location(asset.org_name ?? '', path))
}

// Count records, as in the asset list. A record may be in several child
// folders, while two accounts for one server remain separately selectable.
export function assetFolders(rows: JumpAsset[]) {
  const roots: AssetFolder[] = []
  const byKey = new Map<string, AssetFolder>()
  function add(parent: AssetFolder | undefined, row: JumpAsset, path: string | null, name: string) {
    const org = row.org_name ?? ''
    // Distinguish the organization (null), missing path ('') and real folders.
    const key = JSON.stringify([org, path])
    let node = byKey.get(key)
    if (!node) {
      node = {
        key,
        name,
        label: path === null ? org : location(org, path),
        kind: path === null ? 'organization' : path ? 'folder' : 'missing',
        children: [],
        ids: new Set(),
      }
      byKey.set(key, node)
      const siblings = parent?.children ?? roots
      siblings.push(node)
    }
    node.ids.add(row.id)
    return node
  }
  for (const row of rows) {
    const org = row.org_name ? add(undefined, row, null, row.org_name) : undefined
    if (!row.node_paths?.length) add(org, row, '', t('No folder'))
    for (const path of row.node_paths ?? []) {
      let parent = org
      let prefix = ''
      for (const part of path.split('/').filter(Boolean)) {
        prefix += '/' + part
        parent = add(parent, row, prefix, part)
      }
    }
  }
  const order = { organization: 0, folder: 1, missing: 2 }
  const collator = new Intl.Collator(undefined, { numeric: true })
  const compare = (a: AssetFolder, b: AssetFolder) =>
    order[a.kind] - order[b.kind] || collator.compare(a.name, b.name)
  roots.sort(compare)
  for (const node of byKey.values()) node.children.sort(compare)
  return { roots, byKey }
}
