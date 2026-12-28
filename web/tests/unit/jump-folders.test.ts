import { expect, it } from 'vitest'
import { assetFolders, assetLocations } from '../../src/features/ssh/jump-folders'
import type { JumpAsset } from '../../src/lib/api'

const asset: JumpAsset = {
  id: 'prod',
  asset_id: 'server',
  name: 'web',
  account: 'deploy',
  address: '',
  group: 'local',
  agent_allowed: false,
  favorite: false,
  org_name: 'East',
  node_paths: ['/prod/app', '/prod/api', '/prod/app'],
}

it('counts each asset/account once per ancestor and separates namesakes by organization and path', () => {
  const { roots } = assetFolders([
    asset,
    { ...asset, id: 'ops', account: 'ops', node_paths: ['/prod'] },
    { ...asset, id: 'dev', node_paths: ['/prod-dev/app'] },
    { ...asset, id: 'west', org_name: 'West' },
  ])
  const [east, west] = roots
  expect(east.ids.size).toBe(3)
  expect(west.ids).toEqual(new Set(['west']))
  const prod = east.children.find((node) => node.name === 'prod')!
  expect(prod.ids).toEqual(new Set(['prod', 'ops']))
  expect(prod.children.map((node) => node.name)).toEqual(['api', 'app'])
  expect(prod.children[1].ids).toEqual(new Set(['prod']))
  expect(assetLocations(asset)).toEqual(['East · /prod/app', 'East · /prod/api'])
})

it('does not infer folders from local groups or from other records with the same server UUID', () => {
  const { roots } = assetFolders([
    { ...asset, node_paths: [] },
    { ...asset, id: 'legacy', node_paths: undefined, org_name: undefined },
    { ...asset, id: 'plain', node_paths: ['/East'], org_name: undefined },
  ])
  expect(roots.map((node) => node.kind)).toEqual(['organization', 'folder', 'missing'])
  expect(roots[0].children[0].kind).toBe('missing')
  expect(roots[1].ids).toEqual(new Set(['plain']))
  expect(roots[2].ids).toEqual(new Set(['legacy']))
})
