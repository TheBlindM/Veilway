import { expect, it } from 'vitest'
import { assetHeader, parseAssets } from '../../src/features/ssh/jump-assets'
import { sshDraft, sshConfig } from '../../src/features/ssh/profile'

const id = '4405ae64-2a21-43d6-89df-a13f35182bb9'
it('creates an inventory and never changes the access mode of saved applications', () => {
  const fresh = sshDraft({}, true)
  expect(sshConfig({ ...fresh, reuse: true }, true, 'user')).toMatchObject({
    jumpserver: { mode: 'inventory' },
    interactive_auth: 'require_input',
    ssh_reuse: true,
  })
  for (const jumpserver of [
    { mode: 'menu' },
    { mode: 'direct', account: 'ops', asset_id: id },
    { mode: 'inventory' },
  ]) {
    const saved = sshDraft({ jumpserver }, true)
    expect(sshConfig(saved, true, 'user')).toMatchObject({ jumpserver })
  }
})
it('accepts templates, quoted cells, optional fields, aliases and multiple accounts for one UUID', () => {
  expect(parseAssets(id + ',ops', 'dev')).toEqual([
    { asset_id: id, account: 'ops', name: '', address: '', group: '' },
  ])
  expect(parseAssets(id + ',id,UUID', 'dev')[0]?.account).toEqual('id')
  const csv =
    '\uFEFF资产 UUID,昵称,IP,资产账号,分组\r\n' +
    id +
    ',"a, ""b""",10.0.0.1,ops,test\n' +
    id +
    ',,,deploy,'
  expect(parseAssets(csv, 'dev')).toEqual([
    { asset_id: id, account: 'ops', name: 'a, "b"', address: '10.0.0.1', group: 'test' },
    { asset_id: id, account: 'deploy', name: '', address: '', group: '' },
  ])
})
it('rejects malformed files and does not import access permissions or secrets', () => {
  for (const csv of [
    '',
    assetHeader,
    ',bad',
    'asset_id,account,agent_allowed\n' + id + ',ops,true',
    'asset_id,account,account\n' + id + ',a,b',
    id + ',ops,"broken',
    id + ',ops\n' + id + ',ops',
    id + ',a#b',
    id + ',bad@host',
    id + ',ops,test\u202e',
    id + ',ops,,,' + 'x'.repeat(65),
    id + ',ops,a,b,c,other',
  ])
    expect(() => parseAssets(csv, 'dev')).toThrow()
  const rows = Array.from({ length: 1001 }, (_, i) => id + ',acct' + i)
  expect(parseAssets(rows.slice(0, 1000).join('\n'), 'dev')).toHaveLength(1000)
  expect(() => parseAssets(rows.join('\n'), 'dev')).toThrow('Line 1001')
})
