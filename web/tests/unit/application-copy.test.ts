import { expect, it } from 'vitest'
import { copyApplicationTemplate } from '../../src/lib/application-copy'
import type { ApplicationDetail, CredentialSummary } from '../../src/lib/api'

it('creates an independent SSH draft template without stale identity, trust or disabled references', () => {
  const pin = `SHA256:${'A'.repeat(43)}`
  const source = {
    id: 'source',
    name: 'Original',
    type_id: 'ssh-tunnel',
    config_version: 9,
    group_id: 'group',
    share_id: 'shared',
    connection_state: { state: 'connected' },
    config: {
      host: 'target.example.test',
      host_key_sha256: pin,
      route: JSON.stringify({
        proxy: { url: 'https://proxy.example.test', tls_ca_ref: 'cred_disabled' },
        jump_hosts: [
          {
            endpoint: { host: 'jump.example.test', port: 22 },
            user: 'ops',
            authentication: 'password',
            credential_ref: 'cred_disabled',
            host_key_sha256: pin,
          },
        ],
      }),
    },
    credential_bindings: {
      primary: { credential_ref: 'cred_enabled' },
      route_proxy_ca: { credential_ref: 'cred_disabled' },
      route_jump_0: { credential_ref: 'cred_disabled' },
    },
    policy: { enabled: true, max_duration_seconds: 30 },
  } as unknown as ApplicationDetail
  const credentials = [
    { id: 'enabled', enabled: true },
    { id: 'disabled', enabled: false },
  ] as CredentialSummary[]
  const copy = copyApplicationTemplate(source, credentials, 'Original copy')
  expect(Object.keys(copy).sort()).toEqual([
    'config',
    'credential_bindings',
    'name',
    'policy',
    'type_id',
  ])
  expect(copy.config.host_key_sha256).toBeUndefined()
  const route = JSON.parse(String(copy.config.route))
  expect(route.jump_hosts[0]).toMatchObject({ credential_ref: '', host_key_sha256: pin })
  expect(route.proxy.tls_ca_ref).toBeNull()
  expect(copy.credential_bindings).toEqual({ primary: { credential_ref: 'cred_enabled' } })
  source.config.host = 'changed'
  source.credential_bindings.primary!.credential_ref = 'changed'
  expect(copy.config.host).toBe('target.example.test')
  expect(copy.credential_bindings.primary?.credential_ref).toBe('cred_enabled')
})

it('strips inline one-off secrets when duplicating an application so the copy stays isolated', () => {
  const pin = `SHA256:${'B'.repeat(43)}`
  const source = {
    id: 'source-inline',
    name: 'Server A',
    type_id: 'ssh-tunnel',
    config_version: 2,
    connection_state: { state: 'connected' },
    config: {
      host: '10.0.0.5',
      port: 22,
      user: 'root',
      host_key_sha256: pin,
      route: JSON.stringify({
        proxy: null,
        jump_hosts: [
          {
            endpoint: { host: 'bastion.internal', port: 22 },
            user: 'jump',
            authentication: 'password',
            credential_ref: 'cred_inline_jump',
            host_key_sha256: pin,
          },
        ],
      }),
    },
    credential_bindings: {
      primary: { credential_ref: 'cred_inline_primary', kind: 'password', inline: true },
      route_jump_0: { credential_ref: 'cred_inline_jump', kind: 'password', inline: true },
    },
    policy: { enabled: true, max_duration_seconds: 30 },
  } as unknown as ApplicationDetail

  const copy = copyApplicationTemplate(
    source,
    [{ id: 'inline_primary', enabled: true } as CredentialSummary],
    'Server A copy',
  )
  expect(copy.credential_bindings).toEqual({})
  const route = JSON.parse(String(copy.config.route))
  expect(route.jump_hosts[0].credential_ref).toBe('')
})
