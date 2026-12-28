import { expect, it } from 'vitest'
import {
  copySshApplicationRoute,
  parseConnectionRoute,
  safeProxyAddress,
} from '../../src/lib/application-route'
import type { ApplicationDetail, CredentialSummary } from '../../src/lib/api'

const pin = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
const credentials = [
  { id: 'key', kind: 'keypair', enabled: true },
  { id: 'proxy', kind: 'password', enabled: true },
] as CredentialSummary[]
const source = (): ApplicationDetail => ({
  id: 'bastion',
  name: 'Bastion',
  type_id: 'ssh-tunnel',
  config_schema_version: 1,
  config: {
    host: 'bastion.internal',
    port: 22,
    user: 'deploy',
    authentication: 'private_key',
    host_key_sha256: pin,
  },
  credential_bindings: { primary: { credential_ref: 'cred_key' } },
  network_bindings: {},
  operations: [],
  policy: { enabled: true, max_duration_seconds: 30 },
  config_version: 2,
  connection_state: { state: 'connected', checked_config_version: 2, checked_at: '' },
  created_at: '',
  updated_at: '',
})

it('rejects interactive and JumpServer routes even if the catalog changed during selection', () => {
  for (const config of [{ interactive_auth: 'if_requested' }, { profile: 'jumpserver' }]) {
    const app = source()
    Object.assign(app.config, config)
    expect(() => copySshApplicationRoute(app, credentials, null)).toThrow()
  }
})

it('copies a complete route with bound credentials and appends the source SSH host', () => {
  const app = source()
  app.config.route = JSON.stringify({
    proxy: { url: 'http://proxy.internal:8080', credential_ref: 'cred_proxy' },
    jump_hosts: [
      {
        endpoint: { host: 'outer.internal', port: 22 },
        user: 'jump',
        authentication: 'private_key',
        credential_ref: 'cred_key',
        host_key_sha256: pin,
      },
    ],
  })
  app.credential_bindings.route_proxy = { credential_ref: 'cred_proxy' }
  app.credential_bindings.route_jump_0 = { credential_ref: 'cred_key' }
  const copied = copySshApplicationRoute(app, credentials, { host: 'target.internal', port: 22 })
  expect(copied.jump_hosts.map((hop) => hop.endpoint.host)).toEqual([
    'outer.internal',
    'bastion.internal',
  ])
  expect(copied.proxy?.credential_ref).toBe('cred_proxy')
  copied.jump_hosts[0]!.endpoint.host = 'changed'
  expect(String(app.config.route)).toContain('outer.internal')
})

it.each(['unavailable', 'binding', 'loop', 'limit', 'unchecked', 'malformed'] as const)(
  'rejects %s source routes',
  (reason) => {
    const app = source()
    let available = credentials
    if (reason === 'unavailable') available = []
    if (reason === 'binding')
      app.credential_bindings.primary = { credential_ref: 'external-secret' }
    if (reason === 'unchecked')
      app.connection_state = { state: 'connected', checked_config_version: 1, checked_at: '' }
    if (reason === 'malformed') app.config.route = '{broken'
    if (reason === 'limit') {
      app.config.route = JSON.stringify({
        proxy: null,
        jump_hosts: Array.from({ length: 4 }, (_, i) => ({
          endpoint: { host: `hop-${i}`, port: 22 },
          user: 'jump',
          authentication: 'private_key',
          credential_ref: 'cred_key',
          host_key_sha256: pin,
        })),
      })
      for (let i = 0; i < 4; i++)
        app.credential_bindings[`route_jump_${i}`] = { credential_ref: 'cred_key' }
    }
    expect(() =>
      copySshApplicationRoute(app, available, {
        host: reason === 'loop' ? 'BASTION.internal.' : 'target.internal',
        port: 22,
      }),
    ).toThrow()
  },
)

it('only exposes proxy scheme and address in summaries', () => {
  expect(safeProxyAddress('https://user:secret@proxy.test:8443/private?token=hidden')).toBe(
    'https://proxy.test:8443',
  )
  expect(safeProxyAddress('bad secret')).toBeNull()
})

it.each(['socks', 'socks5h', 'socks5+tls'])(
  'preserves existing %s routes and server route defaults',
  (scheme) => {
    const app = source()
    app.config.route = JSON.stringify({ proxy: { url: `${scheme}://proxy.internal:1080` } })
    expect(safeProxyAddress(`${scheme}://proxy.internal:1080`)).toBe(
      `${scheme}://proxy.internal:1080`,
    )
    expect(copySshApplicationRoute(app, credentials, null).proxy?.url).toBe(
      `${scheme}://proxy.internal:1080`,
    )
    expect(parseConnectionRoute('{}')).toEqual({ proxy: null, jump_hosts: [] })
  },
)

it('uses the server default password authentication for saved jumps and SSH targets', () => {
  const app = source()
  delete app.config.authentication
  app.config.route = JSON.stringify({
    jump_hosts: [
      {
        endpoint: { host: 'outer.test', port: 22 },
        user: 'jump',
        credential_ref: 'cred_proxy',
        host_key_sha256: pin,
      },
    ],
  })
  app.credential_bindings = {
    primary: { credential_ref: 'cred_proxy' },
    route_jump_0: { credential_ref: 'cred_proxy' },
  }
  expect(
    copySshApplicationRoute(app, credentials, null).jump_hosts.map((hop) => hop.authentication),
  ).toEqual(['password', 'password'])
})
