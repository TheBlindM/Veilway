import { describe, expect, it } from 'vitest'
import { parseSshAuthority, parseSshConfigSnippet } from '../../src/lib/ssh-input'

describe('SSH authority', () => {
  it.each([
    ['user@host:2222', { host: 'host', user: 'user', port: 2222 }],
    ['[::1]:2222', { host: '::1', port: 2222 }],
    ['user@[2001:db8::1]:22', { host: '2001:db8::1', user: 'user', port: 22 }],
    ['ssh://user@host:22', { host: 'host', user: 'user', port: 22 }],
  ])('parses %s', (value, expected) => expect(parseSshAuthority(value)).toEqual(expected))

  it.each(['2001:db8::1:22', 'host:0', 'host:65536', 'user@:22', '[abc]:22', 'host:22/path'])(
    'rejects %s',
    (value) => expect(() => parseSshAuthority(value)).toThrow(),
  )
})

describe('pasted SSH config', () => {
  it('expands a literal comma chain in order and lets explicit hop fields override the alias', () => {
    const [target] = parseSshConfigSnippet(`
      Host deploy
        HostName service.internal
        User deploy
        ProxyJump ops@outer:2222,__proto__
      Host outer
        HostName outer.internal
        Port 22
      Host __proto__
        HostName 2001:db8::8
        ProxyJump none
        IdentityFile ~/ignored
    `)
    expect(target).toEqual({
      alias: 'deploy',
      target: { host: 'service.internal', user: 'deploy' },
      jumps: [{ host: 'outer.internal', user: 'ops', port: 2222 }, { host: '2001:db8::8' }],
    })
  })

  it('expands chained aliases from the first hop outward', () => {
    const [entry] = parseSshConfigSnippet(`
      Host target
        ProxyJump second
      Host second
        ProxyJump first
      Host first
        ProxyJump none
    `)
    expect(entry?.jumps).toEqual([{ host: 'first' }, { host: 'second' }])
  })

  it.each([
    'Host example\nInclude ~/.ssh/other',
    'Host example\nProxyCommand ignored',
    'Host *\nUser deploy',
    'Host a\nHostName alice@other.example',
    'Host a\nProxyJump b\nHost b\nProxyJump a',
    'Host a\nProxyJump b,c\nHost c\nProxyJump d',
    'Host a\nProxyJump b,c,d,e,f',
    'Host a\nProxyJump b\nHost b\nProxyJump c,d,e,f',
  ])('rejects an unsupported or ambiguous route', (value) => {
    expect(() => parseSshConfigSnippet(value)).toThrow()
  })
})
