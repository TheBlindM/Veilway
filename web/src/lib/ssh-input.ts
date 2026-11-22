export interface SshAuthority {
  host: string
  user?: string
  port?: number
}

export function parseSshAuthority(raw: string): SshAuthority {
  return parseAuthority(raw)
}

function parseAuthority(raw: string, isAlias?: (value: string) => boolean): SshAuthority {
  const value = raw.trim().replace(/^ssh:\/\//i, '')
  const match = /^(?:([^@:/?#%\\\s]+)@)?(\[[^\]]+\]|[^:[\]@/?#%\\\s]+)(?::([0-9]+))?$/.exec(value)
  const invalid = () => new Error('Enter a valid SSH address. Use brackets around IPv6 addresses.')
  if (!match) throw invalid()
  const [, user, authority, rawPort] = match
  let host = authority!
  if (host.startsWith('[')) {
    if (!/^\[[0-9a-f:.]+\]$/i.test(host)) throw invalid()
    try {
      host = new URL(`http://${host}`).hostname.slice(1, -1)
    } catch {
      throw invalid()
    }
  } else if (!/^[a-z0-9][a-z0-9.-]{0,252}$/i.test(host) && !isAlias?.(host)) {
    throw invalid()
  }
  const port = rawPort === undefined ? undefined : Number(rawPort)
  if (
    (port !== undefined && (port < 1 || port > 65535)) ||
    (user && (/\p{Cc}/u.test(user) || new TextEncoder().encode(user).length > 64))
  )
    throw invalid()
  return { host, ...(user && { user }), ...(port !== undefined && { port }) }
}

interface HostBlock {
  HostName?: string
  User?: string
  Port?: string
  ProxyJump?: string
}

export interface SshConfigEntry {
  alias: string
  target: SshAuthority
  jumps: SshAuthority[]
}

/** Read only literal, explicitly pasted Host blocks used to prefill the form. */
export function parseSshConfigSnippet(text: string): SshConfigEntry[] {
  const unsupported = () =>
    new Error('Only literal SSH Host blocks and simple ProxyJump routes are supported.')
  if (text.length > 64 * 1024) throw unsupported()
  const blocks = new Map<string, HostBlock>()
  let block: HostBlock | undefined
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.split('#', 1)[0]!.trim()
    if (!line) continue
    const match = /^([a-z]+)(?:\s*=\s*|\s+)(.+)$/i.exec(line)
    if (!match) throw unsupported()
    const key = match[1]!.toLowerCase()
    const value = match[2]!.trim()
    if (key === 'host') {
      block = {}
      for (const alias of value.split(/\s+/)) {
        if (!/^[a-z0-9_.-]+$/i.test(alias) || blocks.has(alias)) throw unsupported()
        blocks.set(alias, block)
      }
      continue
    }
    if (!block) throw unsupported()
    if (key === 'identityfile') continue
    const field = {
      hostname: 'HostName',
      user: 'User',
      port: 'Port',
      proxyjump: 'ProxyJump',
    } as const
    if (!Object.hasOwn(field, key)) throw unsupported()
    const property = field[key as keyof typeof field]
    if (block[property] !== undefined || /['"%]/.test(value)) throw unsupported()
    block[property] = value
  }
  if (!blocks.size) throw new Error('Paste at least one SSH Host block.')

  function resolve(configured: SshAuthority): SshAuthority {
    const config = blocks.get(configured.host)
    const host = config?.HostName ?? configured.host
    const user = configured.user ?? config?.User
    const port = configured.port ?? config?.Port
    const authority = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host
    const address = parseSshAuthority(authority)
    if (address.user !== undefined || address.port !== undefined) throw unsupported()
    return parseSshAuthority(
      `${user ? `${user}@` : ''}${authority}${port !== undefined ? `:${port}` : ''}`,
    )
  }
  function route(alias: string, seen: Set<string>): SshAuthority[] {
    const value = blocks.get(alias)?.ProxyJump
    if (!value || value.toLowerCase() === 'none') return []
    if (seen.has(alias)) throw new Error('The SSH configuration repeats a jump host.')
    if (seen.size === 4) throw new Error('This route would exceed the limit of 4 SSH jumps.')
    const chain = value.split(',').map((entry) => parseAuthority(entry, (host) => blocks.has(host)))
    if (chain.length > 4) throw new Error('This route would exceed the limit of 4 SSH jumps.')
    if (chain.length > 1) {
      if (
        chain.some((hop) => {
          const nested = blocks.get(hop.host)?.ProxyJump
          return nested && nested.toLowerCase() !== 'none'
        })
      )
        throw unsupported()
      return chain.map(resolve)
    }
    const first = chain[0]!
    return [...route(first.host, new Set([...seen, alias])), resolve(first)]
  }
  return [...blocks.keys()].map((alias) => {
    const target = resolve({ host: alias })
    const jumps = route(alias, new Set())
    if (jumps.length > 4) throw new Error('This route would exceed the limit of 4 SSH jumps.')
    const endpoints = [...jumps, target].map(
      ({ host, port }) => `${host.toLowerCase().replace(/\.$/, '')}:${port ?? 22}`,
    )
    if (new Set(endpoints).size !== endpoints.length)
      throw new Error('The SSH configuration repeats a jump host.')
    return { alias, target, jumps }
  })
}
