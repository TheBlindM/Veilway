import type {
  ApplicationDetail,
  ApplicationSummary,
  ConnectionRoute,
  CredentialSummary,
} from './api'

type Endpoint = ConnectionRoute['jump_hosts'][number]['endpoint']
const fingerprint = /^SHA256:[A-Za-z0-9+/]{43}=?$/
const authenticationKinds: Record<
  'password' | 'private_key' | 'certificate',
  CredentialSummary['kind'][]
> = {
  password: ['password'],
  private_key: ['keypair'],
  certificate: ['certificate', 'ssh_ca'],
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export function applicationEndpoint(config: Record<string, unknown>): Endpoint | null {
  return typeof config.host === 'string' &&
    config.host.trim() &&
    typeof config.port === 'number' &&
    Number.isInteger(config.port) &&
    config.port > 0 &&
    config.port <= 65535
    ? { host: config.host.trim(), port: config.port }
    : null
}

export function endpointAddress(endpoint: Endpoint): string {
  const host =
    endpoint.host.includes(':') && !endpoint.host.startsWith('[')
      ? `[${endpoint.host}]`
      : endpoint.host
  return `${host}:${endpoint.port}`
}

export function safeProxyAddress(value: string): string | null {
  try {
    const url = new URL(value)
    return ['http:', 'https:', 'socks:', 'socks5:', 'socks5h:', 'socks5s:', 'socks5+tls:'].includes(
      url.protocol,
    ) && url.host
      ? `${url.protocol}//${url.host}`
      : null
  } catch {
    return null
  }
}

/** Read route structure without interpreting missing/redacted application details as direct. */
export function parseConnectionRoute(value: unknown): ConnectionRoute | null {
  if (value === undefined || value === null || value === '') return { proxy: null, jump_hosts: [] }
  try {
    const route: unknown = typeof value === 'string' ? JSON.parse(value) : value
    if (!record(route)) return null
    const hops = route.jump_hosts === undefined ? [] : route.jump_hosts
    if (!Array.isArray(hops)) return null
    if (
      route.proxy !== null &&
      route.proxy !== undefined &&
      (!record(route.proxy) ||
        typeof route.proxy.url !== 'string' ||
        !safeProxyAddress(route.proxy.url))
    )
      return null
    const jumpHosts: ConnectionRoute['jump_hosts'] = []
    for (const hop of hops) {
      const endpoint =
        record(hop) && record(hop.endpoint) ? applicationEndpoint(hop.endpoint) : null
      const authentication = record(hop) ? (hop.authentication ?? 'password') : null
      if (
        !record(hop) ||
        !endpoint ||
        typeof hop.user !== 'string' ||
        !hop.user.trim() ||
        typeof hop.credential_ref !== 'string' ||
        typeof hop.host_key_sha256 !== 'string' ||
        typeof authentication !== 'string' ||
        !Object.hasOwn(authenticationKinds, authentication)
      )
        return null
      jumpHosts.push({
        endpoint,
        user: hop.user,
        credential_ref: hop.credential_ref,
        host_key_sha256: hop.host_key_sha256,
        authentication: authentication as keyof typeof authenticationKinds,
      })
    }
    let proxy: ConnectionRoute['proxy'] = null
    if (record(route.proxy)) {
      if (
        [route.proxy.credential_ref, route.proxy.tls_ca_ref].some(
          (ref) => ref !== undefined && ref !== null && typeof ref !== 'string',
        )
      )
        return null
      proxy = {
        url: String(route.proxy.url),
        credential_ref:
          typeof route.proxy.credential_ref === 'string' ? route.proxy.credential_ref : null,
        tls_ca_ref: typeof route.proxy.tls_ca_ref === 'string' ? route.proxy.tls_ca_ref : null,
      }
    }
    return { proxy, jump_hosts: jumpHosts }
  } catch {
    return null
  }
}

export function isReusableSshApplication(app: ApplicationSummary): boolean {
  return (
    app.type_id === 'ssh-tunnel' &&
    !app.interactive_auth &&
    !app.jumpserver_mode &&
    !app.shared &&
    app.policy.enabled &&
    app.connection_state === 'connected'
  )
}

function endpointKey(endpoint: Endpoint): string {
  return `${endpoint.host
    .trim()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '')
    .toLowerCase()}:${endpoint.port}`
}

export interface InlineRouteBinding {
  alias: string
  credentialId: string
  suggestedName: string
}

export function findInlineRouteBindings(app: ApplicationDetail): InlineRouteBinding[] {
  const route = parseConnectionRoute(app.config.route)
  if (!route) return []
  const neededAliases = [
    ...(route.proxy?.credential_ref ? ['route_proxy'] : []),
    ...(route.proxy?.tls_ca_ref ? ['route_proxy_ca'] : []),
    ...route.jump_hosts.map((_, index) => `route_jump_${index}`),
    'primary',
  ]
  const results: InlineRouteBinding[] = []
  const seen = new Set<string>()
  for (const alias of neededAliases) {
    const binding = app.credential_bindings[alias]
    if (!binding?.inline || !binding.credential_ref) continue
    const credentialId = binding.credential_ref.replace(/^cred_/, '')
    if (!credentialId || seen.has(credentialId)) continue
    seen.add(credentialId)
    const jumpMatch = alias.match(/^route_jump_(\d+)$/)
    const suggestedName = jumpMatch
      ? `${app.name} jump ${Number(jumpMatch[1]) + 1}`
      : alias === 'route_proxy'
        ? `${app.name} proxy`
        : alias === 'route_proxy_ca'
          ? `${app.name} proxy CA`
          : app.name
    results.push({ alias, credentialId, suggestedName })
  }
  return results
}

/** Build an independent snapshot. Only credential bindings accepted by the source are copied. */
export function copySshApplicationRoute(
  app: ApplicationDetail,
  credentials: CredentialSummary[],
  target: Endpoint | null,
): ConnectionRoute {
  if (
    app.type_id !== 'ssh-tunnel' ||
    (app.config.interactive_auth ?? 'off') !== 'off' ||
    (app.config.profile ?? 'standard') !== 'standard' ||
    !app.policy.enabled ||
    app.connection_state.state !== 'connected' ||
    app.connection_state.checked_config_version !== app.config_version
  ) {
    throw new Error('Choose an enabled SSH application with a current successful connection check.')
  }
  const route = parseConnectionRoute(app.config.route)
  const endpoint = applicationEndpoint(app.config)
  const user = typeof app.config.user === 'string' ? app.config.user.trim() : ''
  const authentication = app.config.authentication ?? 'password'
  if (
    !route ||
    !endpoint ||
    !user ||
    typeof authentication !== 'string' ||
    !Object.hasOwn(authenticationKinds, authentication) ||
    typeof app.config.host_key_sha256 !== 'string' ||
    !fingerprint.test(app.config.host_key_sha256.trim())
  ) {
    throw new Error('This SSH configuration is incomplete. Check the source application first.')
  }
  if (route.jump_hosts.length >= 4)
    throw new Error('This route would exceed the limit of 4 SSH jumps.')
  function binding(alias: string, kinds?: string[]): string {
    const reference = app.credential_bindings[alias]?.credential_ref
    if (
      !reference ||
      !credentials.some(
        (credential) =>
          `cred_${credential.id}` === reference &&
          credential.enabled &&
          (!kinds || kinds.includes(credential.kind)),
      )
    ) {
      throw new Error(
        'A credential in this route is unavailable. Enable or replace it in the source application first.',
      )
    }
    return reference
  }
  for (const [index, hop] of route.jump_hosts.entries()) {
    if (
      hop.credential_ref !==
        binding(`route_jump_${index}`, authenticationKinds[hop.authentication]) ||
      !fingerprint.test(hop.host_key_sha256.trim())
    ) {
      throw new Error('This SSH configuration is incomplete. Check the source application first.')
    }
  }
  if (route.proxy) {
    for (const [field, alias] of [
      ['credential_ref', 'route_proxy'],
      ['tls_ca_ref', 'route_proxy_ca'],
    ] as const) {
      const reference = app.credential_bindings[alias]?.credential_ref
      if (route.proxy[field] && route.proxy[field] !== reference) {
        throw new Error('This SSH configuration is incomplete. Check the source application first.')
      }
      route.proxy[field] = reference
        ? binding(alias, field === 'credential_ref' ? ['password'] : ['certificate', 'token'])
        : null
    }
  }
  route.jump_hosts.push({
    endpoint,
    user,
    authentication: authentication as keyof typeof authenticationKinds,
    host_key_sha256: app.config.host_key_sha256.trim(),
    credential_ref: binding(
      'primary',
      authenticationKinds[authentication as keyof typeof authenticationKinds],
    ),
  })
  const endpoints = route.jump_hosts.map((hop) => endpointKey(hop.endpoint))
  if (
    new Set(endpoints).size !== endpoints.length ||
    (target && endpoints.includes(endpointKey(target)))
  ) {
    throw new Error(
      'This route repeats a host or includes the current target. Choose another SSH application.',
    )
  }
  return route
}
