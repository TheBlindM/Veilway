import { applicationEndpoint, parseConnectionRoute } from './application-route'
import type { ApplicationDetail, ConnectionRoute, NetworkEndpoint } from './api'

export const isOpenSshFingerprint = (value: unknown): value is string =>
  typeof value === 'string' && /^SHA256:[A-Za-z0-9+/]{43}$/.test(value)

export interface HostKeyReview {
  application: ApplicationDetail
  endpoint: NetworkEndpoint
  savedFingerprint: string
  jump?: number
  prefix: ConnectionRoute
  bindings: Record<string, string>
}

export function planHostKeyReview(
  application: ApplicationDetail,
  jump?: number,
): HostKeyReview | null {
  const route = parseConnectionRoute(application.config.route)
  if (!route || (jump === undefined && application.type_id !== 'ssh-tunnel')) return null
  if (jump !== undefined && typeof application.config.route !== 'string') return null
  const hop = jump === undefined ? undefined : route.jump_hosts[jump - 1]
  if (jump !== undefined && !hop) return null
  const endpoint = hop?.endpoint ?? applicationEndpoint(application.config)
  const savedFingerprint = hop?.host_key_sha256 ?? application.config.host_key_sha256
  if (!endpoint || !isOpenSshFingerprint(savedFingerprint)) return null
  const prefix = {
    proxy: route.proxy,
    jump_hosts: jump === undefined ? route.jump_hosts : route.jump_hosts.slice(0, jump - 1),
  }
  // Earlier hops must keep their existing pins during an explicit key review.
  if (prefix.jump_hosts.some((hop) => !isOpenSshFingerprint(hop.host_key_sha256))) return null

  const aliases = [
    ...(prefix.proxy ? ['route_proxy', 'route_proxy_ca'] : []),
    ...prefix.jump_hosts.map((_, index) => `route_jump_${index}`),
  ]
  const bindings: Record<string, string> = {}
  for (const alias of aliases) {
    const reference = application.credential_bindings[alias]?.credential_ref
    if (reference) bindings[alias] = reference
  }
  return { application, endpoint, savedFingerprint, jump, prefix, bindings }
}

export function rotatedHostKeyConfig(
  review: HostKeyReview,
  fingerprint: string,
): Record<string, unknown> {
  const config = { ...review.application.config }
  if (review.jump === undefined) {
    config.host_key_sha256 = fingerprint
  } else {
    // Patch the original route shape so defaults, credentials and other pins
    // survive unchanged.
    const route = JSON.parse(String(config.route))
    route.jump_hosts[review.jump - 1].host_key_sha256 = fingerprint
    config.route = JSON.stringify(route)
  }
  return config
}
