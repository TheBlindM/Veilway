import type { ApplicationDetail, CredentialSummary } from './api'
import { parseConnectionRoute } from './application-route'

export function truncateApplicationName(value: string, limit = 80): string {
  const encoder = new TextEncoder()
  let size = 0
  let result = ''
  for (const character of value) {
    size += encoder.encode(character).length
    if (size > limit) break
    result += character
  }
  return result.trim()
}

export type ApplicationTemplate = Pick<
  ApplicationDetail,
  'type_id' | 'name' | 'config' | 'credential_bindings' | 'policy'
>

export function copyApplicationTemplate(
  source: ApplicationDetail,
  enabledCredentials: CredentialSummary[],
  name: string,
): ApplicationTemplate {
  const config = JSON.parse(JSON.stringify(source.config)) as ApplicationDetail['config']
  const owned = new Set(
    enabledCredentials.filter((credential) => credential.enabled).map(({ id }) => id),
  )
  const credential_bindings = Object.fromEntries(
    Object.entries(source.credential_bindings)
      .filter(
        ([, binding]) => !binding.inline && owned.has(binding.credential_ref.replace(/^cred_/, '')),
      )
      .map(([role, binding]) => [role, { ...binding }]),
  )
  if (source.type_id === 'ssh-tunnel') delete config.host_key_sha256
  if (config.route) {
    const route = parseConnectionRoute(config.route)
    if (!route) throw new Error('Could not copy the application connection settings.')
    for (const [index, hop] of route.jump_hosts.entries())
      hop.credential_ref = credential_bindings[`route_jump_${index}`]?.credential_ref ?? ''
    if (route.proxy) {
      route.proxy.credential_ref = credential_bindings.route_proxy?.credential_ref ?? null
      route.proxy.tls_ca_ref = credential_bindings.route_proxy_ca?.credential_ref ?? null
    }
    config.route = JSON.stringify(route)
  }
  return {
    type_id: source.type_id,
    name,
    config,
    credential_bindings,
    policy: { ...source.policy },
  }
}
