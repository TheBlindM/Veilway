import { ApiError } from '../../lib/api'

// Never forward arbitrary upstream text or transport diagnostics to the login UI.
const messages = new Set([
  'Invalid JumpServer sync request',
  'Enter the JumpServer HTTPS origin',
  'Enter the JumpServer HTTP or HTTPS origin',
  'Confirm the risk before using HTTP on a trusted network',
  'JumpServer HTTP sync requires a private network address',
  'Check the JumpServer HTTP address, port and network route',
  'JumpServer requires HTTPS for this session',
  'Check the JumpServer address, route and TLS certificate',
  'JumpServer API authentication failed',
  'JumpServer API access denied',
  'JumpServer account does not match the SSH username',
  'No JumpServer workbench organizations available',
  'JumpServer organization is no longer available. Sign in again',
  'JumpServer asset belongs to another organization',
  'JumpServer API returned incomplete or invalid data',
  'JumpServer sync session expired. Sign in again',
  'JumpServer sync is already in progress',
  'JumpServer API rate limit reached',
  'JumpServer MFA verification failed. Sign in again',
  'Unsupported JumpServer sign-in method. Use a personal Bearer token',
  'JumpServer configuration changed, refresh before continuing',
  'JumpServer sync timed out',
  'Enable and verify the JumpServer application first',
  'JumpServer sync credential is unavailable or does not match',
  'Invalid JumpServer access key',
  'JumpServer sync schedule changed, refresh before continuing',
  'Confirm ongoing HTTP sync risk',
  'Invalid JumpServer sync interval',
  'JumpServer access key authentication failed',
  'JumpServer sync configuration changed. Set up automatic sync again',
])

export function syncError(cause: unknown): string {
  return cause instanceof ApiError && messages.has(cause.message)
    ? cause.message
    : 'Could not confirm the sync result. Refresh the asset list before trying again.'
}

export function scheduleError(code: string) {
  switch (code) {
    case 'credential':
      return 'The access key is unavailable. Check it in Credentials, then sync again.'
    case 'configuration':
      return 'JumpServer sync configuration changed. Set up automatic sync again'
    case 'authentication':
      return 'Check the access key ID, Secret, IP allowlist and gateway clock.'
    case 'permission':
      return 'Check the JumpServer username, organization and API permissions.'
    case 'upstream':
      return 'Could not retrieve the full inventory. The gateway will retry at the next sync.'
    default:
      return 'Could not confirm the sync result. Refresh the asset list before trying again.'
  }
}

export function jumpOrigin(value: string) {
  const origin = value.trim()
  // Only a site origin belongs here. Reject URL credentials, path normalization,
  // query strings and fragments before the browser's URL parser can discard them.
  if (origin.length > 2048 || !/^https?:\/\/[^\s/@?#\\%\p{Cc}\p{Cf}]+\/?$/iu.test(origin)) return ''
  try {
    const parsed = new URL(origin)
    return parsed.hostname && parsed.port !== '2222' && parsed.port !== '0' ? parsed.origin : ''
  } catch {
    return ''
  }
}

export function defaultJumpOrigin(host: unknown) {
  if (typeof host !== 'string') return ''
  const name = host.includes(':') && !host.startsWith('[') ? '[' + host + ']' : host
  return jumpOrigin('https://' + name)
}

export const methodLabels = new Map([
  ['otp', 'Authenticator app'],
  ['sms', 'Text message'],
  ['email', 'Email'],
  ['otp_radius', 'RADIUS code'],
  ['mfa_custom', 'Custom verification'],
])
