import { ApiError, type ApplicationConnectionState } from './api'
import { localizeDiagnostic, t } from './i18n'

const stages = {
  resolve: [
    'Could not resolve the host address.',
    'Check the host name and the gateway DNS settings.',
  ],
  connect: ['Could not reach the service.', 'Check the host, port and firewall rules.'],
  proxy: [
    'The outbound proxy connection failed.',
    'Check the proxy address, credentials and TLS settings.',
  ],
  host_key: [
    'The SSH host key does not match.',
    'Verify the server identity before explicitly updating the saved fingerprint.',
  ],
  handshake: [
    'The SSH handshake failed.',
    'Check that the selected port serves SSH and the server is reachable.',
  ],
  authentication: [
    'SSH authentication failed.',
    'Check the SSH username, selected credential and private key passphrase.',
  ],
  channel: [
    'The SSH forwarding channel failed.',
    'Check that the jump host allows forwarding to the next host and port.',
  ],
  timeout: [
    'The connection timed out.',
    'Check the network route and service availability, then try again.',
  ],
} as const
type Stage = keyof typeof stages
export interface ConnectionDiagnostic {
  label: string
  advice: string
  technical: string
  requestId?: string
  stage?: Stage
  jump?: number
}

export function connectionDiagnostic(cause: unknown): ConnectionDiagnostic {
  const error = cause instanceof ApiError ? cause : null
  const details = error?.details
  const connection =
    details && typeof details === 'object' && 'connection' in details ? details.connection : null
  const stage =
    connection &&
    typeof connection === 'object' &&
    'stage' in connection &&
    typeof connection.stage === 'string' &&
    Object.hasOwn(stages, connection.stage)
      ? (connection.stage as Stage)
      : undefined
  const jump =
    connection &&
    typeof connection === 'object' &&
    'jump' in connection &&
    typeof connection.jump === 'number' &&
    Number.isInteger(connection.jump) &&
    connection.jump >= 1 &&
    connection.jump <= 4
      ? connection.jump
      : undefined
  const message = error?.message || t('Connection check failed.')
  let label = stage ? t(stages[stage][0]) : localizeDiagnostic(message).label
  if (jump) label = t('SSH jump {number} · {reason}', { number: jump, reason: label })
  return {
    label,
    advice:
      error?.code === 'CREDENTIAL_DISABLED'
        ? t('Enable the credential or select an enabled credential, then try again.')
        : stage
          ? t(stages[stage][1])
          : t('Check the connection settings and try again.'),
    technical: message,
    requestId: error?.requestId,
    stage,
    jump,
  }
}

export function failedCheckDiagnostic(state: ApplicationConnectionState | undefined) {
  return connectionDiagnostic(
    state?.state === 'failed'
      ? new ApiError('UPSTREAM_UNAVAILABLE', state.message, 502, undefined, {
          connection: state.connection,
        })
      : undefined,
  )
}
