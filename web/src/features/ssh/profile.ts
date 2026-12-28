import { t } from '../../lib/i18n'
import type { TotpMode } from '../../lib/api'

export const sshProfileFields = new Set([
  'profile',
  'interactive_auth',
  'totp_mode',
  'interactive_timeout_seconds',
  'ssh_reuse',
  'jumpserver',
])

export function sshDraft(config: Record<string, unknown> = {}, jumpServer = false) {
  const jump = config.jumpserver as Record<string, string> | undefined
  return {
    policy: String(config.interactive_auth ?? (jumpServer ? 'require_input' : 'off')),
    totpMode: (jumpServer && (config.totp_mode === 'confirm' || config.totp_mode === 'auto')
      ? config.totp_mode
      : 'manual') as TotpMode,
    totpCredentialId: '',
    seconds: String(config.interactive_timeout_seconds ?? 120),
    reuse: config.ssh_reuse === true,
    mode: jump?.mode ?? 'inventory',
    account: jump?.account ?? '',
    assetId: jump?.asset_id ?? '',
  }
}

export type SshDraft = ReturnType<typeof sshDraft>

export function validateAssetLogin(user: string, account: string, assetId: string) {
  if (!account || /[\s#@\p{Cc}]/u.test(account))
    throw new Error(t('Enter JumpServer usernames without spaces, @ or #.'))
  if (!/^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i.test(assetId) || !/[a-f1-9]/i.test(assetId))
    throw new Error(t('Enter the asset UUID from JumpServer.'))
  if (new TextEncoder().encode([user, account, assetId].join('#')).length > 64)
    throw new Error(t('The combined JumpServer login exceeds 64 bytes. Use shorter account names.'))
}

export function sshConfig(draft: SshDraft, jumpServer: boolean, user: string) {
  const seconds = Number(draft.seconds)
  const policy = draft.policy
  if (policy !== 'off' && (!Number.isInteger(seconds) || seconds < 15 || seconds > 300))
    throw new Error(t('Set an SSH verification timeout between 15 and 300 seconds.'))
  const fields = {
    interactive_auth: policy,
    ...(policy === 'off' ? {} : { interactive_timeout_seconds: seconds }),
    ssh_reuse: draft.reuse,
  }
  if (!jumpServer) return { profile: 'standard', ...fields }
  if (draft.totpMode !== 'manual' && !draft.totpCredentialId)
    throw new Error(t('Choose a TOTP credential.'))
  if (draft.totpMode === 'auto' && policy !== 'if_requested')
    throw new Error(t('To allow automatic submission, set SSH verification to When requested.'))
  const direct = draft.mode === 'direct'
  if (!user || /[\s#@\p{Cc}]/u.test(user))
    throw new Error(t('Enter JumpServer usernames without spaces, @ or #.'))
  if (direct) validateAssetLogin(user, draft.account, draft.assetId)
  else if (draft.mode !== 'menu' && draft.mode !== 'inventory')
    throw new Error(t('Invalid configuration.'))
  return {
    ...fields,
    profile: 'jumpserver',
    ...(draft.totpMode === 'manual' ? {} : { totp_mode: draft.totpMode }),
    ssh_reuse: draft.mode !== 'menu' && draft.reuse,
    jumpserver: direct
      ? { mode: 'direct', account: draft.account, asset_id: draft.assetId.toLowerCase() }
      : { mode: draft.mode },
  }
}
