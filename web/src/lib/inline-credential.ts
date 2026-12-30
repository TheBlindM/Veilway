import type { ApplicationCredentialSlot, CredentialKind, InlineCredentialData } from './api'
import { truncateApplicationName } from './application-copy'
import { parseTotpMaterial, type TotpAlgorithm, type TotpDigits } from './credential-totp'

export type InlineCapableKind = 'password' | 'keypair' | 'token' | 'totp' | 'access_key'
export type InlineUsernameMode = 'external' | 'required' | 'optional'

export interface AccessKeyFieldLabels {
  idLabel?: string
  idPlaceholder?: string
  secretLabel?: string
  showSessionToken?: boolean
}

export interface InlineSlotContext {
  typeId: string
  httpAuthentication?: string
  httpRequiredKind?: 'password' | 'token' | 'access_key'
  accessKeyLabels?: AccessKeyFieldLabels
  externalUsername?: string
}

export interface InlineSlotState {
  mode: 'inline' | 'reusable'
  inlineKind: InlineCapableKind
  username: string
  password: string
  privateKey: string
  passphrase: string
  token: string
  accessKeyId: string
  secretAccessKey: string
  sessionToken: string
  totpSecret: string
  totpAlgorithm: TotpAlgorithm
  totpDigits: TotpDigits
  totpPeriod: number
  savedInlineRef: string
  savedInlineKind: string
  replacing: boolean
}

const INLINE_KINDS: readonly InlineCapableKind[] = [
  'password',
  'keypair',
  'token',
  'totp',
  'access_key',
]
const PUBLIC_KEY_PREFIX = /^(?:ssh-(?:ed25519|rsa)\s|ecdsa-sha2-|sk-ssh-|sk-ecdsa-)/

export function inlineKindsForSlot(
  slot: Pick<ApplicationCredentialSlot, 'alias' | 'accepted_kinds'>,
  context: InlineSlotContext,
): InlineCapableKind[] {
  const supported = INLINE_KINDS.filter((kind) =>
    slot.accepted_kinds.includes(kind as CredentialKind),
  )
  if (context.typeId === 'http-tunnel' && slot.alias === 'primary') {
    if (context.httpRequiredKind && supported.includes(context.httpRequiredKind)) {
      return [context.httpRequiredKind]
    }
    if (context.httpAuthentication === 'basic' && supported.includes('password')) {
      return ['password']
    }
    if (context.httpAuthentication === 'token_exchange' && supported.includes('access_key')) {
      return ['access_key']
    }
    if (
      context.httpAuthentication &&
      context.httpAuthentication !== 'none' &&
      context.httpAuthentication !== 'basic' &&
      supported.includes('token')
    ) {
      return ['token']
    }
  }
  return supported
}

export function supportsInlineSlot(
  slot: Pick<ApplicationCredentialSlot, 'alias' | 'accepted_kinds'>,
  context: InlineSlotContext,
): boolean {
  return inlineKindsForSlot(slot, context).length > 0
}

export function usernameModeForSlot(
  slot: Pick<ApplicationCredentialSlot, 'alias' | 'required'>,
  context: InlineSlotContext,
): InlineUsernameMode {
  if (slot.alias.startsWith('route_jump_')) return 'external'
  if (slot.alias === 'route_proxy') return 'required'
  if (context.typeId === 'ssh-tunnel' && slot.alias === 'primary') return 'external'
  if (context.typeId === 'redis-tunnel' && slot.alias === 'primary') return 'optional'
  if (!slot.required && context.typeId !== 'http-tunnel') return 'optional'
  return 'required'
}

function safeDecodeUriComponent(raw: string): string {
  try {
    return decodeURIComponent(raw)
  } catch {
    return raw
  }
}

export function extractProxyUrlCredentials(
  rawUrl: string,
): { url: string; username: string; password: string } | null {
  const trimmed = rawUrl.trim()
  const match = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/@?#\s]+)@([^/?#\s]+)\/?$/)
  if (!match) return null
  const [, prefix, userinfo, hostPort] = match
  if (!prefix || !userinfo || !hostPort) return null
  const colon = userinfo.indexOf(':')
  const username = safeDecodeUriComponent(colon >= 0 ? userinfo.slice(0, colon) : userinfo)
  const password = colon >= 0 ? safeDecodeUriComponent(userinfo.slice(colon + 1)) : ''
  return {
    url: `${prefix}${hostPort}`,
    username,
    password,
  }
}

export function isTlsProxyUrl(rawUrl: string | undefined | null): boolean {
  if (!rawUrl) return false
  return /^(?:https|socks5s|socks5\+tls):\/\//i.test(rawUrl.trim())
}

export function createInlineSlotState(
  slot: Pick<ApplicationCredentialSlot, 'alias' | 'accepted_kinds'>,
  context: InlineSlotContext,
  existingBinding?: { credential_ref: string; kind?: string | null; inline?: boolean } | null,
  preferredKind?: InlineCapableKind,
): InlineSlotState {
  const kinds = inlineKindsForSlot(slot, context)
  const canInline = kinds.length > 0
  const boundKind = existingBinding?.kind
  const initialKind: InlineCapableKind =
    (boundKind && kinds.includes(boundKind as InlineCapableKind)
      ? (boundKind as InlineCapableKind)
      : preferredKind && kinds.includes(preferredKind)
        ? preferredKind
        : kinds[0]) ?? 'password'

  const hasSavedInline = Boolean(existingBinding?.credential_ref && existingBinding?.inline)
  const hasSavedReusable = Boolean(existingBinding?.credential_ref && !existingBinding?.inline)

  return {
    mode: !canInline || hasSavedReusable ? 'reusable' : 'inline',
    inlineKind: initialKind,
    username: '',
    password: '',
    privateKey: '',
    passphrase: '',
    token: '',
    accessKeyId: '',
    secretAccessKey: '',
    sessionToken: '',
    totpSecret: '',
    totpAlgorithm: 'SHA1',
    totpDigits: 6,
    totpPeriod: 30,
    savedInlineRef: hasSavedInline ? existingBinding!.credential_ref : '',
    savedInlineKind: hasSavedInline ? String(existingBinding?.kind || initialKind) : '',
    replacing: false,
  }
}

export function sshAuthForCredentialKind(kind: string): 'password' | 'private_key' | 'certificate' {
  if (kind === 'keypair') return 'private_key'
  if (kind === 'certificate' || kind === 'ssh_ca') return 'certificate'
  return 'password'
}

export function isSavedInlineCompatible(
  state: Pick<InlineSlotState, 'savedInlineRef' | 'savedInlineKind'>,
  slot: Pick<ApplicationCredentialSlot, 'alias' | 'accepted_kinds'>,
  context: InlineSlotContext,
): boolean {
  if (!state.savedInlineRef) return false
  if (!state.savedInlineKind) return true
  return inlineKindsForSlot(slot, context).includes(state.savedInlineKind as InlineCapableKind)
}

export type ResolvedInlineSubmission =
  | { kind: 'reusable' }
  | { kind: 'empty' }
  | { kind: 'keep-saved'; credentialRef: string; savedKind: string }
  | { kind: 'inline'; data: InlineCredentialData; credentialKind: InlineCapableKind }
  | { kind: 'error'; message: string }

export function resolveInlineSlotSubmission(
  state: InlineSlotState,
  slot: Pick<ApplicationCredentialSlot, 'alias' | 'required' | 'accepted_kinds'>,
  context: InlineSlotContext,
  options: { allowEmpty?: boolean; requireMaterial?: boolean } = {},
): ResolvedInlineSubmission {
  if (state.mode === 'reusable') return { kind: 'reusable' }
  const activeKinds = inlineKindsForSlot(slot, context)
  if (
    isSavedInlineCompatible(state, slot, context) &&
    !state.replacing &&
    !options.requireMaterial
  ) {
    return {
      kind: 'keep-saved',
      credentialRef: state.savedInlineRef,
      savedKind: state.savedInlineKind,
    }
  }
  const activeKind = activeKinds.includes(state.inlineKind)
    ? state.inlineKind
    : (activeKinds[0] ?? state.inlineKind)
  const userMode = usernameModeForSlot(slot, context)
  const allowEmpty = Boolean(options.allowEmpty) && !options.requireMaterial

  if (activeKind === 'password') {
    const typedUser = state.username.trim()
    const hasAnyInput = state.password.length > 0 || (userMode !== 'external' && typedUser !== '')
    if (!hasAnyInput && (allowEmpty || !slot.required)) {
      return { kind: 'empty' }
    }
    if (userMode === 'required' && !typedUser) {
      return { kind: 'error', message: 'Username is required.' }
    }
    if (!state.password) {
      return { kind: 'error', message: 'Password is required.' }
    }
    const username =
      userMode === 'external'
        ? context.externalUsername?.trim() || undefined
        : typedUser || undefined
    return {
      kind: 'inline',
      credentialKind: 'password',
      data: {
        type: 'password',
        ...(username ? { username } : {}),
        password: state.password,
      },
    }
  }

  if (activeKind === 'keypair') {
    const key = state.privateKey.trim()
    if (!key && (allowEmpty || !slot.required)) {
      return { kind: 'empty' }
    }
    if (!key) {
      return { kind: 'error', message: 'Private key is required.' }
    }
    if (PUBLIC_KEY_PREFIX.test(key)) {
      return { kind: 'error', message: 'SSH public key was provided instead of a private key' }
    }
    return {
      kind: 'inline',
      credentialKind: 'keypair',
      data: {
        type: 'keypair',
        private_key: key,
        ...(state.passphrase ? { passphrase: state.passphrase } : {}),
      },
    }
  }

  if (activeKind === 'totp') {
    const raw = state.totpSecret.trim()
    if (!raw && (allowEmpty || !slot.required)) {
      return { kind: 'empty' }
    }
    try {
      const parsed = parseTotpMaterial({
        raw,
        algorithm: state.totpAlgorithm,
        digits: state.totpDigits,
        period: state.totpPeriod,
      })
      return {
        kind: 'inline',
        credentialKind: 'totp',
        data: {
          type: 'totp',
          secret: parsed.secret,
          algorithm: parsed.algorithm,
          digits: parsed.digits,
          period: parsed.period,
        },
      }
    } catch (cause) {
      return {
        kind: 'error',
        message: cause instanceof Error ? cause.message : 'TOTP secret must be valid Base32.',
      }
    }
  }

  if (activeKind === 'access_key') {
    const id = state.accessKeyId.trim()
    const secret = state.secretAccessKey.trim()
    const sessionToken = state.sessionToken.trim()
    if (!id && !secret && !sessionToken && (allowEmpty || !slot.required)) {
      return { kind: 'empty' }
    }
    if (!id || !secret) {
      return {
        kind: 'error',
        message: 'Access key ID and secret access key are required.',
      }
    }
    return {
      kind: 'inline',
      credentialKind: 'access_key',
      data: {
        type: 'access_key',
        access_key_id: id,
        secret_access_key: secret,
        ...(sessionToken && context.accessKeyLabels?.showSessionToken !== false
          ? { session_token: sessionToken }
          : {}),
      },
    }
  }

  const secret = state.token
  if (!secret.trim() && (allowEmpty || !slot.required)) {
    return { kind: 'empty' }
  }
  if (!secret.trim()) {
    return {
      kind: 'error',
      message:
        slot.alias === 'route_proxy_ca'
          ? 'CA certificate is required.'
          : 'Token secret is required.',
    }
  }
  return {
    kind: 'inline',
    credentialKind: 'token',
    data: { type: 'token', secret: slot.alias === 'route_proxy_ca' ? secret.trim() : secret },
  }
}

export function suggestPromotedCredentialName(options: {
  applicationName?: string
  host?: string
  username?: string
  jumpIndex?: number
  role?: 'proxy' | 'proxy_ca' | 'totp'
}): string {
  const base = options.applicationName?.trim()
  const userHost = [options.username?.trim(), options.host?.trim()].filter(Boolean).join('@')
  if (options.role === 'totp') {
    if (base) return truncateApplicationName(`${base} TOTP`, 80)
    if (userHost) return truncateApplicationName(`${userHost} TOTP`, 80)
    return 'SSH TOTP'
  }
  if (options.role === 'proxy') {
    if (userHost) return truncateApplicationName(`${userHost} (proxy)`, 80)
    if (base) return truncateApplicationName(`${base} proxy`, 80)
    return 'Proxy login'
  }
  if (options.role === 'proxy_ca') {
    if (options.host?.trim()) return truncateApplicationName(`${options.host.trim()} proxy CA`, 80)
    if (base) return truncateApplicationName(`${base} proxy CA`, 80)
    return 'Proxy CA'
  }
  if (options.jumpIndex !== undefined) {
    if (userHost) return truncateApplicationName(`${userHost} (jump ${options.jumpIndex + 1})`, 80)
    if (base) return truncateApplicationName(`${base} jump ${options.jumpIndex + 1}`, 80)
    return `SSH jump ${options.jumpIndex + 1}`
  }
  if (base) return truncateApplicationName(base, 80)
  if (userHost) return truncateApplicationName(userHost, 80)
  return 'Application login'
}
