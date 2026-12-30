import { readonly, shallowReactive } from 'vue'
import { getPasskey, type RequestOptions } from './webauthn'

export type AuthMode = 'oidc' | 'local'
export interface AdminIdentity {
  issuer: string
  subject: string
  id?: string
  display_name: string | null
  username?: string | null
  role: 'platform_admin' | 'user'
}
interface Session {
  authenticated: boolean
  mode: AuthMode
  experimental_approval_enabled?: boolean
  user?: AdminIdentity
  expires_at?: string
  csrf_token?: string
}
const state = shallowReactive({
  status: 'idle' as 'idle' | 'loading' | 'ready' | 'error',
  mode: null as AuthMode | null,
  needsSetup: false,
  allowRegistration: false,
  passkeyAvailable: false,
  experimentalApprovalEnabled: false,
  authenticated: false,
  user: null as AdminIdentity | null,
  expiresAt: null as string | null,
  error: '',
  expired: false,
})
export const authState = readonly(state)
let csrfToken: string | null = null
let generation = 0
let pending: Promise<void> | null = null
let authExpiredHandler: (() => void) | undefined

export function setAuthExpiredHandler(handler: (() => void) | undefined) {
  authExpiredHandler = handler
}

export function setExperimentalApprovalEnabled(enabled: boolean) {
  state.experimentalApprovalEnabled = enabled
}

export function establishLocalSession(
  csrf = 'test-csrf',
  overrides: Partial<AdminIdentity> & { experimentalApprovalEnabled?: boolean } = {},
) {
  generation += 1
  csrfToken = csrf
  const subject = overrides.subject ?? overrides.id ?? 'user-1'
  Object.assign(state, {
    mode: 'local' as const,
    needsSetup: false,
    experimentalApprovalEnabled: overrides.experimentalApprovalEnabled ?? false,
    authenticated: true,
    user: {
      issuer: 'veilway:local',
      subject,
      id: overrides.id ?? subject,
      username: overrides.username ?? 'admin',
      display_name: overrides.display_name ?? 'Administrator',
      role: overrides.role ?? 'platform_admin',
    },
    expiresAt: '2099-01-01T00:00:00Z',
    expired: false,
    status: 'ready' as const,
    error: '',
  })
}

export function establishOidcSession(
  csrf = 'test-csrf',
  overrides: Partial<AdminIdentity> & { experimentalApprovalEnabled?: boolean } = {},
) {
  generation += 1
  csrfToken = csrf
  const subject = overrides.subject ?? overrides.id ?? 'user-1'
  Object.assign(state, {
    mode: 'oidc' as const,
    needsSetup: false,
    experimentalApprovalEnabled: overrides.experimentalApprovalEnabled ?? false,
    authenticated: true,
    user: {
      issuer: overrides.issuer ?? 'https://identity.example',
      subject,
      ...(overrides.id !== undefined ? { id: overrides.id } : {}),
      display_name: overrides.display_name ?? 'Administrator',
      role: overrides.role ?? 'platform_admin',
    },
    expiresAt: '2099-01-01T00:00:00Z',
    expired: false,
    status: 'ready' as const,
    error: '',
  })
}

export function clearSession() {
  generation += 1
  csrfToken = null
  Object.assign(state, {
    authenticated: false,
    user: null,
    expiresAt: null,
    experimentalApprovalEnabled: false,
  })
}

export function captureAuthentication(method: string) {
  const headers: Record<string, string> = {}
  if (
    (state.mode === 'oidc' || state.mode === 'local') &&
    csrfToken &&
    !['GET', 'HEAD', 'OPTIONS'].includes(method)
  )
    headers['X-CSRF-Token'] = csrfToken
  return { generation, authenticated: state.authenticated, headers }
}
export function expireAuthentication(snapshot: ReturnType<typeof captureAuthentication>) {
  if (snapshot.authenticated && snapshot.generation === generation) {
    clearSession()
    state.expired = true
    authExpiredHandler?.()
  }
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}
function parseSession(value: unknown, mode: AuthMode): Session {
  if (!record(value) || value.mode !== mode || typeof value.authenticated !== 'boolean')
    throw new Error('Invalid authentication response')
  if (value.authenticated) {
    const user = value.user
    if (
      !record(user) ||
      typeof user.issuer !== 'string' ||
      !user.issuer ||
      typeof user.subject !== 'string' ||
      !user.subject ||
      (user.display_name !== null && typeof user.display_name !== 'string') ||
      (user.role !== 'platform_admin' && user.role !== 'user') ||
      typeof value.csrf_token !== 'string' ||
      !/^[\x21-\x7e]{1,4096}$/.test(value.csrf_token) ||
      typeof value.expires_at !== 'string' ||
      !/^\d{4}-\d{2}-\d{2}T/.test(value.expires_at) ||
      !Number.isFinite(Date.parse(value.expires_at)) ||
      Date.parse(value.expires_at) <= Date.now()
    )
      throw new Error('Invalid authentication response')
  }
  return value as unknown as Session
}
function applySession(session: Session) {
  generation += 1
  csrfToken = session.authenticated ? session.csrf_token! : null
  if (typeof session.experimental_approval_enabled === 'boolean') {
    state.experimentalApprovalEnabled = session.experimental_approval_enabled
  }
  Object.assign(state, {
    status: 'ready',
    mode: session.mode,
    authenticated: session.authenticated,
    user: session.authenticated ? session.user! : null,
    expiresAt: session.authenticated ? (session.expires_at ?? null) : null,
    error: '',
  })
}
async function authFetch(path: string, init: RequestInit = {}) {
  const response = await fetch(path, {
    ...init,
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    signal: AbortSignal.timeout(15_000),
  })
  if (!response.ok) throw new Error('Authentication service unavailable')
  return response
}

export function discoverAuthentication(force = false): Promise<void> {
  if (pending) return pending
  if (!force && (state.status === 'ready' || state.status === 'error')) return Promise.resolve()
  const started = ++generation
  state.status = 'loading'
  state.error = ''
  pending = (async () => {
    try {
      const config: unknown = await (await authFetch('/api/v1/auth/config')).json()
      if (
        !record(config) ||
        (config.mode !== 'oidc' && config.mode !== 'local') ||
        config.login_url !== (config.mode === 'oidc' ? '/api/v1/auth/login' : null) ||
        (config.mode === 'local' && typeof config.needs_setup !== 'boolean')
      )
        throw new Error('Invalid authentication configuration')
      if (started !== generation) return
      const mode = config.mode
      state.needsSetup = mode === 'local' ? (config.needs_setup as boolean) : false
      state.allowRegistration =
        typeof config.allow_registration === 'boolean' ? config.allow_registration : false
      state.passkeyAvailable = mode === 'local' && config.passkey_available === true
      const session = parseSession(await (await authFetch('/api/v1/auth/session')).json(), mode)
      if (started !== generation) return
      state.expired = false
      applySession(session)
    } catch {
      if (started !== generation) return
      csrfToken = null
      Object.assign(state, {
        status: 'error',
        mode: null,
        passkeyAvailable: false,
        authenticated: false,
        user: null,
        expiresAt: null,
        error: 'Cannot verify sign-in with the gateway. Try again.',
      })
    } finally {
      pending = null
    }
  })()
  return pending
}

async function refreshLocalSession(): Promise<boolean> {
  const started = generation
  const res = await fetch('/api/v1/auth/session', {
    credentials: 'same-origin',
    cache: 'no-store',
    signal: AbortSignal.timeout(15_000),
  })
  if (!res.ok) return false
  const session = parseSession(await res.json(), 'local')
  if (started !== generation || !session.authenticated) return false
  applySession(session)
  return true
}

export async function setupFirstAdmin(payload: {
  username: string
  display_name: string
  password: string
}): Promise<void> {
  if (state.status !== 'ready' || state.mode !== 'local')
    throw new Error('Local account setup unavailable')
  const res = await fetch('/api/v1/auth/setup', {
    method: 'POST',
    credentials: 'same-origin',
    cache: 'no-store',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(15_000),
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err?.error?.message || 'Failed to setup administrator')
  }
  state.needsSetup = false
  await refreshLocalSession()
}

export type LocalSignInResult = 'ok' | 'two_factor_required'

export async function signInWithPassword(
  username: string,
  password: string,
  totpCode?: string,
): Promise<LocalSignInResult> {
  if (state.status !== 'ready' || state.mode !== 'local')
    throw new Error('Local sign-in unavailable')
  const res = await fetch('/api/v1/auth/sign-in', {
    method: 'POST',
    credentials: 'same-origin',
    cache: 'no-store',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      username,
      password,
      ...(totpCode ? { totp_code: totpCode } : {}),
    }),
    signal: AbortSignal.timeout(15_000),
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    if (res.status === 401 && err?.error?.code === 'TWO_FACTOR_REQUIRED' && !totpCode)
      return 'two_factor_required'
    throw new Error(err?.error?.message || 'Invalid username or password')
  }
  await refreshLocalSession()
  return 'ok'
}

/** Passwordless sign-in with a discoverable passkey. */
export async function signInWithPasskey(): Promise<void> {
  if (state.status !== 'ready' || state.mode !== 'local')
    throw new Error('Local sign-in unavailable')
  const optionsRes = await fetch('/api/v1/auth/passkey/options', {
    method: 'POST',
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    headers: { 'content-type': 'application/json' },
    body: '{}',
    signal: AbortSignal.timeout(15_000),
  })
  if (!optionsRes.ok) {
    const err = await optionsRes.json().catch(() => ({}))
    throw new Error(err?.error?.message || 'Passkey sign-in is unavailable')
  }
  const options: unknown = await optionsRes.json()
  if (
    !record(options) ||
    typeof options.ceremony_id !== 'string' ||
    !record(options.publicKey) ||
    typeof options.publicKey.challenge !== 'string'
  )
    throw new Error('The gateway returned invalid passkey options')
  const credential = await getPasskey(options.publicKey as unknown as RequestOptions)
  const verifyRes = await fetch('/api/v1/auth/passkey/verify', {
    method: 'POST',
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ceremony_id: options.ceremony_id, response: credential }),
    signal: AbortSignal.timeout(15_000),
  })
  if (!verifyRes.ok) {
    const err = await verifyRes.json().catch(() => ({}))
    throw new Error(err?.error?.message || 'Passkey sign-in failed')
  }
  await refreshLocalSession()
}

export interface JoinResult {
  status: 'member' | 'pending'
  workspace_slug: string
  role: string
}

/** Register through an invite link: the account and the join happen together. */
export async function registerWithJoinCode(payload: {
  join_code: string
  username: string
  display_name: string
  password: string
}): Promise<JoinResult | undefined> {
  if (state.status !== 'ready' || state.mode !== 'local')
    throw new Error('Registration unavailable')
  const res = await fetch('/api/v1/auth/register', {
    method: 'POST',
    credentials: 'same-origin',
    cache: 'no-store',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(15_000),
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err?.error?.message || 'Failed to register invited account')
  }
  const body: { join?: JoinResult } = await res.json().catch(() => ({}))
  await refreshLocalSession()
  return body.join
}

export async function registerDirect(payload: {
  username: string
  display_name: string
  password: string
}): Promise<void> {
  if (state.status !== 'ready' || state.mode !== 'local')
    throw new Error('Registration unavailable')
  const res = await fetch('/api/v1/auth/register', {
    method: 'POST',
    credentials: 'same-origin',
    cache: 'no-store',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(15_000),
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err?.error?.message || 'Failed to register account')
  }
  await refreshLocalSession()
}

export async function signOut(): Promise<void> {
  const snapshot = captureAuthentication('POST')
  if (state.mode === 'oidc' || state.mode === 'local') {
    const response = await fetch('/api/v1/auth/logout', {
      method: 'POST',
      credentials: 'same-origin',
      headers: snapshot.headers,
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    })
    if (!response.ok && response.status !== 401)
      throw new Error('Sign-out failed. Your session is still active. Try again.')
  }
  if (snapshot.generation === generation) {
    clearSession()
    state.expired = false
  }
}
