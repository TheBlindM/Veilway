import { afterEach, expect, it, vi } from 'vitest'

const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 })
afterEach(() => {
  vi.unstubAllGlobals()
  sessionStorage.clear()
  vi.resetModules()
})

it('discovers and restores an OIDC identity before sending a cookie-authenticated mutation', async () => {
  const session = await import('../../src/lib/auth-session')
  const { api } = await import('../../src/lib/api')
  sessionStorage.setItem('veilway.admin_token', 'legacy-bootstrap-token')
  const fetch = vi.fn(async (path: string) => {
    if (path.endsWith('/config')) return json({ mode: 'oidc', login_url: '/api/v1/auth/login' })
    if (path.endsWith('/session'))
      return json({
        mode: 'oidc',
        authenticated: true,
        user: {
          issuer: 'https://identity.example',
          subject: 'admin-123',
          display_name: 'Ada Admin',
          role: 'platform_admin',
        },
        csrf_token: 'session-csrf-value',
        expires_at: '2099-01-01T00:00:00Z',
      })
    return json({ id: 'workspace', slug: 'team', display_name: 'Team' })
  })
  vi.stubGlobal('fetch', fetch)
  await session.discoverAuthentication()
  expect(session.authState.authenticated).toBe(true)
  expect(session.authState.user?.display_name).toBe('Ada Admin')
  await api.createWorkspace('team', 'Team')
  expect(fetch).toHaveBeenLastCalledWith(
    '/api/v1/workspaces',
    expect.objectContaining({
      credentials: 'same-origin',
      headers: expect.objectContaining({ 'X-CSRF-Token': 'session-csrf-value' }),
    }),
  )
  for (const [, init] of fetch.mock.calls as unknown as [string, RequestInit][])
    expect(new Headers(init.headers).has('authorization')).toBe(false)
  expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toMatch(
    /session-csrf-value|legacy-bootstrap-token/,
  )
})

const oidcSession = (csrf = 'csrf-current') => ({
  mode: 'oidc',
  authenticated: true,
  user: {
    issuer: 'https://identity.example',
    subject: 'admin',
    display_name: null,
    role: 'platform_admin',
  },
  csrf_token: csrf,
  expires_at: '2099-01-01T00:00:00Z',
})

it('retains OIDC login on 403 and invalidates it only once for concurrent 401 responses', async () => {
  const session = await import('../../src/lib/auth-session')
  const { api } = await import('../../src/lib/api')
  let status = 403
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/config')) return json({ mode: 'oidc', login_url: '/api/v1/auth/login' })
      if (path.endsWith('/session')) return json(oidcSession())
      return new Response('{}', { status })
    }),
  )
  await session.discoverAuthentication()
  const expired = vi.fn()
  session.setAuthExpiredHandler(expired)
  await expect(api.listWorkspaces()).rejects.toMatchObject({ status: 403 })
  expect(session.authState.authenticated).toBe(true)
  expect(expired).not.toHaveBeenCalled()
  status = 401
  await Promise.allSettled([api.listWorkspaces(), api.listWorkspaces()])
  expect(session.authState.authenticated).toBe(false)
  expect(expired).toHaveBeenCalledTimes(1)
})

it('a delayed 401 cannot expire a restored OIDC session even with the same identity', async () => {
  const session = await import('../../src/lib/auth-session')
  const { api } = await import('../../src/lib/api')
  let resolve!: (value: Response) => void
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string) => {
      if (path.endsWith('/config'))
        return Promise.resolve(json({ mode: 'oidc', login_url: '/api/v1/auth/login' }))
      if (path.endsWith('/session')) return Promise.resolve(json(oidcSession()))
      return new Promise<Response>((done) => {
        resolve = done
      })
    }),
  )
  await session.discoverAuthentication()
  const expired = vi.fn()
  session.setAuthExpiredHandler(expired)
  const oldRequest = api.listWorkspaces()
  await session.discoverAuthentication(true)
  resolve(new Response('{}', { status: 401 }))
  await expect(oldRequest).rejects.toMatchObject({ status: 401 })
  expect(session.authState.authenticated).toBe(true)
  expect(expired).not.toHaveBeenCalled()
})

it.each([
  { config: [], session: oidcSession() },
  { config: { mode: 'oidc', login_url: 'https://other.example/login' }, session: oidcSession() },
  {
    config: { mode: 'oidc', login_url: '/api/v1/auth/login' },
    session: { authenticated: true, mode: 'bootstrap' },
  },
  {
    config: { mode: 'oidc', login_url: '/api/v1/auth/login' },
    session: { ...oidcSession(), csrf_token: null },
  },
  {
    config: { mode: 'oidc', login_url: '/api/v1/auth/login' },
    session: { ...oidcSession(), expires_at: '2000-01-01T00:00:00Z' },
  },
])(
  'rejects an invalid configuration or session instead of assuming bootstrap access: %#',
  async (fixture) => {
    const session = await import('../../src/lib/auth-session')
    vi.stubGlobal(
      'fetch',
      vi.fn(async (path: string) =>
        json(path.endsWith('/config') ? fixture.config : fixture.session),
      ),
    )
    await session.discoverAuthentication()
    expect(session.authState.status).toBe('error')
    expect(session.authState.authenticated).toBe(false)
    expect(session.authState.mode).toBeNull()
  },
)

it('retains the session after failed logout, then clears it after a successful server revocation', async () => {
  const session = await import('../../src/lib/auth-session')
  let status = 403
  const fetch = vi.fn(async (path: string) => {
    if (path.endsWith('/config')) return json({ mode: 'oidc', login_url: '/api/v1/auth/login' })
    if (path.endsWith('/session')) return json(oidcSession())
    return new Response(null, { status })
  })
  vi.stubGlobal('fetch', fetch)
  await session.discoverAuthentication()
  await expect(session.signOut()).rejects.toThrow('Sign-out failed')
  expect(session.authState.authenticated).toBe(true)
  status = 204
  await session.signOut()
  expect(fetch).toHaveBeenLastCalledWith(
    '/api/v1/auth/logout',
    expect.objectContaining({
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'X-CSRF-Token': 'csrf-current' },
    }),
  )
  expect(session.authState.authenticated).toBe(false)
  expect(session.authState.user).toBeNull()
  expect(JSON.stringify(session.captureAuthentication('POST').headers)).not.toContain(
    'csrf-current',
  )
})

it.each([null, 'old-stored-token'])(
  'uses the new bootstrap token when storage writes fail (previous: %s)',
  async (oldToken) => {
    const session = await import('../../src/lib/auth-session')
    const failedWrite = vi.fn(() => {
      throw new DOMException('Full', 'QuotaExceededError')
    })
    vi.stubGlobal('sessionStorage', {
      getItem: () => oldToken,
      setItem: failedWrite,
      removeItem: () => {},
    })
    session.setToken('new-memory-token')
    expect(failedWrite).toHaveBeenCalled()
    expect(session.getToken()).toBe('new-memory-token')
    expect(session.captureAuthentication('GET').headers.authorization).toBe(
      'Bearer new-memory-token',
    )
  },
)

it('keeps logout effective even when storage cannot remove the previous bootstrap token', async () => {
  const session = await import('../../src/lib/auth-session')
  const failedRemoval = vi.fn(() => {
    throw new DOMException('Blocked', 'SecurityError')
  })
  vi.stubGlobal('sessionStorage', {
    getItem: () => 'old-stored-token',
    setItem: () => {},
    removeItem: failedRemoval,
  })
  session.setToken('old-stored-token')
  session.clearToken()
  expect(failedRemoval).toHaveBeenCalled()
  expect(session.getToken()).toBeNull()
  expect(session.captureAuthentication('GET').headers.authorization).toBeUndefined()
})
