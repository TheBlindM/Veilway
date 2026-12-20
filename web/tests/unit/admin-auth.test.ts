import { afterEach, expect, it, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'

const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 })
afterEach(() => {
  vi.unstubAllGlobals()
  sessionStorage.clear()
  vi.resetModules()
})

it('discovers and restores an OIDC identity before sending a cookie-authenticated mutation', async () => {
  const session = await import('../../src/lib/auth-session')
  const { api } = await import('../../src/lib/api')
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
  await api.createWorkspace('Team')
  expect(fetch).toHaveBeenLastCalledWith(
    '/api/v1/workspaces',
    expect.objectContaining({
      credentials: 'same-origin',
      headers: expect.objectContaining({ 'X-CSRF-Token': 'session-csrf-value' }),
    }),
  )
  for (const [, init] of fetch.mock.calls as unknown as [string, RequestInit][])
    expect(new Headers(init.headers).has('authorization')).toBe(false)
  expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toMatch(/session-csrf-value/)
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
  {
    config: { mode: 'bootstrap', login_url: null },
    session: { authenticated: false, mode: 'bootstrap' },
  },
  { config: { mode: 'oidc', login_url: 'https://other.example/login' }, session: oidcSession() },
  {
    config: { mode: 'oidc', login_url: '/api/v1/auth/login' },
    session: { authenticated: true, mode: 'local' },
  },
  {
    config: { mode: 'oidc', login_url: '/api/v1/auth/login' },
    session: { ...oidcSession(), csrf_token: null },
  },
  {
    config: { mode: 'oidc', login_url: '/api/v1/auth/login' },
    session: { ...oidcSession(), expires_at: '2000-01-01T00:00:00Z' },
  },
])('rejects invalid or retired authentication configurations and sessions: %#', async (fixture) => {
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
})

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

it('does not expose static token sign-in helpers or render admin-token inputs on LoginPage', async () => {
  const session = await import('../../src/lib/auth-session')
  expect('signInWithToken' in session).toBe(false)
  expect('setToken' in session).toBe(false)
  expect('getToken' in session).toBe(false)

  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/config'))
        return json({
          mode: 'local',
          login_url: null,
          needs_setup: false,
          allow_registration: false,
        })
      return json({ mode: 'local', authenticated: false })
    }),
  )
  await session.discoverAuthentication()
  const LoginPage = (await import('../../src/features/login/LoginPage.vue')).default
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/login', name: 'login', component: LoginPage },
      { path: '/join', name: 'join', component: LoginPage },
    ],
  })
  await router.push('/login')
  const wrapper = mount(LoginPage, { global: { plugins: [router] } })
  expect(wrapper.html()).not.toContain('VEILWAY_ADMIN_TOKEN')
  expect(wrapper.text()).not.toContain('Admin token')
  expect(wrapper.text()).toContain('Username')
  expect(wrapper.text()).toContain('Password')
  wrapper.unmount()
})
