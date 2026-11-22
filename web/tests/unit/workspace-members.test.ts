import { afterEach, expect, it, vi } from 'vitest'

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })

afterEach(() => {
  vi.unstubAllGlobals()
  sessionStorage.clear()
  vi.resetModules()
})

const localSession = (
  csrf = 'local-csrf-token',
  role: 'platform_admin' | 'user' = 'platform_admin',
) => ({
  mode: 'local',
  authenticated: true,
  user: {
    issuer: 'veilway:local',
    subject: 'user-uuid-1',
    id: 'user-uuid-1',
    display_name: 'Local Admin',
    username: 'admin',
    role,
  },
  csrf_token: csrf,
  expires_at: '2099-01-01T00:00:00Z',
})

const joinSettings = {
  workspace_id: 'ws-1',
  invite_code: '8f58984c7340512e',
  invite_created_at: 1000,
  invite_expires_at: 7000,
  invite_role: 'editor',
  link_ttl_seconds: 604800,
  require_approval: true,
  discoverable: true,
  member_limit: 200,
  member_count: 1,
  version: 3,
}

const member = (id: string, username: string, role: string) => ({
  workspace_id: 'ws-1',
  user: {
    id,
    username,
    display_name: username,
    active: true,
    platform_admin: false,
    created_at: 1000,
  },
  role,
  active: true,
  version: 1,
})

it('discovers local auth mode and detects needs_setup', async () => {
  const session = await import('../../src/lib/auth-session')
  const fetch = vi.fn(async (path: string) => {
    if (path.endsWith('/config'))
      return json({
        mode: 'local',
        login_url: null,
        needs_setup: true,
      })
    if (path.endsWith('/session')) return json({ mode: 'local', authenticated: false })
    return json({})
  })
  vi.stubGlobal('fetch', fetch)

  await session.discoverAuthentication()
  expect(session.authState.mode).toBe('local')
  expect(session.authState.needsSetup).toBe(true)
  expect(session.authState.authenticated).toBe(false)
})

it('completes first admin setup with a username and applies session with CSRF token', async () => {
  const session = await import('../../src/lib/auth-session')
  const { api } = await import('../../src/lib/api')

  let initialized = false
  let setupBody: unknown
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path.endsWith('/config'))
      return json({ mode: 'local', login_url: null, needs_setup: !initialized })
    if (path.endsWith('/setup') && init?.method === 'POST') {
      initialized = true
      setupBody = JSON.parse(String(init.body))
      return json({ user: { id: 'user-uuid-1' } }, 201)
    }
    if (path.endsWith('/session')) {
      if (initialized) return json(localSession('csrf-after-setup'))
      return json({ mode: 'local', authenticated: false })
    }
    if (path.includes('/join-settings')) return json(joinSettings)
    return json({})
  })
  vi.stubGlobal('fetch', fetch)

  await session.discoverAuthentication()
  expect(session.authState.needsSetup).toBe(true)

  await session.setupFirstAdmin({
    username: 'admin',
    display_name: 'Admin',
    password: 'secret-password',
  })
  expect(setupBody).toMatchObject({ username: 'admin' })

  expect(session.authState.authenticated).toBe(true)
  expect(session.authState.needsSetup).toBe(false)
  expect(session.authState.user?.display_name).toBe('Local Admin')

  // Mutations should now attach X-CSRF-Token
  await api.updateJoinSettings('team', {
    require_approval: true,
    discoverable: false,
    member_limit: 0,
    link_ttl_seconds: 604800,
    invite_role: 'member',
    version: 1,
  })
  expect(fetch).toHaveBeenLastCalledWith(
    '/api/v1/workspaces/team/join-settings',
    expect.objectContaining({
      method: 'PUT',
      headers: expect.objectContaining({
        'X-CSRF-Token': 'csrf-after-setup',
      }),
    }),
  )
})

it('performs password sign-in and join-code registration', async () => {
  const session = await import('../../src/lib/auth-session')
  let loggedIn = false
  let signInBody: unknown

  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path.endsWith('/config'))
      return json({ mode: 'local', login_url: null, needs_setup: false })
    if (path.endsWith('/sign-in') && init?.method === 'POST') {
      loggedIn = true
      signInBody = JSON.parse(String(init.body))
      return json({ user: { id: 'user-1' } })
    }
    if (path.endsWith('/register') && init?.method === 'POST') {
      loggedIn = true
      return json(
        {
          user: { id: 'user-2' },
          join: { status: 'pending', workspace_slug: 'alpha', role: 'member' },
        },
        201,
      )
    }
    if (path.endsWith('/session')) {
      if (loggedIn) return json(localSession('user-csrf', 'user'))
      return json({ mode: 'local', authenticated: false })
    }
    return json({})
  })
  vi.stubGlobal('fetch', fetch)

  await session.discoverAuthentication()
  expect(session.authState.authenticated).toBe(false)

  await session.signInWithPassword('reader', 'password123')
  expect(signInBody).toEqual({ username: 'reader', password: 'password123' })
  expect(session.authState.authenticated).toBe(true)
  expect(session.authState.user?.role).toBe('user')

  loggedIn = false
  await session.signOut()
  expect(session.authState.authenticated).toBe(false)

  const joined = await session.registerWithJoinCode({
    join_code: '8f58984c7340512e',
    username: 'invited',
    display_name: 'Invited Member',
    password: 'password123',
  })
  expect(joined).toEqual({ status: 'pending', workspace_slug: 'alpha', role: 'member' })
  expect(session.authState.authenticated).toBe(true)
})

it('drives joining settings, invite rotation, requests and discovery', async () => {
  const session = await import('../../src/lib/auth-session')
  const { api } = await import('../../src/lib/api')

  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path.endsWith('/config'))
      return json({ mode: 'local', login_url: null, needs_setup: false })
    if (path.endsWith('/session')) return json(localSession('owner-csrf'))
    if (path === '/api/v1/workspaces/alpha/members' && init?.method === 'GET') {
      return json([member('u-1', 'owner', 'owner'), member('u-2', 'editor', 'editor')])
    }
    if (path === '/api/v1/workspaces/alpha/join-settings' && init?.method === 'GET') {
      return json(joinSettings)
    }
    if (path === '/api/v1/workspaces/alpha/join-settings' && init?.method === 'PUT') {
      return json({ ...joinSettings, version: 4, require_approval: false })
    }
    if (path === '/api/v1/workspaces/alpha/invite-code' && init?.method === 'POST') {
      return json({ ...joinSettings, invite_code: '0123456789abcdef', version: 5 })
    }
    if (path === '/api/v1/workspaces/alpha/join-requests' && init?.method === 'GET') {
      return json([
        {
          id: 'req-1',
          workspace_id: 'ws-1',
          workspace_slug: 'alpha',
          user: {
            id: 'u-3',
            username: 'newcomer',
            display_name: 'Newcomer',
            active: true,
            platform_admin: false,
            created_at: 1100,
          },
          role: 'member',
          source: 'search',
          status: 'pending',
          created_at: 1200,
        },
      ])
    }
    if (
      path === '/api/v1/workspaces/alpha/join-requests/req-1/approve' &&
      init?.method === 'POST'
    ) {
      return new Response(null, { status: 204 })
    }
    if (path === '/api/v1/workspaces/alpha/join-requests/req-1/reject' && init?.method === 'POST') {
      return new Response(null, { status: 204 })
    }
    if (path === '/api/v1/workspace-discovery?q=alpha' && init?.method === 'GET') {
      return json([
        {
          slug: 'beta',
          display_name: 'Beta',
          member_count: 2,
          member_limit: 0,
          require_approval: true,
          requested: false,
          joined: false,
        },
      ])
    }
    if (path === '/api/v1/workspaces/alpha/join' && init?.method === 'POST') {
      return json({ status: 'member', workspace_slug: 'alpha', role: 'editor' })
    }
    if (path === '/api/v1/auth/join-preview' && init?.method === 'POST') {
      return json({
        workspace_slug: 'alpha',
        display_name: 'Alpha',
        member_count: 1,
        member_limit: 200,
        require_approval: false,
        role: 'member',
        expires_at: 7000,
      })
    }
    return json({})
  })
  vi.stubGlobal('fetch', fetch)

  await session.discoverAuthentication()

  const settings = await api.getJoinSettings('alpha')
  expect(settings.invite_code).toBe('8f58984c7340512e')

  const saved = await api.updateJoinSettings('alpha', {
    require_approval: false,
    discoverable: true,
    member_limit: 200,
    link_ttl_seconds: 604800,
    invite_role: 'editor',
    version: 3,
  })
  expect(saved.require_approval).toBe(false)
  expect(JSON.parse(String(fetch.mock.calls.at(-1)?.[1]?.body))).toMatchObject({
    invite_role: 'editor',
    version: 3,
  })

  const rotated = await api.rotateInviteCode('alpha')
  expect(rotated.invite_code).toBe('0123456789abcdef')
  expect(fetch).toHaveBeenCalledWith(
    '/api/v1/workspaces/alpha/invite-code',
    expect.objectContaining({ method: 'POST' }),
  )

  const requests = await api.listJoinRequests('alpha')
  expect(requests).toHaveLength(1)
  expect(requests[0].user.username).toBe('newcomer')
  await api.approveJoinRequest('alpha', 'req-1')
  await api.rejectJoinRequest('alpha', 'req-1')

  const discoverable = await api.discoverWorkspaces('alpha')
  expect(discoverable[0].slug).toBe('beta')

  const joined = await api.joinWorkspace('alpha')
  expect(joined.status).toBe('member')

  const preview = await api.joinPreview('8f58984c7340512e')
  expect(preview.display_name).toBe('Alpha')
  expect(fetch).toHaveBeenCalledWith(
    '/api/v1/auth/join-preview',
    expect.objectContaining({ body: JSON.stringify({ code: '8f58984c7340512e' }) }),
  )
})
