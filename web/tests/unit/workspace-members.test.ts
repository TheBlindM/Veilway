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
    email: 'admin@example.com',
    role,
  },
  csrf_token: csrf,
  expires_at: '2099-01-01T00:00:00Z',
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

it('completes first admin setup and applies session with CSRF token', async () => {
  const session = await import('../../src/lib/auth-session')
  const { api } = await import('../../src/lib/api')

  let initialized = false
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path.endsWith('/config'))
      return json({ mode: 'local', login_url: null, needs_setup: !initialized })
    if (path.endsWith('/setup') && init?.method === 'POST') {
      initialized = true
      return json({ user: { id: 'user-uuid-1' } }, 201)
    }
    if (path.endsWith('/session')) {
      if (initialized) return json(localSession('csrf-after-setup'))
      return json({ mode: 'local', authenticated: false })
    }
    if (path.includes('/members')) return json([])
    return json({})
  })
  vi.stubGlobal('fetch', fetch)

  await session.discoverAuthentication()
  expect(session.authState.needsSetup).toBe(true)

  await session.setupFirstAdmin({
    email: 'admin@example.com',
    display_name: 'Admin',
    password: 'password-123456',
  })

  expect(session.authState.authenticated).toBe(true)
  expect(session.authState.needsSetup).toBe(false)
  expect(session.authState.user?.display_name).toBe('Local Admin')

  // Mutations should now attach X-CSRF-Token
  await api.createWorkspaceInvitation('team', 'colleague@example.com', 'editor')
  expect(fetch).toHaveBeenLastCalledWith(
    '/api/v1/workspaces/team/invitations',
    expect.objectContaining({
      method: 'POST',
      headers: expect.objectContaining({
        'X-CSRF-Token': 'csrf-after-setup',
      }),
    }),
  )
})

it('performs password sign-in and invitation registration', async () => {
  const session = await import('../../src/lib/auth-session')
  let loggedIn = false

  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path.endsWith('/config'))
      return json({ mode: 'local', login_url: null, needs_setup: false })
    if (path.endsWith('/sign-in') && init?.method === 'POST') {
      loggedIn = true
      return json({ user: { id: 'user-1' } })
    }
    if (path.endsWith('/register') && init?.method === 'POST') {
      loggedIn = true
      return json({ user: { id: 'user-2' } }, 201)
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

  await session.signInWithPassword('user@example.com', 'password123456')
  expect(session.authState.authenticated).toBe(true)
  expect(session.authState.user?.role).toBe('user')

  loggedIn = false
  await session.signOut()
  expect(session.authState.authenticated).toBe(false)

  await session.registerWithInvitation({
    invitation_token: 'invite-token-xyz',
    email: 'invited@example.com',
    display_name: 'Invited Member',
    password: 'password123456',
  })
  expect(session.authState.authenticated).toBe(true)
})

it('supports workspace members and invitations API lifecycle', async () => {
  const session = await import('../../src/lib/auth-session')
  const { api } = await import('../../src/lib/api')

  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path.endsWith('/config'))
      return json({ mode: 'local', login_url: null, needs_setup: false })
    if (path.endsWith('/session')) return json(localSession('owner-csrf'))
    if (path === '/api/v1/workspaces/alpha/members' && init?.method === 'GET') {
      return json([
        {
          workspace_id: 'ws-1',
          user: {
            id: 'u-1',
            email: 'owner@example.com',
            display_name: 'Owner',
            active: true,
            platform_admin: true,
            created_at: 1000,
          },
          role: 'owner',
          active: true,
          version: 1,
        },
      ])
    }
    if (path === '/api/v1/workspaces/alpha/members/u-2' && init?.method === 'PUT') {
      return json({
        workspace_id: 'ws-1',
        user: {
          id: 'u-2',
          email: 'v@example.com',
          display_name: 'V',
          active: true,
          platform_admin: false,
          created_at: 1000,
        },
        role: 'editor',
        active: true,
        version: 2,
      })
    }
    if (path === '/api/v1/workspaces/alpha/members/u-2' && init?.method === 'DELETE') {
      return new Response(null, { status: 204 })
    }
    if (path === '/api/v1/workspaces/alpha/invitations' && init?.method === 'GET') {
      return json([])
    }
    if (path === '/api/v1/workspaces/alpha/invitations' && init?.method === 'POST') {
      return json(
        {
          invitation: {
            id: 'inv-1',
            workspace_id: 'ws-1',
            workspace_slug: 'alpha',
            email: 'new@example.com',
            role: 'editor',
            invited_by: 'u-1',
            status: 'pending',
            created_at: 1000,
            expires_at: 7000,
          },
          token: 'raw-token-123',
        },
        201,
      )
    }
    if (path === '/api/v1/workspaces/alpha/invitations/inv-1' && init?.method === 'DELETE') {
      return new Response(null, { status: 204 })
    }
    if (path === '/api/v1/workspaces/invitations/accept' && init?.method === 'POST') {
      return json({
        workspace_id: 'ws-1',
        user: {
          id: 'u-1',
          email: 'owner@example.com',
          display_name: 'Owner',
          active: true,
          platform_admin: false,
          created_at: 1000,
        },
        role: 'editor',
        active: true,
        version: 1,
      })
    }
    return json({})
  })
  vi.stubGlobal('fetch', fetch)

  await session.discoverAuthentication()

  // 1. list members
  const members = await api.listWorkspaceMembers('alpha')
  expect(members).toHaveLength(1)
  expect(members[0].role).toBe('owner')

  // 2. update member role
  const updated = await api.updateWorkspaceMember('alpha', 'u-2', 'editor', 1)
  expect(updated.role).toBe('editor')

  // 3. remove member
  await api.removeWorkspaceMember('alpha', 'u-2', 2)
  expect(fetch).toHaveBeenCalledWith(
    '/api/v1/workspaces/alpha/members/u-2',
    expect.objectContaining({ method: 'DELETE', body: JSON.stringify({ version: 2 }) }),
  )

  // 4. list and create invitation
  const invitations = await api.listWorkspaceInvitations('alpha')
  expect(invitations).toHaveLength(0)

  const created = await api.createWorkspaceInvitation('alpha', 'new@example.com', 'editor')
  expect(created.token).toBe('raw-token-123')
  expect(created.invitation.id).toBe('inv-1')

  // 5. cancel invitation
  await api.cancelWorkspaceInvitation('alpha', 'inv-1')
  expect(fetch).toHaveBeenCalledWith(
    '/api/v1/workspaces/alpha/invitations/inv-1',
    expect.objectContaining({ method: 'DELETE' }),
  )

  // 6. accept invitation with logged in user
  const accepted = await api.acceptWorkspaceInvitation('raw-token-123')
  expect(accepted.workspace_id).toBe('ws-1')
})
