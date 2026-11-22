import { afterEach, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'

afterEach(() => {
  vi.unstubAllGlobals()
  vi.resetModules()
  sessionStorage.clear()
})

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })

const signedIn = (username = 'reader') => ({
  mode: 'local',
  authenticated: true,
  user: {
    issuer: 'veilway:local',
    subject: `${username}-id`,
    id: `${username}-id`,
    display_name: username,
    username,
    role: 'user',
  },
  csrf_token: 'csrf-test',
  expires_at: '2099-01-01T00:00:00Z',
})

const preview = (overrides: Record<string, unknown> = {}) => ({
  workspace_slug: 'alpha',
  display_name: 'Alpha',
  member_count: 1,
  member_limit: 200,
  require_approval: false,
  role: 'member',
  expires_at: 4070908800,
  ...overrides,
})

it('lets a signed-in account redeem an invite code without leaking it into logs', async () => {
  const auth = await import('../../src/lib/auth-session')
  const { installAuthGuard } = await import('../../src/app/auth')
  const Page = (await import('../../src/features/login/JoinPage.vue')).default
  const code = '8f58984c7340512e'
  const calls: { url: string; body: unknown }[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, body: init?.body })
      if (url.endsWith('/config'))
        return json({ mode: 'local', login_url: null, needs_setup: false })
      if (url.endsWith('/session')) return json(signedIn())
      if (url.endsWith('/auth/join-preview')) return json(preview())
      if (url.endsWith('/workspaces/alpha/join'))
        return json({ status: 'member', workspace_slug: 'alpha', role: 'member' })
      if (url.endsWith('/workspaces'))
        return json([{ id: 'ws', slug: 'alpha', display_name: 'Alpha', role: 'member' }])
      throw new Error(`Unexpected request ${url}`)
    }),
  )
  await auth.discoverAuthentication()
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/join', name: 'join', component: Page, meta: { public: true } },
      { path: '/workspaces/:slug', component: { template: '<div>Workspace</div>' } },
      { path: '/workspaces', component: { template: '<div>Workspaces</div>' } },
      { path: '/login', name: 'login', component: { template: '<div>Login</div>' } },
    ],
  })
  installAuthGuard(router)
  await router.push(`/join?code=${code}`)
  const wrapper = mount(Page, { global: { plugins: [router] } })
  await flushPromises()

  expect(wrapper.text()).toContain('Alpha')
  const join = wrapper.findAll('button').find((b) => b.text() === 'Join workspace')
  expect(join).toBeDefined()
  await join!.trigger('click')
  await flushPromises()

  expect(calls.find((c) => c.url.endsWith('/workspaces/alpha/join'))?.body).toBe(
    JSON.stringify({ code }),
  )
  expect(router.currentRoute.value.path).toBe('/workspaces/alpha')
  expect(calls.every((c) => !c.url.includes(code))).toBe(true)
  wrapper.unmount()
})

it('registers through the invite link and shows the pending state', async () => {
  const auth = await import('../../src/lib/auth-session')
  const { installAuthGuard } = await import('../../src/app/auth')
  const Page = (await import('../../src/features/login/JoinPage.vue')).default
  const code = '8f58984c7340512e'
  let registered = false
  let registerBody: unknown
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/config'))
        return json({ mode: 'local', login_url: null, needs_setup: false })
      if (url.endsWith('/auth/join-preview'))
        return json(preview({ require_approval: true, role: 'editor' }))
      if (url.endsWith('/register')) {
        registered = true
        registerBody = JSON.parse(String(init?.body))
        return json(
          {
            user: { id: 'new-id' },
            join: { status: 'pending', workspace_slug: 'alpha', role: 'editor' },
          },
          201,
        )
      }
      if (url.endsWith('/session'))
        return json(registered ? signedIn('newcomer') : { mode: 'local', authenticated: false })
      if (url.endsWith('/workspaces')) return json([])
      throw new Error(`Unexpected request ${url}`)
    }),
  )
  await auth.discoverAuthentication()
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/join', name: 'join', component: Page, meta: { public: true } },
      { path: '/workspaces/:slug', component: { template: '<div>Workspace</div>' } },
      { path: '/workspaces', component: { template: '<div>Workspaces</div>' } },
      { path: '/login', name: 'login', component: { template: '<div>Login</div>' } },
    ],
  })
  installAuthGuard(router)
  await router.push(`/join?code=${code}`)
  const wrapper = mount(Page, { global: { plugins: [router] } })
  await flushPromises()

  expect(wrapper.text()).toContain('Alpha')
  const inputs = wrapper.findAll('input')
  await inputs[0].setValue('newcomer')
  await inputs[1].setValue('Newcomer')
  await inputs[2].setValue('secret-password')
  await wrapper.find('form').trigger('submit')
  await flushPromises()

  expect(registerBody).toEqual({
    join_code: code,
    username: 'newcomer',
    display_name: 'Newcomer',
    password: 'secret-password',
  })
  expect(wrapper.text()).toContain('Request sent')
  expect(router.currentRoute.value.path).toBe('/join')
  wrapper.unmount()
})
