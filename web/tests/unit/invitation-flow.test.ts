import { afterEach, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
afterEach(() => {
  vi.unstubAllGlobals()
  vi.resetModules()
  sessionStorage.clear()
})
it('lets an already signed-in account explicitly accept a fragment invitation without sending it in a URL', async () => {
  const auth = await import('../../src/lib/auth-session')
  const { installAuthGuard } = await import('../../src/app/auth')
  const Page = (await import('../../src/features/login/LoginPage.vue')).default
  const token = 'A'.repeat(43)
  const calls: { url: string; body: unknown }[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, body: init?.body })
      const response = (body: unknown) => new Response(JSON.stringify(body), { status: 200 })
      if (url.endsWith('/config'))
        return response({ mode: 'local', login_url: null, needs_setup: false })
      if (url.endsWith('/session'))
        return response({
          mode: 'local',
          authenticated: true,
          user: {
            issuer: 'veilway:local',
            subject: 'reader',
            display_name: 'Reader',
            email: 'reader@example.test',
            role: 'user',
          },
          csrf_token: 'csrf-test',
          expires_at: '2099-01-01T00:00:00Z',
        })
      if (url.endsWith('/auth/invitation'))
        return response({
          workspace_slug: 'alpha',
          email: 'reader@example.test',
          role: 'viewer',
          expires_at: 4070908800,
        })
      if (url.endsWith('/invitations/accept'))
        return response({ workspace_id: 'ws', role: 'viewer' })
      if (url.endsWith('/workspaces'))
        return response([{ id: 'ws', slug: 'alpha', display_name: 'Alpha', role: 'viewer' }])
      throw new Error('Unexpected request')
    }),
  )
  await auth.discoverAuthentication()
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/join', name: 'invitation', component: Page, meta: { public: true } },
      { path: '/workspaces/:slug', component: { template: '<div>Workspace</div>' } },
      { path: '/applications', component: { template: '<div>Applications</div>' } },
    ],
  })
  installAuthGuard(router)
  await router.push(`/join#invite=${token}`)
  const wrapper = mount(Page, { global: { plugins: [router] } })
  await flushPromises()
  expect(wrapper.text()).toContain('Accept invitation')
  expect(calls.some((c) => c.url.endsWith('/invitations/accept'))).toBe(false)
  const button = wrapper.findAll('button').find((b) => b.text() === 'Accept invitation')
  expect(button).toBeDefined()
  await button!.trigger('click')
  await flushPromises()
  expect(calls.find((c) => c.url.endsWith('/invitations/accept'))?.body).toBe(
    JSON.stringify({ invitation_token: token }),
  )
  expect(calls.every((c) => !c.url.includes(token))).toBe(true)
  expect(router.currentRoute.value.path).toBe('/workspaces/alpha')
  wrapper.unmount()
})
