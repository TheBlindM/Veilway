import { afterEach, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'

afterEach(() => {
  vi.unstubAllGlobals()
  vi.resetModules()
  sessionStorage.clear()
})

it('first-account setup only asks for account details without migration controls', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(
      async (path: string) =>
        new Response(
          JSON.stringify(
            path.endsWith('/config')
              ? { mode: 'local', login_url: null, needs_setup: true }
              : { mode: 'local', authenticated: false },
          ),
          { status: 200 },
        ),
    ),
  )
  const auth = await import('../../src/lib/auth-session')
  await auth.discoverAuthentication()
  const Page = (await import('../../src/features/login/LoginPage.vue')).default
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/login', name: 'login', component: Page }],
  })
  await router.push('/login')
  const wrapper = mount(Page, { global: { plugins: [router] } })
  await flushPromises()
  expect(wrapper.findAll('input')).toHaveLength(3)
  expect(wrapper.find('input[type="email"]').exists()).toBe(true)
  expect(wrapper.findAll('input[type="password"]')).toHaveLength(1)
  expect(wrapper.findAll('input[type="checkbox"]')).toHaveLength(0)
  wrapper.unmount()
})
