import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createMemoryHistory, createRouter, RouterView } from 'vue-router'
import { installAuthGuard } from '../../src/app/auth'
import LoginPage from '../../src/features/login/LoginPage.vue'
import DeviceApprovalPage from '../../src/features/devices/DeviceApprovalPage.vue'
import { setToken, clearToken } from '../../src/lib/api'
import { clearWorkspaces } from '../../src/app/workspace'
const json = (value: unknown) => new Response(JSON.stringify(value), { status: 200 })
beforeEach(() => {
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: () => {}, removeItem: () => {} })
  setToken('test-admin')
  clearWorkspaces()
})
afterEach(() => {
  clearToken()
  clearWorkspaces()
  vi.unstubAllGlobals()
})

it('requires an explicit application selection and approves the workspace bound to the reviewed code', async () => {
  const writes: { path: string; body: Record<string, unknown> }[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path.endsWith('/lookup'))
        return json({
          id: 'pair-1',
          version: 4,
          workspace_slug: 'requested',
          workspace_id: 'ws',
          device_name: 'Computer',
          client_name: 'codex',
          jkt: 'public-key-fingerprint',
          status: 'pending',
          expires_at: 2000000000,
          application_ids: [],
        })
      if (path.endsWith('/applications'))
        return json([
          {
            id: 'app-1',
            name: 'Development SSH',
            type_id: 'ssh',
            operations: ['ssh.exec'],
            policy: { enabled: true, max_duration_seconds: 30 },
          },
        ])
      if (path.endsWith('/ssh-console'))
        return json([{ id: 'app-1', console_state: { phase: 'ready', check_status: 'passed' } }])
      if (path.endsWith('/approve')) {
        writes.push({ path, body: JSON.parse(String(init?.body)) })
        return json({
          id: 'pair-1',
          version: 5,
          status: 'approved',
          workspace_slug: 'requested',
          device_name: 'Computer',
          client_name: 'codex',
          jkt: 'public-key-fingerprint',
          expires_at: 2000000000,
        })
      }
      throw new Error('Unexpected request')
    }),
  )
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/device', component: DeviceApprovalPage }],
  })
  await router.push('/device')
  const wrapper = mount(DeviceApprovalPage, { global: { plugins: [router] } })
  await wrapper.find('input').setValue('ABCD-2345')
  await wrapper.find('form').trigger('submit')
  await flushPromises()
  const approve = () =>
    wrapper.findAll('button').find((button) => button.text() === 'Approve device')!
  expect(approve().attributes('disabled')).toBeDefined()
  expect(writes).toHaveLength(0)
  expect(wrapper.text()).toContain('requested')
  await wrapper.find('input[type="checkbox"]').setValue(true)
  await approve().trigger('click')
  await flushPromises()
  expect(writes).toEqual([
    {
      path: '/api/v1/device-enrollments/pair-1/approve',
      body: { expected_version: 4, application_ids: ['app-1'] },
    },
  ])
  expect(wrapper.text()).toContain('Device approved.')
  wrapper.unmount()
})

it('signs in before reviewing the prefilled pairing code without automatically granting applications', async () => {
  clearToken()
  const lookups: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path.endsWith('/config')) return json({ mode: 'bootstrap' })
      if (path.endsWith('/session'))
        return json({
          mode: 'bootstrap',
          authenticated: new Headers(init?.headers).get('authorization') === 'Bearer dev-test',
        })
      if (path.endsWith('/lookup')) {
        lookups.push(JSON.parse(String(init?.body)).user_code)
        return json({
          id: 'pair-auto',
          version: 1,
          status: 'pending',
          workspace_slug: 'requested',
          device_name: 'My laptop',
          client_name: 'codex',
          jkt: 'fingerprint',
          expires_at: 2000000000,
        })
      }
      if (path.endsWith('/applications') || path.endsWith('/ssh-console')) return json([])
      throw new Error('Unexpected request')
    }),
  )
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/device', name: 'device', component: DeviceApprovalPage },
      { path: '/login', name: 'login', component: LoginPage, meta: { public: true } },
    ],
  })
  installAuthGuard(router)
  await router.push('/device#code=ABCD-1234')
  const wrapper = mount(RouterView, { global: { plugins: [router] } })
  await flushPromises()
  expect(router.currentRoute.value.name).toBe('login')
  expect(lookups).toEqual([])
  await wrapper.find('input').setValue('dev-test')
  await wrapper.find('form').trigger('submit')
  await flushPromises()
  expect(router.currentRoute.value.fullPath).toBe('/device#code=ABCD-1234')
  expect(wrapper.find('input').element.value).toBe('ABCD-1234')
  expect(lookups).toEqual(['ABCD-1234'])
  expect(wrapper.text()).toContain('My laptop')
  expect(
    wrapper
      .findAll('button')
      .find((b) => b.text() === 'Approve device')
      ?.attributes('disabled'),
  ).toBeDefined()
  wrapper.unmount()
})
