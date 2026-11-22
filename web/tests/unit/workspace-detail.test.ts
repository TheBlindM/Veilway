import { afterEach, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import WorkspaceDetailPage from '../../src/features/workspaces/WorkspaceDetailPage.vue'
import {
  clearWorkspaces,
  refreshWorkspaces,
  selectWorkspace,
  workspaceState,
} from '../../src/app/workspace'

afterEach(() => {
  clearWorkspaces()
  vi.unstubAllGlobals()
})

it('loads applications for the space in the URL regardless of the previous selection', async () => {
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn() })
  const spaces = [
    { id: 'a', slug: 'alpha', display_name: 'Alpha', role: 'owner' },
    { id: 'b', slug: 'beta', display_name: 'Beta', role: 'editor' },
  ]
  const requestedScopes: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path === '/api/v1/workspaces') return Response.json(spaces)
      const slug = path.match(/^\/api\/v1\/workspaces\/([^/]+)\/applications$/)?.[1]
      if (slug) {
        requestedScopes.push(slug)
        return Response.json([
          {
            id: slug,
            name: `${slug} service`,
            type_id: 'http-tunnel',
            operations: [],
            policy: { enabled: true, max_duration_seconds: 30 },
            connection_state: 'connected',
            shared: true,
          },
        ])
      }
      if (path.includes('/applications/'))
        return Response.json({ config: {}, connection_state: { state: 'connected' } })
      return Response.json([])
    }),
  )
  await refreshWorkspaces()
  selectWorkspace('alpha')
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/workspaces', component: { template: '<div />' } },
      { path: '/workspaces/:slug', component: WorkspaceDetailPage, props: true },
      { path: '/workspaces/:slug/usage', component: { template: '<div />' } },
    ],
  })
  await router.push('/workspaces/beta')
  const wrapper = mount(
    { template: '<RouterView />' },
    {
      global: {
        plugins: [router],
        stubs: { WorkspaceSettingsModal: true, BaseModal: true },
      },
    },
  )
  try {
    await flushPromises()
    expect(requestedScopes).toEqual(['beta'])
    expect(wrapper.get('h1').text()).toBe('Beta')
    expect(wrapper.text()).toContain('beta service')
    expect(wrapper.text()).not.toContain('alpha service')
    expect(workspaceState.slug).toBe('alpha')
    await router.push('/workspaces/alpha')
    await flushPromises()
    expect(requestedScopes).toEqual(['beta', 'alpha'])
    expect(wrapper.get('h1').text()).toBe('Alpha')
    expect(wrapper.text()).toContain('alpha service')
    expect(wrapper.text()).not.toContain('beta service')
  } finally {
    wrapper.unmount()
  }
})
