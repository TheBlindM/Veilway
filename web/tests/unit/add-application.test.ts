import { afterEach, expect, it, vi } from 'vitest'
import { DOMWrapper, enableAutoUnmount, mount, flushPromises } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import ApplicationsPage from '../../src/features/applications/ApplicationsPage.vue'
import { clearWorkspaces, refreshWorkspaces } from '../../src/app/workspace'
import { clearSession, establishLocalSession } from '../../src/lib/api'

enableAutoUnmount(afterEach)

afterEach(() => {
  clearWorkspaces()
  clearSession()
  vi.unstubAllGlobals()
})
it('adds multiple personal applications to the selected space from the same dialog', async () => {
  clearWorkspaces()
  establishLocalSession('fixture')
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: () => {}, removeItem: () => {} })
  const team = { id: 'team', slug: 'team', display_name: 'Team', role: 'editor' as const }
  const writes: Array<{ path: string; body: unknown }> = []
  const personalApplications = [
    { id: 'my-api', name: 'My API' },
    { id: 'my-other-api', name: 'My other API' },
  ].map((app) => ({
    ...app,
    type_id: 'http-tunnel',
    operations: ['http.request'],
    policy: { enabled: true, max_duration_seconds: 30 },
  }))
  const sharedApplications = new Set<string>()
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/api/v1/workspaces')
        return new Response(
          JSON.stringify([
            { id: 'personal', slug: 'ws-personal', display_name: 'Personal', role: 'owner' },
            team,
          ]),
        )
      if (path.endsWith('/shares')) {
        writes.push({ path, body: JSON.parse(String(init?.body)) })
        sharedApplications.add(path.split('/').slice(-2)[0])
        return new Response('{}')
      }
      if (path === '/api/v1/workspaces/ws-personal/applications')
        return new Response(JSON.stringify(personalApplications))
      if (path === '/api/v1/workspaces/team/applications')
        return new Response(
          JSON.stringify(
            personalApplications
              .filter((app) => sharedApplications.has(app.id))
              .map((app) => ({ ...app, shared: true })),
          ),
        )
      if (path.endsWith('/application-groups')) return new Response('[]')
      throw new Error('Unexpected API ' + path)
    }),
  )
  await refreshWorkspaces()
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:pathMatch(.*)*', component: ApplicationsPage }],
  })
  await router.push('/workspaces/team')
  const wrapper = mount(ApplicationsPage, {
    props: { embedded: true, workspace: team },
    global: { plugins: [router] },
  })
  await flushPromises()
  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'Add application')!
    .trigger('click')
  await flushPromises()

  const body = new DOMWrapper(document.body)
  const dialog = body.get('dialog[open]')
  for (const { name } of personalApplications) {
    const row = dialog.findAll('li').find((item) => item.text().includes(name))!
    await row.get('button').trigger('click')
    await flushPromises()
    expect(dialog.attributes('open')).toBeDefined()
    expect(dialog.text()).not.toContain(name)
  }
  expect(dialog.text()).toContain('No applications to add')
  await dialog.get('button[aria-label="Close Add application"]').trigger('click')
  await flushPromises()
  expect(body.find('dialog[open]').exists()).toBe(false)
  expect(wrapper.text()).toContain('My API')
  expect(wrapper.text()).toContain('My other API')
  expect(writes).toEqual([
    { path: '/api/v1/workspaces/team/applications/my-api/shares', body: {} },
    { path: '/api/v1/workspaces/team/applications/my-other-api/shares', body: {} },
  ])
})
