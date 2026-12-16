import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import WorkspaceListPage from '../../src/features/workspaces/WorkspaceListPage.vue'
import { clearWorkspaces } from '../../src/app/workspace'

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function showModal(this: HTMLDialogElement) {
    this.open = true
  }
  HTMLDialogElement.prototype.close = function close(this: HTMLDialogElement) {
    this.open = false
  }
})

afterEach(() => {
  clearWorkspaces()
  vi.unstubAllGlobals()
})

it('creates a shared space from display name alone without exposing slug or custom URL fields', async () => {
  const bodies: unknown[] = []
  const createdId = '019b2f4a-8c31-7e20-9a1b-4d5e6f708192'
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      if (url === '/api/v1/workspaces' && init?.method === 'POST') {
        bodies.push(JSON.parse(String(init.body)))
        return json(
          {
            id: createdId,
            slug: createdId,
            display_name: '公司',
            role: 'owner',
            member_count: 1,
            application_count: 0,
          },
          201,
        )
      }
      if (url === '/api/v1/workspaces') return json([])
      throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${url}`)
    }),
  )

  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/workspaces', name: 'workspaces', component: WorkspaceListPage },
      {
        path: '/workspaces/:slug',
        name: 'workspace-detail',
        component: { template: '<div>detail</div>' },
      },
    ],
  })
  await router.push('/workspaces')
  await router.isReady()

  const wrapper = mount(
    { template: '<RouterView />' },
    { attachTo: document.body, global: { plugins: [router] } },
  )
  try {
    await flushPromises()
    const newBtn = [...document.querySelectorAll('button')].find((b) =>
      b.textContent?.includes('New shared space'),
    )
    expect(newBtn).toBeDefined()
    newBtn!.click()
    await flushPromises()

    expect(document.body.textContent).not.toContain('Customize space URL')
    expect(document.querySelector('input[aria-label="Slug"]')).toBeNull()

    const nameInput = [...document.querySelectorAll('input')].find(
      (input) => input.placeholder === 'Payments Prod',
    )
    expect(nameInput).toBeDefined()
    nameInput!.value = '公司'
    nameInput!.dispatchEvent(new Event('input'))
    await flushPromises()

    const form = document.querySelector('dialog form')
    expect(form).not.toBeNull()
    form!.dispatchEvent(new Event('submit', { cancelable: true }))
    await flushPromises()

    expect(bodies).toEqual([{ display_name: '公司' }])
    expect(router.currentRoute.value.fullPath).toBe(`/workspaces/${createdId}`)
  } finally {
    wrapper.unmount()
  }
})

it('disambiguates duplicate shared space names with short space IDs and filters by space ID', async () => {
  const firstId = '019b2f4a-1111-7000-8000-000000001111'
  const secondId = '019b2f4b-2222-7000-8000-000000002222'
  const uniqueId = '019b2f4c-3333-7000-8000-000000003333'
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) => {
      if (url === '/api/v1/workspaces') {
        return json([
          {
            id: firstId,
            slug: 'legacy-slug-a',
            display_name: '公司',
            role: 'owner',
            member_count: 2,
            application_count: 1,
          },
          {
            id: secondId,
            slug: 'legacy-slug-b',
            display_name: '公司',
            role: 'member',
            member_count: 5,
            application_count: 3,
          },
          {
            id: uniqueId,
            slug: 'unique-slug',
            display_name: 'Finance',
            role: 'owner',
            member_count: 1,
            application_count: 0,
          },
        ])
      }
      throw new Error(`Unexpected request ${url}`)
    }),
  )

  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/workspaces', name: 'workspaces', component: WorkspaceListPage },
      { path: '/workspaces/:slug', name: 'workspace-detail', component: { template: '<div />' } },
    ],
  })
  await router.push('/workspaces')
  await router.isReady()

  const wrapper = mount(
    { template: '<RouterView />' },
    { attachTo: document.body, global: { plugins: [router] } },
  )
  try {
    await flushPromises()
    expect(wrapper.text()).toContain('019b2f4a…1111')
    expect(wrapper.text()).toContain('019b2f4b…2222')
    expect(wrapper.text()).not.toContain('019b2f4c…3333')

    const search = wrapper.get('input[type="search"]')
    await search.setValue('019b2f4b')
    expect(wrapper.text()).toContain('019b2f4b…2222')
    expect(wrapper.text()).not.toContain('019b2f4a…1111')
    expect(wrapper.text()).not.toContain('Finance')
  } finally {
    wrapper.unmount()
  }
})
