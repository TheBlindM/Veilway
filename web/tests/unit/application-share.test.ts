import { beforeEach, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import ApplicationShareModal from '../../src/features/applications/ApplicationShareModal.vue'
import type { ApplicationShare, ApplicationSummary, Workspace } from '../../src/lib/api'

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

const source: Workspace = {
  id: 'space-source',
  slug: 'source',
  display_name: 'Source',
  role: 'owner',
}
const target = {
  id: 'space-team',
  slug: 'team',
  display_name: 'Team',
  role: 'editor' as const,
}
const application: ApplicationSummary = {
  id: 'app-1',
  name: 'Internal API',
  type_id: 'http',
  operations: ['http.request'],
  policy: { enabled: true, max_duration_seconds: 30 },


  owner_user_id: 'user-1',
}

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
  document.body.innerHTML = ''
})

it('lists and removes an existing application share', async () => {
  let shares: ApplicationShare[] = [
    {
      id: 'share-1',
      application_id: 'app-1',
      workspace_id: 'space-team',
      shared_by_user_id: 'user-1',
      created_at: '2026-11-05T00:00:00Z',
      updated_at: '2026-11-05T00:00:00Z',
    },
  ]
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path === '/api/v1/workspaces') return json([source, target])
    if (
      path === '/api/v1/workspaces/source/applications/app-1/shares' &&
      (init?.method ?? 'GET') === 'GET'
    )
      return json(shares)
    if (
      path === '/api/v1/workspaces/team/applications/app-1/shares/share-1' &&
      init?.method === 'DELETE'
    ) {
      shares = []
      return new Response(null, { status: 204 })
    }
    throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${path}`)
  })
  vi.stubGlobal('fetch', fetch)

  const wrapper = mount(ApplicationShareModal, {
    props: { workspace: source, application, modelValue: true },
    global: { stubs: { teleport: true } },
  })
  await flushPromises()

  expect(wrapper.text()).toContain('Team')
  expect(wrapper.text()).not.toContain('http.request')
  expect(wrapper.find('input[type=checkbox]').exists()).toBe(false)
  const remove = wrapper.findAll('button').find((button) => button.text() === 'Remove')
  expect(remove).toBeTruthy()
  await remove!.trigger('click')
  await flushPromises()

  expect(fetch).toHaveBeenCalledWith(
    '/api/v1/workspaces/team/applications/app-1/shares/share-1',
    expect.objectContaining({ method: 'DELETE' }),
  )
  expect(wrapper.text()).toContain('Not shared yet.')
  wrapper.unmount()
})

it('shares the application with one space selection and no operation settings', async () => {
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path === '/api/v1/workspaces') return json([source, target])
    if (init?.method === 'POST') return json({ id: 'share-2' }, 201)
    return json([])
  })
  vi.stubGlobal('fetch', fetch)
  const wrapper = mount(ApplicationShareModal, {
    props: { workspace: source, application, modelValue: true },
    global: { stubs: { teleport: true } },
  })
  await flushPromises()
  expect(wrapper.find('input[type=checkbox]').exists()).toBe(false)
  const select = wrapper.findComponent({ name: 'BaseSelect' })
  select.vm.$emit('update:modelValue', 'team')
  await flushPromises()
  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'Share')!
    .trigger('click')
  await flushPromises()
  expect(fetch).toHaveBeenCalledWith(
    '/api/v1/workspaces/team/applications/app-1/shares',
    expect.objectContaining({
      method: 'POST',
      body: JSON.stringify({}),
    }),
  )
  expect(wrapper.emitted('changed')).toHaveLength(1)
  wrapper.unmount()
})
