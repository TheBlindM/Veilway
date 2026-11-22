import { afterEach, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import Modal from '../../src/features/applications/NewApplicationModal.vue'
import { clearWorkspaces, refreshWorkspaces, selectWorkspace } from '../../src/app/workspace'
import { clearToken, setToken } from '../../src/lib/api'

afterEach(() => {
  clearWorkspaces()
  clearToken()
  vi.unstubAllGlobals()
})
it('adds an existing personal application to the selected space without moving or copying it', async () => {
  clearWorkspaces()
  setToken('fixture')
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: () => {}, removeItem: () => {} })
  const writes: Array<{ path: string; body: unknown }> = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/api/v1/workspaces')
        return new Response(
          JSON.stringify([
            { id: 'personal', slug: 'ws-personal', display_name: 'Personal', role: 'owner' },
            { id: 'team', slug: 'team', display_name: 'Team', role: 'editor' },
          ]),
        )
      if (path.endsWith('/shares')) {
        writes.push({ path, body: JSON.parse(String(init?.body)) })
        return new Response('{}')
      }
      if (path === '/api/v1/workspaces/ws-personal/applications')
        return new Response(
          JSON.stringify([
            {
              id: 'my-api',
              name: 'My API',
              type_id: 'http',
              operations: ['http.request'],
              policy: { enabled: true, max_duration_seconds: 30 },
            },
          ]),
        )
      if (path === '/api/v1/workspaces/team/applications') return new Response('[]')
      throw new Error('Unexpected API ' + path)
    }),
  )
  await refreshWorkspaces()
  selectWorkspace('team')
  const wrapper = mount(Modal, {
    props: { modelValue: false },
    global: { stubs: { teleport: true } },
  })
  await wrapper.setProps({ modelValue: true })
  await flushPromises()
  expect(wrapper.text()).toContain('My API')
  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'Add to space')!
    .trigger('click')
  await flushPromises()
  expect(writes).toEqual([{ path: '/api/v1/workspaces/team/applications/my-api/shares', body: {} }])
  expect(wrapper.emitted('saved')).toHaveLength(1)
  wrapper.unmount()
})
