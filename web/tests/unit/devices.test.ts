import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import DevicesPage from '../../src/features/devices/DevicesPage.vue'
import { establishLocalSession, clearSession } from '../../src/lib/api'
import { clearWorkspaces, rememberWorkspace, selectWorkspace } from '../../src/app/workspace'

const json = (value: unknown) => new Response(JSON.stringify(value), { status: 200 })

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function showModal(this: HTMLDialogElement) {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function close(this: HTMLDialogElement) {
    this.removeAttribute('open')
  }
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: () => {}, removeItem: () => {} })
  establishLocalSession('test-admin')
  clearWorkspaces()
  rememberWorkspace({
    id: 'ws-personal',
    slug: 'ws-u1',
    display_name: 'Personal',
    role: 'owner',
  })
  selectWorkspace('ws-u1')
})

afterEach(() => {
  clearSession()
  clearWorkspaces()
  vi.unstubAllGlobals()
})

it('renders distinct host Agent tags aggregated on a shared machine Installation and falls back to client_name', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/installations')) {
        return json([
          {
            id: '01900000-0000-7000-8000-000000000001',
            version: 1,
            workspace_id: 'ws-personal',
            workspace_slug: 'personal-u1',
            device_name: 'Benteli MacBook',
            client_name: 'mcp',
            recent_client_types: ['workbuddy', 'antigravity'],
            jkt: 'jkt-1',
            status: 'active',
            owner_user_id: 'test-admin',
            approved_by: { issuer: 'veilway:local', subject: 'test-admin' },
            created_at: 1700000000,
            last_seen_at: 1700000500,
            expires_at: null,
            revoked_at: null,
          },
          {
            id: '01900000-0000-7000-8000-000000000002',
            version: 1,
            workspace_id: 'ws-personal',
            workspace_slug: 'personal-u1',
            device_name: 'Remote Devbox',
            client_name: 'claude-code',
            recent_client_types: [],
            jkt: 'jkt-2',
            status: 'active',
            owner_user_id: 'test-admin',
            approved_by: { issuer: 'veilway:local', subject: 'test-admin' },
            created_at: 1700000000,
            last_seen_at: null,
            expires_at: null,
            revoked_at: null,
          },
        ])
      }
      if (path.endsWith('/members')) return json([])
      throw new Error(`Unexpected request: ${path}`)
    }),
  )

  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/devices', component: DevicesPage },
      { path: '/device', component: { template: '<div />' } },
      { path: '/agents', component: { template: '<div />' } },
    ],
  })
  await router.push('/devices')
  const wrapper = mount(DevicesPage, { global: { plugins: [router] } })
  await flushPromises()

  const cards = wrapper.findAll('article')
  expect(cards).toHaveLength(2)
  expect(cards[0]!.text()).toContain('Benteli MacBook')
  expect(cards[0]!.text()).toContain('WorkBuddy')
  expect(cards[0]!.text()).toContain('Antigravity')
  expect(cards[0]!.text()).not.toContain('MCP')

  expect(cards[1]!.text()).toContain('Remote Devbox')
  expect(cards[1]!.text()).toContain('Claude Code')
  wrapper.unmount()
})
