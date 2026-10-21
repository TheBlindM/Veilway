import { afterEach, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'

afterEach(() => {
  vi.unstubAllGlobals()
  vi.resetModules()
  sessionStorage.clear()
})
it('lets the owner save capture, retention and viewing permissions for the selected workspace', async () => {
  let persisted = { enabled: true, retention_days: 7, max_body_bytes: 16384, minimum_role: 'owner' }
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path.endsWith('/workspaces'))
        return new Response(
          JSON.stringify([{ id: 'ws', slug: 'demo', display_name: 'Demo', role: 'owner' }]),
          { status: 200 },
        )
      if (path.endsWith('/execution-log-policy')) {
        if (init?.method === 'PUT') persisted = JSON.parse(String(init.body))
        return new Response(JSON.stringify(persisted), { status: 200 })
      }
      throw new Error('Unexpected request')
    }),
  )
  const workspace = await import('../../src/app/workspace')
  await workspace.refreshWorkspaces()
  const Page = (await import('../../src/features/settings/ExecutionLogSettings.vue')).default
  const wrapper = mount(Page)
  await flushPromises()
  await wrapper.get('[role=switch]').trigger('click')
  await wrapper.get('input[type=number]').setValue(14)
  await wrapper.findAll('select')[1]!.setValue('editor')
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  expect(persisted).toEqual({
    enabled: false,
    retention_days: 14,
    max_body_bytes: 16384,
    minimum_role: 'editor',
  })
  expect(wrapper.get('[role=status]').text()).toContain('settings saved')
  wrapper.unmount()
  workspace.clearWorkspaces()
})
