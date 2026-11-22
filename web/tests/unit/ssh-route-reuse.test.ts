import { afterEach, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import SshRouteReuse from '../../src/features/applications/SshRouteReuse.vue'
import { api, type ApplicationSummary, type CredentialSummary } from '../../src/lib/api'

enableAutoUnmount(afterEach)
afterEach(() => vi.restoreAllMocks())
function mountReuse() {
  return mount(SshRouteReuse, {
    props: {
      workspaceSlug: 'personal',
      credentials: [] as CredentialSummary[],
      target: { host: 'target.test', port: 22 },
      replacesRoute: false,
    },
  })
}
const source = {
  id: 'source',
  name: 'Saved bastion',
  type_id: 'ssh-tunnel',
  policy: { enabled: true },
  connection_state: 'connected',
} as ApplicationSummary

it('ignores a late source list after the scope changes', async () => {
  let finish!: (rows: ApplicationSummary[]) => void
  vi.spyOn(api, 'listApplications').mockReturnValue(
    new Promise((resolve) => {
      finish = resolve
    }),
  )
  const wrapper = mountReuse()
  await wrapper.get('button').trigger('click')
  await wrapper.setProps({ workspaceSlug: 'other' })
  finish([source])
  await flushPromises()
  expect(wrapper.find('section').exists()).toBe(false)
  expect(wrapper.text()).not.toContain(source.name)
  expect(wrapper.emitted('apply')).toBeUndefined()
})

it('lets a failed list request retry without changing the current route', async () => {
  const load = vi
    .spyOn(api, 'listApplications')
    .mockRejectedValueOnce(new Error('offline'))
    .mockResolvedValue([])
  const wrapper = mountReuse()
  await wrapper.get('button').trigger('click')
  await flushPromises()
  expect(wrapper.get('[role="alert"]').text()).toContain('Could not load SSH applications')
  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'Try again')!
    .trigger('click')
  await flushPromises()
  expect(load).toHaveBeenCalledTimes(2)
  expect(wrapper.text()).toContain('No reusable SSH applications yet')
  expect(wrapper.emitted('apply')).toBeUndefined()
})

it('ignores a late route preview after closing selection', async () => {
  vi.spyOn(api, 'listApplications').mockResolvedValue([source])
  let finish!: (value: Awaited<ReturnType<typeof api.getApplication>>) => void
  vi.spyOn(api, 'getApplication').mockReturnValue(
    new Promise((resolve) => {
      finish = resolve
    }),
  )
  const wrapper = mountReuse()
  await wrapper.get('button').trigger('click')
  await flushPromises()
  await wrapper.get('[aria-haspopup="listbox"]').trigger('click')
  await wrapper.get('[role="option"]').trigger('click')
  await wrapper.get('[aria-label="Close route selection"]').trigger('click')
  finish({
    ...source,
    config: {},
    credential_bindings: {},
    connection_state: { state: 'draft' },
  } as Awaited<ReturnType<typeof api.getApplication>>)
  await flushPromises()
  expect(wrapper.find('[data-apply-ssh-route]').exists()).toBe(false)
  expect(wrapper.emitted('apply')).toBeUndefined()
})
