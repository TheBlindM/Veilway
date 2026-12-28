import { afterEach, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { api, ApiError, type JumpSyncState } from '../../src/lib/api'
import { defaultJumpOrigin, jumpOrigin, syncError } from '../../src/features/ssh/jump-sync'
import JumpAssetList from '../../src/features/ssh/JumpAssetList.vue'

enableAutoUnmount(afterEach)
afterEach(() => vi.restoreAllMocks())

it('defaults to HTTPS and accepts an explicit HTTP origin with the same URL restrictions', () => {
  expect(defaultJumpOrigin('jump.test')).toBe('https://jump.test')
  expect(defaultJumpOrigin('::1')).toBe('https://[::1]')
  expect(jumpOrigin(' HTTPS://Jump.test:8443/ ')).toBe('https://jump.test:8443')
  expect(jumpOrigin('HTTP://Jump.test:8080/')).toBe('http://jump.test:8080')
  expect(jumpOrigin('http://[fd00::1]')).toBe('http://[fd00::1]')
  for (const site of [
    'jump.test',
    'ftp://jump.test',
    'http://user@jump.test',
    'http://jump.test:2222',
    'http://jump.test/api',
    'http://jump.test/?code',
    'http://jump.test#token',
    'https://jump.test:2222',
    'https://user:password@jump.test',
    'https://jump.test\\other',
    'https://jump.test#code',
    'https://jump.test/?token',
    'https://jump.test/api/..',
    'https://jump.\u202etest',
    'https://jump.test/%2e',
  ])
    expect(jumpOrigin(site)).toBe('')
})

it('does not render arbitrary upstream or transport errors', () => {
  for (const message of [
    'JumpServer API access denied',
    'No JumpServer workbench organizations available',
    'JumpServer organization is no longer available. Sign in again',
    'JumpServer asset belongs to another organization',
  ])
    expect(syncError(new ApiError('DENIED', message, 403))).toBe(message)
  expect(syncError(new ApiError('DENIED', 'secret', 403))).not.toContain('secret')
  expect(syncError(new Error('secret'))).not.toContain('secret')
})

const app = { id: 'app', config: { user: 'sam' }, config_version: 5 }
function page(sync?: JumpSyncState) {
  const get = vi.spyOn(api, 'listJumpAssets').mockResolvedValue({ assets: [], sync })
  const post = vi.spyOn(api, 'syncJumpAssets').mockResolvedValue({
    status: 'synced',
    total: 2,
    added: 1,
    updated: 1,
    skipped: 0,
    unavailable: 0,
  })
  const wrapper = mount(JumpAssetList, {
    props: { application: app, workspaceSlug: 'ws-test', ready: true, refresh: 1 },
  })
  return { get, post, wrapper }
}
it('automatically refreshes once per page entry even if the reloaded state still says due', async () => {
  const { get, post, wrapper } = page({ connected: true, auto_refresh: true, refresh_due: true })
  await flushPromises()
  expect(post).toHaveBeenCalledWith(
    'ws-test',
    'app',
    5,
    { action: 'refresh' },
    expect.any(AbortSignal),
  )
  expect(get).toHaveBeenCalledTimes(2)
  await wrapper.setProps({ refresh: 2 })
  await flushPromises()
  expect(get).toHaveBeenCalledTimes(3)
  expect(post).toHaveBeenCalledTimes(1)
})
it('shows the organization and distinguishes upstream assets from synced account rows on refresh', async () => {
  const organization = { id: 'a', name: 'Operations' }
  const { post, wrapper } = page({
    connected: true,
    organization,
    auto_refresh: true,
    refresh_due: true,
  })
  post.mockResolvedValueOnce({
    status: 'synced',
    organization,
    upstream_total: 3,
    total: 4,
    added: 2,
    updated: 2,
    skipped: 1,
    unavailable: 0,
  })
  await flushPromises()
  expect(wrapper.text().match(/Organization · Operations/g)).toHaveLength(1)
  expect(wrapper.text()).toContain('JumpServer returned 3 assets.')
  expect(wrapper.text()).toContain('4 records synced.')
  expect(wrapper.text()).toContain('1 skipped.')
  expect(wrapper.text()).not.toContain('Check the organization')
  expect(post.mock.calls[0][3]).toEqual({ action: 'refresh' })
})
it.each([
  undefined,
  { connected: false, refresh_due: true, auto_refresh: true },
  { connected: true, refresh_due: true, auto_refresh: false },
  { connected: true, auto_refresh: true, refresh_due: false },
  { connected: true, auto_refresh: true, refresh_due: true, base_url: 'http://10.0.0.2' },
])('does not refresh when sync is due but disabled, unknown or fresh (%o)', async (state) => {
  const { post, wrapper } = page(state)
  await flushPromises()
  expect(wrapper.text().includes('Sync from JumpServer')).toBe(Boolean(state))
  expect(post).not.toHaveBeenCalled()
})

it('shows only translated schedule statuses and resumes the referenced schedule after a correction', async () => {
  const schedule = {
    id: 'schedule-fixture',
    base_url: 'https://jump.example.test',
    credential_id: 'credential-ref',
    credential_name: 'Access key fixture',
    organization: { id: 'a', name: 'Production' },
    interval_minutes: 30,
    next_run_at: 1800000300,
    last_synced_at: 1800000000,
    last_error: 'private-canary',
    paused: true,
  }
  const { post, wrapper, get } = page({ connected: false, schedule })
  await flushPromises()
  expect(wrapper.text()).toContain('Automatic sync paused')
  expect(wrapper.text()).not.toContain('private-canary')
  expect(wrapper.text()).not.toContain('Next sync')
  expect(post).not.toHaveBeenCalled()
  get.mockResolvedValue({
    assets: [],
    sync: { connected: false, schedule: { ...schedule, paused: false, last_error: '' } },
  })
  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'Sync and resume')!
    .trigger('click')
  await flushPromises()
  expect(post.mock.calls[0][3]).toEqual({ action: 'run_scheduled', schedule_id: schedule.id })
  expect(wrapper.text()).toContain('Next sync')
})
