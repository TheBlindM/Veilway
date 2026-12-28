import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { clearWorkspaces, rememberWorkspace } from '../../src/app/workspace'
import CredentialsCard from '../../src/features/workspaces/CredentialsCard.vue'
import { establishLocalSession, clearSession } from '../../src/lib/api'
import { readTotpImage, totpMaterial } from '../../src/lib/credential-totp'

const setupKey = 'JBSWY3DPEHPK3PXP'
const setupLink = `otpauth://totp/test:fixture?secret=${setupKey}&issuer=fixture&algorithm=SHA256&digits=8&period=60`
const credential = {
  id: 'otp-id',
  kind: 'totp',
  name: 'JumpServer',
  enabled: true,
  material_owner_id: 'owner',
  created_by: 'user:owner',
  referenced_count: 1,
  created_at: '2026-10-10T10:00:00Z',
}
function json(data: unknown) {
  return new Response(JSON.stringify(data))
}

enableAutoUnmount(afterEach)
beforeEach(() => {
  establishLocalSession('csrf', { id: 'owner' })
  rememberWorkspace({ id: 'vault', slug: 'ws-owner', display_name: 'Personal', role: 'owner' })
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  clearSession()
  clearWorkspaces()
})

function card(slug = 'ws-owner') {
  const wrapper = mount(CredentialsCard, { props: { slug }, global: { stubs: { teleport: true } } })
  const click = async (label: string) => {
    const button = wrapper.findAll('button').find((b) => b.text() === label)
    expect(button, label).toBeDefined()
    await button!.trigger('click')
    await flushPromises()
  }
  return { wrapper, click }
}

it('accepts raw setup keys and supported otpauth parameters without importing labels', async () => {
  expect(totpMaterial('jbswy3dp ehpk3pxp')).toEqual({
    type: 'totp',
    secret: setupKey,
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
  })
  expect(totpMaterial(setupLink)).toEqual({
    type: 'totp',
    secret: setupKey,
    algorithm: 'SHA256',
    digits: 8,
    period: 60,
  })
  expect(totpMaterial(setupKey + 'AA======')?.secret).toBe(setupKey + 'AA')
  for (const invalid of [
    '123456',
    setupKey + 'AB',
    setupKey + 'AA=',
    'secret://vault/test/seed',
    'https://example.test',
    setupLink.replace('totp', 'hotp'),
    setupLink.replace('SHA256', 'MD5'),
    setupLink.replace('period=60', 'period=10'),
    setupLink.replace('digits=8', 'digits=7'),
    setupLink + '&secret=' + setupKey,
    setupLink + '&counter=10',
  ])
    expect(totpMaterial(invalid)).toBeNull()
  expect(
    await readTotpImage(new File(['<svg />'], 'test.svg', { type: 'image/svg+xml' })),
  ).toBeNull()
})

it('creates and rotates a TOTP credential without fetching its secret', async () => {
  const calls: unknown[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (init?.body) {
        calls.push([init.method, path, JSON.parse(String(init.body))])
        return json(credential)
      }
      return json([])
    }),
  )
  const { wrapper, click } = card()
  await flushPromises()
  await click('New credential')
  await wrapper.get('input[type="radio"][value="totp"]').setValue(true)
  await wrapper.get('input[placeholder="For example, production login"]').setValue(credential.name)
  await wrapper.get('input[type=password]').setValue('123456')
  await wrapper.get('form').trigger('submit')
  expect(calls).toHaveLength(0)
  await wrapper.get('input[type=password]').setValue(setupLink)
  expect(wrapper.text()).toContain('SHA256')
  expect(wrapper.text()).not.toContain(setupKey)
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  expect(wrapper.html()).not.toContain(setupKey)
  await click('Edit / rotate')
  expect(wrapper.find('input[type=password]').exists()).toBe(false)
  await wrapper.get('input[type=checkbox]').setValue(true)
  expect((wrapper.get('input[type=password]').element as HTMLInputElement).value).toBe('')
  await wrapper.get('input[type=password]').setValue(setupKey)
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  const endpoint = '/api/v1/workspaces/ws-owner/credentials'
  expect(calls).toEqual([
    ['POST', endpoint, { name: credential.name, kind: 'totp', data: totpMaterial(setupLink) }],
    [
      'PUT',
      endpoint + '/otp-id',
      { name: credential.name, description: '', data: totpMaterial(setupKey) },
    ],
  ])
})

it('only fetches while open, copies digits and refreshes on expiry', async () => {
  vi.useFakeTimers({ toFake: ['Date', 'setInterval', 'clearInterval'] })
  const writeText = vi.fn().mockResolvedValue(undefined)
  vi.stubGlobal('navigator', { clipboard: { writeText } })
  const requests: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path.endsWith('/totp')) {
        requests.push(`${init?.method} ${path}`)
        return json({
          code: requests.length === 1 ? '001234' : '005678',
          period: 30,
          expires_at: Math.floor(Date.now() / 1000) + 2,
        })
      }
      return json(path.endsWith('/credentials') ? [credential] : [])
    }),
  )
  const { wrapper, click } = card()
  await flushPromises()
  expect(requests).toEqual([])
  await click('Show code')
  expect(wrapper.text()).toContain('001234')
  expect(wrapper.text()).toContain('New code in 2s')
  expect(requests).toEqual(['POST /api/v1/workspaces/ws-owner/credentials/otp-id/totp'])
  await click('Copy code')
  expect(writeText).toHaveBeenCalledWith('001234')
  await vi.advanceTimersByTimeAsync(2000)
  await flushPromises()
  expect(wrapper.text()).not.toContain('001234')
  expect(wrapper.text()).toContain('005678')
  await wrapper.get('button[aria-label="Close Dynamic code (TOTP)"]').trigger('click')
  await vi.advanceTimersByTimeAsync(90000)
  expect(requests).toHaveLength(2)
  expect(wrapper.text()).not.toContain('005678')
})

it('hides disabled and foreign code controls and does not offer shared creation', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () =>
      json([
        { ...credential, enabled: false },
        { ...credential, id: 'other', name: 'Other user', material_owner_id: 'other' },
      ]),
    ),
  )
  rememberWorkspace({ id: 'shared', slug: 'shared', display_name: 'Shared', role: 'owner' })
  const { wrapper, click } = card()
  await flushPromises()
  expect(wrapper.text()).toContain(credential.name)
  expect(wrapper.text()).not.toContain('Other user')
  expect(wrapper.text()).not.toContain('Show code')
  await wrapper.setProps({ slug: 'shared' })
  await flushPromises()
  expect(wrapper.text()).not.toContain(credential.name)
  await click('New credential')
  expect(wrapper.find('input[value="totp"]').exists()).toBe(false)
})

it('aborts the pending code request when changing scope', async () => {
  let pending: AbortSignal | null | undefined
  let resolve!: (r: Response) => void
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path.endsWith('/totp')) {
        pending = init?.signal
        return new Promise<Response>((done) => {
          resolve = done
        })
      }
      return json(path.endsWith('/credentials') ? [credential] : [])
    }),
  )
  const { wrapper, click } = card()
  await flushPromises()
  await click('Show code')
  expect(pending?.aborted).toBe(false)
  await wrapper.setProps({ slug: 'shared' })
  expect(pending?.aborted).toBe(true)
  resolve(json({ code: '987654', expires_at: Math.floor(Date.now() / 1000) + 15, period: 30 }))
  await flushPromises()
  expect(wrapper.text()).not.toContain('987654')
})
