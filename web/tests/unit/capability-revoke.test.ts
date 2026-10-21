import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { DOMWrapper, flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import WorkspaceDetailPage from '../../src/features/workspaces/WorkspaceDetailPage.vue'

const revokedAt = '2026-10-09T08:12:34Z'
const grant = (id = 'grant-first') => ({
  id,
  tool_patterns: ['customer.summary.read'],
  rate_limit_per_minute: 2,
  expires_at: '2030-01-01T00:00:00Z',
  revoked_at: null as string | null,
})
const json = (value: unknown) => new Response(JSON.stringify(value), { status: 200 })
const policy = {
  audience: 'https://gateway.test',
  scopes: ['mcp:access', 'proxy:access'],
  max_session_ttl_minutes: 30,
}
const mounted: Array<{ unmount: () => void }> = []

async function workspace() {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:pathMatch(.*)*', component: WorkspaceDetailPage }],
  })
  await router.push('/workspaces/first')
  const wrapper = mount(WorkspaceDetailPage, {
    props: { slug: 'first' },
    global: { plugins: [router] },
    attachTo: document.body,
  })
  mounted.push(wrapper)
  await flushPromises()
  return wrapper
}

function dialog() {
  const element = document.querySelector('dialog[open]')
  expect(element, 'the administrator sees a confirmation dialog').not.toBeNull()
  return new DOMWrapper(element!)
}

function deferred() {
  let resolve!: (response: Response) => void
  const promise = new Promise<Response>((done) => {
    resolve = done
  })
  return { promise, resolve }
}

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
})
afterEach(() => {
  for (const wrapper of mounted.splice(0)) wrapper.unmount()
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

it('revokes the selected grant and retains its history with the server timestamp', async () => {
  const capability = grant()
  const posted: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string, init?: RequestInit) => {
      if (init?.method === 'POST') {
        posted.push(path)
        capability.revoked_at = revokedAt
        return Promise.resolve(new Response(null, { status: 204 }))
      }
      return Promise.resolve(
        json(
          path.endsWith('/capabilities')
            ? [capability]
            : path.endsWith('/session-policy')
              ? policy
              : [],
        ),
      )
    }),
  )
  const wrapper = await workspace()
  const card = wrapper.get('section[aria-label="Capabilities"]')
  const revoke = card.findAll('button').find((button) => button.text() === 'Revoke')
  expect(revoke, 'an administrator can revoke a specific capability grant').toBeDefined()
  await revoke!.trigger('click')
  await flushPromises()
  expect(dialog().text()).toContain('grant-first')
  expect(dialog().text()).toContain('customer.summary.read')
  await dialog()
    .findAll('button')
    .find((button) => button.text() === 'Revoke grant')!
    .trigger('click')
  await flushPromises()
  expect(posted).toEqual(['/api/v1/workspaces/first/capabilities/grant-first/revoke'])
  expect(card.findAll('li')).toHaveLength(1)
  expect(card.text()).toContain('customer.summary.read')
  expect(card.text()).toContain('Quota: 2 calls / minute')
  expect(card.text()).toContain('Revoked')
  expect(card.get('time').attributes('datetime')).toBe(revokedAt)
  expect(card.findAll('button').some((button) => button.text() === 'Revoke')).toBe(false)
})

it('cancels the confirmation without submitting a revocation', async () => {
  const posted: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string, init?: RequestInit) => {
      if (init?.method === 'POST') posted.push(path)
      return Promise.resolve(
        json(
          path.endsWith('/capabilities')
            ? [grant()]
            : path.endsWith('/session-policy')
              ? policy
              : [],
        ),
      )
    }),
  )
  const wrapper = await workspace()
  const card = wrapper.get('section[aria-label="Capabilities"]')
  await card
    .findAll('button')
    .find((button) => button.text() === 'Revoke')!
    .trigger('click')
  await flushPromises()
  expect(dialog().text()).toContain('Other grants may still allow them.')
  expect(dialog().text()).toContain('Requests already admitted may finish.')
  await dialog()
    .findAll('button')
    .find((button) => button.text() === 'Cancel')!
    .trigger('click')
  await flushPromises()
  expect(posted).toEqual([])
  expect(document.querySelector('dialog[open]')).toBeNull()
  expect(card.findAll('button').some((button) => button.text() === 'Revoke')).toBe(true)
})

it('submits one revocation while pending and preserves the other capability form inputs', async () => {
  const response = deferred()
  const capability = grant()
  const posted: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string, init?: RequestInit) => {
      if (init?.method === 'POST') {
        posted.push(path)
        return response.promise
      }
      return Promise.resolve(
        json(
          path.endsWith('/capabilities')
            ? [capability]
            : path.endsWith('/session-policy')
              ? policy
              : [],
        ),
      )
    }),
  )
  const wrapper = await workspace()
  const card = wrapper.get('section[aria-label="Capabilities"]')
  const quotaLabel = card.findAll('label').find((label) => label.text() === 'Calls per minute')!
  const quota = card.get(`input[id="${quotaLabel.attributes('for')}"]`)
  await quota.setValue('7')
  await card
    .findAll('button')
    .find((button) => button.text() === 'Revoke')!
    .trigger('click')
  await flushPromises()
  const confirm = dialog()
    .findAll('button')
    .find((button) => button.text() === 'Revoke grant')!
  await confirm.trigger('click')
  await confirm.trigger('click')
  await card.get('form').trigger('submit')
  expect(posted).toEqual(['/api/v1/workspaces/first/capabilities/grant-first/revoke'])
  expect(confirm.attributes('disabled')).toBeDefined()
  expect(card.get('button[type="submit"]').attributes('disabled')).toBeDefined()
  capability.revoked_at = revokedAt
  response.resolve(new Response(null, { status: 204 }))
  await flushPromises()
  expect(card.get('time').attributes('datetime')).toBe(revokedAt)
  expect((quota.element as HTMLInputElement).value).toBe('7')
})

it('ignores a delayed revocation after switching workspaces and closes its confirmation', async () => {
  const response = deferred()
  const capabilityReads: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string, init?: RequestInit) => {
      if (init?.method === 'POST') return response.promise
      if (path.endsWith('/capabilities')) {
        capabilityReads.push(path)
        return Promise.resolve(
          json([grant(path.includes('/first/') ? 'grant-first' : 'grant-second')]),
        )
      }
      return Promise.resolve(json(path.endsWith('/session-policy') ? policy : []))
    }),
  )
  const wrapper = await workspace()
  await wrapper
    .get('section[aria-label="Capabilities"]')
    .findAll('button')
    .find((button) => button.text() === 'Revoke')!
    .trigger('click')
  await flushPromises()
  await dialog()
    .findAll('button')
    .find((button) => button.text() === 'Revoke grant')!
    .trigger('click')
  await wrapper.setProps({ slug: 'second' })
  await flushPromises()
  expect(document.querySelector('dialog[open]')).toBeNull()
  response.resolve(new Response(null, { status: 204 }))
  await flushPromises()
  const card = wrapper.get('section[aria-label="Capabilities"]')
  expect(card.text()).toContain('grant-second')
  expect(card.text()).not.toContain('grant-first')
  expect(card.text()).not.toContain('Capability grant revoked')
  expect(
    card
      .findAll('button')
      .find((button) => button.text() === 'Revoke')!
      .attributes('disabled'),
  ).toBeUndefined()
  expect(capabilityReads).toEqual([
    '/api/v1/workspaces/first/capabilities',
    '/api/v1/workspaces/second/capabilities',
  ])
})

it('discards a delayed history refresh from the previous workspace', async () => {
  const refresh = deferred()
  let firstReads = 0
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string, init?: RequestInit) => {
      if (init?.method === 'POST') return Promise.resolve(new Response(null, { status: 204 }))
      if (path.endsWith('/first/capabilities')) {
        firstReads += 1
        return firstReads === 1 ? Promise.resolve(json([grant()])) : refresh.promise
      }
      if (path.endsWith('/second/capabilities'))
        return Promise.resolve(json([grant('grant-second')]))
      return Promise.resolve(json(path.endsWith('/session-policy') ? policy : []))
    }),
  )
  const wrapper = await workspace()
  await wrapper
    .get('section[aria-label="Capabilities"]')
    .findAll('button')
    .find((button) => button.text() === 'Revoke')!
    .trigger('click')
  await flushPromises()
  await dialog()
    .findAll('button')
    .find((button) => button.text() === 'Revoke grant')!
    .trigger('click')
  await flushPromises()
  expect(firstReads).toBe(2)
  await wrapper.setProps({ slug: 'second' })
  await flushPromises()
  refresh.resolve(json([{ ...grant(), revoked_at: revokedAt }]))
  await flushPromises()
  const card = wrapper.get('section[aria-label="Capabilities"]')
  expect(card.text()).toContain('grant-second')
  expect(card.text()).not.toContain('grant-first')
  expect(card.text()).not.toContain('Revoked')
})

it('allows an idempotent retry when the revocation response is uncertain', async () => {
  const capability = grant()
  const posted: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string, init?: RequestInit) => {
      if (init?.method === 'POST') {
        posted.push(path)
        if (posted.length === 1) return Promise.reject(new Error('connection lost'))
        capability.revoked_at = revokedAt
        return Promise.resolve(new Response(null, { status: 204 }))
      }
      return Promise.resolve(
        json(
          path.endsWith('/capabilities')
            ? [capability]
            : path.endsWith('/session-policy')
              ? policy
              : [],
        ),
      )
    }),
  )
  const wrapper = await workspace()
  const card = wrapper.get('section[aria-label="Capabilities"]')
  await card
    .findAll('button')
    .find((button) => button.text() === 'Revoke')!
    .trigger('click')
  await flushPromises()
  const confirm = dialog()
    .findAll('button')
    .find((button) => button.text() === 'Revoke grant')!
  await confirm.trigger('click')
  await flushPromises()
  expect(dialog().get('[role="alert"]').text()).toContain(
    'Could not confirm revocation. Retrying is safe.',
  )
  expect(confirm.attributes('disabled')).toBeUndefined()
  await confirm.trigger('click')
  await flushPromises()
  expect(posted).toEqual([
    '/api/v1/workspaces/first/capabilities/grant-first/revoke',
    '/api/v1/workspaces/first/capabilities/grant-first/revoke',
  ])
  expect(card.get('time').attributes('datetime')).toBe(revokedAt)
})

it('distinguishes a successful revocation from a failed history refresh and retries only the refresh', async () => {
  let reads = 0
  const posted: string[] = []
  const capability = grant()
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string, init?: RequestInit) => {
      if (init?.method === 'POST') {
        posted.push(path)
        capability.revoked_at = revokedAt
        return Promise.resolve(new Response(null, { status: 204 }))
      }
      if (path.endsWith('/capabilities')) {
        reads += 1
        if (reads === 2) return Promise.resolve(new Response(null, { status: 503 }))
        return Promise.resolve(json([capability]))
      }
      return Promise.resolve(json(path.endsWith('/session-policy') ? policy : []))
    }),
  )
  const wrapper = await workspace()
  const card = wrapper.get('section[aria-label="Capabilities"]')
  await card
    .findAll('button')
    .find((button) => button.text() === 'Revoke')!
    .trigger('click')
  await flushPromises()
  await dialog()
    .findAll('button')
    .find((button) => button.text() === 'Revoke grant')!
    .trigger('click')
  await flushPromises()
  expect(card.get('[role="alert"]').text()).toContain(
    'Grant revoked, but its history could not be refreshed.',
  )
  expect(card.findAll('li')).toHaveLength(0)
  await card
    .findAll('button')
    .find((button) => button.text() === 'Refresh history')!
    .trigger('click')
  await flushPromises()
  expect(posted).toEqual(['/api/v1/workspaces/first/capabilities/grant-first/revoke'])
  expect(card.find('[role="alert"]').exists()).toBe(false)
  expect(card.get('time').attributes('datetime')).toBe(revokedAt)
})

it('keeps revoked history distinct from an unrevoked grant without claiming it is active', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string) =>
      Promise.resolve(
        json(
          path.endsWith('/capabilities')
            ? [
                { ...grant('revoked-history'), revoked_at: revokedAt },
                { ...grant('expired-history'), expires_at: '2020-01-01T00:00:00Z' },
              ]
            : path.endsWith('/session-policy')
              ? policy
              : [],
        ),
      ),
    ),
  )
  const wrapper = await workspace()
  const card = wrapper.get('section[aria-label="Capabilities"]')
  const revoked = card.findAll('li').find((row) => row.text().includes('revoked-history'))!
  expect(revoked.text()).toContain('Revoked')
  expect(revoked.findAll('button')).toHaveLength(0)
  expect(card.text()).not.toContain('Active')
  expect(card.findAll('li')).toHaveLength(2)
})
