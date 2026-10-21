import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import BaseSelect from '../../src/components/base/BaseSelect.vue'
import WorkspaceDetailPage from '../../src/features/workspaces/WorkspaceDetailPage.vue'

const json = (value: unknown) => new Response(JSON.stringify(value), { status: 200 })
const policy = {
  audience: 'https://gateway.test',
  scopes: ['mcp:access', 'proxy:access'],
  max_session_ttl_minutes: 30,
}

async function workspace() {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:pathMatch(.*)*', component: WorkspaceDetailPage }],
  })
  await router.push('/workspaces/first')
  const wrapper = mount(WorkspaceDetailPage, {
    props: { slug: 'first' },
    global: { plugins: [router] },
  })
  await flushPromises()
  await wrapper.findComponent(BaseSelect).setValue('device')
  return wrapper
}

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
})
afterEach(() => vi.unstubAllGlobals())

it.each(['0', '-1', '1.5', '4294967296', 'NaN', 'Infinity', '1e3', '+1', '1.0'])(
  'rejects invalid quota %s before sending a capability grant',
  async (invalid) => {
    const posted: unknown[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string, init?: RequestInit) => {
        if (init?.method === 'POST') posted.push(JSON.parse(String(init.body)))
        return Promise.resolve(
          json(
            path.endsWith('/installations')
              ? [{ id: 'device', device_name: 'Device', status: 'active', expires_at: null }]
              : path.endsWith('/session-policy')
                ? policy
                : [],
          ),
        )
      }),
    )
    const wrapper = await workspace()
    const card = wrapper
      .findAll('section')
      .find((section) => section.find('h2').text() === 'Capabilities')!
    const label = card.findAll('label').find((item) => item.text() === 'Calls per minute')
    expect(label, 'an administrator can configure the grant quota').toBeDefined()
    await card.get(`input[id="${label!.attributes('for')}"]`).setValue(invalid)
    await card.get('form').trigger('submit')
    await flushPromises()
    expect(posted).toEqual([])
    expect(card.get('[role="alert"]').text()).toContain('Enter a whole number from 1 to 4294967295')
    wrapper.unmount()
  },
)

it('creates and displays finite and unlimited grants with explicit shared fixed-minute semantics', async () => {
  const posted: unknown[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string, init?: RequestInit) => {
      if (init?.method === 'POST') {
        const input = JSON.parse(String(init.body))
        posted.push(input)
        return Promise.resolve(
          json({
            ...input,
            id: `cap-${posted.length}`,
            expires_at: '2030-01-01T00:00:00Z',
            revoked_at: null,
          }),
        )
      }
      return Promise.resolve(
        json(
          path.endsWith('/installations')
            ? [{ id: 'device', device_name: 'Device', status: 'active', expires_at: null }]
            : path.endsWith('/session-policy')
              ? policy
              : [],
        ),
      )
    }),
  )
  const wrapper = await workspace()
  const card = wrapper.get('section[aria-label="Capabilities"]')
  const label = card.findAll('label').find((item) => item.text() === 'Calls per minute')!
  const quota = card.get(`input[id="${label.attributes('for')}"]`)
  for (const value of ['1', '4294967295', '   ']) {
    await quota.setValue(value)
    await card.get('form').trigger('submit')
    await flushPromises()
  }
  expect(posted).toEqual([
    {
      agent_id: 'device',
      tool_patterns: ['customer.summary.read'],
      ttl_minutes: 60,
      rate_limit_per_minute: 1,
    },
    {
      agent_id: 'device',
      tool_patterns: ['customer.summary.read'],
      ttl_minutes: 60,
      rate_limit_per_minute: 4294967295,
    },
    {
      agent_id: 'device',
      tool_patterns: ['customer.summary.read'],
      ttl_minutes: 60,
      rate_limit_per_minute: null,
    },
  ])
  const grants = card.findAll('li')
  expect(grants[0].text()).toContain('Quota: 1 call / minute')
  expect(grants[1].text()).toContain('Quota: 4294967295 calls / minute')
  expect(grants[2].text()).toContain('Quota: Unlimited')
  expect(card.text()).toContain('Fixed UTC minute')
  expect(card.text()).toContain('actions, agents and sessions share its quota')
  wrapper.unmount()
})

it('resets the quota and ignores delayed grant responses when the workspace changes', async () => {
  let finishGrant!: (response: Response) => void
  const delayedGrant = new Promise<Response>((resolve) => {
    finishGrant = resolve
  })
  const posted: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string, init?: RequestInit) => {
      if (init?.method === 'POST') {
        posted.push(path)
        return delayedGrant
      }
      return Promise.resolve(
        json(
          path.endsWith('/installations')
            ? [{ id: 'device', device_name: 'Device', status: 'active', expires_at: null }]
            : path.endsWith('/session-policy')
              ? policy
              : [],
        ),
      )
    }),
  )
  const wrapper = await workspace()
  const firstCard = wrapper.get('section[aria-label="Capabilities"]')
  const quotaLabel = firstCard.findAll('label').find((item) => item.text() === 'Calls per minute')!
  await firstCard.get(`input[id="${quotaLabel.attributes('for')}"]`).setValue('7')
  await firstCard.get('form').trigger('submit')
  await firstCard.get('form').trigger('submit')
  expect(posted).toEqual(['/api/v1/workspaces/first/capabilities'])
  await wrapper.setProps({ slug: 'second' })
  await flushPromises()
  const secondCard = wrapper.get('section[aria-label="Capabilities"]')
  const nextQuotaLabel = secondCard
    .findAll('label')
    .find((item) => item.text() === 'Calls per minute')!
  expect(
    secondCard.get<HTMLInputElement>(`input[id="${nextQuotaLabel.attributes('for')}"]`).element
      .value,
  ).toBe('')
  finishGrant(
    json({
      id: 'stale-grant',
      tool_patterns: ['stale.secret'],
      expires_at: '2030-01-01T00:00:00Z',
      rate_limit_per_minute: 7,
      revoked_at: null,
    }),
  )
  await flushPromises()
  expect(secondCard.text()).toContain('No capabilities')
  expect(secondCard.text()).not.toContain('stale.secret')
  expect(secondCard.get('button[type="submit"]').attributes('disabled')).toBeUndefined()
  wrapper.unmount()
})

it('does not create a workspace-global grant when no active device was explicitly selected', async () => {
  const posted: unknown[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string, init?: RequestInit) => {
      if (init?.method === 'POST') posted.push(JSON.parse(String(init.body)))
      return Promise.resolve(json(path.endsWith('/session-policy') ? policy : []))
    }),
  )
  const wrapper = await workspace()
  const card = wrapper.get('section[aria-label="Capabilities"]')
  await card.get('form').trigger('submit')
  await flushPromises()
  expect(posted).toEqual([])
  expect(wrapper.text()).toContain('Select an active device before granting a capability.')
  expect(wrapper.text()).not.toContain('Issue key')
  wrapper.unmount()
})
