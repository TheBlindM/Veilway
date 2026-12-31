import { afterEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import {
  clearSession,
  establishLocalSession,
  type CommitOnboardingBatchRequest,
  type OnboardingBatchDetailResponse,
} from '../../src/lib/api'
import OnboardingConfirmPage from '../../src/features/onboarding/OnboardingConfirmPage.vue'

enableAutoUnmount(afterEach)

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })

function buildSampleDetail(): OnboardingBatchDetailResponse {
  const now = Math.floor(Date.now() / 1000)
  return {
    personal_workspace_slug: 'personal-alice',
    groups: [
      {
        id: 'grp-1',
        name: 'Production',
        application_count: 3,
        created_at: '2026-12-26T00:00:00Z',
        updated_at: '2026-12-26T00:00:00Z',
      },
    ],
    reusable_credentials: [],
    existing_conflicts: {
      'item-existing-1': { application_id: 'app-1', application_name: 'Tshell服务器' },
      'item-existing-2': { application_id: 'app-2', application_name: '208 (老A6)' },
      'item-existing-3': { application_id: 'app-3', application_name: 'Gateway-03' },
      'item-existing-4': { application_id: 'app-4', application_name: 'DB-04' },
    },
    batch: {
      id: 'batch-1',
      workspace_id: 'w1',
      user_id: 'u1',
      installation_id: 'inst-1',
      device_name: 'bentelideMac-mini.local',
      client_type: 'antigravity',
      status: 'pending',
      created_at: now - 60,
      expires_at: now + 1500,
      decided_at: null,
      outcomes: [],
      credentials: [
        {
          cred_tag: 'cred-1',
          kind: 'password',
          source_named: false,
          needs_passphrase: false,
          is_default_ssh_key: false,
          has_secret: true,
        },
      ],
      items: [
        {
          item_id: 'item-existing-1',
          source: 'tshell',
          source_name: 'Tshell服务器',
          suggested_name: 'Tshell服务器',
          host: '43.139.214.18',
          port: 22,
          user: 'theblind',
          authentication: 'password',
          cred_tag: 'cred-1',
          known_host_fingerprints: ['SHA256:abc123'],
        },
        {
          item_id: 'item-new-1',
          source: 'tshell',
          source_name: '测试-wodFTPD',
          suggested_name: '测试-wodFTPD',
          host: '112.4.158.237',
          port: 60022,
          user: 'test',
          authentication: 'password',
          cred_tag: 'cred-1',
        },
        {
          item_id: 'item-existing-2',
          source: 'tshell',
          source_name: '208',
          suggested_name: '208',
          host: '192.168.80.208',
          port: 22,
          user: 'root',
          authentication: 'password',
          cred_tag: 'cred-1',
        },
        {
          item_id: 'item-existing-3',
          source: 'openssh',
          source_name: 'gw-03',
          suggested_name: 'Gateway-03',
          host: '10.0.0.3',
          port: 22,
          user: 'ops',
          authentication: 'password',
          cred_tag: 'cred-1',
        },
        {
          item_id: 'item-existing-4',
          source: 'tabby',
          source_name: 'db-04',
          suggested_name: 'DB-04',
          host: '10.0.0.4',
          port: 22,
          user: 'postgres',
          authentication: 'password',
          cred_tag: 'cred-1',
        },
      ],
    },
  }
}

describe('OnboardingConfirmPage', () => {
  afterEach(() => {
    clearSession()
    vi.unstubAllGlobals()
  })

  it('promotes active candidates above collapsed skipped items and commits cleanly without native datalists', async () => {
    establishLocalSession('csrf-onboard-test')
    const sample = buildSampleDetail()
    sample.groups.push({
      ...sample.groups[0]!,
      id: 'nested',
      path: 'Orders/Production',
      parent_id: 'orders',
    })
    sample.batch.items.find((i) => i.item_id === 'item-new-1')!.suggested_group =
      'Orders/Production'
    let committedPayload: CommitOnboardingBatchRequest | null = null

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (
        url.endsWith('/api/v1/onboarding/batches/batch-1') &&
        (!init?.method || init.method === 'GET')
      ) {
        return json(sample)
      }
      if (url.endsWith('/api/v1/onboarding/batches/batch-1/commit') && init?.method === 'POST') {
        committedPayload = JSON.parse(String(init.body)) as CommitOnboardingBatchRequest
        return json({
          ...sample.batch,
          status: 'committed',
          outcomes: [
            {
              item_id: 'item-new-1',
              name: '测试-wodFTPD',
              action: 'created_active',
              application_id: 'app-new-1',
              host_key_status: 'tofu_pinned',
            },
          ],
        })
      }
      throw new Error(`Unexpected fetch: ${url}`)
    })
    vi.stubGlobal('fetch', fetchMock)

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/onboard/:id', component: OnboardingConfirmPage, props: true },
        { path: '/applications', component: { template: '<div>Applications</div>' } },
      ],
    })
    await router.push('/onboard/batch-1')
    await router.isReady()

    const wrapper = mount(OnboardingConfirmPage, {
      props: { id: 'batch-1' },
      global: { plugins: [router] },
      attachTo: document.body,
    })
    await flushPromises()

    // No native browser <datalist> elements (avoids Chrome's intrusive solid dropdown arrow)
    expect(wrapper.findAll('datalist')).toHaveLength(0)

    // Only the 1 selected candidate renders as a primary active <article> card
    const activeCards = wrapper.findAll('article')
    expect(activeCards).toHaveLength(1)
    expect(activeCards[0]!.text()).toContain('测试-wodFTPD')
    expect(activeCards[0]!.text()).toContain('test@112.4.158.237:60022')

    // The 4 conflicting existing servers are collapsed by default (> 3 skipped items)
    expect(wrapper.text()).toContain('4')
    expect(wrapper.text()).not.toContain('postgres@10.0.0.4:22')

    // Expanding the skipped section reveals compact rows for the existing servers
    const expandBtn = wrapper.findAll('button').find((b) => b.text().includes('Expand to review'))
    expect(expandBtn).toBeTruthy()
    await expandBtn!.trigger('click')
    expect(wrapper.text()).toContain('postgres@10.0.0.4:22')

    // Confirming the batch sends all item decisions and renders committed outcome state
    const confirmBtn = wrapper.findAll('button').find((b) => b.text().includes('(1)'))
    expect(confirmBtn).toBeTruthy()
    await confirmBtn!.trigger('click')
    await flushPromises()

    expect(committedPayload).not.toBeNull()
    const newItemCommit = committedPayload!.items.find((i) => i.item_id === 'item-new-1')
    expect(newItemCommit?.decision).toBe('import')
    expect(newItemCommit?.group_id).toBe('nested')
    expect(newItemCommit?.group_name).toBeUndefined()
    expect(newItemCommit?.name).toBe('测试-wodFTPD')
    const skippedCommit = committedPayload!.items.find((i) => i.item_id === 'item-existing-1')
    expect(skippedCommit?.decision).toBe('skip')
  })

  it('transitions cleanly into localized expired state without leaving stale confirm controls enabled', async () => {
    establishLocalSession('csrf-onboard-expired-test')
    const sample = buildSampleDetail()
    sample.batch.expires_at = Math.floor(Date.now() / 1000) - 5

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.endsWith('/api/v1/onboarding/batches/batch-1')) {
        return json(sample)
      }
      throw new Error(`Unexpected fetch: ${url}`)
    })
    vi.stubGlobal('fetch', fetchMock)

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/onboard/:id', component: OnboardingConfirmPage, props: true },
        { path: '/applications', component: { template: '<div>Applications</div>' } },
      ],
    })
    await router.push('/onboard/batch-1')
    await router.isReady()

    const wrapper = mount(OnboardingConfirmPage, {
      props: { id: 'batch-1' },
      global: { plugins: [router] },
      attachTo: document.body,
    })
    await flushPromises()

    expect(wrapper.text()).toContain('Expired')
    expect(wrapper.text()).toContain(
      'Ask your Coding Agent to stage SSH onboarding again for a fresh confirmation link.',
    )
    expect(wrapper.text()).toContain('测试-wodFTPD')
    // Confirm & discard buttons must not be rendered once expired
    expect(wrapper.findAll('button').some((b) => b.text().includes('Confirm & verify'))).toBe(false)
    expect(wrapper.findAll('button').some((b) => b.text().includes('Discard batch'))).toBe(false)
  })

  it('renders Termius badge, hierarchical folder paths, and hardware biometric key warning', async () => {
    establishLocalSession('csrf-onboard-termius-test')
    const sample = buildSampleDetail()
    sample.groups = [
      {
        id: 'grp-nested',
        name: 'East',
        path: 'Production/East',
        depth: 2,
        application_count: 1,
        created_at: '2026-12-26T00:00:00Z',
        updated_at: '2026-12-26T00:00:00Z',
      },
    ]
    sample.batch.items.push({
      item_id: 'item-termius-hw',
      source: 'termius',
      source_name: 'Termius TouchID Bastion',
      source_group: 'Production/East',
      suggested_name: 'Termius TouchID Bastion',
      suggested_group: 'Production/East',
      host: '10.99.0.30',
      port: 22,
      user: 'secops',
      authentication: 'private_key',
      route_warnings: ['hardware_key_unexportable'],
    })

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => json(sample)),
    )

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/onboard/:id', component: OnboardingConfirmPage, props: true }],
    })
    await router.push('/onboard/batch-1')
    await router.isReady()

    const wrapper = mount(OnboardingConfirmPage, {
      props: { id: 'batch-1' },
      global: { plugins: [router] },
      attachTo: document.body,
    })
    await flushPromises()

    expect(wrapper.text()).toContain('Termius')
    expect(wrapper.text()).toContain('Production/East')
    expect(wrapper.text()).toContain('Touch ID / Windows Hello / FIDO2')
  })
})
