import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { clearWorkspaces, refreshWorkspaces } from '../../src/app/workspace'
import {
  clearSession,
  establishLocalSession,
  type ApplicationSummary,
  type Installation,
} from '../../src/lib/api'
import { buildGatewayFlowModel } from '../../src/features/overview/flow-model'
import OverviewPage from '../../src/features/overview/OverviewPage.vue'

enableAutoUnmount(afterEach)

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })

const sampleDevices: Installation[] = [
  {
    id: 'dev-1',
    version: 1,
    workspace_id: 'w1',
    workspace_slug: 'ws',
    device_name: 'MacBook Pro',
    client_name: 'codex',
    jkt: 'jkt-1',
    status: 'active',
    approved_by: { issuer: 'veilway:local', subject: 'alice' },
    created_at: 1700000000,
    last_seen_at: 1700003600,
    expires_at: null,
    revoked_at: null,
  },
  {
    id: 'dev-2',
    version: 1,
    workspace_id: 'w1',
    workspace_slug: 'ws',
    device_name: 'Workstation',
    client_name: 'cursor',
    jkt: 'jkt-2',
    status: 'active',
    approved_by: { issuer: 'veilway:local', subject: 'alice' },
    created_at: 1700000000,
    last_seen_at: null,
    expires_at: null,
    revoked_at: null,
  },
]

const sampleApps: ApplicationSummary[] = [
  {
    id: 'app-db',
    name: 'Orders MySQL',
    type_id: 'mysql-tunnel',
    operations: ['mysql.connect'],
    policy: { enabled: true, max_duration_seconds: 30 },
    config_version: 1,
    connection_state: 'connected',
    connection_sources: [{ kind: 'personal', workspace_id: 'w1' }],
  },
  {
    id: 'app-ssh',
    name: 'Prod Bastion',
    type_id: 'ssh-tunnel',
    operations: ['ssh.connect'],
    policy: { enabled: true, max_duration_seconds: 30 },
    config_version: 1,
    connection_state: 'failed',
    connection_sources: [{ kind: 'personal', workspace_id: 'w1' }],
  },
]

const sampleSessions = [
  {
    context: {
      user_id: 'u1',
      user_name: 'Alice',
      device_name: 'MacBook Pro',
      runtime_session_id: 'rs-1',
      client_type: 'codex',
      application_id: 'app-db',
      application_name: 'Orders MySQL',
      application_type: 'mysql-tunnel',
      operation: 'mysql.connect',
      connection: {
        id: 'conn-1',
        config_version: 1,
        resource_owner_user_id: 'u1',
        source: { kind: 'personal' as const, workspace_id: 'w1' },
      },
    },
    device_id: 'dev-1',
    started_at: '2026-12-14T03:00:00Z',
    established_at: '2026-12-14T03:00:00Z',
    ended_at: '2026-12-14T03:00:02Z',
    close_reason: 'client_closed',
    duration_ms: 1800,
    bytes_in: 512,
    bytes_out: 2048,
    status: 'closed' as const,
  },
]

const sampleEvents = [
  {
    id: 'evt-1',
    agent_id: 'dev-2',
    session_id: 's-2',
    tool_name: 'ssh.exec',
    contract_version: 1,
    decision_allow: false,
    mcp_request_id: 'req-1',
    status: 'denied' as const,
    error_code: 'CAPABILITY_DENIED',
    connector_ref: 'ssh',
    implementation: null,
    latency_ms: 14,
    bytes_in: 64,
    bytes_out: 0,
    occurred_at: '2026-12-14T03:05:00Z',
    context: {
      user_id: 'u1',
      user_name: 'Alice',
      device_name: 'Workstation',
      runtime_session_id: 'rs-2',
      client_type: 'cursor',
      application_id: 'app-ssh',
      application_name: 'Prod Bastion',
      application_type: 'ssh-tunnel',
      operation: 'ssh.exec',
    },
  },
]

beforeEach(() => {
  clearWorkspaces()
  establishLocalSession('test-admin')
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn(), removeItem: vi.fn() })
})

afterEach(() => {
  clearWorkspaces()
  clearSession()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('buildGatewayFlowModel', () => {
  it('links devices and services through real traffic without fabricating idle activity', () => {
    const model = buildGatewayFlowModel({
      installations: sampleDevices,
      applications: sampleApps,
      sessions: sampleSessions,
      events: sampleEvents,
      latencies: { 'app-db': 18 },
    })

    expect(model.summary).toMatchObject({
      activeDevices: 2,
      totalApplications: 2,
      healthyApplications: 1,
      failedApplications: 1,
      totalTraffic: 2,
      errorTraffic: 1,
      bytesTotal: 2624,
      hasTraffic: true,
    })

    const mac = model.devices.find((d) => d.id === 'dev-1')!
    const workstation = model.devices.find((d) => d.id === 'dev-2')!
    expect(mac.tone).toBe('active')
    expect(mac.connectedServiceIds).toEqual(['app-db'])
    expect(workstation.tone).toBe('danger')
    expect(workstation.connectedServiceIds).toEqual(['app-ssh'])

    const mysql = model.services.find((s) => s.id === 'app-db')!
    const bastion = model.services.find((s) => s.id === 'app-ssh')!
    expect(mysql.tone).toBe('active')
    expect(mysql.latencyMs).toBe(18)
    expect(mysql.connectionCommand).toBe('veilway tunnel app-db')
    expect(bastion.tone).toBe('danger')
    expect(model.recentActivity).toHaveLength(2)
  })

  it('distinguishes partial denials and reachable services with historical errors from full failures, and reconciles overflow counts', () => {
    const extraApps: ApplicationSummary[] = Array.from({ length: 7 }, (_, idx) => ({
      id: `app-extra-${idx}`,
      name: `Service ${idx + 1}`,
      type_id: 'ssh-tunnel',
      operations: ['ssh.connect'],
      policy: { enabled: true, max_duration_seconds: 30 },
      config_version: 1,
      connection_state: idx === 6 ? 'failed' : 'connected',
      connection_sources: [{ kind: 'personal', workspace_id: 'w1' }],
    }))
    // Give 6 distinct services traffic so the 6th (and a failed 7th) sit inside the overflow bucket
    const mixedSessions = [
      ...sampleSessions,
      ...Array.from({ length: 5 }, (_, idx) => ({
        ...sampleSessions[0],
        context: {
          ...sampleSessions[0].context,
          application_id: `app-extra-${idx}`,
          application_name: `Service ${idx + 1}`,
          connection: { ...sampleSessions[0].context.connection, id: `conn-extra-${idx}` },
        },
      })),
    ]
    const mixedEvents = [
      // Partial denial from dev-1 against healthy app-db (18ms reachable)
      {
        ...sampleEvents[0],
        id: 'evt-partial',
        agent_id: 'dev-1',
        context: {
          ...sampleEvents[0].context,
          device_name: 'MacBook Pro',
          application_id: 'app-db',
          application_name: 'Orders MySQL',
        },
      },
    ]
    const model = buildGatewayFlowModel({
      installations: [sampleDevices[0]],
      applications: [...sampleApps, ...extraApps],
      sessions: mixedSessions,
      events: mixedEvents,
      latencies: { 'app-db': 18, 'app-extra-0': 1 },
    })

    // dev-1 has 6 allowed sessions + 1 denied event -> warning (not fully blocked danger)
    const mac = model.devices.find((d) => d.id === 'dev-1')!
    expect(mac.trafficCount).toBe(7)
    expect(mac.deniedCount).toBe(1)
    expect(mac.tone).toBe('warning')

    // app-db is reachable (18ms) with 1 error -> warning (not unreachable danger)
    const mysql = model.services.find((s) => s.id === 'app-db')!
    expect(mysql.latencyMs).toBe(18)
    expect(mysql.tone).toBe('warning')

    // Visible (5) + overflow (4) = 9 apps total; overflow reconciles hidden traffic & failures
    expect(model.services).toHaveLength(5)
    expect(model.overflowServices).toBe(4)
    expect(model.overflowServicesTraffic).toBeGreaterThanOrEqual(1)
    expect(model.overflowServicesFailed).toBeGreaterThanOrEqual(1)
    const visibleTraffic = model.services.reduce((sum, s) => sum + s.trafficCount, 0)
    expect(visibleTraffic + model.overflowServicesTraffic).toBe(model.summary.totalTraffic)
  })

  it('excludes successful unbound catalog discovery queries while preserving unbound denials', () => {
    const model = buildGatewayFlowModel({
      installations: [sampleDevices[0]],
      applications: [sampleApps[0]],
      sessions: sampleSessions,
      events: [
        {
          id: 'evt-catalog-ok',
          agent_id: 'dev-1',
          session_id: 's-cat-1',
          tool_name: 'applications.list',
          contract_version: 1,
          decision_allow: true,
          mcp_request_id: 'req-cat-1',
          status: 'success',
          error_code: null,
          connector_ref: null,
          implementation: null,
          latency_ms: 4,
          bytes_in: 32,
          bytes_out: 256,
          occurred_at: '2026-12-14T03:01:00Z',
          context: {
            user_id: 'u1',
            user_name: 'Alice',
            device_name: 'MacBook Pro',
            runtime_session_id: 'rs-1',
            client_type: 'codex',
            application_id: null,
            application_name: null,
            operation: null,
          },
        },
        {
          id: 'evt-catalog-denied',
          agent_id: 'dev-1',
          session_id: 's-cat-2',
          tool_name: 'applications.list',
          contract_version: 1,
          decision_allow: false,
          mcp_request_id: 'req-cat-2',
          status: 'denied',
          error_code: 'TOKEN_REVOKED',
          connector_ref: null,
          implementation: null,
          latency_ms: 2,
          bytes_in: 32,
          bytes_out: 0,
          occurred_at: '2026-12-14T03:02:00Z',
          context: {
            user_id: 'u1',
            user_name: 'Alice',
            device_name: 'MacBook Pro',
            runtime_session_id: 'rs-1',
            client_type: 'codex',
            application_id: null,
            application_name: null,
            operation: null,
          },
        },
      ],
      latencies: { 'app-db': 18 },
    })

    // Only the real connection session + the unbound denial count; successful applications.list does not inflate counts
    expect(model.summary.totalTraffic).toBe(2)
    expect(model.summary.deniedTraffic).toBe(1)
    expect(model.devices[0].trafficCount).toBe(2)
    expect(model.services[0].trafficCount).toBe(1)
  })

  it('deduplicates applications and devices across personal and shared scopes while merging traffic and retaining scope attribution', () => {
    const sharedCopyOfDb: ApplicationSummary = {
      ...sampleApps[0],
      shared: true,
      connection_sources: [
        {
          kind: 'shared',
          share_id: 'share-corp-db',
          workspace_id: 'w-corp',
          workspace_slug: 'w-corp',
          workspace_name: '公司',
        },
      ],
    }
    const model = buildGatewayFlowModel({
      installations: [sampleDevices[0], { ...sampleDevices[0], last_seen_at: 1800000000 }],
      applications: [sampleApps[0], sharedCopyOfDb],
      sessions: [
        {
          ...sampleSessions[0],
          bytes_in: 100,
          bytes_out: 400,
          scopeLabel: 'Personal',
        },
        {
          ...sampleSessions[0],
          started_at: '2026-12-14T03:04:00Z',
          bytes_in: 200,
          bytes_out: 800,
          scopeLabel: '公司',
          context: {
            ...sampleSessions[0].context,
            connection: {
              id: 'conn-corp-1',
              config_version: 1,
              resource_owner_user_id: 'u1',
              source: {
                kind: 'shared',
                share_id: 'share-corp-db',
                workspace_id: 'w-corp',
                workspace_slug: 'w-corp',
                workspace_name: '公司',
              },
            },
          },
        },
      ],
      events: [
        {
          ...sampleEvents[0],
          id: 'evt-corp-denied',
          agent_id: 'dev-1',
          bytes_in: 50,
          bytes_out: 0,
          occurred_at: '2026-12-14T03:06:00Z',
          scopeLabel: '公司',
          context: {
            ...sampleEvents[0].context,
            device_name: 'MacBook Pro',
            application_id: 'app-db',
            application_name: 'Orders MySQL',
          },
        },
      ],
      latencies: { 'app-db': 18 },
    })

    expect(model.summary).toMatchObject({
      activeDevices: 1,
      totalApplications: 1,
      healthyApplications: 1,
      failedApplications: 0,
      totalTraffic: 3,
      errorTraffic: 1,
      deniedTraffic: 1,
      bytesTotal: 1550,
    })

    const db = model.services[0]
    expect(db.id).toBe('app-db')
    expect(db.shared).toBe(false)
    expect(db.connectionCommand).toBe('veilway tunnel app-db')
    expect(db.trafficCount).toBe(3)
    expect(db.bytesTotal).toBe(1550)
    expect(model.devices[0].lastSeenAt).toBe(1800000000)
    expect(model.recentActivity.map((item) => item.scopeLabel)).toEqual([
      '公司',
      '公司',
      'Personal',
    ])
  })

  it('keeps distinct devices separate by device ID even when two users share the same device display name', () => {
    const model = buildGatewayFlowModel({
      installations: [sampleDevices[0]], // dev-1 named "MacBook Pro"
      applications: [sampleApps[0]],
      sessions: [
        sampleSessions[0], // dev-1 ("MacBook Pro")
        {
          ...sampleSessions[0],
          device_id: 'dev-teammate-99',
          started_at: '2026-12-14T03:08:00Z',
          context: {
            ...sampleSessions[0].context,
            user_id: 'u-2',
            user_name: 'Bob',
            device_name: 'MacBook Pro',
            connection: {
              ...sampleSessions[0].context.connection,
              id: 'conn-teammate-99',
            },
          },
        },
      ],
      events: [],
      latencies: {},
    })

    expect(model.allDevicesCount).toBe(2)
    expect(model.devices.map((d) => d.id).sort()).toEqual(['dev-1', 'dev-teammate-99'])
    expect(model.devices.find((d) => d.id === 'dev-1')?.trafficCount).toBe(1)
    expect(model.devices.find((d) => d.id === 'dev-teammate-99')?.trafficCount).toBe(1)
  })
})

describe('OverviewPage', () => {
  async function mountOverview(empty = false) {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (path: string) => {
        if (path === '/api/v1/workspaces')
          return json([{ id: 'w1', slug: 'ws', display_name: 'Personal', role: 'owner' }])
        if (path.endsWith('/installations')) return json(empty ? [] : sampleDevices)
        if (path.endsWith('/applications')) return json(empty ? [] : sampleApps)
        if (path.includes('/connection-sessions')) return json(empty ? [] : sampleSessions)
        if (path.includes('/audit-events'))
          return json(empty ? { events: [], total: 0 } : { events: sampleEvents, total: 1 })
        if (path.startsWith('/api/v1/live-feed/stream'))
          return new Response(': connected\n\n', {
            status: 200,
            headers: { 'content-type': 'text/event-stream' },
          })
        if (path.startsWith('/api/v1/live-feed')) return json({ items: [] })
        if (path.endsWith('/applications/latencies')) return json(empty ? {} : { 'app-db': 18 })
        throw new Error(`Unexpected request ${path}`)
      }),
    )
    await refreshWorkspaces()
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/overview', component: OverviewPage },
        { path: '/applications', component: { template: '<div />' } },
        { path: '/applications/new', component: { template: '<div />' } },
        { path: '/agents', component: { template: '<div />' } },
        { path: '/devices', component: { template: '<div />' } },
        { path: '/activity', component: { template: '<div />' } },
        { path: '/workspaces', component: { template: '<div />' } },
      ],
    })
    await router.push('/overview')
    const wrapper = mount(OverviewPage, { global: { plugins: [router] } })
    await flushPromises()
    return wrapper
  }

  it('renders the interactive Devices -> Veilway -> Services flow and filters traffic on node selection', async () => {
    const wrapper = await mountOverview(false)
    expect(wrapper.get('h1').text()).toBe('Overview')
    expect(wrapper.findAll('[data-flow-device]')).toHaveLength(2)
    expect(wrapper.findAll('[data-flow-service]')).toHaveLength(2)
    expect(wrapper.text()).toContain('Orders MySQL')
    expect(wrapper.text()).toContain('Prod Bastion')
    expect(wrapper.text()).toContain('18 ms')
    // Recent traffic scales session duration (1800 ms -> 1.8 s) and bytes (2560 B -> 2.5 KB)
    expect(wrapper.text()).toContain('1.8 s')
    expect(wrapper.text()).toContain('2.5 KB')
    expect(wrapper.text()).not.toContain('1800 ms')

    // Click MacBook Pro -> focuses only its traffic and opens the device inspector.
    const macButton = wrapper
      .findAll('[data-flow-device]')
      .find((btn) => btn.text().includes('MacBook Pro'))!
    await macButton.trigger('click')
    expect(wrapper.text()).toContain('Focusing: MacBook Pro')
    expect(wrapper.text()).toContain('1 services reached')

    // Click center Veilway hub -> icon-only hub carries accessible label without redundant text and resets focus.
    const gatewayHub = wrapper.get('[data-flow-gateway]')
    expect(gatewayHub.text()).not.toContain('Veilway')
    expect(gatewayHub.attributes('aria-label')).toBe('Reset flow filter')
    await gatewayHub.trigger('click')
    expect(gatewayHub.attributes('aria-label')).toBe('Veilway')
    expect(wrapper.text()).not.toContain('Focusing: MacBook Pro')

    // Click Orders MySQL -> shows service inspector with tunnel copy action.
    const dbButton = wrapper
      .findAll('[data-flow-service]')
      .find((btn) => btn.text().includes('Orders MySQL'))!
    await dbButton.trigger('click')
    expect(wrapper.text()).toContain('Copy command')
  })

  it('shows guided onboarding nodes in the topology when no devices or applications exist yet', async () => {
    const wrapper = await mountOverview(true)
    expect(wrapper.text()).toContain('Connect a device')
    expect(wrapper.text()).toContain('Add an application')
    expect(wrapper.text()).toContain('Ready to connect')
  })

  it('labels shared spaces concisely in the scope selector and only appends short IDs on duplicate names', async () => {
    const uniqueId = '01a27dc7-d6aa-771f-9e4c-62bfd1e78d1d'
    const dupFirstId = '019b2f4a-1111-7000-8000-000000001111'
    const dupSecondId = '019b2f4b-2222-7000-8000-000000002222'
    vi.stubGlobal(
      'fetch',
      vi.fn(async (path: string) => {
        if (path === '/api/v1/workspaces') {
          return json([
            { id: 'w-personal', slug: 'ws-u1', display_name: 'Personal', role: 'owner' },
            { id: uniqueId, slug: uniqueId, display_name: 'Finance', role: 'owner' },
            { id: dupFirstId, slug: dupFirstId, display_name: '公司', role: 'owner' },
            { id: dupSecondId, slug: dupSecondId, display_name: '公司', role: 'member' },
          ])
        }
        if (path.endsWith('/installations')) return json([])
        if (path.endsWith('/applications')) return json([])
        if (path.includes('/connection-sessions')) return json([])
        if (path.includes('/audit-events')) return json({ events: [], total: 0 })
        if (path.startsWith('/api/v1/live-feed/stream'))
          return new Response(': connected\n\n', {
            status: 200,
            headers: { 'content-type': 'text/event-stream' },
          })
        if (path.startsWith('/api/v1/live-feed')) return json({ items: [] })
        if (path.endsWith('/applications/latencies')) return json({})
        throw new Error(`Unexpected request ${path}`)
      }),
    )
    await refreshWorkspaces()
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/overview', component: OverviewPage }],
    })
    await router.push('/overview')
    const wrapper = mount(OverviewPage, { global: { plugins: [router] } })
    await flushPromises()

    await wrapper.get('button[aria-label="Scope"]').trigger('click')
    const listboxText = wrapper.get('[role="listbox"]').text()

    expect(listboxText).toContain('Personal applications')
    expect(listboxText).toContain('Finance')
    expect(listboxText).not.toContain(uniqueId)
    expect(listboxText).not.toContain('01a27dc7…8d1d')
    expect(listboxText).toContain('Shared space · 019b2f4a…1111')
    expect(listboxText).toContain('Shared space · 019b2f4b…2222')
  })

  it('defaults to All scopes across personal and shared spaces, shows row scope labels only in All scopes, and carries scope to Logs', async () => {
    const corpSlug = '019b2f4a-1111-7000-8000-000000001111'
    const sharedAppInCorp: ApplicationSummary = {
      ...sampleApps[0],
      shared: true,
      connection_sources: [
        {
          kind: 'shared',
          share_id: 'share-corp-1',
          workspace_id: corpSlug,
          workspace_slug: corpSlug,
          workspace_name: '公司',
        },
      ],
    }
    const corpSession = {
      ...sampleSessions[0],
      started_at: '2026-12-14T03:10:00Z',
      bytes_in: 300,
      bytes_out: 700,
      context: {
        ...sampleSessions[0].context,
        user_name: 'Bob',
        connection: {
          id: 'conn-corp-99',
          config_version: 1,
          resource_owner_user_id: 'u1',
          source: {
            kind: 'shared',
            share_id: 'share-corp-1',
            workspace_id: corpSlug,
            workspace_name: '公司',
          },
        },
      },
    }

    const latencyCalls: string[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (path: string) => {
        if (path === '/api/v1/workspaces') {
          return json([
            { id: 'w1', slug: 'ws-u1', display_name: 'Personal', role: 'owner' },
            { id: corpSlug, slug: corpSlug, display_name: '公司', role: 'member' },
          ])
        }
        if (path === '/api/v1/workspaces/ws-u1/installations') return json([sampleDevices[0]])
        if (path === `/api/v1/workspaces/${corpSlug}/installations`) return json([])
        if (path === '/api/v1/workspaces/ws-u1/applications') return json([sampleApps[0]])
        if (path === `/api/v1/workspaces/${corpSlug}/applications`) return json([sharedAppInCorp])
        if (path.startsWith('/api/v1/workspaces/ws-u1/connection-sessions'))
          return json(sampleSessions)
        if (path.startsWith(`/api/v1/workspaces/${corpSlug}/connection-sessions`))
          return json([corpSession])
        if (path.startsWith('/api/v1/workspaces/ws-u1/audit-events'))
          return json({ events: [], total: 0 })
        if (path.startsWith(`/api/v1/workspaces/${corpSlug}/audit-events`))
          return json({ events: [], total: 0 })
        if (path.startsWith('/api/v1/live-feed/stream'))
          return new Response(': connected\n\n', {
            status: 200,
            headers: { 'content-type': 'text/event-stream' },
          })
        if (path.startsWith('/api/v1/live-feed')) return json({ items: [] })
        if (path.endsWith('/applications/latencies')) {
          latencyCalls.push(path)
          return json({ 'app-db': 12 })
        }
        throw new Error(`Unexpected request ${path}`)
      }),
    )
    await refreshWorkspaces()
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/overview', component: OverviewPage },
        { path: '/activity', component: { template: '<div />' } },
        { path: '/applications/new', component: { template: '<div />' } },
      ],
    })
    await router.push('/overview')
    const wrapper = mount(OverviewPage, { global: { plugins: [router] } })
    await flushPromises()

    // Defaults to All scopes and deduplicates Orders MySQL across personal + 公司
    const scopeTrigger = wrapper.get('button[aria-label="Scope"]')
    expect(scopeTrigger.text()).toContain('All scopes')
    expect(wrapper.findAll('[data-flow-service]')).toHaveLength(1)
    expect(latencyCalls).toEqual(['/api/v1/workspaces/ws-u1/applications/latencies'])

    // Recent traffic rows include scope attribution under All scopes
    const rows = wrapper.findAll('.audit-stream-row')
    expect(rows).toHaveLength(2)
    expect(rows[0].text()).toContain('公司')
    expect(rows[1].text()).toContain('Personal')

    const logsLink = wrapper.findAll('a').find((link) => link.text().includes('View all logs'))!
    expect(logsLink.attributes('href')).toBe('/activity?scope=all')

    // Switch to single scope 公司 -> hides per-row scope attribution and carries scope to Logs link
    await scopeTrigger.trigger('click')
    const corpOption = wrapper
      .findAll('[role="option"]')
      .find((opt) => opt.text().includes('公司'))!
    await corpOption.trigger('click')
    await flushPromises()

    const singleScopeRows = wrapper.findAll('.audit-stream-row')
    expect(singleScopeRows).toHaveLength(1)
    expect(singleScopeRows[0].text()).not.toContain('· 公司')
    const updatedLogsLink = wrapper
      .findAll('a')
      .find((link) => link.text().includes('View all logs'))!
    expect(updatedLogsLink.attributes('href')).toBe(`/activity?scope=${corpSlug}`)
  })

  it('hydrates Live Activity Feed with three-state badges, buffers live SSE events on hover, and opens session timeline modal in place', async () => {
    HTMLDialogElement.prototype.showModal = function () {
      this.setAttribute('open', '')
    }
    HTMLDialogElement.prototype.close = function () {
      this.removeAttribute('open')
    }

    const encoder = new TextEncoder()
    let pushSseChunk!: (chunk: string) => void
    let closeSse!: () => void
    const sseStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(': connected\n\n'))
        pushSseChunk = (chunk: string) => controller.enqueue(encoder.encode(chunk))
        closeSse = () => controller.close()
      },
    })

    const initialLiveItems = [
      {
        id: 'act:conn-1:3',
        workspace_id: 'w1',
        workspace_slug: 'ws',
        source_kind: 'protocol_activity',
        occurred_at_ms: 1700003603000,
        protocol: 'ssh',
        operation_kind: 'ssh_subsystem',
        summary: 'sftp',
        truncated: false,
        tone: 'blocked',
        badge_label: 'blocked · sftp disabled',
        latency_ms: 1,
        device_id: 'dev-1',
        device_label: 'MacBook Pro',
        client_type: 'codex',
        application_id: 'app-ssh',
        application_name: 'Prod Bastion',
        session_id: 'conn-1',
        activity_seq: 3,
      },
      {
        id: 'act:conn-1:2',
        workspace_id: 'w1',
        workspace_slug: 'ws',
        source_kind: 'protocol_activity',
        occurred_at_ms: 1700003602000,
        protocol: 'mysql',
        operation_kind: 'query',
        summary: 'SELECT * FROM missing_orders',
        truncated: false,
        tone: 'error',
        badge_label: 'sql 1146',
        latency_ms: 4,
        device_id: 'dev-1',
        device_label: 'MacBook Pro',
        client_type: 'codex',
        application_id: 'app-db',
        application_name: 'Orders MySQL',
        session_id: 'conn-1',
        activity_seq: 2,
      },
      {
        id: 'act:conn-1:1',
        workspace_id: 'w1',
        workspace_slug: 'ws',
        source_kind: 'protocol_activity',
        occurred_at_ms: 1700003601000,
        protocol: 'mysql',
        operation_kind: 'query',
        summary: 'SELECT id, status FROM orders WHERE id = 42',
        truncated: false,
        tone: 'ok',
        badge_label: 'ok',
        latency_ms: 2,
        device_id: 'dev-1',
        device_label: 'MacBook Pro',
        client_type: 'codex',
        application_id: 'app-db',
        application_name: 'Orders MySQL',
        session_id: 'conn-1',
        activity_seq: 1,
      },
    ]

    vi.stubGlobal(
      'fetch',
      vi.fn(async (path: string) => {
        if (path === '/api/v1/workspaces')
          return json([{ id: 'w1', slug: 'ws', display_name: 'Personal', role: 'owner' }])
        if (path.endsWith('/installations')) return json(sampleDevices)
        if (path.endsWith('/applications')) return json(sampleApps)
        if (path === '/api/v1/workspaces/ws/connection-sessions/conn-1')
          return json({
            ...sampleSessions[0],
            protocol: 'mysql',
            activity_count: 2,
            dropped_events: 0,
            observer_degraded: false,
            has_recording: false,
            recording_bytes: 0,
            recordings: [],
          })
        if (path.startsWith('/api/v1/workspaces/ws/connection-sessions/conn-1/activities'))
          return json({
            session_id: 'conn-1',
            total: 2,
            offset: 0,
            limit: 200,
            expires_at: 1800000000,
            events: [
              {
                seq: 1,
                occurred_at_ms: 1700003601000,
                protocol: 'mysql',
                kind: 'mysql_query',
                sql: 'SELECT id, status FROM orders WHERE id = 42',
                truncated: false,
                status: 'ok',
                latency_ms: 2,
              },
              {
                seq: 2,
                occurred_at_ms: 1700003602000,
                protocol: 'mysql',
                kind: 'mysql_query',
                sql: 'SELECT * FROM missing_orders',
                truncated: false,
                status: 'error',
                error_code: 1146,
                error_message: "Table 'shop.missing_orders' doesn't exist",
                latency_ms: 4,
              },
            ],
          })
        if (path.includes('/connection-sessions')) return json(sampleSessions)
        if (path.includes('/audit-events')) return json({ events: [], total: 0 })
        if (path.startsWith('/api/v1/live-feed/stream'))
          return new Response(sseStream, {
            status: 200,
            headers: { 'content-type': 'text/event-stream' },
          })
        if (path.startsWith('/api/v1/live-feed')) return json({ items: initialLiveItems })
        if (path.endsWith('/applications/latencies')) return json({ 'app-db': 18 })
        throw new Error(`Unexpected request ${path}`)
      }),
    )

    await refreshWorkspaces()
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/overview', component: OverviewPage },
        { path: '/activity', component: { template: '<div />' } },
      ],
    })
    await router.push('/overview')
    const wrapper = mount(OverviewPage, {
      attachTo: document.body,
      global: { plugins: [router], stubs: { teleport: true } },
    })
    await flushPromises()

    // 1. Hydrated 3-state badges (ok / error / blocked)
    expect(wrapper.text()).toContain('SELECT id, status FROM orders WHERE id = 42')
    expect(wrapper.get('[data-feed-tone="ok"]').text()).toContain('ok')
    expect(wrapper.get('[data-feed-tone="error"]').text()).toContain('sql 1146')
    expect(wrapper.get('[data-feed-tone="blocked"]').text()).toContain('blocked · sftp disabled')

    // Issues only filter keeps blocked + error, hides ok
    const issuesBtn = wrapper
      .findAll('.segmented-option')
      .find((btn) => btn.text().includes('Issues only'))!
    await issuesBtn.trigger('click')
    expect(wrapper.findAll('.audit-stream-row')).toHaveLength(2)
    const allBtn = wrapper.findAll('.segmented-option').find((btn) => btn.text() === 'All')!
    await allBtn.trigger('click')
    expect(wrapper.findAll('.audit-stream-row')).toHaveLength(3)

    // 2. Hover-pause buffers incoming SSE events without jumping rows until resumed
    const streamList = wrapper.get('[data-testid="live-feed-stream"]')
    await streamList.trigger('mouseenter')
    pushSseChunk(
      `event: activity\ndata: ${JSON.stringify({
        id: 'act:conn-1:4',
        workspace_id: 'w1',
        workspace_slug: 'ws',
        source_kind: 'protocol_activity',
        occurred_at_ms: 1700003604000,
        protocol: 'redis',
        operation_kind: 'command',
        summary: 'GET session:99',
        truncated: false,
        tone: 'ok',
        badge_label: 'ok',
        latency_ms: 1,
        device_id: 'dev-1',
        device_label: 'MacBook Pro',
        client_type: 'codex',
        application_id: 'app-db',
        application_name: 'Orders MySQL',
        session_id: 'conn-1',
        activity_seq: 4,
      })}\n\n`,
    )
    pushSseChunk('event: lagged\ndata: {"skipped":7}\n\n')
    await flushPromises()

    // While hovered, GET session:99 is buffered, not yet rendered in rows!
    expect(wrapper.findAll('.audit-stream-row')).toHaveLength(3)
    expect(wrapper.text()).not.toContain('GET session:99')
    const resumeBanner = wrapper.get('[data-testid="live-feed-buffered-banner"]')
    expect(resumeBanner.text()).toContain('1')
    expect(wrapper.text()).toContain('7')

    await resumeBanner.trigger('click')
    await flushPromises()
    expect(wrapper.findAll('.audit-stream-row')).toHaveLength(4)
    expect(wrapper.findAll('.audit-stream-row')[0].text()).toContain('GET session:99')

    // 3. Click SQL error row -> opens ConnectionSessionDetailModal in-place without leaving /overview
    const errRow = wrapper
      .findAll('.audit-stream-row')
      .find((row) => row.text().includes('missing_orders'))!
    await errRow.trigger('click')
    await flushPromises()

    expect(router.currentRoute.value.path).toBe('/overview')
    expect(wrapper.text()).toContain('Activity timeline')
    expect(wrapper.text()).toContain("Table 'shop.missing_orders' doesn't exist")
    expect(wrapper.find('[data-highlighted-seq="2"]').exists()).toBe(true)

    closeSse()
  })

  it('prefers recent_client_types over legacy enrollment client_name on overview device nodes', () => {
    const model = buildGatewayFlowModel({
      installations: [
        {
          ...sampleDevices[0],
          device_name: 'bentelideMac-mini.local',
          client_name: 'mcp',
          recent_client_types: ['antigravity', 'workbuddy'],
        },
      ],
      applications: [],
      latencies: {},
      sessions: [],
      events: [],
      nowMs: 1700003600000,
    })

    expect(model.devices).toHaveLength(1)
    expect(model.devices[0].clientLabel).toBe('Antigravity · WorkBuddy')
  })
})
