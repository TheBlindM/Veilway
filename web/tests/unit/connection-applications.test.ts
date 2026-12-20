import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import ApplicationsPage from '../../src/features/applications/ApplicationsPage.vue'
import {
  api,
  clearSession,
  establishOidcSession,
  type ApplicationDetail,
  type ApplicationSummary,
  type ApplicationTypeView,
  type SshConsoleApplication,
} from '../../src/lib/api'
import ApplicationModal from '../../src/features/applications/ApplicationModal.vue'
import BaseSegmented from '../../src/components/base/BaseSegmented.vue'
import BaseSwitch from '../../src/components/base/BaseSwitch.vue'
import BaseInput from '../../src/components/base/BaseInput.vue'
import BaseSelect from '../../src/components/base/BaseSelect.vue'
import { clearWorkspaces, refreshWorkspaces } from '../../src/app/workspace'
import { discoverAuthentication } from '../../src/lib/auth-session'

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })
type Responder = (path: string, init?: RequestInit) => Response | undefined

beforeEach(() => {
  clearWorkspaces()
  establishOidcSession('test-admin')
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn(), removeItem: vi.fn() })
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
})
afterEach(() => {
  clearWorkspaces()
  clearSession()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  vi.resetModules()
})

/**
 * Mount the Applications page against a routed fetch stub. The workspace and
 * the endpoints every workspace page needs are answered here; a test only
 * supplies the application-specific responses.
 */
async function mountPageWithRouter(responder: Responder) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET'
      const response = responder(path, init)
      if (response) return response
      if (path === '/api/v1/workspaces' && method === 'GET')
        return json([{ id: 'w1', slug: 'kv', display_name: 'KV' }])
      if (path.endsWith('/application-groups') && method === 'GET') return json([])
      if (path.endsWith('/ssh-console')) return json([])
      if ((path.endsWith('/mysql-targets') || path.endsWith('/redis-targets')) && method === 'GET')
        return json([])
      if (path.endsWith('/credentials') && method === 'GET') return json([])
      if (path.endsWith('/ssh-connection-proposals') && method === 'GET')
        return json({ proposals: [] })
      if (path.endsWith('/members') && method === 'GET') return json([])
      throw new Error(`Unexpected API request ${method} ${path}`)
    }),
  )
  await refreshWorkspaces()
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:pathMatch(.*)*', component: ApplicationsPage }],
  })
  await router.push('/applications')
  const wrapper = mount(ApplicationsPage, { global: { plugins: [router] } })
  await flushPromises()
  return { wrapper, router }
}
async function mountPage(responder: Responder) {
  return (await mountPageWithRouter(responder)).wrapper
}

async function openActions(wrapper: VueWrapper, name = 'kv-app') {
  const trigger = wrapper.find(`button[aria-label="More actions for ${name}"]`)
  if (!trigger.exists()) return false
  await trigger.trigger('click')
  return true
}

function kvType(): ApplicationTypeView {
  return {
    type_id: 'org.example.kv/cache',
    display_name: 'Example cache',

    declaration: {
      id: 'org.example.kv/cache',
      display_name: 'Example cache',
      config_schema_version: 2,
      config_schema: {
        type: 'object',
        additionalProperties: false,
        properties: { host: { type: 'string' }, port: { type: 'integer' } },
        required: ['host', 'port'],
      },
      credential_slots: [
        {
          alias: 'client',
          accepted_kinds: ['token'],
          required: true,
          display_name: 'Client token',
        },
      ],
      network_slots: [
        { alias: 'primary', transport: 'tcp', host_pointer: '/host', port_pointer: '/port' },
      ],
      connection_check: { action: 'kv.check', timeout_ms: 5000 },
      operations: [
        { id: 'kv.read', action: 'kv.read', contract_version: 1 },
        { id: 'kv.write', action: 'kv.write', contract_version: 1 },
      ],
      ui: { field_order: ['host', 'port'] },
    },
  }
}
function connectionSummary(overrides: Partial<ApplicationSummary> = {}): ApplicationSummary {
  return {
    id: 'app-1',
    name: 'kv-app',
    type_id: 'org.example.kv/cache',
    operations: ['kv.read', 'kv.write'],
    policy: { enabled: true, max_duration_seconds: 30 },

    config_version: 1,
    connection_state: 'connected',
    ...overrides,
  }
}
function connectionDetail(overrides: Partial<ApplicationDetail> = {}): ApplicationDetail {
  return {
    id: 'app-1',
    name: 'kv-app',

    type_id: 'org.example.kv/cache',

    config_schema_version: 1,
    config: { host: '127.0.0.1', port: 7000 },
    credential_bindings: { client: { credential_ref: 'cred_1', kind: 'token' } },
    network_bindings: { primary: { transport: 'tcp', host: '127.0.0.1', port: 7000 } },
    operations: ['kv.read', 'kv.write'],
    policy: { enabled: true, max_duration_seconds: 30 },
    config_version: 1,
    connection_state: {
      state: 'connected',
      checked_config_version: 1,
      checked_at: '2026-01-01T00:00:00Z',
    },
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    ...overrides,
  }
}
const nativeSsh: SshConsoleApplication = {
  id: 'ssh-1',
  name: 'legacy-server',
  host: 'legacy.example.test',
  port: 22,
  user: 'developer',
  authentication: 'private_key',
  credential_ref: 'cred_shared',
  host_key_sha256: '',
  image_repo_allowlist: [],
  connection_route: { proxy: null, jump_hosts: [] },
  console_state: {
    version: 1,
    phase: 'ready',
    check_status: 'passed',
    fingerprint: '',
    checked_at: null,
    error: null,
  },
}
/** The compatibility projection the directory returns for a native SSH target. */
const nativeSummary: ApplicationSummary = {
  id: 'ssh-1',
  name: 'legacy-server',
  type_id: 'ssh',
  operations: ['ssh.exec'],
  policy: { enabled: true, max_duration_seconds: 30 },

  config_version: 1,
  connection_state: 'migrated',
}

it('shows the ordered route on the list without editing and hides shared configuration', async () => {
  const route = {
    proxy: { url: 'https://user:secret@proxy.test:8443/private?token=hidden' },
    jump_hosts: [
      {
        endpoint: { host: 'jump.test', port: 22 },
        user: 'deploy',
        credential_ref: 'cred_private',
        authentication: 'private_key',
        host_key_sha256: '',
      },
    ],
  }
  const wrapper = await mountPage((path) => {
    if (path === '/api/v1/application-types') return json([kvType()])
    if (path.endsWith('/applications'))
      return json([
        connectionSummary(),
        connectionSummary({ id: 'shared', name: 'Shared cache', shared: true }),
      ])
    if (path.endsWith('/applications/app-1'))
      return json(
        connectionDetail({
          config: { host: 'target.test', port: 7000, route: JSON.stringify(route) },
        }),
      )
    if (path.endsWith('/applications/shared'))
      return json(
        connectionDetail({
          id: 'shared',
          config: {},
          credential_bindings: {},
          network_bindings: {},
        }),
      )
  })
  const summary = wrapper.get('.application-route-summary')
  expect(summary.get('summary').text()).toContain('Proxy + 1 SSH jumps')
  ;(summary.element as HTMLDetailsElement).open = true
  await summary.trigger('toggle')
  const steps = summary.findAll('li').map((item) => item.text())
  expect(steps).toHaveLength(4)
  expect(steps[1]).toContain('https://proxy.test:8443')
  expect(steps[2]).toContain('deploy@jump.test:22')
  expect(steps[3]).toContain('target.test:7000')
  expect(wrapper.text()).toContain('Route managed by owner')
  expect(wrapper.text()).not.toContain('secret')
  expect(wrapper.text()).not.toContain('cred_private')
  expect(wrapper.text()).not.toContain('token=hidden')
  expect(wrapper.findComponent(ApplicationModal).exists()).toBe(false)
  wrapper.unmount()
})

it.each(['member', 'editor'] as const)(
  'only offers connection checks when the %s may edit',
  async (role) => {
    const wrapper = await mountPage((path) => {
      if (path === '/api/v1/auth/config')
        return json({ mode: 'local', needs_setup: false, login_url: null })
      if (path === '/api/v1/auth/session')
        return json({
          mode: 'local',
          authenticated: true,
          user: {
            id: 'teammate',
            issuer: 'veilway:local',
            subject: 'teammate',
            display_name: 'Teammate',
            role: 'user',
          },
          csrf_token: 'qa-csrf',
          expires_at: '2099-01-01T00:00:00Z',
        })
      if (path === '/api/v1/workspaces')
        return json([{ id: 'w1', slug: 'kv', display_name: 'KV', role }])
      if (path === '/api/v1/application-types') return json([kvType()])
      if (path.endsWith('/applications')) return json([connectionSummary()])
      if (path.endsWith('/applications/app-1')) return json(connectionDetail())
      return undefined
    })
    await discoverAuthentication(true)
    await flushPromises()
    expect(wrapper.text()).toContain('kv-app')
    expect(await openActions(wrapper)).toBe(role === 'editor')
    const labels = wrapper.findAll('button').map((button) => button.text())
    expect(labels.includes('Connection check')).toBe(role === 'editor')
    expect(labels.includes('Edit')).toBe(role === 'editor')
    expect(wrapper.text().includes('127.0.0.1:7000')).toBe(role === 'editor')
    wrapper.unmount()
  },
)

it('initializes an already-open edit modal and preserves objects and false booleans', async () => {
  const type: ApplicationTypeView = {
    type_id: 'example/database',
    display_name: 'Database',

    declaration: {
      id: 'example/database',
      display_name: 'Database',
      config_schema_version: 1,
      config_schema: {
        type: 'object',
        properties: {
          tls: { type: 'boolean' },
          options: { type: 'object', properties: { timeout: { type: 'integer' } } },
          optionalIdentity: {
            type: 'object',
            required: ['cert'],
            properties: { cert: { type: 'string' } },
          },
          optionalHosts: { type: 'array', minItems: 1, items: { type: 'string' } },
        },
      },
      credential_slots: [{ alias: 'database', accepted_kinds: ['password'], required: true }],
      network_slots: [],
      operations: [],
      ui: { field_order: [] },
    },
  }
  const editing: ApplicationDetail = {
    id: 'app',
    name: 'Production',

    type_id: type.type_id,

    config_schema_version: 1,
    config_version: 1,
    config: { tls: true, options: { timeout: 12 } },
    credential_bindings: { database: { credential_ref: 'cred_1', kind: 'password' } },
    network_bindings: {},
    policy: { enabled: true, max_duration_seconds: 30 },
    connection_state: { state: 'draft' },
    created_at: '',
    updated_at: '',
    operations: [],
  }
  const credentials = vi.spyOn(api, 'listCredentials').mockResolvedValue([])
  const update = vi.spyOn(api, 'updateApplication').mockResolvedValue(editing)
  const wrapper = mount(ApplicationModal, {
    props: {
      modelValue: true,
      workspace: { id: 'ws', slug: 'ws', display_name: 'WS' },
      types: [type],
      editing,
    },
    global: { stubs: { BaseModal: { template: '<div><slot /></div>' } } },
  })
  await flushPromises()
  expect(credentials).toHaveBeenCalledWith('ws')
  const tls = wrapper
    .findAllComponents(BaseSwitch)
    .find((component) => component.props('label') === 'Use TLS')!
  tls.vm.$emit('update:modelValue', false)
  await wrapper.find('form').trigger('submit')
  await flushPromises()
  expect(update).toHaveBeenCalledWith(
    'ws',
    'app',
    expect.objectContaining({
      name: 'Production',
      config: { tls: false, options: { timeout: 12 } },
      credential_bindings: { database: 'cred_1' },
    }),
  )
  wrapper.unmount()
})

it.each(['mysql-tunnel', 'postgres-tunnel', 'redis-tunnel'])(
  'keeps TLS on for existing %s applications and saves only active security fields',
  async (typeId) => {
    const mysql = typeId === 'mysql-tunnel'
    const baseType = kvType()
    const type: ApplicationTypeView = {
      ...baseType,
      type_id: typeId,
      declaration: {
        ...baseType.declaration,
        id: typeId,
        config_schema: {
          type: 'object',
          properties: {
            tls: { type: 'boolean', default: true, title: 'Use TLS' },
            tls_ca_pem: { type: 'string', title: 'Private CA' },
            ...(mysql && {
              rsa_public_key_pem: { type: 'string', title: 'Server RSA public key' },
            }),
          },
        },
      },
    }
    const editing = connectionDetail({
      type_id: typeId,
      config: { tls_ca_pem: 'existing CA' },
    })
    vi.spyOn(api, 'listCredentials').mockResolvedValue([])
    const update = vi.spyOn(api, 'updateApplication').mockResolvedValue(editing)
    const wrapper = mount(ApplicationModal, {
      props: {
        modelValue: true,
        workspace: { id: 'ws', slug: 'ws', display_name: 'WS' },
        types: [type],
        editing,
      },
      global: { stubs: { BaseModal: { template: '<div><slot /></div>' } } },
    })
    await flushPromises()
    const tls = wrapper
      .findAllComponents(BaseSwitch)
      .find((component) => component.props('label') === 'Use TLS')!
    expect(tls.props('modelValue')).toBe(true)
    expect(wrapper.find('textarea').element.value).toBe('existing CA')
    expect(wrapper.text()).not.toContain('Server RSA public key')
    tls.vm.$emit('update:modelValue', false)
    await flushPromises()
    expect(wrapper.text()).not.toContain('Private CA')
    const key = '-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----'
    if (mysql) {
      expect(wrapper.text()).toContain('Server RSA public key')
      await wrapper.find('textarea').setValue(key)
    } else {
      expect(wrapper.find('textarea').exists()).toBe(false)
    }
    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(update).toHaveBeenCalledWith(
      'ws',
      editing.id,
      expect.objectContaining({
        config: { tls: false, ...(mysql && { rsa_public_key_pem: key }) },
      }),
    )
    wrapper.unmount()
  },
)

it('renders connections and deployment targets in one grid', async () => {
  const type = kvType()
  const wrapper = await mountPage((path, init) => {
    const method = init?.method ?? 'GET'
    if (path === '/api/v1/application-types') return json([type])
    if (path.endsWith('/applications') && method === 'GET')
      return json([connectionSummary(), nativeSummary])
    if (path.endsWith('/ssh-console')) return json([nativeSsh])
    if (path.endsWith('/applications/app-1') && method === 'GET') return json(connectionDetail())
    return undefined
  })
  // Both connection types and deployment targets share the same directory.
  expect(wrapper.findAll('.application-card')).toHaveLength(2)
  expect(wrapper.text()).toContain('legacy-server')
  expect(wrapper.text()).toContain('kv-app')
  expect(wrapper.text()).toContain('SSH')
  expect(wrapper.text()).toContain('Example cache')
  expect(wrapper.text()).not.toContain('sha256:')
  expect(wrapper.text()).not.toContain('Native compatibility')
  // Exactly one search box and one count for the whole page.
  expect(wrapper.findAll('input[type=search]')).toHaveLength(1)
  expect(wrapper.text().match(/\d+ applications/g)).toEqual(['2 applications'])
  // No second section with its own heading or empty state.
  expect(wrapper.text()).not.toContain('Plugin applications')
  expect(wrapper.text()).not.toContain('No plugin applications yet')
  expect(await openActions(wrapper)).toBe(true)
  const labels = wrapper.findAll('button').map((button) => button.text())
  expect(labels).toContain('Connection check')
  expect(labels).toContain('Edit')
  expect(labels).toContain('Delete')
  // The native card keeps its management entry point.
  expect(
    wrapper
      .findAll('button.application-card')
      .some((button) => button.text().includes('legacy-server')),
  ).toBe(true)
  wrapper.unmount()
})

it('keeps unsupported application records manageable', async () => {
  const wrapper = await mountPage((path, init) => {
    const method = init?.method ?? 'GET'
    if (path === '/api/v1/application-types') return json([])
    if (path.endsWith('/applications') && method === 'GET')
      return json([
        connectionSummary({
          id: 'disabled-app',
          name: 'Unavailable database',

          type_id: 'custom/db',
          operations: ['db.exec'],
        }),
      ])
    if (path.endsWith('/applications/disabled-app') && method === 'GET')
      return json({ error: { code: 'NOT_FOUND', message: 'unavailable' } }, 404)
    return undefined
  })
  expect(wrapper.text()).toContain('Unavailable database')
  expect(wrapper.text()).toContain('Unavailable')
  expect(await openActions(wrapper, 'Unavailable database')).toBe(true)
  expect(wrapper.findAll('button').some((button) => button.text() === 'Delete')).toBe(true)
  wrapper.unmount()
})

it('does not turn a catalog denial into a page-wide error', async () => {
  const wrapper = await mountPage((path, init) => {
    const method = init?.method ?? 'GET'
    if (path === '/api/v1/application-types')
      return json(
        {
          error: { code: 'CAPABILITY_DENIED', message: 'This change requires the workspace owner' },
        },
        403,
      )
    if (path.endsWith('/applications') && method === 'GET') return json([])
    return undefined
  })
  // A denied catalog only removes management affordances; nothing to list means
  // the page's normal empty state.
  expect(wrapper.text()).not.toContain('This change requires the workspace owner')
  expect(wrapper.text()).toContain('No applications yet')
  expect(wrapper.findAll('input[type=search]')).toHaveLength(0)
  wrapper.unmount()
})

it('keeps one create entry point when there are no application types', async () => {
  const wrapper = await mountPage((path, init) => {
    if (path.endsWith('/applications') && (init?.method ?? 'GET') === 'GET')
      return json([nativeSummary])
    if (path.endsWith('/ssh-console')) return json([nativeSsh])
    return undefined
  })
  expect(wrapper.text()).toContain('SSH')
  const labels = wrapper.findAll('button').map((button) => button.text())
  expect(labels.filter((label) => label === 'New application')).toHaveLength(1)
  expect(labels).not.toContain('New plugin application')
  expect(labels).not.toContain('Switch compatible applications')
  expect(labels).not.toContain('Switch all revisions')
  expect(wrapper.text()).not.toContain('Plugin applications')
  wrapper.unmount()
})

it('opens the single create button as a dialog on the list page', async () => {
  const type = kvType()
  const { wrapper, router } = await mountPageWithRouter((path, init) => {
    if (path === '/api/v1/application-types' && (init?.method ?? 'GET') === 'GET')
      return json([type])
    if (path.endsWith('/applications') && (init?.method ?? 'GET') === 'GET') return json([])
    return undefined
  })
  const create = wrapper
    .get('.application-overview')
    .findAll('button')
    .filter((button) => button.text() === 'New application')
  expect(create).toHaveLength(1)
  await create[0]!.trigger('click')
  await flushPromises()
  const dialog = document.querySelector('dialog[open]')
  expect(dialog).not.toBeNull()
  expect(dialog?.textContent).toContain('New application')
  expect(dialog?.textContent).toContain('Application name')
  expect(router.currentRoute.value.path).toBe('/applications')
  wrapper.unmount()
})

it('offers app creation without a retired migration action', async () => {
  const type = kvType()
  let applications: ApplicationSummary[] = [nativeSummary]
  const wrapper = await mountPage((path, init) => {
    const method = init?.method ?? 'GET'
    if (path === '/api/v1/application-types') return json([type])
    if (path.endsWith('/applications') && method === 'GET') return json(applications)
    if (path.endsWith('/applications/app-1') && method === 'GET') return json(connectionDetail())
    if (path.endsWith('/ssh-console')) return json([nativeSsh])
    return undefined
  })
  let labels = wrapper.findAll('button').map((button) => button.text())
  expect(labels.filter((label) => label === 'New application')).toHaveLength(1)
  expect(labels).not.toContain('Switch compatible applications')

  // Once every row is served by the plugin runner the migration disappears,
  // while creation stays available.
  applications = [connectionSummary()]
  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'Refresh')
    ?.trigger('click')
  await flushPromises()
  labels = wrapper.findAll('button').map((button) => button.text())
  expect(labels.filter((label) => label === 'New application')).toHaveLength(1)
  expect(labels).not.toContain('Switch compatible applications')
  expect(labels).not.toContain('Switch all revisions')
  wrapper.unmount()
})

it('reports a failed connection check after refreshing the list', async () => {
  const type = kvType()
  const wrapper = await mountPage((path, init) => {
    const method = init?.method ?? 'GET'
    if (path === '/api/v1/application-types') return json([type])
    if (path.endsWith('/applications') && method === 'GET') return json([connectionSummary()])
    if (path.endsWith('/applications/app-1') && method === 'GET') return json(connectionDetail())
    if (path.endsWith('/check'))
      return json({ error: { code: 'CONNECTION_FAILED', message: 'authentication rejected' } }, 400)
    return undefined
  })
  expect(await openActions(wrapper)).toBe(true)
  const check = wrapper
    .findAll('button')
    .find((button) => button.text().includes('Connection check'))
  expect(check).toBeTruthy()
  await check!.trigger('click')
  await flushPromises()
  expect(wrapper.get('[role=alert]').text()).toContain('authentication rejected')
  wrapper.unmount()
})

it('refreshes live latency while the list is visible and unifies unreachable stats and actions', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  let hidden = false
  vi.spyOn(document, 'hidden', 'get').mockImplementation(() => hidden)
  let sample: number | null = 21
  const probe = vi.fn(() => json({ 'app-1': sample }))
  const wrapper = await mountPage((path, init) => {
    if (path.endsWith('/applications/latencies')) {
      expect(init?.method).toBe('POST')
      expect(JSON.parse(String(init?.body))).toEqual({ ids: ['app-1'] })
      return probe()
    }
    if (path === '/api/v1/application-types') return json([kvType()])
    if (path.endsWith('/applications'))
      return json([
        connectionSummary({
          connection_sources: [{ kind: 'personal', workspace_id: 'w1' }],
        }),
      ])
    if (path.endsWith('/applications/app-1')) return json(connectionDetail())
    return undefined
  })
  try {
    expect(wrapper.get('.application-status').text()).toBe('21 ms')
    expect(wrapper.get('.overview-status-pills').text()).toContain('Reachable1')
    expect(wrapper.get('.overview-status-pills').text()).toContain('Issues0')
    expect(wrapper.find('.catalog-command-group').exists()).toBe(true)
    expect(wrapper.find('.catalog-command-tooltip').text()).toContain('veilway tunnel app-1')

    sample = null
    await vi.advanceTimersByTimeAsync(15_000)
    expect(wrapper.get('.application-status').text()).toBe('Unreachable')
    expect(wrapper.get('.application-status').attributes('data-tone')).toBe('danger')
    // Top status counts stay consistent with live unreachable state.
    expect(wrapper.get('.overview-status-pills').text()).toContain('Reachable0')
    expect(wrapper.get('.overview-status-pills').text()).toContain('Issues1')
    // Unreachable rows replace bright Copy command with Re-check and Inspect logs.
    expect(wrapper.find('.catalog-command-group').exists()).toBe(false)
    expect(wrapper.text()).toContain('Re-check connection')
    expect(wrapper.text()).toContain('Inspect logs')

    // Filtering by Issues shows the unreachable node; Reachable excludes it.
    const pills = wrapper.findAll('.overview-status-pill')
    await pills[2]!.trigger('click')
    expect(wrapper.findAll('.application-card')).toHaveLength(1)
    await pills[1]!.trigger('click')
    expect(wrapper.findAll('.application-card')).toHaveLength(0)
    await pills[0]!.trigger('click')

    // Live polling continues and automatically restores healthy stats when reachable again.
    sample = 36
    await vi.advanceTimersByTimeAsync(15_000)
    expect(wrapper.get('.application-status').text()).toBe('36 ms')
    expect(wrapper.get('.overview-status-pills').text()).toContain('Reachable1')
    expect(wrapper.get('.overview-status-pills').text()).toContain('Issues0')
    expect(wrapper.find('.catalog-command-group').exists()).toBe(true)

    hidden = true
    document.dispatchEvent(new Event('visibilitychange'))
    await vi.advanceTimersByTimeAsync(30_000)
    expect(probe).toHaveBeenCalledTimes(3)
    hidden = false
    sample = 41
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    expect(wrapper.get('.application-status').text()).toBe('41 ms')
  } finally {
    wrapper.unmount()
    vi.useRealTimers()
  }
  expect(probe).toHaveBeenCalledTimes(4)
})

it('manages a retained application type removed from the active catalog', async () => {
  const type = kvType()
  const retained = connectionDetail({
    id: 'old-app',
    name: 'Retained database',

    type_id: 'example/old',

    application_type: { ...type, type_id: 'example/old', display_name: 'Retained type' },
    connection_state: {
      state: 'connected',
      checked_config_version: 1,
      checked_at: '',
      latency_ms: 0,
    },
  })
  const wrapper = await mountPage((path, init) => {
    const method = init?.method ?? 'GET'
    if (path === '/api/v1/application-types') return json([])
    if (path.endsWith('/applications') && method === 'GET')
      return json([
        connectionSummary({
          id: 'old-app',
          name: 'Retained database',

          type_id: 'example/old',
        }),
      ])
    if (path.endsWith('/applications/old-app') && method === 'GET') return json(retained)
    return undefined
  })
  expect(wrapper.get('.application-status').text()).toBe('0 ms')
  expect(wrapper.text()).not.toContain('Unavailable')
  expect(await openActions(wrapper, 'Retained database')).toBe(true)
  const check = wrapper.findAll('button').find((button) => button.text() === 'Connection check')
  expect(check).toBeDefined()
  expect(check?.attributes('disabled')).toBeUndefined()
  expect(wrapper.findAll('button').some((button) => button.text() === 'Edit')).toBe(true)
  wrapper.unmount()
})

it('renders an unavailable compatibility row when its native detail cannot be loaded', async () => {
  const wrapper = await mountPage((path, init) => {
    if (path.endsWith('/applications') && (init?.method ?? 'GET') === 'GET')
      return json([{ ...nativeSummary, type_id: 'ssh' }])
    return undefined
  })
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('legacy-server')
  expect(wrapper.text()).toContain('Connection details are unavailable. Refresh to retry.')
  wrapper.unmount()
})

it('saves the configured outbound proxy and its credential binding', async () => {
  const routeType: ApplicationTypeView = {
    type_id: 'ssh',
    display_name: 'SSH',

    declaration: {
      id: 'ssh',
      display_name: 'SSH',
      config_schema_version: 1,
      config_schema: {
        type: 'object',
        additionalProperties: false,
        required: ['host', 'port', 'user'],
        properties: {
          host: { type: 'string' },
          port: { type: 'integer' },
          user: { type: 'string' },
          route: { type: 'string', default: '' },
        },
      },
      credential_slots: [
        { alias: 'primary', accepted_kinds: ['password'], required: false },
        { alias: 'route_proxy', accepted_kinds: ['password'], required: false },
        { alias: 'route_jump_0', accepted_kinds: ['password'], required: false },
      ],
      network_slots: [],
      operations: [],
      ui: { field_order: ['host', 'port', 'user', 'route'] },
    },
  }
  const created = {
    id: 'created',
    name: 'routed',

    type_id: 'ssh',

    config_schema_version: 1,
    config: {},
    credential_bindings: {},
    network_bindings: {},
    policy: { enabled: true, max_duration_seconds: 30 },
    config_version: 1,
    connection_state: { state: 'draft' },
    created_at: '',
    updated_at: '',
  } as ApplicationDetail
  const save = vi.spyOn(api, 'createApplication').mockResolvedValue(created)
  vi.spyOn(api, 'listCredentials').mockResolvedValue([
    { id: 'cred-1', name: 'ssh-login', kind: 'password' } as never,
    { id: 'cred-2', name: 'proxy-login', kind: 'password' } as never,
  ])
  const wrapper = mount(ApplicationModal, {
    props: {
      modelValue: true,
      workspace: { id: 'ws', slug: 'ws', display_name: 'WS' },
      types: [routeType],
    },
    global: { stubs: { BaseModal: { template: '<div><slot /></div>' } } },
  })
  await flushPromises()

  // Direct is the default; the route's credential slots stay out of the form.
  expect(wrapper.text()).toContain('Connection method')
  expect(wrapper.text()).not.toContain('Jump credential')

  await wrapper.get('[data-form-tab="routing"]').trigger('click')
  const method = wrapper
    .findAllComponents(BaseSegmented)
    .find((component) => component.props('label') === 'Connection method')
  expect(method).toBeTruthy()
  expect(method!.props('options').map(({ value }) => value)).toEqual(['direct', 'proxy', 'chain'])
  method!.vm.$emit('update:modelValue', 'proxy')
  await flushPromises()

  const inputs = wrapper.findAllComponents(BaseInput)
  const byLabel = (label: string) => inputs.find((component) => component.props('label') === label)
  byLabel('Application name')!.vm.$emit('update:modelValue', 'routed-ssh')
  byLabel('Host')!.vm.$emit('update:modelValue', '10.0.0.9')
  byLabel('Port')!.vm.$emit('update:modelValue', '22')
  byLabel('Remote user')!.vm.$emit('update:modelValue', 'deploy')
  await wrapper
    .find('input[placeholder="http://proxy.internal:8080"]')
    .setValue('http://proxy.internal:3128')
  await wrapper
    .get('[data-credential-slot="route_proxy"] [data-credential-mode="reusable"]')
    .trigger('click')
  wrapper
    .findAllComponents(BaseSelect)
    .find((component) => component.props('label') === 'Proxy credential')!
    .vm.$emit('update:modelValue', 'cred_cred-2')
  await flushPromises()

  await wrapper.find('form').trigger('submit')
  await flushPromises()
  expect(save).toHaveBeenCalled()
  const payload = save.mock.calls[0]![1] as {
    config: Record<string, unknown>
    credential_bindings: Record<string, string>
  }
  expect(JSON.parse(String(payload.config.route))).toMatchObject({
    proxy: { url: 'http://proxy.internal:3128', credential_ref: 'cred_cred-2' },
    jump_hosts: [],
  })
  expect(payload.credential_bindings).toEqual({ route_proxy: 'cred_cred-2' })
  wrapper.unmount()
})

it('keeps live latency samples when searching and skips detail fetches for shared apps', async () => {
  const probe = vi.fn(() => json({ 'app-1': 19 }))
  const sharedDetail = vi.fn(() => json(connectionDetail({ id: 'shared' })))
  const wrapper = await mountPage((path) => {
    if (path.endsWith('/applications/latencies')) return probe()
    if (path === '/api/v1/application-types') return json([kvType()])
    if (path.endsWith('/applications'))
      return json([
        connectionSummary({ id: 'app-1', name: 'Primary DB' }),
        connectionSummary({ id: 'shared', name: 'Shared DB', shared: true }),
      ])
    if (path.endsWith('/applications/app-1')) return json(connectionDetail())
    if (path.endsWith('/applications/shared')) return sharedDetail()
    return undefined
  })
  try {
    expect(probe).toHaveBeenCalledTimes(1)
    expect(sharedDetail).not.toHaveBeenCalled()
    expect(wrapper.get('.application-status').text()).toBe('19 ms')

    await wrapper.get('input[type="search"]').setValue('Primary')
    await flushPromises()
    expect(probe).toHaveBeenCalledTimes(1)
    expect(wrapper.get('.application-status').text()).toBe('19 ms')
  } finally {
    wrapper.unmount()
  }
})

it('highlights upstream host separately from user prefix and copies host on click', async () => {
  const writeText = vi.fn(async () => {})
  vi.stubGlobal('navigator', { clipboard: { writeText } })
  const wrapper = await mountPage((path) => {
    if (path === '/api/v1/application-types') return json([kvType()])
    if (path.endsWith('/applications')) return json([connectionSummary()])
    if (path.endsWith('/applications/app-1'))
      return json(
        connectionDetail({
          config: { user: 'root', host: '10.20.30.40', port: 2222 },
        }),
      )
    return undefined
  })
  try {
    expect(wrapper.get('.application-endpoint-prefix').text()).toBe('root@')
    expect(wrapper.get('.application-endpoint-address').text()).toBe('10.20.30.40:2222')
    await wrapper.get('.endpoint-copy-btn').trigger('click')
    await flushPromises()
    expect(writeText).toHaveBeenCalledWith('10.20.30.40')
  } finally {
    wrapper.unmount()
  }
})

it('allows switching to shared spaces directly from the Applications header in local mode', async () => {
  const wrapper = await mountPage((path) => {
    if (path === '/api/v1/auth/config')
      return json({ mode: 'local', needs_setup: false, login_url: null })
    if (path === '/api/v1/auth/session')
      return json({
        mode: 'local',
        authenticated: true,
        user: {
          id: 'u1',
          issuer: 'veilway:local',
          subject: 'u1',
          display_name: 'Alice',
          role: 'user',
        },
        csrf_token: 'csrf',
        expires_at: '2099-01-01T00:00:00Z',
      })
    if (path === '/api/v1/workspaces')
      return json([
        { id: 'p1', slug: 'ws-u1', display_name: 'Alice', role: 'owner', application_count: 1 },
        {
          id: 's1',
          slug: 'team-ops',
          display_name: 'Team Ops',
          role: 'member',
          application_count: 1,
        },
      ])
    if (path === '/api/v1/application-types') return json([kvType()])
    if (path === '/api/v1/workspaces/ws-u1/applications')
      return json([connectionSummary({ id: 'personal-1', name: 'Personal DB' })])
    if (path === '/api/v1/workspaces/ws-u1/applications/personal-1')
      return json(connectionDetail({ id: 'personal-1', name: 'Personal DB' }))
    if (path === '/api/v1/workspaces/team-ops/applications')
      return json([
        connectionSummary({
          id: 'shared-1',
          name: 'Shared Production DB',
          shared: true,
          owner_display_name: 'Bob',
          connection_sources: [
            {
              kind: 'shared',
              share_id: 'share-1',
              workspace_id: 's1',
              workspace_slug: 'team-ops',
              workspace_name: 'Team Ops',
            },
          ],
        }),
      ])
    return undefined
  })
  try {
    await discoverAuthentication(true)
    await refreshWorkspaces()
    await flushPromises()
    expect(wrapper.text()).toContain('Personal DB')
    expect(wrapper.text()).not.toContain('Shared Production DB')

    const scopeSelect = wrapper
      .findAllComponents(BaseSelect)
      .find((component) => component.props('ariaLabel') === 'Scope')
    expect(scopeSelect).toBeTruthy()
    scopeSelect!.vm.$emit('update:modelValue', 'team-ops')
    await flushPromises()

    expect(wrapper.text()).toContain('Shared Production DB')
    expect(wrapper.text()).toContain('Bob')
    // Shared spaces hide grouping controls (New group / group tab bar).
    expect(wrapper.text()).not.toContain('New group')
    expect(wrapper.find('.catalog-group-bar').exists()).toBe(false)
    expect(wrapper.find('.catalog-command-tooltip').text()).toContain(
      'veilway tunnel shared-1 --share share-1',
    )
  } finally {
    wrapper.unmount()
  }
})
