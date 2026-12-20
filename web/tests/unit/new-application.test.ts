import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { DOMWrapper, flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import NewApplicationPage from '../../src/features/applications/NewApplicationPage.vue'
import {
  clearSession,
  establishLocalSession,
  type ApplicationFieldSchema,
  type ApplicationTypeView,
} from '../../src/lib/api'
import { clearWorkspaces, refreshWorkspaces } from '../../src/app/workspace'

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })

/**
 * A minimal application type. Types only need the schema fields the form
 * renders; no credential slots keeps the create payload easy to assert.
 */
function applicationType(options: {
  pluginId: string
  pluginName: string
  typeId: string
  displayName: string
  properties: Record<string, ApplicationFieldSchema>
  required: string[]
  order: string[]
}): ApplicationTypeView {
  return {
    type_id: options.typeId,
    display_name: options.displayName,

    declaration: {
      id: options.typeId,
      display_name: options.displayName,
      config_schema_version: 1,
      config_schema: {
        type: 'object',
        additionalProperties: false,
        required: options.required,
        properties: options.properties,
      },
      credential_slots: [],
      network_slots: [],
      operations: [],
      ui: { field_order: options.order },
    },
  }
}
const sshType = applicationType({
  pluginId: 'com.veilway.ssh',
  pluginName: 'SSH',
  typeId: 'ssh',
  displayName: 'SSH',
  properties: {
    host: { type: 'string' },
    port: { type: 'integer' },
    user: { type: 'string' },
  },
  required: ['host', 'port', 'user'],
  order: ['host', 'port', 'user'],
})
const mysqlType = applicationType({
  pluginId: 'com.veilway.mysql',
  pluginName: 'MySQL',
  typeId: 'mysql',
  displayName: 'MySQL',
  properties: {
    host: { type: 'string' },
    port: { type: 'integer' },
    database: { type: 'string' },
  },
  required: ['host', 'port', 'database'],
  order: ['host', 'port', 'database'],
})
const redisType = applicationType({
  pluginId: 'com.veilway.redis',
  // A different plugin name is shown next to the type name; equal names are not
  // repeated ("SSH · SSH" reads as a duplicate).
  pluginName: 'Veilway Redis',
  typeId: 'redis',
  displayName: 'Redis',
  properties: {
    host: { type: 'string' },
    port: { type: 'integer' },
    key_prefix: { type: 'string' },
  },
  required: ['host', 'port'],
  order: ['host', 'port', 'key_prefix'],
})
const installedTypes = [sshType, mysqlType, redisType]

function fixture(types: ApplicationTypeView[]) {
  const requests: { path: string; method: string; body: Record<string, unknown> }[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET'
      if (path === '/api/v1/workspaces' && method === 'GET')
        return json([{ id: 'w1', slug: 'ws', display_name: 'Workspace' }])
      if (path === '/api/v1/application-types' && method === 'GET') return json(types)
      if (path.endsWith('/credentials') && method === 'GET') return json([])
      if (path.endsWith('/workspaces/ws/applications') && method === 'POST') {
        const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>
        requests.push({ path, method, body })
        return json(
          {
            id: 'created',
            name: body.name,

            type_id: body.type_id,

            config_schema_version: 1,
            config: body.config,
            credential_bindings: body.credential_bindings,
            network_bindings: {},
            operations: [],
            policy: body.policy,
            config_version: 1,
            connection_state: { state: 'draft' },
            created_at: '',
            updated_at: '',
          },
          201,
        )
      }
      if (path.endsWith('/check'))
        return json({ connection_state: { state: 'connected', checked_config_version: 1 } })
      throw new Error(`Unexpected API request ${method} ${path}`)
    }),
  )
  return { requests }
}

async function mountPage() {
  await refreshWorkspaces()
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/applications', component: { template: '<div>applications</div>' } },
      { path: '/applications/new', component: NewApplicationPage },
      { path: '/plugins', component: { template: '<div>plugins</div>' } },
    ],
  })
  await router.push('/applications/new')
  const wrapper = mount(NewApplicationPage, {
    attachTo: document.body,
    global: { plugins: [router] },
  })
  await flushPromises()
  return { wrapper, router }
}

function field(name: string) {
  const label = [...document.querySelectorAll<HTMLLabelElement>('label')].find((label) =>
    label.textContent?.trim().startsWith(name),
  )
  if (!label?.control) throw new Error('Missing field ' + name)
  return new DOMWrapper(label.control)
}

beforeEach(() => {
  clearWorkspaces()
  establishLocalSession('test-admin')
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn(), removeItem: vi.fn() })
})
afterEach(() => {
  clearWorkspaces()
  clearSession()
  vi.unstubAllGlobals()
})

it('renders one tab per installed type and swaps the form when a tab is selected', async () => {
  fixture(installedTypes)
  const { wrapper } = await mountPage()
  const tablist = wrapper.get('[data-testid="application-type-tabs"]')
  expect(tablist.element).toBeTruthy()
  const tabs = tablist.findAll('[role="tab"]')
  expect(tabs.map((tab) => tab.text())).toEqual(['SSH', 'MySQL', 'Redis'])
  expect(tabs[0]!.attributes('aria-selected')).toBe('true')
  // SSH requires the remote account; MySQL requires a database instead.
  expect(field('Remote user').element).toBeTruthy()
  expect(wrapper.text()).not.toContain('Database')

  await tabs[1]!.trigger('click')
  await flushPromises()
  expect(tablist.findAll('[role="tab"]')[1]!.attributes('aria-selected')).toBe('true')
  expect(field('Database').element).toBeTruthy()
  expect(wrapper.text()).not.toContain('Remote user')

  // Arrows move selection and focus like a standard tablist.
  await tablist.trigger('keydown', { key: 'ArrowRight' })
  await flushPromises()
  expect(tablist.findAll('[role="tab"]')[2]!.attributes('aria-selected')).toBe('true')
  expect(field('Key prefix').element).toBeTruthy()
  expect(document.activeElement?.textContent?.trim()).toBe('Redis')

  // Escape returns focus to the active tab.
  ;(tablist.findAll('[role="tab"]')[0]!.element as HTMLElement).focus()
  await tablist.trigger('keydown', { key: 'Escape' })
  await flushPromises()
  expect(document.activeElement?.textContent?.trim()).toBe('Redis')
  wrapper.unmount()
})

it('creates the selected application type and returns to the list with a one-shot signal', async () => {
  const fx = fixture(installedTypes)
  const { wrapper, router } = await mountPage()
  await wrapper
    .get('[data-testid="application-type-tabs"]')
    .findAll('[role="tab"]')[1]!
    .trigger('click')
  await flushPromises()
  await field('Application name').setValue('orders-db')
  await field('Host').setValue('mysql.internal')
  await field('Port').setValue('3306')
  await field('Database').setValue('orders')
  const submit = wrapper.findAll('button').find((button) => button.text() === 'Save and connect')
  expect(submit).toBeTruthy()
  await submit!.trigger('click')
  await flushPromises()
  expect(fx.requests).toHaveLength(1)
  expect(fx.requests[0]!.path).toBe('/api/v1/workspaces/ws/applications')
  expect(fx.requests[0]!.body).toMatchObject({
    name: 'orders-db',

    type_id: 'mysql',
    config: { host: 'mysql.internal', port: 3306, database: 'orders' },
    credential_bindings: {},
    policy: { enabled: true, max_duration_seconds: 30 },
    save_as_draft: false,
  })
  expect(router.currentRoute.value.path).toBe('/applications')
  expect(router.currentRoute.value.query.created).toBe('connected')
  wrapper.unmount()
})

it('shows the empty state when there are no application types', async () => {
  fixture([])
  const { wrapper } = await mountPage()
  expect(wrapper.text()).toContain('No application types available')
  expect(wrapper.find('form').exists()).toBe(false)
  expect(wrapper.findAll('[role="tab"]')).toHaveLength(0)
  wrapper.unmount()
})

it('preselects the only application type without rendering a picker', async () => {
  fixture([sshType])
  const { wrapper } = await mountPage()
  expect(wrapper.find('[data-testid="application-type-tabs"]').exists()).toBe(false)
  expect(wrapper.find('[data-testid="application-type-select"]').exists()).toBe(false)
  expect(wrapper.find('form').exists()).toBe(true)
  expect(field('Remote user').element).toBeTruthy()
  wrapper.unmount()
})

it('uses a select picker when more than six types are installed', async () => {
  const extra = (name: string): ApplicationTypeView => ({
    ...sshType,
    type_id: name,
    display_name: name,
    declaration: { ...sshType.declaration, id: name, display_name: name },
  })
  fixture([
    ...installedTypes,
    extra('postgres'),
    extra('http'),
    extra('mongodb'),
    extra('clickhouse'),
  ])
  const { wrapper } = await mountPage()
  expect(wrapper.find('[data-testid="application-type-tabs"]').exists()).toBe(false)
  expect(wrapper.find('[data-testid="application-type-select"]').exists()).toBe(true)
  expect(wrapper.find('form').exists()).toBe(true)
  wrapper.unmount()
})
