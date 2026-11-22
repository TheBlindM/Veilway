import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { DOMWrapper, enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import ApplicationsPage from '../../src/features/applications/ApplicationsPage.vue'
import BaseSelect from '../../src/components/base/BaseSelect.vue'
import {
  setToken,
  clearToken,
  type ApplicationDetail,
  type ApplicationGroupSummary,
  type ApplicationSummary,
  type ApplicationTypeView,
  type SshConsoleApplication,
} from '../../src/lib/api'
import { clearWorkspaces, refreshWorkspaces, selectWorkspace } from '../../src/app/workspace'

enableAutoUnmount(afterEach)

const spaces = [
  { id: 'one', slug: 'first', display_name: 'First team' },
  { id: 'two', slug: 'second', display_name: 'Second team' },
]
const target = (id: string, host: string): SshConsoleApplication => ({
  id,
  name: 'test-server',
  host,
  port: 22,
  user: 'developer',
  authentication: 'private_key',
  credential_ref: 'cred_shared',
  host_key_sha256: '',
  image_repo_allowlist: [],
  connection_route: { proxy: null, jump_hosts: [] },
  console_state: {
    version: 1,
    phase: 'draft',
    check_status: 'never',
    fingerprint: '',
    checked_at: null,
    error: null,
  },
})
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })
/** The unified directory carries one row per native target. */
const legacySummary = (app: SshConsoleApplication): ApplicationSummary => ({
  id: app.id,
  name: app.name,
  type_id: 'ssh',
  operations: ['ssh.exec'],
  policy: { enabled: true, max_duration_seconds: 30 },

  config_version: 1,
  connection_state: 'migrated',
})
function fixture(
  options: {
    pluginTypes?: ApplicationTypeView[]
    pluginApplications?: ApplicationSummary[]
    pluginDetails?: Record<string, ApplicationDetail>
    /** Groups seeded in the first workspace, in creation order. */
    groups?: ApplicationGroupSummary[]
  } = {},
) {
  const records: Record<string, SshConsoleApplication[]> = {
    first: [target('a', 'first.example.test')],
    second: [target('b', 'second.example.test')],
  }
  const groupRecords: Record<string, ApplicationGroupSummary[]> = {
    first: [...(options.groups ?? [])],
    second: [],
  }
  /** Application id -> group id, so a move is visible on the next reload. */
  const assignments: Record<string, string> = {}
  const requests: { path: string; body: Record<string, unknown> }[] = []
  let fail = false,
    failCheck = false
  const member = (workspace_id: string) => ({
    workspace_id,
    user: {
      id: 'user-1',
      username: 'owner',
      display_name: 'Owner',
      active: true,
      platform_admin: false,
      created_at: 0,
    },
    role: 'owner',
    active: true,
    version: 1,
  })
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      expect(new Headers(init?.headers).get('authorization')).toBe('Bearer test-admin')
      if (path === '/api/v1/workspaces') return json(spaces)
      const slug = path.includes('/second/') ? 'second' : 'first'
      if (path === '/api/v1/application-types') return json(options.pluginTypes ?? [])
      if (path.endsWith('/application-groups') && (init?.method || 'GET') === 'GET')
        return json(groupRecords[slug])
      if (path.endsWith('/application-groups') && init?.method === 'POST') {
        const body = JSON.parse(String(init?.body || '{}'))
        requests.push({ path, body })
        const created: ApplicationGroupSummary = {
          id: 'group-' + (groupRecords[slug].length + 1),
          name: String(body.name),
          application_count: 0,
          created_at: '2026-01-01T00:00:00Z',
          updated_at: '2026-01-01T00:00:00Z',
        }
        groupRecords[slug].push(created)
        return json(created, 201)
      }
      if (path.includes('/application-groups/') && init?.method === 'PATCH') {
        const body = JSON.parse(String(init?.body || '{}'))
        requests.push({ path, body })
        const id = path.split('/').pop() ?? ''
        const group = groupRecords[slug].find((entry) => entry.id === id)
        if (!group) throw new Error('unknown application group')
        group.name = String(body.name)
        return json(group)
      }
      if (path.includes('/application-groups/') && init?.method === 'DELETE') {
        requests.push({ path, body: {} })
        const id = path.split('/').pop() ?? ''
        groupRecords[slug] = groupRecords[slug].filter((entry) => entry.id !== id)
        return new Response(null, { status: 204 })
      }
      if (path.endsWith('/group') && init?.method === 'PUT') {
        const body = JSON.parse(String(init?.body || '{}'))
        requests.push({ path, body })
        const id = path.split('/').slice(-2)[0]
        if (body.group_id) assignments[id] = String(body.group_id)
        else delete assignments[id]
        return new Response(null, { status: 204 })
      }
      if (path.endsWith('/applications') && (init?.method || 'GET') === 'GET') {
        if (fail) {
          return json(
            { error: { code: 'UPSTREAM_UNAVAILABLE', message: 'inventory unavailable' } },
            503,
          )
        }
        return json([
          ...(slug === 'first' ? (options.pluginApplications ?? []) : []),
          ...records[slug].map((app) => ({
            ...legacySummary(app),
            ...(assignments[app.id] ? { group_id: assignments[app.id] } : {}),
          })),
        ])
      }
      // Plugin detail reads are advisory for the list, and native rows never
      // request one.
      if (path.includes('/applications/') && (init?.method || 'GET') === 'GET') {
        const id = path.split('/').pop() ?? ''
        const detail = options.pluginDetails?.[id]
        return detail
          ? json(detail)
          : json({ error: { code: 'NOT_FOUND', message: 'unknown application' } }, 404)
      }
      if (path.endsWith('/ssh-console')) return json(records[slug])
      if (path.endsWith('/members')) return json([member(slug === 'second' ? 'two' : 'one')])
      if (path.endsWith('/credentials') && init?.method !== 'POST')
        return json([{ id: 'shared', name: 'shared SSH key', kind: 'keypair' }])
      if (
        (path.endsWith('/mysql-targets') || path.endsWith('/redis-targets')) &&
        init?.method !== 'POST'
      )
        return json([])
      const body = JSON.parse(String(init?.body || '{}'))
      requests.push({ path, body })
      if (path.endsWith('/credentials') && init?.method === 'POST')
        return json({ id: 'new-password', name: body.name, kind: body.kind }, 201)
      if (path.endsWith('/ssh-targets') && init?.method === 'POST') {
        const app = {
          ...target('created', body.host),
          ...body,
          console_state: target('created', body.host).console_state,
        }
        records[slug].push(app)
        return json(app, 201)
      }
      if (path.includes('/ssh-targets/') && init?.method === 'PUT') {
        const body = JSON.parse(String(init?.body || '{}'))
        const name = decodeURIComponent(path.split('/').pop() ?? '')
        const app = records[slug].find((entry) => entry.name === name)
        if (!app) throw new Error('unknown ssh target')
        const changes: Record<string, unknown> = { ...body }
        delete changes.expected_version
        Object.assign(app, changes)
        return json(app)
      }
      if (path.endsWith('/check')) {
        const app = records[slug].find((a) =>
          path.includes('/' + encodeURIComponent(a.name) + '/check'),
        )
        if (!app) throw new Error('unknown checked application')
        app.console_state = {
          version: 2,
          phase: failCheck ? 'draft' : 'ready',
          check_status: failCheck ? 'failed' : 'passed',
          fingerprint: 'SHA256:unit-fixture',
          checked_at: 1700000000,
          error: failCheck ? 'authentication rejected' : null,
        }
        return json(app.console_state)
      }
      throw new Error('Unexpected API request')
    }),
  )
  return {
    records,
    requests,
    failLoad: (value: boolean) => {
      fail = value
    },
    failCheck: (value: boolean) => {
      failCheck = value
    },
  }
}
async function mountedPage(path = '/applications') {
  await refreshWorkspaces()
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:pathMatch(.*)*', component: ApplicationsPage }],
  })
  await router.push(path)
  const wrapper = mount(ApplicationsPage, { global: { plugins: [router] } })
  await flushPromises()
  return { wrapper, router }
}
async function overview() {
  return (await mountedPage()).wrapper
}
function field(name: string) {
  const label = [...document.querySelectorAll<HTMLLabelElement>('label')].find((label) =>
    label.textContent?.trim().startsWith(name),
  )
  if (!label?.control) throw new Error('Missing field ' + name)
  return new DOMWrapper(label.control)
}
function click(name: string) {
  const button = [...document.querySelectorAll<HTMLButtonElement>('button')].find(
    (button) => button.textContent?.trim() === name,
  )
  if (!button) throw new Error('Missing button ' + name)
  button.click()
}
async function openEdit(wrapper: Awaited<ReturnType<typeof overview>>) {
  await wrapper.get('.application-card').trigger('click')
  await flushPromises()
  click('Edit application')
  await flushPromises()
}
beforeEach(() => {
  clearWorkspaces()
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn(), removeItem: vi.fn() })
  setToken('test-admin')
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
})
afterEach(() => {
  clearWorkspaces()
  clearToken()
  vi.unstubAllGlobals()
})
it('shows only the current workspace and changes the inventory when the shared workspace scope changes', async () => {
  fixture()
  const wrapper = await overview()
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('first.example.test')
  expect(wrapper.text()).not.toContain('second.example.test')
  selectWorkspace('second')
  await flushPromises()
  expect(wrapper.text()).toContain('second.example.test')
  expect(wrapper.text()).not.toContain('first.example.test')
  await wrapper.get('input[type=search]').setValue('does-not-exist')
  expect(wrapper.text()).toContain('No matching applications')
  wrapper.unmount()
})
it('keeps exactly one create button and opens the new application dialog', async () => {
  fixture({ pluginTypes: [pluginType()] })
  const { wrapper, router } = await mountedPage()
  const create = wrapper.findAll('button').filter((button) => button.text() === 'New application')
  expect(create).toHaveLength(1)
  const retired = [
    'New SSH application',
    'New MySQL application',
    'New Redis application',
    'New plugin application',
  ]
  expect(
    wrapper.findAll('button').filter((button) => retired.includes(button.text())),
  ).toHaveLength(0)
  await create[0]!.trigger('click')
  await flushPromises()
  const dialog = document.querySelector('dialog[open]')
  expect(dialog).not.toBeNull()
  expect(dialog?.textContent).toContain('New application')
  expect(dialog?.textContent).toContain('Application name')
  // Creating is a dialog on the list page, not a route change.
  expect(router.currentRoute.value.path).toBe('/applications')
  wrapper.unmount()
})
it('consumes the one-shot created signal, shows the success notice and clears the query', async () => {
  fixture()
  const { wrapper, router } = await mountedPage('/applications?created=1')
  expect(wrapper.text()).toContain('Application created.')
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(router.currentRoute.value.path).toBe('/applications')
  expect(router.currentRoute.value.query.created).toBeUndefined()
  wrapper.unmount()
})
it('reports a failed inventory load and retries the current scope without presenting it as an empty inventory', async () => {
  const fx = fixture()
  await refreshWorkspaces()
  selectWorkspace('second')
  fx.failLoad(true)
  const wrapper = await overview()
  expect(wrapper.get('[role=alert]').text()).toContain('inventory unavailable')
  expect(wrapper.findAll('.application-card')).toHaveLength(0)
  expect(wrapper.text()).not.toContain('No applications yet')
  fx.failLoad(false)
  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'Try again')!
    .trigger('click')
  await flushPromises()
  expect(wrapper.text()).toContain('second.example.test')
  expect(wrapper.text()).not.toContain('first.example.test')
  expect(wrapper.find('[role=alert]').exists()).toBe(false)
  wrapper.unmount()
})
it('detects a saved application through the actual check API before presenting an authorization action', async () => {
  const fx = fixture()
  const wrapper = await overview()
  await wrapper.get('.application-card').trigger('click')
  await flushPromises()
  expect(document.body.textContent).not.toContain('Authorize Agent')
  click('Check connection')
  await flushPromises()
  expect(fx.requests.find((r) => r.path.endsWith('/check'))?.body).toEqual({
    expected_version: 1,
    replace_host_trust: false,
  })
  expect(document.body.textContent).toContain('Connection verified')
  expect(document.body.textContent).toContain('Authorize Agent')
  wrapper.unmount()
})
it('edits and checks an application with an existing credential from its card', async () => {
  const fx = fixture()
  const wrapper = await overview()
  await openEdit(wrapper)
  expect(document.body.textContent).not.toContain('Add SSH jump')
  await field('Application name').setValue('node-99')
  await field('Host').setValue('node-99.internal')
  await field('SSH Account').setValue('ubuntu')
  click('Save and check')
  await flushPromises()
  expect(fx.requests.find((r) => r.path.endsWith('/ssh-targets/test-server'))?.body).toMatchObject({
    name: 'node-99',
    host: 'node-99.internal',
    user: 'ubuntu',
    credential_ref: 'cred_shared',
    authentication: 'private_key',
    connection_route: { proxy: null, jump_hosts: [] },
    expected_version: 1,
  })
  expect(fx.requests.some((r) => r.path.endsWith('/node-99/check'))).toBe(true)
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('node-99')
  wrapper.unmount()
})
it('keeps a failed Chinese-named edit and preserves password whitespace when creating its reusable credential', async () => {
  const fx = fixture()
  fx.failCheck(true)
  const wrapper = await overview()
  await openEdit(wrapper)
  await field('Application name').setValue('中文业务主机')
  await field('Host').setValue('private.internal')
  await field('Description').setValue('用于测试与部署')
  click('New credential')
  await flushPromises()
  await field('Type').setValue('password')
  await flushPromises()
  await field('Password').setValue(' whitespace-canary ')
  click('Save and check')
  await flushPromises()
  expect(fx.requests.find((r) => r.path.endsWith('/credentials'))?.body).toMatchObject({
    kind: 'password',
    data: { password: ' whitespace-canary ' },
  })
  expect(fx.requests.find((r) => r.path.endsWith('/ssh-targets/test-server'))?.body).toMatchObject({
    name: '中文业务主机',
    description: '用于测试与部署',
    credential_ref: 'cred_new-password',
  })
  expect(document.body.textContent).toContain('authentication rejected')
  expect(document.body.textContent).not.toContain('Authorize Agent')
  expect(document.body.textContent).not.toContain('whitespace-canary')
  wrapper.unmount()
})

function pluginType(): ApplicationTypeView {
  return {
    type_id: 'org.example.kv/cache',
    display_name: 'Example cache',

    declaration: {
      id: 'org.example.kv/cache',
      display_name: 'Example cache',
      config_schema_version: 1,
      config_schema: { type: 'object', additionalProperties: false, properties: {} },
      credential_slots: [],
      network_slots: [],
      operations: [],
      ui: { field_order: [] },
    },
  }
}
it('renders application names and types in one grid with a single search and count', async () => {
  const summary: ApplicationSummary = {
    id: 'plugin-app',
    name: 'cache-app',
    type_id: 'org.example.kv/cache',
    operations: ['kv.read'],
    policy: { enabled: true, max_duration_seconds: 30 },

    config_version: 1,
    connection_state: 'connected',
  }
  const detail: ApplicationDetail = {
    id: 'plugin-app',
    name: 'cache-app',

    type_id: 'org.example.kv/cache',

    config_schema_version: 1,
    config: {},
    credential_bindings: {},
    network_bindings: {},
    operations: ['kv.read'],
    policy: { enabled: true, max_duration_seconds: 30 },
    config_version: 1,
    connection_state: { state: 'connected', checked_config_version: 1, checked_at: '' },
    created_at: '',
    updated_at: '',
  }
  fixture({
    pluginTypes: [pluginType()],
    pluginApplications: [summary],
    pluginDetails: { 'plugin-app': detail },
  })
  const wrapper = await overview()
  expect(wrapper.findAll('.application-card')).toHaveLength(2)
  expect(wrapper.text()).toContain('SSH')
  expect(wrapper.text()).toContain('Example cache')
  expect(wrapper.text()).not.toContain('sha256:')
  expect(wrapper.text()).not.toContain('Native compatibility')
  // One search box and one count for the whole list.
  expect(wrapper.findAll('input[type=search]')).toHaveLength(1)
  expect(wrapper.text().match(/\d+ applications/g)).toEqual(['2 applications'])
  expect(wrapper.text()).not.toContain('Plugin applications')
  wrapper.unmount()
})
it('offers one create entry point without retired migration', async () => {
  fixture()
  let wrapper = await overview()
  const labels = () =>
    wrapper
      .findAll('button')
      .map((button) => button.text())
      .filter((label) => label.length > 0)
  // Creation is always the single toolbar entry point; the removed native
  // create buttons must not come back.
  expect(labels().filter((label) => label === 'New application')).toHaveLength(1)
  expect(labels()).not.toContain('New plugin application')
  expect(labels()).not.toContain('New SSH application')
  expect(labels()).not.toContain('Switch compatible applications')
  expect(labels()).not.toContain('Switch all revisions')
  wrapper.unmount()

  fixture({ pluginTypes: [pluginType()] })
  wrapper = await overview()
  // A remaining native row makes the compatibility migration applicable; the
  // single create button does not depend on the installed types.
  expect(labels().filter((label) => label === 'New application')).toHaveLength(1)
  expect(labels()).not.toContain('Switch compatible applications')
  expect(labels()).not.toContain('Switch all revisions')
  wrapper.unmount()
})

const group = (id: string, name: string): ApplicationGroupSummary => ({
  id,
  name,
  application_count: 0,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
})
const groupedSummary = (id: string, name: string, groupId?: string): ApplicationSummary => ({
  id,
  name,
  type_id: 'org.example.kv/cache',
  operations: ['kv.read'],
  policy: { enabled: true, max_duration_seconds: 30 },

  config_version: 1,
  connection_state: 'connected',
  ...(groupId ? { group_id: groupId } : {}),
})
it('renders one section per group in creation order and the ungrouped section last', async () => {
  fixture({
    groups: [group('g-fev', 'fev'), group('g-pro', 'pro')],
    pluginApplications: [
      groupedSummary('plugin-fev', 'cache-fev', 'g-fev'),
      groupedSummary('plugin-pro', 'cache-pro', 'g-pro'),
    ],
  })
  const wrapper = await overview()
  expect(wrapper.findAll('.application-card')).toHaveLength(3)
  const sections = wrapper.findAll('section')
  expect(sections.map((section) => section.attributes('aria-label'))).toEqual([
    'fev',
    'pro',
    'Ungrouped',
  ])
  expect(sections[0].findAll('.application-card')).toHaveLength(1)
  expect(sections[1].findAll('.application-card')).toHaveLength(1)
  // The native application has no group and lands in the trailing section.
  expect(sections[2].text()).toContain('first.example.test')
  // One total count for the whole list plus one badge per section.
  expect(wrapper.text().match(/\d+ applications/g)).toEqual(['3 applications'])
  wrapper.unmount()
})
it('hides groups without matches while searching across sections', async () => {
  fixture({
    groups: [group('g-fev', 'fev'), group('g-pro', 'pro')],
    pluginApplications: [
      groupedSummary('plugin-fev', 'cache-fev', 'g-fev'),
      groupedSummary('plugin-pro', 'cache-pro', 'g-pro'),
    ],
  })
  const wrapper = await overview()
  await wrapper.get('input[type=search]').setValue('PRO cache')
  await flushPromises()
  const sections = wrapper.findAll('section')
  expect(sections).toHaveLength(1)
  expect(sections[0].attributes('aria-label')).toBe('pro')
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('1 application')
  wrapper.unmount()
})

it('restores collapsed groups in their own workspace and still shows matching search results', async () => {
  const savedKey = 'veilway.application-groups.first'
  const storage = new Map<string, string>()
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => storage.set(key, value),
    removeItem: (key: string) => storage.delete(key),
  })
  fixture({
    groups: [group('g-pro', 'pro')],
    pluginApplications: [groupedSummary('plugin-pro', 'cache-pro', 'g-pro')],
  })
  const wrapper = await overview()
  const section = wrapper.get('section[aria-label="pro"]')
  await section.get('button[aria-expanded="true"]').trigger('click')
  expect(section.find('.application-card').exists()).toBe(false)
  expect(localStorage.getItem(savedKey)).toBe('["g-pro"]')
  wrapper.unmount()

  const reopened = await overview()
  expect(reopened.get('section[aria-label="pro"]').find('.application-card').exists()).toBe(false)
  await reopened.get('input[type=search]').setValue('pro cache')
  expect(reopened.get('section[aria-label="pro"]').find('.application-card').exists()).toBe(true)
  reopened.unmount()
  localStorage.removeItem(savedKey)
})
it('posts a new group name from the toolbar dialog and reloads the sections', async () => {
  const fx = fixture()
  const wrapper = await overview()
  click('New group')
  await flushPromises()
  await field('Group name').setValue('fev')
  click('Create')
  await flushPromises()
  expect(fx.requests.find((r) => r.path.endsWith('/application-groups'))?.body).toEqual({
    name: 'fev',
  })
  expect(wrapper.text()).toContain('Group created.')
  expect(wrapper.text()).toContain('fev')
  wrapper.unmount()
})
it('moves an application into a group through the assignment endpoint', async () => {
  const fx = fixture({ groups: [group('g-fev', 'fev')] })
  const wrapper = await overview()
  // The card action lives in the mounted page, while dialog controls below it
  // are teleported outside the wrapper.
  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'Move to group')
    ?.trigger('click')
  await flushPromises()
  const trigger = document.querySelector<HTMLButtonElement>('button[aria-label="Move to group"]')
  expect(trigger).not.toBeNull()
  trigger?.click()
  await flushPromises()
  const option = [...document.querySelectorAll<HTMLElement>('[role=option]')].find(
    (candidate) => candidate.textContent?.trim() === 'fev',
  )
  expect(option).toBeTruthy()
  option?.click()
  await flushPromises()
  click('Save')
  await flushPromises()
  expect(fx.requests.find((r) => r.path.endsWith('/group'))?.body).toEqual({ group_id: 'g-fev' })
  expect(wrapper.text()).toContain('Application moved.')
  // The reloaded directory puts the native application under its new group.
  const sections = wrapper.findAll('section')
  expect(sections).toHaveLength(1)
  expect(sections[0].attributes('aria-label')).toBe('fev')
  expect(sections[0].findAll('.application-card')).toHaveLength(1)
  wrapper.unmount()
})
it('filters the list by group from the toolbar selector', async () => {
  fixture({
    groups: [group('g-fev', 'fev'), group('g-pro', 'pro')],
    pluginApplications: [
      groupedSummary('plugin-fev', 'cache-fev', 'g-fev'),
      groupedSummary('plugin-pro', 'cache-pro', 'g-pro'),
    ],
  })
  const wrapper = await overview()
  const filter = wrapper
    .findAllComponents(BaseSelect)
    .find((component) => component.props('ariaLabel') === 'Filter by group')
  expect(filter).toBeTruthy()
  const sections = () =>
    wrapper.findAll('section').map((section) => section.attributes('aria-label'))
  expect(sections()).toEqual(['fev', 'pro', 'Ungrouped'])

  filter!.vm.$emit('update:modelValue', 'g-fev')
  await flushPromises()
  expect(sections()).toEqual(['fev'])
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('1 application')

  filter!.vm.$emit('update:modelValue', 'ungrouped')
  await flushPromises()
  expect(sections()).toEqual(['Ungrouped'])
  expect(wrapper.findAll('.application-card')).toHaveLength(1)

  filter!.vm.$emit('update:modelValue', 'all')
  await flushPromises()
  expect(wrapper.findAll('.application-card')).toHaveLength(3)
  wrapper.unmount()
})
