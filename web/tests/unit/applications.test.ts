import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { DOMWrapper, enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import ApplicationsPage from '../../src/features/applications/ApplicationsPage.vue'
import BaseSelect from '../../src/components/base/BaseSelect.vue'
import {
  establishOidcSession,
  clearSession,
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
  let fail = false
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
      const headers = new Headers(init?.headers)
      expect(headers.has('authorization')).toBe(false)
      const method = init?.method ?? 'GET'
      if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
        expect(headers.get('X-CSRF-Token')).toBe('test-admin')
      }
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
          ...(slug === 'first'
            ? (options.pluginApplications ?? []).map((app) => ({
                ...app,
                ...(Object.hasOwn(assignments, app.id) ? { group_id: assignments[app.id] } : {}),
              }))
            : []),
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
      throw new Error('Unexpected API request')
    }),
  )
  return {
    records,
    requests,
    failLoad: (value: boolean) => {
      fail = value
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
  establishOidcSession('test-admin')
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
it('shows the retired legacy connection check without offering a check or trust update', async () => {
  const fx = fixture()
  const wrapper = await overview()
  await wrapper.get('.application-card').trigger('click')
  await flushPromises()
  expect(document.body.textContent).toContain(
    'Connection checks for legacy SSH targets are retired.',
  )
  expect(document.body.textContent).not.toContain('Check connection')
  expect(document.body.textContent).not.toContain('Update host trust')
  expect(fx.requests.some((r) => r.path.endsWith('/check'))).toBe(false)
  wrapper.unmount()
})
it('edits a legacy target with an existing credential without starting a connection check', async () => {
  const fx = fixture()
  const wrapper = await overview()
  await openEdit(wrapper)
  expect(document.body.textContent).not.toContain('Add SSH jump')
  await field('Application name').setValue('node-99')
  await field('Host').setValue('node-99.internal')
  await field('SSH Account').setValue('ubuntu')
  await new DOMWrapper(document.querySelector('button[form="ssh-application-form"]')!).trigger(
    'click',
  )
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
  expect(fx.requests.some((r) => r.path.endsWith('/node-99/check'))).toBe(false)
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('node-99')
  wrapper.unmount()
})
it('saves a Chinese-named legacy target and preserves password whitespace in its reusable credential', async () => {
  const fx = fixture()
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
  await new DOMWrapper(document.querySelector('button[form="ssh-application-form"]')!).trigger(
    'click',
  )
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
  expect(fx.requests.some((r) => r.path.endsWith('/check'))).toBe(false)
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
  expect(wrapper.get('.catalog-column-head').text()).toContain('Connection latency')
  expect(wrapper.get('.application-status').text()).toBe('Latency unavailable')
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
it('renders horizontal group tabs above a single unified table and filters by active tab', async () => {
  fixture({
    groups: [group('g-fev', 'fev'), group('g-pro', 'pro')],
    pluginApplications: [
      groupedSummary('plugin-fev', 'cache-fev', 'g-fev'),
      groupedSummary('plugin-pro', 'cache-pro', 'g-pro'),
    ],
  })
  const wrapper = await overview()
  // Single unified table with one header, never repeated per group.
  expect(wrapper.findAll('.catalog-column-head')).toHaveLength(1)
  expect(wrapper.findAll('.application-card')).toHaveLength(3)
  const tabs = wrapper.findAll('[role="tab"]')
  expect(tabs.map((tab) => tab.text())).toEqual(['All3', 'fev1', 'pro1', 'Ungrouped1'])
  expect(wrapper.text().match(/\d+ applications/g)).toEqual(['3 applications'])

  await tabs[1]!.trigger('click')
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('cache-fev')
  expect(wrapper.text()).not.toContain('cache-pro')

  await tabs[3]!.trigger('click')
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('first.example.test')
  wrapper.unmount()
})
it('updates tab match counts while searching and links to matches in other groups', async () => {
  fixture({
    groups: [group('g-fev', 'fev'), group('g-pro', 'pro')],
    pluginApplications: [
      groupedSummary('plugin-fev', 'cache-fev', 'g-fev'),
      groupedSummary('plugin-pro', 'cache-pro', 'g-pro'),
    ],
  })
  const wrapper = await overview()
  const tabs = () => wrapper.findAll('[role="tab"]')
  await tabs()[1]!.trigger('click')
  await wrapper.get('input[type=search]').setValue('PRO cache')
  await flushPromises()
  // Searching inside "fev" shows a shortcut to the match in "pro".
  expect(wrapper.findAll('.application-card')).toHaveLength(0)
  expect(wrapper.text()).toContain('1 matching applications in other groups.')
  expect(tabs().map((tab) => tab.text())).toEqual(['All1', 'fev0', 'pro1', 'Ungrouped0'])

  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'Show all groups')!
    .trigger('click')
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('cache-pro')
  wrapper.unmount()
})

it('restores the active group tab per workspace from localStorage', async () => {
  const savedKey = 'veilway.active-application-group.first'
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
  const proTab = wrapper.findAll('[role="tab"]').find((tab) => tab.text().includes('pro'))!
  await proTab.trigger('click')
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('cache-pro')
  expect(localStorage.getItem(savedKey)).toBe('g-pro')
  wrapper.unmount()

  const reopened = await overview()
  expect(reopened.findAll('.application-card')).toHaveLength(1)
  expect(reopened.text()).toContain('cache-pro')
  expect(reopened.text()).not.toContain('first.example.test')
  reopened.unmount()
  localStorage.removeItem(savedKey)
})
it('posts a new group name from the toolbar dialog and activates the new tab', async () => {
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
  expect(wrapper.text()).toContain('No applications in fev')
  wrapper.unmount()
})
it('moves an application into a group via modal, inline switcher, and drag-and-drop', async () => {
  const fx = fixture({
    pluginTypes: [pluginType()],
    groups: [group('g-fev', 'fev'), group('g-pro', 'pro')],
    pluginApplications: [groupedSummary('plugin-pro', 'cache-pro', 'g-pro')],
  })
  const wrapper = await overview()
  // 1. Move legacy SSH row via the Move to group modal.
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

  // 2. Quick-switch group inline on the connection row without opening a modal.
  const chipTrigger = wrapper.get('button[aria-label="Change group for cache-pro"]')
  await chipTrigger.trigger('click')
  await flushPromises()
  const fevOption = wrapper
    .findAll('.row-group-popover button')
    .find((button) => button.text().trim() === 'fev')
  expect(fevOption).toBeTruthy()
  await fevOption!.trigger('click')
  await flushPromises()
  expect(fx.requests.filter((r) => r.path.endsWith('/plugin-pro/group'))[0]?.body).toEqual({
    group_id: 'g-fev',
  })

  // 3. Drag a row onto a group tab to move it directly.
  const rowTile = wrapper.get('#catalog-application-plugin-pro')
  await rowTile.trigger('dragstart')
  const proTabWrap = wrapper
    .findAll('.catalog-group-tab-wrap')
    .find((wrap) => wrap.text().includes('pro'))!
  await proTabWrap.trigger('dragover')
  await proTabWrap.trigger('drop')
  await flushPromises()
  expect(fx.requests.filter((r) => r.path.endsWith('/plugin-pro/group')).at(-1)?.body).toEqual({
    group_id: 'g-pro',
  })
  wrapper.unmount()
})
it('shows empty group quick-add and move-existing actions without a redundant group dropdown', async () => {
  const fx = fixture({
    pluginTypes: [pluginType()],
    groups: [group('g-fev', 'fev'), group('g-pro', 'pro')],
    pluginApplications: [groupedSummary('plugin-pro', 'cache-pro', 'g-pro')],
  })
  const wrapper = await overview()
  const groupFilter = wrapper
    .findAllComponents(BaseSelect)
    .find((component) => component.props('ariaLabel') === 'Filter by group')
  expect(groupFilter).toBeUndefined()

  // Switch to empty group "fev" tab -> actionable empty state with Add & Move existing.
  const fevTab = wrapper.findAll('[role="tab"]').find((tab) => tab.text().includes('fev'))!
  await fevTab.trigger('click')
  expect(wrapper.text()).toContain('No applications in fev')
  const moveExisting = wrapper
    .findAll('button')
    .find((button) => button.text() === 'Move existing applications')
  expect(moveExisting).toBeTruthy()
  await moveExisting!.trigger('click')
  await flushPromises()
  expect(document.body.textContent).toContain('Move applications into fev')
  expect(document.body.textContent).toContain('cache-pro')

  const moveHere = [...document.querySelectorAll<HTMLButtonElement>('button')].find(
    (button) => button.textContent?.trim() === 'Move here',
  )
  expect(moveHere).toBeTruthy()
  moveHere!.click()
  await flushPromises()
  expect(fx.requests.find((r) => r.path.endsWith('/group'))?.body).toEqual({ group_id: 'g-fev' })
  wrapper.unmount()
})
