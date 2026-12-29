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
} from '../../src/lib/api'
import { clearWorkspaces, refreshWorkspaces, selectWorkspace } from '../../src/app/workspace'

enableAutoUnmount(afterEach)

const spaces = [
  { id: 'one', slug: 'first', display_name: 'First team' },
  { id: 'two', slug: 'second', display_name: 'Second team' },
]

function sshType(): ApplicationTypeView {
  return {
    type_id: 'ssh-tunnel',
    display_name: 'SSH',
    declaration: {
      id: 'ssh-tunnel',
      display_name: 'SSH',
      config_schema_version: 1,
      config_schema: { type: 'object', additionalProperties: false, properties: {} },
      credential_slots: [],
      network_slots: [],
      operations: [],
      ui: { field_order: [] },
    },
  }
}

const sshSummary = (id: string): ApplicationSummary => ({
  id,
  name: 'test-server',
  type_id: 'ssh-tunnel',
  operations: ['ssh.connect'],
  policy: { enabled: true, max_duration_seconds: 30 },
  config_version: 1,
  connection_state: 'draft',
})

const sshDetail = (id: string, host: string): ApplicationDetail => ({
  id,
  name: 'test-server',
  type_id: 'ssh-tunnel',
  config_schema_version: 1,
  config: { host, port: 22, user: 'developer' },
  credential_bindings: {},
  network_bindings: { database: { transport: 'tcp', host, port: 22 } },
  operations: ['ssh.connect'],
  policy: { enabled: true, max_duration_seconds: 30 },
  config_version: 1,
  connection_state: { state: 'draft' },
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
})

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })

function fixture(
  options: {
    pluginTypes?: ApplicationTypeView[]
    pluginApplications?: ApplicationSummary[]
    pluginDetails?: Record<string, ApplicationDetail>
    /** Groups seeded in the first workspace, in creation order. */
    groups?: ApplicationGroupSummary[]
  } = {},
) {
  const summaries: Record<string, ApplicationSummary[]> = {
    first: [sshSummary('a')],
    second: [sshSummary('b')],
  }
  const details: Record<string, ApplicationDetail> = {
    a: sshDetail('a', 'first.example.test'),
    b: sshDetail('b', 'second.example.test'),
    ...(options.pluginDetails ?? {}),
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
      if (path === '/api/v1/application-types')
        return json([sshType(), ...(options.pluginTypes ?? [])])
      if (path.endsWith('/application-groups') && (init?.method || 'GET') === 'GET')
        return json(groupRecords[slug])
      if (path.endsWith('/application-groups') && init?.method === 'POST') {
        const body = JSON.parse(String(init?.body || '{}'))
        requests.push({ path, body })
        const created: ApplicationGroupSummary = {
          id: 'group-' + (groupRecords[slug].length + 1),
          parent_id: body.parent_id ?? null,
          name: String(body.name),
          application_count: 0,
          created_at: '2026-01-01T00:00:00Z',
          updated_at: '2026-01-01T00:00:00Z',
        }
        groupRecords[slug].push(created)
        return json(created, 201)
      }
      if (
        path.includes('/application-groups/') &&
        path.endsWith('/policy') &&
        init?.method === 'POST'
      ) {
        const body = JSON.parse(String(init?.body || '{}'))
        requests.push({ path, body })
        return json({ enabled: Boolean(body.enabled), updated_count: 2 })
      }
      if (path.includes('/application-groups/') && init?.method === 'PATCH') {
        const body = JSON.parse(String(init?.body || '{}'))
        requests.push({ path, body })
        const id = path.split('/').pop() ?? ''
        const group = groupRecords[slug].find((entry) => entry.id === id)
        if (!group) throw new Error('unknown application group')
        if (typeof body.name === 'string') group.name = body.name
        if (Object.hasOwn(body, 'parent_id')) group.parent_id = body.parent_id ?? null
        return json(group)
      }
      if (path.includes('/application-groups/') && init?.method === 'DELETE') {
        requests.push({ path, body: {} })
        const id = path.split('/').pop() ?? ''
        const target = groupRecords[slug].find((entry) => entry.id === id)
        for (const entry of groupRecords[slug]) {
          if (entry.parent_id === id) entry.parent_id = target?.parent_id ?? null
        }
        groupRecords[slug] = groupRecords[slug].filter((entry) => entry.id !== id)
        return new Response(null, { status: 204 })
      }
      if (path.endsWith('/group') && init?.method === 'PUT') {
        const body = JSON.parse(String(init?.body || '{}'))
        requests.push({ path, body })
        const id = path.split('/').slice(-2)[0]!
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
          ...summaries[slug]!.map((app) => ({
            ...app,
            ...(assignments[app.id] ? { group_id: assignments[app.id] } : {}),
          })),
        ])
      }
      if (path.includes('/applications/') && (init?.method || 'GET') === 'GET') {
        const id = path.split('/').pop() ?? ''
        const detail = details[id]
        return detail
          ? json(detail)
          : json({ error: { code: 'NOT_FOUND', message: 'unknown application' } }, 404)
      }
      if (path.endsWith('/members')) return json([member(slug === 'second' ? 'two' : 'one')])
      if (path.endsWith('/credentials') && init?.method !== 'POST')
        return json([{ id: 'shared', name: 'shared SSH key', kind: 'keypair' }])
      throw new Error(`Unexpected API request ${method} ${path}`)
    }),
  )
  return {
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
  expect(labels().filter((label) => label === 'New application')).toHaveLength(1)
  expect(labels()).not.toContain('New plugin application')
  expect(labels()).not.toContain('New SSH application')
  expect(labels()).not.toContain('Switch compatible applications')
  expect(labels()).not.toContain('Switch all revisions')
  wrapper.unmount()

  fixture({ pluginTypes: [pluginType()] })
  wrapper = await overview()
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

it('renders Finder Tree List folder rows inside the unified table and supports inline expansion and folder drill-down', async () => {
  fixture({
    groups: [group('g-fev', 'fev'), group('g-pro', 'pro')],
    pluginApplications: [
      groupedSummary('plugin-fev', 'cache-fev', 'g-fev'),
      groupedSummary('plugin-pro', 'cache-pro', 'g-pro'),
    ],
  })
  const wrapper = await overview()
  expect(wrapper.findAll('.catalog-column-head')).toHaveLength(1)
  // Root Tree List starts with 2 collapsed folder rows + 1 ungrouped application row
  expect(wrapper.findAll('[data-folder-row]')).toHaveLength(2)
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('first.example.test')
  expect(wrapper.text().match(/\d+ applications/g)).toContain('3 applications')

  // Expand `fev` inline -> reveals `cache-fev` indented inside the same table
  await wrapper.get('button[aria-label="Expand fev"]').trigger('click')
  expect(wrapper.findAll('.application-card')).toHaveLength(2)
  expect(wrapper.text()).toContain('cache-fev')
  expect(wrapper.text()).not.toContain('cache-pro')

  // Drill into `fev` via Open folder -> breadcrumb updates and scopes to `fev`
  await wrapper.get('[data-open-folder="g-fev"]').trigger('click')
  expect(wrapper.get('nav[aria-label="Folder path"]').text()).toContain('fev')
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('cache-fev')

  // Click Ungrouped pill in Finder path bar -> filters to ungrouped applications
  await wrapper.get('[data-select-ungrouped]').trigger('click')
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('first.example.test')
  wrapper.unmount()
})

it('supports Finder search scope (All applications vs Current folder) and links to matches in other groups', async () => {
  fixture({
    groups: [group('g-fev', 'fev'), group('g-pro', 'pro')],
    pluginApplications: [
      groupedSummary('plugin-fev', 'cache-fev', 'g-fev'),
      groupedSummary('plugin-pro', 'cache-pro', 'g-pro'),
    ],
  })
  const wrapper = await overview()
  await wrapper.get('[data-open-folder="g-fev"]').trigger('click')
  await wrapper.get('input[type=search]').setValue('PRO cache')
  await flushPromises()

  // Finder search defaults to `All applications` scope while remembering current folder
  expect(wrapper.find('[data-finder-search-scope]').exists()).toBe(true)
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('cache-pro')

  // Toggle scope to Current folder (`fev`) -> shows empty match hint + Show all groups action
  await wrapper.get('[data-search-scope="current"]').trigger('click')
  expect(wrapper.findAll('.application-card')).toHaveLength(0)
  expect(wrapper.text()).toContain('1 matching applications in other groups.')

  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'Show all groups')!
    .trigger('click')
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('cache-pro')

  // Clearing search automatically restores position inside `fev`
  await wrapper.get('input[type=search]').setValue('')
  await flushPromises()
  expect(wrapper.get('nav[aria-label="Folder path"]').text()).toContain('fev')
  expect(wrapper.text()).toContain('cache-fev')
  wrapper.unmount()
})

it('restores active folder and Finder view mode (List vs Columns + Inspector) per workspace from localStorage', async () => {
  const savedGroupKey = 'veilway.active-application-group.first'
  const savedViewKey = 'veilway.applications-view-mode.first'
  const storage = new Map<string, string>()
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => storage.set(key, value),
    removeItem: (key: string) => storage.delete(key),
  })
  fixture({
    pluginTypes: [pluginType()],
    groups: [group('g-pro', 'pro')],
    pluginApplications: [groupedSummary('plugin-pro', 'cache-pro', 'g-pro')],
    pluginDetails: {
      'plugin-pro': {
        id: 'plugin-pro',
        name: 'cache-pro',
        type_id: 'org.example.kv/cache',
        config_schema_version: 1,
        config: { host: '10.88.1.9', port: 6379 },
        credential_bindings: {},
        network_bindings: {},
        operations: ['kv.read'],
        policy: { enabled: true, max_duration_seconds: 30 },
        config_version: 1,
        connection_state: {
          state: 'connected',
          checked_config_version: 1,
          checked_at: '2026-01-01T00:00:00Z',
        },
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    },
  })
  const wrapper = await overview()
  await wrapper.get('[data-open-folder="g-pro"]').trigger('click')
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('cache-pro')
  expect(localStorage.getItem(savedGroupKey)).toBe('g-pro')

  // Switch to macOS Finder Columns view -> shows Miller Columns + Inspector preview pane
  await wrapper.get('[data-finder-view="columns"]').trigger('click')
  expect(localStorage.getItem(savedViewKey)).toBe('columns')
  expect(wrapper.find('[data-finder-columns]').exists()).toBe(true)
  expect(wrapper.find('[data-finder-column="root"]').exists()).toBe(true)
  expect(wrapper.find('[data-finder-column="g-pro"]').exists()).toBe(true)

  // Select `cache-pro` in the column -> Inspector displays its upstream endpoint & controls
  await wrapper.get('[data-column-app="plugin-pro"] button').trigger('click')
  const inspector = wrapper.get('[data-finder-inspector]')
  expect(inspector.text()).toContain('cache-pro')
  expect(inspector.text()).toContain('10.88.1.9:6379')
  wrapper.unmount()

  // Reopen page -> restores both `Columns` view and `g-pro` folder selection
  const reopened = await overview()
  expect(reopened.find('[data-finder-columns]').exists()).toBe(true)
  expect(reopened.find('[data-finder-column="g-pro"]').exists()).toBe(true)
  reopened.unmount()
  localStorage.removeItem(savedGroupKey)
  localStorage.removeItem(savedViewKey)
})

it('posts a new group name from the toolbar dialog and focuses the new folder', async () => {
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

it('moves an application into a group via modal, inline switcher, and drag-and-drop onto Finder folder rows', async () => {
  const fx = fixture({
    pluginTypes: [pluginType()],
    groups: [group('g-fev', 'fev'), group('g-pro', 'pro')],
    pluginApplications: [groupedSummary('plugin-pro', 'cache-pro', 'g-pro')],
  })
  const wrapper = await overview()
  // 1. Move ungrouped row via More actions -> Move to group modal.
  await wrapper.get('button[aria-label="More actions for test-server"]').trigger('click')
  await flushPromises()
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

  // Expand all folders so `cache-pro` is visible in the Tree List
  await wrapper.get('[data-toggle-expand-all]').trigger('click')

  // 2. Quick-switch group inline on the connection row without opening a modal.
  const chipTrigger = wrapper.get('button[aria-label="Change group for cache-pro"]')
  await chipTrigger.trigger('click')
  await flushPromises()
  const fevOption = wrapper
    .get('[role="region"][aria-label="Change group for cache-pro"]')
    .findAll('button')
    .find((button) => button.text().trim() === 'fev')
  expect(fevOption).toBeTruthy()
  await fevOption!.trigger('click')
  await flushPromises()
  expect(fx.requests.filter((r) => r.path.endsWith('/plugin-pro/group'))[0]?.body).toEqual({
    group_id: 'g-fev',
  })

  // 3. Drag a row directly onto a Finder folder row (`pro`) to move it, then onto root `All` breadcrumb to ungroup it.
  const rowTile = wrapper.get('#catalog-application-plugin-pro')
  await rowTile.trigger('dragstart')
  const proFolderRow = wrapper.get('[data-folder-row="g-pro"]')
  await proFolderRow.trigger('dragover')
  await proFolderRow.trigger('drop')
  await flushPromises()
  expect(fx.requests.filter((r) => r.path.endsWith('/plugin-pro/group')).at(-1)?.body).toEqual({
    group_id: 'g-pro',
  })

  await wrapper.get('#catalog-application-plugin-pro').trigger('dragstart')
  const allCrumb = wrapper.get('[data-breadcrumb-group="all"]')
  await allCrumb.trigger('dragover')
  await allCrumb.trigger('drop')
  await flushPromises()
  expect(fx.requests.filter((r) => r.path.endsWith('/plugin-pro/group')).at(-1)?.body).toEqual({
    group_id: null,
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

  await wrapper.get('[data-open-folder="g-fev"]').trigger('click')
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

it('supports nested 8-level folder trees, expand/collapse, subgroup creation, reparenting, and bulk subtree enable/disable', async () => {
  const chain: ApplicationGroupSummary[] = Array.from({ length: 8 }, (_, index) => ({
    id: `g-lvl-${index + 1}`,
    parent_id: index === 0 ? null : `g-lvl-${index}`,
    name: index === 0 ? 'Prod' : index === 1 ? 'Orders' : `Level${index + 1}`,
    application_count: 0,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }))
  const fx = fixture({
    pluginTypes: [pluginType()],
    groups: [...chain, { ...group('g-staging', 'Staging'), parent_id: null }],
    pluginApplications: [
      groupedSummary('app-prod', 'prod-bastion', 'g-lvl-1'),
      groupedSummary('app-orders', 'orders-cache', 'g-lvl-2'),
      groupedSummary('app-deep', 'deep-cache', 'g-lvl-8'),
    ],
  })
  const wrapper = await overview()

  // 1. Root shows top-level folders (`Prod` with 3 subtree apps, `Staging` with 0) + 1 ungrouped app.
  expect(
    wrapper.findAll('[data-folder-row]').map((el) => el.attributes('data-folder-row')),
  ).toEqual(['g-lvl-1', 'g-staging'])
  expect(wrapper.get('[data-folder-row="g-lvl-1"]').text()).toContain('3 applications')

  // 2. Expand `Prod` -> reveals subfolder `Orders` and direct app `prod-bastion`; expand `Orders` -> reveals `orders-cache`.
  await wrapper.get('button[aria-label="Expand Prod"]').trigger('click')
  expect(wrapper.text()).toContain('prod-bastion')
  expect(wrapper.find('[data-folder-row="g-lvl-2"]').exists()).toBe(true)

  await wrapper.get('button[aria-label="Expand Orders"]').trigger('click')
  expect(wrapper.text()).toContain('orders-cache')

  // 3. Expand all folders -> depth-8 `deep-cache` shows full 8-level path and `Level8` disables `New subgroup`.
  await wrapper.get('[data-toggle-expand-all]').trigger('click')
  const deepChip = wrapper.get('button[aria-label="Change group for deep-cache"]')
  expect(deepChip.text()).toContain('Prod/Orders/Level3/Level4/Level5/Level6/Level7/Level8')

  await wrapper.get('button[aria-label="More actions for Level8"]').trigger('click')
  await flushPromises()
  const newSubgroupAt8 = wrapper
    .get('[role="region"][aria-label="More actions for Level8"]')
    .findAll('button')
    .find((button) => button.text() === 'New subgroup')!
  expect(newSubgroupAt8.attributes('disabled')).toBeDefined()
  await wrapper.get('button[aria-label="More actions for Level8"]').trigger('click')
  await flushPromises()

  // 4. Create a subgroup under `Staging` -> sends `{ name: 'Core', parent_id: 'g-staging' }`.
  await wrapper.get('button[aria-label="More actions for Staging"]').trigger('click')
  await flushPromises()
  await wrapper
    .get('[role="region"][aria-label="More actions for Staging"]')
    .findAll('button')
    .find((button) => button.text() === 'New subgroup')!
    .trigger('click')
  await flushPromises()
  await field('Group name').setValue('Core')
  click('Create')
  await flushPromises()
  expect(fx.requests.find((r) => r.path.endsWith('/application-groups'))?.body).toEqual({
    name: 'Core',
    parent_id: 'g-staging',
  })

  // Return to root `All` via Finder breadcrumb path bar
  await wrapper.get('[data-breadcrumb-group="all"]').trigger('click')

  // 5. Reparent `Staging` under `Prod` via `Move group` -> sends `PATCH` `{ parent_id: 'g-lvl-1' }`.
  await wrapper.get('button[aria-label="More actions for Staging"]').trigger('click')
  await flushPromises()
  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'Move group')!
    .trigger('click')
  await flushPromises()
  document.querySelector<HTMLButtonElement>('button[aria-label="Parent group"]')?.click()
  await flushPromises()
  const prodOption = [...document.querySelectorAll<HTMLElement>('[role=option]')].find(
    (candidate) => candidate.textContent?.trim() === 'Prod',
  )
  expect(prodOption).toBeTruthy()
  prodOption!.click()
  await flushPromises()
  click('Save')
  await flushPromises()
  expect(fx.requests.find((r) => r.path.endsWith('/application-groups/g-staging'))?.body).toEqual({
    parent_id: 'g-lvl-1',
  })

  // 6. Bulk subtree disable & enable on `Prod` posts to `/application-groups/g-lvl-1/policy`.
  await wrapper.get('button[aria-label="More actions for Prod"]').trigger('click')
  await flushPromises()
  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'Disable all in folder')!
    .trigger('click')
  await flushPromises()
  expect(
    fx.requests.find((r) => r.path.endsWith('/application-groups/g-lvl-1/policy'))?.body,
  ).toEqual({ enabled: false })
  expect(wrapper.text()).toContain('Disabled applications in Prod.')

  await wrapper.get('button[aria-label="More actions for Prod"]').trigger('click')
  await flushPromises()
  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'Enable all in folder')!
    .trigger('click')
  await flushPromises()
  expect(
    fx.requests.filter((r) => r.path.endsWith('/application-groups/g-lvl-1/policy')).at(-1)?.body,
  ).toEqual({ enabled: true })
  expect(wrapper.text()).toContain('Enabled applications in Prod.')
  wrapper.unmount()
})

it('hides historical failure banners on paused applications and renders quiet single-line expandable diagnostics on enabled ones', async () => {
  fixture({
    pluginTypes: [pluginType()],
    pluginApplications: [
      {
        id: 'app-paused-fail',
        name: 'paused-bastion',
        type_id: 'org.example.kv/cache',
        operations: ['kv.read'],
        policy: { enabled: false, max_duration_seconds: 30 },
        config_version: 1,
        connection_state: 'failed',
      },
      {
        id: 'app-enabled-fail',
        name: 'active-bastion',
        type_id: 'org.example.kv/cache',
        operations: ['kv.read'],
        policy: { enabled: true, max_duration_seconds: 30 },
        config_version: 1,
        connection_state: 'failed',
      },
    ],
    pluginDetails: {
      'app-paused-fail': {
        id: 'app-paused-fail',
        name: 'paused-bastion',
        type_id: 'org.example.kv/cache',
        config_schema_version: 1,
        config: { host: '10.0.1.10', port: 22 },
        credential_bindings: {},
        network_bindings: {},
        operations: ['kv.read'],
        policy: { enabled: false, max_duration_seconds: 30 },
        config_version: 1,
        connection_state: {
          state: 'failed',
          checked_config_version: 1,
          checked_at: '2026-01-01T00:00:00Z',
          message: 'dial tcp 10.0.1.10:22: i/o timeout',
        },
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
      'app-enabled-fail': {
        id: 'app-enabled-fail',
        name: 'active-bastion',
        type_id: 'org.example.kv/cache',
        config_schema_version: 1,
        config: { host: '10.0.1.11', port: 22 },
        credential_bindings: {},
        network_bindings: {},
        operations: ['kv.read'],
        policy: { enabled: true, max_duration_seconds: 30 },
        config_version: 1,
        connection_state: {
          state: 'failed',
          checked_config_version: 1,
          checked_at: '2026-01-01T00:00:00Z',
          message: 'ssh handshake: permission denied',
        },
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    },
  })
  const wrapper = await overview()

  const pausedRow = wrapper.get('#catalog-application-app-paused-fail')
  const enabledRow = wrapper.get('#catalog-application-app-enabled-fail')

  // Paused row suppresses both the full alert banner and inline error pill
  expect(pausedRow.find('[role="alert"]').exists()).toBe(false)
  expect(pausedRow.find('[data-toggle-row-diagnostic]').exists()).toBe(false)
  expect(pausedRow.text()).toContain('Paused')

  // Enabled failed row shows quiet single-line inline pill without full alert banner until expanded
  expect(enabledRow.find('[role="alert"]').exists()).toBe(false)
  const diagToggle = enabledRow.get('[data-toggle-row-diagnostic]')
  expect(diagToggle.text()).toContain('ssh handshake: permission denied')

  await diagToggle.trigger('click')
  expect(enabledRow.find('[role="alert"]').exists()).toBe(true)
  expect(enabledRow.get('[role="alert"]').text()).toContain('ssh handshake: permission denied')
  wrapper.unmount()
})
