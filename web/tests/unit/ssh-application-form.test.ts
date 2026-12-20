import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import Form from '../../src/features/applications/ApplicationForm.vue'
import { clearWorkspaces, rememberWorkspace } from '../../src/app/workspace'
import { setLocale } from '../../src/lib/i18n'
import {
  clearSession,
  establishLocalSession,
  type ApplicationDetail,
  type ApplicationTypeView,
} from '../../src/lib/api'

enableAutoUnmount(afterEach)
const fingerprint = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
const type: ApplicationTypeView = {
  type_id: 'ssh-tunnel',
  display_name: 'SSH',
  declaration: {
    id: 'ssh-tunnel',
    display_name: 'SSH',
    config_schema_version: 1,
    config_schema: {
      type: 'object',
      required: ['host', 'port', 'user', 'host_key_sha256'],
      properties: {
        host: { type: 'string', title: 'Host' },
        port: { type: 'integer', title: 'Port', default: 22 },
        user: { type: 'string', title: 'SSH username' },
        host_key_sha256: { type: 'string' },
        authentication: { type: 'string', default: 'private_key' },
      },
    },
    credential_slots: [
      {
        alias: 'primary',
        display_name: 'SSH login credential',
        accepted_kinds: ['password', 'keypair'],
        required: true,
      },
    ],
    network_slots: [],
    operations: [],
    ui: { field_order: [] },
  },
}
const routedType: ApplicationTypeView = {
  ...type,
  declaration: {
    ...type.declaration,
    config_schema: {
      ...type.declaration.config_schema,
      properties: { ...type.declaration.config_schema.properties, route: { type: 'string' } },
    },
    credential_slots: [
      ...type.declaration.credential_slots,
      { alias: 'route_jump_0', required: false, accepted_kinds: ['keypair'] },
    ],
  },
}
const credential = { id: 'key-1', name: 'Deploy key', kind: 'keypair', enabled: true }
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })
function fixture() {
  const requests: { path: string; body: Record<string, unknown> }[] = []
  const fetcher = vi.fn(async (path: string, init?: RequestInit) => {
    if (!init?.method || init.method === 'GET') return json([credential])
    const body = JSON.parse(String(init.body || '{}'))
    requests.push({ path, body })
    if (path.endsWith('/ssh-host-key')) return json({ fingerprint })
    if (path.endsWith('/applications'))
      return json({ id: 'app-1', config_version: 1, connection_state: { state: 'draft' } })
    if (path.endsWith('/check'))
      return json({ connection_state: { state: 'connected', checked_config_version: 1 } })
    throw new Error(`Unexpected request ${path}`)
  })
  vi.stubGlobal('fetch', fetcher)
  return { requests, fetcher }
}
function form(editing?: ApplicationDetail, selectedType = type) {
  return mount(Form, {
    attachTo: document.body,
    props: {
      workspace: { id: 'w1', slug: 'ws', display_name: 'Personal' },
      type: selectedType,
      editing,
    },
    global: { stubs: { teleport: true } },
  })
}
type Wrapper = ReturnType<typeof form>
function input(wrapper: Wrapper, label: string) {
  const fieldLabel = wrapper.findAll('label').find((item) => item.text().startsWith(label))!
  return wrapper.get(`#${fieldLabel.attributes('for')}`)
}
async function openTab(wrapper: Wrapper, tab: 'general' | 'routing' | 'capabilities' | 'advanced') {
  await wrapper.get(`[data-form-tab="${tab}"]`).trigger('click')
}
async function openAdvanced(wrapper: Wrapper) {
  await openTab(wrapper, 'routing')
}
async function chooseConnectionMethod(wrapper: Wrapper, label: string) {
  const method = wrapper.get('[data-testid="connection-method"]')
  const option = method
    .findAll('label')
    .find((item) => item.text().trim() === label)!
    .get('input[type="radio"]')
  await option.setValue(true)
}
async function fill(wrapper: Wrapper) {
  await flushPromises()
  await input(wrapper, 'Application name').setValue('Production SSH')
  await input(wrapper, 'Host').setValue('ssh.example.test')
  await input(wrapper, 'SSH username').setValue('deploy')
  await wrapper
    .get('[data-credential-slot="primary"] [data-credential-mode="reusable"]')
    .trigger('click')
  await wrapper.get('[aria-haspopup="listbox"]').trigger('click')
  await wrapper.get('[role="option"]').trigger('click')
}
beforeEach(() => {
  clearWorkspaces()
  rememberWorkspace({ id: 'w1', slug: 'ws', display_name: 'Personal' })
  establishLocalSession('fixture')
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
})

it('keeps established host trust and the expected version when editing', async () => {
  const fx = fixture()
  const editing: ApplicationDetail = {
    id: 'app-1',
    name: 'Saved SSH',
    type_id: type.type_id,
    config_schema_version: 1,
    config: {
      host: 'saved.example.test',
      port: 2222,
      user: 'deploy',
      host_key_sha256: fingerprint,
      authentication: 'private_key',
    },
    credential_bindings: { primary: { credential_ref: 'cred_key-1' } },
    network_bindings: {},
    operations: [],
    policy: { enabled: true, max_duration_seconds: 30 },
    config_version: 7,
    connection_state: {
      state: 'connected',
      checked_config_version: 7,
      checked_at: '2026-11-21T00:00:00Z',
    },
    created_at: '',
    updated_at: '',
  }
  fx.fetcher.mockImplementation(async (path, init) => {
    if (!init?.method || init.method === 'GET') return json([credential])
    fx.requests.push({ path, body: JSON.parse(String(init.body)) })
    return json(editing)
  })
  const wrapper = form(editing)
  await flushPromises()
  await input(wrapper, 'Application name').setValue('Renamed SSH')
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  expect(fx.requests).toHaveLength(1)
  expect(fx.requests[0]).toMatchObject({
    path: '/api/v1/workspaces/ws/applications/app-1',
    body: { expected_config_version: 7, config: { host_key_sha256: fingerprint, port: 2222 } },
  })
})
afterEach(() => {
  setLocale('en')
  clearWorkspaces()
  clearSession()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

it('uses the live HTTP URL when previewing routes and checking for the current target', async () => {
  const fx = fixture()
  fx.fetcher.mockImplementation(async (path) => {
    if (path.endsWith('/credentials')) return json([credential])
    if (path.endsWith('/applications'))
      return json([
        {
          id: 'bastion',
          name: 'Bastion',
          type_id: 'ssh-tunnel',
          policy: { enabled: true },
          connection_state: 'connected',
        },
      ])
    return json({
      id: 'bastion',
      name: 'Bastion',
      type_id: 'ssh-tunnel',
      policy: { enabled: true },
      config_version: 1,
      connection_state: { state: 'connected', checked_config_version: 1 },
      config: {
        host: 'bastion.example.test',
        port: 22,
        user: 'jump',
        authentication: 'private_key',
        host_key_sha256: fingerprint,
      },
      credential_bindings: { primary: { credential_ref: 'cred_key-1' } },
    })
  })
  const wrapper = form(undefined, { ...routedType, type_id: 'http-tunnel' })
  await flushPromises()
  await input(wrapper, 'API base URL').setValue('https://api.example.test:8443/v1')
  await openAdvanced(wrapper)
  await chooseConnectionMethod(wrapper, 'SSH jump chain')
  await flushPromises()
  await wrapper.get('[data-reuse-ssh] [aria-haspopup="listbox"]').trigger('click')
  await wrapper.get('[data-reuse-ssh] [role="option"]').trigger('click')
  await flushPromises()
  expect(wrapper.get('[data-reuse-ssh]').text()).toContain('api.example.test:8443')
  expect(wrapper.find('[data-apply-ssh-route]').exists()).toBe(true)
  await input(wrapper, 'API base URL').setValue('http://bastion.example.test:22/api')
  expect(wrapper.get('[data-reuse-ssh] [role="alert"]').text()).toContain(
    'includes the current target',
  )
  expect(wrapper.find('[data-apply-ssh-route]').exists()).toBe(false)
})

it('previews an existing owned SSH application and copies its route only after applying', async () => {
  const fx = fixture()
  const source = {
    id: 'bastion',
    name: 'Production bastion',
    type_id: 'ssh-tunnel',
    policy: { enabled: true },
    config_version: 2,
    connection_state: 'connected',
  }
  fx.fetcher.mockImplementation(async (path, init) => {
    if (path.endsWith('/credentials')) return json([credential])
    if (path.endsWith('/applications') && (!init?.method || init.method === 'GET'))
      return json([source, { ...source, id: 'shared', name: 'Shared host', shared: true }])
    if (path.endsWith('/applications/bastion'))
      return json({
        ...source,
        connection_state: { state: 'connected', checked_config_version: 2 },
        config: {
          host: 'bastion.example.test',
          port: 22,
          user: 'jump',
          authentication: 'private_key',
          host_key_sha256: fingerprint,
        },
        credential_bindings: { primary: { credential_ref: 'cred_key-1' } },
      })
    const body = JSON.parse(String(init?.body || '{}'))
    fx.requests.push({ path, body })
    if (path.endsWith('/ssh-host-key')) return json({ fingerprint, route: body.route })
    if (path.endsWith('/applications')) return json({ id: 'app-1', config_version: 1 })
    if (path.endsWith('/check'))
      return json({ connection_state: { state: 'connected', checked_config_version: 1 } })
    throw new Error(`Unexpected ${path}`)
  })
  const wrapper = form(undefined, {
    ...routedType,
    declaration: {
      ...routedType.declaration,
      credential_slots: [
        ...routedType.declaration.credential_slots,
        { alias: 'route_proxy', required: false, accepted_kinds: ['password'] },
      ],
    },
  })
  await fill(wrapper)
  await openAdvanced(wrapper)
  expect(wrapper.find('[data-reuse-ssh]').exists()).toBe(false)
  await chooseConnectionMethod(wrapper, 'HTTP / SOCKS proxy')
  expect(wrapper.find('[data-proxy-url]').exists()).toBe(true)
  expect(wrapper.find('[data-reuse-ssh]').exists()).toBe(false)
  expect(fx.fetcher.mock.calls.filter(([path]) => path.endsWith('/applications'))).toHaveLength(0)
  await chooseConnectionMethod(wrapper, 'SSH jump chain')
  await flushPromises()
  const select = wrapper.get('[data-reuse-ssh] [aria-haspopup="listbox"]')
  await select.trigger('click')
  expect(wrapper.get('[data-reuse-ssh]').text()).not.toContain('Shared host')
  await wrapper.get('[data-reuse-ssh] [role="option"]').trigger('click')
  await flushPromises()
  expect(wrapper.get('[data-reuse-ssh]').text()).toContain('bastion.example.test:22')
  expect(wrapper.get('[data-reuse-ssh]').text()).not.toContain('This replaces the current proxy')
  expect(wrapper.find('[data-ssh-jump]').exists()).toBe(false)
  await wrapper.get('[data-apply-ssh-route]').trigger('click')
  expect(wrapper.get('[data-ssh-jump] input').element).toHaveProperty(
    'value',
    'bastion.example.test',
  )
  expect(input(wrapper, 'Host').element).toHaveProperty('value', 'ssh.example.test')
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  const saved = fx.requests.find((request) => request.path.endsWith('/applications'))!
  expect(saved.body.credential_bindings).toMatchObject({
    primary: 'cred_key-1',
    route_jump_0: 'cred_key-1',
  })
  expect(
    JSON.parse(String((saved.body.config as Record<string, unknown>).route)).jump_hosts[0],
  ).toMatchObject({
    endpoint: { host: 'bastion.example.test', port: 22 },
    host_key_sha256: fingerprint,
  })
})

it('records first-use host trust and checks the SSH application with one submission', async () => {
  const fx = fixture()
  const wrapper = form()
  await fill(wrapper)
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  expect(fx.requests.map((request) => request.path)).toEqual([
    '/api/v1/workspaces/ws/applications/ssh-host-key',
    '/api/v1/workspaces/ws/applications',
    '/api/v1/workspaces/ws/applications/app-1/check',
  ])
  expect(fx.requests[0]!.body).toEqual({ host: 'ssh.example.test', port: 22 })
  expect(fx.requests[1]!.body).toMatchObject({
    config: { host_key_sha256: fingerprint, port: 22, authentication: 'private_key' },
    credential_bindings: { primary: 'cred_key-1' },
  })
  expect(wrapper.emitted('saved')).toEqual([['connected', 'app-1']])
})

it('creates and binds a credential from empty search results without clearing the form', async () => {
  const fx = fixture()
  fx.fetcher.mockImplementation(async (path, init) => {
    if (!init?.method || init.method === 'GET') return json([])
    const body = JSON.parse(String(init.body || '{}'))
    fx.requests.push({ path, body })
    if (path.endsWith('/credentials'))
      return json({ ...credential, id: 'new-password', name: body.name, kind: 'password' }, 201)
    if (path.endsWith('/ssh-host-key')) return json({ fingerprint })
    if (path.endsWith('/applications'))
      return json({ id: 'app-1', config_version: 1, connection_state: { state: 'draft' } })
    return json({ connection_state: { state: 'connected', checked_config_version: 1 } })
  })
  const wrapper = form()
  await flushPromises()
  await input(wrapper, 'Application name').setValue('Production SSH')
  await input(wrapper, 'Host').setValue('ssh.example.test')
  await input(wrapper, 'SSH username').setValue('deploy')
  await wrapper
    .get('[data-credential-slot="primary"] [data-credential-mode="reusable"]')
    .trigger('click')
  await wrapper.get('[aria-haspopup="listbox"]').trigger('click')
  await wrapper.get('input[type="search"]').setValue('no matching login')
  await wrapper
    .findAll('button')
    .filter((button) => button.text() === 'New credential')
    .at(-1)!
    .trigger('click')
  await flushPromises()
  expect((input(wrapper, 'Username (optional)').element as HTMLInputElement).value).toBe('deploy')
  await wrapper.get('input[type="password"]').setValue('inline-password')
  await wrapper.get('dialog form').trigger('submit')
  await flushPromises()
  expect((input(wrapper, 'Host').element as HTMLInputElement).value).toBe('ssh.example.test')
  expect(wrapper.get('[aria-haspopup="listbox"]').text()).toContain('Production SSH login')
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  expect(fx.requests.find((request) => request.path.endsWith('/applications'))!.body).toMatchObject(
    {
      config: { user: 'deploy', authentication: 'password' },
      credential_bindings: { primary: 'cred_new-password' },
    },
  )
})

it('discards a late credential creation after switching application scope', async () => {
  const fx = fixture()
  let complete!: (response: Response) => void
  fx.fetcher.mockImplementation((path, init) => {
    if (path.endsWith('/credentials') && init?.method === 'POST')
      return new Promise<Response>((resolve) => {
        complete = resolve
      })
    return Promise.resolve(json([]))
  })
  const wrapper = form()
  await flushPromises()
  await input(wrapper, 'Application name').setValue('First scope')
  await wrapper
    .get('[data-credential-slot="primary"] [data-credential-mode="reusable"]')
    .trigger('click')
  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'New credential')!
    .trigger('click')
  await flushPromises()
  await wrapper.get('dialog input[type="password"]').setValue('abandoned-secret')
  await wrapper.get('dialog form').trigger('submit')
  await wrapper.setProps({ workspace: { id: 'w2', slug: 'second', display_name: 'Second' } })
  complete(json({ ...credential, name: 'Abandoned credential' }, 201))
  await flushPromises()
  expect(wrapper.text()).not.toContain('Abandoned credential')
  expect(wrapper.find('dialog').exists()).toBe(false)
  expect((input(wrapper, 'Application name').element as HTMLInputElement).value).toBe('')
  expect(
    wrapper
      .get('[data-credential-slot="primary"] [data-credential-mode="inline"]')
      .attributes('aria-pressed'),
  ).toBe('true')
})

it('does not save a late host discovery into another application scope', async () => {
  const fx = fixture()
  let complete!: (response: Response) => void
  fx.fetcher.mockImplementation((path, init) => {
    if (path.endsWith('/ssh-host-key'))
      return new Promise<Response>((resolve) => {
        complete = resolve
      })
    if (init?.method === 'POST') throw new Error('Stale discovery must not save')
    return Promise.resolve(json([credential]))
  })
  const wrapper = form()
  await fill(wrapper)
  await wrapper.get('form').trigger('submit')
  await wrapper.setProps({ workspace: { id: 'w2', slug: 'second', display_name: 'Second' } })
  complete(json({ fingerprint }))
  await flushPromises()
  expect(wrapper.emitted('saved')).toBeUndefined()
  expect(
    (input(wrapper, 'SSH host key SHA256 fingerprint').element as HTMLInputElement).value,
  ).toBe('')
  expect(wrapper.find('fieldset').attributes('disabled')).toBeUndefined()
})

it('normalizes a verified manual fingerprint and does not rediscover it', async () => {
  const fx = fixture()
  const wrapper = form()
  await fill(wrapper)
  await input(wrapper, 'SSH host key SHA256 fingerprint').setValue(`  ${fingerprint}  `)
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  expect(fx.requests[0]!.path).toBe('/api/v1/workspaces/ws/applications')
  expect(fx.requests[0]!.body.config).toHaveProperty('host_key_sha256', fingerprint)
})

it('uses Enter in credential search for selection and never submits the application', async () => {
  const fx = fixture()
  const wrapper = form()
  await fill(wrapper)
  await wrapper.get('[aria-haspopup="listbox"]').trigger('click')
  const search = wrapper.get('input[type="search"]')
  await search.setValue('no match')
  const emptyEnter = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true })
  search.element.dispatchEvent(emptyEnter)
  expect(emptyEnter.defaultPrevented).toBe(true)
  await search.setValue('Deploy')
  const selectEnter = new KeyboardEvent('keydown', {
    key: 'Enter',
    bubbles: true,
    cancelable: true,
  })
  search.element.dispatchEvent(selectEnter)
  await flushPromises()
  expect(selectEnter.defaultPrevented).toBe(true)
  expect(wrapper.find('[role="listbox"]').exists()).toBe(false)
  expect(fx.requests).toHaveLength(0)
})

it('keeps a saved application open after a failed check and retries the same ID', async () => {
  const fx = fixture()
  let checks = 0
  fx.fetcher.mockImplementation(async (path, init) => {
    if (!init?.method || init.method === 'GET') return json([credential])
    fx.requests.push({ path, body: JSON.parse(String(init.body || '{}')) })
    if (path.endsWith('/ssh-host-key')) return json({ fingerprint })
    if (path.endsWith('/check')) {
      checks++
      return checks === 1
        ? json(
            {
              error: {
                code: 'UPSTREAM_UNAVAILABLE',
                message: 'SSH authentication failed',
                details: { connection: { stage: 'authentication', jump: 2 } },
              },
            },
            502,
          )
        : json({ connection_state: { state: 'connected', checked_config_version: 2 } })
    }
    return json({
      id: 'app-1',
      config_version: checks ? 2 : 1,
      connection_state: { state: 'draft' },
    })
  })
  const wrapper = form()
  await fill(wrapper)
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  expect(wrapper.emitted('saved')).toBeUndefined()
  expect(wrapper.text()).toContain('Application saved. The connection check failed.')
  expect(wrapper.text()).toContain('SSH jump 2')
  expect((input(wrapper, 'Host').element as HTMLInputElement).value).toBe('ssh.example.test')
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  expect(fx.requests.filter((request) => request.path.endsWith('/applications'))).toHaveLength(1)
  expect(
    fx.requests.find((request) => request.path.endsWith('/applications/app-1'))!.body,
  ).toHaveProperty('expected_config_version', 1)
  expect(wrapper.emitted('saved')).toEqual([['connected', 'app-1']])
})

it('discovers missing jump keys through the configured route and keeps the supplied target pin', async () => {
  const fx = fixture()
  const jumpPin = 'SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB'
  fx.fetcher.mockImplementation(async (path, init) => {
    if (!init?.method || init.method === 'GET') return json([credential])
    const body = JSON.parse(String(init.body || '{}'))
    fx.requests.push({ path, body })
    if (path.endsWith('/ssh-host-key'))
      return json({
        fingerprint,
        route: {
          ...body.route,
          jump_hosts: body.route.jump_hosts.map((hop: object) => ({
            ...hop,
            host_key_sha256: jumpPin,
          })),
        },
      })
    if (path.endsWith('/check'))
      return json({ connection_state: { state: 'connected', checked_config_version: 1 } })
    return json({ id: 'app-1', config_version: 1, connection_state: { state: 'draft' } })
  })
  const wrapper = form(undefined, routedType)
  await fill(wrapper)
  await input(wrapper, 'SSH host key SHA256 fingerprint').setValue(fingerprint)
  await openTab(wrapper, 'routing')
  await chooseConnectionMethod(wrapper, 'SSH jump chain')
  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'Add SSH jump')!
    .trigger('click')
  const hop = wrapper.get('[data-ssh-jump="1"]')
  await hop.findAll('input')[0]!.setValue('bastion.example.test')
  await hop.findAll('input')[2]!.setValue('jump-user')
  await hop.get('[data-credential-mode="reusable"]').trigger('click')
  await hop.findAll('[aria-haspopup="listbox"]')[1]!.trigger('click')
  await hop.get('[role="option"]').trigger('click')
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  expect(fx.requests[0]!.body).toMatchObject({
    host: 'ssh.example.test',
    host_key_sha256: fingerprint,
    credential_bindings: { route_jump_0: 'cred_key-1' },
    route: {
      jump_hosts: [{ endpoint: { host: 'bastion.example.test', port: 22 }, host_key_sha256: '' }],
    },
  })
  const config = fx.requests[1]!.body.config as Record<string, unknown>
  expect(config.host_key_sha256).toBe(fingerprint)
  expect(JSON.parse(String(config.route)).jump_hosts[0].host_key_sha256).toBe(jumpPin)
  expect(wrapper.emitted('saved')).toEqual([['connected', 'app-1']])
})

it.each([
  ['authentication', 502, false],
  ['host_key', 502, false],
  ['authentication', 200, false],
  ['host_key', 200, false],
  ['proxy', 200, false],
  ['host_key', 200, true],
])(
  'handles a %s diagnosis returned with HTTP %s (stale version: %s)',
  async (stage, status, stale) => {
    const fx = fixture()
    const editing: ApplicationDetail = {
      id: 'app-1',
      name: 'Routed SSH',
      type_id: 'ssh-tunnel',
      config_schema_version: 1,
      config: {
        host: 'target.test',
        port: 22,
        user: 'deploy',
        host_key_sha256: fingerprint,
        route: JSON.stringify({
          proxy: stage === 'proxy' ? { url: 'http://proxy.example.test:8080' } : null,
          jump_hosts: [
            {
              endpoint: { host: 'jump.test', port: 22 },
              user: 'jump-user',
              authentication: 'private_key',
              credential_ref: 'cred_key-1',
              host_key_sha256: fingerprint,
            },
          ],
        }),
      },
      credential_bindings: {
        primary: { credential_ref: 'cred_key-1' },
        route_jump_0: { credential_ref: 'cred_key-1' },
      },
      network_bindings: {},
      operations: [],
      policy: { enabled: true, max_duration_seconds: 30 },
      config_version: 1,
      connection_state: { state: 'draft' },
      created_at: '',
      updated_at: '',
    }
    fx.fetcher.mockImplementation(async (path, init) => {
      if (!init?.method || init.method === 'GET') return json([credential])
      if (path.endsWith('/check')) {
        if (status === 200) {
          return json({
            ...editing,
            connection_state: {
              state: 'failed',
              checked_config_version: editing.config_version + Number(stale),
              message: 'SSH check failed',
              connection: stage === 'proxy' ? { stage } : { stage, jump: 1 },
            },
          })
        }
        return json(
          {
            error: {
              code: 'UPSTREAM_UNAVAILABLE',
              message: 'SSH check failed',
              details: { connection: { stage, jump: 1 } },
            },
          },
          502,
        )
      }
      return json(editing)
    })
    const wrapper = form(editing, routedType)
    await flushPromises()
    await wrapper.get('form').trigger('submit')
    await flushPromises()
    if (stale) {
      expect(wrapper.get('[role="alert"]').text()).toContain('Connection check failed.')
      expect(wrapper.get('[role="alert"]').text()).not.toContain('SSH jump 1')
      return
    }
    await wrapper
      .findAll('button')
      .find((button) => button.text() === 'Edit connection settings')!
      .trigger('click')
    await flushPromises()
    const selector =
      stage === 'proxy'
        ? '[data-proxy-url]'
        : `[data-ssh-jump="1"] ${stage === 'authentication' ? '[data-jump-user]' : '[data-jump-host-key]'}`
    expect(document.activeElement).toBe(wrapper.get(selector).element)
  },
)

const newFingerprint = 'SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB'

function failedHostKey(jump?: number): ApplicationDetail {
  return {
    id: 'app-1',
    name: 'Saved SSH',
    type_id: type.type_id,
    config_schema_version: 1,
    config: {
      host: 'saved.example.test',
      port: 2222,
      user: 'deploy',
      host_key_sha256: fingerprint,
      authentication: 'private_key',
      route: JSON.stringify({
        proxy: { url: 'http://proxy.example.test:8080' },
        jump_hosts: ['outer', 'inner'].map((name) => ({
          endpoint: { host: `${name}.example.test`, port: 22 },
          user: 'deploy',
          authentication: 'private_key',
          credential_ref: 'cred_key-1',
          host_key_sha256: fingerprint,
        })),
      }),
    },
    credential_bindings: {
      primary: { credential_ref: 'cred_key-1' },
      route_proxy: { credential_ref: 'cred_proxy' },
      route_jump_0: { credential_ref: 'cred_key-1' },
      route_jump_1: { credential_ref: 'cred_key-1' },
    },
    network_bindings: {},
    operations: [],
    policy: { enabled: true, max_duration_seconds: 30 },
    config_version: 7,
    connection_state: {
      state: 'failed',
      checked_config_version: 7,
      checked_at: '',
      message: 'SSH host key does not match the saved fingerprint',
      connection: { stage: 'host_key', jump },
    },
    created_at: '',
    updated_at: '',
  }
}

function action(wrapper: Wrapper, label: string) {
  return wrapper.findAll('button').find((button) => button.text() === label)!
}

it('discards a pending SSH preview on a mode change and confirms replacement of an existing chain', async () => {
  const fx = fixture()
  const editing = failedHostKey(2)
  const source: ApplicationDetail = {
    ...editing,
    id: 'verified-host',
    name: 'Verified host',
    config: { ...editing.config, host: 'verified.example.test', route: '' },
    connection_state: { state: 'connected', checked_config_version: 7, checked_at: '' },
  }
  let finish!: (response: Response) => void
  const oldDetail = new Promise<Response>((resolve) => {
    finish = resolve
  })
  let defer = true
  fx.fetcher.mockImplementation(async (path) => {
    if (path.endsWith('/credentials')) return json([credential])
    if (path.endsWith('/applications')) {
      return json([{ ...source, connection_state: 'connected' }])
    }
    return defer ? oldDetail : json(source)
  })
  const wrapper = form(editing, routedType)
  await openAdvanced(wrapper)
  await flushPromises()
  const chooseSource = async () => {
    await wrapper.get('[data-reuse-ssh] [aria-haspopup="listbox"]').trigger('click')
    await wrapper.get('[data-reuse-ssh] [role="option"]').trigger('click')
    await flushPromises()
  }
  expect(wrapper.findAll('[data-reuse-ssh]')).toHaveLength(1)
  await chooseSource()
  await chooseConnectionMethod(wrapper, 'Direct')
  finish(json(source))
  await flushPromises()
  expect(wrapper.find('[data-reuse-ssh]').exists()).toBe(false)
  await chooseConnectionMethod(wrapper, 'SSH jump chain')
  await flushPromises()
  expect(wrapper.find('[data-apply-ssh-route]').exists()).toBe(false)
  expect(wrapper.findAll('[data-ssh-jump]')).toHaveLength(2)
  expect(wrapper.get('[data-ssh-jump="1"] input').element).toHaveProperty(
    'value',
    'outer.example.test',
  )

  defer = false
  await chooseSource()
  expect(wrapper.get('[data-reuse-ssh]').text()).toContain(
    'This replaces the current proxy and SSH jumps.',
  )
  await action(wrapper, 'Cancel route selection').trigger('click')
  expect(wrapper.find('[data-apply-ssh-route]').exists()).toBe(false)
  expect(wrapper.findAll('[data-ssh-jump]')).toHaveLength(2)
  await chooseSource()
  await wrapper.get('[data-apply-ssh-route]').trigger('click')
  expect(wrapper.get('[data-ssh-jump="1"] input').element).toHaveProperty(
    'value',
    'verified.example.test',
  )
  expect(wrapper.get('[data-jump-host-key]').element).toHaveProperty('value', fingerprint)
  expect(wrapper.findAll('[data-ssh-jump]')).toHaveLength(1)
})

it('prefills a pasted SSH authority and keeps a manually edited application name', async () => {
  fixture()
  const wrapper = form()
  const host = wrapper.get('[data-config-field="host"]')
  const paste = async (value: string) => {
    await host.trigger('paste', { clipboardData: { getData: () => value } })
    await flushPromises()
  }
  await paste('ssh://ops@[2001:db8::1]:2222')
  expect(host.element).toHaveProperty('value', '2001:db8::1')
  expect(input(wrapper, 'Port').element).toHaveProperty('value', '2222')
  expect(input(wrapper, 'SSH username').element).toHaveProperty('value', 'ops')
  expect(input(wrapper, 'Application name').element).toHaveProperty(
    'value',
    'ops@[2001:db8::1]:2222',
  )
  await input(wrapper, 'Application name').setValue('I chose this name')
  await paste('ops@new-host:22')
  expect(input(wrapper, 'Application name').element).toHaveProperty('value', 'I chose this name')
})

it('imports a pasted SSH config into a credential-free route draft', async () => {
  fixture()
  const wrapper = form(undefined, routedType)
  await action(wrapper, 'Import SSH config snippet').trigger('click')
  await wrapper
    .get('textarea')
    .setValue('Host service\n HostName real.example.test\n User app\n ProxyJump ops@jump:2222')
  await action(wrapper, 'Use SSH settings').trigger('click')
  expect(input(wrapper, 'Host').element).toHaveProperty('value', 'real.example.test')
  expect(wrapper.get('[data-jump-user]').element).toHaveProperty('value', 'ops')
  expect(wrapper.get('[data-jump-host-key]').element).toHaveProperty('value', '')
})

it('restores the failed jump authentication after reopening the saved application', async () => {
  fixture()
  const editing = failedHostKey(2)
  editing.connection_state = {
    state: 'failed',
    checked_config_version: editing.config_version,
    checked_at: '',
    message: 'SSH authentication failed',
    connection: { stage: 'authentication', jump: 2 },
  }
  const wrapper = form(editing, routedType)
  await flushPromises()
  expect(wrapper.get('[role="alert"]').text()).toContain('SSH jump 2')
  await action(wrapper, 'Edit connection settings').trigger('click')
  expect(document.activeElement).toBe(wrapper.get('[data-ssh-jump="2"] [data-jump-user]').element)
})

it.each([undefined, 2])(
  'reviews stored SSH trust, then changes only the confirmed fingerprint (jump %s)',
  async (jump) => {
    const editing = failedHostKey(jump)
    const rotated = { ...editing.config }
    const originalRoute = JSON.parse(String(rotated.route))
    if (jump) {
      const nextRoute = structuredClone(originalRoute)
      nextRoute.jump_hosts[jump - 1].host_key_sha256 = newFingerprint
      rotated.route = JSON.stringify(nextRoute)
    } else {
      rotated.host_key_sha256 = newFingerprint
    }
    const fx = fixture()
    const updated: ApplicationDetail = {
      ...editing,
      config: rotated,
      config_version: 8,
      connection_state: { state: 'draft' },
    }
    fx.fetcher.mockImplementation(async (path, init) => {
      if (path.endsWith('/credentials')) return json([credential])
      fx.requests.push({ path, body: JSON.parse(String(init?.body || '{}')) })
      if (path.endsWith('/ssh-host-key')) return json({ fingerprint: newFingerprint, route: null })
      if (path.endsWith('/check'))
        return json({
          ...updated,
          connection_state: { state: 'connected', checked_config_version: 8, checked_at: '' },
        })
      if (init?.method === 'PATCH') return json(updated)
      throw new Error(`Unexpected request ${path}`)
    })
    const wrapper = form(editing, routedType)
    await flushPromises()
    await input(wrapper, 'Application name').setValue('Unsaved name')
    await action(wrapper, 'Review host key change').trigger('click')
    await flushPromises()
    expect(fx.requests[0]!.body).toMatchObject({
      host: jump ? 'inner.example.test' : 'saved.example.test',
      port: jump ? 22 : 2222,
      route: {
        proxy: { url: 'http://proxy.example.test:8080' },
        jump_hosts: originalRoute.jump_hosts.slice(0, jump ? 1 : 2),
      },
      credential_bindings: {
        route_proxy: 'cred_proxy',
        route_jump_0: 'cred_key-1',
        ...(!jump && { route_jump_1: 'cred_key-1' }),
      },
    })
    expect(fx.requests[0]!.body).not.toHaveProperty('host_key_sha256')
    expect(fx.requests[0]!.body.credential_bindings).not.toHaveProperty('primary')
    expect(wrapper.text()).toContain(fingerprint)
    expect(wrapper.text()).toContain(newFingerprint)
    expect(action(wrapper, 'Update fingerprint and retry').attributes('disabled')).toBeDefined()
    expect(fx.requests).toHaveLength(1)
    await wrapper.get('section input[type="checkbox"]').setValue(true)
    await action(wrapper, 'Update fingerprint and retry').trigger('click')
    await flushPromises()
    expect(fx.requests.slice(1)).toEqual([
      {
        path: '/api/v1/workspaces/ws/applications/app-1',
        body: { config: rotated, expected_config_version: 7 },
      },
      { path: '/api/v1/workspaces/ws/applications/app-1/check', body: {} },
    ])
    expect(wrapper.text()).toContain('Fingerprint updated and connection verified.')
    expect((input(wrapper, 'Application name').element as HTMLInputElement).value).toBe(
      'Unsaved name',
    )
  },
)

it('discards an in-flight fingerprint comparison when cancelled', async () => {
  const fx = fixture()
  let complete!: (response: Response) => void
  fx.fetcher.mockImplementation((path) => {
    if (path.endsWith('/credentials')) return Promise.resolve(json([credential]))
    if (path.endsWith('/ssh-host-key'))
      return new Promise((resolve) => {
        complete = resolve
      })
    throw new Error(`Cancelled review submitted ${path}`)
  })
  const wrapper = form(failedHostKey(), routedType)
  await action(wrapper, 'Review host key change').trigger('click')
  await flushPromises()
  await wrapper.get('section[aria-label="Review host key change"] button').trigger('click')
  complete(json({ fingerprint: newFingerprint }))
  await flushPromises()
  expect(wrapper.text()).not.toContain(newFingerprint)
  expect(action(wrapper, 'Review host key change').exists()).toBe(true)
  expect(fx.fetcher.mock.calls).toHaveLength(2)
})

it('stops after a version conflict and keeps the saved fingerprint', async () => {
  const fx = fixture()
  const writes: string[] = []
  fx.fetcher.mockImplementation(async (path, init) => {
    if (path.endsWith('/credentials')) return json([credential])
    if (path.endsWith('/ssh-host-key')) return json({ fingerprint: newFingerprint })
    writes.push(init?.method ?? '')
    return json({ error: { code: 'CONFLICT', message: 'stale' } }, 409)
  })
  const wrapper = form(failedHostKey(), routedType)
  await action(wrapper, 'Review host key change').trigger('click')
  await flushPromises()
  await wrapper.get('section input[type="checkbox"]').setValue(true)
  await action(wrapper, 'Update fingerprint and retry').trigger('click')
  await flushPromises()
  expect(writes).toEqual(['PATCH'])
  expect(wrapper.text()).toContain('Reopen it and check the fingerprint again.')
  expect(
    (input(wrapper, 'SSH host key SHA256 fingerprint').element as HTMLInputElement).value,
  ).toBe(fingerprint)
})

it('does not point a fingerprint failure on an unsaved route at the saved application', async () => {
  const fx = fixture()
  fx.fetcher.mockImplementation(async (path) => {
    if (path.endsWith('/credentials')) return json([credential])
    if (path.endsWith('/ssh-host-key')) {
      return json(
        {
          error: {
            code: 'UPSTREAM_UNAVAILABLE',
            message: 'SSH host key does not match the saved fingerprint',
            details: { connection: { stage: 'host_key', jump: 1 } },
          },
        },
        502,
      )
    }
    throw new Error(`Unexpected save to ${path}`)
  })
  const wrapper = form(failedHostKey(), routedType)
  await flushPromises()
  await input(wrapper, 'Host').setValue('changed.example.test')
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  expect(wrapper.get('[role="alert"]').text()).toContain('SSH jump 1')
  expect(
    wrapper.findAll('button').some((button) => button.text() === 'Review host key change'),
  ).toBe(false)
})

it('separates SSH forwarding switches into the Forwarding & output tab and saves drafts from the footer', async () => {
  const fx = fixture()
  const fullSshType: ApplicationTypeView = {
    ...routedType,
    declaration: {
      ...routedType.declaration,
      config_schema: {
        ...routedType.declaration.config_schema,
        properties: {
          ...routedType.declaration.config_schema.properties,
          stream_exec_output: {
            type: 'boolean',
            default: false,
            title: 'Pass through SSH command output as bytes',
          },
          allow_tcp_forwarding: {
            type: 'boolean',
            default: false,
            title: 'Allow local SSH port forwarding',
          },
          allow_sftp: {
            type: 'boolean',
            default: false,
            title: 'Allow SFTP file transfer',
          },
          connect_timeout_seconds: { type: 'integer', default: 10, title: 'Connect timeout' },
        },
      },
    },
  }
  const wrapper = form(undefined, fullSshType)
  await flushPromises()
  const tabs = wrapper.get('[data-testid="application-form-tabs"]').findAll('[role="tab"]')
  expect(tabs.map((tab) => tab.text())).toEqual([
    'General',
    'Routing',
    'Forwarding & output',
    'Advanced',
  ])
  // General tab stays uncluttered: forwarding switches and timeout inputs live in their own tabs.
  const generalPanel = wrapper.get('[aria-labelledby$="-tab-general"]')
  expect(generalPanel.text()).not.toContain('Allow local SSH port forwarding')
  expect(generalPanel.text()).not.toContain('Allow SFTP file transfer')
  expect(generalPanel.text()).not.toContain('Connect timeout')
  const capabilitiesPanel = wrapper.get('[aria-labelledby$="-tab-capabilities"]')
  expect(capabilitiesPanel.text()).toContain('Allow local SSH port forwarding')
  expect(capabilitiesPanel.text()).toContain('Allow SFTP file transfer')
  expect(capabilitiesPanel.text()).toContain('Pass through SSH command output as bytes')

  setLocale('zh-CN')
  await flushPromises()
  expect(wrapper.get('[aria-labelledby$="-tab-capabilities"]').text()).toContain(
    '允许 SFTP 文件传输',
  )
  setLocale('en')
  await flushPromises()
  await openTab(wrapper, 'capabilities')
  await input(wrapper, 'Allow SFTP file transfer').trigger('click')
  await openTab(wrapper, 'general')

  // Save draft works directly from the footer without requiring a bound credential.
  await input(wrapper, 'Application name').setValue('Draft SSH')
  await input(wrapper, 'Host').setValue('draft.example.test')
  await input(wrapper, 'SSH username').setValue('deploy')
  await action(wrapper, 'Save draft').trigger('click')
  await flushPromises()
  expect(fx.requests.find((request) => request.path.endsWith('/applications'))!.body).toMatchObject(
    {
      name: 'Draft SSH',
      save_as_draft: true,
      config: expect.objectContaining({ allow_sftp: true }),
    },
  )
  expect(wrapper.emitted('saved')).toEqual([['draft', 'app-1']])
})

it('explains refused target ports clearly and hides redundant Edit button on the General tab', async () => {
  const fx = fixture()
  fx.fetcher.mockImplementation(async (path, init) => {
    if (!init?.method || init.method === 'GET') return json([credential])
    if (path.endsWith('/ssh-host-key')) {
      return json(
        {
          error: {
            code: 'UPSTREAM_UNAVAILABLE',
            message:
              'upstream connection refused (target port is closed or rejected the connection)',
            details: { connection: { stage: 'connect' } },
          },
        },
        502,
      )
    }
    return json({ id: 'app-1' })
  })
  const wrapper = form(undefined, routedType)
  await fill(wrapper)
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  const alert = wrapper.get('[role="alert"]')
  expect(alert.text()).toContain('The target port refused the connection.')
  expect(
    wrapper.findAll('button').some((button) => button.text() === 'Edit connection settings'),
  ).toBe(false)

  // Switching to Routing makes the jump-back button useful and visible.
  await wrapper.get('[data-form-tab="routing"]').trigger('click')
  expect(
    wrapper.findAll('button').some((button) => button.text() === 'Edit connection settings'),
  ).toBe(true)
})

it('submits a directly entered SSH password and jump password without creating global credentials', async () => {
  const fx = fixture()
  const jumpPin = 'SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB'
  const routedPasswordType: ApplicationTypeView = {
    ...routedType,
    declaration: {
      ...routedType.declaration,
      credential_slots: [
        ...type.declaration.credential_slots,
        { alias: 'route_jump_0', required: false, accepted_kinds: ['password', 'keypair'] },
      ],
    },
  }
  fx.fetcher.mockImplementation(async (path, init) => {
    if (!init?.method || init.method === 'GET') return json([])
    const body = JSON.parse(String(init.body || '{}'))
    fx.requests.push({ path, body })
    if (path.endsWith('/ssh-host-key'))
      return json({
        fingerprint,
        route: {
          ...body.route,
          jump_hosts: body.route.jump_hosts.map((hop: object) => ({
            ...hop,
            host_key_sha256: jumpPin,
          })),
        },
      })
    if (path.endsWith('/applications'))
      return json({
        id: 'app-inline-1',
        config_version: 1,
        credential_bindings: {
          primary: { credential_ref: 'cred_inline-target', kind: 'password', inline: true },
          route_jump_0: { credential_ref: 'cred_inline-jump', kind: 'password', inline: true },
        },
        connection_state: { state: 'draft' },
      })
    return json({ connection_state: { state: 'connected', checked_config_version: 1 } })
  })
  const wrapper = form(undefined, routedPasswordType)
  await flushPromises()
  await input(wrapper, 'Host').setValue('10.0.0.12')
  await input(wrapper, 'SSH username').setValue('root')
  await wrapper
    .get('[data-credential-slot="primary"] [data-inline-password]')
    .setValue(' target-secret ')

  await openTab(wrapper, 'routing')
  await chooseConnectionMethod(wrapper, 'SSH jump chain')
  await action(wrapper, 'Add SSH jump').trigger('click')
  const hop = wrapper.get('[data-ssh-jump="1"]')
  await hop.findAll('input')[0]!.setValue('bastion.example.test')
  await hop.get('[data-jump-user]').setValue('ops')
  await hop.get('[data-inline-password]').setValue('jump-secret')

  await wrapper.get('form').trigger('submit')
  await flushPromises()

  expect(fx.requests[0]).toMatchObject({
    path: '/api/v1/workspaces/ws/applications/ssh-host-key',
    body: {
      host: '10.0.0.12',
      port: 22,
      credential_bindings: {},
      inline_credentials: {
        route_jump_0: { type: 'password', username: 'ops', password: 'jump-secret' },
      },
    },
  })
  expect(fx.requests[1]).toMatchObject({
    path: '/api/v1/workspaces/ws/applications',
    body: {
      name: 'root@10.0.0.12',
      credential_bindings: {},
      inline_credentials: {
        primary: { type: 'password', username: 'root', password: ' target-secret ' },
        route_jump_0: { type: 'password', username: 'ops', password: 'jump-secret' },
      },
      config: {
        host: '10.0.0.12',
        user: 'root',
        authentication: 'password',
        host_key_sha256: fingerprint,
      },
    },
  })
  expect(wrapper.emitted('saved')).toEqual([['connected', 'app-inline-1']])
})

it('converts a typed inline private key into a reusable credential and binds it', async () => {
  const fx = fixture()
  fx.fetcher.mockImplementation(async (path, init) => {
    if (!init?.method || init.method === 'GET') return json([])
    const body = JSON.parse(String(init.body || '{}'))
    fx.requests.push({ path, body })
    if (path.endsWith('/credentials'))
      return json({ id: 'promoted-1', name: body.name, kind: 'keypair', enabled: true }, 201)
    if (path.endsWith('/ssh-host-key')) return json({ fingerprint })
    if (path.endsWith('/applications'))
      return json({ id: 'app-2', config_version: 1, connection_state: { state: 'draft' } })
    return json({ connection_state: { state: 'connected', checked_config_version: 1 } })
  })
  const wrapper = form()
  await flushPromises()
  await input(wrapper, 'Host').setValue('prod.example.test')
  await input(wrapper, 'SSH username').setValue('ubuntu')
  await wrapper
    .get('[data-credential-slot="primary"] [data-inline-kind="keypair"]')
    .trigger('click')
  await wrapper
    .get('[data-credential-slot="primary"] [data-inline-private-key]')
    .setValue('-----BEGIN OPENSSH PRIVATE KEY-----\nkey-material')
  await wrapper
    .get('[data-credential-slot="primary"] [data-inline-passphrase]')
    .setValue('key-pass')
  await wrapper.get('[data-credential-slot="primary"] [data-promote-inline]').trigger('click')
  const nameField = wrapper.get('[data-credential-slot="primary"] [data-promote-name]')
  expect((nameField.element as HTMLInputElement).value).toBe('ubuntu@prod.example.test')
  await nameField.setValue('Shared prod key')
  await wrapper.get('[data-credential-slot="primary"] [data-confirm-promote]').trigger('click')
  await flushPromises()

  expect(fx.requests[0]).toEqual({
    path: '/api/v1/workspaces/ws/credentials',
    body: {
      name: 'Shared prod key',
      kind: 'keypair',
      data: {
        type: 'keypair',
        private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nkey-material',
        passphrase: 'key-pass',
      },
    },
  })
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  const saveReq = fx.requests.find((req) => req.path.endsWith('/applications'))!
  expect(saveReq.body).toMatchObject({
    credential_bindings: { primary: 'cred_promoted-1' },
    config: { authentication: 'private_key' },
  })
  expect(saveReq.body).not.toHaveProperty('inline_credentials')
})

it('promotes an already-saved inline credential in place without re-entering the secret', async () => {
  const fx = fixture()
  const editing: ApplicationDetail = {
    id: 'app-saved',
    name: 'Payment SSH',
    type_id: type.type_id,
    config_schema_version: 1,
    config: {
      host: 'pay.example.test',
      port: 22,
      user: 'deploy',
      host_key_sha256: fingerprint,
      authentication: 'password',
    },
    credential_bindings: {
      primary: { credential_ref: 'cred_inline-99', kind: 'password', inline: true },
    },
    network_bindings: {},
    operations: [],
    policy: { enabled: true, max_duration_seconds: 30 },
    config_version: 3,
    connection_state: {
      state: 'connected',
      checked_config_version: 3,
      checked_at: '2026-12-17T00:00:00Z',
    },
    created_at: '',
    updated_at: '',
  }
  fx.fetcher.mockImplementation(async (path, init) => {
    if (!init?.method || init.method === 'GET') return json([])
    const body = JSON.parse(String(init.body || '{}'))
    fx.requests.push({ path, body })
    if (path.endsWith('/credentials/inline-99/promote')) {
      return json({ id: 'inline-99', name: body.name, kind: 'password', enabled: true })
    }
    throw new Error(`Unexpected request ${path}`)
  })
  const wrapper = form(editing)
  await flushPromises()
  expect(wrapper.text()).toContain('Inline password saved')
  await wrapper.get('[data-credential-slot="primary"] [data-promote-inline]').trigger('click')
  const nameInput = wrapper.get('[data-credential-slot="primary"] [data-promote-name]')
  expect((nameInput.element as HTMLInputElement).value).toBe('Payment SSH')
  await nameInput.setValue('Payment cluster password')
  await wrapper.get('[data-credential-slot="primary"] [data-confirm-promote]').trigger('click')
  await flushPromises()

  expect(fx.requests).toEqual([
    {
      path: '/api/v1/workspaces/ws/credentials/inline-99/promote',
      body: { name: 'Payment cluster password' },
    },
  ])
  expect(wrapper.get('[aria-haspopup="listbox"]').text()).toContain('Payment cluster password')
})

it('offers one-click promotion when reusing an SSH application with an inline secret as a jump host', async () => {
  const fx = fixture()
  const bastionSummary = {
    id: 'bastion-inline',
    name: 'Inline Bastion',
    type_id: 'ssh-tunnel',
    policy: { enabled: true },
    config_version: 1,
    connection_state: 'connected',
  }
  fx.fetcher.mockImplementation(async (path, init) => {
    if (path.endsWith('/credentials') && (!init?.method || init.method === 'GET')) return json([])
    if (path.endsWith('/applications') && (!init?.method || init.method === 'GET'))
      return json([bastionSummary])
    if (path.endsWith('/applications/bastion-inline'))
      return json({
        ...bastionSummary,
        connection_state: { state: 'connected', checked_config_version: 1 },
        config: {
          host: 'bastion.internal',
          port: 22,
          user: 'jump',
          authentication: 'password',
          host_key_sha256: fingerprint,
        },
        credential_bindings: {
          primary: { credential_ref: 'cred_bastion-secret', kind: 'password', inline: true },
        },
      })
    const body = JSON.parse(String(init?.body || '{}'))
    fx.requests.push({ path, body })
    if (path.endsWith('/credentials/bastion-secret/promote'))
      return json({ id: 'bastion-secret', name: body.name, kind: 'password', enabled: true })
    throw new Error(`Unexpected request ${path}`)
  })
  const wrapper = form(undefined, {
    ...routedType,
    declaration: {
      ...routedType.declaration,
      credential_slots: [
        ...type.declaration.credential_slots,
        { alias: 'route_jump_0', required: false, accepted_kinds: ['password', 'keypair'] },
      ],
    },
  })
  await flushPromises()
  await openTab(wrapper, 'routing')
  await chooseConnectionMethod(wrapper, 'SSH jump chain')
  await flushPromises()
  await wrapper.get('[data-reuse-ssh] [aria-haspopup="listbox"]').trigger('click')
  await wrapper.get('[data-reuse-ssh] [role="option"]').trigger('click')
  await flushPromises()

  expect(wrapper.find('[data-promote-route-panel]').exists()).toBe(true)
  await wrapper.get('[data-promote-route-name]').setValue('Shared Bastion Login')
  await wrapper.get('[data-promote-route-apply]').trigger('click')
  await flushPromises()

  expect(fx.requests).toEqual([
    {
      path: '/api/v1/workspaces/ws/credentials/bastion-secret/promote',
      body: { name: 'Shared Bastion Login' },
    },
  ])
  expect(wrapper.get('[data-ssh-jump="1"] input').element).toHaveProperty(
    'value',
    'bastion.internal',
  )
  expect(wrapper.find('[data-ssh-jump="1"] [aria-haspopup="listbox"]').exists()).toBe(true)
})

it('uses plain HTTP / SOCKS proxy terminology and a separated routing tab summary in zh-CN', async () => {
  setLocale('zh-CN')
  fixture()
  const wrapper = form(undefined, {
    ...routedType,
    declaration: {
      ...routedType.declaration,
      credential_slots: [
        ...routedType.declaration.credential_slots,
        { alias: 'route_proxy', required: false, accepted_kinds: ['password'] },
      ],
    },
  })
  await flushPromises()
  await openTab(wrapper, 'routing')
  expect(wrapper.get('[data-testid="connection-method"]').text()).toContain('HTTP / SOCKS 代理')
  expect(wrapper.get('[data-testid="connection-method"]').text()).not.toContain('出站代理')
  await chooseConnectionMethod(wrapper, 'HTTP / SOCKS 代理')
  expect(wrapper.get('[data-form-tab="routing"]').text()).toBe('路由与代理· 代理')
})

it('extracts user:pass from a pasted proxy URL into inline proxy fields, submits inline_credentials, and supports quick promotion', async () => {
  const fx = fixture()
  const proxyType: ApplicationTypeView = {
    ...routedType,
    declaration: {
      ...routedType.declaration,
      credential_slots: [
        ...type.declaration.credential_slots,
        { alias: 'route_proxy', required: false, accepted_kinds: ['password'] },
      ],
    },
  }
  fx.fetcher.mockImplementation(async (path, init) => {
    if (!init?.method || init.method === 'GET') return json([])
    const body = JSON.parse(String(init.body || '{}'))
    fx.requests.push({ path, body })
    if (path.endsWith('/credentials'))
      return json({ id: 'proxy-cred-1', name: body.name, kind: 'password', enabled: true }, 201)
    if (path.endsWith('/ssh-host-key')) return json({ fingerprint, route: body.route })
    if (path.endsWith('/applications'))
      return json({
        id: 'app-proxy-1',
        config_version: 1,
        credential_bindings: {
          primary: { credential_ref: 'cred_inline-ssh', kind: 'password', inline: true },
          route_proxy: { credential_ref: 'cred_inline-proxy', kind: 'password', inline: true },
        },
        connection_state: { state: 'draft' },
      })
    return json({ connection_state: { state: 'connected', checked_config_version: 1 } })
  })
  const wrapper = form(undefined, proxyType)
  await flushPromises()
  await input(wrapper, 'Host').setValue('10.0.0.55')
  await input(wrapper, 'SSH username').setValue('root')
  await wrapper
    .get('[data-credential-slot="primary"] [data-inline-password]')
    .setValue('ssh-secret')

  await openTab(wrapper, 'routing')
  await chooseConnectionMethod(wrapper, 'HTTP / SOCKS proxy')
  const proxyUrlInput = wrapper.get('[data-proxy-url]')
  await proxyUrlInput.trigger('paste', {
    clipboardData: { getData: () => 'http://alice:p%40ssword@proxy.internal:8080' },
  })
  await flushPromises()

  expect((proxyUrlInput.element as HTMLInputElement).value).toBe('http://proxy.internal:8080')
  expect(
    (
      wrapper.get('[data-credential-slot="route_proxy"] [data-inline-username]')
        .element as HTMLInputElement
    ).value,
  ).toBe('alice')
  expect(
    (
      wrapper.get('[data-credential-slot="route_proxy"] [data-inline-password]')
        .element as HTMLInputElement
    ).value,
  ).toBe('p@ssword')

  await wrapper.get('form').trigger('submit')
  await flushPromises()

  expect(fx.requests[0]).toMatchObject({
    path: '/api/v1/workspaces/ws/applications/ssh-host-key',
    body: {
      host: '10.0.0.55',
      port: 22,
      route: { proxy: { url: 'http://proxy.internal:8080' }, jump_hosts: [] },
      inline_credentials: {
        route_proxy: { type: 'password', username: 'alice', password: 'p@ssword' },
      },
    },
  })
  expect(fx.requests[1]).toMatchObject({
    path: '/api/v1/workspaces/ws/applications',
    body: {
      inline_credentials: {
        primary: { type: 'password', username: 'root', password: 'ssh-secret' },
        route_proxy: { type: 'password', username: 'alice', password: 'p@ssword' },
      },
    },
  })

  // Also verify one-click promotion on proxy slot while typing in a fresh form.
  const wrapper2 = form(undefined, proxyType)
  await flushPromises()
  await openTab(wrapper2, 'routing')
  await chooseConnectionMethod(wrapper2, 'HTTP / SOCKS proxy')
  await wrapper2.get('[data-proxy-url]').setValue('socks5://10.0.0.1:1080')
  await wrapper2
    .get('[data-credential-slot="route_proxy"] [data-inline-username]')
    .setValue('socks-user')
  await wrapper2
    .get('[data-credential-slot="route_proxy"] [data-inline-password]')
    .setValue('socks-pass')
  await wrapper2.get('[data-credential-slot="route_proxy"] [data-promote-inline]').trigger('click')
  await wrapper2
    .get('[data-credential-slot="route_proxy"] [data-promote-name]')
    .setValue('Corp SOCKS Proxy')
  await wrapper2.get('[data-credential-slot="route_proxy"] [data-confirm-promote]').trigger('click')
  await flushPromises()
  expect(
    wrapper2.get('[data-credential-slot="route_proxy"] [aria-haspopup="listbox"]').text(),
  ).toContain('Corp SOCKS Proxy')
})

it('shows proxy private CA only for TLS proxy schemes, supports inline PEM entry + promotion, and clears CA when switching back to plaintext proxy', async () => {
  const fx = fixture()
  const tlsProxyType: ApplicationTypeView = {
    ...routedType,
    declaration: {
      ...routedType.declaration,
      credential_slots: [
        ...type.declaration.credential_slots,
        {
          alias: 'route_proxy',
          display_name: 'Proxy credentials',
          required: false,
          accepted_kinds: ['password'],
        },
        {
          alias: 'route_proxy_ca',
          display_name: 'Proxy private CA',
          required: false,
          accepted_kinds: ['certificate', 'token'],
        },
      ],
    },
  }
  const sampleCaPem = '-----BEGIN CERTIFICATE-----\nMIIB+TCCAWICAQAwCg==\n-----END CERTIFICATE-----'
  fx.fetcher.mockImplementation(async (path, init) => {
    if (!init?.method || init.method === 'GET') return json([])
    const body = JSON.parse(String(init.body || '{}'))
    fx.requests.push({ path, body })
    if (path.endsWith('/credentials'))
      return json({ id: 'proxy-ca-1', name: body.name, kind: 'token', enabled: true }, 201)
    if (path.endsWith('/ssh-host-key')) return json({ fingerprint, route: body.route })
    if (path.endsWith('/applications'))
      return json({
        id: 'app-tls-proxy',
        config_version: 1,
        credential_bindings: {
          primary: { credential_ref: 'cred_inline-ssh', kind: 'password', inline: true },
          route_proxy_ca: { credential_ref: 'cred_inline-ca', kind: 'token', inline: true },
        },
        connection_state: { state: 'draft' },
      })
    if (path.endsWith('/applications/app-tls-proxy'))
      return json({
        id: 'app-tls-proxy',
        config_version: 2,
        credential_bindings: {
          primary: { credential_ref: 'cred_inline-ssh', kind: 'password', inline: true },
        },
        connection_state: { state: 'connected', checked_config_version: 2 },
      })
    return json({ connection_state: { state: 'connected', checked_config_version: 1 } })
  })

  const wrapper = form(undefined, tlsProxyType)
  await flushPromises()
  await input(wrapper, 'Host').setValue('10.0.0.88')
  await input(wrapper, 'SSH username').setValue('ubuntu')
  await wrapper
    .get('[data-credential-slot="primary"] [data-inline-password]')
    .setValue('ssh-secret')

  await openTab(wrapper, 'routing')
  await chooseConnectionMethod(wrapper, 'HTTP / SOCKS proxy')
  expect(wrapper.find('[data-credential-slot="route_proxy_ca"]').exists()).toBe(false)

  await wrapper.get('[data-proxy-url]').setValue('http://proxy.internal:8080')
  expect(wrapper.find('[data-credential-slot="route_proxy_ca"]').exists()).toBe(false)

  await wrapper.get('[data-proxy-url]').setValue('socks5://proxy.internal:1080')
  expect(wrapper.find('[data-credential-slot="route_proxy_ca"]').exists()).toBe(false)

  await wrapper.get('[data-proxy-url]').setValue('https://proxy.internal:8443')
  expect(wrapper.find('[data-credential-slot="route_proxy_ca"]').exists()).toBe(true)
  const caTextarea = wrapper.get('[data-credential-slot="route_proxy_ca"] [data-inline-proxy-ca]')
  await caTextarea.setValue(sampleCaPem)

  await wrapper.get('form').trigger('submit')
  await flushPromises()

  expect(fx.requests[0]).toMatchObject({
    path: '/api/v1/workspaces/ws/applications/ssh-host-key',
    body: {
      route: { proxy: { url: 'https://proxy.internal:8443' }, jump_hosts: [] },
      inline_credentials: {
        route_proxy_ca: { type: 'token', secret: sampleCaPem },
      },
    },
  })
  expect(fx.requests[1]).toMatchObject({
    path: '/api/v1/workspaces/ws/applications',
    body: {
      inline_credentials: {
        primary: { type: 'password', username: 'ubuntu', password: 'ssh-secret' },
        route_proxy_ca: { type: 'token', secret: sampleCaPem },
      },
    },
  })

  // Now edit the saved TLS proxy application and switch URL back to plaintext http://:
  // Proxy CA UI must hide AND submitting must omit route_proxy_ca / clear tls_ca_ref.
  const savedEditing: ApplicationDetail = {
    id: 'app-tls-proxy',
    name: 'ubuntu@10.0.0.88',
    type_id: 'ssh-tunnel',
    config_schema_version: 1,
    config_version: 1,
    config: {
      host: '10.0.0.88',
      port: 22,
      user: 'ubuntu',
      authentication: 'password',
      host_key_sha256: fingerprint,
      route: JSON.stringify({
        proxy: { url: 'https://proxy.internal:8443', tls_ca_ref: 'cred_inline-ca' },
        jump_hosts: [],
      }),
    },
    credential_bindings: {
      primary: { credential_ref: 'cred_inline-ssh', kind: 'password', inline: true },
      route_proxy_ca: { credential_ref: 'cred_inline-ca', kind: 'token', inline: true },
    },
    network_bindings: {},
    operations: [],
    policy: { enabled: true, max_duration_seconds: 30 },
    connection_state: { state: 'connected', checked_config_version: 1, checked_at: '' },
    created_at: '',
    updated_at: '',
  }
  fx.requests.length = 0
  const editWrapper = form(savedEditing, tlsProxyType)
  await flushPromises()
  await openTab(editWrapper, 'routing')
  expect(editWrapper.find('[data-credential-slot="route_proxy_ca"]').exists()).toBe(true)
  expect(editWrapper.get('[data-credential-slot="route_proxy_ca"]').text()).toContain(
    'Inline CA certificate saved',
  )

  await editWrapper.get('[data-proxy-url]').setValue('http://proxy.internal:8080')
  expect(editWrapper.find('[data-credential-slot="route_proxy_ca"]').exists()).toBe(false)

  await editWrapper.get('form').trigger('submit')
  await flushPromises()
  expect(fx.requests[0]).toMatchObject({
    path: '/api/v1/workspaces/ws/applications/app-tls-proxy',
    body: {
      credential_bindings: {
        primary: 'cred_inline-ssh',
      },
    },
  })
  expect(fx.requests[0]!.body.credential_bindings).not.toHaveProperty('route_proxy_ca')
  expect(
    JSON.parse(String((fx.requests[0]!.body.config as Record<string, unknown>).route)),
  ).toEqual({
    proxy: { url: 'http://proxy.internal:8080', credential_ref: null, tls_ca_ref: null },
    jump_hosts: [],
  })

  // Also verify one-click promotion on proxy CA while typing.
  const promoteCaWrapper = form(undefined, tlsProxyType)
  await flushPromises()
  await openTab(promoteCaWrapper, 'routing')
  await chooseConnectionMethod(promoteCaWrapper, 'HTTP / SOCKS proxy')
  await promoteCaWrapper.get('[data-proxy-url]').setValue('socks5s://10.0.0.2:1080')
  await promoteCaWrapper
    .get('[data-credential-slot="route_proxy_ca"] [data-inline-proxy-ca]')
    .setValue(sampleCaPem)
  await promoteCaWrapper
    .get('[data-credential-slot="route_proxy_ca"] [data-promote-inline]')
    .trigger('click')
  await promoteCaWrapper
    .get('[data-credential-slot="route_proxy_ca"] [data-promote-name]')
    .setValue('Internal Proxy Root CA')
  await promoteCaWrapper
    .get('[data-credential-slot="route_proxy_ca"] [data-confirm-promote]')
    .trigger('click')
  await flushPromises()
  expect(
    promoteCaWrapper
      .get('[data-credential-slot="route_proxy_ca"] [aria-haspopup="listbox"]')
      .text(),
  ).toContain('Internal Proxy Root CA')
})
