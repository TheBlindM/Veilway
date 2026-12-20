import { afterEach, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import BaseSelect from '../../src/components/base/BaseSelect.vue'
import Form from '../../src/features/applications/ApplicationForm.vue'
import type { ApplicationTypeView } from '../../src/lib/api'
import { establishLocalSession, clearSession } from '../../src/lib/api'
import { setLocale } from '../../src/lib/i18n'

const type: ApplicationTypeView = {
  type_id: 'http-tunnel',
  display_name: 'HTTP API',

  declaration: {
    id: 'http-tunnel',
    display_name: 'HTTP API',
    config_schema_version: 1,
    config_schema: {
      type: 'object',
      required: ['scheme', 'host', 'port', 'allowed_path_prefix'],
      properties: {
        scheme: { type: 'string', default: 'https' },
        host: { type: 'string' },
        port: { type: 'integer', default: 443 },
        allowed_path_prefix: { type: 'string' },
        allowed_methods: {
          type: 'string',
          title: 'Allowed methods (comma-separated)',
          description: 'Leave blank to allow all HTTP methods except CONNECT and TRACE.',
          'x-veilway-placeholder': 'All methods (e.g. GET,POST)',
        },
        allowed_headers: {
          type: 'string',
          title: 'Allowed request headers (comma-separated)',
          description: 'Leave blank to forward all non-sensitive request headers.',
          'x-veilway-placeholder': 'All non-sensitive headers (e.g. content-type,accept)',
        },
        authentication: { type: 'string', default: 'bearer' },
        injection_name: { type: 'string' },
        tls_ca_pem: { type: 'string', title: 'Private CA' },
      },
    },
    credential_slots: [
      {
        alias: 'primary',
        accepted_kinds: ['token'],
        required: false,
        display_name: 'HTTP authentication credential',
      },
      {
        alias: 'tls_client',
        accepted_kinds: ['certificate'],
        required: false,
        display_name: 'TLS client certificate',
      },
    ],
    network_slots: [],
    connection_check: { action: 'http.check', timeout_ms: 10000 },
    operations: [],
    ui: { field_order: [] },
  },
}
afterEach(() => {
  setLocale('en')
  clearSession()
  vi.unstubAllGlobals()
})
it.each(['https', 'http'])('saves a %s origin with the applicable credentials', async (scheme) => {
  establishLocalSession('fixture')
  const writes: Array<{ path: string; body: Record<string, unknown> }> = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (!init?.method || init.method === 'GET')
        return new Response(
          JSON.stringify([
            { id: 'key-1', name: 'Test API Key', kind: 'token', enabled: true },
            { id: 'cert-1', name: 'Test certificate', kind: 'certificate', enabled: true },
          ]),
        )
      const body = JSON.parse(String(init.body))
      writes.push({ path, body })
      if (path.endsWith('/applications'))
        return new Response(
          JSON.stringify({ id: 'app-1', config_version: 1, connection_state: { state: 'draft' } }),
        )
      if (path.endsWith('/check'))
        return new Response(
          JSON.stringify({
            id: 'app-1',
            config_version: 1,
            connection_state: { state: 'connected', checked_config_version: 1 },
          }),
        )
      throw new Error('Unexpected request')
    }),
  )
  const wrapper = mount(Form, {
    props: { workspace: { id: 'team-id', slug: 'team', display_name: 'Team' }, type },
  })
  await flushPromises()
  const inputs = wrapper.findAll('input')
  const byLabel = (label: string) =>
    inputs.find((input) =>
      wrapper
        .find(`label[for="${input.attributes('id')}"]`)
        .text()
        .startsWith(label),
    )!
  await byLabel('Application name').setValue('Customer API')
  await byLabel('API base URL').setValue('https://api.example.test:8443/v1/')
  await wrapper
    .get('[data-credential-slot="primary"] [data-credential-mode="reusable"]')
    .trigger('click')
  const credential = wrapper
    .findAllComponents(BaseSelect)
    .find((item) => item.props('label') === 'HTTP authentication credential')
  credential!.vm.$emit('update:modelValue', 'key-1')
  const clientCert = wrapper
    .findAllComponents(BaseSelect)
    .find((item) => item.props('label') === 'TLS client certificate')!
  clientCert.vm.$emit('update:modelValue', 'cert-1')
  await wrapper.get('textarea').setValue('fixture CA')
  if (scheme === 'http') {
    await byLabel('API base URL').setValue('http://api.example.test:8443/v1/')
    expect(wrapper.find('textarea').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('TLS client certificate')
  }
  expect(wrapper.text()).not.toContain('Enable this application')
  await wrapper.find('form').trigger('submit')
  await flushPromises()
  expect(writes.map((write) => write.path)).toEqual([
    '/api/v1/workspaces/team/applications',
    '/api/v1/workspaces/team/applications/app-1/check',
  ])
  expect(writes[0]!.body).toMatchObject({
    config: {
      scheme,
      host: 'api.example.test',
      port: 8443,
      allowed_path_prefix: '/v1',
      authentication: 'bearer',
    },
    policy: { enabled: true },
  })
  expect(writes[0]!.body.credential_bindings).toEqual({
    primary: 'cred_key-1',
    ...(scheme === 'https' && { tls_client: 'cred_cert-1' }),
  })
  if (scheme === 'https') {
    expect(writes[0]!.body.config).toHaveProperty('tls_ca_pem', 'fixture CA')
  } else {
    expect(writes[0]!.body.config).not.toHaveProperty('tls_ca_pem')
  }
  expect(writes[0]!.body.config).not.toHaveProperty('allowed_methods')
  expect(writes[0]!.body.config).not.toHaveProperty('allowed_headers')
  expect(JSON.stringify(writes[0]!.body)).not.toContain('secret-key-only-in-gateway')
  expect(wrapper.emitted('saved')).toHaveLength(1)
  wrapper.unmount()
})

it('renders localized unrestricted placeholders and hints for HTTP access limits and lets edits clear restrictions', async () => {
  setLocale('zh-CN')
  establishLocalSession('fixture')
  const writes: Array<{ path: string; method: string; body: Record<string, unknown> }> = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (!init?.method || init.method === 'GET') return new Response(JSON.stringify([]))
      writes.push({ path, method: init.method, body: JSON.parse(String(init.body)) })
      if (path.endsWith('/check')) {
        return new Response(
          JSON.stringify({
            id: 'app-1',
            config_version: 2,
            connection_state: { state: 'connected', checked_config_version: 2 },
          }),
        )
      }
      return new Response(
        JSON.stringify({ id: 'app-1', config_version: 2, connection_state: { state: 'draft' } }),
      )
    }),
  )

  const wrapper = mount(Form, {
    props: {
      workspace: { id: 'team-id', slug: 'team', display_name: 'Team' },
      type,
      editing: {
        id: 'app-1',
        name: 'Customer API',
        type_id: 'http-tunnel',
        config_schema_version: 1,
        config_version: 1,
        config: {
          scheme: 'https',
          host: 'api.example.test',
          port: 443,
          allowed_path_prefix: '/v1',
          allowed_methods: 'GET',
          allowed_headers: 'content-type,accept,range',
          authentication: 'none',
        },
        credential_bindings: {},
        network_bindings: {},
        operations: [],
        policy: { enabled: true, max_duration_seconds: 30 },
        connection_state: {
          state: 'connected',
          checked_config_version: 1,
          checked_at: '2026-12-17T00:00:00Z',
        },
        created_at: '2026-12-17T00:00:00Z',
        updated_at: '2026-12-17T00:00:00Z',
      },
    },
  })
  await flushPromises()

  const limitsTab = wrapper.findAll('[role="tab"]').find((tab) => tab.text().trim() === '访问限制')
  expect(limitsTab).toBeDefined()
  await limitsTab!.trigger('click')

  const methodsInput = wrapper.get('[data-config-field="allowed_methods"]')
  const headersInput = wrapper.get('[data-config-field="allowed_headers"]')
  expect((methodsInput.element as HTMLInputElement).value).toBe('GET')
  expect((headersInput.element as HTMLInputElement).value).toBe('content-type,accept,range')
  expect(methodsInput.attributes('placeholder')).toBe('不限制（例如 GET,POST）')
  expect(headersInput.attributes('placeholder')).toBe('不限制（例如 content-type,accept）')
  expect(wrapper.text()).toContain('留空表示允许除 CONNECT 和 TRACE 外的所有 HTTP 方法。')
  expect(wrapper.text()).toContain('留空表示透传所有非敏感请求头。')

  await methodsInput.setValue('')
  await headersInput.setValue('')
  await wrapper.find('form').trigger('submit')
  await flushPromises()

  expect(writes[0]!.method).toBe('PATCH')
  expect(writes[0]!.body.config).not.toHaveProperty('allowed_methods')
  expect(writes[0]!.body.config).not.toHaveProperty('allowed_headers')
  wrapper.unmount()
})

it('accepts a directly entered HTTP API token without creating a global credential', async () => {
  establishLocalSession('fixture')
  const writes: Array<{ path: string; body: Record<string, unknown> }> = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (!init?.method || init.method === 'GET') return new Response(JSON.stringify([]))
      const body = JSON.parse(String(init.body))
      writes.push({ path, body })
      if (path.endsWith('/applications'))
        return new Response(
          JSON.stringify({
            id: 'app-inline-http',
            config_version: 1,
            credential_bindings: {
              primary: { credential_ref: 'cred_inline-http', kind: 'token', inline: true },
            },
            connection_state: { state: 'draft' },
          }),
        )
      if (path.endsWith('/check'))
        return new Response(
          JSON.stringify({
            id: 'app-inline-http',
            config_version: 1,
            connection_state: { state: 'connected', checked_config_version: 1 },
          }),
        )
      throw new Error(`Unexpected request ${path}`)
    }),
  )
  const wrapper = mount(Form, {
    props: { workspace: { id: 'team-id', slug: 'team', display_name: 'Team' }, type },
  })
  await flushPromises()
  const inputs = wrapper.findAll('input')
  const byLabel = (label: string) =>
    inputs.find((input) =>
      wrapper
        .find(`label[for="${input.attributes('id')}"]`)
        .text()
        .startsWith(label),
    )!
  await byLabel('Application name').setValue('Inline Bearer API')
  await byLabel('API base URL').setValue('https://api.example.test/v1')
  await wrapper.get('[data-inline-token]').setValue('sk-inline-token-123')
  await wrapper.find('form').trigger('submit')
  await flushPromises()
  expect(writes[0]!.body).toMatchObject({
    name: 'Inline Bearer API',
    credential_bindings: {},
    inline_credentials: {
      primary: { type: 'token', secret: 'sk-inline-token-123' },
    },
  })
  expect(wrapper.emitted('saved')).toEqual([['connected', 'app-inline-http']])
  wrapper.unmount()
})

it('prevents accidental inline credential loss when switching to reusable and replaces incompatible saved inline kinds when switching bearer to basic', async () => {
  establishLocalSession('fixture')
  const writes: Array<{ path: string; body: Record<string, unknown> }> = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (!init?.method || init.method === 'GET') return new Response(JSON.stringify([]))
      const body = JSON.parse(String(init.body))
      writes.push({ path, body })
      return new Response(
        JSON.stringify({
          id: 'app-inline-http',
          config_version: 2,
          connection_state: { state: 'connected', checked_config_version: 2 },
        }),
      )
    }),
  )
  const fullHttpType: ApplicationTypeView = {
    ...type,
    declaration: {
      ...type.declaration,
      config_schema: {
        ...type.declaration.config_schema,
        properties: {
          ...type.declaration.config_schema.properties,
          authentication: {
            type: 'string',
            enum: ['none', 'bearer', 'basic', 'header'],
            default: 'bearer',
          },
        },
      },
      credential_slots: [
        {
          alias: 'primary',
          accepted_kinds: ['token', 'password'],
          required: false,
          display_name: 'HTTP authentication credential',
        },
      ],
    },
  }
  const wrapper = mount(Form, {
    props: {
      workspace: { id: 'team-id', slug: 'team', display_name: 'Team' },
      type: fullHttpType,
      editing: {
        id: 'app-inline-http',
        name: 'Inline Bearer API',
        type_id: 'http-tunnel',
        config_schema_version: 1,
        config_version: 1,
        config: {
          scheme: 'https',
          host: 'api.example.test',
          port: 443,
          allowed_path_prefix: '/v1',
          authentication: 'bearer',
        },
        credential_bindings: {
          primary: { credential_ref: 'cred_inline-token', kind: 'token', inline: true },
        },
        network_bindings: {},
        operations: [],
        policy: { enabled: true, max_duration_seconds: 30 },
        connection_state: {
          state: 'connected',
          checked_config_version: 1,
          checked_at: '2026-12-18T00:00:00Z',
        },
        created_at: '2026-12-18T00:00:00Z',
        updated_at: '2026-12-18T00:00:00Z',
      },
    },
  })
  await flushPromises()

  // 1. Switching to reusable without choosing a credential must not wipe the saved inline credential.
  await wrapper
    .get('[data-credential-slot="primary"] [data-credential-mode="reusable"]')
    .trigger('click')
  await wrapper.find('form').trigger('submit')
  await flushPromises()
  expect(writes).toHaveLength(0)
  expect(wrapper.text()).toContain('Bind every required credential slot or save a draft.')

  // 2. Switching back to inline and changing auth from bearer (token) to basic (password) must require password credentials instead of keeping the incompatible saved token.
  await wrapper
    .get('[data-credential-slot="primary"] [data-credential-mode="inline"]')
    .trigger('click')
  const authSelect = wrapper
    .findAllComponents(BaseSelect)
    .find((item) => item.props('modelValue') === 'bearer')!
  authSelect.vm.$emit('update:modelValue', 'basic')
  await flushPromises()

  expect(wrapper.find('[data-inline-username]').exists()).toBe(true)
  expect(wrapper.find('[data-inline-password]').exists()).toBe(true)
  await wrapper.get('[data-inline-username]').setValue('svc-user')
  await wrapper.get('[data-inline-password]').setValue('svc-pass')
  await wrapper.find('form').trigger('submit')
  await flushPromises()

  expect(writes[0]!.body).toMatchObject({
    credential_bindings: {},
    inline_credentials: {
      primary: { type: 'password', username: 'svc-user', password: 'svc-pass' },
    },
  })
  wrapper.unmount()
})
