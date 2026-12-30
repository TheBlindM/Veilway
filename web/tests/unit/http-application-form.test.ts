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
            connection_state: {
              state: 'connected',
              checked_config_version: 1,
              checked_at: '2026-12-29T00:00:00Z',
            },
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
            connection_state: {
              state: 'connected',
              checked_config_version: 1,
              checked_at: '2026-12-29T00:00:00Z',
            },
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

it('configures Feishu and cross-origin OAuth2 dynamic token exchange presets with <=3 first-screen input groups and collapsed declarative rules', async () => {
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
          id: 'app-feishu',
          config_version: 1,
          connection_state: {
            state: 'connected',
            checked_config_version: 1,
            checked_at: '2026-12-29T00:00:00Z',
          },
        }),
      )
    }),
  )
  const modernHttpType: ApplicationTypeView = {
    ...type,
    declaration: {
      ...type.declaration,
      config_schema: {
        ...type.declaration.config_schema,
        properties: {
          ...type.declaration.config_schema.properties,
          authentication: {
            type: 'string',
            enum: ['none', 'bearer', 'header', 'query', 'basic', 'token_exchange'],
            default: 'none',
          },
          token_exchange: {
            type: 'object',
            properties: {
              preset: { type: 'string', default: 'feishu_internal' },
              host: { type: 'string' },
              port: { type: 'integer', default: 443 },
              path: { type: 'string' },
            },
          },
        },
      },
      credential_slots: [
        {
          alias: 'primary',
          accepted_kinds: ['password', 'token', 'access_key'],
          required: false,
          display_name: 'HTTP authentication credential',
        },
      ],
    },
  }

  const wrapper = mount(Form, {
    props: {
      workspace: { id: 'team-id', slug: 'team', display_name: 'Team' },
      type: modernHttpType,
    },
  })
  await flushPromises()

  // Switch category to Dynamic token exchange -> defaults to Feishu custom app preset
  await wrapper.get('[data-http-auth-category] input[value="token_exchange"]').setValue()
  await flushPromises()

  // URL auto-filled to https://open.feishu.cn, advanced details collapsed, Session Token hidden, semantic App ID / App Secret shown
  const urlInput = wrapper.findAll('input').find((input) =>
    wrapper
      .find(`label[for="${input.attributes('id')}"]`)
      .text()
      .startsWith('API base URL'),
  )!
  expect((urlInput.element as HTMLInputElement).value).toBe('https://open.feishu.cn')
  expect(wrapper.get('[data-token-exchange-advanced]').attributes('open')).toBeUndefined()
  expect(wrapper.find('[data-inline-session-token]').exists()).toBe(false)
  expect(wrapper.text()).toContain('App ID')
  expect(wrapper.text()).toContain('App Secret')

  await wrapper.get('[data-application-name]').setValue('Feishu Internal App')
  await wrapper.get('[data-inline-access-key-id]').setValue('cli_a61234567890')
  await wrapper.get('[data-inline-secret-access-key]').setValue('feishu_secret_xyz')
  await wrapper.find('form').trigger('submit')
  await flushPromises()

  expect(writes[0]!.body).toMatchObject({
    name: 'Feishu Internal App',
    config: {
      scheme: 'https',
      host: 'open.feishu.cn',
      port: 443,
      allowed_path_prefix: '/',
      authentication: 'token_exchange',
      token_exchange: {
        preset: 'feishu_internal',
        path: '/open-apis/auth/v3/tenant_access_token/internal',
        method: 'POST',
        credential_encoding: 'json_body',
        id_field: 'app_id',
        secret_field: 'app_secret',
        token_pointer: '/tenant_access_token',
        expires_in_pointer: '/expire',
        success_code_pointer: '/code',
        success_code_value: '0',
        injection_mode: 'bearer',
      },
    },
    inline_credentials: {
      primary: {
        type: 'access_key',
        access_key_id: 'cli_a61234567890',
        secret_access_key: 'feishu_secret_xyz',
      },
    },
  })

  // Switch preset to Standard OAuth2 with a cross-origin HTTPS token URL
  const presetSelect = wrapper
    .findAllComponents(BaseSelect)
    .find((item) => item.props('label') === 'Service preset')!
  presetSelect.vm.$emit('update:modelValue', 'oauth2_client_credentials')
  await flushPromises()
  await urlInput.setValue('https://orders.corp.internal/v1')
  await wrapper
    .get('[data-token-exchange-endpoint]')
    .setValue('https://sso.corp.internal:8443/realms/main/protocol/openid-connect/token')
  await wrapper.find('form').trigger('submit')
  await flushPromises()

  expect(writes.at(-1)!.body.config).toMatchObject({
    host: 'orders.corp.internal',
    authentication: 'token_exchange',
    token_exchange: {
      preset: 'oauth2_client_credentials',
      host: 'sso.corp.internal',
      port: 8443,
      path: '/realms/main/protocol/openid-connect/token',
      credential_encoding: 'basic_auth',
      token_pointer: '/access_token',
      injection_mode: 'bearer',
    },
  })
  wrapper.unmount()
})

it('auto-infers Volcengine TOS, Tencent Cloud TC3, and Volcengine SMS signing from pasted URLs and blocks TOS dual-endpoint mismatch', async () => {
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
          id: 'app-signed',
          config_version: 1,
          connection_state: {
            state: 'connected',
            checked_config_version: 1,
            checked_at: '2026-12-29T00:00:00Z',
          },
        }),
      )
    }),
  )
  const signingHttpType: ApplicationTypeView = {
    ...type,
    declaration: {
      ...type.declaration,
      config_schema: {
        ...type.declaration.config_schema,
        properties: {
          ...type.declaration.config_schema.properties,
          authentication: {
            type: 'string',
            enum: [
              'none',
              'bearer',
              'header',
              'query',
              'basic',
              'token_exchange',
              'request_signing',
            ],
            default: 'none',
          },
          request_signing: {
            type: 'object',
            properties: {
              dialect: { type: 'string', default: 's3_sigv4' },
              region: { type: 'string' },
              service: { type: 'string' },
              payload_signing: { type: 'string', default: 'hashed' },
              virtual_hosted_bucket: { type: 'string' },
            },
          },
        },
      },
      credential_slots: [
        {
          alias: 'primary',
          accepted_kinds: ['password', 'token', 'access_key'],
          required: false,
          display_name: 'HTTP authentication credential',
        },
      ],
    },
  }

  const wrapper = mount(Form, {
    props: {
      workspace: { id: 'team-id', slug: 'team', display_name: 'Team' },
      type: signingHttpType,
    },
  })
  await flushPromises()

  const urlInput = wrapper.findAll('input').find((input) =>
    wrapper
      .find(`label[for="${input.attributes('id')}"]`)
      .text()
      .startsWith('API base URL'),
  )!

  // 1. Paste Volcengine TOS native bucket URL -> auto-selects volcengine_tos + bucket + region + unsigned_payload
  await wrapper.get('[data-application-name]').setValue('GEO TOS Assets')
  await urlInput.setValue('https://geo-assets.tos-cn-beijing.volces.com')
  await flushPromises()

  expect(wrapper.get('[data-signing-detected-summary]').text()).toContain('geo-assets')
  expect(wrapper.get('[data-signing-detected-summary]').text()).toContain('cn-beijing')
  expect(wrapper.get('[data-request-signing-advanced]').attributes('open')).toBeUndefined()

  // Deliberately mismatch preset to S3-compatible on a native tos-* host -> blocked locally!
  const presetSelect = wrapper
    .findAllComponents(BaseSelect)
    .find((item) => item.props('label') === 'Service preset')!
  presetSelect.vm.$emit('update:modelValue', 'volcengine_tos_s3')
  await flushPromises()
  expect(wrapper.find('[data-signing-mismatch-warning]').exists()).toBe(true)

  // Switch back to native TOS preset, enter AK/SK, and submit
  presetSelect.vm.$emit('update:modelValue', 'volcengine_tos_native')
  await flushPromises()
  await wrapper.get('[data-inline-access-key-id]').setValue('AKLT123456')
  await wrapper.get('[data-inline-secret-access-key]').setValue('SK_VOLC_SECRET')
  await wrapper.find('form').trigger('submit')
  await flushPromises()

  expect(writes[0]!.body).toMatchObject({
    name: 'GEO TOS Assets',
    config: {
      host: 'geo-assets.tos-cn-beijing.volces.com',
      authentication: 'request_signing',
      request_signing: {
        dialect: 'volcengine_tos',
        region: 'cn-beijing',
        service: 'tos',
        payload_signing: 'unsigned_payload',
        virtual_hosted_bucket: 'geo-assets',
      },
    },
    inline_credentials: {
      primary: {
        type: 'access_key',
        access_key_id: 'AKLT123456',
        secret_access_key: 'SK_VOLC_SECRET',
      },
    },
  })

  // 2. Paste Tencent Cloud Hunyuan URL -> auto-extracts service=hunyuan and displays SecretId/SecretKey labels
  await urlInput.setValue('https://hunyuan.tencentcloudapi.com')
  await flushPromises()
  expect(wrapper.text()).toContain('SecretId')
  expect(wrapper.text()).toContain('SecretKey')
  await wrapper.find('form').trigger('submit')
  await flushPromises()
  expect(writes.at(-1)!.body.config).toMatchObject({
    host: 'hunyuan.tencentcloudapi.com',
    authentication: 'request_signing',
    request_signing: {
      dialect: 'tc3_hmac_sha256',
      service: 'hunyuan',
      payload_signing: 'hashed',
    },
  })

  // 3. Paste Volcengine SMS URL -> auto-maps service=volcSMS & region=cn-north-1
  await urlInput.setValue('https://sms.volcengineapi.com')
  await flushPromises()
  await wrapper.find('form').trigger('submit')
  await flushPromises()
  expect(writes.at(-1)!.body.config).toMatchObject({
    host: 'sms.volcengineapi.com',
    authentication: 'request_signing',
    request_signing: {
      dialect: 'volcengine_v4',
      service: 'volcSMS',
      region: 'cn-north-1',
      payload_signing: 'hashed',
    },
  })
  wrapper.unmount()
})

it('detects Feishu custom bot webhooks with one-click signed mode and configures generic Header HMAC webhooks with Token credentials', async () => {
  establishLocalSession('fixture')
  const writes: Array<{ path: string; body: Record<string, unknown> }> = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (_path: string, init?: RequestInit) => {
      if (!init?.method || init.method === 'GET') return new Response(JSON.stringify([]))
      const body = JSON.parse(String(init.body))
      writes.push({ path: _path, body })
      return new Response(
        JSON.stringify({
          id: 'app-webhook',
          config_version: 1,
          connection_state: {
            state: 'connected',
            checked_config_version: 1,
            checked_at: '2026-12-29T00:00:00Z',
          },
        }),
      )
    }),
  )
  const webhookHttpType: ApplicationTypeView = {
    ...type,
    declaration: {
      ...type.declaration,
      config_schema: {
        ...type.declaration.config_schema,
        properties: {
          ...type.declaration.config_schema.properties,
          authentication: {
            type: 'string',
            enum: [
              'none',
              'bearer',
              'header',
              'query',
              'basic',
              'token_exchange',
              'request_signing',
            ],
            default: 'none',
          },
          request_signing: {
            type: 'object',
            properties: {
              dialect: { type: 'string', default: 's3_sigv4' },
              signature_header: { type: 'string' },
              timestamp_header: { type: 'string' },
              payload_template: { type: 'string', default: 'raw_body' },
              output_encoding: { type: 'string', default: 'hex_lower' },
              signature_prefix: { type: 'string' },
            },
          },
        },
      },
      credential_slots: [
        {
          alias: 'primary',
          accepted_kinds: ['password', 'token', 'access_key'],
          required: false,
          display_name: 'HTTP authentication credential',
        },
      ],
    },
  }

  const wrapper = mount(Form, {
    props: {
      workspace: { id: 'team-id', slug: 'team', display_name: 'Team' },
      type: webhookHttpType,
    },
  })
  await flushPromises()

  const urlInput = wrapper.findAll('input').find((input) =>
    wrapper
      .find(`label[for="${input.attributes('id')}"]`)
      .text()
      .startsWith('API base URL'),
  )!

  // 1. Paste Feishu bot webhook URL -> keeps authentication=none initially, pre-sets allowed_methods=POST, shows 1-click button
  await wrapper.get('[data-application-name]').setValue('Deploy Alert Bot')
  await urlInput.setValue('https://open.feishu.cn/open-apis/bot/v2/hook/11111111-2222-3333')
  await flushPromises()

  expect(wrapper.find('[data-feishu-bot-signing-prompt]').exists()).toBe(true)
  await wrapper.get('[data-enable-feishu-bot-signing]').trigger('click')
  await flushPromises()

  // Switched to request_signing + feishu_bot_webhook + single Token secret input (<= 3 inputs total!)
  expect(wrapper.find('[data-request-signing-advanced]').exists()).toBe(false)
  await wrapper.get('[data-inline-token]').setValue('FEISHU_WEBHOOK_SECRET_999')
  await wrapper.find('form').trigger('submit')
  await flushPromises()

  expect(writes[0]!.body).toMatchObject({
    name: 'Deploy Alert Bot',
    config: {
      scheme: 'https',
      host: 'open.feishu.cn',
      port: 443,
      allowed_path_prefix: '/open-apis/bot/v2/hook/11111111-2222-3333',
      allowed_methods: 'POST',
      authentication: 'request_signing',
      request_signing: {
        dialect: 'feishu_bot_sign',
      },
    },
    inline_credentials: {
      primary: {
        type: 'token',
        secret: 'FEISHU_WEBHOOK_SECRET_999',
      },
    },
  })

  // 2. Switch preset to Generic Header HMAC webhook and customize header & template
  const presetSelect = wrapper
    .findAllComponents(BaseSelect)
    .find((item) => item.props('label') === 'Service preset')!
  presetSelect.vm.$emit('update:modelValue', 'hmac_webhook')
  await flushPromises()
  await urlInput.setValue('https://hooks.partner.internal/notify')
  await wrapper.get('[data-signing-signature-header]').setValue('X-Webhook-Signature')
  await wrapper.get('[data-signing-timestamp-header]').setValue('X-Webhook-Timestamp')
  const tplSelect = wrapper
    .findAllComponents(BaseSelect)
    .find((item) => item.props('label') === 'HMAC payload template')!
  tplSelect.vm.$emit('update:modelValue', 'timestamp_dot_body')
  await flushPromises()
  const encSelect = wrapper
    .findAllComponents(BaseSelect)
    .find((item) => item.props('label') === 'Signature encoding')!
  encSelect.vm.$emit('update:modelValue', 'base64')
  await flushPromises()
  await wrapper.get('[data-signing-signature-prefix]').setValue('v1,')
  await wrapper.find('form').trigger('submit')
  await flushPromises()

  expect(writes.at(-1)!.body.config).toMatchObject({
    host: 'hooks.partner.internal',
    allowed_path_prefix: '/notify',
    authentication: 'request_signing',
    request_signing: {
      dialect: 'hmac_sha256_header',
      signature_header: 'X-Webhook-Signature',
      timestamp_header: 'X-Webhook-Timestamp',
      payload_template: 'timestamp_dot_body',
      output_encoding: 'base64',
      signature_prefix: 'v1,',
    },
  })
  wrapper.unmount()
})

it('preserves token_exchange resource, extra_params, healthcheck_path, and manual signing edits on URL tweaks', async () => {
  establishLocalSession('fixture')
  const writes: Array<{ path: string; body: Record<string, unknown> }> = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (_path: string, init?: RequestInit) => {
      if (!init?.method || init.method === 'GET') return new Response(JSON.stringify([]))
      const body = JSON.parse(String(init.body))
      writes.push({ path: _path, body })
      return new Response(
        JSON.stringify({
          id: 'app-edit-te',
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
          healthcheck_path: { type: 'string', title: 'Read-only healthcheck path (optional)' },
          authentication: {
            type: 'string',
            enum: [
              'none',
              'bearer',
              'header',
              'query',
              'basic',
              'token_exchange',
              'request_signing',
            ],
            default: 'none',
          },
          token_exchange: { type: 'object', properties: { preset: { type: 'string' } } },
          request_signing: { type: 'object', properties: { dialect: { type: 'string' } } },
        },
      },
      credential_slots: [
        {
          alias: 'primary',
          accepted_kinds: ['password', 'token', 'access_key'],
          required: false,
          display_name: 'HTTP authentication credential',
        },
      ],
    },
  }

  // 1. Edit existing app with `resource`, `extra_params`, and `healthcheck_path` -> auto-expands advanced panel & preserves all fields!
  const editWrapper = mount(Form, {
    props: {
      workspace: { id: 'team-id', slug: 'team', display_name: 'Team' },
      type: fullHttpType,
      editing: {
        id: 'app-edit-te',
        name: 'Corp OAuth App',
        type_id: 'http-tunnel',
        config_schema_version: 1,
        config_version: 1,
        config: {
          scheme: 'https',
          host: 'api.corp.internal',
          port: 443,
          allowed_path_prefix: '/v1',
          healthcheck_path: '/v1/healthz',
          authentication: 'token_exchange',
          token_exchange: {
            preset: 'oauth2_client_credentials',
            path: '/oauth/token',
            method: 'POST',
            credential_encoding: 'basic_auth',
            resource: 'https://api.corp.internal',
            extra_params: [{ name: 'tenant_id', value: 'acme' }],
            token_pointer: '/access_token',
            injection_mode: 'bearer',
          },
        },
        credential_bindings: {
          primary: { credential_ref: 'cred_inline-1', kind: 'access_key', inline: true },
        },
        network_bindings: {},
        operations: [],
        policy: { enabled: true, max_duration_seconds: 60 },
        connection_state: {
          state: 'connected',
          checked_config_version: 1,
          checked_at: '2026-12-29T00:00:00Z',
        },
        created_at: '2026-12-29T00:00:00Z',
        updated_at: '2026-12-29T00:00:00Z',
      },
    },
  })
  await flushPromises()
  expect(editWrapper.get('[data-token-exchange-advanced]').attributes('open')).toBeDefined()
  expect((editWrapper.get('[data-http-healthcheck-path]').element as HTMLInputElement).value).toBe(
    '/v1/healthz',
  )
  await editWrapper.find('form').trigger('submit')
  await flushPromises()
  expect(writes[0]!.body.config).toMatchObject({
    healthcheck_path: '/v1/healthz',
    token_exchange: {
      resource: 'https://api.corp.internal',
      extra_params: [{ name: 'tenant_id', value: 'acme' }],
    },
  })
  editWrapper.unmount()

  // 2. Create mode: once user manually edits signing `service`, tweaking `httpUrl` port/path does NOT overwrite manual edit!
  const createWrapper = mount(Form, {
    props: { workspace: { id: 'team-id', slug: 'team', display_name: 'Team' }, type: fullHttpType },
  })
  await flushPromises()
  const urlInput = createWrapper.findAll('input').find((input) =>
    createWrapper
      .find(`label[for="${input.attributes('id')}"]`)
      .text()
      .startsWith('API base URL'),
  )!
  await urlInput.setValue('https://sms.volcengineapi.com')
  await flushPromises()
  await createWrapper.get('[data-signing-service]').setValue('customVolcSvc')
  await flushPromises()
  await urlInput.setValue('https://sms.volcengineapi.com:8443/v2')
  await flushPromises()
  expect((createWrapper.get('[data-signing-service]').element as HTMLInputElement).value).toBe(
    'customVolcSvc',
  )
  createWrapper.unmount()
})
