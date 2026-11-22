import { afterEach, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import BaseSelect from '../../src/components/base/BaseSelect.vue'
import Form from '../../src/features/applications/ApplicationForm.vue'
import type { ApplicationTypeView } from '../../src/lib/api'
import { setToken, clearToken } from '../../src/lib/api'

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
        allowed_methods: { type: 'string', default: 'GET' },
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
  clearToken()
  vi.unstubAllGlobals()
})
it.each(['https', 'http'])('saves a %s origin with the applicable credentials', async (scheme) => {
  setToken('fixture')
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
  expect(JSON.stringify(writes[0]!.body)).not.toContain('secret-key-only-in-gateway')
  expect(wrapper.emitted('saved')).toHaveLength(1)
  wrapper.unmount()
})
