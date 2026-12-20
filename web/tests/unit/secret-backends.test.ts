import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import SecretBackendsCard from '../../src/features/settings/SecretBackendsCard.vue'
import { clearSession, establishLocalSession } from '../../src/lib/api'

enableAutoUnmount(afterEach)

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })

const sampleBackend = {
  id: '01931234-5678-7000-8000-000000000101',
  name: 'vault-prod',
  backend_type: 'vault' as const,
  address: 'https://vault.internal:8200',
  namespace: 'ops',
  auth: { method: 'token' as const },
  tls_skip_verify: false,
  allowed_paths: ['secret/prod', 'ssh/sign/deploy'],
  created_at: '2026-12-14T00:00:00Z',
  updated_at: '2026-12-14T00:00:00Z',
}

beforeEach(() => {
  establishLocalSession('test-admin-token')
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
})

afterEach(() => {
  clearSession()
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

it('lists secret backends, runs health check, and test-resolves secret:// references', async () => {
  let checked = false
  let testedRef = ''
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/api/v1/secret-backends' && (!init?.method || init.method === 'GET')) {
        return json([sampleBackend])
      }
      if (path === `/api/v1/secret-backends/${sampleBackend.id}/check` && init?.method === 'POST') {
        checked = true
        return json({ healthy: true })
      }
      if (path === '/api/v1/secret-backends/test-resolve' && init?.method === 'POST') {
        testedRef = JSON.parse(String(init.body)).reference
        return json({
          ok: true,
          backend: 'vault-prod',
          field: 'password',
          non_empty: true,
        })
      }
      return json({}, 404)
    }),
  )

  const wrapper = mount(SecretBackendsCard, {
    global: { stubs: { teleport: true } },
  })
  await flushPromises()

  expect(wrapper.text()).toContain('vault-prod')
  expect(wrapper.text()).toContain('https://vault.internal:8200')
  expect(wrapper.text()).toContain('secret/prod, ssh/sign/deploy')

  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'Check health')!
    .trigger('click')
  await flushPromises()
  expect(checked).toBe(true)
  expect(wrapper.text()).toContain('Healthy')

  await wrapper
    .get('input[placeholder="secret://vault-prod/secret/db#password"]')
    .setValue('secret://vault-prod/secret/prod/db#password')
  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'Test resolve')!
    .trigger('submit')
  await flushPromises()
  expect(testedRef).toBe('secret://vault-prod/secret/prod/db#password')
  expect(wrapper.text()).toContain('Resolved field "password" from backend "vault-prod"')
})

it('creates a new secret backend and surfaces 409 CREDENTIAL_IN_USE on delete', async () => {
  let createdBody: Record<string, unknown> | null = null
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/api/v1/secret-backends') {
        if (init?.method === 'POST') {
          createdBody = JSON.parse(String(init.body))
          return json(sampleBackend, 201)
        }
        return json([])
      }
      if (path === `/api/v1/secret-backends/${sampleBackend.id}` && init?.method === 'DELETE') {
        return json(
          {
            error: {
              code: 'CREDENTIAL_IN_USE',
              message: 'secret backend is still referenced',
            },
          },
          409,
        )
      }
      return json({}, 404)
    }),
  )

  const wrapper = mount(SecretBackendsCard, {
    global: { stubs: { teleport: true } },
  })
  await flushPromises()
  expect(wrapper.text()).toContain('No secret backends configured')

  await wrapper
    .findAll('button')
    .find((b) => b.text().includes('Add backend'))!
    .trigger('click')
  await wrapper.get('input[placeholder="vault-prod"]').setValue('vault-prod')
  await wrapper
    .get('input[placeholder="https://vault.internal:8200"]')
    .setValue('https://vault.internal:8200')
  await wrapper.get('input[placeholder="hvs.xxxxxx"]').setValue('hvs.secret-token')
  await wrapper.findAll('form')[1].trigger('submit.prevent')
  await flushPromises()

  expect(createdBody).toMatchObject({
    name: 'vault-prod',
    backend_type: 'vault',
    address: 'https://vault.internal:8200',
    auth: { method: 'token', token: 'hvs.secret-token' },
  })
  expect(wrapper.text()).toContain('Secret backend "vault-prod" created.')

  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'Delete')!
    .trigger('click')
  await wrapper
    .findAll('button')
    .filter((b) => b.text() === 'Delete')
    .at(-1)!
    .trigger('click')
  await flushPromises()
  expect(wrapper.text()).toContain(
    'Cannot delete secret backend: workspace credentials still reference it.',
  )
})
