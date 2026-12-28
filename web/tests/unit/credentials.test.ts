import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import CredentialsCard from '../../src/features/workspaces/CredentialsCard.vue'
import { clearWorkspaces, rememberWorkspace, workspaceState } from '../../src/app/workspace'
import { establishLocalSession, clearSession } from '../../src/lib/api'
import { setLocale } from '../../src/lib/i18n'

enableAutoUnmount(afterEach)

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })

const sampleCredentials = [
  {
    id: '01931234-5678-7000-8000-000000000001',
    name: 'prod-ssh-key',
    kind: 'keypair',
    description: 'Production deploy key',
    enabled: true,
    referenced_count: 2,
    created_by: 'user:admin',
    created_at: '2026-10-10T10:00:00Z',
    updated_at: '2026-10-10T10:00:00Z',
  },
  {
    id: '01931234-5678-7000-8000-000000000002',
    name: 'db-password',
    kind: 'password',
    description: null,
    enabled: true,
    referenced_count: 0,
    created_by: 'agent:setup-bot',
    created_at: '2026-10-10T11:00:00Z',
    updated_at: '2026-10-10T11:00:00Z',
  },
]

beforeEach(() => {
  clearWorkspaces()
  rememberWorkspace({
    id: 'test-space',
    slug: 'test-space',
    display_name: 'Test Space',
    role: 'owner',
  })
  rememberWorkspace({
    id: 'second-space',
    slug: 'second-space',
    display_name: 'Second Space',
    role: 'owner',
  })
  establishLocalSession('test-admin-token')
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
  Object.assign(navigator, {
    clipboard: {
      writeText: vi.fn().mockResolvedValue(undefined),
    },
  })
})

afterEach(() => {
  setLocale('en')
  clearWorkspaces()
  clearSession()
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

function mountCredentials(slug = 'test-space') {
  if (!workspaceState.workspaces.some((workspace) => workspace.slug === slug)) {
    rememberWorkspace({ id: slug, slug, display_name: slug, role: 'owner' })
  }
  return mount(CredentialsCard, {
    props: { slug },
    global: { stubs: { teleport: true } },
  })
}

it('loads and renders credentials list with metadata, kind badges, and copyable references', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path === '/api/v1/workspaces/test-space/credentials') {
        return json(sampleCredentials)
      }
      return json([], 404)
    }),
  )

  const wrapper = mountCredentials('test-space')
  await flushPromises()

  expect(wrapper.text()).toContain('prod-ssh-key')
  expect(wrapper.text()).toContain('cred_01931234-5678-7000-8000-000000000001')
  expect(wrapper.text()).toContain('db-password')
  expect(wrapper.text()).toContain('2 references')
  expect(wrapper.text()).toContain('0 references')
  // Provenance is shown as a display name, not the stored `user:<id>` principal.
  expect(wrapper.text()).toContain('Created by: admin')
  expect(wrapper.text()).toContain('Created by: Agent setup-bot')
})

it('displays empty state when no credentials exist', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path === '/api/v1/workspaces/empty-space/credentials') {
        return json([])
      }
      return json([], 404)
    }),
  )

  const wrapper = mountCredentials('empty-space')
  await flushPromises()

  expect(wrapper.text()).toContain('No credentials')
})

it('creates a new password credential successfully', async () => {
  let postBody: Record<string, unknown> | null = null
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/api/v1/workspaces/test-space/credentials') {
        if (init?.method === 'POST') {
          postBody = JSON.parse(String(init.body))
          return json(
            {
              id: '01931234-5678-7000-8000-000000000003',
              name: 'redis-auth',
              kind: 'password',
              description: 'Redis password',
              referenced_count: 0,
              created_by: 'user:admin',
              created_at: '2026-10-10T12:00:00Z',
              updated_at: '2026-10-10T12:00:00Z',
            },
            201,
          )
        }
        return json([])
      }
      return json([], 404)
    }),
  )

  const wrapper = mountCredentials('test-space')
  await flushPromises()

  // Open modal
  const newBtn = wrapper.findAll('button').find((b) => b.text().includes('New credential'))
  expect(newBtn).toBeDefined()
  await newBtn!.trigger('click')
  await flushPromises()

  await wrapper.find('input[placeholder="For example, production login"]').setValue('redis-auth')
  await wrapper.find('input[placeholder="Optional description"]').setValue('Redis password')
  await wrapper.find('input[type="password"]').setValue('super-secret-redis')

  // Submit form
  const form = wrapper.find('form')
  await form.trigger('submit.prevent')
  await flushPromises()

  expect(postBody).toEqual({
    name: 'redis-auth',
    kind: 'password',
    description: 'Redis password',
    data: {
      type: 'password',
      username: undefined,
      password: 'super-secret-redis',
    },
  })
  expect(wrapper.text()).toContain('redis-auth')
})

it('creates a keypair credential with private key and passphrase', async () => {
  let postBody: Record<string, unknown> | null = null
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/api/v1/workspaces/test-space/credentials') {
        if (init?.method === 'POST') {
          postBody = JSON.parse(String(init.body))
          return json(
            {
              id: '01931234-5678-7000-8000-000000000004',
              name: 'staging-ssh',
              kind: 'keypair',
              description: 'Staging key',
              referenced_count: 0,
              created_by: 'user:admin',
              created_at: '2026-10-10T12:00:00Z',
              updated_at: '2026-10-10T12:00:00Z',
            },
            201,
          )
        }
        return json([])
      }
      return json([], 404)
    }),
  )

  const wrapper = mountCredentials('test-space')
  await flushPromises()

  await wrapper
    .findAll('button')
    .find((b) => b.text().includes('New credential'))!
    .trigger('click')
  await flushPromises()

  // Select keypair radio
  const keypairRadio = wrapper
    .findAll('input[type="radio"]')
    .find((r) => (r.element as HTMLInputElement).value === 'keypair')
  await keypairRadio!.setValue(true)
  await flushPromises()

  await wrapper.find('input[placeholder="For example, production login"]').setValue('staging-ssh')
  await wrapper
    .find('textarea')
    .setValue('-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----')
  await wrapper.find('input[placeholder="Key passphrase if encrypted"]').setValue('passphrase123')

  const form = wrapper.find('form')
  await form.trigger('submit.prevent')
  await flushPromises()

  expect(postBody).toEqual({
    name: 'staging-ssh',
    kind: 'keypair',
    description: undefined,
    data: {
      type: 'keypair',
      private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----',
      passphrase: 'passphrase123',
      public_key: undefined,
    },
  })
  expect(wrapper.text()).toContain('staging-ssh')
})

it('handles duplicate name conflict (409) with informative error message', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/api/v1/workspaces/test-space/credentials') {
        if (init?.method === 'POST') {
          return json(
            {
              error: {
                code: 'CONFLICT',
                message: 'credential name already exists',
              },
            },
            409,
          )
        }
        return json([])
      }
      return json([], 404)
    }),
  )

  const wrapper = mountCredentials('test-space')
  await flushPromises()

  const newBtn = wrapper.findAll('button').find((b) => b.text().includes('New credential'))
  await newBtn!.trigger('click')
  await flushPromises()

  await wrapper.find('input[placeholder="For example, production login"]').setValue('existing-name')
  await wrapper.find('input[type="password"]').setValue('pass')

  const form = wrapper.find('form')
  await form.trigger('submit.prevent')
  await flushPromises()

  expect(wrapper.text()).toContain('already exists in this workspace')
})

it('owner can disable a credential without deleting its bindings', async () => {
  const calls: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? 'GET'} ${path}`)
      if (path === '/api/v1/workspaces/test-space/credentials') {
        return json(sampleCredentials)
      }
      if (path.endsWith(`/credentials/${sampleCredentials[0].id}/disable`)) {
        return json({ ...sampleCredentials[0], enabled: false })
      }
      return json([], 404)
    }),
  )

  const wrapper = mountCredentials('test-space')
  await flushPromises()
  expect(wrapper.findAll('button').filter((b) => b.text() === 'Reveal')).toHaveLength(0)

  await wrapper
    .findAll('button')
    .filter((b) => b.text() === 'Disable')[0]
    .trigger('click')
  await flushPromises()
  expect(wrapper.text()).toContain('Disable credential: prod-ssh-key')
  expect(wrapper.text()).toContain('Existing bindings are kept')

  const confirm = wrapper
    .findAll('button')
    .filter((b) => b.text() === 'Disable')
    .at(-1)!
  await confirm.trigger('click')
  await flushPromises()

  expect(calls).toContain(
    `POST /api/v1/workspaces/test-space/credentials/${sampleCredentials[0].id}/disable`,
  )
  expect(wrapper.text()).toContain('Credential "prod-ssh-key" disabled')
  expect(wrapper.text()).toContain('Disabled')
  expect(wrapper.text()).toContain('2 references')
})

it('delete flow lists visible dependencies and explains a server refusal', async () => {
  const calls: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? 'GET'} ${path}`)
      if (path === '/api/v1/workspaces/test-space/credentials') {
        return json(sampleCredentials)
      }
      if (path.endsWith(`/credentials/${sampleCredentials[0].id}/usage`)) {
        return json({
          applications: [{ id: 'app-1', name: 'deploy-host', type_id: 'org.veilway.ssh/app' }],
          other_reference_count: 0,
          total_references: 2,
        })
      }
      if (path === `/api/v1/workspaces/test-space/credentials/${sampleCredentials[0].id}`) {
        if (init?.method === 'DELETE') {
          return json(
            {
              error: {
                code: 'CREDENTIAL_IN_USE',
                message: 'the credential is still referenced by 2 application or binding',
                details: {
                  applications: [
                    { id: 'app-1', name: 'deploy-host', type_id: 'org.veilway.ssh/app' },
                  ],
                  other_reference_count: 0,
                },
              },
            },
            409,
          )
        }
      }
      return json([], 404)
    }),
  )

  const wrapper = mountCredentials('test-space')
  await flushPromises()

  await wrapper
    .findAll('button')
    .filter((b) => b.text() === 'Delete')[0]
    .trigger('click')
  await flushPromises()
  expect(wrapper.text()).toContain('still referenced')
  expect(wrapper.text()).toContain('deploy-host')

  const confirmDelete = wrapper
    .findAll('button')
    .filter((b) => b.text() === 'Delete')
    .at(-1)!
  await confirmDelete.trigger('click')
  await flushPromises()

  expect(calls).toContain(
    `DELETE /api/v1/workspaces/test-space/credentials/${sampleCredentials[0].id}`,
  )
  expect(wrapper.text()).toContain('Rebind or remove every dependent application first.')
})

it('edits metadata and rotates a referenced password without revealing or changing its ID', async () => {
  const updates: Record<string, unknown>[] = []
  const fetcher = vi.fn(async (path: string, init?: RequestInit) => {
    if (init?.method === 'PUT') {
      updates.push(JSON.parse(String(init.body)))
      return json({ ...sampleCredentials[1], name: 'rotated-db', referenced_count: 2 })
    }
    if (path.endsWith('/reveal')) throw new Error('Editing must not reveal the old secret')
    return json(sampleCredentials)
  })
  vi.stubGlobal('fetch', fetcher)
  const wrapper = mountCredentials()
  await flushPromises()
  await wrapper
    .findAll('button')
    .filter((b) => b.text() === 'Edit / rotate')[1]
    .trigger('click')
  await wrapper.get('input[placeholder="For example, production login"]').setValue('rotated-db')
  expect(wrapper.find('input[type="password"]').exists()).toBe(false)
  await wrapper.get('form').trigger('submit.prevent')
  await flushPromises()
  expect(updates[0]).toEqual({ name: 'rotated-db', description: '' })
  await wrapper
    .findAll('button')
    .filter((b) => b.text() === 'Edit / rotate')[1]
    .trigger('click')
  await wrapper.get('input[type="checkbox"]').setValue(true)
  await wrapper.get('input[type="password"]').setValue('new-password-canary')
  await wrapper.get('form').trigger('submit.prevent')
  await flushPromises()
  expect(updates[1].data).toEqual({ type: 'password', password: 'new-password-canary' })
  expect(
    fetcher.mock.calls
      .filter(([, init]) => init?.method === 'PUT')
      .every(([path]) => path.endsWith(sampleCredentials[1].id)),
  ).toBe(true)
  expect(
    wrapper
      .findAll('input[type="password"]')
      .every((input) => !(input.element as HTMLInputElement).value),
  ).toBe(true)
})

it('discards a late status response after switching workspace', async () => {
  let finish!: (response: Response) => void
  let pending = false
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string) => {
      if (path.endsWith('/disable')) {
        if (!pending) return Promise.resolve(json({ ...sampleCredentials[0], enabled: false }))
        return new Promise<Response>((done) => {
          finish = done
        })
      }
      if (path.includes('second-space')) return Promise.resolve(json([]))
      return Promise.resolve(json(sampleCredentials))
    }),
  )
  const wrapper = mountCredentials()
  await flushPromises()
  pending = true
  await wrapper
    .findAll('button')
    .filter((b) => b.text() === 'Disable')[0]
    .trigger('click')
  await flushPromises()
  const confirm = wrapper
    .findAll('button')
    .filter((b) => b.text() === 'Disable')
    .at(-1)!
  await confirm.trigger('click')
  await wrapper.setProps({ slug: 'second-space' })
  await flushPromises()
  finish(json({ ...sampleCredentials[0], enabled: false }))
  await flushPromises()
  expect(wrapper.text()).not.toContain('Credential "prod-ssh-key" disabled')
  expect(wrapper.findAll('dialog[open]')).toHaveLength(0)
  wrapper.unmount()
})

it('clears an abandoned secret form and ignores a late create response after switching workspace', async () => {
  let finish!: (response: Response) => void
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string, init?: RequestInit) => {
      if (init?.method === 'POST')
        return new Promise<Response>((done) => {
          finish = done
        })
      return Promise.resolve(json(path.includes('second-space') ? [] : sampleCredentials))
    }),
  )
  const wrapper = mountCredentials()
  await flushPromises()
  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'New credential')!
    .trigger('click')
  await wrapper.get('input[placeholder="For example, production login"]').setValue('abandoned')
  await wrapper.get('input[type="password"]').setValue('abandoned-secret')
  await wrapper.get('form').trigger('submit.prevent')
  await wrapper.setProps({ slug: 'second-space' })
  finish(json({ ...sampleCredentials[1], name: 'abandoned' }, 201))
  await flushPromises()
  expect(wrapper.text()).not.toContain('abandoned')
  expect((wrapper.get('input[type="password"]').element as HTMLInputElement).value).toBe('')
  wrapper.unmount()
})

it('creates a Vault SSH CA credential using configured backend summaries', async () => {
  let postBody: Record<string, unknown> | null = null
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/api/v1/workspaces/test-space/credentials') {
        if (init?.method === 'POST') {
          postBody = JSON.parse(String(init.body))
          return json(
            {
              id: '01931234-5678-7000-8000-000000000099',
              name: 'vault-ssh-deploy',
              kind: 'ssh_ca',
              description: '5m Vault SSH CA',
              enabled: true,
              referenced_count: 0,
              created_by: 'user:admin',
              created_at: '2026-10-10T12:00:00Z',
              updated_at: '2026-10-10T12:00:00Z',
            },
            201,
          )
        }
        return json(sampleCredentials)
      }
      if (path === '/api/v1/secret-backends/summary') {
        return json([
          {
            id: '01931234-5678-7000-8000-000000000055',
            name: 'vault-prod',
            backend_type: 'vault',
          },
        ])
      }
      return json([], 404)
    }),
  )

  const wrapper = mountCredentials('test-space')
  await flushPromises()
  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'New credential')!
    .trigger('click')

  const sshCaRadio = wrapper
    .findAll('input[type="radio"]')
    .find((r) => (r.element as HTMLInputElement).value === 'ssh_ca')
  await sshCaRadio!.setValue(true)
  await flushPromises()

  await wrapper
    .get('input[placeholder="For example, production login"]')
    .setValue('vault-ssh-deploy')
  await wrapper.get('input[placeholder="deploy"]').setValue('ops-role')
  await wrapper
    .get('input[placeholder="SHA256:..."]')
    .setValue('SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU')
  await wrapper.get('form').trigger('submit.prevent')
  await flushPromises()

  expect(postBody).toEqual({
    name: 'vault-ssh-deploy',
    kind: 'ssh_ca',
    description: undefined,
    data: {
      type: 'ssh_ca',
      backend: 'vault-prod',
      mount: 'ssh',
      role: 'ops-role',
      ca_key_sha256: 'SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU',
    },
  })
  expect(wrapper.text()).toContain('vault-ssh-deploy')
  expect(wrapper.text()).toContain('SSH CA (Vault)')
})

it('omits inner card header in standalone mode, filters by kind/query, opens usage from reference pill, and renders zh-CN active status cleanly', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path === '/api/v1/workspaces/test-space/credentials') {
        return json(sampleCredentials)
      }
      if (path.endsWith(`/credentials/${sampleCredentials[0].id}/usage`)) {
        return json({
          applications: [{ id: 'app-1', name: 'tshell-host', type_id: 'ssh' }],
          other_reference_count: 0,
          total_references: 2,
        })
      }
      return json([], 404)
    }),
  )

  setLocale('zh-CN')
  const wrapper = mount(CredentialsCard, {
    props: { slug: 'test-space', heading: false },
    global: { stubs: { teleport: true } },
  })
  await flushPromises()

  expect(wrapper.find('.catalog-table > header').exists()).toBe(false)
  expect(wrapper.text()).toContain('已启用')
  expect(wrapper.text()).not.toContain('进行中')

  // Filter by kind
  const passwordTab = wrapper.findAll('.segmented-option').find((b) => b.text().includes('密码'))
  expect(passwordTab).toBeDefined()
  await passwordTab!.trigger('click')
  expect(wrapper.text()).toContain('db-password')
  expect(wrapper.text()).not.toContain('prod-ssh-key')

  // Reset to all and open usage modal via reference pill
  await wrapper.findAll('.segmented-option')[0].trigger('click')
  const refPill = wrapper.findAll('button').find((b) => b.text().includes('2 个引用'))
  expect(refPill).toBeDefined()
  await refPill!.trigger('click')
  await flushPromises()
  expect(wrapper.text()).toContain('tshell-host')
})

it('creates and rotates an access key through the credential library without preloading either secret field', async () => {
  const key = { ...sampleCredentials[0], kind: 'access_key', name: 'Bastion inventory' }
  const changes: unknown[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (init?.method === 'POST' || init?.method === 'PUT') {
        changes.push(JSON.parse(String(init?.body)).data)
        return json(key)
      }
      return json([])
    }),
  )
  const wrapper = mountCredentials()
  const click = (name: string) =>
    wrapper
      .findAll('button')
      .find((b) => b.text() === name)!
      .trigger('click')
  const id = () => wrapper.get('input[placeholder^="xxxxxxxx-"]')
  const secret = () => wrapper.get('input[type=password]')
  const submit = async () => {
    await wrapper.get('form').trigger('submit.prevent')
    await flushPromises()
  }
  await flushPromises()
  await click('New credential')
  await wrapper.get('input[value=access_key]').setValue(true)
  await wrapper.get('input[placeholder="For example, production login"]').setValue(key.name)
  await id().setValue('00000000-0000-0000-0000-000000000000')
  await secret().setValue('fixture-A')
  await submit()
  expect(changes).toHaveLength(0)
  await id().setValue(sampleCredentials[0].id)
  await submit()
  expect(wrapper.text()).toContain('Bastion inventory')
  expect(wrapper.text()).not.toContain('fixture-A')
  await click('Edit / rotate')
  await wrapper.get('form input[type=checkbox]').setValue(true)
  expect((id().element as HTMLInputElement).value).toBe('')
  expect((secret().element as HTMLInputElement).value).toBe('')
  await id().setValue(sampleCredentials[1].id)
  await secret().setValue('fixture-B')
  await submit()
  expect(changes).toEqual([
    { type: 'access_key', id: sampleCredentials[0].id, secret: 'fixture-A' },
    { type: 'access_key', id: sampleCredentials[1].id, secret: 'fixture-B' },
  ])
})
