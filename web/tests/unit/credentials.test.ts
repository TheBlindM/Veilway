import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import CredentialsCard from '../../src/features/workspaces/CredentialsCard.vue'
import DeployTargetsCard from '../../src/features/workspaces/DeployTargetsCard.vue'
import { setToken, clearToken } from '../../src/lib/api'

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })

const sampleCredentials = [
  {
    id: '01931234-5678-7000-8000-000000000001',
    name: 'prod-ssh-key',
    kind: 'keypair',
    description: 'Production deploy key',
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
    referenced_count: 0,
    created_by: 'agent:setup-bot',
    created_at: '2026-10-10T11:00:00Z',
    updated_at: '2026-10-10T11:00:00Z',
  },
]

beforeEach(() => {
  setToken('test-admin-token')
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
  clearToken()
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

function mountCredentials(slug = 'test-space') {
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

  await wrapper.find('input[placeholder="deploy-key"]').setValue('redis-auth')
  await wrapper.find('input[placeholder="Production deploy key"]').setValue('Redis password')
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

  await wrapper.find('input[placeholder="deploy-key"]').setValue('staging-ssh')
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

  await wrapper.find('input[placeholder="deploy-key"]').setValue('existing-name')
  await wrapper.find('input[type="password"]').setValue('pass')

  const form = wrapper.find('form')
  await form.trigger('submit.prevent')
  await flushPromises()

  expect(wrapper.text()).toContain('already exists in this workspace')
})

it('reveal flow displays security audit notice before decryption, and reveals plaintext on confirmation', async () => {
  let revealed = false
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/api/v1/workspaces/test-space/credentials') {
        return json(sampleCredentials)
      }
      if (path === `/api/v1/workspaces/test-space/credentials/${sampleCredentials[1].id}/reveal`) {
        if (init?.method === 'POST') {
          revealed = true
          return json({
            type: 'password',
            username: 'db_admin',
            password: 'cleartext-password-123',
          })
        }
      }
      return json([], 404)
    }),
  )

  const wrapper = mountCredentials('test-space')
  await flushPromises()

  // Find Reveal button for the second credential (db-password)
  const revealButtons = wrapper.findAll('button').filter((b) => b.text() === 'Reveal')
  expect(revealButtons.length).toBe(2)
  await revealButtons[1].trigger('click')
  await flushPromises()

  // Check that security audit notice is displayed
  expect(wrapper.text()).toContain('Security Audit Notice')
  expect(wrapper.text()).toContain('credential.reveal')

  // Confirm reveal
  const confirmBtn = wrapper.findAll('button').find((b) => b.text().includes('Confirm and reveal'))
  expect(confirmBtn).toBeDefined()
  await confirmBtn!.trigger('click')
  await flushPromises()

  expect(revealed).toBe(true)
  const readonlyInputs = wrapper.findAll('input[readonly]')
  const values = readonlyInputs.map((i) => (i.element as HTMLInputElement).value)
  expect(values).toContain('cleartext-password-123')
  expect(values).toContain('db_admin')

  // Test copy button
  const copyBtn = wrapper.findAll('button').find((b) => b.text() === 'Copy')
  expect(copyBtn).toBeDefined()
  await copyBtn!.trigger('click')
  expect(navigator.clipboard.writeText).toHaveBeenCalledWith('db_admin')
})

it('delete credential warns on referenced credentials and handles 409 conflict gracefully', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/api/v1/workspaces/test-space/credentials') {
        return json(sampleCredentials)
      }
      if (path === `/api/v1/workspaces/test-space/credentials/${sampleCredentials[0].id}`) {
        if (init?.method === 'DELETE') {
          return json(
            {
              error: {
                code: 'CONFLICT',
                message: 'cannot delete credential: actively referenced by targets',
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

  // Delete the first credential which has referenced_count: 2
  const deleteButtons = wrapper.findAll('button').filter((b) => b.text() === 'Delete')
  await deleteButtons[0].trigger('click')
  await flushPromises()

  expect(wrapper.text()).toContain('actively referenced by 2 target(s)')

  // Click Delete confirmation inside modal
  const confirmDeleteBtn = wrapper
    .findAll('button')
    .filter((b) => b.text() === 'Delete' && b.classes().includes('bg-danger/10'))
    .at(-1)

  expect(confirmDeleteBtn).toBeDefined()
  await confirmDeleteBtn!.trigger('click')
  await flushPromises()

  expect(wrapper.text()).toContain('actively referenced by one or more targets')
})

it('DeployTargetsCard loads workspace credentials and updates credential_ref when selected', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path === '/api/v1/workspaces/test-space/ssh-targets') return json([])
      if (path === '/api/v1/workspaces/test-space/acr-credentials') return json([])
      if (path === '/api/v1/workspaces/test-space/credentials') return json(sampleCredentials)
      return json([], 404)
    }),
  )

  const wrapper = mount(DeployTargetsCard, { props: { slug: 'test-space' } })
  await flushPromises()

  // Open New target form
  const newTargetBtn = wrapper.findAll('button').find((b) => b.text().includes('New target'))
  expect(newTargetBtn).toBeDefined()
  await newTargetBtn!.trigger('click')

  // Find the credentials select
  const selects = wrapper.findAll('select')
  const credSelect = selects.find((s) => s.text().includes('prod-ssh-key'))
  expect(credSelect).toBeDefined()

  // Select prod-ssh-key
  await credSelect!.setValue(sampleCredentials[0].id)
  await flushPromises()

  // Verify the SSH credential ref input now contains the cred_ reference
  const credRefInput = wrapper
    .findAll('input')
    .find((i) => i.attributes('placeholder') === 'ssh-prod-gpu-1')
  expect(credRefInput).toBeDefined()
  expect((credRefInput!.element as HTMLInputElement).value).toBe(`cred_${sampleCredentials[0].id}`)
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
  await wrapper.get('input[placeholder="deploy-key"]').setValue('rotated-db')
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
  expect(wrapper.find('input[type="password"]').element?.getAttribute('value')).toBeFalsy()
})

it('clears revealed material when closing and discards late responses after workspace changes', async () => {
  let finish!: (response: Response) => void
  let pending = false
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string) => {
      if (path.endsWith('/reveal')) {
        if (!pending)
          return Promise.resolve(json({ type: 'password', password: 'cleartext-canary' }))
        return new Promise<Response>((done) => {
          finish = done
        })
      }
      return Promise.resolve(json(path.includes('second-space') ? [] : sampleCredentials))
    }),
  )
  const wrapper = mountCredentials()
  await flushPromises()
  const open = async () => {
    await wrapper
      .findAll('button')
      .filter((b) => b.text() === 'Reveal')[1]
      .trigger('click')
    await wrapper
      .findAll('button')
      .find((b) => b.text() === 'Confirm and reveal')!
      .trigger('click')
    await flushPromises()
  }
  await open()
  expect(
    wrapper
      .findAll('input[readonly]')
      .some((i) => (i.element as HTMLInputElement).value === 'cleartext-canary'),
  ).toBe(true)
  await wrapper.get('button[aria-label="Close Reveal credential: db-password"]').trigger('click')
  await flushPromises()
  expect(wrapper.find('input[readonly]').exists()).toBe(false)
  pending = true
  await open()
  await wrapper.setProps({ slug: 'second-space' })
  await flushPromises()
  finish(json({ type: 'password', password: 'late-secret-canary' }))
  await flushPromises()
  expect(wrapper.find('input[readonly]').exists()).toBe(false)
  expect(wrapper.text()).not.toContain('db-password')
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
  await wrapper.get('input[placeholder="deploy-key"]').setValue('abandoned')
  await wrapper.get('input[type="password"]').setValue('abandoned-secret')
  await wrapper.get('form').trigger('submit.prevent')
  await wrapper.setProps({ slug: 'second-space' })
  finish(json({ ...sampleCredentials[1], name: 'abandoned' }, 201))
  await flushPromises()
  expect(wrapper.text()).not.toContain('abandoned')
  expect((wrapper.get('input[type="password"]').element as HTMLInputElement).value).toBe('')
  wrapper.unmount()
})
