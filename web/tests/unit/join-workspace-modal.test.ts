import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function showModal(this: HTMLDialogElement) {
    this.open = true
  }
  HTMLDialogElement.prototype.close = function close(this: HTMLDialogElement) {
    this.open = false
  }
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.resetModules()
  sessionStorage.clear()
})

const signedIn = {
  mode: 'local',
  authenticated: true,
  user: {
    issuer: 'veilway:local',
    subject: 'u-1',
    id: 'u-1',
    display_name: 'Reader',
    username: 'reader',
    role: 'user',
  },
  csrf_token: 'csrf',
  expires_at: '2099-01-01T00:00:00Z',
}

const preview = {
  workspace_slug: 'alpha',
  display_name: 'Alpha',
  member_count: 1,
  member_limit: 200,
  require_approval: false,
  role: 'member',
  expires_at: 4070908800,
}

const text = () => document.body.textContent ?? ''
const button = (label: string) =>
  [...document.querySelectorAll('button')].find(
    (candidate) => candidate.textContent?.trim() === label,
  )

it('reviews an invite code before joining and loads discovery only on demand', async () => {
  const session = await import('../../src/lib/auth-session')
  const { default: Modal } = await import('../../src/features/workspaces/JoinWorkspaceModal.vue')
  const calls: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? 'GET'} ${url}`)
      if (url.endsWith('/config'))
        return json({ mode: 'local', login_url: null, needs_setup: false })
      if (url.endsWith('/session')) return json(signedIn)
      if (url.endsWith('/auth/join-preview')) return json(preview)
      if (url.endsWith('/workspaces/alpha/join'))
        return json({ status: 'member', workspace_slug: 'alpha', role: 'member' })
      if (url.endsWith('/workspaces')) return json([])
      throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${url}`)
    }),
  )
  await session.discoverAuthentication()

  const wrapper = mount(Modal, { props: { modelValue: false } })
  await wrapper.setProps({ modelValue: true })
  await flushPromises()

  expect(text()).toContain('Enter invite code')
  expect(text()).toContain('Search workspaces')
  // Opening the dialog must not touch the gateway: the old build had no
  // discovery route and surfaced a raw 404 banner here.
  expect(calls.some((call) => call.includes('workspace-discovery'))).toBe(false)

  const input = document.querySelector<HTMLInputElement>('input[aria-label="Invite code"]')
  expect(input).not.toBeNull()
  input!.value = '8f58984c7340512e'
  input!.dispatchEvent(new Event('input'))
  await flushPromises()

  const view = button('View')
  expect(view).toBeDefined()
  view!.click()
  await flushPromises()
  expect(calls).toContain('POST /api/v1/auth/join-preview')
  expect(text()).toContain('Alpha')
  expect(text()).toContain('You join as Member')

  const join = button('Join workspace')
  expect(join).toBeDefined()
  join!.click()
  await flushPromises()
  expect(calls).toContain('POST /api/v1/workspaces/alpha/join')
  expect(calls).toContain('GET /api/v1/workspaces')
  expect(wrapper.emitted('update:modelValue')?.at(-1)).toEqual([false])

  wrapper.unmount()
})

it('explains a gateway that predates the join routes instead of showing a raw status', async () => {
  const session = await import('../../src/lib/auth-session')
  const { default: Modal } = await import('../../src/features/workspaces/JoinWorkspaceModal.vue')
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/config'))
        return json({ mode: 'local', login_url: null, needs_setup: false })
      if (url.endsWith('/session')) return json(signedIn)
      if (url.endsWith('/auth/join-preview')) return new Response('not found', { status: 404 })
      throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${url}`)
    }),
  )
  await session.discoverAuthentication()

  const wrapper = mount(Modal, { props: { modelValue: false } })
  await wrapper.setProps({ modelValue: true })
  await flushPromises()
  const input = document.querySelector<HTMLInputElement>('input[aria-label="Invite code"]')
  input!.value = '8f58984c7340512e'
  input!.dispatchEvent(new Event('input'))
  await flushPromises()
  button('View')!.click()
  await flushPromises()

  expect(text()).toContain('This console is newer than the running gateway')
  expect(text()).not.toContain('request failed with status 404')
  wrapper.unmount()
})

it('searches discoverable workspaces by keyword and joins from the list', async () => {
  const session = await import('../../src/lib/auth-session')
  const { default: Modal } = await import('../../src/features/workspaces/JoinWorkspaceModal.vue')
  const calls: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? 'GET'} ${url}`)
      if (url.endsWith('/config'))
        return json({ mode: 'local', login_url: null, needs_setup: false })
      if (url.endsWith('/session')) return json(signedIn)
      if (url.includes('/workspace-discovery')) {
        return json([
          {
            id: '019b2f4a-8c31-7e20-9a1b-4d5e6f708192',
            slug: 'shared-alpha',
            display_name: 'Shared Alpha',
            member_count: 3,
            member_limit: 0,
            require_approval: false,
            requested: false,
            joined: false,
          },
        ])
      }
      if (url.endsWith('/workspaces/shared-alpha/join'))
        return json({ status: 'member', workspace_slug: 'shared-alpha', role: 'member' })
      if (url.endsWith('/workspaces')) return json([])
      throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${url}`)
    }),
  )
  await session.discoverAuthentication()

  const wrapper = mount(Modal, { props: { modelValue: false } })
  await wrapper.setProps({ modelValue: true })
  await flushPromises()

  const searchTab = button('Search workspaces')
  expect(searchTab).toBeDefined()
  searchTab!.click()
  await flushPromises()
  expect(calls.some((call) => call.includes('/workspace-discovery'))).toBe(true)
  expect(text()).toContain('Shared Alpha')
  expect(text()).toContain('019b2f4a…8192')
  expect(text()).not.toContain('shared-alpha')

  const search = document.querySelector<HTMLInputElement>(
    'input[aria-label="Search shared workspaces"]',
  )
  expect(search).not.toBeNull()
  expect(search!.placeholder).toBe('Search by shared space name or ID')
  search!.value = 'shared'
  search!.dispatchEvent(new Event('input'))
  await new Promise((resolve) => setTimeout(resolve, 300))
  await flushPromises()
  expect(calls.some((call) => call.includes('/workspace-discovery?q=shared'))).toBe(true)

  const join = button('Join')
  expect(join).toBeDefined()
  join!.click()
  await flushPromises()
  expect(calls).toContain('POST /api/v1/workspaces/shared-alpha/join')
  expect(wrapper.emitted('update:modelValue')?.at(-1)).toEqual([false])

  wrapper.unmount()
})

it('shows the empty state when no workspace allows discovery', async () => {
  const session = await import('../../src/lib/auth-session')
  const { default: Modal } = await import('../../src/features/workspaces/JoinWorkspaceModal.vue')
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/config'))
        return json({ mode: 'local', login_url: null, needs_setup: false })
      if (url.endsWith('/session')) return json(signedIn)
      if (url.includes('/workspace-discovery')) return json([])
      throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${url}`)
    }),
  )
  await session.discoverAuthentication()

  const wrapper = mount(Modal, { props: { modelValue: false } })
  await wrapper.setProps({ modelValue: true })
  await flushPromises()
  button('Search workspaces')!.click()
  await flushPromises()

  expect(text()).toContain('No shared workspaces found')
  wrapper.unmount()
})
