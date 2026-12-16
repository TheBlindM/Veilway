import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })

beforeEach(() => {
  // jsdom does not implement the dialog top layer; the component only needs the
  // open flag to render its content in tests.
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

const spaceId = '019b2f4a-8c31-7e20-9a1b-4d5e6f708192'

const profile = {
  id: spaceId,
  slug: 'alpha',
  display_name: 'Alpha',
  description: 'Finance shared space',
  member_count: 1,
}

const settings = {
  workspace_id: spaceId,
  invite_code: '8f58984c7340512e',
  invite_created_at: 1000,
  invite_expires_at: 4070908800,
  invite_role: 'member',
  link_ttl_seconds: 604800,
  require_approval: false,
  discoverable: false,
  member_limit: 0,
  member_count: 1,
  version: 3,
}

const owner = {
  workspace_id: 'ws-1',
  user: {
    id: 'u-1',
    username: 'owner',
    display_name: 'Owner',
    active: true,
    platform_admin: true,
    created_at: 1000,
  },
  role: 'owner',
  active: true,
  version: 1,
  created_at: 1700000000,
}

const text = () => document.body.textContent ?? ''
const button = (label: string) =>
  [...document.querySelectorAll('button')].find(
    (candidate) => candidate.textContent?.trim() === label,
  )
const navButton = (label: string) =>
  [...document.querySelectorAll('button')].find((candidate) =>
    candidate.textContent?.trim().startsWith(label),
  )

it('organises workspace settings into sections and saves name, description and joining policy', async () => {
  const session = await import('../../src/lib/auth-session')
  const { default: Modal } =
    await import('../../src/features/workspaces/WorkspaceSettingsModal.vue')
  const bodies: Record<string, unknown> = {}
  let code = settings.invite_code

  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/config'))
        return json({ mode: 'local', login_url: null, needs_setup: false })
      if (url.endsWith('/session'))
        return json({
          mode: 'local',
          authenticated: true,
          user: {
            issuer: 'veilway:local',
            subject: 'u-1',
            id: 'u-1',
            display_name: 'Owner',
            username: 'owner',
            role: 'platform_admin',
          },
          csrf_token: 'csrf',
          expires_at: '2099-01-01T00:00:00Z',
        })
      if (url.endsWith('/members')) return json([owner])
      if (url.endsWith('/profile') && init?.method === 'PUT') {
        bodies.profile = JSON.parse(String(init.body))
        return json({ ...profile, ...(bodies.profile as object) })
      }
      if (url.endsWith('/profile')) return json(profile)
      if (url.endsWith('/join-settings') && init?.method === 'PUT') {
        bodies.settings = JSON.parse(String(init.body))
        return json({ ...settings, ...(bodies.settings as object), version: 4 })
      }
      if (url.endsWith('/join-settings')) return json({ ...settings, invite_code: code })
      if (url.endsWith('/invite-code') && init?.method === 'POST') {
        code = '0123456789abcdef'
        return json({ ...settings, invite_code: code, version: 5 })
      }
      if (url.endsWith('/join-requests')) {
        return json([
          {
            id: 'req-1',
            workspace_id: 'ws-1',
            workspace_slug: 'alpha',
            user: {
              id: 'u-2',
              username: 'newcomer',
              display_name: 'Newcomer',
              active: true,
              platform_admin: false,
              created_at: 1100,
            },
            role: 'member',
            source: 'search',
            status: 'pending',
            created_at: 1200,
          },
        ])
      }
      if (url.endsWith('/join-requests/req-1/approve') && init?.method === 'POST') {
        bodies.approved = true
        return new Response(null, { status: 204 })
      }
      if (url.endsWith('/workspaces')) return json([])
      throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${url}`)
    }),
  )
  await session.discoverAuthentication()
  vi.stubGlobal(
    'confirm',
    vi.fn(() => true),
  )

  const wrapper = mount(Modal, { props: { slug: 'alpha', modelValue: false } })
  await wrapper.setProps({ modelValue: true })
  await flushPromises()

  // Left navigation mirrors the reference settings dialog.
  expect(text()).toContain('Basic information')
  expect(text()).toContain('Advanced invitation settings')
  expect(navButton('Joining')).toBeUndefined()
  expect(text()).toContain('Members')
  expect(text()).toContain('Join requests')
  // Basic information is pre-filled and the invite code stays copyable.
  expect(
    document.querySelector<HTMLInputElement>('input[aria-label="Workspace name"]')?.value,
  ).toBe('Alpha')
  expect(
    document.querySelector<HTMLTextAreaElement>('textarea[aria-label="Workspace description"]')
      ?.value,
  ).toBe('Finance shared space')
  expect(document.querySelector<HTMLInputElement>('input[aria-label="Space ID"]')?.value).toBe(
    spaceId,
  )
  expect(document.querySelector('button[aria-label="Copy space ID"]')).not.toBeNull()
  expect(text()).toContain('8f58984c7340512e')

  // Editing the profile saves name and description together.
  const name = document.querySelector<HTMLInputElement>('input[aria-label="Workspace name"]')
  name!.value = 'Alpha Finance'
  name!.dispatchEvent(new Event('input'))
  const description = document.querySelector<HTMLTextAreaElement>(
    'textarea[aria-label="Workspace description"]',
  )
  description!.value = 'Shared finance workspace'
  description!.dispatchEvent(new Event('input'))
  await flushPromises()
  button('Save')!.click()
  await flushPromises()
  expect(bodies.profile).toEqual({
    display_name: 'Alpha Finance',
    description: 'Shared finance workspace',
  })
  expect(bodies.settings).toMatchObject({ require_approval: false, version: 3 })

  // The joining section owns approval, discovery, limits and the default role.
  document.querySelector<HTMLDetailsElement>('details')!.open = true
  await flushPromises()
  const switches = [...document.querySelectorAll<HTMLButtonElement>('[role="switch"]')]
  switches[1].click()
  await flushPromises()

  button('Save')!.click()
  await flushPromises()
  expect(bodies.settings).toMatchObject({ discoverable: true })

  // Members are listed with their join date.
  navButton('Members')!.click()
  await flushPromises()
  expect(text()).toContain('Owner')
  expect(text()).toContain('@owner')
  expect(text()).toContain('Joined at')

  // Approving a request lives on its own page.
  navButton('Join requests')!.click()
  await flushPromises()
  expect(text()).toContain('Newcomer')
  button('Approve')!.click()
  await flushPromises()
  expect(bodies.approved).toBe(true)

  // Rotating the code stays on the basic page.
  navButton('Basic information')!.click()
  await flushPromises()
  document
    .querySelector<HTMLButtonElement>('button[aria-label="Generate a new invite code"]')!
    .click()
  await flushPromises()
  expect(text()).toContain('0123456789abcdef')

  wrapper.unmount()
})
