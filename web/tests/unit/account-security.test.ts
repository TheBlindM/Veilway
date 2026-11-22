import { afterEach, beforeAll, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })

beforeAll(() => {
  // jsdom does not implement the modal dialog methods used by BaseModal.
  HTMLDialogElement.prototype.showModal = function (this: HTMLDialogElement) {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function (this: HTMLDialogElement) {
    this.removeAttribute('open')
    this.dispatchEvent(new Event('close'))
  }
  Object.defineProperty(HTMLDialogElement.prototype, 'open', {
    configurable: true,
    get(this: HTMLDialogElement) {
      return this.hasAttribute('open')
    },
    set(this: HTMLDialogElement, value: boolean) {
      if (value) this.setAttribute('open', '')
      else this.removeAttribute('open')
    },
  })
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.resetModules()
  document.body.innerHTML = ''
})

const security = {
  username: 'admin',
  display_name: 'Administrator',
  totp: { enabled: false, confirmed_at: null, recovery_codes_remaining: 0 },
  passkeys: [],
  passkey_available: false,
  passkey_unavailable_reason: 'Passkeys require a domain name',
  can_delete: false,
  delete_blocked_reason: 'You own 1 workspace: Team (team). Transfer ownership first.',
  delete_blockers: [{ code: 'workspace_owner', count: 1, workspaces: ['Team (team)'] }],
}

const session = {
  mode: 'local',
  authenticated: true,
  user: {
    issuer: 'veilway:local',
    subject: 'user-1',
    id: 'user-1',
    display_name: 'Administrator',
    username: 'admin',
    role: 'platform_admin',
  },
  csrf_token: 'security-csrf',
  expires_at: '2099-01-01T00:00:00Z',
}

async function prepare(fetchMock: ReturnType<typeof vi.fn>) {
  vi.stubGlobal('fetch', fetchMock)
  const auth = await import('../../src/lib/auth-session')
  await auth.discoverAuthentication()
  const Page = (await import('../../src/features/settings/SecurityPage.vue')).default
  const wrapper = mount(Page, { attachTo: document.body })
  await flushPromises()
  return wrapper
}

function clickButton(root: ParentNode, text: string) {
  const button = [...root.querySelectorAll('button')].find((candidate) =>
    candidate.textContent?.includes(text),
  )
  expect(button, `button ${text}`).toBeTruthy()
  button!.click()
}

function fill(input: HTMLInputElement, value: string) {
  input.value = value
  input.dispatchEvent(new Event('input', { bubbles: true }))
}

it('renders the account security cards, disabled passkey hint and deletion blocker', async () => {
  const fetchMock = vi.fn(async (path: string) => {
    if (path.endsWith('/auth/config'))
      return json({ mode: 'local', login_url: null, needs_setup: false, allow_registration: false })
    if (path.endsWith('/auth/session')) return json(session)
    if (path.endsWith('/account/security')) return json(security)
    throw new Error(`Unexpected request ${path}`)
  })
  const wrapper = await prepare(fetchMock)

  expect(wrapper.text()).toContain('Account security')
  expect(wrapper.text()).toContain('Password')
  expect(wrapper.text()).toContain('Passkey sign-in')
  expect(wrapper.text()).toContain('Two-step verification')
  expect(wrapper.text()).toContain('Delete account')
  expect(wrapper.text()).toContain('This browser or device does not support passkeys.')
  expect(wrapper.text()).toContain('You own 1 workspace')
  const register = wrapper
    .findAll('button')
    .find((button) => button.text().includes('Register passkey'))
  expect(register?.attributes('disabled')).toBeDefined()
  const remove = wrapper
    .findAll('button')
    .find((button) => button.text().includes('Delete account'))
  expect(remove?.attributes('disabled')).toBeDefined()
})

it('submits a password change with the session CSRF token', async () => {
  let passwordBody: unknown
  const fetchMock = vi.fn(async (path: string, init?: RequestInit) => {
    if (path.endsWith('/auth/config'))
      return json({ mode: 'local', login_url: null, needs_setup: false, allow_registration: false })
    if (path.endsWith('/auth/session')) return json(session)
    if (path.endsWith('/account/security')) return json(security)
    if (path.endsWith('/account/password') && init?.method === 'POST') {
      passwordBody = JSON.parse(String(init.body))
      return new Response(null, { status: 204 })
    }
    throw new Error(`Unexpected request ${path}`)
  })
  const wrapper = await prepare(fetchMock)
  clickButton(wrapper.element, 'Change password')
  await flushPromises()

  const dialog = document.querySelector('dialog[open]')!
  expect(dialog).toBeTruthy()
  const inputs = [...dialog.querySelectorAll('input')]
  expect(inputs).toHaveLength(3)
  fill(inputs[0]!, 'old-password')
  fill(inputs[1]!, 'a-new-password')
  fill(inputs[2]!, 'a-mismatch')
  clickButton(dialog, 'Save new password')
  await flushPromises()
  expect(passwordBody).toBeUndefined()
  expect(dialog.textContent).toContain('The new passwords do not match.')

  fill(inputs[2]!, 'a-new-password')
  clickButton(dialog, 'Save new password')
  await flushPromises()
  expect(passwordBody).toEqual({
    current_password: 'old-password',
    new_password: 'a-new-password',
  })
  const call = fetchMock.mock.calls.find(([path]) => String(path).endsWith('/account/password'))
  expect(new Headers(call?.[1]?.headers).get('X-CSRF-Token')).toBe('security-csrf')
})

it('walks through two-step setup, renders the QR code and shows recovery codes once', async () => {
  let enabledCode: string | undefined
  const fetchMock = vi.fn(async (path: string, init?: RequestInit) => {
    if (path.endsWith('/auth/config'))
      return json({ mode: 'local', login_url: null, needs_setup: false, allow_registration: false })
    if (path.endsWith('/auth/session')) return json(session)
    if (path.endsWith('/account/security')) return json(security)
    if (path.endsWith('/account/totp/setup') && init?.method === 'POST')
      return json({
        secret: 'JBSWY3DPEHPK3PXP',
        otpauth_uri: 'otpauth://totp/Veilway:admin?secret=JBSWY3DPEHPK3PXP&issuer=Veilway',
      })
    if (path.endsWith('/account/totp/enable') && init?.method === 'POST') {
      enabledCode = JSON.parse(String(init.body)).code
      return json({ recovery_codes: ['AAAA-BBBB-CCCC-DDDD'] })
    }
    throw new Error(`Unexpected request ${path}`)
  })
  const wrapper = await prepare(fetchMock)
  clickButton(wrapper.element, 'Enable two-step verification')
  await flushPromises()
  const setupDialog = document.querySelector('dialog[open]')!
  const password = setupDialog.querySelector('input')!
  fill(password, 'old-password')
  clickButton(setupDialog, 'Continue')
  await flushPromises()

  expect(setupDialog.querySelector('[role="img"] svg')).toBeTruthy()
  expect(setupDialog.textContent).toContain('JBSW Y3DP EHPK 3PXP')
  const code = setupDialog.querySelector('input')!
  fill(code, '123456')
  clickButton(setupDialog, 'Enable two-step verification')
  await flushPromises()

  expect(enabledCode).toBe('123456')
  expect(document.body.textContent).toContain('AAAA-BBBB-CCCC-DDDD')
  expect(document.body.textContent).toContain('They will not be shown again.')
})

it('reports two-factor-required and retries with the code during password sign-in', async () => {
  let signInCount = 0
  const bodies: unknown[] = []
  const authenticated = {
    ...session,
    authenticated: true,
  }
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path.endsWith('/auth/config'))
        return json({
          mode: 'local',
          login_url: null,
          needs_setup: false,
          allow_registration: false,
        })
      if (path.endsWith('/auth/session'))
        return json(signInCount === 0 ? { mode: 'local', authenticated: false } : authenticated)
      if (path.endsWith('/auth/sign-in')) {
        bodies.push(JSON.parse(String(init?.body)))
        signInCount += 1
        if (signInCount === 1)
          return json(
            { error: { code: 'TWO_FACTOR_REQUIRED', message: 'Two-factor code required' } },
            401,
          )
        return json({ user: { id: 'user-1' } })
      }
      throw new Error(`Unexpected request ${path}`)
    }),
  )
  const auth = await import('../../src/lib/auth-session')
  await auth.discoverAuthentication()
  expect(await auth.signInWithPassword('admin', 'password-1')).toBe('two_factor_required')
  expect(await auth.signInWithPassword('admin', 'password-1', '123456')).toBe('ok')
  expect(bodies).toEqual([
    { username: 'admin', password: 'password-1' },
    { username: 'admin', password: 'password-1', totp_code: '123456' },
  ])
  expect(auth.authState.authenticated).toBe(true)
})
