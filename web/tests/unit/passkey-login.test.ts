import { afterEach, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  vi.resetModules()
  Reflect.deleteProperty(window, 'isSecureContext')
  Reflect.deleteProperty(window, 'PublicKeyCredential')
  Reflect.deleteProperty(navigator, 'credentials')
})

it('records passkeyAvailable from auth config and defaults to false when unavailable or omitted', async () => {
  const session = await import('../../src/lib/auth-session')

  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/config'))
        return json({
          mode: 'local',
          login_url: null,
          needs_setup: false,
          allow_registration: false,
          passkey_available: true,
        })
      return json({ mode: 'local', authenticated: false })
    }),
  )
  await session.discoverAuthentication(true)
  expect(session.authState.passkeyAvailable).toBe(true)

  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/config'))
        return json({
          mode: 'local',
          login_url: null,
          needs_setup: false,
          allow_registration: false,
          passkey_available: false,
        })
      return json({ mode: 'local', authenticated: false })
    }),
  )
  await session.discoverAuthentication(true)
  expect(session.authState.passkeyAvailable).toBe(false)

  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/config'))
        return json({
          mode: 'local',
          login_url: null,
          needs_setup: false,
          allow_registration: false,
        })
      return json({ mode: 'local', authenticated: false })
    }),
  )
  await session.discoverAuthentication(true)
  expect(session.authState.passkeyAvailable).toBe(false)
})

it('surfaces backend error messages when passkey options or verification fail', async () => {
  const session = await import('../../src/lib/auth-session')

  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/config'))
        return json({
          mode: 'local',
          login_url: null,
          needs_setup: false,
          allow_registration: false,
          passkey_available: true,
        })
      if (path.endsWith('/session')) return json({ mode: 'local', authenticated: false })
      if (path.endsWith('/passkey/options'))
        return json(
          {
            error: {
              code: 'VALIDATION',
              message: 'Passkeys require a domain name; IP-address origins are not supported',
            },
          },
          400,
        )
      return new Response(null, { status: 404 })
    }),
  )
  await session.discoverAuthentication(true)
  await expect(session.signInWithPasskey()).rejects.toThrow(
    'Passkeys require a domain name; IP-address origins are not supported',
  )

  const buffer = (values: number[]) => new Uint8Array(values).buffer
  Object.defineProperty(window, 'isSecureContext', { configurable: true, value: true })
  Object.defineProperty(window, 'PublicKeyCredential', {
    configurable: true,
    value: class PublicKeyCredential {},
  })
  Object.defineProperty(navigator, 'credentials', {
    configurable: true,
    value: {
      create: vi.fn(),
      get: vi.fn(async () => ({
        id: 'credential-1',
        rawId: buffer([1, 2, 3]),
        type: 'public-key',
        response: {
          clientDataJSON: buffer([4, 5]),
          authenticatorData: buffer([6, 7]),
          signature: buffer([8, 9]),
          userHandle: null,
        },
        getClientExtensionResults: () => ({}),
        authenticatorAttachment: 'platform',
      })),
    },
  })

  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/passkey/options'))
        return json({
          ceremony_id: 'ceremony-1',
          publicKey: {
            challenge: 'AQID',
            rpId: 'gateway.test',
            allowCredentials: [],
            userVerification: 'required',
          },
        })
      if (path.endsWith('/passkey/verify'))
        return json(
          { error: { code: 'AUTH_REQUIRED', message: 'Passkey verification failed' } },
          401,
        )
      return new Response(null, { status: 404 })
    }),
  )
  await expect(session.signInWithPasskey()).rejects.toThrow('Passkey verification failed')

  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/passkey/options')) return new Response('bad gateway', { status: 502 })
      return new Response(null, { status: 404 })
    }),
  )
  await expect(session.signInWithPasskey()).rejects.toThrow('Passkey sign-in is unavailable')
})

function installBrowserPasskeys() {
  Object.defineProperty(window, 'isSecureContext', { configurable: true, value: true })
  Object.defineProperty(window, 'PublicKeyCredential', {
    configurable: true,
    value: class PublicKeyCredential {},
  })
  Object.defineProperty(navigator, 'credentials', {
    configurable: true,
    value: {
      create: vi.fn(),
      get: vi.fn(),
    },
  })
}

async function mountLoginPage(passkeyAvailable: boolean) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/config'))
        return json({
          mode: 'local',
          login_url: null,
          needs_setup: false,
          allow_registration: false,
          passkey_available: passkeyAvailable,
        })
      if (path.endsWith('/session')) return json({ mode: 'local', authenticated: false })
      return new Response(null, { status: 404 })
    }),
  )
  const session = await import('../../src/lib/auth-session')
  await session.discoverAuthentication(true)
  const LoginPage = (await import('../../src/features/login/LoginPage.vue')).default
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/login', name: 'login', component: LoginPage },
      { path: '/join', name: 'join', component: LoginPage },
    ],
  })
  await router.push('/login')
  const wrapper = mount(LoginPage, { global: { plugins: [router] } })
  await flushPromises()
  return wrapper
}

it('hides the passkey section on LoginPage when either server or browser does not support passkeys', async () => {
  installBrowserPasskeys()
  const serverUnavailable = await mountLoginPage(false)
  expect(serverUnavailable.text()).not.toContain('Sign in with a passkey')
  expect(serverUnavailable.text()).not.toContain('Passkeys require HTTPS or a localhost origin.')
  serverUnavailable.unmount()

  vi.resetModules()
  Reflect.deleteProperty(window, 'isSecureContext')
  Reflect.deleteProperty(window, 'PublicKeyCredential')
  Reflect.deleteProperty(navigator, 'credentials')

  const browserUnavailable = await mountLoginPage(true)
  expect(browserUnavailable.text()).not.toContain('Sign in with a passkey')
  expect(browserUnavailable.text()).not.toContain('Passkeys require HTTPS or a localhost origin.')
  browserUnavailable.unmount()

  vi.resetModules()
  installBrowserPasskeys()
  const available = await mountLoginPage(true)
  const button = available
    .findAll('button')
    .find((node) => node.text().includes('Sign in with a passkey'))
  expect(button).toBeDefined()
  expect(button!.attributes('disabled')).toBeUndefined()
  available.unmount()
})

it('renders the localized backend error when clicking passkey sign-in fails', async () => {
  installBrowserPasskeys()
  const storage = new Map<string, string>()
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => storage.set(key, value),
    removeItem: (key: string) => storage.delete(key),
  })
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/config'))
        return json({
          mode: 'local',
          login_url: null,
          needs_setup: false,
          allow_registration: false,
          passkey_available: true,
        })
      if (path.endsWith('/session')) return json({ mode: 'local', authenticated: false })
      if (path.endsWith('/passkey/options'))
        return json(
          { error: { code: 'AUTH_REQUIRED', message: 'Passkey verification failed' } },
          401,
        )
      return new Response(null, { status: 404 })
    }),
  )
  const { setLocale } = await import('../../src/lib/i18n')
  setLocale('zh-CN')
  const session = await import('../../src/lib/auth-session')
  await session.discoverAuthentication(true)
  const LoginPage = (await import('../../src/features/login/LoginPage.vue')).default
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/login', name: 'login', component: LoginPage },
      { path: '/join', name: 'join', component: LoginPage },
    ],
  })
  await router.push('/login')
  const wrapper = mount(LoginPage, { global: { plugins: [router] } })
  await flushPromises()

  const button = wrapper.findAll('button').find((node) => node.text().includes('使用通行密钥登录'))
  expect(button).toBeDefined()
  await button!.trigger('click')
  await flushPromises()

  const alert = wrapper.find('[role="alert"]')
  expect(alert.exists()).toBe(true)
  expect(alert.text()).toBe('通行密钥验证失败。')
  expect(wrapper.text()).not.toContain('Authentication service unavailable')
  setLocale('en')
  wrapper.unmount()
})
