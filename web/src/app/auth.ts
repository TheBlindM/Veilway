import type { Router } from 'vue-router'
import { authState, discoverAuthentication, setAuthExpiredHandler } from '../lib/auth-session'

export function safeRedirect(value: unknown): string {
  if (
    typeof value !== 'string' ||
    !value.startsWith('/') ||
    value.startsWith('//') ||
    value.includes('\\') ||
    Array.from(value).some(
      (character) => character.charCodeAt(0) <= 32 || character.charCodeAt(0) === 127,
    ) ||
    /%(?:2f|5c|0[0-9a-f]|1[0-9a-f]|20|7f)/i.test(value) ||
    value.startsWith('/login') ||
    value.startsWith('/api/')
  )
    return '/applications'
  return value
}

export function installAuthHandling(router: Router) {
  setAuthExpiredHandler(() => {
    const route = router.currentRoute.value
    if (route.name !== 'login') {
      void router.replace({
        name: 'login',
        query: { reason: 'expired', redirect: safeRedirect(route.fullPath) },
      })
    }
  })
}

export function installAuthGuard(router: Router) {
  router.beforeEach(async (to) => {
    // This isolated, development-only prototype has no API access or persisted data.
    if (import.meta.env.DEV && to.meta.prototype) return
    await discoverAuthentication()
    if (!to.meta.public && !authState.authenticated) {
      return {
        name: 'login',
        query: {
          ...(authState.expired ? { reason: 'expired' } : {}),
          redirect: safeRedirect(to.fullPath),
        },
      }
    }
    if (to.name === 'login' && authState.authenticated) return safeRedirect(to.query.redirect)
  })
}
