import type { Page } from '@playwright/test'

// Explicit authentication fixtures: a business API response must never stand in
// for successful discovery or identity validation.
export async function localAuth(
  page: Page,
  options: {
    authenticated?: boolean
    csrfToken?: string
    userId?: string
    displayName?: string
  } = {},
) {
  const authenticated = options.authenticated ?? true
  const userId = options.userId ?? 'user-1'
  await page.route('**/api/v1/auth/config', (route) =>
    route.fulfill({
      json: {
        mode: 'local',
        login_url: null,
        needs_setup: false,
        allow_registration: false,
      },
    }),
  )
  await page.route('**/api/v1/auth/session', (route) =>
    route.fulfill({
      json: authenticated
        ? {
            mode: 'local',
            authenticated: true,
            user: {
              issuer: 'veilway:local',
              subject: userId,
              id: userId,
              username: 'admin',
              display_name: options.displayName ?? 'Administrator',
              role: 'platform_admin',
            },
            csrf_token: options.csrfToken ?? 'fixture-csrf-token',
            expires_at: '2099-01-01T00:00:00Z',
          }
        : { mode: 'local', authenticated: false },
    }),
  )
}

export async function oidcAuth(
  page: Page,
  options: { authenticated?: boolean; csrfToken?: string } = {},
) {
  const authenticated = options.authenticated ?? true
  await page.route('**/api/v1/auth/config', (route) =>
    route.fulfill({ json: { mode: 'oidc', login_url: '/api/v1/auth/login' } }),
  )
  await page.route('**/api/v1/auth/session', (route) =>
    route.fulfill({
      json: authenticated
        ? {
            mode: 'oidc',
            authenticated: true,
            user: {
              issuer: 'https://identity.example',
              subject: 'admin-1',
              display_name: 'Administrator',
              role: 'platform_admin',
            },
            csrf_token: options.csrfToken ?? 'fixture-csrf-token',
            expires_at: '2099-01-01T00:00:00Z',
          }
        : { mode: 'oidc', authenticated: false },
    }),
  )
}
