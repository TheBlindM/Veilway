import type { Page } from '@playwright/test'

// Explicit authentication fixtures: a business API response must never stand in
// for successful discovery or identity validation.
export async function bootstrapAuth(page: Page) {
  await page.route('**/api/v1/auth/config', (route) =>
    route.fulfill({ json: { mode: 'bootstrap', login_url: null } }),
  )
  await page.route('**/api/v1/auth/session', (route) =>
    route.fulfill({
      json: { mode: 'bootstrap', authenticated: !!route.request().headers().authorization },
    }),
  )
}
