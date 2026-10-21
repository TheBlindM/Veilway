import { expect, test } from '@playwright/test'

test('authentication discovery fails closed and can be retried into single sign-on', async ({
  page,
}) => {
  let available = false
  let protectedRequests = 0
  await page.route('**/api/v1/**', (route) => {
    const path = new URL(route.request().url()).pathname
    if (path.endsWith('/auth/config'))
      return route.fulfill(
        available ? { json: { mode: 'oidc', login_url: '/api/v1/auth/login' } } : { status: 503 },
      )
    if (path.endsWith('/auth/session'))
      return route.fulfill({ json: { mode: 'oidc', authenticated: false } })
    protectedRequests += 1
    return route.fulfill({ json: [] })
  })
  await page.goto('/settings')
  await expect(page.getByRole('alert')).toContainText('Cannot verify sign-in')
  await expect(page.getByRole('textbox', { name: 'Admin token' })).toHaveCount(0)
  expect(protectedRequests).toBe(0)
  available = true
  await page.getByRole('button', { name: 'Retry sign-in discovery' }).click()
  await expect(page.getByRole('button', { name: 'Continue with single sign-on' })).toBeVisible()
  await page.mouse.move(0, 0)
  await page.emulateMedia({ colorScheme: 'light' })
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
  await page.screenshot({ path: 'test-results/oidc-login-light.png', animations: 'disabled' })
  await page.emulateMedia({ colorScheme: 'dark' })
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await expect(page.getByRole('button', { name: 'Continue with single sign-on' })).toHaveCSS(
    'background-color',
    'rgb(155, 182, 255)',
  )
  await page.screenshot({ path: 'test-results/oidc-login-dark.png', animations: 'disabled' })
  await page.setViewportSize({ width: 375, height: 812 })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  await page.screenshot({ path: 'test-results/oidc-login-mobile.png', animations: 'disabled' })
})

const identity = {
  issuer: 'https://accounts.example',
  subject: 'subject-123',
  display_name: 'Avery Chen',
  role: 'platform_admin',
}

test('OIDC session restoration displays identity, authorizes writes with CSRF, and revokes on sign-out', async ({
  page,
}) => {
  let authenticated = true
  let mutations = 0
  let logout = 0
  await page.addInitScript(() =>
    sessionStorage.setItem('veilway.admin_token', 'discard-this-bootstrap-token'),
  )
  await page.route('**/api/v1/**', (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname
    expect(request.headers().authorization).toBeUndefined()
    if (path.endsWith('/auth/config'))
      return route.fulfill({ json: { mode: 'oidc', login_url: '/api/v1/auth/login' } })
    if (path.endsWith('/auth/session'))
      return route.fulfill({
        json: authenticated
          ? {
              mode: 'oidc',
              authenticated: true,
              user: identity,
              expires_at: '2099-01-01T00:00:00Z',
              csrf_token: 'private-csrf-value',
            }
          : { mode: 'oidc', authenticated: false },
      })
    if (request.method() === 'POST') {
      expect(request.headers()['x-csrf-token']).toBe('private-csrf-value')
      if (path.endsWith('/logout')) {
        authenticated = false
        logout += 1
        return route.fulfill({ status: 204 })
      }
      mutations += 1
      return route.fulfill({
        status: 201,
        json: { id: 'created', slug: 'team', display_name: 'Team' },
      })
    }
    expect(request.headers()['x-csrf-token']).toBeUndefined()
    return route.fulfill({ json: [] })
  })
  await page.goto('/workspaces')
  await expect(
    page.getByRole('complementary').getByText('Avery Chen', { exact: true }),
  ).toBeVisible()
  await expect(page.getByRole('textbox', { name: 'Admin token' })).toHaveCount(0)
  await page.getByRole('button', { name: 'New workspace', exact: true }).click()
  await page.getByRole('textbox', { name: 'Slug', exact: true }).fill('team')
  await page.getByRole('textbox', { name: 'Display name', exact: true }).fill('Team')
  await page.getByRole('button', { name: 'Create', exact: true }).click()
  await expect.poll(() => mutations).toBe(1)
  await page.reload()
  await expect(
    page.getByRole('complementary').getByText('Avery Chen', { exact: true }),
  ).toBeVisible()
  expect(
    await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage })),
  ).not.toMatch(/private-csrf-value|discard-this-bootstrap-token/)
  await page.getByRole('button', { name: 'Sign out', exact: true }).click()
  await expect(page).toHaveURL('/login')
  expect(logout).toBe(1)
  await expect(page.getByRole('button', { name: 'Continue with single sign-on' })).toBeVisible()
  await page.goto('/settings')
  await expect(page).toHaveURL(/\/login\?redirect=/)
})

test('OIDC permission denial retains identity, while expiry returns to single sign-on', async ({
  page,
}) => {
  let apiStatus = 403
  await page.route('**/api/v1/**', (route) => {
    const path = new URL(route.request().url()).pathname
    if (path.endsWith('/auth/config'))
      return route.fulfill({ json: { mode: 'oidc', login_url: '/api/v1/auth/login' } })
    if (path.endsWith('/auth/session'))
      return route.fulfill({
        json: {
          mode: 'oidc',
          authenticated: true,
          user: identity,
          expires_at: '2099-01-01T00:00:00Z',
          csrf_token: 'csrf',
        },
      })
    return route.fulfill({
      status: apiStatus,
      json: {
        error: {
          code: apiStatus === 403 ? 'CAPABILITY_DENIED' : 'SESSION_EXPIRED',
          message: 'Access denied',
        },
      },
    })
  })
  await page.goto('/workspaces')
  await expect(page.getByText('CAPABILITY_DENIED: Access denied')).toBeVisible()
  await expect(
    page.getByRole('complementary').getByText('Avery Chen', { exact: true }),
  ).toBeVisible()
  apiStatus = 401
  await page
    .getByRole('navigation', { name: 'Main navigation' })
    .getByRole('link', { name: 'Plugins', exact: true })
    .click()
  await expect(page).toHaveURL(/\/login\?reason=expired&redirect=/)
  await expect(page.getByRole('status')).toContainText('Your session has expired')
  await expect(page.getByRole('button', { name: 'Continue with single sign-on' })).toBeVisible()
})

test('SSO initiation keeps an in-app destination and callback errors contain no provider detail', async ({
  page,
}) => {
  await page.route('**/api/v1/auth/config', (route) =>
    route.fulfill({ json: { mode: 'oidc', login_url: '/api/v1/auth/login' } }),
  )
  await page.route('**/api/v1/auth/session', (route) =>
    route.fulfill({ json: { mode: 'oidc', authenticated: false } }),
  )
  await page.route('**/api/v1/auth/login?**', (route) =>
    route.fulfill({ contentType: 'text/html', body: '<h1>Identity provider fixture</h1>' }),
  )
  await page.goto('/login?error=access_denied&redirect=/settings')
  await expect(page.getByRole('alert')).toContainText('Your account does not have access')
  await page.getByRole('button', { name: 'Continue with single sign-on' }).click()
  await expect(page).toHaveURL('/api/v1/auth/login?redirect=%2Fsettings')
  await page.goto('/login?error=oidc_failed&redirect=https%3A%2F%2Fattacker.example')
  await expect(page.getByRole('alert')).toContainText('Single sign-on could not be completed')
  await page.getByRole('button', { name: 'Continue with single sign-on' }).click()
  await expect(page).toHaveURL('/api/v1/auth/login?redirect=%2Fapplications')
})

test('failed server logout stays visible and can be retried without losing identity', async ({
  page,
}) => {
  let logoutStatus = 503
  await page.route('**/api/v1/**', (route) => {
    const path = new URL(route.request().url()).pathname
    if (path.endsWith('/auth/config'))
      return route.fulfill({ json: { mode: 'oidc', login_url: '/api/v1/auth/login' } })
    if (path.endsWith('/auth/session'))
      return route.fulfill({
        json: {
          mode: 'oidc',
          authenticated: true,
          user: identity,
          expires_at: '2099-01-01T00:00:00Z',
          csrf_token: 'csrf',
        },
      })
    if (path.endsWith('/logout')) return route.fulfill({ status: logoutStatus })
    return route.fulfill({ json: [] })
  })
  await page.goto('/settings')
  await page.getByRole('button', { name: 'Sign out', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('Sign-out failed')
  await expect(page).toHaveURL('/settings')
  await expect(
    page.getByRole('complementary').getByText('Avery Chen', { exact: true }),
  ).toBeVisible()
  logoutStatus = 204
  await page.getByRole('button', { name: 'Sign out', exact: true }).click()
  await expect(page).toHaveURL('/login')
})
