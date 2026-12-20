import { expect, test, type Page } from '@playwright/test'
import { localAuth } from './auth-fixture'

async function signInFixture(page: Page) {
  await page.route('**/api/v1/**', (route) => route.fulfill({ json: [] }))
  await localAuth(page)
}

test('light, dark and system themes apply, persist, and follow device changes', async ({
  page,
}) => {
  await signInFixture(page)
  await page.emulateMedia({ colorScheme: 'dark' })
  await page.goto('/settings')
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await expect(page.getByRole('radio', { name: 'System', exact: true })).toBeChecked()
  await page.getByRole('radio', { name: 'Light', exact: true }).check()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
  await page.reload()
  await expect(page.getByRole('radio', { name: 'Light', exact: true })).toBeChecked()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
  await page.screenshot({
    path: 'test-results/settings-light.png',
    fullPage: true,
    animations: 'disabled',
  })
  await page.getByRole('radio', { name: 'Dark', exact: true }).check()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await expect(page.getByRole('radio', { name: 'Dark', exact: true })).toBeChecked()
  await page.screenshot({
    path: 'test-results/settings-dark.png',
    fullPage: true,
    animations: 'disabled',
  })
  await page.getByRole('radio', { name: 'System', exact: true }).check()
  await page.emulateMedia({ colorScheme: 'light' })
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
  await expect(page.getByRole('status')).toContainText('from your device')
  const stored = await page.evaluate(() => ({
    theme: localStorage.getItem('veilway.theme'),
    storageDump: JSON.stringify({ ...localStorage, ...sessionStorage }),
  }))
  expect(stored.theme).toBe('system')
  expect(stored.storageDump).not.toContain('fixture-csrf-token')
})

test('theme radio keyboard interaction and semantic text contrast remain usable', async ({
  page,
}) => {
  await signInFixture(page)
  await page.goto('/settings')
  const light = page.getByRole('radio', { name: 'Light', exact: true })
  await light.focus()
  await page.keyboard.press('Space')
  await page.keyboard.press('ArrowRight')
  await expect(page.getByRole('radio', { name: 'Dark', exact: true })).toBeChecked()
  for (const appearance of ['Light', 'Dark']) {
    await page.getByRole('radio', { name: appearance, exact: true }).check()
    // Theme colors fade through a transition; sample the settled palette.
    await page.waitForFunction(() =>
      document.getAnimations().every((animation) => animation.playState !== 'running'),
    )
    const contrast = await page
      .getByRole('link', { name: 'Appearance', exact: true })
      .evaluate((element) => {
        const rgb = (value: string) => (value.match(/[\d.]+/g) || []).slice(0, 3).map(Number)
        const lightness = (channels: number[]) =>
          channels
            .map((x) => x / 255)
            .map((x) => (x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4))
            .reduce((value, x, index) => value + x * [0.2126, 0.7152, 0.0722][index], 0)
        const ink = lightness(rgb(getComputedStyle(element).color))
        const paper = lightness(rgb(getComputedStyle(document.documentElement).backgroundColor))
        return (Math.max(ink, paper) + 0.05) / (Math.min(ink, paper) + 0.05)
      })
    expect(contrast).toBeGreaterThanOrEqual(4.5)
  }
})

test('mobile navigation opens accessibly, closes with Escape, and fits the viewport', async ({
  page,
}) => {
  await signInFixture(page)
  await page.setViewportSize({ width: 375, height: 812 })
  await page.goto('/settings')
  const menu = page.getByRole('button', { name: 'Menu', exact: true })
  await menu.click()
  await expect(page.getByRole('dialog', { name: 'Navigation' })).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).not.toBeVisible()
  await expect(menu).toBeFocused()
  await menu.click()
  await page
    .getByRole('navigation', { name: 'Mobile navigation' })
    .getByRole('link', { name: 'Shared spaces' })
    .click()
  await expect(page).toHaveURL('/workspaces')
  await expect(page.getByRole('dialog')).not.toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  await page.goto('/settings')
  await expect(page.getByRole('heading', { name: 'Settings', exact: true })).toBeVisible()
  await page.screenshot({
    path: 'test-results/settings-mobile.png',
    fullPage: true,
    animations: 'disabled',
  })
})

test('expired authentication clears credentials and returns to the requested page after sign-in', async ({
  page,
}) => {
  let authenticated = true
  let workspaceAuthorized = false
  await page.route('**/api/v1/auth/config', (route) =>
    route.fulfill({
      json: { mode: 'local', login_url: null, needs_setup: false, allow_registration: false },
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
              subject: 'user-1',
              id: 'user-1',
              username: 'admin',
              display_name: 'Administrator',
              role: 'platform_admin',
            },
            csrf_token: 'renewed-csrf-token',
            expires_at: '2099-01-01T00:00:00Z',
          }
        : { mode: 'local', authenticated: false },
    }),
  )
  await page.route('**/api/v1/auth/sign-in', async (route) => {
    authenticated = true
    workspaceAuthorized = true
    await route.fulfill({
      json: {
        user: {
          id: 'user-1',
          username: 'admin',
          display_name: 'Administrator',
          role: 'platform_admin',
        },
      },
    })
  })
  await page.route('**/api/v1/auth/logout', async (route) => {
    authenticated = false
    await route.fulfill({ status: 204 })
  })
  let workspaceCalls = 0
  await page.route('**/api/v1/workspaces', async (route) => {
    workspaceCalls += 1
    if (workspaceAuthorized || workspaceCalls === 1) {
      await route.fulfill({ json: [] })
    } else {
      authenticated = false
      await route.fulfill({
        status: 401,
        json: {
          error: { code: 'SESSION_EXPIRED', message: 'session expired' },
        },
      })
    }
  })
  await page.goto('/workspaces')
  await expect(page).toHaveURL(/\/login\?reason=expired&redirect=/)
  await expect(page.getByRole('status')).toContainText('Your session has expired')
  await page.getByRole('textbox', { name: 'Username' }).fill('admin')
  await page.locator('input[type="password"]').fill('ValidPass123!')
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page).toHaveURL('/workspaces')
  await expect(page.getByRole('heading', { name: 'Shared spaces', exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Sign out', exact: true }).click()
  await expect(page).toHaveURL('/login')
  expect(
    await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage })),
  ).not.toContain('renewed-csrf-token')
})

test('permission errors retain the current login and show the error on the page', async ({
  page,
}) => {
  await page.route('**/api/v1/workspaces', (route) =>
    route.fulfill({
      status: 403,
      json: {
        error: {
          code: 'CAPABILITY_DENIED',
          message: 'workspace access denied',
        },
      },
    }),
  )
  await localAuth(page, { displayName: 'Ada Admin' })
  await page.goto('/workspaces')
  await expect(page.getByRole('alert')).toContainText('workspace access denied')
  await expect(page).toHaveURL('/workspaces')
  await expect(
    page.getByRole('complementary').getByText('Ada Admin', { exact: true }),
  ).toBeVisible()
})

test('native modal contains keyboard focus and restores its opener after Escape', async ({
  page,
}) => {
  await page.goto('/tests/fixtures/components.html')
  const opener = page.getByRole('button', { name: 'Open access dialog' })
  await opener.click()
  const dialog = page.getByRole('dialog', { name: 'Access details' })
  await expect(dialog).toBeVisible()
  await expect(page.getByLabel('Workspace name')).toBeFocused()
  for (let i = 0; i < 6; i++) {
    await page.keyboard.press('Tab')
    expect(await page.evaluate(() => !!document.activeElement?.closest('dialog'))).toBe(true)
  }
  await page.keyboard.press('Escape')
  await expect(dialog).not.toBeVisible()
  await expect(opener).toBeFocused()
})

test('popover, toggles, radios and pagination work without a pointer', async ({ page }) => {
  await page.goto('/tests/fixtures/components.html')
  const help = page.getByRole('button', { name: 'Connection help' })
  await help.focus()
  await page.keyboard.press('ArrowDown')
  await expect(page.getByRole('button', { name: 'Read connection guide' })).toBeFocused()
  await page.keyboard.press('Escape')
  await expect(help).toBeFocused()
  await expect(page.getByRole('region', { name: 'Connection help' })).not.toBeVisible()
  const toggle = page.getByRole('switch', { name: 'Notifications' })
  await toggle.focus()
  await page.keyboard.press('Space')
  await expect(toggle).toBeChecked()
  const checkbox = page.getByRole('checkbox', { name: 'Select workspace' })
  await checkbox.focus()
  await page.keyboard.press('Space')
  await expect(checkbox).toBeChecked()
  await page.getByRole('radio', { name: 'First', exact: true }).focus()
  await page.keyboard.press('ArrowRight')
  await expect(page.getByRole('radio', { name: 'Second', exact: true })).toBeChecked()
  await page.keyboard.press('ArrowRight')
  await expect(page.getByRole('radio', { name: 'First', exact: true })).toBeChecked()
  await page.getByRole('button', { name: 'Next page', exact: true }).focus()
  await page.keyboard.press('Enter')
  await expect(page.getByText('Page 2 of 2 · 25 results')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Next page', exact: true })).toBeDisabled()
})

test('a popover at the bottom edge keeps pointer actions reachable', async ({ page }) => {
  await page.goto('/tests/fixtures/components.html')
  const help = page.getByRole('button', { name: 'Connection help' })
  await help.evaluate((button) => {
    const container = button.parentElement!
    container.style.position = 'fixed'
    container.style.bottom = '16px'
  })
  await help.click()
  const panel = page.getByRole('region', { name: 'Connection help' })
  await expect(panel).toBeInViewport()
  const opener = await help.boundingBox()
  const bounds = await panel.boundingBox()
  expect(bounds!.y + bounds!.height).toBeLessThan(opener!.y)
  await panel.getByRole('button', { name: 'Read connection guide' }).click()
  await expect(page.getByRole('switch', { name: 'Notifications' })).toBeChecked()
  await page.keyboard.press('Escape')
  await expect(help).toBeFocused()
})
