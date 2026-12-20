import { expect, test, type Page } from '@playwright/test'
import { localAuth } from './auth-fixture'

const workspaces = [
  { id: 'personal', slug: 'ws-user-1', display_name: 'Personal', role: 'owner' },
  { id: 'payments', slug: 'payments-prod', display_name: 'Payments production', role: 'owner' },
  { id: 'engineering', slug: 'engineering', display_name: 'Engineering', role: 'owner' },
  { id: 'research', slug: 'research-lab', display_name: 'Research lab', role: 'owner' },
]

async function workspaceFixture(page: Page) {
  await localAuth(page, { userId: 'user-1' })
  await page.route('**/api/v1/workspaces', (route) => route.fulfill({ json: workspaces }))
}

test('workspace search supports names, slugs, empty results and clearing', async ({ page }) => {
  await workspaceFixture(page)
  await page.goto('/workspaces')
  const search = page.getByRole('searchbox', { name: 'Search shared spaces' })
  await search.fill('  PAYMENTS  ')
  await expect(page.getByRole('heading', { name: 'Payments production' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Engineering', exact: true })).toHaveCount(0)
  await search.fill('research-lab')
  await expect(page.getByRole('heading', { name: 'Research lab' })).toBeVisible()
  await search.fill('no-such-workspace')
  await expect(page.getByText('No matching shared spaces')).toBeVisible()
  await page.getByRole('button', { name: 'Clear search' }).click()
  await expect(search).toHaveValue('')
  await expect(page.getByRole('heading', { name: 'Engineering', exact: true })).toBeVisible()
})

test('space creation opens its applications directly and Escape restores modal focus', async ({
  page,
}) => {
  await page.route('**/api/v1/**', (route) => route.fulfill({ json: [] }))
  await workspaceFixture(page)
  await page.route('**/api/v1/workspaces', (route) => {
    if (route.request().method() === 'POST') {
      expect(route.request().postDataJSON()).toEqual({ display_name: 'New team' })
      return route.fulfill({
        status: 201,
        json: { id: 'new', slug: 'new', display_name: 'New team', role: 'owner' },
      })
    }
    return route.fulfill({ json: workspaces })
  })
  await page.goto('/workspaces')
  const opener = page.getByRole('button', { name: 'New shared space' })
  await opener.click()
  await page.keyboard.press('Escape')
  await expect(opener).toBeFocused()
  await page.getByRole('searchbox').fill('Engineering')
  await opener.click()
  const dialog = page.getByRole('dialog', { name: 'Create shared space' })
  await dialog.getByRole('textbox', { name: 'Display name', exact: true }).fill('New team')
  await dialog.getByRole('button', { name: 'Create', exact: true }).click()
  await expect(dialog).not.toBeVisible()
  await expect(page).toHaveURL(/\/workspaces\/new$/)
  await expect(page.getByRole('heading', { name: 'New team', exact: true })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'No applications yet' })).toBeVisible()
})

test('workspace layout and theme shortcut work at desktop and mobile widths', async ({ page }) => {
  await workspaceFixture(page)
  await page.emulateMedia({ colorScheme: 'light' })
  await page.setViewportSize({ width: 1440, height: 1000 })
  await page.goto('/workspaces')
  await expect(page.getByRole('heading', { name: 'Engineering', exact: true })).toBeVisible()
  await page.screenshot({ path: 'test-results/workspaces-light.png', animations: 'disabled' })
  await page.getByRole('button', { name: 'Switch to dark theme' }).click()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await page.reload()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await expect(page.getByRole('heading', { name: 'Engineering', exact: true })).toBeVisible()
  await page.screenshot({ path: 'test-results/workspaces-dark.png', animations: 'disabled' })
  await page.getByRole('button', { name: 'Switch to light theme' }).click()
  await page.setViewportSize({ width: 375, height: 1000 })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  await page.screenshot({ path: 'test-results/workspaces-mobile.png', animations: 'disabled' })
})
