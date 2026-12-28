import { expect, test } from '@playwright/test'
import { localAuth } from './auth-fixture'
test('shows compatible applications, reviews changes and pins the exact revision', async ({
  page,
}) => {
  const requests: unknown[] = []
  await page.route('**/api/v1/**', (route) => {
    const path = new URL(route.request().url()).pathname
    if (path.endsWith('/workspaces'))
      return route.fulfill({
        json: [{ id: 'personal', slug: 'ws-owner', role: 'owner', display_name: 'Dev' }],
      })
    if (path.endsWith('/permission-templates')) {
      if (route.request().method() === 'POST') {
        requests.push(route.request().postDataJSON())
        return route.fulfill({ json: { ok: true } })
      }
      return route.fulfill({
        json: {
          templates: [
            {
              id: 'sql-review',
              version: 1,
              builtin: true,
              name: 'Review every query',
              rules: { deny: [], approve: ['select'], ai: false },
              family: 'sql',
            },
          ],
          applications: [
            {
              id: 'db',
              name: 'Shop',
              config_version: 4,
              family: 'sql',
              scope: {
                kind: 'mysql_query_only',
                tables: [{ name: 'orders', columns: ['id'] }],
                database: 'shop',
                allow_catalog: true,
                limits: { rows: 20 },
              },
            },
            { id: 'other', name: 'Cache', family: 'redis' },
          ],
          history: [],
        },
      })
    }
    return route.fulfill({ json: [] })
  })
  await localAuth(page, { userId: 'owner' })
  await page.goto('/permission-templates')
  const button = (name: string) => page.getByRole('button', { name, exact: true })
  await button('Link').click()
  await expect(page.getByText('Cache')).toHaveCount(0)
  await page.getByRole('checkbox', { name: 'Shop' }).check()
  await page.getByRole('switch').click()
  await button('Review changes').click()
  await expect(page.getByText(/Read rows.*Allow.*Approval required/)).toBeVisible()
  expect(requests).toHaveLength(0)
  await button('Confirm changes').click()
  await expect
    .poll(() => requests)
    .toEqual([
      {
        action: 'assign',
        id: 'sql-review',
        version: 1,
        follow: false,
        targets: [{ id: 'db', config_version: 4 }],
      },
    ])
  const drawer = page.getByRole('dialog')
  await drawer.getByRole('button', { name: 'Copy', exact: true }).click()
  await page.getByLabel('Template name').fill('Audit purchases')
  await page
    .getByRole('group', { name: 'Prepared queries' })
    .getByRole('button', { name: 'Deny' })
    .click()
  await page.getByRole('switch', { name: 'AI risk review' }).click()
  await button('Review changes').click()
  await button('Confirm changes').click()
  await expect
    .poll(() => requests[1])
    .toMatchObject({
      action: 'publish',
      name: 'Audit purchases',
      version: 0,
      id: null,
      rules: { deny: ['prepared'], approve: ['select'], ai: true },
      followers: [],
    })
})
