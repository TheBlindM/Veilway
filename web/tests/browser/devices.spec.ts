import { expect, test } from '@playwright/test'
import { bootstrapAuth } from './auth-fixture'

test('public configuration is reusable and pending registrations are not devices', async ({
  page,
}) => {
  await page.addInitScript(() => sessionStorage.setItem('veilway.admin_token', 'fixture-admin'))
  await page.route('**/api/v1/**', (route) => route.fulfill({ json: [] }))
  await bootstrapAuth(page)
  await page.route('**/api/v1/workspaces', (route) =>
    route.fulfill({ json: [{ id: 'workspace', slug: 'team', display_name: 'Team' }] }),
  )
  await page.route('**/api/v1/agent-runtime/settings', (route) =>
    route.fulfill({
      json: {
        public_origin: 'https://gateway.test',
        audience: 'https://gateway.test',
        runtime_version: '0.3.0-dev.2',
        runtime_package_url: 'https://gateway.test/runtime/current.tgz',
        export_ready: true,
      },
    }),
  )
  await page.goto('/agents')
  const configuration = page.getByRole('textbox', {
    name: 'Reusable MCP configuration',
    exact: true,
  })
  const value = await configuration.inputValue()
  expect(value).toContain('VEILWAY_URL = "https://gateway.test"')
  expect(value).toContain('VEILWAY_WORKSPACE = "team"')
  expect(value).not.toMatch(/vwe_|vwk_|vwd_|PRIVATE KEY|session_token/)
  await page
    .getByRole('combobox', { name: 'Operating system', exact: true })
    .selectOption('windows')
  await expect(configuration).toHaveValue(/command = "cmd"/)
  await page.getByRole('main').getByRole('link', { name: 'Manage devices', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: 'No registered devices yet', exact: true }),
  ).toBeVisible()
  await page.getByRole('link', { name: 'Enter a pairing code', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Review request', exact: true })).toBeDisabled()
})
