import { expect, test } from '@playwright/test'
import { bootstrapAuth } from './auth-fixture'

test('MCP exports one generic JSON format for both operating-system choices', async ({
  page,
  context,
}) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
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
  await page.goto('/applications')
  await page
    .getByRole('navigation', { name: 'Main navigation' })
    .getByRole('link', { name: 'MCP', exact: true })
    .click()
  await expect(page.getByRole('heading', { name: 'MCP', exact: true })).toBeVisible()
  const main = page.getByRole('main')
  const platform = main.getByRole('combobox', { name: 'Operating system', exact: true })
  await expect(main.getByRole('combobox')).toHaveCount(1)
  const configuration = main.getByRole('textbox', {
    name: 'Reusable MCP configuration',
    exact: true,
  })
  await platform.selectOption('unix')
  const value = await configuration.inputValue()
  const args = [
    '--yes',
    '--package',
    'https://gateway.test/runtime/current.tgz',
    'veilway',
    'connect',
  ]
  const env = { VEILWAY_URL: 'https://gateway.test', VEILWAY_WORKSPACE: 'team' }
  expect(JSON.parse(value)).toEqual({
    mcpServers: { veilway: { command: 'npx', args, env } },
  })
  expect(value).not.toMatch(/VEILWAY_CLIENT_TYPE|vwe_|vwk_|vwd_|PRIVATE KEY|session_token/)

  await platform.selectOption('windows')
  const windowsValue = await configuration.inputValue()
  expect(JSON.parse(windowsValue)).toEqual({
    mcpServers: { veilway: { command: 'cmd', args: ['/c', 'npx', ...args], env } },
  })
  await main.getByRole('button', { name: 'Copy configuration', exact: true }).click()
  await expect(main.getByRole('status')).toContainText('MCP configuration copied.')
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(windowsValue)

  await page.getByRole('main').getByRole('link', { name: 'Manage devices', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: 'No registered devices yet', exact: true }),
  ).toBeVisible()
  await page.getByRole('link', { name: 'Enter a pairing code', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Review request', exact: true })).toBeDisabled()
})

test('a local account exports the same MCP configuration from a shared space', async ({ page }) => {
  const accountId = 'fcbdb1f1-7860-4fd3-99cc-660b8a6fc3a7'
  await page.route('**/api/v1/**', (route) => route.fulfill({ json: [] }))
  await page.route('**/api/v1/auth/config', (route) =>
    route.fulfill({ json: { mode: 'local', login_url: null, needs_setup: false } }),
  )
  await page.route('**/api/v1/auth/session', (route) =>
    route.fulfill({
      json: {
        mode: 'local',
        authenticated: true,
        user: { issuer: 'veilway:local', subject: accountId, display_name: 'Dev', role: 'user' },
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        csrf_token: 'example-token',
      },
    }),
  )
  await page.route('**/api/v1/workspaces', (route) =>
    route.fulfill({
      json: [
        { id: 'personal', slug: `ws-${accountId}`, display_name: 'Personal' },
        { id: 'shared', slug: 'team', display_name: 'Team' },
      ],
    }),
  )
  await page.route('**/api/v1/agent-runtime/settings', (route) =>
    route.fulfill({
      json: {
        public_origin: 'https://gateway.test',
        audience: 'https://gateway.test',
        runtime_version: '0.3.0-dev.4',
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
  const personal = await configuration.inputValue()
  expect(JSON.parse(personal).mcpServers.veilway.env).toEqual({
    VEILWAY_URL: 'https://gateway.test',
    VEILWAY_USER_ID: accountId,
  })
  await page.evaluate(() => localStorage.setItem('veilway.current_workspace', 'team'))
  await page.reload()
  await expect(configuration).toHaveValue(personal)
})
