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
        launcher_package_url: 'https://gateway.test/api/v1/agent-runtime/launcher-v1.tgz',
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
    'https://gateway.test/api/v1/agent-runtime/launcher-v1.tgz',
    'veilway-launcher',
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

test('device management keeps revoked and expired registrations in a collapsed history', async ({
  page,
}) => {
  const now = Math.floor(Date.now() / 1000)
  const active = {
    id: 'active-device',
    device_name: 'Current Mac',
    client_name: 'mcp',
    status: 'active',
    approved_by: { issuer: 'veilway:bootstrap', subject: 'bootstrap' },
    created_at: now - 3600,
    last_seen_at: now - 60,
    expires_at: null,
    revoked_at: null,
  }
  const revoked = {
    ...active,
    id: 'revoked-device',
    device_name: 'Revoked Mac',
    status: 'revoked',
    revoked_at: now - 60,
  }
  const expired = {
    ...active,
    id: 'expired-device',
    device_name: 'Expired Mac',
    expires_at: now - 60,
  }
  await page.addInitScript(() => sessionStorage.setItem('veilway.admin_token', 'fixture-admin'))
  await page.route('**/api/v1/**', (route) => route.fulfill({ json: [] }))
  await bootstrapAuth(page)
  await page.route('**/api/v1/workspaces', (route) =>
    route.fulfill({ json: [{ id: 'workspace', slug: 'team', display_name: 'Team' }] }),
  )
  await page.route('**/workspaces/team/installations', (route) =>
    route.fulfill({ json: [active, revoked, expired] }),
  )
  await page.route('**/installations/active-device/revoke', (route) =>
    route.fulfill({ json: { ...active, status: 'revoked', revoked_at: now } }),
  )

  await page.goto('/devices')
  const currentCard = page.getByRole('article').filter({ hasText: 'Current Mac' })
  const history = page.locator('details').filter({ hasText: 'Registration history' })
  await expect(currentCard).toBeVisible()
  await expect(history.locator('summary')).toHaveText('Registration history (2)')
  await expect(page.getByRole('article')).toHaveCount(1)

  await history.locator('summary').click()
  const expiredCard = history.getByRole('article').filter({ hasText: 'Expired Mac' })
  await expect(history.getByRole('article').filter({ hasText: 'Revoked Mac' })).toBeVisible()
  await expect(expiredCard.getByText('Expired', { exact: true })).toBeVisible()
  await expect(history.getByRole('button', { name: 'Revoke', exact: true })).toHaveCount(0)
  await expiredCard.getByRole('button', { name: 'Device details', exact: true }).click()
  const details = page.getByRole('dialog', { name: 'Expired Mac' })
  await expect(details.getByText('No Agent sessions yet')).toBeVisible()
  await details.getByRole('button', { name: 'Close', exact: true }).click()
  await history.locator('summary').click()

  await currentCard.getByRole('button', { name: 'Revoke', exact: true }).click()
  await page.getByRole('button', { name: 'Revoke device', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'No active devices' })).toBeVisible()
  await expect(currentCard).toBeHidden()
  await history.locator('summary').click()
  await expect(history.getByRole('article').filter({ hasText: 'Current Mac' })).toBeVisible()
  await expect(history.locator('summary')).toHaveText('Registration history (3)')
})
