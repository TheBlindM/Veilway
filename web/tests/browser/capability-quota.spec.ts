import { expect, test } from '@playwright/test'
import { bootstrapAuth } from './auth-fixture'
import type { Capability } from '../../src/lib/api'

test('capability quota form rejects invalid input and persists finite and unlimited grants', async ({
  page,
}) => {
  await page.addInitScript(() => sessionStorage.setItem('veilway.admin_token', 'fixture-admin'))
  await page.route('**/api/v1/**', (route) => route.fulfill({ json: [] }))
  await bootstrapAuth(page)
  await page.route('**/api/v1/session-policy', (route) =>
    route.fulfill({
      json: {
        audience: 'https://gateway.test',
        scopes: ['mcp:access', 'proxy:access'],
        max_session_ttl_minutes: 30,
      },
    }),
  )
  await page.route('**/api/v1/workspaces/team/installations', (route) =>
    route.fulfill({
      json: [{ id: 'device', device_name: 'Device', status: 'active', expires_at: null }],
    }),
  )
  const grants: Capability[] = []
  const posted: unknown[] = []
  await page.route('**/api/v1/workspaces/team/capabilities', async (route) => {
    if (route.request().method() === 'GET') return route.fulfill({ json: grants })
    const input = route.request().postDataJSON()
    posted.push(input)
    const grant = {
      ...input,
      id: `grant-${grants.length}`,
      expires_at: '2030-01-01T00:00:00Z',
      revoked_at: null,
    }
    grants.push(grant)
    await route.fulfill({ status: 201, json: grant })
  })
  await page.goto('/workspaces/team')
  const card = page.getByRole('region', { name: 'Capabilities', exact: true })
  await expect(card.getByText('No capabilities', { exact: true })).toBeVisible()
  const quota = card.getByLabel('Calls per minute', { exact: true })
  for (const invalid of ['0', '-1', '1.5', '4294967296', 'NaN']) {
    await quota.fill(invalid)
    await card.getByRole('button', { name: 'Grant', exact: true }).click()
    await expect(quota).toHaveAttribute('aria-invalid', 'true')
    await expect(card.getByRole('alert')).toContainText('Enter a whole number from 1 to 4294967295')
  }
  expect(posted).toEqual([])
  await card.getByRole('button', { name: 'Device', exact: true }).click()
  await page.getByRole('option', { name: 'Device', exact: true }).click()
  await quota.fill('2')
  await card.getByRole('button', { name: 'Grant', exact: true }).click()
  await expect(card.getByText('Quota: 2 calls / minute', { exact: true })).toBeVisible()
  await expect(quota).not.toHaveAttribute('aria-invalid')
  await quota.fill('')
  await card.getByRole('button', { name: 'Grant', exact: true }).click()
  await expect(card.getByText('Quota: Unlimited', { exact: true })).toBeVisible()
  expect(posted).toEqual([
    {
      agent_id: 'device',
      tool_patterns: ['customer.summary.read'],
      ttl_minutes: 60,
      rate_limit_per_minute: 2,
    },
    {
      agent_id: 'device',
      tool_patterns: ['customer.summary.read'],
      ttl_minutes: 60,
      rate_limit_per_minute: null,
    },
  ])
  await page.reload()
  await expect(card.getByText('Quota: 2 calls / minute', { exact: true })).toBeVisible()
  await expect(card.getByText('Quota: Unlimited', { exact: true })).toBeVisible()
  await expect(quota).toHaveValue('')
  await expect(card).toContainText('Fixed UTC minute')
  await expect(card).toContainText('actions, agents and sessions share its quota')
})
