import { expect, test } from '@playwright/test'
import type { Capability } from '../../src/lib/api'
import { bootstrapAuth } from './auth-fixture'

test('capability revocation confirms the specific grant and retains its server history after reload', async ({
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
  const revokedAt = '2026-10-09T08:12:34Z'
  const grants: Capability[] = ['selected-grant', 'other-grant'].map((id) => ({
    id,
    tool_patterns: ['customer.summary.read'],
    expires_at: '2030-01-01T00:00:00Z',
    rate_limit_per_minute: 2,
    revoked_at: null,
  }))
  await page.route('**/api/v1/workspaces/team/capabilities', (route) =>
    route.fulfill({ json: grants }),
  )
  const posted: string[] = []
  let finishRevoke: () => Promise<void> = async () => {}
  await page.route('**/api/v1/workspaces/team/capabilities/selected-grant/revoke', (route) => {
    posted.push(route.request().method())
    return new Promise<void>((resolve) => {
      finishRevoke = async () => {
        grants[0].revoked_at = revokedAt
        await route.fulfill({ status: 204 })
        resolve()
      }
    })
  })
  await page.goto('/workspaces/team')
  const card = page.getByRole('region', { name: 'Capabilities', exact: true })
  const selected = card.getByRole('listitem').filter({ hasText: 'selected-grant' })
  const other = card.getByRole('listitem').filter({ hasText: 'other-grant' })
  await selected.getByRole('button', { name: 'Revoke', exact: true }).click()
  const confirmation = page.getByRole('dialog', { name: 'Revoke capability grant', exact: true })
  await expect(confirmation).toContainText('selected-grant')
  await expect(confirmation).toContainText('customer.summary.read')
  await expect(confirmation).toContainText('Other grants may still allow them.')
  await expect(confirmation).toContainText('Requests already admitted may finish.')
  await confirmation.getByRole('button', { name: 'Cancel', exact: true }).click()
  expect(posted).toEqual([])
  await selected.getByRole('button', { name: 'Revoke', exact: true }).click()
  await confirmation.getByRole('button', { name: 'Revoke grant', exact: true }).click()
  await expect.poll(() => posted).toEqual(['POST'])
  await expect(
    confirmation.getByRole('button', { name: 'Revoke grant', exact: true }),
  ).toBeDisabled()
  await finishRevoke()
  await expect(selected.getByText('Revoked', { exact: true })).toBeVisible()
  await expect(selected.locator('time')).toHaveAttribute('datetime', revokedAt)
  await expect(selected.getByRole('button', { name: 'Revoke', exact: true })).toHaveCount(0)
  await expect(other.getByRole('button', { name: 'Revoke', exact: true })).toBeEnabled()
  await page.reload()
  await expect(selected.getByText('Revoked', { exact: true })).toBeVisible()
  await expect(selected).toContainText('Quota: 2 calls / minute')
  await expect(card.getByRole('listitem')).toHaveCount(2)
})
