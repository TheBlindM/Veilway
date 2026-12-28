import { expect, test, type Page } from '@playwright/test'
import { localAuth } from './auth-fixture'

const string = { type: 'string' }
const boolean = { type: 'boolean', default: false }
const tls = { type: 'boolean', default: true }
async function openForm(
  page: Page,
  protocol: 'postgres' | 'redis' | 'http' | 'ssh',
  fields: Record<string, unknown>,
  jump = false,
) {
  const type_id = protocol + '-tunnel'
  const type = {
    type_id,
    display_name: protocol.toUpperCase(),
    declaration: {
      id: type_id,
      config_schema_version: 1,
      config_schema: {
        type: 'object',
        required: ['host', 'port'],
        properties: {
          host: string,
          port: {
            type: 'integer',
            default: { postgres: 5432, redis: 6379, http: 443, ssh: 22 }[protocol],
          },
          access_policy: { type: 'object' },
          ...fields,
        },
      },
      credential_slots: [],
      network_slots: [],
      operations: [],
      ui: { field_order: [] },
    },
  }
  await page.route('**/api/v1/**', (route) => {
    const path = new URL(route.request().url()).pathname
    if (path.endsWith('/workspaces'))
      return route.fulfill({
        json: [{ id: 'personal', slug: 'ws-owner', role: 'owner', display_name: 'Dev' }],
      })
    if (path.endsWith('/permission-templates'))
      return route.fulfill({
        json: {
          templates: [
            {
              id: 'sql-review',
              name: 'Review every query',
              version: 1,
              builtin: true,
              family: 'sql',
              rules: { deny: [], approve: ['select'], ai: false },
            },
          ],
          applications: [],
          history: [],
        },
      })
    if (path.endsWith('/application-types')) return route.fulfill({ json: [type] })
    if (path.endsWith('/ssh-host-key'))
      return route.fulfill({ json: { fingerprint: 'SHA256:' + 'Z'.repeat(43) } })
    if (path.endsWith('/applications') && route.request().method() === 'POST')
      return route.fulfill({
        json: {
          id: 'sample',
          ...route.request().postDataJSON(),
          config_version: 1,
          connection_state: { state: 'draft' },
        },
      })
    if (path.endsWith('/check'))
      return route.fulfill({
        json: { connection_state: { state: 'connected', checked_config_version: 1 } },
      })
    return route.fulfill({ json: [] })
  })
  await localAuth(page, { userId: 'owner' })
  await page.goto('/applications/new')
  if (jump) await page.getByRole('tab', { name: 'JumpServer' }).click()
  await page.locator('[data-application-name]').fill('Operations')
  if (protocol === 'http') await page.getByLabel('API base URL').fill('https://api.example.test/v1')
  else await page.locator('[data-config-field="host"]').fill('db.example.test')
  if (protocol === 'ssh') await page.locator('[data-config-field="user"]').fill('demo')
  if (protocol === 'postgres') await page.locator('[data-config-field="database"]').fill('sales')
  await page.getByRole('tab', { name: 'Access policy' }).click()
}
async function submit(page: Page) {
  const submitted = page.waitForRequest(
    (req) => req.method() === 'POST' && req.url().endsWith('/applications'),
    { timeout: 5000 },
  )
  await page.getByRole('button', { name: 'Save and connect' }).click()
  return (await submitted).postDataJSON().config
}

test('PostgreSQL defaults to one approved public table with explicit columns', async ({ page }) => {
  await openForm(page, 'postgres', { tls, database: string })
  await expect(page.getByRole('radio', { name: 'Gateway-enforced read-only' })).toBeChecked()
  await expect(page.getByText(/Only tables in the public schema/)).toBeVisible()
  await page.getByRole('button', { name: 'Enter table manually' }).click()
  await page.getByLabel('Table name').fill('orders')
  await page.getByLabel('Columns, separated by commas').fill('id, status')
  await page.getByText('Independent rules', { exact: true }).click()
  await page.getByText('Review every query · v1', { exact: true }).click()
  await expect(page.getByText('Browse schema · Deny', { exact: true })).toBeVisible()
  const config = await submit(page)
  expect(config.permission_template).toEqual({
    id: 'sql-review',
    version: 1,
    follow: true,
    overrides: { deny: [], approve: [], ai: false },
  })
  expect(config.access_policy).toMatchObject({
    kind: 'postgres_query_only',
    database: 'sales',
    tables: [{ name: 'orders', columns: ['id', 'status'] }],
    allow_catalog: false,
  })
})
test('Redis requires literal key prefixes and sends the selected commands and database', async ({
  page,
}) => {
  await openForm(page, 'redis', { tls })
  const prefixes = page.getByLabel('Allowed key prefixes')
  await prefixes.fill('orders:*')
  await page.getByRole('button', { name: 'Save and connect' }).click()
  await expect(page.getByRole('alert')).toContainText('literal prefixes')
  await prefixes.fill('orders:\npaid:')
  await page.getByLabel('Redis database').fill('2')
  await page.getByRole('checkbox', { name: 'TTL', exact: true }).check()
  expect((await submit(page)).access_policy).toMatchObject({
    kind: 'redis_query_only',
    database: 2,
    key_prefixes: ['orders:', 'paid:'],
    commands: ['GET', 'TTL'],
  })
})
test('HTTP submits explicit methods, exact paths, query names and flat JSON fields', async ({
  page,
}) => {
  await openForm(page, 'http', {
    scheme: string,
    allowed_path_prefix: string,
    allowed_methods: string,
  })
  await expect(page.getByRole('radio', { name: 'Basic HTTP limits' })).toBeChecked()
  await page.getByRole('radio', { name: 'Approved routes' }).check()
  await page.getByRole('button', { name: 'Method', exact: true }).click()
  await page.getByRole('option', { name: 'POST', exact: true }).click()
  await page.getByLabel('Exact path').fill('/v1/orders')
  await page.getByLabel('Allowed query parameters').fill('id')
  await page.getByLabel('Allowed JSON fields').fill('name, status')
  expect((await submit(page)).access_policy).toEqual({
    kind: 'http_routes',
    routes: [
      { method: 'POST', path: '/v1/orders', query: ['id'], body_fields: ['name', 'status'] },
    ],
  })
})
const sshFields = {
  user: string,
  host_key_sha256: string,
  authentication: { ...string, default: 'private_key' },
  profile: string,
  interactive_auth: string,
  interactive_timeout_seconds: { type: 'integer', default: 120 },
  ssh_reuse: boolean,
  allow_sftp: { ...boolean, title: 'Allow SFTP' },
  jumpserver: {
    type: 'object',
    properties: { mode: { type: 'string', enum: ['menu', 'direct', 'inventory'] } },
  },
}
for (const jump of [false, true]) {
  test(
    (jump ? 'JumpServer inventory' : 'SSH') + ' fixed command mode suppresses conflicting channels',
    async ({ page }) => {
      await openForm(page, 'ssh', sshFields, jump)
      if (!jump) {
        await page.getByRole('switch', { name: 'Allow SFTP' }).click()
        await page.getByRole('radio', { name: 'Restricted SSH' }).check()
      } else {
        await expect(page.getByRole('radio', { name: 'Restricted SSH' })).toBeChecked()
        await expect(page.getByRole('radio', { name: 'Any command' })).toHaveCount(0)
      }
      await expect(page.getByRole('switch', { name: 'Allow SFTP' })).toHaveCount(0)
      await page.getByLabel('Approved commands').fill('id\nuname -a')
      const config = await submit(page)
      expect(config.access_policy).toEqual({
        kind: 'ssh_restricted',
        exec: 'fixed',
        commands: ['id', 'uname -a'],
        allow_shell: false,
        allow_pty: false,
      })
      expect(config.allow_sftp).not.toBe(true)
      if (jump) expect(config.jumpserver.mode).toBe('inventory')
    },
  )
}

test('SSH requires explicit consent when unrestricted commands are authorized', async ({
  page,
}) => {
  await openForm(page, 'ssh', sshFields)
  await page.getByRole('radio', { name: 'Restricted SSH' }).check()
  await page.getByRole('radio', { name: 'Any command' }).check()
  await page.getByRole('button', { name: 'Save and connect' }).click()
  await expect(page.getByRole('alert')).toHaveText('Confirm unrestricted commands before saving.')
  await page
    .getByRole('checkbox', { name: 'I understand and allow unrestricted commands.' })
    .check()
  await page.getByRole('switch', { name: 'Allow a shell' }).click()
  await expect(
    page.getByRole('checkbox', { name: 'I understand and allow unrestricted commands.' }),
  ).not.toBeChecked()
  await page
    .getByRole('checkbox', { name: 'I understand and allow unrestricted commands.' })
    .check()
  const config = await submit(page)
  expect(config.access_policy).toEqual({
    kind: 'ssh_restricted',
    exec: 'any',
    commands: [],
    allow_shell: true,
    allow_pty: false,
  })
})

for (const jump of [false, true]) {
  test(
    (jump ? 'JumpServer' : 'SSH') +
      ' controlled shell submits group restrictions and approval settings',
    async ({ page }) => {
      await openForm(page, 'ssh', sshFields, jump)
      if (!jump) await page.getByRole('radio', { name: 'Restricted SSH' }).check()
      await page.getByRole('radio', { name: 'Controlled shell' }).check()
      await expect(page.getByRole('switch', { name: 'Allow SFTP' })).toHaveCount(0)
      await expect(page.getByRole('button', { name: 'Restart service' })).toBeDisabled()
      await page.getByRole('button', { name: 'Storage usage' }).click()
      await page.getByRole('option', { name: 'Deny' }).click()
      await page.getByRole('button', { name: 'System information' }).click()
      await page
        .getByRole('listbox', { name: 'System information' })
        .getByRole('option', { name: 'Ask owner' })
        .click()
      await page.getByRole('switch', { name: 'AI risk review' }).click()
      if (process.env.VEILWAY_TEST_SCREENSHOTS)
        await page.screenshot({
          path:
            process.env.VEILWAY_TEST_SCREENSHOTS +
            '/' +
            (jump ? 'jumpserver' : 'ssh') +
            '-controlled.png',
          fullPage: true,
        })
      const config = await submit(page)
      expect(config.access_policy).toEqual({
        kind: 'ssh_restricted',
        exec: 'controlled',
        commands: [],
        allow_shell: true,
        allow_pty: true,
        controlled: {
          template: 'diagnostic',
          services: [],
          approve: ['system'],
          deny: ['storage'],
          ai: true,
        },
      })
      expect(config.allow_sftp).not.toBe(true)
    },
  )
}
