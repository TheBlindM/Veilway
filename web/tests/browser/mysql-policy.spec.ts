import { expect, test } from '@playwright/test'
import { localAuth } from './auth-fixture'

const type = {
  type_id: 'mysql-tunnel',
  display_name: 'MySQL',
  declaration: {
    id: 'mysql-tunnel',
    config_schema_version: 1,
    config_schema: {
      required: ['host', 'port'],
      properties: {
        host: { type: 'string' },
        port: { type: 'integer', default: 3306 },
        database: { type: 'string' },
        tls: { type: 'boolean', default: true },
        access_policy: { type: 'object' },
      },
    },
    credential_slots: [],
    network_slots: [],
    operations: [],
    ui: { field_order: [] },
  },
}
const table = { name: 'orders', columns: ['id', 'status', 'email'] }
const operation = {
  id: 'op-1',
  application_id: 'orders-db',
  application_name: 'Orders database',
  session_id: 'session-1',
  user_id: 'owner',
  user_name: 'Alice',
  client_type: 'codex',
  device_id: 'desktop',
  policy_revision: 2,
  protocol: 'mysql',
  statement_kind: 'DELETE',
  operation: 'query',
  decision: 'deny',
  reason: 'WRITE_DENIED',
  outcome: 'not_sent',
  occurred_at: '2026-10-15T02:00:00Z',
}
test.beforeEach(async ({ page }) => {
  await page.route('**/api/v1/**', (route) => {
    const path = new URL(route.request().url()).pathname
    if (path.endsWith('/workspaces'))
      return route.fulfill({
        json: [{ id: 'personal', slug: 'ws-owner', role: 'owner', display_name: 'Dev' }],
      })
    if (path.endsWith('/application-types')) return route.fulfill({ json: [type] })
    if (path.endsWith('/audit-events') || path.endsWith('/configuration-events'))
      return route.fulfill({ json: { events: [], total: 0 } })
    return route.fulfill({ json: [] })
  })
  await localAuth(page, { userId: 'owner' })
})

test('creates a disabled draft, selects explicit columns from the saved catalog, then checks the connection', async ({
  page,
}) => {
  const application = {
    id: 'orders-db',
    name: 'Orders database',
    type_id: 'mysql-tunnel',
    owner_user_id: 'owner',
    config_version: 1,
    credential_bindings: {},
    operations: [],
    connection_state: { state: 'draft' },
    policy: { enabled: false, max_duration_seconds: 30 },
    config: {},
    access_policy_kind: 'mysql_query_only',
  }
  await page.route('**/applications', async (route) => {
    if (!route.request().url().includes('/api/')) return route.fallback()
    if (route.request().method() === 'GET')
      return route.fulfill({
        json:
          application.config_version > 1 ? [{ ...application, connection_state: 'connected' }] : [],
      })
    const body = route.request().postDataJSON()
    expect(body.policy.enabled).toBe(false)
    expect(body.save_as_draft).toBe(true)
    expect(body.config.access_policy.tables).toEqual([])
    application.config = body.config
    return route.fulfill({ json: application })
  })
  await page.route('**/applications/orders-db/access-policy/catalog', (route) => {
    expect(route.request().postDataJSON()).toEqual({ expected_config_version: 1 })
    return route.fulfill({ json: { tables: [table] } })
  })
  await page.route('**/applications/orders-db', (route) => {
    if (route.request().method() === 'PATCH') {
      const body = route.request().postDataJSON()
      expect(body.expected_config_version).toBe(1)
      expect(body.policy.enabled).toBe(true)
      expect(body.config.access_policy).toEqual({
        kind: 'mysql_query_only',
        database: 'shop',
        tables: [{ name: 'orders', columns: ['id', 'status'] }],
        allow_catalog: true,
        limits: { rows: 250, response_bytes: 8388608, timeout_ms: 10000 },
      })
      Object.assign(application, body, { config_version: 2 })
    }
    return route.fulfill({ json: application })
  })
  await page.route('**/applications/orders-db/check', (route) => {
    Object.assign(application, {
      connection_state: { state: 'connected', checked_config_version: 2, latency_ms: 3 },
    })
    return route.fulfill({ json: application })
  })
  await page.goto('/applications')
  await page.getByRole('button', { name: 'New application', exact: true }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('textbox', { name: 'Application name' }).fill('Orders database')
  await dialog.getByRole('textbox', { name: 'Host' }).fill('db.example.test')
  await dialog.getByRole('textbox', { name: 'Database' }).fill('shop')
  await dialog.getByRole('button', { name: 'Save and choose tables' }).click()
  await expect(dialog.getByRole('tab', { name: 'Access policy' })).toHaveAttribute(
    'aria-selected',
    'true',
  )
  await expect(dialog.getByRole('radio', { name: 'Unrestricted SQL' })).toBeDisabled()
  await dialog.locator('summary').filter({ hasText: 'orders' }).click()
  await dialog.getByRole('checkbox', { name: 'id', exact: true }).check()
  await dialog.getByRole('checkbox', { name: 'status', exact: true }).check()
  await dialog.getByRole('switch', { name: 'Let Agents browse the approved schema' }).click()
  await dialog.getByRole('spinbutton', { name: 'Maximum rows' }).fill('250')
  await expect(dialog.getByText('Broader access compared with v1')).toBeVisible()
  await expect(dialog.getByText('Tables +1 / −0 · columns +2 / −0')).toBeVisible()
  await expect(dialog.getByText('New access to orders.id, orders.status')).toBeVisible()
  await expect(dialog.getByText('Schema discovery enabled')).toBeVisible()
  await expect(dialog.getByText('Maximum rows 1000 → 250')).toBeVisible()
  await dialog.getByRole('button', { name: 'Save and connect' }).click()
  await expect(page.getByText('Read-only enforced', { exact: false })).toBeVisible()

  // Reopening a live policy must show the effective scope of a pending edit.
  await page.getByRole('button', { name: 'More actions for Orders database' }).click()
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  await dialog.getByRole('tab', { name: 'Access policy' }).click()
  await dialog.getByRole('textbox', { name: 'Columns, separated by commas' }).fill('id, email')
  await dialog.getByRole('spinbutton', { name: 'Maximum rows' }).fill('500')
  let message = ''
  page.once('dialog', async (prompt) => {
    message = prompt.message()
    await prompt.dismiss()
  })
  await dialog.getByRole('button', { name: 'Save and connect' }).click()
  expect(message).toContain('Access will expand for this application and all shares.')
  expect(message).toContain('New access to orders.email')
  expect(message).toContain('Removing access to orders.status')
  expect(message).toContain('250 → 500')
  await expect(dialog).toBeVisible()
  expect(application.config_version).toEqual(2)
})

test('shows a gateway denial distinctly from the upstream outcome and links to the exact session', async ({
  page,
}) => {
  await page.route('**/operation-audits?*', (route) => {
    const filter = new URL(route.request().url()).searchParams
    if (filter.get('session_id')) expect(filter.get('session_id')).toEqual('session-1')
    return route.fulfill({ json: filter.get('decision') === 'allow' ? [] : [operation] })
  })
  await page.route('**/connection-sessions/session-1', (route) =>
    route.fulfill({
      json: {
        context: {
          connection: { id: 'session-1', config_version: 2 },
          application_name: 'Orders database',
        },
        device_id: 'desktop',
        protocol: 'mysql',
        status: 'closed',
        started_at: operation.occurred_at,
      },
    }),
  )
  await page.route('**/connection-sessions/session-1/activities?*', (route) =>
    route.fulfill({ json: { events: [], total: 0 } }),
  )
  await page.goto('/activity?stream=operations')
  const audit = page.getByRole('region', { name: 'Operation audit' })
  await expect(audit.getByText('Not sent upstream')).toBeVisible()
  await expect(audit.getByText('Orders database · DELETE')).toBeVisible()
  await audit.getByRole('button', { name: 'Decision' }).click()
  await audit.getByRole('option', { name: 'Allowed', exact: true }).click()
  await expect(audit.getByText('No recorded policy decisions in this view.')).toBeVisible()
  await audit.getByRole('button', { name: 'Clear filters' }).click()
  await audit.getByRole('button', { name: 'Protocol', exact: true }).click()
  await audit.getByRole('option', { name: 'MySQL', exact: true }).click()
  await audit.getByRole('button', { name: 'Reason code' }).click()
  await audit.getByRole('option', { name: /WRITE_DENIED/ }).click()
  await audit.getByText('Filter by policy revision or ID').click()
  await audit.getByRole('textbox', { name: 'Policy revision' }).fill('2')
  await audit.getByRole('textbox', { name: 'Operation ID' }).fill(' op-1 ')
  await audit.getByRole('textbox', { name: 'Client runtime session' }).fill('runtime-1')
  const request = page.waitForRequest((req) => req.url().includes('policy_revision=2'))
  await audit.getByRole('button', { name: 'Apply', exact: true }).click()
  const filters = new URL((await request).url()).searchParams
  expect(filters.get('protocol')).toBe('mysql')
  expect(filters.get('reason')).toBe('WRITE_DENIED')
  expect(filters.get('id')).toBe('op-1')
  expect(filters.get('runtime_session_id')).toBe('runtime-1')
  expect(filters.has('decision')).toBe(false)
  expect(filters.has('session_id')).toBe(false)
  await audit.getByText('Not sent upstream').click()
  await expect(audit.getByText('Writes blocked WRITE_DENIED')).toBeVisible()
  await audit.getByRole('button', { name: 'View connection' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByText('session-1', { exact: true })).toBeVisible()
  await dialog.getByRole('tab', { name: 'Operation audit' }).click()
  await expect(dialog.getByText('Not sent upstream')).toBeVisible()
})

test('requires explicit consent for unrestricted SQL and validates manual grants in Chinese on mobile', async ({
  page,
}, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.addInitScript(() => localStorage.setItem('veilway.locale', 'zh-CN'))
  let submissions = 0
  await page.route('**/api/v1/workspaces/ws-owner/applications', (route) => {
    if (route.request().method() === 'POST') submissions++
    return route.fulfill({ json: [] })
  })
  await page.goto('/applications')
  await page.getByRole('button', { name: '新建应用', exact: true }).click()
  const dialog = page.getByRole('dialog')
  await dialog.locator('[data-application-name]').fill('生产订单')
  await dialog.locator('[data-config-field="host"]').fill('db.example.test')
  await dialog.locator('[data-config-field="database"]').fill('shop')
  await dialog.getByRole('tab', { name: '访问策略' }).click()
  await dialog.getByRole('radio', { name: 'SQL 不受网关限制' }).check()
  await dialog.getByRole('button', { name: '保存并连接' }).click()
  await expect(dialog.getByRole('alert')).toHaveText('请先确认允许 SQL 直接转发。')
  await dialog.getByRole('radio', { name: '网关强制只读' }).check()
  await dialog.getByRole('button', { name: '手动添加表' }).click()
  await dialog.getByRole('textbox', { name: '表名' }).fill('orders')
  const columns = dialog.getByRole('textbox', { name: /列名/ })
  await columns.fill('id, status')
  await expect(dialog.getByText('已选 2 列')).toBeVisible()
  await expect(dialog.getByRole('alert')).toHaveCount(0)
  expect(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBeTruthy()
  await page.screenshot({ path: testInfo.outputPath('mysql-mobile.png') })
  await columns.fill('id, ID')
  await dialog.getByRole('button', { name: '保存并连接' }).click()
  await expect(dialog.getByRole('alert')).toHaveText('请移除重复的表名或列名。')
  expect(submissions).toBe(0)
})

test('distinguishes Redis, HTTP, PostgreSQL and JumpServer audit records in Chinese', async ({
  page,
}) => {
  await page.addInitScript(() => localStorage.setItem('veilway.locale', 'zh-CN'))
  await page.setViewportSize({ width: 390, height: 844 })
  const records = [
    {
      ...operation,
      id: 'redis',
      protocol: 'redis',
      operation: 'redis_command',
      statement_kind: 'SET',
      application_name: '缓存',
    },
    {
      ...operation,
      id: 'http',
      protocol: 'http',
      operation: 'http_request',
      statement_kind: 'POST',
      reason: 'BODY_DENIED',
      application_name: '订单接口',
    },
    {
      ...operation,
      id: 'ssh',
      protocol: 'ssh',
      operation: 'ssh_exec',
      statement_kind: null,
      reason: 'COMMAND_DENIED',
      application_name: '堡垒机',
    },
    {
      ...operation,
      id: 'pg',
      protocol: 'postgres',
      operation: 'bind',
      statement_kind: null,
      reason: 'RESOURCE_DENIED',
      denial_detail: {
        source: 'application',
        resource: { kind: 'column', table: 'orders', name: 'private_note' },
      },
      application_name: '数仓',
    },
    {
      ...operation,
      id: 'show',
      protocol: 'mysql',
      operation: 'catalog',
      statement_kind: 'SHOW',
      reason: 'TEMPLATE_DENIED',
      review: { decision: 'template_denied', group: 'catalog' },
      denial_detail: { source: 'template', template_name: '订单只读', template_version: 2 },
      application_name: '订单',
    },
  ]
  await page.route('**/operation-audits?*', (route) => {
    const protocol = new URL(route.request().url()).searchParams.get('protocol')
    return route.fulfill({ json: records.filter((row) => !protocol || row.protocol === protocol) })
  })
  await page.goto('/activity?stream=operations')
  const audit = page.getByRole('region', { name: '操作审计' })
  await expect(audit.getByText('缓存 · Redis 命令 · SET')).toBeVisible()
  await expect(audit.getByText('订单接口 · HTTP 请求 · POST')).toBeVisible()
  await expect(audit.getByText('数仓 · 绑定参数')).toBeVisible()
  await expect(audit.getByText('应用权限', { exact: true })).toBeVisible()
  await expect(
    audit.getByText('字段 public.orders.private_note 不在应用授权的字段列表中。'),
  ).toBeVisible()
  await expect(audit.getByText('「订单只读」v2 禁止“查看库表结构”。')).toBeVisible()
  expect(await audit.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBeTruthy()
  await audit.getByRole('button', { name: '协议', exact: true }).click()
  await audit.getByRole('option', { name: 'SSH / JumpServer' }).click()
  await expect(audit.getByText('缓存 · Redis 命令 · SET')).toHaveCount(0)
  await audit.getByText('堡垒机 · SSH 命令').click()
  await expect(audit.getByText('命令未授权 COMMAND_DENIED')).toBeVisible()
  expect(await audit.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBeTruthy()
})
