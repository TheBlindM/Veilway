import { expect, test } from '@playwright/test'
import { localAuth } from './auth-fixture'

const id = '4405ae64-2a21-43d6-89df-a13f35182bb9'
const challenge = {
  id,
  connection_id: id,
  application_id: 'ssh-menu',
  application_name: 'Production web',
  purpose: 'connection',
  user: 'dev',
  host: 'jump.example.test',
  port: 2222,
  host_key_sha256: 'SHA256:' + 'Z'.repeat(43),
  asset_id: id,
  asset_name: 'Web 01',
  account: 'deploy',
  device_id: 'workstation',
  device_name: 'Dev\u202e laptop',
  agent: 'codex',
  status: 'waiting',
  round: 1,
  expires_at: Math.floor(Date.now() / 1000) + 120,
}
const workspace = { id: 'personal', slug: 'ws-owner', role: 'owner', display_name: 'Dev' }
const summary = {
  id: 'ssh-menu',
  name: 'Personal bastion',
  type_id: 'ssh-tunnel',
  jumpserver_mode: 'menu',
  interactive_auth: 'require_input',
  owner_user_id: 'owner',
  operations: [],
  config_version: 1,
  policy: { enabled: true, max_duration_seconds: 30 },
  connection_state: 'connected',
}
const type = {
  type_id: 'ssh-tunnel',
  display_name: 'SSH',
  declaration: {
    id: 'ssh-tunnel',
    config_schema_version: 1,
    config_schema: {
      type: 'object',
      required: ['host', 'port', 'user', 'host_key_sha256'],
      properties: {
        host: { type: 'string', title: 'Host' },
        port: { type: 'integer', default: 22 },
        user: { type: 'string', title: 'SSH user' },
        host_key_sha256: { type: 'string' },
        authentication: { type: 'string', default: 'private_key' },
        profile: { type: 'string' },
        interactive_auth: { type: 'string' },
        interactive_timeout_seconds: { type: 'integer' },
        ssh_reuse: { type: 'boolean' },
        jumpserver: {
          type: 'object',
          properties: { mode: { type: 'string', enum: ['menu', 'direct', 'inventory'] } },
        },
      },
    },
    credential_slots: [
      { alias: 'primary', accepted_kinds: ['password', 'keypair'], required: true },
    ],
    network_slots: [],
    operations: [],
    ui: { field_order: [] },
  },
}
test.beforeEach(async ({ page }) => {
  await page.route('**/api/v1/**', (route) => {
    const path = new URL(route.request().url()).pathname
    if (path.endsWith('/workspaces')) return route.fulfill({ json: [workspace] })
    if (path.endsWith('/application-types')) return route.fulfill({ json: [type] })
    if (path.endsWith('/applications')) return route.fulfill({ json: [summary] })
    if (path.endsWith('/applications/ssh-menu'))
      return route.fulfill({
        json: {
          ...summary,
          config: {
            profile: 'jumpserver',
            jumpserver: { mode: 'menu' },
            interactive_auth: 'require_input',
          },
          connection_state: { state: 'connected', checked_config_version: 1 },
        },
      })
    if (path.endsWith('/ssh-menu/ssh-menu')) return route.fulfill({ json: { connection_id: id } })
    if (path.endsWith('/ssh-challenges'))
      return route.fulfill({ json: { challenges: [challenge] } })
    if (path.endsWith('/ssh-challenges/' + id))
      return route.fulfill({ json: { ...challenge, prompts: [{ text: 'Enter OTP', echo: true }] } })
    return route.fulfill({ json: [] })
  })
  await localAuth(page, { userId: 'owner' })
})

test('returns to the requested SSH challenge after local sign-in', async ({ page }) => {
  await localAuth(page, { authenticated: false })
  await page.route('**/api/v1/auth/sign-in', (route) =>
    route.fulfill({ json: { user: { id: 'owner' } } }),
  )
  const path = '/ssh-verification#connection=' + id
  await page.goto(path)
  await expect(page).toHaveURL(/\/login\?redirect=/)
  await localAuth(page, { userId: 'owner' })
  await page.getByRole('textbox', { name: 'Username' }).fill('admin')
  await page.locator('input[type=password]').fill('ValidPass123!')
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page).toHaveURL(path)
  await expect(page.getByLabel('Enter OTP')).toHaveValue('')
})

test('opens only the matching challenge and submits the answer explicitly', async ({ page }) => {
  let sent = false
  await page.route('**/ssh-challenges/' + id + '/answer', (route) => {
    expect(route.request().postDataJSON()).toEqual({ round: 1, answers: ['test-code'] })
    expect(route.request().headers()['x-csrf-token']).toEqual('fixture-csrf-token')
    sent = true
    return route.fulfill({ status: 204 })
  })
  await page.goto('/ssh-verification#connection=' + id)
  await expect(page.getByLabel('Enter OTP')).toHaveAttribute('type', 'password')
  await expect(page.getByText('Dev laptop', { exact: true })).toBeVisible()
  await expect(page.getByText('Web 01', { exact: true })).toBeVisible()
  await page.setViewportSize({ width: 390, height: 844 })
  expect(await page.evaluate(() => document.querySelector('main')!.scrollWidth <= 390)).toBe(true)
  await page.getByLabel('Enter OTP').fill('test-code')
  expect(sent).toBe(false)
  await page.getByRole('button', { name: 'Submit answers' }).click()
  await expect.poll(() => sent).toBe(true)
})

test('makes a human-only terminal available after verification and sends raw PTY bytes', async ({
  page,
}) => {
  const input: string[] = []
  const sizes: string[] = []
  let disconnected = false
  await page.routeWebSocket('**/ssh-menu/' + id, (ws) => {
    ws.send(JSON.stringify({ status: 'connecting' }))
    ws.onMessage((data) => {
      if (typeof data === 'string') sizes.push(data)
      else input.push(data.toString())
    })
    ws.onClose(() => {
      disconnected = true
    })
    ws.send(JSON.stringify({ status: 'ready' }))
    ws.send(Buffer.from('Asset menu'))
  })
  await page.goto('/applications')
  await expect(
    page.getByRole('button', { name: 'Copy connection command for Personal bastion' }),
  ).toHaveCount(0)
  await page.getByRole('button', { name: 'Open terminal' }).click()
  await expect(page.locator('.xterm-rows')).toContainText('Asset menu')
  await expect.poll(() => sizes.length).toBeGreaterThan(0)
  await page.keyboard.type('demo')
  await expect.poll(() => input.join('')).toContain('demo')
  await page.getByRole('button', { name: 'Disconnect' }).click()
  await expect.poll(() => disconnected).toBe(true)
})

test('creates a JumpServer inventory without a target and verifies the login separately', async ({
  page,
}) => {
  let sent = false
  const config = {
    host: 'jump.example.test',
    port: 2222,
    user: 'dev',
    profile: 'jumpserver',
    interactive_auth: 'require_input',
    interactive_timeout_seconds: 120,
    jumpserver: { mode: 'inventory' },
  }
  const detail = {
    ...summary,
    id: 'fixed',
    jumpserver_mode: 'inventory',
    config,
    credential_bindings: {},
    connection_state: { state: 'draft' },
  }
  await page.route('**/applications/ssh-host-key', (r) =>
    r.fulfill({ json: { fingerprint: challenge.host_key_sha256 } }),
  )
  await page.route('**/workspaces/ws-owner/applications', (r) => {
    if (r.request().method() !== 'POST') return r.fallback()
    expect(r.request().postDataJSON()).toMatchObject({ type_id: 'ssh-tunnel', config })
    return r.fulfill({ json: detail })
  })
  await page.route('**/applications/fixed/ssh-checks', (r) =>
    r.fulfill({ status: 202, json: { check_id: id, status: 'pending' } }),
  )
  await page.route('**/applications/fixed/ssh-checks/' + id, (r) =>
    r.fulfill({ json: { check_id: id, status: sent ? 'succeeded' : 'pending', challenge_id: id } }),
  )
  await page.route('**/applications/fixed', (r) =>
    r.fulfill({
      json: { ...detail, connection_state: { state: 'connected', checked_config_version: 1 } },
    }),
  )
  await page.route('**/ssh-challenges/' + id + '/answer', (r) => {
    sent = true
    return r.fulfill({ status: 204 })
  })
  await page.goto('/applications/new')
  await page.getByRole('tab', { name: 'JumpServer' }).click()
  await page.getByLabel('Application name').fill('Managed inventory')
  await page.getByLabel('Host', { exact: false }).first().fill(config.host)
  await page.getByLabel('JumpServer username').fill(config.user)
  await page.locator('[data-inline-password]').fill('test-password')
  await expect(page.getByLabel('Asset UUID')).toHaveCount(0)
  await expect(page.getByLabel('Asset account')).toHaveCount(0)
  await expect(page.locator('[data-ssh-mode]')).toHaveCount(0)
  await page.getByRole('button', { name: 'Save and connect' }).click()
  const dialog = page.getByRole('dialog', { name: 'Verify SSH connection' })
  await dialog.getByLabel('Enter OTP').fill('test-code')
  await dialog.getByRole('button', { name: 'Submit answers' }).click()
  await expect(page).toHaveURL(/\/applications(?:\?|$)/)
  expect(sent).toBe(true)
})

test('does not create inventory on a legacy gateway or upgrade an existing direct application', async ({
  page,
}) => {
  const legacy = structuredClone(type)
  legacy.declaration.config_schema.properties.jumpserver.properties.mode.enum = ['menu', 'direct']
  await page.route('**/application-types', (r) => r.fulfill({ json: [legacy] }))
  await page.goto('/applications/new')
  await expect(page.getByLabel('Application name')).toBeVisible()
  await expect(page.getByRole('tab', { name: 'JumpServer' })).toHaveCount(0)
  const direct = { ...summary, jumpserver_mode: 'direct' }
  await page.route('**/workspaces/ws-owner/applications', (r) => r.fulfill({ json: [direct] }))
  await page.route('**/workspaces/ws-owner/applications/ssh-menu', (r) =>
    r.fulfill({
      json: {
        ...inventoryDetail,
        ...direct,
        application_type: legacy,
        config: {
          ...inventoryDetail.config,
          jumpserver: { mode: 'direct', asset_id: id, account: 'deploy' },
        },
        connection_state: inventoryDetail.connection_state,
      },
    }),
  )
  await page.goto('/applications')
  await page.getByRole('button', { name: 'More actions for Personal bastion' }).click()
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  await expect(page.getByLabel('Asset UUID')).toHaveValue(id)
  await expect(page.getByLabel('Asset account')).toHaveValue('deploy')
  await expect(page.getByRole('button', { name: 'Manage assets' })).toHaveCount(0)
})

const inventory = { ...summary, jumpserver_mode: 'inventory' }
const inventoryDetail = {
  ...inventory,
  application_type: type,
  config: {
    profile: 'jumpserver',
    jumpserver: { mode: 'inventory' },
    host: challenge.host,
    user: 'dev',
    port: 2222,
    interactive_auth: 'require_input',
    ssh_reuse: true,
  },
  credential_bindings: {},
  connection_state: { state: 'connected', checked_config_version: 1 },
}
const assetsUrl = '**/workspaces/ws-owner/applications/ssh-menu/assets'
const organizations = [
  { id: '00000000-0000-0000-0000-000000000002', name: 'Default' },
  { id: '70464a90-4a06-4880-9253-aa50cad60b31', name: 'Production' },
]
test.describe('JumpServer inventory', () => {
  test.beforeEach(async ({ page }) => {
    await page.route('**/workspaces/ws-owner/applications', (r) => r.fulfill({ json: [inventory] }))
    await page.route('**/workspaces/ws-owner/applications/ssh-menu', (r) =>
      r.fulfill({ json: inventoryDetail }),
    )
  })

  test('filters JumpServer folders by organization and checks all paths before granting access', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1033, height: 858 })
    const asset = {
      id: 'east',
      asset_id: id,
      name: 'API',
      address: '10.0.0.1',
      group: 'Batch',
      account: 'ops',
      agent_allowed: false,
      favorite: false,
      synced: true,
      org_name: 'East',
      node_paths: ['/Prod/API', '/Prod/Web'],
    }
    const assets = [
      asset,
      { ...asset, id: 'dev', name: 'Tester', account: 'dev', node_paths: ['/Dev/API'] },
      {
        ...asset,
        id: 'west',
        name: 'West API',
        org_name: 'West',
        group: '',
        node_paths: ['/Prod/API'],
      },
      { ...asset, id: 'legacy', name: 'Legacy', org_name: undefined, node_paths: undefined },
    ]
    await page.route(assetsUrl, (r) => r.fulfill({ json: { assets, sync: { connected: false } } }))
    await page.goto('/applications/ssh-menu/assets')
    const button = (name: string) => page.getByRole('button', { name, exact: true })
    await button('JumpServer folders').click()
    await expect(button('East · /Prod')).toContainText('1')
    await button('Expand East · /Prod').click()
    await button('East · /Prod/API').click()
    await expect(page.getByText('Tester', { exact: true })).toHaveCount(0)
    await expect(page.getByText('West API', { exact: true })).toHaveCount(0)
    await page.getByLabel('Select page').check()
    await button('Allow Agent access').click()
    const dialog = page.getByRole('dialog')
    await expect(dialog.getByText('East · /Prod/API')).toBeVisible()
    await expect(dialog.getByText('East · /Prod/Web')).toBeVisible()
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await button('East · /Prod').click()
    await expect(page.getByLabel('Select page')).not.toBeChecked()
    await button('Collapse East · /Prod').click()
    await expect(button('East · /Prod/API')).toHaveCount(0)
    await button('Group').click()
    await page.getByRole('option', { name: 'Batch' }).click()
    await expect(button('Favorite API')).toBeVisible()
    await expect(button('Favorite Tester')).toHaveCount(0)
    await button('No folder').click()
    await expect(button('Favorite Legacy')).toBeVisible()
    await expect(button('Favorite API')).toHaveCount(0)
    await button('Clear folder filter').click()
    const search = page.getByRole('searchbox', { name: 'Search assets' })
    await search.fill('west')
    await expect(page.getByText('No matching assets')).toBeVisible()
    await button('Clear filters').click()
    await search.fill('east')
    await expect(button('Favorite Tester')).toBeVisible()
    await expect(button('Favorite West API')).toHaveCount(0)
    await search.fill('/DEV/api')
    await expect(button('Favorite Tester')).toBeVisible()
    await expect(button('Favorite API')).toHaveCount(0)
    await search.clear()
    await page.setViewportSize({ width: 390, height: 844 })
    await button('West · /Prod').click()
    await expect(button('Favorite West API')).toBeVisible()
    await expect(button('Favorite API')).toHaveCount(0)
    await button('JumpServer folders').click()
    await expect(button('West · /Prod')).toBeHidden()
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390)
    await page.setViewportSize({ width: 1600, height: 900 })
    await page.reload()
    await expect(button('West · /Prod')).toBeVisible()
    await button('West · /Prod').click()
    await page.getByLabel('Select page').check()
    assets[2].node_paths = ['/QA/API']
    await button('Refresh').click()
    await expect(button('West · /QA')).toBeVisible()
    await expect(button('Clear folder filter')).toHaveCount(0)
    await expect(page.getByLabel('Select page')).not.toBeChecked()
    await expect(button('Favorite Tester')).toBeVisible()
  })

  test('syncs with rotated SMS and approval challenges, then disables obsolete assets', async ({
    page,
  }) => {
    let connected = false
    let synced = false
    const site = 'https://jump.example.test:8443'
    const ca = '-----BEGIN CERTIFICATE-----\nVEILWAY\n-----END CERTIFICATE-----'
    const actions: string[] = []
    const asset = {
      id: 'old',
      asset_id: id,
      name: 'Retired',
      address: '10.0.0.1',
      group: '',
      account: 'ops',
      agent_allowed: true,
      favorite: false,
      synced: true,
      unavailable: true,
    }
    await page.route(assetsUrl, (r) =>
      r.fulfill({
        json: {
          assets: synced
            ? [
                asset,
                {
                  ...asset,
                  id: 'new',
                  name: 'Web 11',
                  account: 'dev',
                  agent_allowed: false,
                  unavailable: false,
                },
              ]
            : [],
          sync: {
            connected,
            ...(connected
              ? { base_url: site, auto_refresh: true, last_synced_at: 1700000000 }
              : {}),
          },
        },
      }),
    )
    await page.route(assetsUrl + '/sync', (r) => {
      const req = r.request()
      expect(req.headers()['x-csrf-token']).toBe('fixture-csrf-token')
      expect(new URL(req.url()).search).toBe('')
      const payload = req.postDataJSON()
      expect(payload.config_version).toBe(1)
      actions.push(payload.action)
      switch (payload.action) {
        case 'login':
          expect(payload).toEqual({
            action: 'login',
            config_version: 1,
            base_url: site,
            auto_refresh: true,
            ca_pem: ca,
            password: 'fixture-web',
          })
          return r.fulfill({
            json: { status: 'mfa', methods: ['otp', 'sms', 'email'], challenge_id: 'first' },
          })
        case 'send_code':
          expect(payload).toEqual({
            action: 'send_code',
            config_version: 1,
            method: 'sms',
            challenge_id: 'first',
          })
          return r.fulfill({
            json: { status: 'mfa', methods: ['otp', 'sms', 'email'], challenge_id: 'sent' },
          })
        case 'verify':
          expect(payload).toEqual({
            action: 'verify',
            config_version: 1,
            method: 'sms',
            challenge_id: 'sent',
            code: 'fixture-code',
          })
          return r.fulfill({ json: { status: 'approval', challenge_id: 'approval1' } })
        case 'approval':
          if (actions.length === 4) {
            expect(payload.challenge_id).toBe('approval1')
            return r.fulfill({ json: { status: 'approval', challenge_id: 'approval2' } })
          }
          expect(payload.challenge_id).toBe('approval2')
          connected = synced = true
          return r.fulfill({
            json: { status: 'synced', total: 1, added: 1, updated: 0, unavailable: 1, skipped: 0 },
          })
        case 'disconnect':
          connected = false
          return r.fulfill({ json: { status: 'disconnected' } })
        default:
          throw new Error('Unexpected request')
      }
    })
    await page.goto('/applications/ssh-menu/assets')
    const dialog = page.getByRole('dialog')
    await page.getByRole('button', { name: 'Sync all assets' }).click()
    await expect(dialog.getByLabel('JumpServer username')).toHaveValue('dev')
    await expect(dialog.getByLabel('JumpServer username')).toHaveAttribute('readonly', '')
    const url = dialog.getByLabel('JumpServer website')
    await expect(url).toHaveValue('https://jump.example.test')
    await url.fill(site)
    await dialog.getByText('Private CA certificate (optional)').click()
    await dialog.getByLabel('CA certificate (PEM)').fill(ca)
    const password = dialog.getByLabel('JumpServer web password')
    await expect(password).toHaveValue('')
    await password.fill('fixture-web')
    await dialog.getByRole('button', { name: 'Sign in and sync' }).click()
    await expect(dialog.getByLabel('Verification code')).toHaveValue('')
    await expect(dialog.getByRole('button', { name: 'Send code' })).toHaveCount(0)
    await dialog.getByRole('button', { name: 'Verification method' }).click()
    await dialog.getByRole('option', { name: 'Text message' }).click()
    await dialog.getByRole('button', { name: 'Send code' }).click()
    await expect(dialog.getByText('Code sent.')).toBeVisible()
    await dialog.getByLabel('Verification code').fill('fixture-code')
    await dialog.getByRole('button', { name: 'Verify and sync' }).click()
    await dialog.getByRole('button', { name: 'Check approval' }).click()
    await dialog.getByRole('button', { name: 'Check approval' }).click()
    await expect(page.getByText(/1 added, 0 updated/)).toBeVisible()
    await expect(page.getByRole('button', { name: 'Connect to Retired · ops' })).toBeDisabled()
    await expect(page.getByRole('button', { name: 'Copy command' })).toHaveCount(0)
    await page.getByLabel('Select page').check()
    await expect(page.getByText('Deselect unavailable assets to allow Agent access.')).toBeVisible()
    await expect(page.getByRole('button', { name: 'Allow Agent access' })).toBeDisabled()
    await page.getByRole('button', { name: 'Disconnect sync' }).click()
    await expect(page.getByText('JumpServer sync disconnected.')).toBeVisible()
    expect(actions).toEqual(['login', 'send_code', 'verify', 'approval', 'approval', 'disconnect'])
    expect(
      await page.evaluate(
        () => JSON.stringify({ ...localStorage, ...sessionStorage }) + location.href,
      ),
    ).not.toMatch(/fixture-web|fixture-code/)
  })

  test('requires fresh consent for each HTTP login and never sends a CA or requests auto-refresh', async ({
    page,
  }) => {
    const site = 'http://10.0.0.2:8080'
    const actions: string[] = []
    await page.route(assetsUrl, (r) =>
      r.fulfill({ json: { assets: [], sync: { connected: false } } }),
    )
    await page.route(assetsUrl + '/sync', (r) => {
      const body = r.request().postDataJSON()
      actions.push(body.action)
      const expected = {
        config_version: 1,
        base_url: site,
        auto_refresh: false,
        allow_insecure_http: true,
      }
      if (body.action === 'token') {
        expect(body).toEqual({ ...expected, action: 'token', token: 'fixture-token' })
        return r.fulfill({
          status: 403,
          json: { error: { message: 'JumpServer HTTP sync requires a private network address' } },
        })
      }
      if (body.action === 'login') {
        expect(body).toEqual({ ...expected, action: 'login', password: 'fixture-web' })
        return r.fulfill({ json: { status: 'mfa', challenge_id: 'http-mfa', methods: ['otp'] } })
      }
      if (body.action === 'verify') {
        expect(body).toEqual({
          action: 'verify',
          config_version: 1,
          method: 'otp',
          challenge_id: 'http-mfa',
          code: 'fixture-code',
        })
        return r.fulfill({
          json: { status: 'organization', challenge_id: 'http-org', organizations },
        })
      }
      expect(body).toEqual({
        action: 'select_organization',
        config_version: 1,
        challenge_id: 'http-org',
        organization_id: organizations[1].id,
      })
      return r.fulfill({
        json: {
          status: 'synced',
          organization: organizations[1],
          upstream_total: 2,
          total: 1,
          added: 1,
          updated: 0,
          unavailable: 0,
          skipped: 1,
        },
      })
    })
    await page.goto('/applications/ssh-menu/assets')
    await page.getByRole('button', { name: 'Sync all assets' }).click()
    const dialog = page.getByRole('dialog')
    const url = dialog.getByLabel('JumpServer website')
    const submit = dialog.getByRole('button', { name: 'Sign in and sync' })
    const consent = dialog.getByRole('checkbox', { name: /I accept the risk/ })
    const ca = dialog.getByLabel('CA certificate (PEM)')
    const automatic = dialog.getByRole('checkbox', { name: 'Refresh assets when I open this page' })
    await expect(url).toHaveValue('https://jump.example.test')
    await expect(automatic).toBeChecked()
    await dialog.getByText('Private CA certificate (optional)').click()
    await ca.fill('-----BEGIN CERTIFICATE-----\nfixture-ca')
    await url.fill('http://10.0.0.1:8080')
    await expect(dialog.getByRole('alert')).toContainText('in plain text')
    await expect(ca).toHaveCount(0)
    await expect(automatic).toHaveCount(0)
    await expect(submit).toBeDisabled()
    await consent.check()
    await expect(submit).toBeEnabled()
    await url.fill(site)
    await expect(consent).not.toBeChecked()
    await consent.check()
    await dialog.getByRole('button', { name: 'Sign-in method' }).click()
    await dialog.getByRole('option', { name: 'Bearer token' }).click()
    await expect(consent).not.toBeChecked()
    await expect(submit).toBeDisabled()
    expect(actions).toEqual([])
    await consent.check()
    await dialog.getByLabel('Personal Bearer token').fill('fixture-token')
    await submit.click()
    await expect(
      dialog.getByText('JumpServer HTTP sync requires a private network address'),
    ).toBeVisible()
    await expect(consent).not.toBeChecked()
    await expect(submit).toBeDisabled()
    await url.fill('https://jump.example.test')
    await expect(ca).toHaveValue('')
    await expect(automatic).toBeChecked()
    await url.fill(site)
    await dialog.getByRole('button', { name: 'Sign-in method' }).click()
    await dialog.getByRole('option', { name: 'Web password' }).click()
    await consent.check()
    await dialog.getByLabel('JumpServer web password').fill('fixture-web')
    await submit.click()
    await dialog.getByLabel('Verification code').fill('fixture-code')
    await expect(consent).toHaveCount(0)
    await expect(dialog.getByRole('alert')).toContainText('in plain text')
    await dialog.getByRole('button', { name: 'Verify and sync' }).click()
    const select = dialog.getByRole('button', { name: 'Sync selected organization' })
    await expect(select).toBeDisabled()
    await expect(dialog.getByRole('radio', { checked: true })).toHaveCount(0)
    await expect(dialog.getByText(/top left of your JumpServer workbench/)).toBeVisible()
    await expect(dialog.locator('input[type=password]')).toHaveCount(0)
    await expect(consent).toHaveCount(0)
    await dialog.getByRole('radio', { name: 'Production' }).check()
    await select.click()
    await expect(page.getByText('Organization · Production')).toBeVisible()
    await expect(page.getByText('JumpServer returned 2 assets.')).toBeVisible()
    await expect(page.getByText(/1 added, 0 updated/)).toBeVisible()
    expect(actions).toEqual(['token', 'login', 'verify', 'select_organization'])
    await page.getByRole('button', { name: 'Sync all assets' }).click()
    await expect(url).toHaveValue('https://jump.example.test')
    await url.fill(site)
    await expect(consent).not.toBeChecked()
  })

  test('cancels a pending organization selection and reports an empty workbench after the next sign-in', async ({
    page,
  }) => {
    const posts: string[] = []
    await page.route(assetsUrl, (r) =>
      r.fulfill({ json: { assets: [], sync: { connected: false } } }),
    )
    await page.route(assetsUrl + '/sync', (r) => {
      const body = r.request().postDataJSON()
      posts.push(body.action)
      if (body.action === 'token')
        return r.fulfill({
          json: { status: 'organization', challenge_id: 'org' + posts.length, organizations },
        })
      if (body.action === 'disconnect') {
        expect(body).toEqual({ action: 'disconnect', config_version: 1 })
        return r.fulfill({ json: { status: 'disconnected' } })
      }
      expect(body).toEqual({
        action: 'select_organization',
        challenge_id: 'org3',
        organization_id: organizations[0].id,
        config_version: 1,
      })
      return r.fulfill({
        json: {
          status: 'synced',
          organization: organizations[0],
          upstream_total: 0,
          total: 0,
          added: 0,
          updated: 0,
          unavailable: 0,
          skipped: 0,
        },
      })
    })
    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto('/applications/ssh-menu/assets')
    const dialog = page.getByRole('dialog')
    const choose = dialog.getByRole('button', { name: 'Sync selected organization' })
    const signIn = async () => {
      await page.getByRole('button', { name: 'Sync all assets' }).click()
      await dialog.getByRole('button', { name: 'Sign-in method' }).click()
      await dialog.getByRole('option', { name: 'Bearer token' }).click()
      await dialog.getByRole('checkbox').uncheck()
      await dialog.getByLabel('Personal Bearer token').fill('fixture-token')
      await dialog.getByRole('button', { name: 'Sign in and sync' }).click()
      await expect(choose).toBeDisabled()
      await expect(dialog.getByRole('radio', { checked: true })).toHaveCount(0)
      await expect(dialog.locator('input[type=password]')).toHaveCount(0)
    }
    await signIn()
    await dialog.getByRole('radio', { name: 'Production' }).check()
    await expect(choose).toBeEnabled()
    expect(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true)
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await expect(page.getByText('JumpServer sync disconnected.')).toBeVisible()
    await signIn()
    await dialog.getByRole('radio', { name: 'Default' }).check()
    await choose.click()
    await expect(page.getByText('Organization · Default')).toBeVisible()
    await expect(page.getByText('JumpServer returned 0 assets.')).toBeVisible()
    await expect(page.getByText(/Check the organization and your asset permissions/)).toBeVisible()
    expect(posts).toEqual(['token', 'disconnect', 'token', 'select_organization'])
    expect(
      await page.evaluate(
        () => JSON.stringify({ ...localStorage, ...sessionStorage }) + location.href,
      ),
    ).not.toMatch(/fixture-token|org3/)
  })

  test('supports one-time Bearer login without copying errors or retrying credentials', async ({
    page,
  }) => {
    const posts: string[] = []
    await page.route(assetsUrl, (r) =>
      r.fulfill({ json: { assets: [], sync: { connected: false } } }),
    )
    await page.route(assetsUrl + '/sync', (r) => {
      const payload = r.request().postDataJSON()
      posts.push(payload.action)
      if (payload.action === 'token') {
        expect(payload).toEqual({
          action: 'token',
          config_version: 1,
          token: 'fixture-token',
          base_url: 'https://jump.example.test',
          auto_refresh: false,
        })
        return r.fulfill({ status: 403, json: { error: { message: 'fixture-token' } } })
      }
      if (payload.action === 'login')
        return r.fulfill({ json: { status: 'mfa', challenge_id: 'cancel', methods: ['otp'] } })
      return r.fulfill({ json: { status: 'disconnected' } })
    })
    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto('/applications/ssh-menu/assets')
    await page.getByRole('button', { name: 'Sync from JumpServer' }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByRole('button', { name: 'Sign-in method' }).click()
    await dialog.getByRole('option', { name: 'Bearer token' }).click()
    const token = dialog.getByLabel('Personal Bearer token')
    await expect(token).toHaveAttribute('type', 'password')
    await dialog.getByRole('checkbox').uncheck()
    await token.fill('Bearer fixture-token')
    await dialog.getByRole('button', { name: 'Sign in and sync' }).click()
    await expect(dialog.getByRole('alert')).toContainText('Could not confirm the sync result.')
    await expect(dialog.getByRole('alert')).not.toContainText('fixture-token')
    await expect(token).toHaveValue('')
    await dialog.getByRole('button', { name: 'Sign-in method' }).click()
    await dialog.getByRole('option', { name: 'Web password' }).click()
    await dialog.getByLabel('JumpServer web password').fill('fixture-web')
    await dialog.getByRole('button', { name: 'Sign in and sync' }).click()
    await expect(dialog.getByLabel('Verification code')).toBeVisible()
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await expect(page.getByText('JumpServer sync disconnected.')).toBeVisible()
    expect(posts).toEqual(['token', 'login', 'disconnect'])
    await page.getByRole('button', { name: 'Sync all assets' }).click()
    await expect(dialog.getByLabel('JumpServer web password')).toHaveValue('')
    expect(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true)
    await expect(dialog.getByRole('checkbox')).toBeChecked()
  })

  test('manages hundreds of assets with scoped selection, explicit authorization and account filters', async ({
    page,
  }) => {
    let assets = Array.from({ length: 243 }, (_, i) => ({
      id: '11111111-1111-1111-1111-' + String(i).padStart(12, '0'),
      asset_id: '22222222-2222-2222-2222-' + String(i).padStart(12, '0'),
      name: 'Web ' + (i + 1),
      account: i === 242 ? 'tester' : 'deploy',
      address: '10.0.0.' + (i + 1),
      group: i < 2 ? 'QA' : 'Production',
      agent_allowed: false,
      favorite: false,
      last_used_at: i === 4 ? 1700000000 : null,
    }))
    await page.route(assetsUrl, (r) => {
      const req = r.request()
      if (req.method() === 'GET') return r.fulfill({ json: { assets } })
      expect(req.headers()['x-csrf-token']).toBe('fixture-csrf-token')
      const { ids, ...patch } = req.postDataJSON()
      if (req.method() === 'DELETE') assets = assets.filter((a) => !ids.includes(a.id))
      else {
        expect(Object.keys(patch)).toHaveLength(1)
        assets = assets.map((a) => (ids.includes(a.id) ? { ...a, ...patch } : a))
      }
      return r.fulfill({ status: 204 })
    })
    await page.goto('/applications')
    await page.getByRole('button', { name: 'Manage assets' }).click()
    await expect(page).toHaveURL('/applications/ssh-menu/assets')
    await expect(page.getByText('Web 1', { exact: true })).toBeVisible()
    const named = (name: string) => page.getByRole('button', { name, exact: true })
    const confirm = async (name: string) => {
      await named(name).click()
      await page.getByRole('dialog').getByRole('button', { name, exact: true }).click()
      await expect(page.getByRole('dialog')).toHaveCount(0)
    }
    await named('Next page').click()
    await expect(page.getByText('Web 21', { exact: true })).toBeVisible()
    const search = page.getByRole('searchbox', { name: 'Search assets' })
    await search.fill('tester')
    await expect(page.getByText('Web 243', { exact: true })).toBeVisible()
    await search.fill('10.0.0.24')
    await expect(page.getByText('Web 241', { exact: true })).toBeVisible()
    await search.clear()
    await named('Recent').click()
    await expect(page.getByText('Web 5', { exact: true })).toBeVisible()
    await named('Favorite Web 5').click()
    await expect(named('Favorite Web 5')).toHaveAttribute('aria-pressed', 'true')
    await named('Favorites').click()
    await expect(page.getByText('Web 5', { exact: true })).toBeVisible()
    await page.getByRole('button', { name: /All assets/ }).click()
    await named('Group').click()
    await page.getByRole('option', { name: 'QA' }).click()
    const selectPage = page.getByLabel('Select page')
    await selectPage.check()
    await expect(page.getByText('2 selected')).toBeVisible()
    await confirm('Allow Agent access')
    await expect(named('Copy command')).toHaveCount(2)
    expect(assets.filter((a) => a.agent_allowed)).toHaveLength(2)
    await named('Agent access').click()
    await page.getByRole('option', { name: 'Agent allowed' }).click()
    await selectPage.check()
    await confirm('Revoke Agent access')
    await expect(page.getByText('No matching assets')).toBeVisible()
    await named('Clear filters').click()
    await search.fill('Web 243')
    await selectPage.check()
    await named('Move to group').click()
    await page.getByRole('dialog').getByLabel('Group', { exact: true }).fill('Dev')
    await page
      .getByRole('dialog')
      .getByRole('button', { name: 'Move to group', exact: true })
      .click()
    await expect(page.locator('.asset-info').filter({ hasText: 'Dev' })).toBeVisible()
    await selectPage.check()
    await named('Delete').click()
    await page
      .getByRole('dialog')
      .getByRole('button', { name: 'Delete assets', exact: true })
      .click()
    await expect(page.getByText('No matching assets')).toBeVisible()
    await named('Clear filters').click()
    await named('Connection settings').click()
    await expect(page.getByLabel('JumpServer username')).toHaveValue('dev')
    await expect(page.getByLabel('Asset UUID')).toHaveCount(0)
    await page.keyboard.press('Escape')
    await expect(page.getByRole('dialog')).toHaveCount(0)
  })

  test('imports CSV and adds a personal asset without granting access, then opens its own PTY', async ({
    page,
  }) => {
    const assets: Record<string, unknown>[] = []
    const record = 'aaaaaaaa-1111-1111-1111-111111111111'
    await page.route(assetsUrl, (r) => {
      if (r.request().method() === 'GET') return r.fulfill({ json: { assets } })
      const [asset] = r.request().postDataJSON().assets
      expect(asset).not.toHaveProperty('agent_allowed')
      assets.push({
        ...asset,
        id: assets.length ? record : 'other',
        agent_allowed: false,
        favorite: false,
      })
      return r.fulfill({ status: 204 })
    })
    await page.route('**/ssh-menu/ssh-menu', (r) => {
      expect(r.request().postDataJSON()).toEqual({ asset: record })
      return r.fulfill({ json: { connection_id: id } })
    })
    await page.routeWebSocket('**/ssh-menu/' + id, (ws) => {
      ws.send(JSON.stringify({ status: 'ready' }))
      ws.send(Buffer.from('Asset ready'))
    })
    await page.goto('/applications/ssh-menu/assets')
    const dialog = page.getByRole('dialog')
    await page.getByRole('button', { name: 'Import CSV', exact: true }).click()
    await expect(dialog.getByText('Download template')).toHaveAttribute(
      'download',
      'jumpserver-assets.csv',
    )
    await dialog
      .getByLabel('Paste CSV')
      .fill('asset_id,account,name,address,group\n' + id + ',test,Web 03,10.0.0.3,Demo')
    await dialog.getByRole('button', { name: 'Import CSV', exact: true }).click()
    await expect(page.getByText('Web 03', { exact: true })).toBeVisible()
    await page.getByRole('button', { name: 'Add asset', exact: true }).click()
    await dialog.getByLabel('Asset UUID').fill(id)
    await dialog.getByLabel('Asset name').fill('Live 01')
    await dialog.getByLabel('Asset account').fill('deploy')
    await dialog.getByRole('button', { name: 'Add asset', exact: true }).click()
    await expect(page.getByText('Personal only')).toHaveCount(2)
    await page.getByRole('button', { name: 'Connect to Live 01 · deploy' }).click()
    await expect(page.locator('.xterm-rows')).toContainText('Asset ready')
    await page.getByRole('button', { name: 'Disconnect' }).click()
    await page.setViewportSize({ width: 390, height: 844 })
    await expect(page.getByText('Live 01', { exact: true })).toBeVisible()
    expect(await page.evaluate(() => document.querySelector('main')!.scrollWidth <= 390)).toBe(true)
  })
})

test('binds TOTP separately from SSH login and requires explicit automatic submission', async ({
  page,
}) => {
  const credential = {
    id: 'totp-demo',
    name: 'Demo authenticator',
    kind: 'totp',
    material_owner_id: 'owner',
    enabled: true,
  }
  const definition = structuredClone(type)
  definition.declaration.credential_slots.push({
    alias: 'totp',
    accepted_kinds: ['totp'],
    required: false,
  })
  Object.assign(definition.declaration.config_schema.properties, {
    totp_mode: { type: 'string', enum: ['manual', 'confirm', 'auto'] },
  })
  await page.route('**/application-types', (r) => r.fulfill({ json: [definition] }))
  await page.route('**/workspaces/ws-owner/credentials', (r) => r.fulfill({ json: [credential] }))
  await page.route('**/applications/ssh-host-key', (r) =>
    r.fulfill({ json: { fingerprint: challenge.host_key_sha256 } }),
  )
  let saved = false
  await page.route('**/workspaces/ws-owner/applications', (r) => {
    if (r.request().method() !== 'POST') return r.fallback()
    const body = r.request().postDataJSON()
    expect(body.config).toMatchObject({
      profile: 'jumpserver',
      totp_mode: 'auto',
      interactive_auth: 'if_requested',
    })
    expect(body.credential_bindings).toEqual({ totp: 'cred_totp-demo' })
    expect(body.inline_credentials).toEqual({
      primary: expect.objectContaining({ type: 'password' }),
    })
    expect(JSON.stringify(body.config)).not.toContain('totp-demo')
    saved = true
    return r.fulfill({ json: { ...inventoryDetail, config: body.config } })
  })
  await page.goto('/applications/new')
  await page.getByRole('tab', { name: 'JumpServer' }).click()
  await page.getByLabel('Application name').fill('Demo')
  await page.getByLabel('Host', { exact: false }).first().fill(challenge.host)
  await page.getByLabel('JumpServer username').fill('dev')
  await page.locator('[data-inline-password]').fill('test-password')
  const selector = page.getByRole('button', { name: 'TOTP verification' })
  await expect(selector).toContainText('Enter manually')
  await selector.click()
  const auto = page.getByRole('option', { name: 'Generate and submit automatically' })
  await expect(auto).toBeDisabled()
  await page.keyboard.press('Escape')
  await page.getByRole('radio', { name: 'When requested' }).check()
  await selector.click()
  await auto.click()
  await page.getByRole('button', { name: 'TOTP credential' }).click()
  await page.getByRole('option', { name: credential.name }).click()
  await page.getByRole('radio', { name: 'Require an answer' }).check()
  await expect(selector).toContainText('Generate and confirm')
  await page.getByRole('radio', { name: 'When requested' }).check()
  await selector.click()
  await auto.click()
  await page.getByRole('button', { name: 'Save draft' }).click()
  await expect.poll(() => saved).toBe(true)
})

test('retains an existing TOTP binding and clears it when changing the JumpServer account', async ({
  page,
}) => {
  const credential = {
    id: 'totp-demo',
    name: 'Demo authenticator',
    kind: 'totp',
    material_owner_id: 'owner',
    enabled: true,
  }
  await page.route('**/workspaces/ws-owner/credentials', (r) => r.fulfill({ json: [credential] }))
  await page.route('**/workspaces/ws-owner/applications', (r) => r.fulfill({ json: [inventory] }))
  await page.route('**/workspaces/ws-owner/applications/ssh-menu', (r) =>
    r.fulfill({
      json: {
        ...inventoryDetail,
        config: { ...inventoryDetail.config, totp_mode: 'confirm' },
        credential_bindings: {
          totp: { credential_ref: 'cred_totp-demo', kind: 'totp', inline: false },
        },
      },
    }),
  )
  await page.goto('/applications')
  await page.getByRole('button', { name: 'More actions for Personal bastion' }).click()
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  await expect(page.getByRole('button', { name: 'TOTP credential' })).toContainText(credential.name)
  await page.getByLabel('JumpServer username').fill('new-login')
  await expect(page.getByRole('button', { name: 'TOTP verification' })).toContainText(
    'Enter manually',
  )
  await expect(page.getByRole('button', { name: 'TOTP credential' })).toHaveCount(0)
})
