import { expect, test } from '@playwright/test'
import { localAuth } from './auth-fixture'

const credentialsUrl = '**/workspaces/ws-owner/credentials'
const assetsUrl = '**/workspaces/ws-owner/applications/bastion/assets'
const pageUrl = '/applications/bastion/assets'
const credential = {
  id: 'vault-record',
  name: 'Bastion read',
  kind: 'access_key',
  material_owner_id: 'owner',
  enabled: true,
}
const key = {
  type: 'access_key',
  id: 'fa587985-c597-4fa4-bd44-0e461bbfe372',
  secret: 'fixture-secret',
}
const organization = { id: 'operations', name: 'Operations' }
const schedule = {
  id: 'schedule-1',
  base_url: 'http://10.0.0.1',
  organization,
  credential_id: credential.id,
  credential_name: credential.name,
  interval_minutes: 15,
  last_synced_at: 1700000000,
  next_run_at: 1700000900,
  paused: false,
}
const result = {
  status: 'synced',
  organization,
  total: 1,
  added: 1,
  updated: 0,
  skipped: 0,
  unavailable: 0,
}

test.beforeEach(async ({ page }) => {
  await page.route('**/api/v1/**', (route) => {
    const path = new URL(route.request().url()).pathname
    if (path.endsWith('/workspaces'))
      return route.fulfill({
        json: [{ id: 'personal', slug: 'ws-owner', role: 'owner', display_name: 'Dev' }],
      })
    if (path.endsWith('/applications/bastion'))
      return route.fulfill({
        json: {
          id: 'bastion',
          name: 'Bastion',
          type_id: 'ssh-tunnel',
          owner_user_id: 'owner',
          config_version: 1,
          policy: { enabled: true },
          config: {
            profile: 'jumpserver',
            host: 'jump.example.test',
            user: 'dev',
            port: 2222,
            jumpserver: { mode: 'inventory' },
          },
          connection_state: { state: 'connected', checked_config_version: 1 },
        },
      })
    return route.fulfill({ json: [] })
  })
  await localAuth(page, { userId: 'owner' })
  await page.route(assetsUrl, (r) =>
    r.fulfill({ json: { assets: [], sync: { connected: false } } }),
  )
})

test('saves a new access key, schedules the selected organization, runs now and stops without resending secrets', async ({
  page,
}) => {
  let configured = false
  const actions: string[] = []
  await page.route(assetsUrl, (r) =>
    r.fulfill({
      json: { assets: [], sync: { connected: false, ...(configured && { schedule }) } },
    }),
  )
  await page.route(credentialsUrl, (r) => {
    if (r.request().method() === 'GET') return r.fulfill({ json: [] })
    expect(r.request().postDataJSON()).toEqual({
      name: credential.name,
      kind: 'access_key',
      data: key,
    })
    return r.fulfill({ json: credential, status: 201 })
  })
  await page.route(assetsUrl + '/sync', (r) => {
    const data = r.request().postDataJSON()
    actions.push(data.action)
    expect(JSON.stringify(data)).not.toContain(key.secret)
    expect(JSON.stringify(data)).not.toContain(key.id)
    switch (data.action) {
      case 'credential':
        expect(data).toEqual({
          action: 'credential',
          kind: 'access_key',
          config_version: 1,
          credential_id: credential.id,
          allow_insecure_http: true,
          allow_insecure_schedule: true,
          base_url: schedule.base_url,
          auto_refresh: false,
          interval_minutes: 15,
        })
        return r.fulfill({
          json: {
            status: 'organization',
            challenge_id: 'challenge',
            organizations: [{ id: 'default', name: 'Default' }, organization],
          },
        })
      case 'select_organization':
        expect(data).toEqual({
          action: 'select_organization',
          config_version: 1,
          challenge_id: 'challenge',
          organization_id: organization.id,
        })
        configured = true
        return r.fulfill({ json: result })
      case 'run_scheduled':
        expect(data).toEqual({
          action: 'run_scheduled',
          config_version: 1,
          schedule_id: schedule.id,
        })
        return r.fulfill({ json: result })
      case 'unschedule':
        expect(data).toEqual({ action: 'unschedule', config_version: 1, schedule_id: schedule.id })
        configured = false
        return r.fulfill({ json: { status: 'disconnected' } })
      default:
        throw new Error('Unexpected request')
    }
  })
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto(pageUrl)
  await page.getByRole('button', { name: 'Sync from JumpServer' }).click()
  const modal = page.getByRole('dialog', { name: 'Sync from JumpServer' })
  await modal.getByLabel('JumpServer website').fill(schedule.base_url)
  await modal.getByRole('button', { name: 'Sign-in method' }).click()
  await modal.getByRole('option', { name: 'Access key' }).click()
  await expect(modal.getByRole('button', { name: 'Sign in and sync' })).toBeDisabled()
  await modal.getByRole('button', { name: 'New credential' }).click()
  const editor = page.getByRole('dialog', { name: 'Create credential' })
  await editor.getByLabel('Credential name').fill(credential.name)
  await editor.getByLabel('Access key ID').fill(key.id)
  await editor.getByLabel('Access key Secret').fill(key.secret)
  await editor.getByRole('button', { name: 'Save and select' }).click()
  await expect(modal.getByRole('button', { name: 'Personal credential' })).toContainText(
    credential.name,
  )
  await expect(modal.locator('input[type=password]')).toHaveCount(0)
  const automatic = modal.getByRole('checkbox', { name: 'Sync automatically in the background' })
  await expect(automatic).not.toBeChecked()
  await modal.getByRole('checkbox', { name: /I accept the risk/ }).check()
  await automatic.check()
  await expect(modal.getByRole('alert')).toContainText('replay signed requests')
  const consent = modal.getByRole('checkbox', { name: /all scheduled syncs/ })
  await expect(consent).not.toBeChecked()
  const submit = modal.getByRole('button', { name: 'Sync and schedule' })
  const minutes = modal.getByLabel('Interval (minutes)')
  await expect(minutes).toHaveValue('30')
  await minutes.fill('4')
  await consent.check()
  await expect(submit).toBeDisabled()
  await minutes.fill('15')
  await expect(consent).not.toBeChecked()
  await expect(submit).toBeDisabled()
  await consent.check()
  expect(await modal.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true)
  await submit.click()
  const choose = modal.getByRole('button', { name: 'Sync selected organization' })
  await expect(choose).toBeDisabled()
  await expect(modal).toContainText('only this organization every 15 min')
  await modal.getByRole('radio', { name: 'Operations' }).check()
  await choose.click()
  await expect(page.getByText('Sync every 15 min')).toBeVisible()
  await page.reload()
  const status = page.getByRole('region', { name: 'Automatic sync' })
  await expect(status).toContainText(credential.name)
  await expect(status).toContainText('Operations')
  await expect(status).toContainText('Next sync')
  await status.getByRole('button', { name: 'Sync now' }).click()
  await expect(page.getByText(/1 added, 0 updated/)).toBeVisible()
  await status.getByRole('button', { name: 'Stop automatic sync' }).click()
  await expect(status).toHaveCount(0)
  await expect(page.getByText(/Automatic sync stopped/)).toBeVisible()
  expect(actions).toEqual(['credential', 'select_organization', 'run_scheduled', 'unschedule'])
  expect(
    await page.evaluate(
      () => JSON.stringify({ ...localStorage, ...sessionStorage }) + location.href,
    ),
  ).not.toMatch(/fixture-secret|fa587985/)
})

test('direct access key sync never saves a credential or enables a schedule', async ({ page }) => {
  const posts: string[] = []
  await page.route(credentialsUrl, (r) => {
    if (r.request().method() === 'POST') posts.push('create')
    return r.fulfill({ json: [] })
  })
  await page.route(assetsUrl + '/sync', (r) => {
    posts.push(r.request().postDataJSON().action)
    expect(r.request().postDataJSON()).toEqual({
      action: 'access_key',
      base_url: 'https://jump.example.test',
      config_version: 1,
      access_key_id: key.id,
      access_key_secret: key.secret,
    })
    return r.fulfill({ status: 400, json: { error: { message: key.secret } } })
  })
  await page.goto(pageUrl)
  await page.getByRole('button', { name: 'Sync all assets' }).click()
  const modal = page.getByRole('dialog')
  await modal.getByRole('button', { name: 'Sign-in method' }).click()
  await modal.getByRole('option', { name: 'Access key' }).click()
  await modal.getByRole('radio', { name: 'Enter directly' }).check()
  await expect(modal.getByRole('checkbox')).toHaveCount(0)
  const id = modal.getByLabel('Access key ID')
  const secret = modal.getByLabel('Access key Secret')
  await id.fill(key.id)
  await secret.fill(key.secret)
  await modal.getByRole('button', { name: 'Sign in and sync' }).click()
  await expect(modal.getByRole('alert')).toContainText('Could not confirm')
  await expect(id).toHaveValue('')
  await expect(secret).toHaveValue('')
  expect(posts).toEqual(['access_key'])
})

test('stored password and token use references, keep MFA separate and exclude other owners and disabled credentials', async ({
  page,
}) => {
  const actions: string[] = []
  await page.route(credentialsUrl, (r) =>
    r.fulfill({
      json: [
        { ...credential, id: 'password-1', kind: 'password', name: 'My password' },
        {
          ...credential,
          id: 'password-2',
          kind: 'password',
          name: 'Other owner',
          material_owner_id: 'another',
        },
        { ...credential, id: 'password-3', kind: 'password', name: 'Disabled', enabled: false },
        { ...credential, id: 'token-1', kind: 'token', name: 'My token' },
        credential,
      ],
    }),
  )
  await page.route(assetsUrl + '/sync', (r) => {
    const data = r.request().postDataJSON()
    actions.push(data.action)
    if (data.action === 'verify') {
      expect(data).toEqual({
        action: 'verify',
        method: 'otp',
        config_version: 1,
        challenge_id: 'challenge',
        code: 'fixture-otp',
      })
      return r.fulfill({ json: result })
    }
    expect(data).toEqual({
      action: 'credential',
      credential_id: data.kind + '-1',
      kind: data.kind,
      auto_refresh: true,
      config_version: 1,
      base_url: 'https://jump.example.test',
    })
    return r.fulfill({
      json:
        data.kind === 'password'
          ? { status: 'mfa', methods: ['otp'], challenge_id: 'challenge' }
          : result,
    })
  })
  await page.goto(pageUrl)
  const modal = page.getByRole('dialog')
  for (const kind of ['password', 'token']) {
    await page.getByRole('button', { name: 'Sync from JumpServer' }).click()
    if (kind === 'token') {
      await modal.getByRole('button', { name: 'Sign-in method' }).click()
      await modal.getByRole('option', { name: 'Bearer token' }).click()
    }
    await modal.getByRole('radio', { name: 'Reuse credential' }).check()
    await modal.getByRole('button', { name: 'Personal credential' }).click()
    await expect(modal.getByRole('option')).toHaveCount(1)
    await modal.getByRole('option', { name: 'My ' + kind }).click()
    await expect(modal.locator('input[type="password"]')).toHaveCount(0)
    await modal.getByRole('button', { name: 'Sign in and sync' }).click()
    if (kind === 'password') {
      await modal.getByLabel('Verification code').fill('fixture-otp')
      await modal.getByRole('button', { name: 'Verify and sync' }).click()
    }
    await expect(modal).toHaveCount(0)
  }
  expect(actions).toEqual(['credential', 'verify', 'credential'])
})

test('replacing a paused schedule requires a new credential selection and explicit consent', async ({
  page,
}) => {
  const existing = { ...schedule, paused: true, last_error: 'configuration' }
  await page.route(assetsUrl, (r) =>
    r.fulfill({ json: { assets: [], sync: { connected: false, schedule: existing } } }),
  )
  await page.route(credentialsUrl, (r) => r.fulfill({ json: [credential] }))
  await page.route(assetsUrl + '/sync', (r) => {
    expect(r.request().postDataJSON()).toEqual({
      action: 'credential',
      config_version: 1,
      credential_id: credential.id,
      kind: 'access_key',
      base_url: existing.base_url,
      auto_refresh: false,
      allow_insecure_http: true,
      allow_insecure_schedule: true,
      interval_minutes: existing.interval_minutes,
      replace_schedule_id: existing.id,
    })
    return r.fulfill({ json: result })
  })
  await page.goto(pageUrl)
  await expect(page.getByText('Automatic sync paused')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Sync and resume' })).toHaveCount(0)
  await page.getByRole('button', { name: 'Set up again' }).click()
  const modal = page.getByRole('dialog')
  await expect(modal.getByLabel('JumpServer website')).toHaveValue(existing.base_url)
  await modal.getByRole('button', { name: 'Personal credential' }).click()
  await modal.getByRole('option', { name: credential.name }).click()
  await modal.getByRole('checkbox', { name: /all scheduled syncs/ }).check()
  const submit = modal.getByRole('button', { name: 'Sync and schedule' })
  await expect(submit).toBeDisabled()
  await modal.getByRole('checkbox', { name: /Replace the automatic sync/ }).check()
  await submit.click()
  await expect(page.getByText(/1 added, 0 updated/)).toBeVisible()
})

test('password sync binds TOTP to one sign-in and confirms without exposing codes to the browser', async ({
  page,
}) => {
  const password = { ...credential, id: 'password-1', kind: 'password', name: 'Web login' }
  const otp = { ...credential, id: 'otp-1', kind: 'totp', name: 'Bastion OTP' }
  const actions: string[] = []
  await page.route(credentialsUrl, (r) => r.fulfill({ json: [password, otp] }))
  await page.route(credentialsUrl + '/*/totp', () => {
    throw new Error('Do not fetch OTP codes in a sync dialog')
  })
  await page.route(assetsUrl + '/sync', (r) => {
    const body = r.request().postDataJSON()
    actions.push(body.action)
    if (body.action === 'confirm_totp') {
      expect(body).toEqual({
        action: 'confirm_totp',
        config_version: 1,
        challenge_id: 'otp-challenge',
      })
      return r.fulfill({ json: result })
    }
    const direct = body.action === 'login'
    expect(body).toEqual({
      config_version: 1,
      auto_refresh: true,
      base_url: 'https://jump.example.test',
      ...(direct
        ? { action: 'login', password: 'fixture-password' }
        : { action: 'credential', kind: 'password', credential_id: password.id }),
      totp: { mode: direct ? 'confirm' : 'auto', credential_id: otp.id },
    })
    return r.fulfill({
      json: direct
        ? {
            status: 'mfa',
            methods: ['email', 'otp'],
            confirm_totp: true,
            challenge_id: 'otp-challenge',
          }
        : result,
    })
  })
  await page.goto(pageUrl)
  const modal = page.getByRole('dialog')
  const mode = modal.getByRole('button', { name: 'TOTP verification' })
  const submit = modal.getByRole('button', { name: 'Sign in and sync' })
  for (const direct of [true, false]) {
    await page.getByRole('button', { name: 'Sync from JumpServer' }).click()
    await expect(mode).toContainText('Enter manually')
    if (direct) {
      await modal.getByLabel('JumpServer web password').fill('fixture-password')
    } else {
      await modal.getByRole('radio', { name: 'Reuse credential' }).check()
      await modal.getByRole('button', { name: 'Personal credential' }).click()
      await modal.getByRole('option', { name: password.name }).click()
    }
    await mode.click()
    await modal
      .getByRole('option', {
        name: direct ? 'Generate and confirm' : 'Generate and submit automatically',
      })
      .click()
    await expect(submit).toBeDisabled()
    await modal.getByRole('button', { name: 'TOTP credential' }).click()
    await expect(modal.getByRole('option')).toHaveCount(1)
    await modal.getByRole('option', { name: otp.name }).click()
    await submit.click()
    if (direct) {
      await expect(modal.getByRole('button', { name: 'Verification method' })).toContainText(
        'Authenticator app',
      )
      await expect(modal.locator('input[type=password]')).toHaveCount(0)
      expect(actions).toEqual(['login'])
      await modal.getByRole('button', { name: 'Confirm and send TOTP' }).click()
    }
    await expect(modal).toHaveCount(0)
  }
  expect(actions).toEqual(['login', 'confirm_totp', 'credential'])
})

test('changing JumpServer sites resets TOTP consent and RADIUS stays manual', async ({ page }) => {
  const otp = { ...credential, id: 'otp-1', kind: 'totp', name: 'Bastion OTP' }
  const actions: string[] = []
  await page.route(credentialsUrl, (r) => r.fulfill({ json: [otp] }))
  await page.route(assetsUrl + '/sync', (r) => {
    const body = r.request().postDataJSON()
    actions.push(body.action)
    if (body.action === 'login') {
      expect(body).toMatchObject({
        allow_insecure_http: true,
        auto_refresh: false,
        base_url: schedule.base_url,
        totp: { mode: 'auto', credential_id: otp.id },
      })
      return r.fulfill({ json: { status: 'mfa', challenge_id: 'radius', methods: ['otp_radius'] } })
    }
    expect(body).toEqual({
      action: 'verify',
      challenge_id: 'radius',
      config_version: 1,
      method: 'otp_radius',
      code: 'fixture-radius',
    })
    return r.fulfill({ json: result })
  })
  await page.goto(pageUrl)
  await page.getByRole('button', { name: 'Sync from JumpServer' }).click()
  const modal = page.getByRole('dialog')
  const mode = modal.getByRole('button', { name: 'TOTP verification' })
  async function chooseAuto() {
    await mode.click()
    await modal.getByRole('option', { name: 'Generate and submit automatically' }).click()
    await modal.getByRole('button', { name: 'TOTP credential' }).click()
    await modal.getByRole('option', { name: otp.name }).click()
  }
  await chooseAuto()
  await modal.getByLabel('JumpServer website').fill(schedule.base_url)
  await expect(mode).toContainText('Enter manually')
  const consent = modal.getByRole('checkbox', { name: /I accept the risk/ })
  await consent.check()
  await chooseAuto()
  await expect(consent).not.toBeChecked()
  await consent.check()
  await modal.getByLabel('JumpServer web password').fill('fixture-password')
  await modal.getByRole('button', { name: 'Sign in and sync' }).click()
  await expect(modal.getByRole('button', { name: 'Verification method' })).toContainText(
    'RADIUS code',
  )
  await modal.getByLabel('Verification code').fill('fixture-radius')
  await modal.getByRole('button', { name: 'Verify and sync' }).click()
  await expect(modal).toHaveCount(0)
  expect(actions).toEqual(['login', 'verify'])
})
