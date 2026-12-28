import { expect, test } from '@playwright/test'
import { encode } from 'uqr'
import { localAuth } from './auth-fixture'

test('imports a TOTP setup QR locally and requests a short-lived code only when shown', async ({
  page,
}) => {
  const credential = {
    id: 'otp',
    name: 'JumpServer OTP',
    kind: 'totp',
    material_owner_id: 'owner',
    enabled: true,
    created_by: 'user:owner',
    created_at: '2026-01-01T10:00:00Z',
    referenced_count: 0,
  }
  const key = 'JBSWY3DPEHPK3PXP'
  let created = false
  let previews = 0
  await page.route('**/api/v1/**', (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname
    if (path.endsWith('/workspaces'))
      return route.fulfill({
        json: [{ id: 'vault', slug: 'ws-owner', display_name: 'Personal', role: 'owner' }],
      })
    if (path.endsWith('/credentials') && request.method() === 'POST') {
      created = true
      expect(request.postDataJSON()).toEqual({
        name: credential.name,
        kind: 'totp',
        data: { type: 'totp', secret: key, algorithm: 'SHA256', digits: 8, period: 60 },
      })
      return route.fulfill({ status: 201, json: credential })
    }
    expect(request.postData() ?? '').not.toContain(key)
    if (path.endsWith('/credentials/otp/totp')) {
      expect(request.method()).toBe('POST')
      expect(request.headers()['x-csrf-token']).toBe('fixture-csrf-token')
      previews++
      return route.fulfill({
        json: { code: '00123456', expires_at: Math.floor(Date.now() / 1000) + 45, period: 60 },
      })
    }
    return route.fulfill({ json: [] })
  })
  await localAuth(page, { userId: 'owner' })
  await page.goto('/credentials')
  await page.getByRole('button', { name: 'New credential' }).click()
  const editor = page.getByRole('dialog', { name: 'Create credential' })
  await editor.getByRole('radio', { name: 'Dynamic code (TOTP)' }).check()
  await editor.getByLabel('Credential name').fill(credential.name)
  const matrix = encode(
    `otpauth://totp/fixture?secret=${key}&algorithm=SHA256&digits=8&period=60`,
    { border: 4 },
  ).data
  const png = await page.evaluate((rows) => {
    const canvas = document.createElement('canvas')
    canvas.width = canvas.height = rows.length * 6
    const ctx = canvas.getContext('2d')!
    rows.forEach((row, y) =>
      row.forEach((dark, x) => {
        ctx.fillStyle = dark ? '#000' : '#fff'
        ctx.fillRect(x * 6, y * 6, 6, 6)
      }),
    )
    return canvas.toDataURL().split(',')[1]
  }, matrix)
  await editor
    .getByLabel('Import QR image')
    .setInputFiles({ name: 'setup.png', mimeType: 'image/png', buffer: Buffer.from(png, 'base64') })
  await expect(editor.getByText('Setup key and settings imported.')).toBeVisible()
  await expect(editor.getByLabel('Period (seconds)')).toHaveValue('60')
  await expect(editor.getByLabel('Setup key or otpauth link')).toHaveAttribute('type', 'password')
  expect(created).toBe(false)
  await editor.getByRole('button', { name: 'Create', exact: true }).click()
  await expect(editor).toBeHidden()
  expect(created).toBe(true)
  expect(previews).toBe(0)
  await page.getByRole('button', { name: 'Show code' }).click()
  const dialog = page.getByRole('dialog', { name: 'Dynamic code (TOTP)' })
  await expect(dialog.getByText('00123456')).toBeVisible()
  expect(previews).toBe(1)
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  await expect(page.getByText('00123456')).toHaveCount(0)
})
