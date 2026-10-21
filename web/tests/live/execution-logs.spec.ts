import { expect, test } from '@playwright/test'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, rm } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { agentServerEnv } from '../support/agent-live'

test('real local login and workspace logging settings persist through the built console', async ({
  page,
  request,
}) => {
  const directory = await mkdtemp(join(tmpdir(), 'veilway-execution-logs-'))
  const repository = resolve(import.meta.dirname, '../../..')
  const reservation = createServer().listen(0, '127.0.0.1')
  await once(reservation, 'listening')
  const address = reservation.address()
  if (!address || typeof address === 'string') throw new Error('No fixture port')
  await new Promise<void>((done, reject) =>
    reservation.close((error) => (error ? reject(error) : done())),
  )
  const origin = `http://127.0.0.1:${address.port}`
  const server = spawn(join(repository, 'target/debug/veilway-server'), [], {
    cwd: directory,
    env: {
      PATH: process.env.PATH,
      ...(await agentServerEnv(directory, origin)),
      VEILWAY_ADMIN_AUTH_MODE: 'local',
      VEILWAY_MASTER_KEY: '2a'.repeat(32),
      VEILWAY_LISTEN_ADDR: `127.0.0.1:${address.port}`,
      VEILWAY_DATABASE_URL: `sqlite://${join(directory, 'gateway.db')}`,
      VEILWAY_AGENT_AUDIENCE: 'https://gateway.test',
      VEILWAY_WEB_DIST: join(repository, 'web/dist'),
      RUST_LOG: 'error',
    },
    stdio: 'ignore',
  })
  let failed = false
  server.on('error', () => {
    failed = true
  })
  const exited = new Promise<void>((done) => server.once('close', () => done()))
  try {
    await expect
      .poll(
        async () => {
          if (failed || server.exitCode !== null) throw new Error('Fixture server exited')
          try {
            const res = await request.get(`${origin}/api/v1/auth/config`, { timeout: 1000 })
            return res.ok() && (await res.json()).needs_setup === true
          } catch {
            return false
          }
        },
        { timeout: 30000 },
      )
      .toBe(true)
    await page.goto(`${origin}/login`)
    await page
      .getByRole('textbox', { name: 'Email address', exact: true })
      .fill('logging-fixture@example.test')
    await page.getByRole('textbox', { name: 'Display name', exact: true }).fill('Logging fixture')
    await page.getByLabel('Password', { exact: false }).fill('Public-fixture-password-42')
    await page.getByRole('button', { name: 'Complete setup', exact: true }).click()
    await expect(page).toHaveURL(`${origin}/applications`)
    const session = await (await page.request.get(`${origin}/api/v1/auth/session`)).json()
    const created = await page.request.post(`${origin}/api/v1/workspaces`, {
      headers: { origin, 'x-csrf-token': session.csrf_token },
      data: { slug: 'logging-live', display_name: 'Logging live' },
    })
    expect(created.status()).toBe(201)
    await page.goto(`${origin}/settings`)
    await expect(
      page.getByRole('heading', { name: 'Execution logging', exact: true }),
    ).toBeVisible()
    await page.getByRole('switch', { name: 'Record execution content', exact: true }).click()
    await page.getByLabel('Retention (days)', { exact: true }).fill('14')
    await page.getByLabel('Who can view content', { exact: true }).selectOption('editor')
    await page.getByRole('button', { name: 'Save logging settings', exact: true }).click()
    await expect(page.getByText('Execution logging settings saved.', { exact: true })).toBeVisible()
    await page.reload()
    await expect(page.getByLabel('Retention (days)', { exact: true })).toHaveValue('14')
    await expect(page.getByLabel('Who can view content', { exact: true })).toHaveValue('editor')
    await expect(
      page.getByRole('switch', { name: 'Record execution content', exact: true }),
    ).toHaveAttribute('aria-checked', 'false')
    const policy = await (
      await page.request.get(`${origin}/api/v1/workspaces/logging-live/execution-log-policy`)
    ).json()
    expect(policy).toEqual({
      enabled: false,
      retention_days: 14,
      max_body_bytes: 16384,
      minimum_role: 'editor',
    })
    await page.setViewportSize({ width: 375, height: 900 })
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  } finally {
    server.kill('SIGTERM')
    await Promise.race([exited, delay(5000)])
    if (server.exitCode === null && server.signalCode === null) {
      server.kill('SIGKILL')
      await exited
    }
    await rm(directory, { recursive: true, force: true })
  }
})
