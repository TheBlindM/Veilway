import { expect, test } from '@playwright/test'
import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { setTimeout as delay } from 'node:timers/promises'
import { agentServerEnv } from '../support/agent-live'

// Real Rust + SQLite + built SPA. Secrets are disposable and media capture is disabled.
test('real gateway: credentials can be created, reused, rotated, audited and deleted', async ({
  page,
  request,
}) => {
  const directory = await mkdtemp(join(tmpdir(), 'veilway-live-credentials-'))
  const repository = resolve(import.meta.dirname, '../../..')
  const adminPassword = `Admin-${randomBytes(16).toString('hex')}`
  const password = randomBytes(32).toString('hex')
  const rotated = randomBytes(32).toString('hex')
  const reservation = createServer().listen(0, '127.0.0.1')
  await once(reservation, 'listening')
  const address = reservation.address()
  if (!address || typeof address === 'string') throw new Error('No gateway port')
  await new Promise<void>((done, reject) =>
    reservation.close((error) => (error ? reject(error) : done())),
  )
  const origin = `http://127.0.0.1:${address.port}`
  const server = spawn(
    process.env.VEILWAY_SERVER_BIN || join(repository, 'target/debug/veilway-server'),
    [],
    {
      cwd: directory,
      env: {
        PATH: process.env.PATH,
        ...(await agentServerEnv(directory, origin)),
        VEILWAY_DEV_MODE: 'yes', // Supported config alias must also enable the local vault key.
        VEILWAY_LISTEN_ADDR: `127.0.0.1:${address.port}`,
        VEILWAY_DATABASE_URL: `sqlite://${join(directory, 'gateway.db')}`,
        VEILWAY_ADMIN_AUTH_MODE: 'local',
        VEILWAY_AGENT_AUDIENCE: 'https://gateway.test',
        VEILWAY_WEB_DIST: join(repository, 'web/dist'),
        RUST_LOG: 'error',
      },
      stdio: 'ignore',
    },
  )
  let failed = false
  server.on('error', () => {
    failed = true
  })
  const exited = new Promise<void>((done) => server.once('close', () => done()))
  try {
    await expect
      .poll(
        async () => {
          if (failed || server.exitCode !== null) throw new Error('Gateway did not start')
          try {
            const res = await request.get(`${origin}/api/v1/auth/config`, { timeout: 1000 })
            return res.ok() && (await res.json()).needs_setup === true
          } catch {
            return false
          }
        },
        { timeout: 60000 },
      )
      .toBe(true)
    await page.goto(`${origin}/login`)
    await page.getByRole('textbox', { name: 'Username' }).fill('credentials_admin')
    await page.getByRole('textbox', { name: 'Display name' }).fill('Credentials Admin')
    await page.locator('input[type="password"]').fill(adminPassword)
    await page.getByRole('button', { name: 'Complete setup', exact: true }).click()
    await expect(page).toHaveURL(`${origin}/overview`)
    const session = await (await page.request.get(`${origin}/api/v1/auth/session`)).json()
    const scopes = await (await page.request.get(`${origin}/api/v1/workspaces`)).json()
    const scope: string = scopes[0].slug
    const headers = { origin, 'x-csrf-token': session.csrf_token }
    await page.goto(`${origin}/credentials`)
    const card = page.getByRole('region', { name: 'Credentials', exact: true })
    await card.getByRole('button', { name: 'New credential', exact: true }).click()
    let dialog = page.getByRole('dialog', { name: 'Create credential', exact: true })
    await dialog
      .getByRole('textbox', { name: 'Credential name', exact: true })
      .fill('shared-password')
    await dialog.getByLabel('Username (optional)', { exact: true }).fill('deployer')
    await dialog.locator('input[type="password"]').fill(password)
    await dialog.getByRole('button', { name: 'Create', exact: true }).click()
    await expect(dialog).not.toBeVisible()
    await expect(card.getByText('shared-password', { exact: true })).toBeVisible()
    const summaries = await (
      await page.request.get(`${origin}/api/v1/workspaces/${scope}/credentials`)
    ).json()
    expect(summaries).toHaveLength(1)
    const id: string = summaries[0].id
    expect(JSON.stringify(summaries)).not.toContain(password)
    expect(await readFile(join(directory, 'gateway.db'), 'utf8')).not.toContain(password)
    await expect(stat(join(directory, '.veilway/master.key'))).rejects.toThrow()
    // Bind two distinct native SSH applications to the same credential, then validate reference protection.
    const appIds: string[] = []
    for (const name of ['node-one', 'node-two']) {
      const createdApp = await page.request.post(
        `${origin}/api/v1/workspaces/${scope}/applications`,
        {
          headers,
          data: {
            name,
            type_id: 'ssh-tunnel',
            config: {
              access_policy: { kind: 'transparent' },
              host: '127.0.0.1',
              port: 22,
              user: 'deployer',
              authentication: 'password',
              host_key_sha256: `SHA256:${'B'.repeat(43)}`,
            },
            credential_bindings: {
              primary: `cred_${id}`,
            },
          },
        },
      )
      expect(createdApp.status()).toBe(201)
      appIds.push((await createdApp.json()).id)
    }
    await page.reload()
    await expect(card.getByText('2 references', { exact: true })).toBeVisible()
    await card.getByRole('button', { name: 'Edit / rotate', exact: true }).click()
    dialog = page.getByRole('dialog', { name: 'Edit credential', exact: true })
    await expect(dialog.locator('input[type="password"]')).toHaveCount(0)
    await dialog.getByLabel('Replace secret material', { exact: true }).check()
    await dialog.locator('input[type="password"]').fill(rotated)
    await dialog.getByRole('button', { name: 'Save changes', exact: true }).click()
    await expect(dialog).not.toBeVisible()
    // V1 never exposes saved material, and the console has no reveal action.
    await expect(card.getByRole('button', { name: 'Reveal', exact: true })).toHaveCount(0)
    const reveal = await page.request.post(
      `${origin}/api/v1/workspaces/${scope}/credentials/${id}/reveal`,
      { headers, data: {} },
    )
    expect([404, 405]).toContain(reveal.status())
    expect(await reveal.text()).not.toContain(rotated)
    const database = new DatabaseSync(join(directory, 'gateway.db'), { readOnly: true })
    try {
      const events = database
        .prepare(
          "SELECT action, subject, request_id FROM admin_auth_events WHERE action = 'credential.reveal'",
        )
        .all()
      expect(events).toHaveLength(0)
    } finally {
      database.close()
    }
    await card.getByRole('button', { name: 'Delete', exact: true }).click()
    dialog = page.getByRole('dialog', { name: 'Delete credential: shared-password', exact: true })
    const rejection = page.waitForResponse(
      (r) => r.url().endsWith(`/credentials/${id}`) && r.request().method() === 'DELETE',
    )
    await dialog.getByRole('button', { name: 'Delete', exact: true }).click()
    expect((await rejection).status()).toBe(409)
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
    for (const appId of appIds)
      expect(
        (
          await page.request.delete(`${origin}/api/v1/workspaces/${scope}/applications/${appId}`, {
            headers,
          })
        ).status(),
      ).toBe(204)
    await page.reload()
    await expect(card.getByText('0 references', { exact: true })).toBeVisible()
    await card.getByRole('button', { name: 'Delete', exact: true }).click()
    dialog = page.getByRole('dialog', { name: 'Delete credential: shared-password', exact: true })
    await dialog.getByRole('button', { name: 'Delete', exact: true }).click()
    await expect(card.getByText('No credentials', { exact: true })).toBeVisible()
  } finally {
    await page.close()
    if (server.exitCode === null && !failed) {
      server.kill('SIGTERM')
      await Promise.race([exited, delay(5000)])
      if (server.exitCode === null) server.kill('SIGKILL')
    }
    await exited
    await rm(directory, { recursive: true, force: true })
  }
})
