import { agentRequest, agentServerEnv } from '../support/agent-live'
import { agentPublicJwk } from '../support/agent-key'
import { expect, test } from '@playwright/test'
import { spawn } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtemp, rm } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { DatabaseSync } from 'node:sqlite'

test('real gateway: browser pairing creates only explicit device access and revocation stops existing sessions', async ({
  page,
  request,
}) => {
  const directory = await mkdtemp(join(tmpdir(), 'veilway-live-keys-'))
  const adminToken = randomBytes(32).toString('hex')
  const repository = resolve(import.meta.dirname, '../../..')
  const reservation = createServer()
  reservation.listen(0, '127.0.0.1')
  await once(reservation, 'listening')
  const address = reservation.address()
  if (!address || typeof address === 'string') throw new Error('No loopback port allocated')
  const origin = `http://127.0.0.1:${address.port}`
  await new Promise<void>((done, reject) =>
    reservation.close((error) => (error ? reject(error) : done())),
  )
  const server = spawn(join(repository, 'target/debug/veilway-server'), [], {
    cwd: directory,
    // Do not inherit a developer's DB, credential providers, or plugin config.
    env: {
      PATH: process.env.PATH,
      ...(await agentServerEnv(directory, origin)),
      VEILWAY_LISTEN_ADDR: `127.0.0.1:${address.port}`,
      VEILWAY_DATABASE_URL: `sqlite://${join(directory, 'gateway.db')}`,
      VEILWAY_ADMIN_AUTH_MODE: 'bootstrap',
      VEILWAY_ADMIN_TOKEN: adminToken,
      VEILWAY_AGENT_AUDIENCE: 'https://gateway.test',
      VEILWAY_WEB_DIST: join(repository, 'web/dist'),
      RUST_LOG: 'error',
    },
    stdio: 'ignore',
  })
  let spawnFailed = false
  server.on('error', () => {
    spawnFailed = true
  })
  const exited = new Promise<void>((done) => server.once('close', () => done()))
  const adminHeaders = { authorization: `Bearer ${adminToken}` }
  try {
    await expect
      .poll(
        async () => {
          if (spawnFailed || server.exitCode !== null)
            throw new Error('Disposable gateway did not start')
          try {
            // Ownership check as well as readiness: never seed another listener.
            return (
              await request.get(`${origin}/api/v1/workspaces`, {
                headers: adminHeaders,
                timeout: 1000,
              })
            ).status()
          } catch {
            return 0
          }
        },
        { timeout: 60_000 },
      )
      .toBe(200)
    expect(
      (
        await request.post(`${origin}/api/v1/workspaces`, {
          headers: adminHeaders,
          data: { slug: 'live-keys', display_name: 'Live keys' },
        })
      ).status(),
    ).toBe(201)
    const workspace = (
      await (await request.get(`${origin}/api/v1/workspaces`, { headers: adminHeaders })).json()
    )[0]
    // Directory-only Redis fixture: no upstream connection or credential is
    // used. Real SSH connection/execution is covered by Rust wire contracts.
    const appId = randomUUID(),
      database = new DatabaseSync(join(directory, 'gateway.db'))
    try {
      database
        .prepare(
          'INSERT INTO redis_targets(id,workspace_id,name,connection,credential_ref,created_at) VALUES (?,?,?,?,?,?)',
        )
        .run(
          appId,
          workspace.id,
          'Directory fixture',
          JSON.stringify({
            endpoint: { host: '127.0.0.1', port: 9 },
            key_prefix: 'fixture:',
            database: 0,
            tls: false,
          }),
          'fixture',
          new Date().toISOString(),
        )
      database
        .prepare(
          'INSERT INTO redis_application_policies(target_id,workspace_id,policy) VALUES (?,?,?)',
        )
        .run(appId, workspace.id, JSON.stringify({ enabled: true, max_duration_seconds: 30 }))
    } finally {
      database.close()
    }
    const started = await agentRequest(
      request,
      origin,
      '/api/v1/device-enrollments',
      {},
      {
        workspace: 'live-keys',
        device_name: 'Owned test device',
        client_name: 'codex',
        registration_id: randomUUID(),
        public_key_jwk: agentPublicJwk,
      },
    )
    expect(started.status()).toBe(201)
    const enrollment = await started.json()
    expect(
      await (
        await request.get(`${origin}/api/v1/workspaces/live-keys/installations`, {
          headers: adminHeaders,
        })
      ).json(),
    ).toEqual([])
    await page.goto(`${origin}/login`)
    await page.getByRole('textbox', { name: 'Admin token', exact: true }).fill(adminToken)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expect(page).toHaveURL(`${origin}/applications`)
    await page.goto(`${origin}/device`)
    await page
      .getByRole('textbox', { name: 'Pairing code', exact: true })
      .fill(enrollment.user_code)
    await page.getByRole('button', { name: 'Review request', exact: true }).click()
    const approve = page.getByRole('button', { name: 'Approve device', exact: true })
    await expect(approve).toBeEnabled()
    await expect(page.getByRole('checkbox')).toHaveCount(0)
    await approve.click()
    await expect(page.getByRole('status')).toContainText('Device approved.')
    const consumed = await agentRequest(
      request,
      origin,
      '/api/v1/device-enrollments/token',
      { accessToken: enrollment.device_code },
      { enrollment_id: enrollment.enrollment_id },
    )
    expect(consumed.status()).toBe(200)
    const installation = (await consumed.json()).installation
    expect(installation).not.toHaveProperty('application_ids')
    const exchange = await agentRequest(
      request,
      origin,
      '/api/v1/auth/token',
      {},
      { installation_id: installation.id, client_type: 'browser-test' },
    )
    expect(exchange.status()).toBe(201)
    const session = await exchange.json()
    const initialized = await agentRequest(
      request,
      origin,
      '/mcp',
      { accessToken: session.session_token },
      {
        jsonrpc: '2.0',
        id: 'initialize',
        method: 'initialize',
        params: {
          protocolVersion: '2025-06-18',
          capabilities: {},
          clientInfo: { name: 'browser-test', version: '1' },
        },
      },
    )
    expect(initialized.status()).toBe(200)
    const credential = {
      accessToken: session.session_token,
      mcpSessionId: initialized.headers()['mcp-session-id'],
    }
    expect(
      (
        await agentRequest(request, origin, '/mcp', credential, {
          jsonrpc: '2.0',
          id: 1,
          method: 'ping',
        })
      ).status(),
    ).toBe(200)
    await page.goto(`${origin}/devices`)
    const device = page.getByRole('article').filter({ hasText: 'Owned test device' })
    await expect(device).toContainText('Until revoked')
    await device.getByRole('button', { name: 'Revoke', exact: true }).click()
    await page
      .getByRole('dialog', { name: 'Revoke this device?', exact: true })
      .getByRole('button', { name: 'Revoke device', exact: true })
      .click()
    await expect(page.getByRole('heading', { name: 'No active devices' })).toBeVisible()
    await expect(device).toBeHidden()
    await page.getByText('Registration history (1)', { exact: true }).click()
    await expect(device).toBeVisible()
    await expect(device).toContainText('Revoked')
    expect(
      (
        await agentRequest(request, origin, '/mcp', credential, {
          jsonrpc: '2.0',
          id: 2,
          method: 'ping',
        })
      ).status(),
    ).toBe(401)
    expect(
      (
        await agentRequest(
          request,
          origin,
          '/api/v1/auth/token',
          {},
          { installation_id: installation.id },
        )
      ).status(),
    ).toBe(401)
    expect(
      await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage })),
    ).not.toMatch(/vwd_|PRIVATE KEY|session_token/)
  } finally {
    await page.close()
    if (server.exitCode === null && !spawnFailed) {
      server.kill('SIGTERM')
      await Promise.race([exited, delay(5000)])
      if (server.exitCode === null) server.kill('SIGKILL')
    }
    await exited
    await rm(directory, { recursive: true, force: true })
  }
})
