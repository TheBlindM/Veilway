import { expect, test } from '@playwright/test'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer } from 'node:net'
import { createServer as httpServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { agentServerEnv } from '../support/agent-live'

test('a native connection appears in the built console with metadata only', async ({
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
      VEILWAY_AGENT_AUDIENCE: origin,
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
  const upstream = httpServer((_request, response) => response.end('fixture response body'))
  upstream.listen(0, '127.0.0.1')
  await once(upstream, 'listening')
  const endpoint = upstream.address()
  if (!endpoint || typeof endpoint === 'string') throw new Error('No fixture upstream port')
  const agentPath = join(repository, 'tools/agent-dpop-client/agent.mjs')
  const children: ReturnType<typeof spawn>[] = []
  function runAgent(args: string[], env: NodeJS.ProcessEnv) {
    const child = spawn(process.execPath, [agentPath, ...args], {
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    children.push(child)
    let output = ''
    child.stdout.on('data', (chunk) => {
      output += String(chunk)
    })
    child.stderr.on('data', (chunk) => {
      output += String(chunk)
    })
    const done = once(child, 'close')
    return { child, done, output: () => output }
  }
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
    const setup = await page.request.post(`${origin}/api/v1/auth/setup`, {
      headers: { origin },
      data: {
        username: 'logging_fixture',
        display_name: 'Logging fixture',
        password: 'Public-fixture-password-42',
      },
    })
    expect(setup.status()).toBe(201)
    const account = (await setup.json()).user
    const session = await (await page.request.get(`${origin}/api/v1/auth/session`)).json()
    const scopes = await (await page.request.get(`${origin}/api/v1/workspaces`)).json()
    const scope = scopes[0].slug
    const headers = { origin, 'x-csrf-token': session.csrf_token }
    const application = await page.request.post(
      `${origin}/api/v1/workspaces/${scope}/applications`,
      {
        headers,
        data: {
          name: 'Native HTTP fixture',

          type_id: 'http-tunnel',
          config: {
            access_policy: { kind: 'transparent' },
            host: '127.0.0.1',
            port: endpoint.port,
            scheme: 'http',
            authentication: 'none',
          },
          policy: { enabled: true, max_duration_seconds: 30 },
        },
      },
    )
    expect(application.status()).toBe(201)
    const { id } = await application.json()
    const checked = await page.request.post(
      `${origin}/api/v1/workspaces/${scope}/applications/${id}/check`,
      {
        headers,
        data: {},
      },
    )
    expect(checked.status()).toBe(200)
    const agentEnv = {
      PATH: process.env.PATH,
      VEILWAY_URL: origin,
      VEILWAY_USER_ID: account.id,
      VEILWAY_STATE_DIR: join(directory, 'agent'),
      VEILWAY_OPEN_BROWSER: '0',
    }
    const pairing = runAgent(['login'], agentEnv)
    const codePattern = /Pairing code: ([A-Z0-9]{4}-[A-Z0-9]{4})/
    await expect.poll(() => pairing.output()).toMatch(codePattern)
    const lookup = await page.request.post(`${origin}/api/v1/device-enrollments/lookup`, {
      headers,
      data: { user_code: pairing.output().match(codePattern)![1] },
    })
    expect(lookup.status()).toBe(200)
    const enrollment = await lookup.json()
    const approved = await page.request.post(
      `${origin}/api/v1/device-enrollments/${enrollment.id}/approve`,
      {
        headers,
        data: { expected_version: enrollment.version },
      },
    )
    expect(approved.ok()).toBe(true)
    expect((await pairing.done)[0]).toBe(0)
    const tunnel = runAgent(['tunnel', id], agentEnv)
    const addressPattern = /127\.0\.0\.1:(\d+) \(client config: ([^)]+)\)/
    await expect.poll(() => tunnel.output()).toMatch(addressPattern)
    const [, tunnelPort, clientConfigPath] = tunnel.output().match(addressPattern)!
    const clientConfig = await readFile(clientConfigPath, 'utf8')
    const authHeader = clientConfig.match(/Authorization:\s*([^\r\n"]+)/)?.[1] ?? ''
    const response = await fetch(`http://127.0.0.1:${tunnelPort}/`, {
      headers: authHeader ? { Authorization: authHeader } : {},
      signal: AbortSignal.timeout(5000),
    })
    expect(await response.text()).toBe('fixture response body')
    tunnel.child.kill('SIGTERM')
    await tunnel.done

    await page.goto(`${origin}/activity`)
    await expect(page.getByRole('heading', { name: 'Native connection sessions' })).toBeVisible()
    const row = page.locator('button').filter({ hasText: 'Native HTTP fixture' }).first()
    await expect(row).toContainText('HTTP')
    await expect(row).toContainText('Logging fixture')
    await row.click()
    await expect(page.getByText('Bytes received', { exact: true })).toBeVisible()
    await expect(page.getByText('fixture response body', { exact: true })).toHaveCount(0)
  } finally {
    for (const child of children) {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM')
    }
    upstream.closeAllConnections()
    upstream.close()
    server.kill('SIGTERM')
    await Promise.race([exited, delay(5000)])
    if (server.exitCode === null && server.signalCode === null) {
      server.kill('SIGKILL')
      await exited
    }
    await rm(directory, { recursive: true, force: true })
  }
})
