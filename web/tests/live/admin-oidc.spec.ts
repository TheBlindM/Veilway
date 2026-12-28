import { agentServerEnv } from '../support/agent-live'
import { expect, test } from '@playwright/test'
import { spawn } from 'node:child_process'
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { once } from 'node:events'
import { mkdtemp, rm } from 'node:fs/promises'
import { createServer as createHttpServer } from 'node:http'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

// A real HTTP protocol fixture: Chromium follows the authorization redirect;
// the Rust server discovers this issuer, exchanges a one-use code with S256,
// fetches JWKS, and verifies an RSA-signed ID token. No gateway routes are mocked.
test('real gateway: OIDC authorization, cookie restoration, CSRF mutation, and server logout', async ({
  page,
  request,
}) => {
  const directory = await mkdtemp(join(tmpdir(), 'veilway-live-oidc-'))
  const repository = resolve(import.meta.dirname, '../../..')
  const clientId = `fixture-${randomBytes(16).toString('hex')}`
  const reservation = createServer()
  reservation.listen(0, '127.0.0.1')
  await once(reservation, 'listening')
  const address = reservation.address()
  if (!address || typeof address === 'string') throw new Error('No gateway loopback port')
  const origin = `http://127.0.0.1:${address.port}`
  const callback = `${origin}/api/v1/auth/callback`
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const jwk = {
    ...publicKey.export({ format: 'jwk' }),
    kid: 'fixture-key',
    use: 'sig',
    alg: 'RS256',
  }
  const authorizations = new Map<string, { state: string; nonce: string; challenge: string }>()
  const codes = new Map<string, { nonce: string; challenge: string }>()
  const privateTokens: string[] = []
  let exchanged = 0
  let issuer = ''
  const provider = createHttpServer(async (req, res) => {
    const url = new URL(req.url || '/', issuer)
    const json = (status: number, value: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' })
      res.end(JSON.stringify(value))
    }
    try {
      if (url.pathname === '/.well-known/openid-configuration')
        return json(200, {
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/token`,
          jwks_uri: `${issuer}/jwks`,
          response_types_supported: ['code'],
          subject_types_supported: ['public'],
          id_token_signing_alg_values_supported: ['RS256'],
          token_endpoint_auth_methods_supported: ['none'],
          grant_types_supported: ['authorization_code'],
          code_challenge_methods_supported: ['S256'],
        })
      if (url.pathname === '/jwks') return json(200, { keys: [jwk] })
      if (url.pathname === '/authorize' && req.method === 'GET') {
        const params = url.searchParams
        if (
          params.get('client_id') !== clientId ||
          params.get('redirect_uri') !== callback ||
          params.get('response_type') !== 'code' ||
          params.get('code_challenge_method') !== 'S256' ||
          !params.get('scope')?.split(' ').includes('openid') ||
          !params.get('state') ||
          !params.get('nonce') ||
          !params.get('code_challenge')
        )
          return json(400, { error: 'invalid_request' })
        const id = randomBytes(24).toString('hex')
        authorizations.set(id, {
          state: params.get('state')!,
          nonce: params.get('nonce')!,
          challenge: params.get('code_challenge')!,
        })
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
        })
        res.end(
          `<h1>Fixture identity provider</h1><p>Live administrator</p><form method="post" action="/approve"><input type="hidden" name="transaction" value="${id}"><button>Authorize fixture account</button></form>`,
        )
        return
      }
      let body = ''
      for await (const chunk of req) {
        body += chunk.toString()
        if (body.length > 8192) return json(413, { error: 'request_too_large' })
      }
      const params = new URLSearchParams(body)
      if (url.pathname === '/approve' && req.method === 'POST') {
        const transaction = params.get('transaction') || ''
        const auth = authorizations.get(transaction)
        authorizations.delete(transaction)
        if (!auth) return json(400, { error: 'invalid_request' })
        const code = randomBytes(24).toString('hex')
        codes.set(code, auth)
        const destination = new URL(callback)
        destination.searchParams.set('code', code)
        destination.searchParams.set('state', auth.state)
        res.writeHead(303, { location: destination.toString(), 'cache-control': 'no-store' })
        res.end()
        return
      }
      if (url.pathname === '/token' && req.method === 'POST') {
        const code = params.get('code') || ''
        const auth = codes.get(code)
        codes.delete(code)
        if (
          !auth ||
          params.get('grant_type') !== 'authorization_code' ||
          params.get('client_id') !== clientId ||
          params.get('redirect_uri') !== callback ||
          createHash('sha256')
            .update(params.get('code_verifier') || '')
            .digest('base64url') !== auth.challenge
        )
          return json(400, { error: 'invalid_grant' })
        const now = Math.floor(Date.now() / 1000)
        const header = Buffer.from(
          JSON.stringify({ alg: 'RS256', kid: 'fixture-key', typ: 'JWT' }),
        ).toString('base64url')
        const payload = Buffer.from(
          JSON.stringify({
            iss: issuer,
            aud: clientId,
            sub: 'admin-sub',
            name: 'Live administrator',
            nonce: auth.nonce,
            iat: now,
            exp: now + 300,
            auth_time: now,
          }),
        ).toString('base64url')
        const unsigned = `${header}.${payload}`
        const idToken = `${unsigned}.${sign('RSA-SHA256', Buffer.from(unsigned), privateKey).toString('base64url')}`
        const accessToken = `fixture-access-${randomBytes(24).toString('hex')}`
        const refreshToken = `fixture-refresh-${randomBytes(24).toString('hex')}`
        privateTokens.push(idToken, accessToken, refreshToken)
        exchanged += 1
        return json(200, {
          id_token: idToken,
          access_token: accessToken,
          refresh_token: refreshToken,
          token_type: 'Bearer',
          expires_in: 300,
        })
      }
      json(404, { error: 'not_found' })
    } catch {
      if (!res.headersSent) json(500, { error: 'fixture_failure' })
      else res.end()
    }
  })
  provider.listen(0, '127.0.0.1')
  await once(provider, 'listening')
  const providerAddress = provider.address()
  if (!providerAddress || typeof providerAddress === 'string')
    throw new Error('No issuer loopback port')
  issuer = `http://127.0.0.1:${providerAddress.port}`
  await new Promise<void>((done, reject) =>
    reservation.close((error) => (error ? reject(error) : done())),
  )
  const server = spawn(join(repository, 'target/debug/veilway-server'), [], {
    cwd: directory,
    env: {
      PATH: process.env.PATH,
      ...(await agentServerEnv(directory, origin)),
      VEILWAY_AGENT_AUDIENCE: 'https://gateway.test',
      VEILWAY_LISTEN_ADDR: `127.0.0.1:${address.port}`,
      VEILWAY_DATABASE_URL: `sqlite://${join(directory, 'gateway.db')}`,
      VEILWAY_WEB_DIST: join(repository, 'web/dist'),
      VEILWAY_ADMIN_AUTH_MODE: 'oidc',
      VEILWAY_OIDC_ISSUER: issuer,
      VEILWAY_OIDC_CLIENT_ID: clientId,
      VEILWAY_PUBLIC_ORIGIN: origin,
      VEILWAY_OIDC_ADMIN_SUBJECTS_JSON: '["admin-sub"]',
      VEILWAY_OIDC_ALLOW_INSECURE_LOOPBACK: 'true',
      RUST_LOG: 'error',
    },
    stdio: 'ignore',
  })
  let spawnFailed = false
  server.on('error', () => {
    spawnFailed = true
  })
  const exited = new Promise<void>((done) => server.once('close', () => done()))
  try {
    await expect
      .poll(
        async () => {
          if (spawnFailed || server.exitCode !== null)
            throw new Error('Disposable OIDC gateway did not start')
          try {
            const config = await request.get(`${origin}/api/v1/auth/config`, { timeout: 1000 })
            return config.status() === 200 ? (await config.json()).mode : null
          } catch {
            return null
          }
        },
        { timeout: 60_000 },
      )
      .toBe('oidc')
    const loginProbe = await request.get(`${origin}/api/v1/auth/login`, { maxRedirects: 0 })
    const location = new URL(loginProbe.headers().location)
    expect(location.origin).toBe(issuer)
    expect(location.searchParams.get('client_id')).toBe(clientId)

    await page.goto(`${origin}/settings`)
    await expect(page).toHaveURL(`${origin}/login?redirect=/settings`)
    await expect(page.getByRole('textbox', { name: 'Admin token' })).toHaveCount(0)
    await page.getByRole('button', { name: 'Continue with single sign-on' }).click()
    await expect(page.getByRole('heading', { name: 'Fixture identity provider' })).toBeVisible()
    await page.getByRole('button', { name: 'Authorize fixture account' }).click()
    await expect(page).toHaveURL(`${origin}/settings`)
    expect(exchanged).toBe(1)
    await expect(
      page.getByRole('complementary').getByText('Live administrator', { exact: true }),
    ).toBeVisible()
    const cookies = await page.context().cookies(origin)
    const adminCookie = cookies.find((cookie) => cookie.name === 'veilway_admin')
    expect(!!adminCookie).toBe(true)
    expect(adminCookie?.httpOnly).toBe(true)
    expect(adminCookie?.sameSite).toBe('Lax')
    expect(await page.evaluate(() => document.cookie)).not.toContain('veilway_admin')
    const browserSession = await page.request.get(`${origin}/api/v1/auth/session`)
    expect(browserSession.status()).toBe(200)
    expect(browserSession.headers()['cache-control']).toBe('no-store')
    const self: { authenticated: boolean; csrf_token: string } = await browserSession.json()
    expect(self.authenticated).toBe(true)
    expect(
      (
        await page.request.post(`${origin}/api/v1/workspaces`, {
          headers: { origin },
          data: { slug: 'missing-csrf', display_name: 'Rejected' },
        })
      ).status(),
    ).toBe(403)
    expect(
      (
        await page.request.post(`${origin}/api/v1/workspaces`, {
          headers: { origin: 'https://other.example', 'X-CSRF-Token': self.csrf_token },
          data: { slug: 'wrong-origin', display_name: 'Rejected' },
        })
      ).status(),
    ).toBe(403)
    await page
      .getByRole('navigation', { name: 'Main navigation' })
      .getByRole('link', { name: 'Shared spaces', exact: true })
      .click()
    await page.getByRole('button', { name: 'New shared space', exact: true }).click()
    await page.getByRole('textbox', { name: 'Display name' }).fill('OIDC team')
    const created = page.waitForResponse(
      (response) =>
        response.url() === `${origin}/api/v1/workspaces` && response.request().method() === 'POST',
    )
    await page.getByRole('button', { name: 'Create', exact: true }).click()
    const response = await created
    expect(response.status()).toBe(201)
    const { slug } = await response.json()
    await expect(page).toHaveURL(origin + '/workspaces/' + slug)
    await expect(page.getByRole('heading', { name: 'OIDC team', level: 1 })).toBeVisible()
    await page.reload()
    await expect(
      page.getByRole('complementary').getByText('Live administrator', { exact: true }),
    ).toBeVisible()
    await expect(page.getByRole('heading', { name: 'OIDC team', level: 1 })).toBeVisible()
    const stored = await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }))
    expect(stored).not.toContain(self.csrf_token)
    for (const secret of privateTokens) expect(stored.includes(secret)).toBe(false)
    expect(stored).not.toContain('veilway_admin')
    const oldCookie = `veilway_admin=${adminCookie!.value}`
    await page.getByRole('button', { name: 'Sign out', exact: true }).click()
    await expect(page).toHaveURL(`${origin}/login`)
    expect(
      (await page.context().cookies(origin)).some((cookie) => cookie.name === 'veilway_admin'),
    ).toBe(false)
    expect(
      (
        await request.get(`${origin}/api/v1/workspaces`, { headers: { cookie: oldCookie } })
      ).status(),
    ).toBe(401)
    await page.goto(`${origin}/settings`)
    await expect(page).toHaveURL(`${origin}/login?redirect=/settings`)
  } finally {
    await page.close()
    if (server.exitCode === null && !spawnFailed) {
      server.kill('SIGTERM')
      await Promise.race([exited, delay(5000)])
      if (server.exitCode === null) server.kill('SIGKILL')
    }
    await exited
    provider.closeAllConnections()
    await new Promise<void>((done) => provider.close(() => done()))
    await rm(directory, { recursive: true, force: true })
  }
})
