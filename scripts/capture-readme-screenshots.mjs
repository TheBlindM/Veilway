#!/usr/bin/env node
/**
 * Repeatable live screenshot generator for Veilway README product tour.
 *
 * Launches a real disposable `veilway-server` backed by a temporary SQLite database
 * and `/data` directory, initializes a local administrator (`alex` / `Alex Rivera`),
 * creates a Shared Space (`Platform Engineering`), enrolls two real P-256 Agent
 * Installations (`MacBook Pro` · Claude Code and `Devbox` · Codex), configures all
 * five native Application types plus a HashiCorp Vault SSH CA credential, seeds
 * AES-256-GCM encrypted `.vwrec` protocol activities and output-only SSH terminal
 * frames, and captures three 2880x1800 Retina PNGs (`1440x900 @ 2x`, English).
 */

import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import {
  createCipheriv,
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign as cryptoSign,
} from 'node:crypto'
import { once } from 'node:events'
import { existsSync, readFileSync } from 'node:fs'
import { chmod, copyFile, mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { createServer as createHttpServer } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import { createRequire } from 'node:module'
import { createServer as createTcpServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const __dirname = dirname(fileURLToPath(import.meta.url))
const repoRoot = resolve(__dirname, '..')
const requireFromWeb = createRequire(join(repoRoot, 'web/package.json'))
const { chromium } = requireFromWeb('@playwright/test')

const VIEWPORT = { width: 1440, height: 900 }
const DEVICE_SCALE_FACTOR = 2
const ASSETS_DIR = join(repoRoot, 'docs/assets')

function resolveServerBinary() {
  const candidates = [
    process.env.VEILWAY_SERVER_BIN,
    join(repoRoot, 'target/debug/veilway-server'),
    join(repoRoot, 'target/release/veilway-server'),
  ].filter(Boolean)
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate
  }
  throw new Error(
    'veilway-server binary not found. Run `cargo build -p veilway-server --locked` first.',
  )
}

async function allocatePort() {
  const server = createTcpServer()
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const addr = server.address()
  const port = typeof addr === 'object' && addr ? addr.port : 0
  await new Promise((done, reject) => server.close((err) => (err ? reject(err) : done())))
  return port
}

async function startTcpEchoStub(servers) {
  const server = createTcpServer((socket) => {
    socket.on('error', () => {})
  })
  servers.push(server)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return server.address().port
}

async function startHttpsStub(servers, tempDir) {
  const caKey = join(tempDir, 'ca.key')
  const caPem = join(tempDir, 'ca.pem')
  const srvKey = join(tempDir, 'https.key')
  const srvCsr = join(tempDir, 'https.csr')
  const srvPem = join(tempDir, 'https.pem')
  const srvExt = join(tempDir, 'https.ext')
  const openssl = (...args) => execFileSync('openssl', args, { stdio: 'ignore', timeout: 10_000 })
  openssl(
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-keyout',
    caKey,
    '-out',
    caPem,
    '-subj',
    '/CN=Veilway Demo CA',
    '-days',
    '1',
    '-addext',
    'basicConstraints=critical,CA:TRUE',
    '-addext',
    'keyUsage=critical,keyCertSign,cRLSign',
  )
  openssl(
    'req',
    '-new',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-keyout',
    srvKey,
    '-out',
    srvCsr,
    '-subj',
    '/CN=127.0.0.1',
  )
  await writeFile(
    srvExt,
    'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n',
  )
  openssl(
    'x509',
    '-req',
    '-in',
    srvCsr,
    '-CA',
    caPem,
    '-CAkey',
    caKey,
    '-CAcreateserial',
    '-out',
    srvPem,
    '-extfile',
    srvExt,
    '-days',
    '1',
  )
  const [key, cert, tlsCa] = await Promise.all([
    readFile(srvKey),
    readFile(srvPem),
    readFile(caPem, 'utf8'),
  ])
  const server = createHttpsServer({ key, cert }, (req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: true, service: 'internal-billing-api', path: req.url }))
  })
  servers.push(server)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return { port: server.address().port, tlsCa }
}

async function startVaultStub(servers) {
  const server = createHttpServer(async (req, res) => {
    if (req.url === '/v1/sys/health') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ initialized: true, sealed: false }))
      return
    }
    if (req.url === '/v1/auth/approle/login') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(
        JSON.stringify({
          auth: { client_token: 'hvs.demo-vault-token', lease_duration: 3600, renewable: true },
        }),
      )
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ data: { id: 'hvs.demo-vault-token', renewable: true } }))
  })
  servers.push(server)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return server.address().port
}

function generateAgentIdentity() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const jwk = publicKey.export({ format: 'jwk' })
  return {
    privateKey,
    publicJwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y },
  }
}

async function dpopPost(origin, path, identity, accessToken, body) {
  let nonce
  for (let attempt = 0; attempt < 2; attempt++) {
    const header = { typ: 'dpop+jwt', alg: 'ES256', jwk: identity.publicJwk }
    const claims = {
      jti: randomUUID(),
      htm: 'POST',
      htu: `${origin}${path}`,
      iat: Math.floor(Date.now() / 1000),
      ...(nonce ? { nonce } : {}),
      ...(accessToken
        ? { ath: createHash('sha256').update(accessToken, 'ascii').digest('base64url') }
        : {}),
    }
    const unsigned = `${Buffer.from(JSON.stringify(header)).toString('base64url')}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}`
    const sig = cryptoSign('sha256', Buffer.from(unsigned), {
      key: identity.privateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64url')
    const proof = `${unsigned}.${sig}`

    const res = await fetch(`${origin}${path}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        dpop: proof,
        ...(accessToken ? { authorization: `DPoP ${accessToken}` } : {}),
      },
      body: JSON.stringify(body),
    })
    const text = await res.text()
    const json = text ? JSON.parse(text) : null
    if (
      attempt === 0 &&
      [400, 401].includes(res.status) &&
      res.headers.get('dpop-nonce') &&
      json?.error === 'use_dpop_nonce'
    ) {
      nonce = res.headers.get('dpop-nonce')
      continue
    }
    return { status: res.status, body: json }
  }
  throw new Error(`DPoP nonce exchange failed for ${path}`)
}

function fmtIso(ms) {
  return new Date(ms).toISOString()
}

function createRecordingEncryptor(masterKeyHex) {
  const masterBytes = Buffer.from(masterKeyHex, 'hex')
  const fingerprint = createHash('sha256').update(masterBytes).digest('hex').slice(0, 8)
  const subkey = createHash('sha256')
    .update(Buffer.concat([Buffer.from('veilway:session-recording:v1:'), masterBytes]))
    .digest()

  return {
    fingerprint,
    async writeVwrec(filePath, workspaceId, sessionId, recordingId, items) {
      await mkdir(dirname(filePath), { recursive: true, mode: 0o700 })
      const lines = []
      let seq = 0
      for (const item of items) {
        seq += 1
        const aad = Buffer.from(
          `veilway:recording:v1:${workspaceId}:${sessionId}:${recordingId}:${seq}`,
        )
        const nonce = randomBytes(12)
        const cipher = createCipheriv('aes-256-gcm', subkey, nonce)
        cipher.setAAD(aad)
        const plain = Buffer.from(JSON.stringify(item), 'utf8')
        const encrypted = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()])
        lines.push(
          JSON.stringify({
            v: 1,
            kid: fingerprint,
            seq,
            n: nonce.toString('base64'),
            c: encrypted.toString('base64'),
          }),
        )
      }
      const content = lines.join('\n') + '\n'
      await writeFile(filePath, content, { mode: 0o600 })
      return { sizeBytes: Buffer.byteLength(content), itemCount: seq }
    },
  }
}

function readPngDimensions(filePath) {
  const buf = readFileSync(filePath)
  assert.equal(buf.subarray(0, 8).toString('hex'), '89504e470d0a1a0a', 'Invalid PNG signature')
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
    bytes: buf.length,
  }
}

async function main() {
  const serverBin = resolveServerBinary()
  const webDist = join(repoRoot, 'web/dist')
  if (!existsSync(join(webDist, 'index.html'))) {
    throw new Error('web/dist/index.html not found. Run `pnpm --dir web build` first.')
  }

  const tempDir = await mkdtemp(join(tmpdir(), 'veilway-readme-shots-'))
  const dataDir = join(tempDir, 'data')
  await mkdir(dataDir, { recursive: true, mode: 0o700 })

  const servers = []
  let serverProc = null
  let browser = null

  try {
    const [pgPort, mysqlPort, redisPort, sshPort, httpsStub, vaultPort, gatewayPort] =
      await Promise.all([
        startTcpEchoStub(servers),
        startTcpEchoStub(servers),
        startTcpEchoStub(servers),
        startTcpEchoStub(servers),
        startHttpsStub(servers, tempDir),
        startVaultStub(servers),
        allocatePort(),
      ])

    const origin = `http://127.0.0.1:${gatewayPort}`
    const masterKeyHex = randomBytes(32).toString('hex')
    const dbPath = join(dataDir, 'gateway.db')

    const privateSigner = join(tempDir, 'agent-signer.pem')
    const keyringFile = join(tempDir, 'agent-keyring.json')
    await copyFile(join(repoRoot, 'fixtures/agent-identity/rsa-private.pem'), privateSigner)
    await chmod(privateSigner, 0o600)
    await writeFile(
      keyringFile,
      JSON.stringify({
        active_kid: 'readme-demo-key',
        signing_private_key_file: privateSigner,
        verification_keys: [
          {
            kid: 'readme-demo-key',
            public_key_pem_file: join(repoRoot, 'fixtures/agent-identity/rsa-public.pem'),
          },
        ],
      }),
    )

    serverProc = spawn(serverBin, [], {
      cwd: tempDir,
      env: {
        PATH: process.env.PATH,
        VEILWAY_DEV_MODE: 'true',
        VEILWAY_LISTEN_ADDR: `127.0.0.1:${gatewayPort}`,
        VEILWAY_DATA_DIR: dataDir,
        VEILWAY_DATABASE_URL: `sqlite://${dbPath}`,
        VEILWAY_ADMIN_AUTH_MODE: 'local',
        VEILWAY_MASTER_KEY: masterKeyHex,
        VEILWAY_PUBLIC_ORIGIN: origin,
        VEILWAY_AGENT_ISSUER: origin,
        VEILWAY_AGENT_AUDIENCE: origin,
        VEILWAY_AGENT_PUBLIC_BASE_URL: origin,
        VEILWAY_AGENT_KEYRING_PATH: keyringFile,
        VEILWAY_WEB_DIST: webDist,
        RUST_LOG: 'error',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    })

    let serverLogs = ''
    serverProc.stdout.on('data', (d) => (serverLogs += String(d)))
    serverProc.stderr.on('data', (d) => (serverLogs += String(d)))

    const deadline = Date.now() + 30_000
    while (Date.now() < deadline) {
      if (serverProc.exitCode !== null) {
        throw new Error(`veilway-server exited early:\n${serverLogs}`)
      }
      try {
        const res = await fetch(`${origin}/api/v1/auth/config`)
        if (res.ok && (await res.json()).needs_setup === true) break
      } catch {
        // Retry until ready
      }
      await delay(100)
    }

    const adminPassword = `Veilway-Demo-${randomBytes(12).toString('hex')}!`
    let cookie = ''
    let csrf = ''

    async function apiCall(path, method = 'GET', data = undefined, expectedStatus = 200) {
      const res = await fetch(`${origin}/api/v1${path}`, {
        method,
        headers: {
          origin,
          'content-type': 'application/json',
          ...(cookie ? { cookie } : {}),
          ...(csrf ? { 'x-csrf-token': csrf } : {}),
        },
        body: data === undefined ? undefined : JSON.stringify(data),
      })
      const setCookie = res.headers.get('set-cookie')
      if (setCookie) cookie = setCookie.split(';')[0]
      const text = await res.text()
      assert.equal(res.status, expectedStatus, `${method} ${path} failed (${res.status}): ${text}`)
      return text ? JSON.parse(text) : null
    }

    // 1. Setup local owner `alex` (`Alex Rivera`) and `Platform Engineering` Shared Space
    const setupRes = await apiCall(
      '/auth/setup',
      'POST',
      {
        username: 'alex',
        display_name: 'Alex Rivera',
        password: adminPassword,
      },
      201,
    )
    const ownerUser = setupRes.user
    const sessionInfo = await apiCall('/auth/session')
    csrf = sessionInfo.csrf_token

    const workspaces = await apiCall('/workspaces')
    const personalWs = workspaces.find((w) => w.role === 'owner')
    assert.ok(personalWs, 'Personal workspace missing')

    const sharedWs = await apiCall(
      '/workspaces',
      'POST',
      {
        slug: 'platform-engineering',
        display_name: 'Platform Engineering',
      },
      201,
    )
    assert.equal(sharedWs.slug, 'platform-engineering')

    // 2. Enroll two real Agent Installations via P-256 + DPoP
    async function enrollDevice(deviceName, clientName) {
      const identity = generateAgentIdentity()
      const start = await dpopPost(origin, '/api/v1/device-enrollments', identity, undefined, {
        user_id: ownerUser.id,
        device_name: deviceName,
        client_name: clientName,
        registration_id: randomUUID(),
        public_key_jwk: identity.publicJwk,
      })
      assert.equal(start.status, 201, JSON.stringify(start.body))
      const lookup = await apiCall('/device-enrollments/lookup', 'POST', {
        user_code: start.body.user_code,
      })
      await apiCall(`/device-enrollments/${lookup.id}/approve`, 'POST', {
        expected_version: lookup.version,
      })
      const consumed = await dpopPost(
        origin,
        '/api/v1/device-enrollments/token',
        identity,
        start.body.device_code,
        { enrollment_id: start.body.enrollment_id },
      )
      assert.equal(consumed.status, 200, JSON.stringify(consumed.body))
      const tokenRes = await dpopPost(origin, '/api/v1/auth/token', identity, undefined, {
        installation_id: consumed.body.installation.id,
        user_id: ownerUser.id,
        client_type: clientName,
      })
      assert.equal(tokenRes.status, 201, JSON.stringify(tokenRes.body))
      return {
        id: consumed.body.installation.id,
        deviceName,
        clientName,
      }
    }

    const macbookDevice = await enrollDevice('MacBook Pro', 'claude-code')
    const devboxDevice = await enrollDevice('Devbox', 'codex')

    // 3. Configure HashiCorp Vault Secret Backend + Dynamic 5-minute SSH CA Credential
    await apiCall(
      '/secret-backends',
      'POST',
      {
        name: 'vault-prod',
        backend_type: 'vault',
        address: `http://127.0.0.1:${vaultPort}`,
        auth: {
          method: 'approle',
          role_id: 'veilway-gateway',
          secret_id: 'approle-demo-secret',
        },
        allowed_paths: ['secret/prod', 'ssh/sign/platform-bastion'],
      },
      201,
    )

    const sshCaCred = await apiCall(
      `/workspaces/${personalWs.slug}/credentials`,
      'POST',
      {
        name: 'vault-5m-ssh-ca',
        kind: 'ssh_ca',
        description: 'Ephemeral 5-minute SSH user certificate issued by HashiCorp Vault',
        data: {
          type: 'ssh_ca',
          backend: 'vault-prod',
          mount: 'ssh',
          role: 'platform-bastion',
          ca_key_sha256: 'SHA256:8nK9x2mQpL4vR7tY1wZ5cVbN3mKjH6gF0dS2aP9oI8u',
        },
      },
      201,
    )

    // 4. Create all 5 native Application types
    const httpApp = await apiCall(
      `/workspaces/${personalWs.slug}/applications`,
      'POST',
      {
        name: 'internal-billing-api',
        type_id: 'http-tunnel',
        config: {
          access_policy: { kind: 'transparent' },
          scheme: 'https',
          host: '127.0.0.1',
          port: httpsStub.port,
          tls_ca_pem: httpsStub.tlsCa,
          allowed_path_prefix: '/v1',
          allowed_methods: 'GET,POST',
          authentication: 'bearer',
        },
        credential_bindings: {},
        inline_credentials: {
          primary: {
            type: 'token',
            secret: `vw_billing_${randomBytes(16).toString('hex')}`,
          },
        },
        policy: { enabled: true, max_duration_seconds: 30 },
      },
      201,
    )
    // Run genuine gateway connection check on `internal-billing-api`
    await apiCall(`/workspaces/${personalWs.slug}/applications/${httpApp.id}/check`, 'POST', {})

    const pgApp = await apiCall(
      `/workspaces/${personalWs.slug}/applications`,
      'POST',
      {
        name: 'prod-postgres',
        type_id: 'postgres-tunnel',
        config: {
          access_policy: { kind: 'transparent' },
          host: '127.0.0.1',
          port: pgPort,
          tls: false,
        },
        credential_bindings: {},
        inline_credentials: {
          primary: {
            type: 'password',
            username: 'analytics_ro',
            password: `pg_${randomBytes(16).toString('hex')}`,
          },
        },
        policy: { enabled: true, max_duration_seconds: 60 },
        save_as_draft: true,
      },
      201,
    )

    const mysqlApp = await apiCall(
      `/workspaces/${personalWs.slug}/applications`,
      'POST',
      {
        name: 'billing-mysql',
        type_id: 'mysql-tunnel',
        config: {
          host: '127.0.0.1',
          port: mysqlPort,
          tls: false,
          access_policy: { kind: 'transparent' },
        },
        credential_bindings: {},
        inline_credentials: {
          primary: {
            type: 'password',
            username: 'readonly_agent',
            password: `my_${randomBytes(16).toString('hex')}`,
          },
        },
        policy: { enabled: true, max_duration_seconds: 60 },
        save_as_draft: true,
      },
      201,
    )

    const redisApp = await apiCall(
      `/workspaces/${personalWs.slug}/applications`,
      'POST',
      {
        name: 'session-redis',
        type_id: 'redis-tunnel',
        config: {
          access_policy: { kind: 'transparent' },
          host: '127.0.0.1',
          port: redisPort,
          tls: false,
        },
        credential_bindings: {},
        inline_credentials: {
          primary: {
            type: 'password',
            username: 'default',
            password: `rd_${randomBytes(16).toString('hex')}`,
          },
        },
        policy: { enabled: true, max_duration_seconds: 60 },
        save_as_draft: true,
      },
      201,
    )

    const sshApp = await apiCall(
      `/workspaces/${personalWs.slug}/applications`,
      'POST',
      {
        name: 'prod-bastion-ssh',
        type_id: 'ssh-tunnel',
        config: {
          access_policy: { kind: 'transparent' },
          host: '127.0.0.1',
          port: sshPort,
          user: 'alex',
          description: 'Production bastion host · ephemeral Vault SSH CA certificate',
          authentication: 'certificate',
          host_key_sha256: 'SHA256:4vL9pQ2xM7kR1wT8nZ5cVbF3mJhG6dS0aP9oK2uY7eI',
          allow_sftp: false,
          allow_tcp_forwarding: true,
          allow_remote_tcp_forwarding: false,
          allow_streamlocal_forwarding: false,
          allow_agent_forwarding: false,
          allow_x11_forwarding: false,
          stream_exec_output: false,
        },
        credential_bindings: {
          primary: `cred_${sshCaCred.id}`,
        },
        policy: { enabled: true, max_duration_seconds: 1800 },
        save_as_draft: true,
      },
      201,
    )

    // Share key applications into `Platform Engineering` Shared Space
    for (const app of [pgApp, httpApp, sshApp]) {
      await apiCall(
        `/workspaces/${sharedWs.slug}/applications/${app.id}/shares`,
        'POST',
        {},
        201,
      )
    }

    // 5. Mark all 5 native Applications as Connected using the exact serde structure from `httpApp`
    //    and seed realistic encrypted `.vwrec` session activities & output-only SSH terminal frames.
    const encryptor = createRecordingEncryptor(masterKeyHex)
    const nowMs = Date.now()
    const expiresEpoch = Math.floor(nowMs / 1000) + 30 * 86400

    const sshReplaySessionId = randomUUID()
    const sshTerminalRecordingId = randomUUID()

    const terminalOutputText = [
      '\x1b[1;32malex@prod-bastion\x1b[0m:\x1b[1;34m~\x1b[0m$ systemctl status billing-worker --no-pager',
      '● billing-worker.service - Veilway Billing Settlement Worker',
      '     Loaded: loaded (/etc/systemd/system/billing-worker.service; enabled)',
      '     Active: active (running) since Sat 2026-12-20 12:41:08 UTC; 28m ago',
      '   Main PID: 18420 (billing-worker) · Memory: 64.2M · CPU: 4.812s',
      '     CGroup: /system.slice/billing-worker.service',
      '             └─18420 /usr/local/bin/billing-worker --queue settlements',
      'Dec 20 13:07:01 prod-bastion billing-worker[18420]: settled batch=4091 ok',
      '\x1b[1;32malex@prod-bastion\x1b[0m:\x1b[1;34m~\x1b[0m$ df -h /var/lib/billing',
      'Filesystem      Size  Used Avail Use% Mounted on',
      '/dev/nvme1n1p1  200G   68G  132G  34% /var/lib/billing',
      '\x1b[1;32malex@prod-bastion\x1b[0m:\x1b[1;34m~\x1b[0m$ logout',
    ].join('\r\n')

    const terminalFrames = [
      {
        type: 'header',
        cols: 82,
        rows: 20,
        term: 'xterm-256color',
        timestamp: Math.floor((nowMs - 75_000) / 1000),
      },
      {
        type: 'output',
        t: 0.4,
        stream: 1,
        data: terminalOutputText.slice(0, 420),
      },
      {
        type: 'output',
        t: 6.8,
        stream: 1,
        data: terminalOutputText.slice(420),
      },
    ]

    const sshTermRelPath = `${sshReplaySessionId}/${sshTerminalRecordingId}.vwrec`
    const sshTermStats = await encryptor.writeVwrec(
      join(dataDir, 'recordings', sshTermRelPath),
      personalWs.id,
      sshReplaySessionId,
      sshTerminalRecordingId,
      terminalFrames,
    )

    const seededSessions = [
      // Earlier sessions across the last hour so the 24-bucket histogram and all 5 service wires light up cleanly (2+ events per service)
      {
        id: randomUUID(),
        app: redisApp,
        protocol: 'redis',
        operation: 'redis.connect',
        device: devboxDevice,
        startedOffsetMs: -51 * 60_000,
        durationMs: 145,
        bytesIn: 280,
        bytesOut: 1120,
        activities: [
          {
            offsetMs: -51 * 60_000 + 60,
            payload: {
              kind: 'redis_command',
              command: 'HGETALL',
              key: 'ratelimit:tenant:acme',
              arg_count: 1,
              preview: 'HGETALL ratelimit:tenant:acme',
              redacted: false,
              truncated: false,
              status: 'ok',
              latency_ms: 1,
            },
          },
        ],
      },
      {
        id: randomUUID(),
        app: mysqlApp,
        protocol: 'mysql',
        operation: 'mysql.connect',
        device: macbookDevice,
        startedOffsetMs: -42 * 60_000,
        durationMs: 260,
        bytesIn: 490,
        bytesOut: 4320,
        activities: [
          {
            offsetMs: -42 * 60_000 + 85,
            payload: {
              kind: 'mysql_query',
              sql: 'SELECT batch_id, count(*), sum(amount_cents) FROM ledger_entries GROUP BY batch_id ORDER BY batch_id DESC LIMIT 10',
              truncated: false,
              database: 'billing',
              status: 'ok',
              latency_ms: 5,
            },
          },
        ],
      },
      {
        id: randomUUID(),
        app: pgApp,
        protocol: 'postgres',
        operation: 'postgres.connect',
        device: macbookDevice,
        startedOffsetMs: -33 * 60_000,
        durationMs: 420,
        bytesIn: 680,
        bytesOut: 9840,
        activities: [
          {
            offsetMs: -33 * 60_000 + 120,
            payload: {
              kind: 'postgres_query',
              sql: 'SELECT tenant_id, count(*) FROM active_subscriptions GROUP BY 1 ORDER BY 2 DESC LIMIT 10',
              truncated: false,
              status: 'ok',
              command_tag: 'SELECT 10',
              latency_ms: 7,
            },
          },
        ],
      },
      {
        id: randomUUID(),
        app: sshApp,
        protocol: 'ssh',
        operation: 'ssh.connect',
        device: macbookDevice,
        startedOffsetMs: -24 * 60_000,
        durationMs: 320,
        bytesIn: 410,
        bytesOut: 1860,
        activities: [
          {
            offsetMs: -24 * 60_000 + 90,
            payload: {
              kind: 'ssh_exec',
              channel_id: 0,
              command: 'uptime && uname -sr',
              truncated: false,
              pty: false,
              exit_status: 0,
              bytes_out: 96,
              latency_ms: 19,
            },
          },
        ],
      },
      {
        id: randomUUID(),
        app: httpApp,
        protocol: 'http',
        operation: 'http.connect',
        device: macbookDevice,
        startedOffsetMs: -16 * 60_000,
        durationMs: 140,
        bytesIn: 480,
        bytesOut: 3920,
        activities: [
          {
            offsetMs: -16 * 60_000 + 45,
            payload: {
              kind: 'http_request',
              method: 'GET',
              path: '/v1/health/workers',
              route_id: 'default',
              authentication: 'bearer',
              status: 200,
              outcome: 'completed',
              bytes_in: 180,
              bytes_out: 1640,
              latency_ms: 9,
            },
          },
        ],
      },
      {
        id: randomUUID(),
        app: redisApp,
        protocol: 'redis',
        operation: 'redis.connect',
        device: devboxDevice,
        startedOffsetMs: -9 * 60_000,
        durationMs: 95,
        bytesIn: 240,
        bytesOut: 890,
        activities: [
          {
            offsetMs: -9 * 60_000 + 35,
            payload: {
              kind: 'redis_command',
              command: 'GET',
              key: 'session:checkout:9f3a2c',
              arg_count: 1,
              preview: 'GET session:checkout:9f3a2c',
              redacted: false,
              truncated: false,
              status: 'ok',
              latency_ms: 1,
            },
          },
        ],
      },
      {
        id: sshReplaySessionId,
        app: sshApp,
        protocol: 'ssh',
        operation: 'ssh.connect',
        device: macbookDevice,
        startedOffsetMs: -120_000,
        durationMs: 96_000,
        bytesIn: 1480,
        bytesOut: 4920,
        terminalRecording: {
          id: sshTerminalRecordingId,
          relPath: sshTermRelPath,
          sizeBytes: sshTermStats.sizeBytes,
          itemCount: sshTermStats.itemCount,
          durationMs: 11_400,
        },
        activities: [
          {
            offsetMs: -115_000,
            payload: {
              kind: 'ssh_exec',
              channel_id: 0,
              command: 'systemctl status billing-worker --no-pager',
              truncated: false,
              pty: false,
              exit_status: 0,
              bytes_out: 1184,
              latency_ms: 28,
            },
          },
          {
            offsetMs: -95_000,
            payload: {
              kind: 'ssh_shell',
              channel_id: 1,
              recording_id: sshTerminalRecordingId,
              term: 'xterm-256color',
              cols: 82,
              rows: 20,
              exit_status: 0,
              duration_ms: 11_400,
            },
          },
          {
            offsetMs: -32_000,
            payload: {
              kind: 'ssh_subsystem',
              channel_id: 2,
              name: 'sftp',
              outcome: 'sftp_disabled',
              duration_ms: 1,
            },
          },
        ],
      },
      {
        id: randomUUID(),
        app: httpApp,
        protocol: 'http',
        operation: 'http.connect',
        device: devboxDevice,
        startedOffsetMs: -75_000,
        durationMs: 42_000,
        bytesIn: 610,
        bytesOut: 5240,
        activities: [
          {
            offsetMs: -70_000,
            payload: {
              kind: 'http_request',
              method: 'DELETE',
              path: '/v1/admin/purge',
              route_id: 'default',
              authentication: 'bearer',
              status: 403,
              outcome: 'method_blocked',
              bytes_in: 194,
              bytes_out: 216,
              latency_ms: 2,
            },
          },
          {
            offsetMs: -45_000,
            payload: {
              kind: 'http_request',
              method: 'GET',
              path: '/v1/settlements?window',
              route_id: 'default',
              authentication: 'bearer',
              status: 200,
              outcome: 'completed',
              bytes_in: 220,
              bytes_out: 4820,
              latency_ms: 11,
            },
          },
        ],
      },
      {
        id: randomUUID(),
        app: mysqlApp,
        protocol: 'mysql',
        operation: 'mysql.connect',
        device: devboxDevice,
        startedOffsetMs: -60_000,
        durationMs: 180,
        bytesIn: 520,
        bytesOut: 1180,
        activities: [
          {
            offsetMs: -58_000,
            payload: {
              kind: 'mysql_query',
              sql: 'UPDATE ledger_entries SET reconciled = 1 WHERE batch_id = 4092',
              truncated: false,
              database: 'billing',
              status: 'error',
              error_code: 1142,
              error_message:
                "UPDATE command denied to user 'readonly_agent'@'10.24.0.14' for table 'ledger_entries'",
              latency_ms: 6,
            },
          },
        ],
      },
      {
        id: randomUUID(),
        app: pgApp,
        protocol: 'postgres',
        operation: 'postgres.connect',
        device: macbookDevice,
        startedOffsetMs: -22_000,
        durationMs: 310,
        bytesIn: 540,
        bytesOut: 6420,
        activities: [
          {
            offsetMs: -20_000,
            payload: {
              kind: 'postgres_query',
              sql: 'SELECT id, status, total_cents FROM invoices WHERE settled_at IS NULL LIMIT 25',
              truncated: false,
              status: 'ok',
              command_tag: 'SELECT 25',
              latency_ms: 4,
            },
          },
        ],
      },
    ]

    const db = new DatabaseSync(dbPath)
    try {
      const checkedRow = db
        .prepare('SELECT connection_state FROM applications WHERE id = ?')
        .get(httpApp.id)
      assert.ok(checkedRow?.connection_state, 'Expected checked connection_state JSON')
      const templateState = JSON.parse(checkedRow.connection_state)
      assert.equal(templateState.state, 'connected')

      const updateStateStmt = db.prepare(
        'UPDATE applications SET connection_state = ? WHERE id = ?',
      )
      for (const [index, app] of [pgApp, mysqlApp, redisApp, sshApp].entries()) {
        const stateJson = JSON.stringify({
          ...templateState,
          checked_config_version: app.config_version ?? 1,
          latency_ms: index + 1,
        })
        updateStateStmt.run(stateJson, app.id)
      }

      const insertSessionStmt = db.prepare(
        `INSERT INTO connection_sessions (
          id, workspace_id, user_id, resource_owner_user_id, device_id, application_id,
          protocol, source_kind, config_version, status, context_json,
          started_at, established_at, ended_at, close_reason, duration_ms,
          bytes_in, bytes_out, activity_count, dropped_events, observer_degraded,
          has_recording, recording_bytes, recording_expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'personal', 1, 'closed', ?, ?, ?, ?, 'closed', ?, ?, ?, ?, 0, 0, 1, ?, ?)`,
      )

      const insertRecordingStmt = db.prepare(
        `INSERT INTO session_recordings (
          id, session_id, workspace_id, kind, channel_label, format,
          storage_rel_path, key_fingerprint, size_bytes, item_count, duration_ms,
          started_at, ended_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )

      for (const session of seededSessions) {
        const startedMs = nowMs + session.startedOffsetMs
        const establishedMs = startedMs + 18
        const endedMs = startedMs + session.durationMs
        const actRecordingId = randomUUID()
        const actRelPath = `${session.id}/${actRecordingId}.vwrec`

        const activityEvents = session.activities.map((entry, idx) => ({
          seq: idx + 1,
          occurred_at_ms: nowMs + entry.offsetMs,
          protocol: session.protocol,
          ...entry.payload,
        }))

        const actStats = await encryptor.writeVwrec(
          join(dataDir, 'recordings', actRelPath),
          personalWs.id,
          session.id,
          actRecordingId,
          activityEvents,
        )

        const totalRecordingBytes =
          actStats.sizeBytes + (session.terminalRecording?.sizeBytes ?? 0)

        const context = {
          user_id: ownerUser.id,
          user_name: 'Alex Rivera',
          device_name: session.device.deviceName,
          client_type: session.device.clientName,
          application_id: session.app.id,
          application_name: session.app.name,
          application_type: session.app.type_id,
          operation: session.operation,
          connection: {
            id: session.id,
            config_version: 1,
            credential_versions: {},
            source: { kind: 'personal', workspace_id: personalWs.id },
            resource_owner_user_id: ownerUser.id,
            close_reason: 'closed',
            established: true,
          },
        }

        insertSessionStmt.run(
          session.id,
          personalWs.id,
          ownerUser.id,
          ownerUser.id,
          session.device.id,
          session.app.id,
          session.protocol,
          JSON.stringify(context),
          fmtIso(startedMs),
          fmtIso(establishedMs),
          fmtIso(endedMs),
          session.durationMs,
          session.bytesIn,
          session.bytesOut,
          activityEvents.length,
          totalRecordingBytes,
          expiresEpoch,
        )

        insertRecordingStmt.run(
          actRecordingId,
          session.id,
          personalWs.id,
          'activity',
          null,
          'ndjson_v1',
          actRelPath,
          encryptor.fingerprint,
          actStats.sizeBytes,
          actStats.itemCount,
          session.durationMs,
          fmtIso(startedMs),
          fmtIso(endedMs),
          expiresEpoch,
        )

        if (session.terminalRecording) {
          insertRecordingStmt.run(
            session.terminalRecording.id,
            session.id,
            personalWs.id,
            'terminal',
            'shell#1',
            'terminal_v1',
            session.terminalRecording.relPath,
            encryptor.fingerprint,
            session.terminalRecording.sizeBytes,
            session.terminalRecording.itemCount,
            session.terminalRecording.durationMs,
            fmtIso(startedMs + 4000),
            fmtIso(startedMs + 4000 + session.terminalRecording.durationMs),
            expiresEpoch,
          )
        }
      }

      // Also insert two gateway policy denial audit_events so `Errors & denials -> Stopped at veil` lights up with plural counts!
      const insertDeniedStmt = db.prepare(
        `INSERT INTO audit_events (
          id, workspace_id, occurred_at, agent_id, session_id, tool_name,
          normalized_input_hash, decision_allow, status, error_code,
          latency_ms, bytes_in, bytes_out, context_json
        ) VALUES (?, ?, ?, ?, ?, 'http.connection.rejected', ?, 0, 'denied', 'CAPABILITY_DENIED', 1, 64, 0, ?)`,
      )
      for (const offsetMinutes of [28, 19]) {
        insertDeniedStmt.run(
          randomUUID(),
          personalWs.id,
          fmtIso(nowMs - offsetMinutes * 60_000),
          devboxDevice.id,
          randomUUID(),
          createHash('sha256').update(`demo-denial-${offsetMinutes}`).digest('hex'),
          JSON.stringify({
            user_id: ownerUser.id,
            user_name: 'Alex Rivera',
            device_name: devboxDevice.deviceName,
            client_type: devboxDevice.clientName,
            application_id: httpApp.id,
            application_name: httpApp.name,
            application_type: httpApp.type_id,
            operation: 'http.connect',
          }),
        )
      }
    } finally {
      db.close()
    }

    await mkdir(ASSETS_DIR, { recursive: true })

    // 6. Launch Playwright Chromium at 1440x900 @ 2x (2880x1800 Retina) in English
    browser = await chromium.launch({ headless: true })
    const context = await browser.newContext({
      viewport: VIEWPORT,
      deviceScaleFactor: DEVICE_SCALE_FACTOR,
      locale: 'en-US',
      colorScheme: 'light',
    })
    await context.addInitScript(() => {
      localStorage.setItem('veilway.locale', 'en')
      localStorage.setItem('veilway.theme', 'light')
    })

    const page = await context.newPage()
    const browserErrors = []
    page.on('pageerror', (err) => browserErrors.push(`pageerror: ${err.message}`))
    page.on('console', (msg) => {
      if (msg.type() === 'error') browserErrors.push(`console.error: ${msg.text()}`)
    })

    // Sign in via real UI
    await page.goto(`${origin}/login`, { waitUntil: 'networkidle' })
    await page.getByRole('textbox', { name: 'Username' }).fill('alex')
    await page.locator('input[type="password"]').fill(adminPassword)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await page.waitForURL(`${origin}/overview`)

    // Select "Last hour" window so the 24-bucket histogram spreads nicely across the hour
    await page.getByRole('button', { name: 'Last hour', exact: true }).click()
    await page.locator('[data-testid="live-feed-stream"]').waitFor({ state: 'visible' })
    // Wait for latency probes and feed hydration to settle
    await delay(1200)
    // Frame both the entire 3-plane Gateway Flow Map and the top 4 rows of Live Activity Feed cleanly
    await page.evaluate(() => {
      const mainEl = document.getElementById('main-content')
      const stageEl = document.querySelector('.flow-stage-desktop')
      if (mainEl && stageEl) {
        const offset = stageEl.getBoundingClientRect().top - mainEl.getBoundingClientRect().top
        mainEl.scrollTop = Math.max(0, Math.round(mainEl.scrollTop + offset + 2))
      }
    })
    // Move mouse to top-left corner so Live Activity Feed shows green `LIVE` (not `Hover paused`)
    await page.mouse.move(4, 4)
    await delay(250)

    const shot1Path = join(ASSETS_DIR, 'overview-live-feed.png')
    await page.screenshot({ path: shot1Path, fullPage: false })

    // Screenshot 3: Open `ConnectionSessionDetailModal` on `prod-bastion-ssh`
    await page.evaluate(() => {
      const mainEl = document.getElementById('main-content')
      const feedEl = document.querySelector('[data-testid="live-feed-stream"]')
      if (mainEl && feedEl) {
        const offset = feedEl.getBoundingClientRect().top - mainEl.getBoundingClientRect().top
        mainEl.scrollTop = Math.max(0, Math.round(mainEl.scrollTop + offset - 24))
      }
    })
    await delay(200)
    const shellRow = page
      .locator('.audit-stream-row')
      .filter({ hasText: 'shell (xterm-256color' })
      .first()
    await shellRow.click()
    const sessionDialog = page.getByRole('dialog', { name: 'Connection session details' })
    await sessionDialog.waitFor({ state: 'visible' })
    await sessionDialog.getByRole('tab', { name: /Terminal playback/i }).click()
    await sessionDialog.getByRole('link', { name: 'Download .cast' }).waitFor({ state: 'visible' })
    // Ensure the output-only privacy caption below the terminal screen is fully framed inside the drawer
    await page.evaluate(() => {
      const dialog = document.querySelector('dialog.base-dialog--drawer')
      const body = dialog?.querySelector('.overflow-y-auto')
      if (body && body.scrollHeight > body.clientHeight) {
        body.scrollTop = body.scrollHeight - body.clientHeight
      }
    })
    await page.mouse.move(4, 4)
    await delay(300)

    const shot3Path = join(ASSETS_DIR, 'session-timeline-replay.png')
    await page.screenshot({ path: shot3Path, fullPage: false })

    // Screenshot 2: Navigate to `/applications/new` (crisp unblurred full-page application studio)
    // Select `SSH (native connection)`, bind Vault SSH CA credential (`vault-5m-ssh-ca`), configure
    // 1 jump route badge, and frame the granular SSH channel boundary switches (`Forwarding & output`).
    await page.goto(`${origin}/applications/new`, { waitUntil: 'networkidle' })
    await delay(400)
    const typeTabs = page.locator('[data-testid="application-type-tabs"]')
    await typeTabs.waitFor({ state: 'visible' })
    await typeTabs.getByRole('tab', { name: /SSH/i }).click()
    await delay(250)
    // Populate identity & Vault SSH CA credential on General tab first
    await page.locator('[data-application-name] input, input[data-application-name]').first().fill('prod-bastion-ssh').catch(async () => {
      await page.getByLabel('Application name').fill('prod-bastion-ssh')
    })
    await page.locator('input[data-config-field="host"]').fill('10.24.0.10')
    await page.locator('input[data-config-field="user"]').fill('alex')
    await page.locator('[data-credential-mode="reusable"]').click()
    // Configure 1 jump on Routing tab so `Routing · 1 jump` summary appears in the tab bar
    await page.locator('[data-form-tab="routing"]').click()
    await page.getByRole('radio', { name: 'SSH jump chain' }).click()
    await page.getByRole('button', { name: 'Add SSH jump', exact: true }).click()
    // Switch to `Forwarding & output` tab and toggle `Allow local SSH port forwarding` ON while keeping `Allow SFTP file transfer` OFF
    await page.locator('[data-form-tab="capabilities"]').click()
    await page.getByRole('switch', { name: 'Allow local SSH port forwarding' }).click()
    await page.mouse.move(4, 4)
    await delay(300)

    const shot2Path = join(ASSETS_DIR, 'application-secretless-policy.png')
    await page.screenshot({ path: shot2Path, fullPage: false })

    assert.deepEqual(browserErrors, [], `Unexpected browser runtime errors: ${browserErrors.join('; ')}`)
    for (const shotPath of [shot1Path, shot2Path, shot3Path]) {
      const info = readPngDimensions(shotPath)
      const fileStat = await stat(shotPath)
      assert.equal(info.width, 2880, `Expected 2880px width for ${shotPath}`)
      assert.equal(info.height, 1800, `Expected 1800px height for ${shotPath}`)
      console.log(
        `Captured ${shotPath.replace(repoRoot + '/', '')}: ${info.width}x${info.height} (${(fileStat.size / 1024).toFixed(1)} KB)`,
      )
    }
  } finally {
    if (browser) await browser.close().catch(() => {})
    if (serverProc && serverProc.exitCode === null) {
      serverProc.kill('SIGTERM')
      await Promise.race([once(serverProc, 'close'), delay(4000)]).catch(() => {})
      if (serverProc.exitCode === null) serverProc.kill('SIGKILL')
    }
    for (const srv of servers) {
      srv.closeAllConnections?.()
      srv.close()
    }
    await rm(tempDir, { recursive: true, force: true }).catch(() => {})
  }
}

await main()
