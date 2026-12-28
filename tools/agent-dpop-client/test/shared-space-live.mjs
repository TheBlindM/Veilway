// Real multi-account native HTTP through the gateway and the MCP stdio adapter.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, writeFile, rm, copyFile, chmod } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import https from 'node:https';
import net from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const directory = await mkdtemp(join(tmpdir(), 'veilway-shared-space-'));
const children = new Set();
const servers = [];
const checks = [];
const reportPath = resolve(process.env.VEILWAY_QA_REPORT || join(root, '.scratch/shared-space-qa/report.json'));
const dockerImage = process.env.VEILWAY_TEST_CONTAINER_IMAGE;
const containerName = `veilway-shared-qa-${randomBytes(8).toString('hex')}`;
const upstreamHost = dockerImage ? 'host.docker.internal' : '127.0.0.1';
let volumeCreated = false;
let stage = 'setup';
let gateway;
const docker = (args, timeout = 20000) => execFileSync('docker', args, { encoding: 'utf8', timeout });
function child(command, args, options = {}) {
  const proc = spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'], ...options });
  children.add(proc);
  let stdout = '', stderr = '';
  proc.stdout.on('data', bytes => { stdout = (stdout + bytes).slice(-1024 * 1024); });
  proc.stderr.on('data', bytes => { stderr = (stderr + bytes).slice(-32768); });
  const done = new Promise((done) => {
    proc.once('error', () => done({ code: -1, stdout, stderr }));
    proc.once('close', code => { children.delete(proc); done({ code, stdout, stderr }); });
  });
  return { proc, done, output: () => stdout + stderr };
}
async function until(check, timeout = 20000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) { if (await check()) return; await delay(100); }
  throw new Error(`Timed out: ${stage}`);
}
async function listen(server) {
  servers.push(server); server.listen(0, '127.0.0.1'); await once(server, 'listening');
  return server.address().port;
}
async function port() {
  const socket = net.createServer(); const number = await listen(socket);
  await new Promise(done => socket.close(done)); return number;
}
async function cleanup() {
  if (volumeCreated) {
    for (const args of [['rm', '--force', containerName], ['volume', 'rm', containerName]]) {
      try { docker(args, 10000); } catch {}
    }
  }
  for (const proc of children) proc.kill('SIGTERM');
  for (const server of servers) { server.closeAllConnections?.(); server.close(); }
  await delay(150);
  for (const proc of children) if (proc.exitCode === null) proc.kill('SIGKILL');
  await rm(directory, { recursive: true, force: true });
}
process.once('SIGTERM', () => { void cleanup().finally(() => process.exit(0)); });
process.once('SIGINT', () => { void cleanup().finally(() => process.exit(130)); });
const check = (name) => { checks.push(name); console.log(`PASS ${name}`); };
function host(env) {
  const cli = child(process.execPath, [join(root, 'tools/agent-dpop-client/agent.mjs'), 'connect'], { env });
  let id = 0, buffer = '';
  const pending = new Map();
  cli.proc.stdout.on('data', chunk => {
    buffer += chunk;
    let end;
    while ((end = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, end); buffer = buffer.slice(end + 1);
      if (!line.trim()) continue;
      const value = JSON.parse(line); const waiter = pending.get(value.id);
      if (waiter) { pending.delete(value.id); clearTimeout(waiter.timer); waiter.resolve(value); }
    }
  });
  return {
    ...cli,
    rpc(method, params = {}) {
      const requestId = ++id;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => { pending.delete(requestId); reject(new Error(`MCP timeout: ${method}`)); }, 20000);
        pending.set(requestId, { resolve, timer });
        cli.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: requestId, method, params }) + '\n');
      });
    },
    async initialize() {
      const response = await this.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'shared-space-qa', version: '1' } });
      assert.ok(response.result, JSON.stringify(response));
      cli.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    },
    call(name, args = {}) { return this.rpc('tools/call', { name, arguments: args }); },
  };
}
function value(result) {
  assert.ok(result.result && !result.result.isError, JSON.stringify(result));
  return JSON.parse(result.result.content[0].text);
}
function denied(result) { assert.ok(result.error || result.result?.isError, JSON.stringify(result)); }

try {
  const caKey = join(directory, 'ca.key'), ca = join(directory, 'ca.pem');
  const key = join(directory, 'upstream.key'), cert = join(directory, 'upstream.pem');
  const csr = join(directory, 'upstream.csr'), extensions = join(directory, 'upstream.ext');
  const openssl = (...args) => execFileSync('openssl', args, { stdio: 'ignore', timeout: 10000 });
  openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', caKey, '-out', ca,
    '-subj', '/CN=Veilway shared test CA', '-days', '1', '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
  openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', csr, '-subj', '/CN=Veilway upstream');
  const upstreamSan = dockerImage ? `DNS:${upstreamHost}` : `IP:${upstreamHost}`;
  await writeFile(extensions, `subjectAltName=${upstreamSan}\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n`);
  openssl('x509', '-req', '-in', csr, '-CA', ca, '-CAkey', caKey, '-CAcreateserial', '-out', cert, '-extfile', extensions, '-days', '1');
  const tlsCa = await readFile(ca, 'utf8');
  const upstreamSecret = randomBytes(32).toString('hex');
  let stored = 'initial', upstreamWrites = 0, upstreamRequests = 0;
  const upstreamPort = await listen(https.createServer({ key: await readFile(key), cert: await readFile(cert) }, async (req, res) => {
    upstreamRequests++;
    if (req.headers['x-api-key'] !== upstreamSecret) { res.writeHead(401); return res.end('{}'); }
    if (!req.url.startsWith('/qa')) { res.writeHead(404); return res.end('{}'); }
    if (req.url === '/qa/upstream-error') {
      res.writeHead(418, { 'content-type': 'text/plain' });
      return res.end('upstream response');
    }
    if (req.method === 'POST') {
      let body = ''; for await (const chunk of req) body += chunk;
      stored = JSON.parse(body).value; upstreamWrites++;
    }
    res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ value: stored }));
  }));
  const gatewayPort = await port(); const origin = `http://127.0.0.1:${gatewayPort}`;
  await copyFile(join(root, 'fixtures/agent-identity/rsa-private.pem'), join(directory, 'issuer.pem'));
  await chmod(join(directory, 'issuer.pem'), 0o600);
  await writeFile(join(directory, 'keyring.json'), JSON.stringify({ active_kid: 'qa', signing_private_key_file: join(directory, 'issuer.pem'), verification_keys: [{ kid: 'qa', public_key_pem_file: join(root, 'fixtures/agent-identity/rsa-public.pem') }] }));
  const gatewayOptions = { cwd: directory, env: {
    PATH: process.env.PATH, VEILWAY_DEV_MODE: 'true', VEILWAY_LISTEN_ADDR: `127.0.0.1:${gatewayPort}`,
    VEILWAY_DATABASE_URL: `sqlite://${join(directory, 'gateway.db')}`, VEILWAY_MASTER_KEY: randomBytes(32).toString('hex'),
    VEILWAY_PUBLIC_ORIGIN: origin, VEILWAY_AGENT_ISSUER: origin, VEILWAY_AGENT_AUDIENCE: origin,
    VEILWAY_AGENT_PUBLIC_BASE_URL: origin, VEILWAY_AGENT_KEYRING_PATH: join(directory, 'keyring.json'),
    VEILWAY_WEB_DIST: join(root, 'web/dist'), RUST_LOG: 'error',
  } };
  let dockerArgs;
  if (dockerImage) {
    assert.match(dockerImage, /^[a-zA-Z0-9][a-zA-Z0-9.:/@_-]*$/, 'Expected a local test image name');
    docker(['volume', 'create', containerName]);
    volumeCreated = true;
    dockerArgs = ['run', '--rm', '--pull=never', '--name', containerName, '--read-only', '--cap-drop', 'ALL',
      '--security-opt', 'no-new-privileges', '--tmpfs', '/tmp:rw,noexec,nosuid,size=16m',
      '--mount', `type=volume,source=${containerName},target=/data`,
      '--publish', `127.0.0.1:${gatewayPort}:8080`, '--env', `VEILWAY_PUBLIC_ORIGIN=${origin}`,
      dockerImage];
  }
  async function startGateway() {
    gateway = dockerArgs
      ? child('docker', dockerArgs)
      : child(process.env.VEILWAY_SERVER_BIN || join(root, 'target/debug/veilway-server'), [], gatewayOptions);
    await until(async () => {
      if (gateway.proc.exitCode !== null) throw new Error(`Gateway failed: ${gateway.output()}`);
      try { return (await fetch(`${origin}/readyz`)).ok; } catch { return false; }
    }, 60000);
  }
  stage = 'gateway startup';
  await startGateway();
  async function request(account, path, method = 'GET', data, expected = 200) {
    const response = await fetch(`${origin}/api/v1${path}`, { method, headers: {
      origin, 'content-type': 'application/json', ...(account?.cookie ? { cookie: account.cookie, 'x-csrf-token': account.csrf } : {}),
    }, body: data === undefined ? undefined : JSON.stringify(data) });
    const body = await response.text();
    assert.equal(response.status, expected, `${method} ${path}: ${body}`);
    return { body: body ? JSON.parse(body) : null, cookie: response.headers.get('set-cookie')?.split(';')[0] };
  }
  async function account(username, first = false) {
    const password = `Qa-${randomBytes(16).toString('hex')}!`;
    const result = await request(null, first ? '/auth/setup' : '/auth/register', 'POST', { username, display_name: `QA ${username}`, password }, 201);
    const a = { username, password, user: result.body.user, cookie: result.cookie };
    a.csrf = (await request(a, '/auth/session')).body.csrf_token;
    a.personal = (await request(a, '/workspaces')).body.find(ws => ws.role === 'owner').slug;
    return a;
  }
  stage = 'creating real accounts';
  const owner = await account('qa_owner', true);
  await request(owner, '/settings', 'PUT', { allow_registration: true });
  const editor = await account('qa_editor');
  const member = await account('qa_member');
  const outsider = await account('qa_outsider');
  const applicant = await account('qa_applicant');
  assert.equal(new Set([owner, editor, member, outsider, applicant].map(a => a.personal)).size, 5);
  check('five independent accounts and personal scopes');
  assert.ok((await request(member, '/application-types')).body.some(type => type.type_id === 'http-tunnel'));
  const memberDevice = await pair(member);
  await request(owner, '/workspaces', 'POST', { slug: 'qa-team', display_name: 'QA shared team' }, 201);
  await request(owner, '/workspaces', 'POST', { slug: 'qa-second', display_name: 'QA second share' }, 201);
  const team = '/workspaces/qa-team';
  let settings = (await request(owner, `${team}/join-settings`)).body;
  await request(owner, `${team}/join-settings`, 'PUT', { require_approval: false, discoverable: true, invite_role: 'member', member_limit: 20, link_ttl_seconds: 86400, version: settings.version });
  settings = (await request(owner, `${team}/invite-code`, 'POST', {})).body;
  for (const a of [editor, member]) await request(a, `${team}/join`, 'POST', { code: settings.invite_code });
  const secondInvite = (await request(owner, '/workspaces/qa-second/invite-code', 'POST', {})).body;
  await request(member, '/workspaces/qa-second/join', 'POST', { code: secondInvite.invite_code });
  let members = (await request(owner, `${team}/members`)).body;
  let editorMembership = members.find(m => m.user.id === editor.user.id);
  await request(owner, `${team}/members/${editor.user.id}`, 'PUT', { role: 'editor', version: editorMembership.version });
  await request(member, `${team}/join-settings`, 'GET', undefined, 403);
  await request(editor, `${team}/invite-code`, 'POST', {}, 403);
  await request(outsider, `${team}/applications`, 'GET', undefined, 403);
  check('joining, role promotion, owner-only controls and outsider isolation');
  const earlyDevice = await pair(owner, 'before-applications');
  assert.equal(value(await earlyDevice.client.call('applications_list')).applications.length, 0);
  const credential = (await request(owner, `/workspaces/${owner.personal}/credentials`, 'POST', { name: 'qa-api-key', kind: 'token', data: { secret: upstreamSecret } }, 201)).body;
  const config = { scheme: 'https', host: upstreamHost, port: upstreamPort, tls_ca_pem: tlsCa,
    access_policy: { kind: 'transparent' },
    allowed_path_prefix: '/qa', allowed_methods: 'GET,POST', allowed_headers: 'content-type',
    authentication: 'header', injection_name: 'x-api-key' };
  const newApplication = { name: 'QA state API', type_id: 'http-tunnel',
    config, credential_bindings: { primary: `cred_${credential.id}` }, policy: { enabled: true, max_duration_seconds: 30 } };
  const app = (await request(owner, `/workspaces/${owner.personal}/applications`, 'POST', newApplication, 201)).body;
  await request(owner, `/workspaces/${owner.personal}/applications/${app.id}/check`, 'POST', {});
  const firstShare = (await request(owner, `${team}/applications/${app.id}/shares`, 'POST', {}, 201)).body;
  const second = '/workspaces/qa-second';
  const secondShare = (await request(owner, `${second}/applications/${app.id}/shares`, 'POST', {}, 201)).body;
  await request(member, `${team}/applications/${app.id}`, 'PATCH', { name: 'forbidden' }, 403);
  await request(editor, `${team}/applications/${app.id}`, 'PATCH', { name: 'forbidden' }, 403);
  const listed = (await request(member, `${team}/applications`)).body;
  assert.equal(listed.find(a => a.id === app.id).name, 'QA state API');
  assert.ok(!JSON.stringify(listed).includes(upstreamSecret));
  assert.ok(value(await earlyDevice.client.call('applications_list')).applications.some(a => a.id === app.id));
  check('existing devices discover an app shared into two spaces');
  async function pair(a, profile = a.username) {
    const env = { PATH: process.env.PATH, VEILWAY_URL: origin, VEILWAY_USER_ID: a.user.id, VEILWAY_STATE_DIR: join(directory, profile), VEILWAY_OPEN_BROWSER: '0', VEILWAY_CLIENT_TYPE: 'shared-space-qa' };
    const login = child(process.execPath, [join(root, 'tools/agent-dpop-client/agent.mjs'), 'login'], { env });
    stage = `pairing ${a.username}`;
    await until(() => /Pairing code: ([A-Z0-9]{4}-[A-Z0-9]{4})/.test(login.output()));
    const code = login.output().match(/Pairing code: ([A-Z0-9]{4}-[A-Z0-9]{4})/)[1];
    const enrollment = (await request(a, '/device-enrollments/lookup', 'POST', { user_code: code })).body;
    await request(a, `/device-enrollments/${enrollment.id}/approve`, 'POST', { expected_version: enrollment.version });
    assert.equal((await login.done).code, 0, login.output());
    const client = host(env); await client.initialize(); return { client, env };
  }
  const ownerDevice = await pair(owner);
  const editorDevice = await pair(editor);
  const memberCredential = (await request(member, `/workspaces/${member.personal}/credentials`, 'POST', { name: 'member-api-key', kind: 'token', data: { secret: upstreamSecret } }, 201)).body;
  const memberApp = (await request(member, `/workspaces/${member.personal}/applications`, 'POST', { ...newApplication,
    credential_bindings: { primary: `cred_${memberCredential.id}` } }, 201)).body;
  await request(member, `/workspaces/${member.personal}/applications/${memberApp.id}/check`, 'POST', {});
  const appList = value(await memberDevice.client.call('applications_list')).applications;
  assert.deepEqual(appList.map(a => a.id).sort(), [app.id, memberApp.id].sort());
  assert.deepEqual(appList.find(a => a.id === app.id).connection_sources.map(s => s.share_id).sort(),
    [firstShare.id, secondShare.id].sort());
  assert.equal(appList.find(a => a.id === memberApp.id).connection_sources[0].kind, 'personal');

  const open = (client, applicationId, shareId) => client.call('veilway_tunnel_open',
    { application_id: applicationId, ...(shareId ? { share_id: shareId } : {}) });
  async function tunnelAuthorization(tunnel) {
    const config = await readFile(tunnel.parameters.client_config_path, 'utf8');
    return /^header = "Authorization: (Bearer [A-Za-z0-9_-]{43})"\s*$/.exec(config)?.[1];
  }
  async function invoke(client, applicationId, shareId, body) {
    const tunnel = value(await open(client, applicationId, shareId));
    try {
      const response = await fetch(tunnel.url + '/qa/state', { signal: AbortSignal.timeout(5000),
        headers: { authorization: await tunnelAuthorization(tunnel), 'content-type': 'application/json' },
        ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}) });
      assert.equal(response.status, 200);
      return await response.json();
    } finally { value(await client.call('veilway_tunnel_close', { handle: tunnel.handle })); }
  }
  const expected = `live-${randomBytes(16).toString('hex')}`;
  assert.deepEqual(await invoke(memberDevice.client, app.id, firstShare.id, { value: expected }), { value: expected });
  assert.equal(upstreamWrites, 1);
  assert.deepEqual(await invoke(editorDevice.client, app.id, firstShare.id), { value: expected });
  check('three paired MCP clients can use explicit personal and shared paths to the same upstream');

  const selfDevice = await pair(member, 'self-revocation');
  const selfStatus = value(await selfDevice.client.call('veilway_status'));
  await request(editor, `/workspaces/${member.personal}/installations/${selfStatus.installation_id}/revoke`, 'POST', {}, 403);
  await request(member, `/workspaces/${member.personal}/installations/${selfStatus.installation_id}/revoke`, 'POST', {});
  denied(await open(selfDevice.client, app.id, firstShare.id));
  check('members revoke their own device while other editors cannot revoke it');

  members = (await request(owner, `${team}/members`)).body;
  editorMembership = members.find(m => m.user.id === editor.user.id);
  await request(owner, `${team}/members/${editor.user.id}`, 'PUT', { role: 'member', version: editorMembership.version });
  assert.deepEqual(await invoke(editorDevice.client, app.id, firstShare.id), { value: expected });
  const memberMembership = members.find(m => m.user.id === member.user.id);
  const observed = value(await open(memberDevice.client, app.id, firstShare.id));
  const observedAuthorization = await tunnelAuthorization(observed);
  assert.ok(observedAuthorization);
  const beforeUnauthorized = upstreamRequests;
  const unauthorized = await fetch(observed.url + '/qa/state', { signal: AbortSignal.timeout(5000) });
  assert.equal(unauthorized.status, 401);
  const badAuthorization = await fetch(observed.url + '/qa/state', {
    headers: { authorization: 'Bearer wrong' }, signal: AbortSignal.timeout(5000),
  });
  assert.equal(badAuthorization.status, 401);
  const secondListener = value(await open(memberDevice.client, app.id, firstShare.id));
  try {
    const crossListener = await fetch(observed.url + '/qa/state', {
      headers: { authorization: await tunnelAuthorization(secondListener) }, signal: AbortSignal.timeout(5000),
    });
    assert.equal(crossListener.status, 401);
  } finally {
    value(await memberDevice.client.call('veilway_tunnel_close', { handle: secondListener.handle }));
  }
  assert.equal(upstreamRequests, beforeUnauthorized);
  check('HTTP rejects missing, incorrect and cross-listener credentials before sending upstream requests');
  const upstreamError = await fetch(observed.url + '/qa/upstream-error', { headers: { authorization: observedAuthorization }, signal: AbortSignal.timeout(5000) });
  assert.equal(upstreamError.status, 418);
  assert.equal(await upstreamError.text(), 'upstream response');
  const proxyError = await fetch(observed.url + '/qa/state', { method: 'PUT', headers: { authorization: observedAuthorization }, signal: AbortSignal.timeout(5000) });
  assert.equal(proxyError.status, 403);
  const { error: proxyFailure } = await proxyError.json();
  assert.equal(proxyFailure.code, 'CAPABILITY_DENIED');
  assert.match(proxyFailure.request_id, /^[a-f\d-]{36}$/);
  assert.match(proxyFailure.details.connection_id, /^[a-f\d-]{36}$/);
  stage = 'verifying recorded HTTP policy denial';
  await until(async () => (await request(owner, `${team}/connection-sessions/${proxyFailure.details.connection_id}/activities`)).body.events.some(
    event => event.kind === 'http_request' &&
      event.method === 'PUT' &&
      event.path === '/qa/state' &&
      event.outcome === 'method_blocked'
  ), 5000);
  const active = net.connect(observed.port, observed.host);
  const activeClosed = once(active, 'close', { signal: AbortSignal.timeout(10000) });
  activeClosed.catch(() => {});
  active.write(`GET /qa/state HTTP/1.1\r\nHost: localhost\r\nAuthorization: ${observedAuthorization}\r\n\r\n`);
  await once(active, 'data', { signal: AbortSignal.timeout(5000) });
  active.resume();
  await request(owner, `${team}/members/${member.user.id}`, 'DELETE', { version: memberMembership.version }, 204);
  await activeClosed;
  let observedFailure;
  await until(async () => {
    observedFailure = value(await memberDevice.client.call('veilway_tunnel_list'))
      .tunnels.find(tunnel => tunnel.handle === observed.handle)?.last_failure;
    return observedFailure?.code === 'access_revoked';
  }, 5000);
  assert.ok(memberDevice.client.output().includes(`Application access revoked (connection ${observedFailure.connection_id})`));
  await until(async () => (await request(owner, `${team}/connection-sessions`)).body.some(
    row => row.context.connection.id === observedFailure.connection_id && row.close_reason === 'access_revoked'
  ), 5000);
  value(await memberDevice.client.call('veilway_tunnel_close', { handle: observed.handle }));
  check('native HTTP preserves upstream status and exposes gateway errors and revoked connection diagnostics');
  denied(await open(memberDevice.client, app.id, firstShare.id));
  assert.deepEqual(await invoke(memberDevice.client, app.id, secondShare.id), { value: expected });
  await request(owner, `${second}/applications/${app.id}/shares/${secondShare.id}`, 'DELETE', undefined, 204);
  denied(await open(memberDevice.client, app.id, secondShare.id));
  assert.deepEqual(await invoke(memberDevice.client, memberApp.id), { value: expected });
  await request(member, `${team}/applications`, 'GET', undefined, 403);
  await request(member, `${team}/join`, 'POST', { code: settings.invite_code });
  assert.deepEqual(await invoke(memberDevice.client, app.id, firstShare.id), { value: expected });
  check('membership and share revocations leave independent personal access available');
  const rotated = (await request(owner, `${team}/invite-code`, 'POST', {})).body;
  await request(outsider, `${team}/join`, 'POST', { code: settings.invite_code }, 404);
  settings = (await request(owner, `${team}/join-settings`)).body;
  await request(owner, `${team}/join-settings`, 'PUT', { require_approval: true, discoverable: true, invite_role: 'member', member_limit: 20, link_ttl_seconds: 86400, version: settings.version });
  const pendingJoin = (await request(applicant, `${team}/join`, 'POST', { code: rotated.invite_code })).body;
  assert.equal(pendingJoin.status, 'pending');
  await request(applicant, `${team}/applications`, 'GET', undefined, 403);
  const requests = (await request(owner, `${team}/join-requests`)).body;
  await request(owner, `${team}/join-requests/${requests.find(r => r.user.id === applicant.user.id).id}/approve`, 'POST', {}, 204);
  await request(applicant, `${team}/applications`);
  check('rotated invites invalidate old codes; pending members cannot access until approved');
  await request(owner, `${team}/applications/${app.id}/shares/${firstShare.id}`, 'DELETE', undefined, 204);
  denied(await open(memberDevice.client, app.id, firstShare.id));
  assert.deepEqual(await invoke(ownerDevice.client, app.id), { value: expected });
  const audit = (await request(owner, `${team}/audit-events`)).body;
  const activities = (await request(owner, `${team}/connection-sessions/${proxyFailure.details.connection_id}/activities`)).body;
  assert.ok(!JSON.stringify({ audit, activities }).includes(upstreamSecret));
  assert.ok(!JSON.stringify({ audit, activities }).includes(expected));
  check('the removed share is denied while owner access and metadata remain available');
  stage = 'restarting the gateway with its existing data';
  const persistedShare = (await request(owner, `${team}/applications/${app.id}/shares`, 'POST', {}, 201)).body;
  if (dockerArgs) docker(['stop', '--time', '10', containerName]);
  else gateway.proc.kill('SIGTERM');
  assert.equal((await gateway.done).code, 0, gateway.output());
  await startGateway();
  assert.ok((await request(member, `${team}/applications`)).body.some(a => a.id === app.id));
  const restarted = host(memberDevice.env);
  await restarted.initialize();
  assert.deepEqual(await invoke(restarted, app.id, persistedShare.id), { value: expected });
  assert.ok((await request(owner, `${team}/connection-sessions`)).body.some(row => row.context.application_id === app.id));
  check('restart preserves accounts, credentials, application sharing, the device and connection records');
  await mkdir(join(reportPath, '..'), { recursive: true });
  await writeFile(reportPath, JSON.stringify({ passed: true, recorded_at: new Date().toISOString(), checks, upstream_writes: upstreamWrites, origin, application_id: app.id, directory }, null, 2) + '\n', { mode: 0o600 });
  console.log(JSON.stringify({ passed: true, checks: checks.length, report: reportPath }));
} catch (error) {
  console.error(`FAILED ${stage}: ${error.message}`);
  await mkdir(join(reportPath, '..'), { recursive: true });
  await writeFile(reportPath, JSON.stringify({ passed: false, recorded_at: new Date().toISOString(), stage, checks }, null, 2) + '\n', { mode: 0o600 });
  process.exitCode = 1;
} finally { await cleanup(); }
