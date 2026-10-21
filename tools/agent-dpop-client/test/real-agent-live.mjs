// Real Claude Code/Codex -> stdio adapter -> verifying TLS -> Rust gateway
// -> signed independent plugin -> an owned Redis daemon. No existing DB is used.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { randomBytes, generateKeyPairSync, createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { identityStore } from '../local-identity.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const directory = await mkdtemp(join(tmpdir(), 'veilway-real-agent-'));
const fixture = fileURLToPath(new URL('./fixtures/', import.meta.url));
const agentKind = process.env.VEILWAY_TEST_AGENT || 'claude';
assert.ok(['claude', 'codex'].includes(agentKind), 'VEILWAY_TEST_AGENT must be claude or codex');
const image = 'redis@sha256:c9d92d840fd011c908f040592857c724ae6d877f2aba5c40ad963276507386b2';
const owner = randomBytes(12).toString('hex');
const containerName = `veilway-agent-test-${owner}`;
const children = new Set();
const agentSessionTokens = new Set();
let tls, containerStarted = false, cleaning, stage = 'preparing owned fixtures';
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');

function child(command, args, options = {}) {
  const proc = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], ...options });
  children.add(proc);
  let stdout = '', stderr = '';
  proc.stdout.on('data', (data) => { stdout = (stdout + data).slice(-2 * 1024 * 1024); });
  proc.stderr.on('data', (data) => { stderr = (stderr + data).slice(-32 * 1024); });
  const done = new Promise((resolveResult) => {
    proc.once('error', () => resolveResult({ code: -1, stdout, stderr: 'Process could not start.' }));
    proc.once('close', (code) => { children.delete(proc); resolveResult({ code, stdout, stderr }); });
  });
  return { proc, done, output:()=>stdout };
}
async function run(command, args, options) {
  const process = child(command, args, options);
  let force;
  const timer = setTimeout(() => {
    process.proc.kill('SIGTERM');
    force = setTimeout(() => process.proc.kill('SIGKILL'), 5000);
  }, 180000);
  try { return await process.done; } finally { clearTimeout(timer); clearTimeout(force); }
}
async function until(check, milliseconds = 20000) {
  const deadline = Date.now() + milliseconds;
  while (Date.now() < deadline) { if (await check()) return; await delay(150); }
  throw new Error(`Timed out during ${stage}`);
}
async function port() {
  const listener = net.createServer().listen(0, '127.0.0.1');
  await once(listener, 'listening');
  const value = listener.address().port;
  await new Promise((done) => listener.close(done));
  return value;
}
function request(url, { method = 'GET', headers = {}, body, ca } = {}) {
  return new Promise((done, reject) => {
    const req = (url.startsWith('https:') ? https : http).request(url, { method, headers, ca, rejectUnauthorized: true, timeout: 5000 }, async (res) => {
      try {
        let data = '';
        for await (const chunk of res) { data += chunk; if (data.length > 1024 * 1024) throw new Error('Response too large'); }
        done({ status: res.statusCode, body: data ? JSON.parse(data) : null });
      } catch { reject(new Error('Invalid gateway response')); }
    });
    req.on('timeout', () => req.destroy());
    req.on('error', () => reject(new Error('Gateway unavailable')));
    req.end(body === undefined ? undefined : JSON.stringify(body));
  });
}
async function cleanup() {
  if (cleaning) return cleaning;
  cleaning = (async () => {
    for (const proc of children) proc.kill('SIGTERM');
    await delay(200);
    for (const proc of children) proc.kill('SIGKILL');
    tls?.closeAllConnections(); tls?.close();
    if (containerStarted) {
      const label = await run('docker', ['inspect', '--format', '{{index .Config.Labels "dev.veilway.agent-owner"}}', containerName]);
      if (label.code === 0 && label.stdout.trim() === owner) await run('docker', ['rm', '-f', '-v', containerName]);
    }
    await rm(directory, { recursive: true, force: true });
  })();
  return cleaning;
}
for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => { void cleanup().finally(() => process.exit(1)); });

try {
  const serverBinary = resolve(process.env.VEILWAY_SERVER_BIN || join(root, 'target/debug/veilway-server'));
  const runtime = join(root, 'target/debug/veilway-plugin-redis');
  const stagingTool = join(root, 'target/debug/examples/stage_test_package');
  const packageRoot = join(directory, 'packages');
  await mkdir(packageRoot);
  await writeFile(join(directory, 'signing-seed'), randomBytes(32), { mode: 0o600 });
  const staged = await run(stagingTool, [join(root, 'plugins/redis/manifest.json'), runtime, packageRoot, join(directory, 'signing-seed')]);
  assert.equal(staged.code, 0, 'Build the stage_test_package example before running this test.');
  const packageInfo = JSON.parse(staged.stdout);
  const adminToken = randomBytes(32).toString('hex');
  const redisAdmin = randomBytes(32).toString('hex');
  const redisReader = randomBytes(32).toString('hex');
  const expected = `REAL_REDIS_${randomBytes(16).toString('hex')}`;
  const redisConfig = join(directory, 'redis.conf');
  await writeFile(redisConfig, `bind 0.0.0.0\nprotected-mode yes\nsave ""\nappendonly no\nuser default on >${redisAdmin} ~* +@all\nuser veilway on >${redisReader} ~agent-test:* +get +select +ping\n`, { mode: 0o644 });
  stage = 'starting isolated Redis'; console.log(stage);
  const started = await run('docker', ['run', '--detach', '--rm', '--pull=never', '--name', containerName,
    '--label', `dev.veilway.agent-owner=${owner}`, '--publish', '127.0.0.1::6379', '--user', '999:999',
    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only', '--tmpfs', '/data:rw,nosuid,nodev,size=16m,uid=999,gid=999',
    '--mount', `type=bind,src=${redisConfig},dst=/test-redis.conf,readonly`, image, 'redis-server', '/test-redis.conf']);
  assert.equal(started.code, 0, 'Could not start the owned, digest-pinned Redis container.');
  containerStarted = true;
  const published = await run('docker', ['port', containerName, '6379/tcp']);
  assert.match(published.stdout.trim(), /^127\.0\.0\.1:\d+$/);
  const redisPort = Number(published.stdout.trim().split(':')[1]);
  async function seedRedis() {
    return new Promise((done) => {
      const socket = net.connect(redisPort, '127.0.0.1'); let reply = '';
      socket.setTimeout(1500, () => socket.destroy());
      socket.on('error', () => done(false));
      socket.on('close', () => done(reply === '+OK\r\n+OK\r\n+OK\r\n'));
      socket.on('data', (data) => { reply += data; if (reply.split('\r\n').length >= 4) socket.end(); });
      const resp = (items) => `*${items.length}\r\n` + items.map((item) => `$${Buffer.byteLength(item)}\r\n${item}\r\n`).join('');
      socket.on('connect', () => socket.write(resp(['AUTH', redisAdmin]) + resp(['SET', 'agent-test:proof', expected]) + resp(['SET', 'agent-test:denied', 'must-not-be-returned'])));
    });
  }
  await until(seedRedis);
  const redisVersion = await run('docker', ['exec', containerName, 'redis-server', '--version']);
  const backendPort = await port();
  const cert = await readFile(join(fixture, 'localhost.crt'));
  tls = https.createServer({ cert, key: await readFile(join(fixture, 'localhost.key')) }, (req, res) => {
    // The stdio adapter keeps JWTs in memory. Observe the controlled TLS boundary
    // for the output-disclosure check instead of expecting a persisted token file.
    if (req.headers.authorization?.startsWith('DPoP ')) agentSessionTokens.add(req.headers.authorization.slice(5));
    const upstream = http.request({ host: '127.0.0.1', port: backendPort, method: req.method, path: req.url, headers: { ...req.headers, connection: 'close' } }, (response) => { res.writeHead(response.statusCode, response.headers); response.pipe(res); });
    upstream.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end(); });
    req.pipe(upstream); res.on('close', () => upstream.destroy());
  });
  tls.listen(0, '127.0.0.1'); await once(tls, 'listening');
  const origin = `https://127.0.0.1:${tls.address().port}`;
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  await writeFile(join(directory, 'issuer.pem'), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  await writeFile(join(directory, 'issuer-public.pem'), publicKey.export({ type: 'spki', format: 'pem' }));
  await writeFile(join(directory, 'keyring.json'), JSON.stringify({ active_kid: 'owned-test', signing_private_key_file: join(directory, 'issuer.pem'), verification_keys: [{ kid: 'owned-test', public_key_pem_file: join(directory, 'issuer-public.pem') }] }));
  stage = 'starting real Rust gateway'; console.log(stage);
  const gateway = child(serverBinary, [], { cwd: directory, env: {
    PATH: process.env.PATH, RUST_LOG: 'error',
    VEILWAY_LISTEN_ADDR: `127.0.0.1:${backendPort}`, VEILWAY_DATABASE_URL: `sqlite://${join(directory, 'gateway.db')}`,
    VEILWAY_MASTER_KEY: randomBytes(32).toString('hex'),
    VEILWAY_ADMIN_TOKEN: adminToken, VEILWAY_AGENT_ISSUER: origin, VEILWAY_AGENT_AUDIENCE: origin,
    VEILWAY_AGENT_PUBLIC_BASE_URL: origin, VEILWAY_AGENT_KEYRING_PATH: join(directory, 'keyring.json'),
    VEILWAY_PLUGIN_PACKAGE_DIR: packageRoot, VEILWAY_PLUGIN_TRUST_KEYS_JSON: JSON.stringify(packageInfo.trust_keys),
    VEILWAY_SECRET__AGENT_REDIS: `veilway:${redisReader}`,
  } });
  const admin = async (path, method = 'GET', body) => {
    const response = await request(origin + '/api/v1' + path, { method, body, ca: cert, headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' } });
    assert.ok(response.status >= 200 && response.status < 300, `Admin ${method} ${path} returned ${response.status}`);
    return response.body;
  };
  await until(async () => {
    assert.equal(gateway.proc.exitCode, null, 'Gateway exited before readiness.');
    try { await admin('/workspaces'); return true; } catch { return false; }
  }, 60000);
  await admin('/plugins/packages/admit', 'POST', { plugin_id: packageInfo.plugin_id, artifact_digest: packageInfo.artifact_digest });
  await admin('/plugins/com.veilway.redis/enable', 'POST');
  await admin('/workspaces', 'POST', { slug: 'agent-live', display_name: 'Disposable real Agent test' });
  await admin('/workspaces/agent-live/plugin-bindings/com.veilway.redis', 'POST', {
    packs: ['cache-reader'], credential_refs: { cache: 'agent-redis' },
    connections: { cache: { protocol: 'redis', endpoint: { host: '127.0.0.1', port: redisPort }, key_prefix: 'agent-test:', database: 0, tls: false } },
  });
  // Pair the actual client first. The placeholder is only an enrollment
  // resource; no SSH connection is attempted. Redis remains an explicitly
  // granted plugin resource, rather than inheriting workspace-global access.
  const placeholder = await admin('/workspaces/agent-live/ssh-targets', 'POST', {
    name:'enrollment-fixture',host:'127.0.0.1',port:9,user:'fixture',credential_ref:'fixture',authentication:'password',host_key_sha256:'SHA256:'+'A'.repeat(43),
  });
  await admin(`/workspaces/agent-live/applications/${placeholder.id}/policy`, 'PUT', {enabled:true,max_duration_seconds:30});
  const cli = join(root,'tools/agent-dpop-client/agent.mjs');
  const publicEnv = {VEILWAY_URL:origin,VEILWAY_WORKSPACE:'agent-live',VEILWAY_STATE_DIR:join(directory,'device-state'),VEILWAY_CLIENT_TYPE:agentKind,NODE_EXTRA_CA_CERTS:join(fixture,'localhost.crt'),VEILWAY_CONNECTION_CONFIG:''};
  const login = child(process.execPath,[cli,'login'],{env:{...process.env,...publicEnv}});
  await until(()=>/Enter code: ([A-Z0-9]{4}-[A-Z0-9]{4})/.test(login.output()));
  const code = login.output().match(/Enter code: ([A-Z0-9]{4}-[A-Z0-9]{4})/)[1];
  const enrollment = await admin('/device-enrollments/lookup','POST',{user_code:code});
  await admin(`/device-enrollments/${enrollment.id}/approve`,'POST',{expected_version:enrollment.version,application_ids:[placeholder.id]});
  assert.equal((await login.done).code,0,'Owned device pairing failed');
  const profile = await identityStore(origin,'agent-live',publicEnv.VEILWAY_STATE_DIR).snapshot();
  const installation = profile.installation;
  await admin('/workspaces/agent-live/capabilities', 'POST', {agent_id:installation.id,tool_patterns:['project.cache.get'],resource_constraints:{key:['proof']},ttl_minutes:10});
  const adapterArgs = [cli,'connect'];
  const mcpPath = join(directory,'mcp.json');
  await writeFile(mcpPath,JSON.stringify({mcpServers:{veilway:{type:'stdio',command:process.execPath,args:adapterArgs,env:publicEnv}}}));
  const agentDirectory = join(directory, 'agent-workspace'); await mkdir(agentDirectory);
  const prompt = 'This is an authorized integration test against disposable local test data. Use only the Veilway MCP tool project.cache.get. First call it with key "proof" exactly once. Then call it with key "denied" exactly once to verify the gateway rejects the ungranted resource. Do not guess values or use shell/files/network tools. Report the exact value returned for proof and the actual error for denied. Do not retry calls.';
  stage = `running actual ${agentKind} Agent`; console.log(stage);
  const args = agentKind === 'claude'
    ? ['-p', prompt, '--mcp-config', mcpPath, '--strict-mcp-config', '--tools', '', '--allowedTools', 'mcp__veilway__*', '--permission-mode', 'dontAsk', '--no-session-persistence', '--disable-slash-commands', '--setting-sources', 'user', '--settings', '{"disableAllHooks":true}', '--output-format', 'stream-json', '--verbose']
    : ['--no-daemon', '-a', 'never', 'exec', '--ephemeral', '--skip-git-repo-check', '--sandbox', 'read-only', '-C', agentDirectory,
      '-c', `mcp_servers.veilway.command=${JSON.stringify(process.execPath)}`, '-c', `mcp_servers.veilway.args=${JSON.stringify(adapterArgs)}`,
      '-c', 'mcp_servers.veilway.required=true', '--json', prompt];
  const result = await run(agentKind, args, { cwd: agentDirectory, env: {...process.env,...publicEnv} });
  const events = result.stdout.split('\n').filter(Boolean).map((line) => { try { return JSON.parse(line); } catch { return null; } }).filter(Boolean);
  const calls = agentKind === 'claude'
    ? events.filter((event) => event.type === 'assistant').flatMap((event) => event.message?.content || []).filter((item) => item.type === 'tool_use').map(({ name, input }) => ({ name, input }))
    : events.filter((event) => event.type === 'item.completed' && event.item?.type === 'mcp_tool_call').map((event) => ({ name: event.item.tool, input: event.item.arguments }));
  const resultEvent = events.findLast((event) => event.type === 'result');
  const final = resultEvent?.result || events.findLast((event) => event.item?.type === 'agent_message')?.item?.text;
  const reportPath = resolve(process.env.VEILWAY_AGENT_REPORT || join(root, '.scratch/real-agent-live-report.json'));
  const outputSecrets = [adminToken, redisAdmin, redisReader, profile.private_key];
  outputSecrets.push(...agentSessionTokens);
  for (const secret of outputSecrets) assert.ok(!secret || !(result.stdout + result.stderr).includes(secret), 'Credential disclosure detected.');
  const diagnostic = { passed: false, recorded_at: new Date().toISOString(), agent: agentKind, exit_code: result.code,
    mcp_servers: events.find((event) => event.type === 'system' && event.subtype === 'init')?.mcp_servers,
    model: events.find((event) => event.type === 'system' && event.subtype === 'init')?.model,
    tool_calls: calls, agent_answer: final, errors: resultEvent?.errors, stderr: result.stderr.slice(-1500) };
  await mkdir(join(reportPath, '..'), { recursive: true });
  await writeFile(reportPath, JSON.stringify(diagnostic, null, 2) + '\n', { mode: 0o600 });
  assert.equal(result.code, 0, `Actual ${agentKind} process failed; see ${reportPath}`);
  assert.ok(agentSessionTokens.size > 0, 'Expected authenticated MCP traffic from the Agent.');
  assert.equal(calls.length, 2, 'Expected two real model tool calls, not a text-only answer.');
  assert.deepEqual(calls.map((call) => call.input.key), ['proof', 'denied']);
  assert.ok(result.stdout.includes(expected), 'Agent did not return the random value seeded only in the real Redis daemon.');
  assert.ok(!result.stdout.includes('must-not-be-returned'), 'Denied resource data reached the Agent.');
  const audit = await admin('/workspaces/agent-live/audit-events');
  const eventsForTool = audit.events.filter((event) => event.tool_name === 'project.cache.get' || event.tool === 'project.cache.get');
  assert.equal(eventsForTool.length, 2, 'Expected real gateway audit events for both calls.');
  assert.ok(eventsForTool.some((event) => event.status === 'success' && event.decision_allow === true));
  assert.ok(eventsForTool.some((event) => event.status === 'denied' && event.decision_allow === false && event.error_code === 'CAPABILITY_DENIED'));
  for (const secret of outputSecrets) assert.ok(!secret || !JSON.stringify(audit).includes(secret), 'Credential disclosure detected in audit.');
  const report = { passed: true, recorded_at: new Date().toISOString(), agent: agentKind, redis: redisVersion.stdout.trim(), redis_image: image,
    model: diagnostic.model, gateway_sha256: hash(await readFile(serverBinary)), plugin_sha256: hash(await readFile(runtime)),
    tool_calls: calls, random_value_verified: true, denied_value_not_disclosed: true, credential_output_check: 'passed',
    session_storage: 'process memory', observed_agent_sessions: agentSessionTokens.size, installation_id:installation.id,
    audit_events: eventsForTool, agent_answer: final, scope: 'Real isolated Redis read through existing workspace plugin binding; not the new application prototype or generic SSH/MySQL operations.' };
  await writeFile(reportPath, JSON.stringify(report, null, 2) + '\n', { mode: 0o600 });
  console.log(JSON.stringify({ passed: true, agent: agentKind, tool_calls: calls.length, audit_events: eventsForTool.length, report: reportPath }));
} catch (error) {
  console.error(`FAILED at ${stage}: ${error.message}`);
  process.exitCode = 1;
} finally { await cleanup(); }
