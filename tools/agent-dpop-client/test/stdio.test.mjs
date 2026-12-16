import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { spawn } from 'node:child_process';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import { generateKeyFiles } from '../client.mjs';

const fixture = fileURLToPath(new URL('./fixtures/', import.meta.url));
const bridge = fileURLToPath(new URL('../stdio.mjs', import.meta.url));

async function exerciseHost(t, { expireFirst = false, denyCall = false } = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'veilway-stdio-'));
  const cert = await readFile(join(fixture, 'localhost.crt'));
  const key = await readFile(join(fixture, 'localhost.key'));
  let origin, exchangeCount = 0, violation;
  const proofs = new Set();
  const received = [];
  const server = https.createServer({ cert, key }, async (req, res) => {
    try {
      let body = '';
      for await (const chunk of req) body += chunk;
      const [h, p, s] = req.headers.dpop.split('.');
      const header = JSON.parse(Buffer.from(h, 'base64url'));
      const proof = JSON.parse(Buffer.from(p, 'base64url'));
      assert.ok(verify('sha256', Buffer.from(`${h}.${p}`), { key: createPublicKey({ key: header.jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url')));
      assert.equal(proof.htu, origin + req.url);
      assert.equal(proof.htm, 'POST');
      assert.ok(!proofs.has(proof.jti)); proofs.add(proof.jti);
      if (req.url === '/api/v1/sessions') {
        assert.equal(req.headers.authorization, 'Bearer test-client-key');
        exchangeCount++;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ session_id: 'test-agent-session', session_token: 'test.jwt.secret', token_type: 'DPoP', audience: 'https://test/agent', expires_at: new Date(Date.now() + (expireFirst && exchangeCount === 1 ? 14000 : 300000)).toISOString() }));
        return;
      }
      assert.equal(req.headers.authorization, 'DPoP test.jwt.secret');
      assert.equal(proof.ath, createHash('sha256').update('test.jwt.secret').digest('base64url'));
      const message = JSON.parse(body);
      received.push(message.method);
      let result;
      if (message.method === 'initialize') {
        res.setHeader('Mcp-Session-Id', 'protocol-session');
        result = { protocolVersion: '2025-06-18', capabilities: { tools: { listChanged: true } }, serverInfo: { name: 'fixture', version: '1' } };
      } else {
        assert.equal(req.headers['mcp-session-id'], 'protocol-session');
        assert.equal(req.headers['mcp-protocol-version'], '2025-06-18');
        if (!Object.hasOwn(message, 'id')) { res.writeHead(202); res.end(); return; }
        if (message.method === 'tools/list') result = { tools: [{ name: 'test.read', description: 'Read a test value', inputSchema: { type: 'object' } }, { name: 'test.read', description: 'Duplicate entry', inputSchema: { type: 'object' } }] };
        else if (denyCall) { res.writeHead(403); res.end(); return; }
        else { assert.equal(message.params.name, 'test.read'); result = { content: [{ type: 'text', text: 'value-from-upstream' }], isError: false }; }
      }
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ jsonrpc: '2.0', id: message.id, result }));
    } catch (error) { violation = error; res.writeHead(500); res.end(); }
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  origin = `https://127.0.0.1:${server.address().port}`;
  await generateKeyFiles(join(directory, 'agent.pem'), join(directory, 'agent.jwk'));
  await writeFile(join(directory, 'client.key'), 'test-client-key', { mode: 0o600 });
  await writeFile(join(directory, 'config.json'), JSON.stringify({ public_origin: origin, audience: 'https://test/agent', private_key_file: 'agent.pem', client_key_file: 'client.key', session_file: 'session.json', ca_file: join(fixture, 'localhost.crt') }));
  await writeFile(join(directory, 'request.json'), JSON.stringify({ workspace_slug: 'test', agent_name: 'test', audience: 'https://test/agent', scopes: ['mcp:access'], ttl_minutes: 5 }));
  const child = spawn(process.execPath, [bridge, '--config', join(directory, 'config.json'), '--request', join(directory, 'request.json')], { stdio: ['pipe', 'pipe', 'pipe'] });
  t.after(async () => { child.kill(); server.closeAllConnections(); await new Promise((done) => server.close(done)); await rm(directory, { recursive: true, force: true }); });
  let stdout = '', stderr = '';
  child.stdout.on('data', (chunk) => { stdout += chunk; });
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const completed = new Promise((done) => child.once('close', done));
  const messages = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test-host', version: '1' } } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'test_read', arguments: {} } },
  ];
  child.stdin.end(messages.map((message) => JSON.stringify(message)).join('\n') + '\n');
  assert.equal(await completed, 0, stderr);
  assert.equal(violation, undefined);
  const replies = stdout.trim().split('\n').map(JSON.parse);
  assert.deepEqual(replies.map((reply) => reply.id), [1, 2, 3]);
  assert.equal(replies[0].result.capabilities.tools.listChanged, false);
  assert.deepEqual(replies[1].result.tools.map((tool) => tool.name), ['test_read']);
  if (denyCall) assert.equal(replies[2].error.code, -32001);
  else assert.equal(replies[2].result.content[0].text, 'value-from-upstream');
  assert.equal(exchangeCount, expireFirst ? 2 : 1);
  assert.equal(received.filter((method) => method === 'tools/call').length, 1, 'business requests must never be replayed');
  if (!expireFirst) assert.deepEqual(received, messages.map((message) => message.method));
  assert.ok(!/test-client-key|test\.jwt\.secret|PRIVATE KEY/.test(stdout + stderr));
}

test('an MCP host initializes and calls through automatically signed HTTPS without seeing credentials', { timeout: 15000 }, (t) => exerciseHost(t));
test('a host transparently gets a new short-lived Agent and MCP session before expiry', { timeout: 15000 }, (t) => exerciseHost(t, { expireFirst: true }));
test('authorization failure never triggers a new session or business retry', { timeout: 15000 }, (t) => exerciseHost(t, { denyCall: true }));

async function exerciseSharedConfiguration(t, { expireFirstTwo = false, omitSessionFile = false } = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'veilway-stdio-shared-'));
  const children = [];
  let server;
  t.after(async () => {
    for (const child of children) if (child.process.exitCode === null) child.process.kill();
    await Promise.all(children.map((child) => child.completed));
    server?.closeAllConnections();
    if (server?.listening) await new Promise((done) => server.close(done));
    await rm(directory, { recursive: true, force: true });
  });
  const sessions = new Map(), protocols = new Map(), proofs = new Set(), calls = [], challenges = new Map();
  let origin, violation, boundJwk, exchanges = 0;
  server = https.createServer({
    cert: await readFile(join(fixture, 'localhost.crt')),
    key: await readFile(join(fixture, 'localhost.key')),
  }, async (req, res) => {
    try {
      let body = '';
      for await (const chunk of req) body += chunk;
      const [h, p, s] = req.headers.dpop.split('.');
      const header = JSON.parse(Buffer.from(h, 'base64url'));
      const proof = JSON.parse(Buffer.from(p, 'base64url'));
      assert.deepEqual(header.jwk, boundJwk, 'every process and restart must reuse the bound sender identity');
      assert.ok(verify('sha256', Buffer.from(`${h}.${p}`), { key: createPublicKey({ key: header.jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url')));
      assert.equal(proof.htu, origin + req.url);
      assert.equal(proof.htm, 'POST');
      assert.ok(!proofs.has(proof.jti)); proofs.add(proof.jti);
      if (req.url === '/api/v1/sessions') {
        assert.equal(req.headers.authorization, 'Bearer shared-client-key');
        const token = `isolated.jwt.${++exchanges}`;
        sessions.set(token, `session-${exchanges}-nonce`.padEnd(43, 'n'));
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ session_id: `session-${exchanges}`, session_token: token, token_type: 'DPoP', audience: 'https://test/agent', expires_at: new Date(Date.now() + (expireFirstTwo && exchanges <= 2 ? 14000 : 300000)).toISOString() }));
        return;
      }
      assert.equal(req.url, '/mcp');
      const token = req.headers.authorization?.replace(/^DPoP /, '');
      assert.ok(sessions.has(token));
      assert.equal(proof.ath, createHash('sha256').update(token).digest('base64url'));
      if (proof.nonce !== sessions.get(token)) {
        challenges.set(token, (challenges.get(token) ?? 0) + 1);
        res.writeHead(401, { 'DPoP-Nonce': sessions.get(token), 'WWW-Authenticate': 'DPoP error="use_dpop_nonce"' });
        res.end(); return;
      }
      const message = JSON.parse(body);
      let result;
      if (message.method === 'initialize') {
        const id = `protocol-${protocols.size + 1}`;
        protocols.set(id, token);
        res.setHeader('Mcp-Session-Id', id);
        result = { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'fixture', version: '1' } };
      } else {
        // Match the gateway's public contract: an MCP session belongs to one JWT session.
        if (protocols.get(req.headers['mcp-session-id']) !== token) {
          res.writeHead(404); res.end(); return;
        }
        if (!Object.hasOwn(message, 'id')) { res.writeHead(202); res.end(); return; }
        assert.equal(message.method, 'tools/call');
        calls.push(message.params.arguments.value);
        result = { content: [{ type: 'text', text: message.params.arguments.value }] };
      }
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ jsonrpc: '2.0', id: message.id, result }));
    } catch (error) { violation = error; res.writeHead(500); res.end(); }
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  origin = `https://127.0.0.1:${server.address().port}`;
  await generateKeyFiles(join(directory, 'agent.pem'), join(directory, 'agent.jwk'));
  boundJwk = JSON.parse(await readFile(join(directory, 'agent.jwk'), 'utf8'));
  await writeFile(join(directory, 'client.key'), 'shared-client-key', { mode: 0o600 });
  const configPath = join(directory, 'config.json'), requestPath = join(directory, 'request.json');
  await writeFile(configPath, JSON.stringify({ public_origin: origin, audience: 'https://test/agent', private_key_file: 'agent.pem', client_key_file: 'client.key', ...(!omitSessionFile && { session_file: 'session.json' }), ca_file: join(fixture, 'localhost.crt') }));
  await writeFile(join(directory, 'session.json'), 'existing CLI state', { mode: 0o600 });
  await writeFile(requestPath, JSON.stringify({ workspace_slug: 'test', agent_name: 'test', audience: 'https://test/agent', scopes: ['mcp:access'], ttl_minutes: 5 }));

  function startHost() {
    const proc = spawn(process.execPath, [bridge, '--config', configPath, '--request', requestPath], { stdio: ['pipe', 'pipe', 'pipe'] });
    const lines = createInterface({ input: proc.stdout })[Symbol.asyncIterator]();
    const child = { process: proc, completed: new Promise((done) => proc.once('close', done)), output: '' };
    children.push(child);
    proc.stdout.on('data', (chunk) => { child.output += chunk; });
    proc.stderr.on('data', (chunk) => { child.output += chunk; });
    return {
      async request(message) {
        proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');
        const line = await lines.next();
        assert.equal(line.done, false, 'MCP adapter exited before replying');
        const reply = JSON.parse(line.value);
        assert.equal(reply.id, message.id);
        assert.equal(reply.error, undefined, 'MCP request must succeed with a shared configuration');
        return reply.result;
      },
      notifyInitialized() { proc.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n'); },
      async close() { proc.stdin.end(); assert.equal(await child.completed, 0); },
      async crash() { proc.kill('SIGKILL'); await child.completed; },
    };
  }
  const initialize = { id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test-host', version: '1' } } };
  const first = startHost(), second = startHost();
  await first.request(initialize);
  await second.request(initialize);
  first.notifyInitialized();
  second.notifyInitialized();
  const call = async (host, id, value) => {
    const result = await host.request({ id, method: 'tools/call', params: { name: 'test.read', arguments: { value } } });
    assert.equal(result.content[0].text, value);
  };
  await call(first, 2, 'first-window');
  await call(second, 2, 'second-window');
  await call(first, 3, 'first-window-again');
  await first.crash();
  await call(second, 3, 'surviving-window');
  const restarted = startHost();
  await restarted.request(initialize);
  restarted.notifyInitialized();
  await call(restarted, 2, 'restarted-window');
  await call(second, 4, 'surviving-window-again');
  await restarted.close();
  await second.close();
  assert.equal(violation, undefined);
  assert.equal(exchanges, expireFirstTwo ? 5 : 3);
  assert.deepEqual(calls, ['first-window', 'second-window', 'first-window-again', 'surviving-window', 'restarted-window', 'surviving-window-again']);
  assert.equal(challenges.size, exchanges);
  for (const count of challenges.values()) assert.equal(count, 1, 'each runtime must reuse the correct session nonce');
  assert.equal(await readFile(join(directory, 'session.json'), 'utf8'), 'existing CLI state', 'MCP processes must leave CLI session state untouched');
  for (const child of children) assert.doesNotMatch(child.output, /shared-client-key|isolated\.jwt\.|PRIVATE KEY/);
}

test('two MCP hosts share one configuration without replacing each other’s sessions', { timeout: 15000 }, (t) => exerciseSharedConfiguration(t));
test('shared MCP hosts renew independently and survive another process crashing and restarting', { timeout: 15000 }, (t) => exerciseSharedConfiguration(t, { expireFirstTwo: true }));
test('MCP hosts need no session_file in their shared configuration', { timeout: 15000 }, (t) => exerciseSharedConfiguration(t, { omitSessionFile: true }));
