import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify, createHash } from 'node:crypto';
import { mkdtemp, readFile, writeFile, chmod, stat, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import https from 'node:https';
import { createProof, readAgentPrivateKey } from '../client.mjs';

const cli = fileURLToPath(new URL('../client.mjs', import.meta.url));
const fixture = fileURLToPath(new URL('./fixtures/', import.meta.url));
const run = (args) => new Promise((resolve) => {
  const child = spawn(process.execPath, [cli, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '', stderr = '';
  child.stdout.on('data', (chunk) => { stdout += chunk; });
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  child.on('close', (code) => resolve({ code, stdout, stderr }));
});

async function setup(t) {
  const dir = await mkdtemp(join(tmpdir(), 'veilway-dpop-client-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const privatePath = join(dir, 'agent.pem');
  const publicPath = join(dir, 'agent.jwk.json');
  const keygen = await run(['keygen', '--private-key', privatePath, '--public-jwk', publicPath]);
  assert.equal(keygen.code, 0, keygen.stderr);
  return { dir, privatePath, publicPath, keygen };
}

test('CLI creates protected reusable sender keys and refuses overwrites', async (t) => {
  const { privatePath, publicPath, keygen } = await setup(t);
  assert.equal((await stat(privatePath)).mode & 0o777, 0o600);
  const original = await readFile(privatePath);
  const publicJwk = JSON.parse(await readFile(publicPath, 'utf8'));
  assert.equal(publicJwk.kty, 'EC');
  assert.equal(publicJwk.crv, 'P-256');
  assert.equal(publicJwk.d, undefined);
  const canonical = JSON.stringify({ crv: 'P-256', kty: 'EC', x: publicJwk.x, y: publicJwk.y });
  assert.equal(JSON.parse(keygen.stdout).jkt, createHash('sha256').update(canonical).digest('base64url'));
  assert.ok(!keygen.stdout.includes('PRIVATE KEY'));
  const again = await run(['keygen', '--private-key', privatePath, '--public-jwk', publicPath]);
  assert.notEqual(again.code, 0);
  assert.deepEqual(await readFile(privatePath), original);
  await chmod(privatePath, 0o644);
  await assert.rejects(readAgentPrivateKey(privatePath));
});

test('public signing API makes distinct standards-verifiable proof per request', async (t) => {
  const { privatePath } = await setup(t);
  const key = await readAgentPrivateKey(privatePath);
  const options = { method: 'POST', url: 'https://EXAMPLE.test:443/mcp?not_signed=1', nonce: 'n'.repeat(43), accessToken: 'real.access.token' };
  const first = createProof(key, options);
  const second = createProof(key, options);
  const [header, payload, signature] = first.split('.');
  const jose = JSON.parse(Buffer.from(header, 'base64url'));
  const claims = JSON.parse(Buffer.from(payload, 'base64url'));
  assert.equal(jose.typ, 'dpop+jwt');
  assert.equal(jose.alg, 'ES256');
  assert.equal(jose.jwk.d, undefined);
  assert.equal(claims.htu, 'https://example.test/mcp');
  assert.equal(claims.ath, createHash('sha256').update(options.accessToken, 'ascii').digest('base64url'));
  assert.notEqual(claims.jti, JSON.parse(Buffer.from(second.split('.')[1], 'base64url')).jti);
  assert.ok(verify('sha256', Buffer.from(`${header}.${payload}`), { key: createPublicKey({ key: jose.jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url')));
});

test('public signing API rejects ambiguous path syntax without applying path rules to query data', async (t) => {
  const { privatePath } = await setup(t);
  const key = await readAgentPrivateKey(privatePath);
  for (const url of ['https://@example.test/mcp', 'https://example.test/a/../mcp', 'https://example.test/a%2Fb', 'https://example.test/[invalid]']) {
    assert.throws(() => createProof(key, { method: 'GET', url }), `accepted ${url}`);
  }
  const proof = createProof(key, { method: 'GET', url: 'https://example.test/mcp?path=%2Fdocs%2F..%2Ffile' });
  assert.equal(JSON.parse(Buffer.from(proof.split('.')[1], 'base64url')).htu, 'https://example.test/mcp');
});

test('independent CLI process follows nonce challenges over verified TLS and never redirects credentials', async (t) => {
  const { dir, privatePath } = await setup(t);
  const cert = await readFile(join(fixture, 'localhost.crt'));
  const tlsKey = await readFile(join(fixture, 'localhost.key'));
  const seen = [], admitted = new Set();
  let origin;
  const accessToken = 'test.signed.access';
  const nonce = 'a'.repeat(43);
  let redirected = 0;
  const server = https.createServer({ key: tlsKey, cert }, async (req, res) => {
    try {
      if (req.url === '/target') { redirected++; res.end(); return; }
      let body = '';
      for await (const chunk of req) body += chunk;
      const parts = req.headers.dpop.split('.');
      const header = JSON.parse(Buffer.from(parts[0], 'base64url'));
      const proof = JSON.parse(Buffer.from(parts[1], 'base64url'));
      assert.ok(verify('sha256', Buffer.from(`${parts[0]}.${parts[1]}`), { key: createPublicKey({ key: header.jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, Buffer.from(parts[2], 'base64url')));
      assert.equal(proof.htm, req.method);
      assert.equal(proof.htu, origin + req.url.split('?')[0]);
      assert.ok(!seen.includes(proof.jti)); seen.push(proof.jti);
      const exchange = req.url === '/api/v1/sessions';
      assert.equal(req.headers.authorization, exchange ? 'Bearer vwk_test_only' : `DPoP ${accessToken}`);
      if (exchange) assert.equal(proof.ath, undefined);
      else assert.equal(proof.ath, createHash('sha256').update(accessToken).digest('base64url'));
      if (proof.nonce !== nonce) {
        res.writeHead(exchange ? 400 : 401, { 'DPoP-Nonce': nonce, 'Content-Type': 'application/json', 'WWW-Authenticate': 'DPoP error="use_dpop_nonce"' });
        res.end(JSON.stringify({ error: 'use_dpop_nonce' })); return;
      }
      assert.ok(!admitted.has(proof.jti)); admitted.add(proof.jti);
      if (exchange) {
        assert.equal(JSON.parse(body).audience, 'https://resource.example/agent');
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ session_id: 'test-session', session_token: accessToken, token_type: 'DPoP', expires_at: '2030-01-01T00:00:00Z', audience: 'https://resource.example/agent' }));
      } else if (req.url === '/redirect') { res.writeHead(307, { location: '/target' }); res.end(); }
      else if (req.url === '/denied') { res.writeHead(403); res.end('{"error":"forbidden"}'); }
      else { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"ok":true}'); }
    } catch (error) { res.writeHead(500); res.end(); server.testError = error; }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  origin = `https://127.0.0.1:${server.address().port}`;
  const clientKeyFile = join(dir, 'client.key');
  await writeFile(clientKeyFile, 'vwk_test_only', { mode: 0o600 });
  const sessionFile = join(dir, 'session.json');
  const configPath = join(dir, 'config.json');
  await writeFile(configPath, JSON.stringify({ public_origin: origin, audience: 'https://resource.example/agent', private_key_file: privatePath, client_key_file: clientKeyFile, session_file: sessionFile, ca_file: join(fixture, 'localhost.crt') }));
  const requestPath = join(dir, 'request.json');
  await writeFile(requestPath, JSON.stringify({ audience: 'https://resource.example/agent', scopes: ['mcp:access'] }));
  const memoryOnlyPath = join(dir, 'memory-only.json');
  const memoryOnlyConfig = JSON.parse(await readFile(configPath, 'utf8'));
  delete memoryOnlyConfig.session_file;
  await writeFile(memoryOnlyPath, JSON.stringify(memoryOnlyConfig));
  assert.notEqual((await run(['session', '--config', memoryOnlyPath, '--request', requestPath])).code, 0);
  assert.notEqual((await run(['request', '--config', memoryOnlyPath, '--method', 'GET', '--path', '/mcp'])).code, 0);
  assert.equal(seen.length, 0, 'file-based CLI commands must reject missing session storage before sending credentials');
  const session = await run(['session', '--config', configPath, '--request', requestPath]);
  assert.equal(session.code, 0, session.stderr);
  assert.ok(!session.stdout.includes(accessToken));
  assert.equal((await stat(sessionFile)).mode & 0o777, 0o600);
  const request = await run(['request', '--config', configPath, '--method', 'POST', '--path', '/mcp?x=1', '--body', requestPath]);
  assert.equal(request.code, 0, request.stderr);
  assert.deepEqual(JSON.parse(request.stdout), { ok: true });
  const beforeNextRequest = seen.length;
  const nextRequest = await run(['request', '--config', configPath, '--method', 'POST', '--path', '/mcp?x=2', '--body', requestPath]);
  assert.equal(nextRequest.code, 0, nextRequest.stderr);
  assert.equal(seen.length, beforeNextRequest + 1, 'a separate CLI process should reuse its still-valid resource nonce');
  const nonceFile = `${sessionFile}.dpop-nonce.json`;
  assert.equal((await stat(nonceFile)).mode & 0o777, 0o600);
  const cached = JSON.parse(await readFile(nonceFile, 'utf8'));
  cached.expires_at = 0;
  await writeFile(nonceFile, JSON.stringify(cached));
  const beforeExpired = seen.length;
  const expired = await run(['request', '--config', configPath, '--method', 'POST', '--path', '/mcp', '--body', requestPath]);
  assert.equal(expired.code, 0, expired.stderr);
  assert.equal(seen.length, beforeExpired + 2, 'expired nonce cache must take a fresh challenge');
  const wrongContext = JSON.parse(await readFile(nonceFile, 'utf8'));
  wrongContext.context = 'bootstrap';
  await writeFile(nonceFile, JSON.stringify(wrongContext));
  const beforeWrongContext = seen.length;
  assert.equal((await run(['request', '--config', configPath, '--method', 'GET', '--path', '/mcp'])).code, 0);
  assert.equal(seen.length, beforeWrongContext + 2, 'bootstrap nonce state cannot be loaded as resource nonce state');
  const redirect = await run(['request', '--config', configPath, '--method', 'GET', '--path', '/redirect']);
  assert.notEqual(redirect.code, 0);
  assert.equal(redirected, 0);
  assert.equal(server.testError, undefined);
  const beforeDenied = seen.length;
  assert.notEqual((await run(['request', '--config', configPath, '--method', 'GET', '--path', '/denied'])).code, 0);
  assert.equal(seen.length, beforeDenied + 1, 'a non-nonce business failure must not trigger a retry');
  assert.equal(seen.length, 11);
});
