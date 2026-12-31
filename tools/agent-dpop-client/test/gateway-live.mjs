// New CLI / npx MCP -> verified TLS -> actual Rust device pairing and authorization.
// Owned SQLite fixtures only. No production credentials or disabled TLS checks.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { randomBytes, createHash, createPublicKey, verify } from 'node:crypto';
import { mkdtemp, readFile, writeFile, copyFile, chmod, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { createProof, readAgentPrivateKey, requestSession } from '../client.mjs';
import { createAuthManager, publicSettings } from '../auth-manager.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const binary = process.env.VEILWAY_SERVER_BIN || join(root, 'target/debug/veilway-server');
const cli = fileURLToPath(new URL('../agent.mjs', import.meta.url));
const fixture = fileURLToPath(new URL('./fixtures/', import.meta.url));
const directory = await mkdtemp(join(tmpdir(), 'veilway-agent-jwt-live-'));
const children = [], servers = [];
let cleanupPromise;
let stopping = false;
let stage = 'fixture setup';
let currentSse;

async function openSse(origin, ca, config) {
  const session = await requestSession(config, {});
  const url = origin + '/mcp';
  const send = (nonce) => new Promise((resolve, reject) => {
    https.get(url, { ca, headers: {
      Accept: 'text/event-stream',
      Authorization: `DPoP ${session.session_token}`,
      DPoP: createProof(config.privateKey, { method: 'GET', url, nonce, accessToken: session.session_token }),
    }, signal: AbortSignal.timeout(10000) }, resolve).on('error', reject);
  });
  let response = await send();
  if (response.statusCode === 401 && response.headers['dpop-nonce']) {
    response.resume();
    response = await send(response.headers['dpop-nonce']);
  }
  assert.equal(response.statusCode, 200, 'the gateway must admit MCP SSE before shutdown');
  return response;
}

async function tunnelAuthorization(tunnel) {
  const config = await readFile(tunnel.parameters.client_config_path, 'utf8');
  const authorization = /^header = "Authorization: (Bearer [A-Za-z0-9_-]{43})"\s*$/.exec(config)?.[1];
  assert.ok(authorization, 'HTTP tunnel must provide a local client credential');
  return authorization;
}

function child(command, args, options = {}) {
  if (stopping) throw new Error('fixture is stopping');
  const proc = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], ...options });
  children.push(proc);
  let stdout = '', stderr = '';
  proc.stdout.on('data', (data) => { stdout = (stdout + data).slice(-1024 * 1024); });
  proc.stderr.on('data', (data) => { stderr = (stderr + data).slice(-16 * 1024); });
  const complete = new Promise((done) => {
    proc.once('error', () => done({ code: -1, stdout: '', stderr: 'process failed' }));
    proc.once('close', (code) => done({ code, stdout, stderr }));
  });
  return { proc, complete, diagnostic:()=>stderr };
}
async function cliRun(args) { return child(process.execPath, [cli, ...args]).complete; }
async function listen(server) {
  servers.push(server);
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  return server.address().port;
}
async function reservePort() {
  const server = net.createServer(); server.listen(0, '127.0.0.1'); await once(server, 'listening');
  const port = server.address().port;
  await new Promise((done) => server.close(done)); return port;
}
function request(url, { method = 'GET', headers = {}, body, ca } = {}) {
  return new Promise((done, reject) => {
    const transport = url.startsWith('https:') ? https : http;
    if (body !== undefined) headers = {...headers, 'Content-Length':Buffer.byteLength(body)};
    const req = transport.request(url, { method, headers, ca, rejectUnauthorized: true, timeout: 3000 }, async (res) => {
      try {
        const chunks = []; let bytes = 0;
        for await (const chunk of res) { bytes += chunk.length; if (bytes > 1024 * 1024) throw new Error('oversized response'); chunks.push(chunk); }
        done({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) });
      } catch { reject(new Error('gateway response failed')); }
    });
    req.on('error', () => reject(new Error('gateway connection failed')));
    req.on('timeout', () => req.destroy()); req.end(body);
  });
}
async function until(condition, duration = 15000) {
  const deadline = Date.now() + duration;
  while (Date.now() < deadline) { if (await condition()) return; await delay(100); }
  throw new Error('bounded wait expired');
}

function temporaryDatabase() {
  return `sqlite://${join(directory, 'gateway.db')}`;
}

function cleanup() {
  if (cleanupPromise) return cleanupPromise;
  stopping = true;
  cleanupPromise = (async () => {
    for (const proc of children) if (proc.exitCode === null) proc.kill('SIGTERM');
    await delay(100);
    for (const proc of children) if (proc.exitCode === null) proc.kill('SIGKILL');
    for (const server of servers) { server.closeAllConnections?.(); server.close(); }
    await rm(directory, { recursive: true, force: true });
  })();
  return cleanupPromise;
}
process.once('SIGINT', () => { void cleanup().finally(() => process.exit(130)); });
process.once('SIGTERM', () => { void cleanup().finally(() => process.exit(143)); });


function host(command,args,env) {
  const processInfo=child(command,args,{env,stdio:['pipe','pipe','pipe']});
  const pending=new Map();let counter=0,buffer='';const messages=[];
  processInfo.proc.stdout.on('data',chunk=>{buffer+=chunk;let end;while((end=buffer.indexOf('\n'))>=0){const line=buffer.slice(0,end);buffer=buffer.slice(end+1);if(!line.trim())continue;
    const message=JSON.parse(line);messages.push(message);if(pending.has(message.id)){pending.get(message.id)(message);pending.delete(message.id);}}});
  return {
    ...processInfo,messages,
    async rpc(method,params={}){const id=++counter;const response=new Promise((done,reject)=>{pending.set(id,done);const timer=setTimeout(()=>{pending.delete(id);reject(new Error('MCP response deadline exceeded'));},id===1 && command==='npx'?60000:15000);timer.unref();});
      processInfo.proc.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');return response;},
    async initialize(){const response=await this.rpc('initialize',{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'codex',version:'fixture'}});assert.equal(response.result.protocolVersion,'2025-06-18');processInfo.proc.stdin.write(JSON.stringify({jsonrpc:'2.0',method:'notifications/initialized'})+'\n');},
    async status(){const response=await this.rpc('tools/call',{name:'veilway_status',arguments:{}});assert.ok(response.result);return JSON.parse(response.result.content[0].text);},
    async close(){processInfo.proc.stdin.end();const result=await processInfo.complete;assert.equal(result.code,0,'MCP process did not exit cleanly');return result;},
  };
}

try {
  const cert=await readFile(join(fixture,'localhost.crt')),tlsKey=await readFile(join(fixture,'localhost.key'));
  const port=await reservePort(),capturedTokens=new Set();
  const tls=https.createServer({key:tlsKey,cert},(req,res)=>{
    if(req.url==='/mcp' && req.headers.authorization?.startsWith('DPoP '))capturedTokens.add(req.headers.authorization.slice(5));
    const backend=http.request({hostname:'127.0.0.1',port,method:req.method,path:req.url,headers:{...req.headers,connection:'close'}},back=>{res.writeHead(back.statusCode,back.headers);res.flushHeaders();back.pipe(res);});
    backend.on('error',()=>{if(!res.headersSent)res.writeHead(502);res.end();});req.pipe(backend);res.on('close',()=>backend.destroy());
  });
  tls.on('upgrade', (req, socket, head) => {
    const backend = net.connect(port, '127.0.0.1');
    socket.on('error', () => backend.destroy());
    socket.once('close', () => backend.destroy());
    backend.on('error', () => socket.destroy());
    backend.once('close', () => socket.destroy());
    const headers = Object.entries(req.headers).map(([name, value]) => `${name}: ${value}`).join('\r\n');
    backend.write(`${req.method} ${req.url} HTTP/1.1\r\n${headers}\r\n\r\n`);
    if (head.length) backend.write(head);
    socket.pipe(backend).pipe(socket);
  });
  const tlsPort=await listen(tls),origin=`https://127.0.0.1:${tlsPort}`;
  const ownerPassword=`Public-owner-fixture-${randomBytes(16).toString('hex')}`,databaseUrl=temporaryDatabase();
  const signerPath=join(directory,'issuer.pem'),publicPath=join(directory,'issuer-public.pem'),keyringPath=join(directory,'keyring.json');
  await copyFile(join(root,'fixtures/agent-identity/rsa-private.pem'),signerPath);await chmod(signerPath,0o600);
  await copyFile(join(root,'fixtures/agent-identity/rsa-public.pem'),publicPath);
  await writeFile(keyringPath,JSON.stringify({active_kid:'fixture',signing_private_key_file:signerPath,verification_keys:[{kid:'fixture',public_key_pem_file:publicPath}]}),{mode:0o600});
  const localGatewayEnv={PATH:process.env.PATH,VEILWAY_LISTEN_ADDR:`127.0.0.1:${port}`,VEILWAY_DATABASE_URL:databaseUrl,
    VEILWAY_MASTER_KEY:'2a'.repeat(32),VEILWAY_ADMIN_AUTH_MODE:'local',VEILWAY_DEV_MODE:'true',VEILWAY_AGENT_ISSUER:'https://issuer.test',VEILWAY_AGENT_AUDIENCE:'https://gateway.test',VEILWAY_AGENT_PUBLIC_BASE_URL:origin,VEILWAY_AGENT_KEYRING_PATH:keyringPath,VEILWAY_AGENT_SESSION_MAX_TTL_MINUTES:'1',RUST_LOG:'error'};
  let gateway=child(binary,[],{cwd:directory,env:localGatewayEnv});
  stage='gateway startup';await until(async()=>{if(gateway.proc.exitCode!==null)throw new Error('Gateway exited');try{return (await request(`http://127.0.0.1:${port}/readyz`)).status===200;}catch{return false;}},60000);
  const setup=await request(origin+'/api/v1/auth/setup',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:JSON.stringify({username:'owner',display_name:'Owner',password:ownerPassword}),ca:cert});
  assert.equal(setup.status,201);const cookie=setup.headers['set-cookie'][0].split(';')[0];
  const ownerAccount=JSON.parse(setup.body).user;
  const ownerSession=JSON.parse((await request(origin+'/api/v1/auth/session',{headers:{Cookie:cookie},ca:cert})).body);const csrf=ownerSession.csrf_token;
  const admin=async(path,method='GET',data)=>{const response=await request(origin+'/api/v1'+path,{method,headers:{Cookie:cookie,Origin:origin,'X-CSRF-Token':csrf,'Content-Type':'application/json'},body:data===undefined?undefined:JSON.stringify(data),ca:cert});
    assert.ok(response.status>=200 && response.status<300,`Admin fixture failed at ${path} (${response.status})`);return response.body.length?JSON.parse(response.body):null;};
  await admin('/workspaces','POST',{slug:'pairing-live',display_name:'Disposable device pairing'});
  const upstreamPort = await listen(http.createServer((req, res) => {
    if (req.url === '/shutdown-fixture' && req.method === 'GET') {
      res.write('active');
    } else {
      res.end('native fixture response');
    }
  }));
  const personal = `/workspaces/ws-${ownerAccount.id}`;
  const app = await admin(personal + '/applications', 'POST', {
    name: 'Directory fixture', type_id: 'http-tunnel',
    config: { host: '127.0.0.1', port: upstreamPort, scheme: 'http', authentication: 'none' },
    policy: { enabled: true, max_duration_seconds: 30 },
  });
  await admin(personal + `/applications/${app.id}/check`, 'POST', {});
  const share = await admin(`/workspaces/pairing-live/applications/${app.id}/shares`, 'POST', {});
  const settings=await admin('/workspaces/pairing-live/join-settings');
  await admin('/workspaces/pairing-live/join-settings','PUT',{require_approval:false,discoverable:false,member_limit:0,link_ttl_seconds:3600,invite_role:'editor',version:settings.version});
  const invite=await admin('/workspaces/pairing-live/invite-code','POST',{});
  const registered=await request(origin+'/api/v1/auth/register',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:JSON.stringify({join_code:invite.invite_code,username:'editor',display_name:'Editor',password:'Public-editor-fixture-123'}),ca:cert});
  assert.equal(registered.status,201);const member=JSON.parse(registered.body).user;
  const memberCookie=registered.headers['set-cookie'][0].split(';')[0];
  const memberSession=JSON.parse((await request(origin+'/api/v1/auth/session',{headers:{Cookie:memberCookie},ca:cert})).body);
  const memberAdmin=async(path,method='GET',data)=>{const result=await request(origin+'/api/v1'+path,{method,headers:{Cookie:memberCookie,Origin:origin,'X-CSRF-Token':memberSession.csrf_token,'Content-Type':'application/json'},body:data===undefined?undefined:JSON.stringify(data),ca:cert});assert.ok(result.status>=200&&result.status<300,`Member fixture failed at ${path}`);return result.body.length?JSON.parse(result.body):null;};
  const runtime=JSON.parse((await request(origin+'/api/v1/agent-runtime/settings',{ca:cert})).body);
  assert.ok(runtime.launcher_package_url.endsWith('/launcher.tgz'));
  const launcherPackage = await request(runtime.launcher_package_url, { ca: cert });
  assert.equal(launcherPackage.status, 200);
  assert.match(launcherPackage.headers['cache-control'], /no-cache/);
  const digestLauncher = await request(runtime.launcher_digest_package_url, { ca: cert });
  assert.equal(digestLauncher.status, 200);
  assert.match(digestLauncher.headers['cache-control'], /immutable/);
  assert.ok(runtime.launcher_digest_package_url.endsWith(`/launcher-${createHash('sha256').update(launcherPackage.body).digest('hex')}.tgz`));
  const legacyLauncher = await request(origin + '/api/v1/agent-runtime/launcher-95cbdee90123456789abcdef0123456789abcdef0123456789abcdef01a3de28.tgz', { ca: cert });
  assert.equal(legacyLauncher.status, 200);
  const shared={VEILWAY_OPEN_BROWSER:'0',PATH:process.env.PATH,NODE_EXTRA_CA_CERTS:join(fixture,'localhost.crt'),VEILWAY_URL:origin,VEILWAY_USER_ID:ownerAccount.id,VEILWAY_CLIENT_TYPE:'codex',VEILWAY_STATE_DIR:join(directory,'computer-a')};
  stage='two concurrent new MCP hosts';
  const first=host(process.execPath,[cli,'connect'],shared),second=host(process.execPath,[cli,'connect'],shared);
  await Promise.all([first.initialize(),second.initialize()]);
  let waiting;
  await until(async()=>{waiting=await first.status();return waiting.status==='ENROLLMENT_PENDING';});
  assert.equal((await second.status()).user_code,waiting.user_code,'concurrent hosts must share the same registration');
  assert.deepEqual(await admin(`/workspaces/ws-${ownerAccount.id}/installations`),[],'pending is not an installed device');
  const preview=await admin('/device-enrollments/lookup','POST',{user_code:waiting.user_code});
  await admin(`/device-enrollments/${preview.id}/approve`,'POST',{expected_version:preview.version});
  stage='sender activation and runtime isolation';
  await until(async()=> (await first.status()).status==='ENROLLED' && (await second.status()).status==='ENROLLED',30000);
  const firstStatus=await first.status(),secondStatus=await second.status();assert.equal(firstStatus.installation_id,secondStatus.installation_id);
  for(const instance of [first,second]){
    const tools=await instance.rpc('tools/list');assert.ok(tools.result.tools.some(t=>t.name==='applications_list'));
    const response=await instance.rpc('tools/call',{name:'applications_list',arguments:{}});const directory=JSON.parse(response.result.content[0].text);assert.equal(directory.applications.length,1);assert.equal(directory.applications[0].id,app.id);
  }
  const sessions=await admin(`/workspaces/ws-${ownerAccount.id}/installations/${firstStatus.installation_id}/sessions`);assert.equal(sessions.length,2);assert.notEqual(sessions[0].id,sessions[1].id);
  stage='short JWT renewal keeps both runtime sessions isolated';
  await delay(47000);
  for(const instance of [first,second])assert.ok((await instance.rpc('tools/list')).result);
  const renewed=await admin(`/workspaces/ws-${ownerAccount.id}/installations/${firstStatus.installation_id}/sessions`);
  assert.deepEqual(renewed.map(s=>s.id).sort(),sessions.map(s=>s.id).sort(),'JWT renewal must keep the original runtime identities');
  stage='another account on the same computer using the actual npx package';
  const otherEnv={...shared,VEILWAY_USER_ID:member.id,VEILWAY_CLIENT_TYPE:'workbuddy',npm_config_cache:join(directory,'npm-cache'),npm_config_fetch_retries:'0'};
  const third=host('npx',['--yes','--package',runtime.launcher_package_url,'veilway-launcher','connect'],otherEnv);await third.initialize().catch(error=>{const lines=third.diagnostic().split('\n').filter(line=>/npm (?:ERR!|error) code|^Veilway Agent could|^Veilway could|^Set VEILWAY_|^VEILWAY_/.test(line));for(const line of lines)console.error(line);throw error;});
  let otherWaiting;await until(async()=>{otherWaiting=await third.status();return otherWaiting.status==='ENROLLMENT_PENDING';},30000);
  const otherPreview=await memberAdmin('/device-enrollments/lookup','POST',{user_code:otherWaiting.user_code});
  await memberAdmin(`/device-enrollments/${otherPreview.id}/approve`,'POST',{expected_version:otherPreview.version});
  await until(async()=> (await third.status()).status==='ENROLLED',30000);const thirdStatus=await third.status();assert.notEqual(thirdStatus.installation_id,firstStatus.installation_id);
  assert.notEqual(otherPreview.jkt,preview.jkt,'different computers must generate independent keys');
  assert.ok((await third.rpc('tools/list')).result.tools.some(t=>t.name==='applications_describe'));
  stage='space roles change editing while members retain application access';
  const listMember=async()=>{const result=await third.rpc('tools/call',{name:'applications_list',arguments:{}});assert.ok(!result.result.isError);return JSON.parse(result.result.content[0].text).applications;};
  assert.equal((await listMember()).length,1);
  await admin(`/workspaces/pairing-live/members/${member.id}`,'PUT',{version:1,role:'member'});
  assert.equal((await listMember()).length,1,'Members retain whole-application access after demotion');
  const denied=await third.rpc('tools/call',{name:'veilway_tunnel_open',arguments:{application_id:app.id}});
  assert.ok(denied.error || denied.result.isError,'a member must select a shared source');
  const opened = await third.rpc('tools/call', { name: 'veilway_tunnel_open', arguments: { application_id: app.id, share_id: share.id } });
  assert.ok(opened.result && !opened.result.isError);
  const tunnel = JSON.parse(opened.result.content[0].text);
  const native = await request(tunnel.url, { headers: { authorization: await tunnelAuthorization(tunnel) } });
  assert.equal(native.status, 200);
  assert.equal(native.body.toString(), 'native fixture response');
  await third.rpc('tools/call', { name: 'veilway_tunnel_close', arguments: { handle: tunnel.handle } });
  await admin(`/workspaces/pairing-live/members/${member.id}`,'PUT',{version:2,role:'editor'});
  assert.equal((await listMember()).length,1);
  stage='revocation rejects already-issued tokens without affecting another computer';
  await admin(`/workspaces/ws-${ownerAccount.id}/installations/${firstStatus.installation_id}/revoke`,'POST',{});
  assert.ok((await first.rpc('tools/list')).error);const secondRevoked=await second.rpc('tools/list');assert.ok(secondRevoked.error || secondRevoked.result.tools.every(t=>t.name.startsWith('veilway_')));
  assert.ok((await third.rpc('tools/list')).result);
  stage = 'explicit MCP login requests a new device after revocation';
  assert.equal((await first.status()).status, 'INSTALLATION_REVOKED');
  const loginAgain = await first.rpc('tools/call', { name: 'veilway_login' });
  assert.ok(loginAgain.result, JSON.stringify(loginAgain.error));
  const replacement = JSON.parse(loginAgain.result.content[0].text);
  assert.equal(replacement.status, 'ENROLLMENT_PENDING');
  const replacementPreview = await admin('/device-enrollments/lookup', 'POST', { user_code: replacement.user_code });
  assert.notEqual(replacementPreview.jkt, preview.jkt);
  await admin(`/device-enrollments/${replacementPreview.id}/approve`, 'POST', { expected_version: replacementPreview.version });
  await until(async () => (await first.status()).status === 'ENROLLED' && (await second.status()).status === 'ENROLLED', 30000);
  assert.notEqual((await first.status()).installation_id, firstStatus.installation_id);
  assert.equal((await first.status()).installation_id, (await second.status()).installation_id);
  assert.ok((await first.rpc('tools/list')).result.tools.some(tool => tool.name === 'applications_list'));
  await admin(`/workspaces/pairing-live/members/${member.id}`,'DELETE',{version:3});
  assert.deepEqual(await listMember(), [], 'removed membership must remove team apps from the existing device');
  const audit=await admin(`/workspaces/pairing-live/connection-sessions?application_id=${app.id}`);
  assert.ok(audit.some(event=>event.context.user_id===member.id && event.context.connection.source.share_id===share.id),'audit must preserve user, application and source');
  stage='clean host exit and no secret output';
  const closed=await Promise.all([first.close(),second.close(),third.close()]);
  for(const result of closed){assert.ok(!result.stdout.includes('PRIVATE KEY'));for(const token of capturedTokens)assert.ok(!result.stdout.includes(token));assert.ok(!result.stdout.includes(ownerPassword));assert.ok(!result.stdout.includes(cookie));}
  await until(async()=> (await memberAdmin(`/workspaces/ws-${member.id}/installations/${thirdStatus.installation_id}/sessions`)).every(s=>s.ended_at!==null));
  const publicKey=createPublicKey(await readFile(publicPath));
  for(const token of capturedTokens){const [header,payload,signature]=token.split('.');assert.equal(JSON.parse(Buffer.from(header,'base64url')).alg,'RS256');assert.ok(verify('RSA-SHA256',Buffer.from(header+'.'+payload),publicKey,Buffer.from(signature,'base64url')));}
  assert.equal((await request(origin+'/api/v1/sessions',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}',ca:cert})).status,404);
  if (process.platform !== 'win32') {
    for (const locked of [false, true]) {
      stage = locked ? 'bounded shutdown with a SQLite writer lock' : 'graceful shutdown with an active native tunnel and MCP SSE';
      if (locked) {
        gateway = child(binary, [], { cwd: directory, env: { ...localGatewayEnv, RUST_LOG: 'warn' } });
        await until(async () => {
          assert.equal(gateway.proc.exitCode, null, gateway.diagnostic());
          try { return (await request(`http://127.0.0.1:${port}/readyz`)).status === 200; } catch { return false; }
        });
      }
      const agent = host(process.execPath, [cli, 'connect'], shared);
      await agent.initialize();
      const opened = await agent.rpc('tools/call', { name: 'veilway_tunnel_open', arguments: { application_id: app.id } });
      assert.equal(opened.result.isError, false, JSON.stringify(opened));
      const local = JSON.parse(opened.result.content[0].text);
      const authorization = await tunnelAuthorization(local);
      const response = await new Promise((resolve, reject) => {
        http.get(new URL('/shutdown-fixture', local.url), { headers: { authorization }, signal: AbortSignal.timeout(10000) }, resolve).on('error', reject);
      });
      assert.equal(String((await once(response, 'data'))[0]), 'active');
      const nativeClosed = once(response, 'close').catch(error => assert.equal(error.code, 'ECONNRESET'));
      response.on('error', () => {});
      const database = new DatabaseSync(join(directory, 'gateway.db'));
      try {
        database.exec('PRAGMA busy_timeout=1000');
        const active = database.prepare(`SELECT id FROM connection_sessions
          WHERE established_at IS NOT NULL AND ended_at IS NULL AND application_id = ?`).all(app.id);
        assert.equal(active.length, 1);
        let sseEnded;
        if (!locked) {
          const previousDir = process.env.VEILWAY_STATE_DIR;
          process.env.VEILWAY_STATE_DIR = shared.VEILWAY_STATE_DIR;
          const auth = createAuthManager(publicSettings(shared));
          if (previousDir === undefined) delete process.env.VEILWAY_STATE_DIR;
          else process.env.VEILWAY_STATE_DIR = previousDir;
          try {
            currentSse = await openSse(origin, cert, { ...(await auth.context()).config, ca: cert });
            sseEnded = once(currentSse, 'end');
            currentSse.resume();
          } finally {
            auth.close();
          }
        } else {
          database.exec('BEGIN IMMEDIATE');
        }
        gateway.proc.kill('SIGTERM');
        const drained = Promise.all([gateway.complete, nativeClosed, sseEnded]);
        const [exited] = await Promise.race([drained, delay(7000, [], { ref: false })]);
        assert.equal(exited?.code, 0, 'SIGTERM must exit successfully within the drain window');
        if (locked) {
          assert.match(exited.stdout, /shutdown deadline reached/);
        } else {
          const ended = database.prepare(`SELECT close_reason AS reason
            FROM connection_sessions WHERE id = ? AND ended_at IS NOT NULL`).all(active[0].id);
          assert.deepEqual(ended.map(({ reason }) => reason), ['gateway_shutdown']);
        }
      } finally {
        database.close();
        currentSse?.destroy();
        await agent.close();
      }
    }
  }
  console.log(JSON.stringify({status:'passed',database:'sqlite',installations:2,concurrent_runtime_sessions:2,local_accounts:true,user_profile_isolation:true,role_changes:true,npx:true,tls_verified:true,revocation:true,renewal:true,stdio_secret_check:true,shutdown:process.platform !== 'win32'}));
} catch (error) {
  console.error(`Device pairing E2E failed during: ${stage}`);
  console.error(error instanceof Error ? error.stack : 'Fixture assertion failed');process.exitCode=1;
} finally {await cleanup();}
