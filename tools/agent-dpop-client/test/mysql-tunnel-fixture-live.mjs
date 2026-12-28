import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { chmod, copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { connect, createServer } from "node:net";
import { request as httpRequest } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { createServer as createTlsServer, getCACertificates, setDefaultCACertificates } from "node:tls";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { DatabaseSync } from "node:sqlite";
import WebSocket from "ws";
import { withProxy } from "./fixtures/mysql-drivers/proxy.mjs";
import { withHandshakeFixture } from "./fixtures/mysql-drivers/handshake.mjs";
import { createAuthManager, publicSettings } from "../auth-manager.mjs";
import { createProof, requestSession, requestWithDpop } from "../client.mjs";
import { openTunnel } from "../tunnel.mjs";

const root = fileURLToPath(new URL("../../../", import.meta.url));
assert.ok(process.env.VEILWAY_MYSQL_BASEDIR, "Set VEILWAY_MYSQL_BASEDIR to an unpacked MySQL 8.4 distribution");
const base = resolve(process.env.VEILWAY_MYSQL_BASEDIR);
const fixture = process.env.VEILWAY_TEST_TMPDIR || tmpdir();
const mysql = join(base, "bin/mysql");
const mysqld = join(base, "bin/mysqld");
const dir = await mkdtemp(join(fixture, "run-"));
const children = new Map();
const secret = randomBytes(24).toString("hex");
const rand = () => randomBytes(32).toString("hex");
const driverMatrix = process.env.VEILWAY_TEST_MYSQL_MATRIX === "1";
const guardOnly = process.env.VEILWAY_TEST_MYSQL_GUARD === "1";
const guardWeb = guardOnly && process.env.VEILWAY_TEST_MYSQL_WEB === "1";
const sshRenewal = process.env.VEILWAY_TEST_SSH_RENEWAL === "1";
let verifySshShutdown;

function fixtureDatabase(path, options = {}) {
  const database = new DatabaseSync(path, options);
  database.exec("PRAGMA busy_timeout=2500");
  return database;
}

function child(command, args, env = process.env, timeout = 0, stdin = "ignore") {
  const proc = spawn(command, args, { env, cwd: dir, stdio: [stdin, "pipe", "pipe"] });
  let output = "";
  for (const pipe of [proc.stdout, proc.stderr]) pipe.setEncoding("utf8").on("data", x => { output += x; });
  const deadline = timeout && setTimeout(() => {
    output += "\nFixture subprocess timed out";
    proc.kill("SIGKILL");
  }, timeout);
  const done = once(proc, "close").then(([code]) => code).finally(() => {
    clearTimeout(deadline);
    children.delete(proc);
  });
  children.set(proc, done);
  return { proc, done, get output() { return output; } };
}

async function stop({ proc, done }) {
  if (proc.exitCode !== null || proc.signalCode !== null) return done;
  proc.kill("SIGTERM");
  const deadline = setTimeout(() => proc.kill("SIGKILL"), 3000);
  try {
    await done;
  } finally {
    clearTimeout(deadline);
  }
}

async function until(condition, timeout = 25000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    const result = await condition();
    if (result) return result;
    await delay(100);
  }
  throw new Error("Fixture condition timed out");
}
async function port() {
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const n = server.address().port;
  await new Promise(done => server.close(done));
  return n;
}

let gateway;
let edge;
const sockets = new Set();
async function runFixture() {
  const datadir = join(dir, "db");
  await mkdir(datadir);
  execFileSync(mysqld, ["--no-defaults", `--basedir=${base}`, `--datadir=${datadir}`, "--initialize-insecure"], { timeout: 60000 });
  const caKey = join(dir, "ca.key");
  const ca = join(dir, "ca.pem");
  const certKey = join(dir, "db.key");
  const cert = join(dir, "db.pem");
  const csr = join(dir, "db.csr");
  const extensions = join(dir, "extensions");
  await writeFile(extensions, "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\nbasicConstraints=critical,CA:FALSE\n");
  function openssl(...args) { execFileSync("openssl", args, { stdio: "ignore", timeout: 10000 }); }
  openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", caKey, "-out", ca, "-subj", "/CN=Veilway Test CA", "-days", "1",
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "subjectKeyIdentifier=hash",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign");
  openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", certKey, "-out", csr, "-subj", "/CN=Veilway Test Database");
  openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", caKey, "-CAcreateserial", "-out", cert, "-extfile", extensions, "-days", "1");
  const dbPort = await port();
  // Unix socket paths on macOS are limited to 103 bytes.
  const socket = join("/tmp", `vw-${randomBytes(6).toString("hex")}.sock`);
  const db = child(mysqld, [
    "--no-defaults", `--basedir=${base}`, `--datadir=${datadir}`, `--socket=${socket}`,
    "--bind-address=127.0.0.1", `--port=${dbPort}`, "--mysqlx=OFF", "--skip-log-bin",
    ...(guardOnly ? ["--skip-name-resolve", "--log-output=TABLE"] : []),
    "--require-secure-transport=ON", `--ssl-ca=${ca}`, `--ssl-cert=${cert}`, `--ssl-key=${certKey}`,
  ]);
  await until(() => {
    if (db.proc.exitCode !== null) throw new Error(db.output);
    return db.output.includes("ready for connections");
  });
  function sql(input) {
    execFileSync(mysql, ["--no-defaults", "-uroot", `--socket=${socket}`, "--default-character-set=utf8mb4"], {
      input, timeout: 10000,
    });
  }
  if (guardOnly) {
    // Keep the high-privilege TCP identity exclusive to this disposable run.
    sql(`
      CREATE USER 'root'@'127.0.0.1' IDENTIFIED BY '${secret}' REQUIRE SSL;
      GRANT ALL PRIVILEGES ON *.* TO 'root'@'127.0.0.1' WITH GRANT OPTION;
      ALTER USER 'root'@'localhost' IDENTIFIED BY '${rand()}';
    `);
  } else {
    sql(`
      CREATE DATABASE veilway_fixture;
      CREATE USER 'veilway_fixture'@'127.0.0.1' IDENTIFIED BY '${secret}';
      GRANT SELECT ON veilway_fixture.* TO 'veilway_fixture'@'127.0.0.1';
    `);
  }
  if (!guardOnly && driverMatrix) {
    sql(`
      GRANT CREATE TEMPORARY TABLES ON veilway_fixture.* TO 'veilway_fixture'@'127.0.0.1';
      CREATE TABLE veilway_fixture.fixture_values (
        id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, time_value DATETIME(6),
        decimal_value DECIMAL(22,6), json_value JSON, binary_value BLOB, null_value VARCHAR(10)
      );
      INSERT INTO veilway_fixture.fixture_values (time_value, decimal_value, json_value, binary_value)
        WITH RECURSIVE fixture_ids(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM fixture_ids WHERE n < 300)
        SELECT '2026-01-02 03:04:05.123456', 1234567890123456.012345,
          JSON_OBJECT('label', '月', 'active', CAST('true' AS JSON), 'n', 7),
          CONCAT(UNHEX('00FF01'), REPEAT('a', 4095), UNHEX(LPAD(HEX(n), 4, '0'))) FROM fixture_ids;
    `);
  }
  const gatewayPort = await port();
  const edgePort = await port();
  const origin = `https://127.0.0.1:${edgePort}`;
  const caPem = await readFile(ca, "utf8");
  setDefaultCACertificates([...getCACertificates("default"), caPem]);
  edge = createHttpsServer({ key: await readFile(certKey), cert: await readFile(cert) }, (req, res) => {
    const upstream = httpRequest({ hostname: "127.0.0.1", port: gatewayPort,
      path: req.url, method: req.method, headers: req.headers }, (reply) => {
      res.writeHead(reply.statusCode, reply.headers);
      reply.pipe(res);
    });
    upstream.on("error", () => { res.writeHead(502); res.end(); });
    req.pipe(upstream);
  });
  edge.on("connection", socket => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  edge.on("upgrade", (req, socket, head) => {
    const upstream = connect(gatewayPort, "127.0.0.1");
    upstream.on("error", () => socket.destroy());
    socket.on("error", () => upstream.destroy());
    socket.on("close", () => upstream.destroy());
    upstream.on("close", () => socket.destroy());
    let headers = `${req.method} ${req.url} HTTP/1.1\r\n`;
    for (let i = 0; i < req.rawHeaders.length; i += 2) headers += `${req.rawHeaders[i]}: ${req.rawHeaders[i+1]}\r\n`;
    upstream.write(headers + "\r\n");
    if (head.length) upstream.write(head);
    socket.pipe(upstream).pipe(socket);
  });
  edge.listen(edgePort, "127.0.0.1");
  await once(edge, "listening");
  const key = join(dir, "issuer.pem");
  const keyring = join(dir, "keyring.json");
  await copyFile(join(root, "fixtures/agent-identity/rsa-private.pem"), key);
  await chmod(key, 0o600);
  await writeFile(keyring, JSON.stringify({ active_kid: "test", signing_private_key_file: key,
    verification_keys: [{ kid: "test", public_key_pem_file: join(root, "fixtures/agent-identity/rsa-public.pem") }] }));
  const storage = join(dir, "gateway.db");
  gateway = child(process.env.VEILWAY_SERVER_BIN || join(root, "target/debug/veilway-server"), [], {
    PATH: process.env.PATH, TMPDIR: dir, VEILWAY_DATA_DIR: dir, VEILWAY_DEV_MODE: "true",
    VEILWAY_LISTEN_ADDR: `127.0.0.1:${gatewayPort}`, VEILWAY_DATABASE_URL: `sqlite://${storage}`,
    VEILWAY_MASTER_KEY: rand(), VEILWAY_PUBLIC_ORIGIN: origin, VEILWAY_AGENT_ISSUER: origin,
    VEILWAY_AGENT_AUDIENCE: origin, VEILWAY_AGENT_PUBLIC_BASE_URL: origin,
    VEILWAY_AGENT_KEYRING_PATH: keyring, RUST_LOG: "info,veilway_transport::mysql_tunnel=debug",
    ...(sshRenewal && { VEILWAY_AGENT_SESSION_MAX_TTL_MINUTES: "1" }),
    // The protocol matrix opens many short-lived sessions inside one nonce lifetime.
    VEILWAY_AGENT_DPOP_MAX_JKT_NONCES: ["benchmark", "soak"].includes(process.env.VEILWAY_MYSQL_SCENARIO) ? "512" : "256",
    ...((guardWeb || process.env.VEILWAY_TEST_SSH_WEB === "1") && { VEILWAY_WEB_DIST: process.env.VEILWAY_WEB_DIST || join(root, "web/dist") }),
  });
  await until(async () => {
    if (gateway.proc.exitCode !== null) throw new Error(gateway.output);
    try { return (await fetch(origin + "/readyz", { signal: AbortSignal.timeout(5000) })).ok; } catch { return false; }
  }, 60000);
  async function request(path, { method = "GET", body, code = 200, cookie, csrf } = {}) {
    const response = await fetch(origin + "/api/v1" + path, { method, signal: AbortSignal.timeout(15000), headers: {
      origin, "content-type": "application/json", ...(cookie ? { cookie, "x-csrf-token": csrf || "" } : {}),
    }, body: body === undefined ? undefined : JSON.stringify(body) });
    const content = await response.text();
    assert.ok(!content.includes(secret), "response must not disclose MySQL password");
    assert.equal(response.status, code, `${method} ${path}: ${content}`);
    return { body: content ? JSON.parse(content) : null, cookie: response.headers.get("set-cookie")?.split(";")[0] };
  }
  const setup = await request("/auth/setup", { method: "POST", code: 201,
    body: { username: "qa_owner", display_name: "QA owner", password: `Qa-${rand()}!` } });
  const account = { cookie: setup.cookie };
  account.csrf = (await request("/auth/session", account)).body.csrf_token;
  const workspaces = (await request("/workspaces", account)).body;
  const workspace = workspaces.find(item => item.role === "owner").slug;
  const prefix = `/workspaces/${workspace}`;
  const env = { PATH: process.env.PATH, VEILWAY_URL: origin, VEILWAY_USER_ID: setup.body.user.id,
    NODE_EXTRA_CA_CERTS: ca, VEILWAY_STATE_DIR: join(dir, "device"), VEILWAY_OPEN_BROWSER: "0", VEILWAY_CLIENT_TYPE: process.env.VEILWAY_MYSQL_SCENARIO === "demo" ? "mysql-demo" : "mysql-qa" };
  const agent = join(root, "tools/agent-dpop-client/agent.mjs");
  const pair = child(process.execPath, [agent, "login"], env);
  const code = await until(() => /Pairing code: ([A-Z0-9]{4}-[A-Z0-9]{4})/.exec(pair.output)?.[1]);
  const enrollment = (await request("/device-enrollments/lookup", {
    ...account, method: "POST", body: { user_code: code },
  })).body;
  await request(`/device-enrollments/${enrollment.id}/approve`, { ...account, method: "POST", body: { expected_version: enrollment.version } });
  assert.equal(await pair.done, 0, pair.output);
  const localAddress = output => /127\.0\.0\.1:(\d+).*client config: ([^\r\n]+)\)\r?\n/.exec(output)?.slice(1);
  const localPassword = async configPath => /^password=(.+)$/m.exec(await readFile(configPath, "utf8"))?.[1];
  const localAuthorization = async configPath => /^header = "Authorization: (Bearer [A-Za-z0-9_-]{43})"/.exec(await readFile(configPath, "utf8"))?.[1];
  const redisPassword = async configPath => (await readFile(configPath, "utf8")).trim();
  const redisAuth = password => `*2\r\n$4\r\nAUTH\r\n$${password.length}\r\n${password}\r\n`;
  async function withTunnel(id, run, { agentEnv = env, share } = {}) {
    const tunnel = child(process.execPath, [agent, "tunnel", id, ...(share ? ["--share", share] : [])], agentEnv);
    try {
      const [port, clientConfig] = await until(() => {
        if (tunnel.proc.exitCode !== null) throw new Error(tunnel.output);
        return localAddress(tunnel.output);
      });
      await run(port, clientConfig);
      assert.ok(!tunnel.output.includes(secret));
    } catch (error) {
      throw new Error(`Local connection fixture failed for ${id}: ${tunnel.output}`, { cause: error });
    } finally {
      await stop(tunnel);
    }
  }
  async function openMcp(agentEnv) {
    const host = child(process.execPath, [agent, "connect"], agentEnv, 45000, "pipe");
    const read = createInterface({ input: host.proc.stdout })[Symbol.asyncIterator]();
    let sequence = 0;
    async function call(method, params = {}) {
      const id = ++sequence;
      host.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      while (true) {
        const line = await read.next();
        assert.ok(!line.done, host.output);
        const value = JSON.parse(line.value);
        if (value.id === id) {
          assert.ok(!value.error, JSON.stringify(value.error));
          return value.result;
        }
      }
    }
    await call("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "fixture", version: "1" } });
    return {
      host, call,
      tool: async (name, args = {}) => JSON.parse((await call("tools/call", { name, arguments: args })).content[0].text),
    };
  }
  if (process.env.VEILWAY_TEST_SSH_GUARD === "1") {
    const { verifySshGuard } = await import("./fixtures/ssh-guard.mjs");
    const prior = process.env.VEILWAY_STATE_DIR;
    process.env.VEILWAY_STATE_DIR = env.VEILWAY_STATE_DIR;
    const auth = createAuthManager(publicSettings(env));
    try {
      await verifySshGuard({ origin, dir, child, until, request, prefix, account, dbPort, open: id => openTunnel(auth, id) });
    } finally {
      if (prior === undefined) delete process.env.VEILWAY_STATE_DIR;
      else process.env.VEILWAY_STATE_DIR = prior;
    }
    return;
  }
  if (process.env.VEILWAY_TEST_HTTP_GUARD === "1") {
    const { verifyHttpGuard } = await import("./fixtures/http-guard.mjs");
    await verifyHttpGuard({ child, stop, until, port, request, prefix, account, withTunnel, localAuthorization, caPem, cert, certKey });
    return;
  }
  if (process.env.VEILWAY_TEST_POSTGRES_GUARD === "1") {
    const { verifyPostgresGuard } = await import("./fixtures/mysql-drivers/postgres-guard.mjs");
    await verifyPostgresGuard({ dir, child, stop, until, port, cert, certKey, caPem, request, prefix, account, withTunnel });
    return;
  }
  if (guardOnly) {
    const { verifyMysqlGuard } = await import("./fixtures/mysql-drivers/guard.mjs");
    await verifyMysqlGuard({
      mysql, child, dbPort, caPem, secret, request, prefix, account, until, registerMember, gatewayPid: gateway.proc.pid,
      withTunnel, localPassword, openMcp: () => openMcp(env), controlStore: () => fixtureDatabase(storage),
    });
    if (guardWeb) {
      const { verifyAuditConsole } = await import("./fixtures/mysql-drivers/guard-web.mjs");
      await verifyAuditConsole(origin, account.cookie);
    }
    assert.ok(!gateway.output.includes(secret));
    return;
  }
  const credential = (await request(prefix + "/credentials", {
    ...account, method: "POST", code: 201, body: { name: "QA mysql", kind: "password",
      data: { username: "veilway_fixture", password: secret } },
  })).body;
  const config = { host: "127.0.0.1", port: dbPort, database: "veilway_fixture", access_policy: { kind: "transparent" } };
  const create = (name, settings) => request(prefix + "/applications", {
    ...account, method: "POST", code: 201,
    body: { name, type_id: "mysql-tunnel", config: settings,
      credential_bindings: { primary: `cred_${credential.id}` }, policy: { enabled: true, max_duration_seconds: 30 } },
  });
  const untrusted = (await create("Untrusted CA", config)).body;
  const failed = await fetch(origin + "/api/v1" + prefix + `/applications/${untrusted.id}/check`, {
    method: "POST", signal: AbortSignal.timeout(15000),
    headers: { origin, cookie: account.cookie, "x-csrf-token": account.csrf },
  });
  assert.equal(failed.status, 502, "untrusted CA must prevent connection");
  assert.equal((await failed.json()).error.code, "UPSTREAM_UNAVAILABLE");
  const app = (await create("QA native MySQL", { ...config, tls_ca_pem: await readFile(ca, "utf8") })).body;
  const checked = await request(prefix + `/applications/${app.id}/check`, { ...account, method: "POST", body: {} });
  assert.equal(checked.body.connection_state.status ?? checked.body.connection_state.state, "connected");
  const endpoint = id => `/api/v1/applications/${id}/tunnel`;
  async function upgradeStatus(path, config, accessToken, options = {}) {
    const target = origin + path;
    let nonce;
    for (let attempt = 0; attempt < 2; attempt++) {
      const response = await new Promise((resolve, reject) => {
        const headers = accessToken ? {
          ...(options.withoutVerifier ? {} : { "Veilway-Tunnel-Verifier": randomBytes(32).toString("base64url") }),
          ...options.headers,
          Authorization: `DPoP ${accessToken}`,
          DPoP: createProof(config.privateKey, { method: "GET", url: options.proofUrl || target, nonce, accessToken }),
        } : options.headers;
        const socket = new WebSocket(target.replace(/^https:/, "wss:"), {
          headers, handshakeTimeout: 5000, ...(options.ca ? { ca: options.ca } : {}),
        });
        socket.on("error", reject);
        socket.once("open", () => { socket.terminate(); resolve({ statusCode: 101 }); });
        socket.once("unexpected-response", (_request, incoming) => {
          if (options.inspect && incoming.statusCode !== 401) {
            void (async () => {
              const chunks = [];
              for await (const chunk of incoming) chunks.push(chunk);
              options.inspect(JSON.parse(Buffer.concat(chunks)));
              resolve({ statusCode: incoming.statusCode });
            })().catch(reject);
            return;
          }
          incoming.resume();
          resolve({ statusCode: incoming.statusCode, nonce: incoming.headers["dpop-nonce"] });
        });
      });
      if (accessToken && response.statusCode === 401 && response.nonce && attempt === 0) {
        nonce = response.nonce;
      } else {
        return response.statusCode;
      }
    }
  }
  assert.equal(await upgradeStatus(endpoint(app.id)), 401);
  const previousStateDir = process.env.VEILWAY_STATE_DIR;
  process.env.VEILWAY_STATE_DIR = env.VEILWAY_STATE_DIR;
  const auth = createAuthManager(publicSettings(env));
  try {
    const { config: deviceConfig } = await auth.context();
    const session = await requestSession(deviceConfig, {});
    assert.equal(await upgradeStatus(endpoint(randomUUID()), deviceConfig, session.session_token), 403);
    assert.equal(await upgradeStatus(endpoint(untrusted.id), deviceConfig, session.session_token), 403);
    assert.equal(await upgradeStatus(endpoint(app.id) + "?host=other.invalid", deviceConfig, session.session_token), 400);
    assert.equal(await upgradeStatus(endpoint(app.id), deviceConfig, session.session_token, { withoutVerifier: true }), 400);
    if (process.env.VEILWAY_TEST_REMOTE_EDGE === "1") {
      const target = endpoint(app.id);
      const forwarded = { Forwarded: "proto=https;host=other.invalid", "X-Forwarded-Host": "other.invalid" };
      assert.equal(await upgradeStatus(target, deviceConfig, session.session_token,
        { proofUrl: "https://other.invalid" + target, headers: forwarded }), 401);
      assert.equal(await upgradeStatus(target, deviceConfig, session.session_token,
        { headers: { ...forwarded, Host: "other.invalid" } }), 401);
      await assert.rejects(upgradeStatus(target, deviceConfig, session.session_token, { ca: getCACertificates("system") }));
    }
  } finally {
    auth.close();
    if (previousStateDir === undefined) delete process.env.VEILWAY_STATE_DIR;
    else process.env.VEILWAY_STATE_DIR = previousStateDir;
  }
  const verified = child(process.execPath, [join(root, "tools/agent-dpop-client/test/mysql-tunnel-live.mjs")], {
    ...env, VEILWAY_TEST_MYSQL_APP_ID: app.id, VEILWAY_TEST_MYSQL_BIN: mysql, VEILWAY_TEST_MYSQL_PASSWORD: secret,
  }, 60000);
  assert.equal(await verified.done, 0, verified.output);
  const audit = fixtureDatabase(storage, { readOnly: true });
  try {
    const sessions = await until(() => {
      const rows = audit.prepare(`SELECT id, started_at, ended_at, context_json FROM connection_sessions
        WHERE application_id = ?`).all(app.id);
      return rows.length >= 4 && rows.every(row => row.ended_at) && rows;
    });
    assert.equal(sessions.length, 4);
    const finished = sessions.map(row => {
      const connection = JSON.parse(row.context_json).connection;
      assert.equal(connection.id, row.id);
      assert.ok(row.started_at);
      return connection;
    });
    const established = finished.filter(connection => connection.established);
    assert.equal(established.length, 2);
    assert.ok(established.every(connection => [
      "closed", "client_closed", "upstream_tls_eof", "upstream_closed_after_client_eof", "upstream_reset",
    ].includes(connection.close_reason)));
    assert.equal(finished.filter(connection => !connection.established).length, 2);
    assert.ok(finished.some(connection => connection.close_reason === "authentication_failed"));
    assert.ok(finished.every(connection => connection.credential_versions.primary));
    assert.ok(!JSON.stringify(sessions).includes(secret));
    assert.ok(!JSON.stringify(sessions).includes("SELECT 42"));
  } finally { audit.close(); }
  if (process.env.VEILWAY_TEST_REMOTE_EDGE === "1") {
    await withTunnel(app.id, async (port, clientConfig) => {
      const hold = child(process.execPath,
        [join(root, "tools/agent-dpop-client/test/fixtures/mysql-drivers/hold.mjs"), port],
        { PATH: process.env.PATH, VEILWAY_TEST_TUNNEL_PASSWORD: await localPassword(clientConfig) }, 30000);
      try {
        await until(() => hold.output.includes("connected"));
        assert.equal(await Promise.race([hold.done, delay(16500, "live")]), "live");
        for (const socket of sockets) socket.destroy();
        assert.equal(await Promise.race([hold.done, delay(5000, "still open")]), 0, hold.output);
        const fresh = child(mysql, [`--defaults-file=${clientConfig}`, "--host=127.0.0.1", `--port=${port}`,
          "--user=veilway", "--ssl-mode=DISABLED", "-NBe", "SELECT 45"],
        { PATH: process.env.PATH }, 12000);
        assert.equal(await fresh.done, 0, fresh.output);
        assert.equal(fresh.output.trim().split("\n").at(-1), "45");
      } finally { await stop(hold); }
    });
    console.log("PASS: trusted edge certificate, DPoP origin and Host enforcement, idle WSS, network loss and a fresh MySQL session");
  }
  async function registerMember(username) {
    await request("/settings", { ...account, method: "PUT", body: { allow_registration: true } });
    const registered = await request("/auth/register", { method: "POST", code: 201,
      body: { username, display_name: "QA member", password: `Qa-${rand()}!` } });
    const member = { cookie: registered.cookie };
    member.csrf = (await request("/auth/session", member)).body.csrf_token;
    const memberEnv = { ...env, VEILWAY_USER_ID: registered.body.user.id, VEILWAY_STATE_DIR: join(dir, username) };
    const pairing = child(process.execPath, [agent, "login"], memberEnv, 45000);
    const memberCode = await until(() => /Pairing code: ([A-Z0-9]{4}-[A-Z0-9]{4})/.exec(pairing.output)?.[1]);
    const pending = (await request("/device-enrollments/lookup", { ...member, method: "POST", body: { user_code: memberCode } })).body;
    await request(`/device-enrollments/${pending.id}/approve`, { ...member, method: "POST", body: { expected_version: pending.version } });
    assert.equal(await pairing.done, 0, pairing.output);
    return { registered, member, memberEnv };
  }
  if (process.env.VEILWAY_TEST_MYSQL_SHARED === "1") {
    const { registered, member, memberEnv } = await registerMember("qa_member");
    const spaces = ["ws-qa-first", "qa-second", "qa-membership"];
    for (const slug of spaces) {
      await request("/workspaces", { ...account, method: "POST", code: 201,
        body: { slug, display_name: slug } });
      const invite = (await request(`/workspaces/${slug}/invite-code`, { ...account, method: "POST", body: {} })).body;
      await request(`/workspaces/${slug}/join`, { ...member, method: "POST", body: { code: invite.invite_code } });
    }
    const shareIn = slug => request(`/workspaces/${slug}/applications/${app.id}/shares`,
      { ...account, method: "POST", code: 201, body: {} });
    const first = (await shareIn(spaces[0])).body;
    const second = (await shareIn(spaces[1])).body;
    const firstScope = `/workspaces/${spaces[0]}`;
    const currentMembership = (await request(firstScope + "/members", account)).body
      .find(entry => entry.user.id === registered.body.user.id);
    await request(firstScope + `/members/${registered.body.user.id}`, {
      ...account, method: "PUT", body: { role: "editor", version: currentMembership.version },
    });
    await request(firstScope + `/applications/${app.id}/policy`, {
      ...member, method: "PUT", code: 403, body: { enabled: false, max_duration_seconds: 30 },
    });
    const personal = (await request("/workspaces", member)).body.find(workspace => workspace.role === "owner").slug;
    const memberCredential = (await request(`/workspaces/${personal}/credentials`, {
      ...member, method: "POST", code: 201, body: { name: "Member MySQL", kind: "password",
        data: { username: "veilway_fixture", password: secret } },
    })).body;
    const sameName = (await request(`/workspaces/${personal}/applications`, {
      ...member, method: "POST", code: 201, body: {
        name: app.name, type_id: "mysql-tunnel", config: { ...config, tls_ca_pem: caPem },
        credential_bindings: { primary: `cred_${memberCredential.id}` },
        policy: { enabled: true, max_duration_seconds: 30 },
      },
    })).body;
    await request(`/workspaces/${personal}/applications/${sameName.id}/check`, { ...member, method: "POST", body: {} });
    const otherShare = (await request(firstScope + `/applications/${sameName.id}/shares`, { ...member, method: "POST", code: 201, body: {} })).body;
    const consoleApps = (await request(firstScope + "/applications", member)).body.filter(item => item.name === app.name);
    assert.equal(consoleApps.length, 2);
    assert.deepEqual(new Set(consoleApps.map(item => item.owner_user_id)), new Set([setup.body.user.id, registered.body.user.id]));
    assert.deepEqual(new Set(consoleApps.map(item => item.owner_display_name)), new Set(["QA owner", "QA member"]));
    const previousDir = process.env.VEILWAY_STATE_DIR;
    process.env.VEILWAY_STATE_DIR = memberEnv.VEILWAY_STATE_DIR;
    const memberAuth = createAuthManager(publicSettings(memberEnv));
    try {
      const { config: memberConfig } = await memberAuth.context();
      const session = await requestSession(memberConfig, {});
      const withShare = share => endpoint(app.id) + "?share=" + share;
      assert.equal(await upgradeStatus(endpoint(app.id), memberConfig, session.session_token), 403);
      assert.equal(await upgradeStatus(withShare(randomUUID()), memberConfig, session.session_token), 403);
      assert.equal(await upgradeStatus(withShare(otherShare.id), memberConfig, session.session_token), 403);
      const catalog = await openMcp(memberEnv);
      let visible;
      try {
        visible = (await catalog.tool("applications_list", {})).applications;
      } finally {
        catalog.host.proc.stdin.end();
        await catalog.host.done;
      }
      const sameNames = visible.filter(item => item.name === app.name);
      assert.equal(sameNames.length, 2);
      assert.deepEqual(new Set(sameNames.map(item => item.owner_display_name)), new Set(["QA owner", "QA member"]));
      const entries = visible.filter(item => item.id === app.id);
      assert.equal(entries.length, 1);
      assert.deepEqual(entries[0].connection_sources.map(source => source.share_id).sort(), [first.id, second.id].sort());
      const query = async share => {
        const tunnel = child(process.execPath, [agent, "tunnel", app.id, "--share", share], memberEnv);
        try {
          const [port, clientConfig] = await until(() => localAddress(tunnel.output));
          const query = child(mysql, [`--defaults-file=${clientConfig}`, "--host=127.0.0.1", `--port=${port}`,
            "--user=veilway", "--ssl-mode=DISABLED", "-NBe", "SELECT 43"],
          { PATH: process.env.PATH }, 12000);
          assert.equal(await query.done, 0, query.output);
          assert.equal(query.output.trim().split("\n").at(-1), "43");
        } finally { await stop(tunnel); }
      };
      async function holdSharedConnection(share) {
        const tunnel = child(process.execPath, [agent, "tunnel", app.id, "--share", share], memberEnv);
        const [port, clientConfig] = await until(() => localAddress(tunnel.output));
        const client = child(process.execPath, [
          join(root, "tools/agent-dpop-client/test/fixtures/mysql-drivers/hold.mjs"), port,
        ], { PATH: process.env.PATH, VEILWAY_TEST_TUNNEL_PASSWORD: await localPassword(clientConfig) }, 15000);
        await until(() => client.output.includes("connected"));
        client.done.finally(() => stop(tunnel));
        return client;
      }
      const active = process.env.VEILWAY_TEST_MYSQL_REVOKE === "1"
        ? await holdSharedConnection(first.id) : undefined;
      if (!active) await query(first.id);
      await query(second.id);
      await request(`/workspaces/${spaces[0]}/applications/${app.id}/shares/${first.id}`,
        { ...account, method: "DELETE", code: 204 });
      if (active) {
        try {
          const closed = await Promise.race([active.done, delay(5000, null)]);
          assert.notEqual(closed, null, "withdrawing the selected share must close its established connection");
        } finally { await stop(active); }
      }
      assert.equal(await upgradeStatus(withShare(first.id), memberConfig, session.session_token), 403);
      await query(second.id);
      if (process.env.VEILWAY_TEST_MYSQL_MCP === "1") {
        const adapter = await openMcp(memberEnv);
        const other = await openMcp(memberEnv);
        try {
          assert.ok((await adapter.call("tools/list")).tools.some(tool => tool.name === "veilway_tunnel_open"));
          const opened = await adapter.tool("veilway_tunnel_open", { application_id: sameName.id });
          assert.equal(opened.host, "127.0.0.1");
          assert.equal(opened.parameters.password_required, true);
          assert.equal(opened.source.kind, "personal");
          const queryAtPort = async () => {
            const query = child(mysql, [`--defaults-file=${opened.parameters.client_config_path}`, "--host=127.0.0.1", `--port=${opened.port}`,
              "--user=veilway", "--ssl-mode=DISABLED", "-NBe", "SELECT CONNECTION_ID()"],
            { PATH: process.env.PATH }, 12000);
            assert.equal(await query.done, 0, query.output);
            return query.output.trim().split("\n").at(-1);
          };
          const a = await queryAtPort();
          const b = await queryAtPort();
          assert.notEqual(a, b);
          assert.equal((await adapter.tool("veilway_tunnel_list")).tunnels[0].handle, opened.handle);
          assert.equal((await other.tool("veilway_tunnel_close", { handle: opened.handle })).isError, true);
          assert.equal((await adapter.tool("veilway_tunnel_close", { handle: opened.handle })).closed, true);
          assert.deepEqual((await adapter.tool("veilway_tunnel_list")).tunnels, []);
          const remaining = await adapter.tool("veilway_tunnel_open", { application_id: sameName.id });
          adapter.host.proc.stdin.end();
          assert.equal(await adapter.host.done, 0, adapter.host.output);
          const disconnected = connect(Number(remaining.port), "127.0.0.1");
          await assert.rejects(once(disconnected, "connect"), error => error.code === "ECONNREFUSED");
          console.log("PASS: real MCP stdio independently serves clients, enforces port ownership and releases its listener on close and exit");
        } finally {
          for (const entry of [adapter, other]) {
            entry.host.proc.stdin.end();
            await entry.host.done;
          }
        }
      }
      const records = fixtureDatabase(storage, { readOnly: true });
      try {
        const used = await until(() => {
          const rows = records.prepare("SELECT context_json FROM connection_sessions WHERE protocol='mysql' AND established_at IS NOT NULL").all()
            .map(row => JSON.parse(row.context_json)).filter(context => context.user_id === registered.body.user.id && context.application_id === app.id);
          return rows.length === 3 && rows;
        });
        assert.ok(used.every(context => context.connection.resource_owner_user_id === setup.body.user.id));
        assert.deepEqual(used.map(context => context.connection.source.share_id).sort(), [first.id, second.id, second.id].sort());
        const eventCount = records.prepare("SELECT COUNT(*) AS count FROM admin_auth_events WHERE action IN ('application.share.create','application.share.revoke')").get().count;
        assert.ok(eventCount >= 4);
      } finally { records.close(); }
      if (process.env.VEILWAY_TEST_MYSQL_AUDIT === "1") {
        const inSecond = (await request(`/workspaces/${spaces[1]}/connection-sessions?application_id=${app.id}&source=shared`, member)).body;
        assert.equal(inSecond.length, 2);
        assert.ok(inSecond.every(record => record.context.connection.source.share_id === second.id));
        const connectionId = inSecond[0].context.connection.id;
        await request(`/workspaces/${spaces[0]}/connection-sessions/${connectionId}`, { ...member, code: 404 });
        await request(`/workspaces/${personal}/connection-sessions/${connectionId}`, { ...account, code: 403 });
      }
      const revocationMatrix = process.env.VEILWAY_TEST_MYSQL_REVOCATION_MATRIX === "1";
      const runtimeRevoke = process.env.VEILWAY_TEST_MYSQL_RUNTIME_REVOKE === "1";
      const revokeAccount = process.env.VEILWAY_TEST_MYSQL_ACCOUNT_REVOKE === "1";
      if (revocationMatrix || runtimeRevoke || revokeAccount) {
        async function verifyRevocation(share, change, reason) {
          const live = await holdSharedConnection(share);
          const read = fixtureDatabase(storage, { readOnly: true });
          try {
            const session = read.prepare(`SELECT id, json_extract(context_json, '$.runtime_session_id') AS runtime
              FROM connection_sessions WHERE device_id=? AND application_id=? AND status='active'
              AND json_extract(context_json, '$.connection.source.share_id')=?
              ORDER BY started_at DESC LIMIT 1`).get(memberConfig.installationId, app.id, share);
            assert.ok(session, "expected the selected live connection");
            const started = performance.now();
            await change(session);
            assert.equal(await Promise.race([live.done, delay(5000, null, {ref:false})]), 0, live.output);
            const elapsed = performance.now()-started;
            assert.ok(elapsed < 5000);
            const closed = read.prepare("SELECT close_reason FROM connection_sessions WHERE id=? AND ended_at IS NOT NULL");
            const result = await until(() => closed.get(session.id), 5000);
            assert.equal(result.close_reason, reason);
            console.log("revocation", reason, elapsed.toFixed(1), "ms");
          } finally {
            read.close();
            await stop(live);
          }
        }

        if (runtimeRevoke) {
          await verifyRevocation(second.id, async ({runtime}) => {
            assert.ok(runtime);
            const ended = await requestWithDpop(memberConfig, { method: "POST",
              path: `/api/v1/runtime-sessions/${encodeURIComponent(runtime)}/end`, accessToken: session.session_token });
            assert.equal(ended.status, 204);
          }, "session_revoked");
          console.log("PASS: ending an Agent runtime invalidates its live MySQL connection");
        }
        if (revokeAccount) {
          const membershipSource = (await shareIn(spaces[2])).body;
          const membersPath = `/workspaces/${spaces[2]}/members`;
          const memberships = (await request(membersPath, account)).body;
          const membership = memberships.find(item => item.user.id === registered.body.user.id);
          await verifyRevocation(membershipSource.id, () => request(`${membersPath}/${registered.body.user.id}`, {
            ...account, method: "DELETE", code: 204, body: { version: membership.version },
          }), "access_revoked");
          await query(second.id);
          await verifyRevocation(second.id, () => request(prefix + `/applications/${app.id}`, {
            ...account, method: "PATCH", body: {
              config: { ...config, port: 9, tls_ca_pem: caPem }, expected_config_version: 1,
            },
          }), "application_changed");
          await request(prefix + `/applications/${app.id}`, {
            ...account, method: "PATCH", body: { config: { ...config, tls_ca_pem: caPem }, expected_config_version: 2 },
          });
          await request(prefix + `/applications/${app.id}/check`, { ...account, method: "POST", body: {} });
          await verifyRevocation(second.id, () => request(`/users/${registered.body.user.id}`, {
            ...account, method: "PUT", body: { active: false },
          }), "device_revoked");
          console.log("PASS: live MySQL closes on membership removal, application target change and account deactivation");
        }
        if (revocationMatrix) {
          await verifyRevocation(second.id, () => request(prefix + `/credentials/${credential.id}`, {
            ...account, method: "PUT", body: { data: { username: "veilway_fixture", password: secret } },
          }), "credentials_changed");
          const missingNotification = (await shareIn(spaces[0])).body;
          await verifyRevocation(missingNotification.id, () => {
            const sqlite = fixtureDatabase(storage);
            try {
              sqlite.prepare("DELETE FROM application_shares WHERE id = ?").run(missingNotification.id);
            }
            finally { sqlite.close(); }
          }, "access_revoked");
          await verifyRevocation(second.id, () => request(prefix + `/applications/${app.id}/policy`, {
            ...account, method: "PUT", code: 204, body: { enabled: false, max_duration_seconds: 30 },
          }), "application_disabled");
          await request(prefix + `/applications/${app.id}/policy`, {
            ...account, method: "PUT", code: 204, body: { enabled: true, max_duration_seconds: 30 },
          });
          await request(prefix + `/applications/${app.id}/check`, { ...account, method: "POST", body: {} });
          await verifyRevocation(second.id, () => request(`/workspaces/${personal}/installations/${memberConfig.installationId}/revoke`, {
            ...member, method: "POST", body: {},
          }), "device_revoked");
          console.log("PASS: active connections close on rotation, out-of-band share deletion, disable and device revocation");
        }
      }

    } finally {
      memberAuth.close();
      if (previousDir === undefined) delete process.env.VEILWAY_STATE_DIR;
      else process.env.VEILWAY_STATE_DIR = previousDir;
    }
    console.log("PASS: pre-existing device discovers a shared MySQL app once, selects its source and reconnects through remaining shares");
    if (process.env.VEILWAY_MYSQL_SCENARIO === "revocations") return;
  }
  if (process.env.VEILWAY_TEST_MYSQL_AUDIT === "1") {
    const auditStore = fixtureDatabase(storage);
    async function testAuditFailure(phase, expectedCode, status) {
      const condition = phase === "established"
        ? "NEW.established_at IS NOT NULL AND OLD.established_at IS NULL"
        : "NEW.ended_at IS NOT NULL AND OLD.ended_at IS NULL";
      auditStore.exec(`CREATE TRIGGER fixture_audit_failure BEFORE UPDATE ON connection_sessions
        WHEN ${condition}
        BEGIN SELECT RAISE(FAIL, 'fixture audit unavailable'); END`);
      try {
        await withTunnel(app.id, async (port, clientConfig) => {
          const query = child(mysql, [`--defaults-file=${clientConfig}`, "--host=127.0.0.1", `--port=${port}`,
            "--user=veilway", "--ssl-mode=DISABLED", "-NBe", "SELECT 44"],
          { PATH: process.env.PATH }, 12000);
          assert.equal(await query.done, expectedCode, query.output);
        });
        const sessions = `${prefix}/connection-sessions?application_id=${app.id}&source=personal&status=${status}`;
        const record = await until(async () => {
          const result = (await request(sessions, account)).body;
          return result.find(item => phase === "ended" || item.close_reason === "audit_write_failed");
        });
        const detail = (await request(`${prefix}/connection-sessions/${record.context.connection.id}`, account)).body;
        assert.equal(detail.status, status);
        assert.equal(detail.context.connection.source.kind, "personal");
        if (phase === "ended") {
          assert.ok(detail.established_at);
          assert.equal(detail.ended_at, null);
          assert.equal(detail.duration_ms, null);
        } else {
          assert.equal(detail.established_at, null);
          assert.ok(detail.ended_at);
        }
        assert.ok(!JSON.stringify(detail).includes("SELECT 44"));
      } finally {
        auditStore.exec("DROP TRIGGER fixture_audit_failure");
      }
    }
    try {
      await testAuditFailure("established", 1, "failed");
      await testAuditFailure("ended", 0, "end_unknown");
      auditStore.exec(`CREATE TRIGGER fixture_management_audit_failure BEFORE INSERT ON admin_auth_events
        WHEN NEW.action = 'application.policy.updated'
        BEGIN SELECT RAISE(FAIL, 'fixture audit unavailable'); END`);
      try {
        await request(prefix + `/applications/${app.id}/policy`, {
          ...account, method: "PUT", code: 500, body: { enabled: false, max_duration_seconds: 30 },
        });
        const current = (await request(prefix + `/applications/${app.id}`, account)).body;
        assert.equal(current.policy.enabled, true);
      } finally { auditStore.exec("DROP TRIGGER fixture_management_audit_failure"); }
      console.log("PASS: connection records are scoped and audit write failures are visible without blocking network cleanup");
    } finally { auditStore.close(); }
  }
  if (process.env.VEILWAY_TEST_MYSQL_REVOKE_HANDSHAKES === "1") {
    const key = await readFile(certKey);
    const certPem = await readFile(cert);
    const ping = join(root, "tools/agent-dpop-client/test/fixtures/mysql-drivers/ping.mjs");
    for (const phase of ["greeting", "tls", "authentication"]) {
      let paused = false;
      await withHandshakeFixture({ scenario: "fast", key, cert: certPem, password: secret,
        pauseAt: phase, onPaused: () => { paused = true; } }, async port => {
        const target = (await create(`QA revoke during ${phase}`, { ...config, port, tls_ca_pem: caPem })).body;
        await request(prefix + `/applications/${target.id}/check`, { ...account, method: "POST", body: {} });
        await withTunnel(target.id, async (localPort, clientConfig) => {
          const client = child(process.execPath, [ping, localPort], { PATH: process.env.PATH, VEILWAY_TEST_TUNNEL_PASSWORD: await localPassword(clientConfig) }, 10000);
          try {
            await until(() => paused, 5000);
            await request(prefix + `/applications/${target.id}/policy`, {
              ...account, method: "PUT", code: 204, body: { enabled: false, max_duration_seconds: 30 },
            });
            const code = await Promise.race([client.done, delay(4000, "open")]);
            assert.notEqual(code, "open");
            assert.notEqual(code, 0, "revocation must prevent native login success");
          } finally { await stop(client); }
        });
      });
    }
    console.log("PASS: MySQL revocation closes both sides while waiting for greeting, TLS and authentication response");
  }
  if (process.env.VEILWAY_TEST_MYSQL_ROUTES === "1") {
    const password = rand();
    const proxyAuth = (await request(prefix + "/credentials", {
      ...account, method: "POST", code: 201, body: { name: "Fixture proxy", kind: "password",
        data: { username: "proxy-user", password } },
    })).body;
    const proxyCa = (await request(prefix + "/credentials", {
      ...account, method: "POST", code: 201, body: { name: "Fixture proxy CA", kind: "token",
        data: { secret: caPem } },
    })).body;
    const key = await readFile(certKey);
    const certificate = await readFile(cert);
    const wrongHostExtensions = join(dir, "proxy-wrong-host-ext");
    const wrongHostCert = join(dir, "proxy-wrong-host.pem");
    await writeFile(wrongHostExtensions, "subjectAltName=DNS:other.invalid\nextendedKeyUsage=serverAuth\n");
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", caKey, "-CAcreateserial", "-out", wrongHostCert,
      "-days", "1", "-extfile", wrongHostExtensions);
    const cases = [["http", "http"], ["https", "http"], ["socks5", "socks"], ["socks5s", "socks"]];
    for (const [scheme, kind] of cases) {
      const tls = scheme.endsWith("s") || scheme === "https" ? { key, cert: certificate } : null;
      await withProxy({ kind, tls, credentials: `proxy-user:${password}`, targetPort: dbPort }, async (port, refuse) => {
        const routed = (await request(prefix + "/applications", {
          ...account, method: "POST", code: 201, body: {
            name: `MySQL via ${scheme}`, type_id: "mysql-tunnel",
            config: { ...config, tls_ca_pem: caPem, route: JSON.stringify({ proxy: { url: `${scheme}://127.0.0.1:${port}` } }) },
            credential_bindings: { primary: `cred_${credential.id}`, route_proxy: `cred_${proxyAuth.id}`,
              ...(tls ? { route_proxy_ca: `cred_${proxyCa.id}` } : {}) },
            policy: { enabled: true, max_duration_seconds: 30 },
          },
        })).body;
        await request(prefix + `/applications/${routed.id}/check`, { ...account, method: "POST", body: {} });
        await withTunnel(routed.id, async (localPort, clientConfig) => {
          const query = () => child(mysql, [`--defaults-file=${clientConfig}`, "--host=127.0.0.1", `--port=${localPort}`,
            "--user=veilway", "--ssl-mode=DISABLED", "-NBe", "SELECT 45"],
          { PATH: process.env.PATH }, 12000);
          const success = query();
          assert.equal(await success.done, 0, success.output);
          assert.equal(success.output.trim().split("\n").at(-1), "45");
          if (scheme === "http") {
            refuse();
            const failure = query();
            assert.notEqual(await failure.done, 0);
            assert.match(failure.output, /proxy.*CONNECT/i);
          }
        });
      });
    }
    for (const test of [
      { name: "refused CONNECT", refuse: true, message: /CONNECT/i },
      { name: "untrusted proxy TLS", refuse: true, tls: { key, cert: certificate }, message: /TLS/i },
      { name: "proxy TLS name mismatch", refuse: true, tls: { key, cert: await readFile(wrongHostCert) }, trustProxy: true, message: /proxy TLS/i },
      { name: "CONNECT timeout", stall: true, message: /timed out/i },
    ]) {
      await withProxy({ ...test, kind: "http", credentials: `proxy-user:${password}`, targetPort: dbPort }, async port => {
        const denied = (await request(prefix + "/applications", {
          ...account, method: "POST", code: 201, body: {
            name: test.name, type_id: "mysql-tunnel",
            config: { ...config, tls_ca_pem: caPem, connect_timeout_seconds: 1,
              route: JSON.stringify({ proxy: { url: `${test.tls ? "https" : "http"}://127.0.0.1:${port}` } }) },
            credential_bindings: { primary: `cred_${credential.id}`, route_proxy: `cred_${proxyAuth.id}`,
              ...(test.trustProxy ? { route_proxy_ca: `cred_${proxyCa.id}` } : {}) },
          },
        })).body;
        const result = await request(prefix + `/applications/${denied.id}/check`, {
          ...account, method: "POST", code: 502, body: {},
        });
        assert.match(result.body.error.message, test.message);
      });
    }
    const metadataAddress = (await create("Blocked metadata destination", {
      ...config, host: "169.254.169.254", tls_ca_pem: caPem,
    })).body;
    await request(prefix + `/applications/${metadataAddress.id}/check`, { ...account, method: "POST", code: 403, body: {} });
    assert.ok(!gateway.output.includes(password));
    console.log("PASS: credential-bound HTTP and SOCKS5 proxy routes with and without proxy TLS connect to the pinned MySQL target");
  }
  const jumpMatrix = process.env.VEILWAY_TEST_MYSQL_JUMPS === "1";
  const jumpLifecycle = process.env.VEILWAY_TEST_MYSQL_JUMP_LIFECYCLE === "1";
  const jumpBoundaries = process.env.VEILWAY_TEST_MYSQL_JUMP_BOUNDARIES === "1";
  if (jumpMatrix || jumpLifecycle || jumpBoundaries) {
    const { withJump } = await import("./fixtures/mysql-drivers/jump.mjs");
    const keyPath = join(dir, "fixture-ssh-key");
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", keyPath], { timeout: 5000 });
    const key = await readFile(keyPath);
    const password = rand();
    const login = "fixture-login";
    const loginCredential = (await request(prefix + "/credentials", {
      ...account, method: "POST", code: 201, body: { name: "Fixture SSH", kind: "password",
        data: { username: login, password } },
    })).body;
    const credentialRef = `cred_${loginCredential.id}`;
    const jump = (targetPort, run, interceptAuthentication) =>
      withJump({ key, login, password, targetPort, interceptAuthentication },
        (hop, disconnect, active) => run({ ...hop, credential_ref: credentialRef }, disconnect, active));
    async function testChain(name, jumpHosts, proxy, expectedCode = 200, settings = {}, expectedError) {
      const routed = (await request(prefix + "/applications", {
        ...account, method: "POST", code: 201, body: {
          name, type_id: "mysql-tunnel",
          config: { ...config, tls_ca_pem: caPem, ...settings, route: JSON.stringify({ jump_hosts: jumpHosts, proxy }) },
          credential_bindings: { primary: `cred_${credential.id}`,
            ...Object.fromEntries(jumpHosts.map((_, index) => [`route_jump_${index}`, credentialRef])),
            ...(proxy ? { route_proxy: proxy.credential_ref } : {}),
          },
          policy: { enabled: true, max_duration_seconds: 30 },
        },
      })).body;
      const checked = await request(prefix + `/applications/${routed.id}/check`, { ...account, method: "POST", code: expectedCode, body: {} });
      if (expectedError) assert.match(checked.body.error.message, expectedError);
      if (expectedCode === 200 && jumpMatrix) {
        if (settings.tls === false) sql("FLUSH PRIVILEGES;");
        await withTunnel(routed.id, async (port, clientConfig) => {
          const statement = settings.tls === false ? "SELECT 46; SHOW SESSION STATUS LIKE 'Ssl_cipher'" : "SELECT 46";
          const query = child(mysql, [`--defaults-file=${clientConfig}`, "--host=127.0.0.1", `--port=${port}`,
            "--user=veilway", "--ssl-mode=DISABLED", "-NBe", statement],
          { PATH: process.env.PATH }, 12000);
          assert.equal(await query.done, 0, query.output);
          const expected = settings.tls === false ? ["46", "Ssl_cipher"] : ["46"];
          assert.deepEqual(query.output.trimEnd().split("\n").slice(-expected.length), expected);
        });
      }
      return routed;
    }
    if (jumpMatrix) {
      await jump(dbPort, async second => {
        await testChain("MySQL via one jump", [second], null);
        const plaintext = { tls: false, tls_ca_pem: "" };
        await testChain("MySQL refuses plaintext", [second], null, 502, plaintext, /requires TLS/);
        sql("SET GLOBAL require_secure_transport=OFF; FLUSH PRIVILEGES;");
        try {
          await testChain("MySQL cold authentication without a key", [second], null, 502,
            plaintext, /requires the server RSA public key/);
          const rsaKey = await readFile(join(datadir, "public_key.pem"), "utf8");
          await testChain("MySQL with TLS explicitly disabled", [second], null, 200,
            { ...plaintext, rsa_public_key_pem: rsaKey });
        } finally {
          sql("SET GLOBAL require_secure_transport=ON;");
        }
        await testChain("MySQL wrong jump fingerprint", [{ ...second, host_key_sha256: "SHA256:" + "A".repeat(43) }], null, 502);
        await jump(second.endpoint.port, async first => {
          await testChain("MySQL via two jumps", [first, second], null);
          await withProxy({ kind: "http", credentials: `${login}:${password}`, targetPort: first.endpoint.port }, async port => {
            await testChain("MySQL via proxy and two jumps", [first, second], {
              url: `http://127.0.0.1:${port}`, credential_ref: credentialRef,
            });
          });
        });
      });
      console.log("PASS: one and two credential-bound SSH jumps and HTTP CONNECT plus jumps preserve the end-to-end MySQL channel");
    }
    if (jumpLifecycle) {
      await jump(dbPort, async (second, disconnect) => {
        await jump(second.endpoint.port, async first => {
          const routed = await testChain("Active SSH jump chain", [first, second], null);
          await withTunnel(routed.id, async (port, clientConfig) => {
            const hold = join(root, "tools/agent-dpop-client/test/fixtures/mysql-drivers/hold.mjs");
            async function interrupted(change) {
              const client = child(process.execPath, [hold, port], { ...process.env, VEILWAY_TEST_TUNNEL_PASSWORD: await localPassword(clientConfig) }, 10000);
              try {
                await until(() => client.output.includes("connected"));
                await change();
                assert.equal(await Promise.race([client.done, delay(5000, "still open")]), 0, client.output);
              } finally { await stop(client); }
            }
            await interrupted(() => request(prefix + `/credentials/${loginCredential.id}`, {
              ...account, method: "PUT", body: { data: { username: login, password } },
            }));
            await interrupted(disconnect);
          });
        });
      });
      console.log("PASS: changing jump credentials or disconnecting an intermediate hop closes a live native MySQL connection");
    }
    if (jumpBoundaries) {
      let mode = "accept";
      let intercepted = 0;
      await jump(dbPort, async (second, _disconnect, secondActive) => {
        await jump(second.endpoint.port, async (first, _disconnect, firstActive) => {
          const routed = await testChain("MySQL SSH jump failure boundaries", [first, second], null, 200,
            { connect_timeout_seconds: 3 });
          await withTunnel(routed.id, async (port, clientConfig) => {
            const clean = () => [firstActive(), secondActive()].every(hop => hop.sessions === 0 && hop.streams === 0);
            await until(clean, 5000);
            const query = () => child(mysql, [`--defaults-file=${clientConfig}`, "--host=127.0.0.1", `--port=${port}`,
              "--user=veilway", "--ssl-mode=DISABLED", "-NBe", "SELECT 46"],
            { PATH: process.env.PATH }, 8000);
            mode = "reject";
            const rejected = query();
            assert.notEqual(await rejected.done, 0);
            assert.match(rejected.output, /SSH jump 2 authentication failed/);
            await until(clean, 5000);
            mode = "stall";
            const timedOut = query();
            assert.notEqual(await timedOut.done, 0);
            assert.match(timedOut.output, /connection authentication timed out/i);
            await until(clean, 5000);
            const previous = intercepted;
            const cancelled = query();
            try {
              await until(() => intercepted > previous, 2500);
            } finally {
              await stop(cancelled);
            }
            await until(clean, 5000);
          });
        });
      }, context => {
        if (mode === "accept" || context.method !== "password") return false;
        intercepted++;
        if (mode === "reject") context.reject(["password"]);
        return true;
      });
      console.log("PASS: MySQL reports the failing SSH jump and closes both hops after timeout or client exit");
    }
    assert.ok(!gateway.output.includes(password));
  }
  if (process.env.VEILWAY_TEST_MYSQL_BUDGET_RELEASE === "1") {
    const limited = (await create("One connection with lifecycle checks", {
      ...config, tls_ca_pem: caPem, max_connections: 1,
    })).body;
    const appPath = prefix + `/applications/${limited.id}`;
    const control = (path, method, body, code = 200) => request(appPath + path, { ...account, method, body, code });
    const policy = enabled => control("/policy", "PUT", { enabled, max_duration_seconds: 30 }, 204);
    await control("/check", "POST", {});
    await withTunnel(limited.id, async (port, clientConfig) => {
      const nativeQuery = async () => {
        const query = child(mysql, [`--defaults-file=${clientConfig}`, "--host=127.0.0.1", `--port=${port}`,
          "--user=veilway", "--ssl-mode=DISABLED", "-NBe", "SELECT 49"],
        { PATH: process.env.PATH }, 5000);
        assert.equal(await query.done, 0, query.output);
        assert.equal(query.output.trim().split("\n").at(-1), "49");
      };
      const waitForEnds = count => until(async () => (await request(prefix + `/connection-sessions?application_id=${limited.id}`, account)).body
        .filter(row => row.ended_at).length >= count, 5000);
      await nativeQuery();
      await waitForEnds(1);
      const badLogin = connect(Number(port), "127.0.0.1");
      badLogin.on("error", () => {});
      badLogin.once("data", () => badLogin.write(Buffer.from([1, 0, 0, 1, 0])));
      try { await once(badLogin, "close", { signal: AbortSignal.timeout(5000) }); }
      finally { badLogin.destroy(); }
      await waitForEnds(2);
      assert.ok((await request(prefix + `/connection-sessions?application_id=${limited.id}`, account)).body
        .some(row => row.close_reason === "authentication_failed"));
      const hold = join(root, "tools/agent-dpop-client/test/fixtures/mysql-drivers/hold.mjs");
      for (const revoke of [false, true]) {
        const client = child(process.execPath, [hold, port], { PATH: process.env.PATH, VEILWAY_TEST_TUNNEL_PASSWORD: await localPassword(clientConfig) }, 10000);
        try {
          await until(() => client.output.includes("connected"));
          if (revoke) {
            await policy(false);
            assert.equal(await Promise.race([client.done, delay(5000, "still open")]), 0, client.output);
            await policy(true);
          }
        } finally { await stop(client); }
        await waitForEnds(revoke ? 4 : 3);
      }
      await nativeQuery();
    });
    console.log("PASS: native MySQL frees the sole application slot after normal close, authentication failure, client exit and revocation");
  }
  if (process.env.VEILWAY_TEST_MYSQL_BUDGETS === "1") {
    const previousDir = process.env.VEILWAY_STATE_DIR;
    process.env.VEILWAY_STATE_DIR = env.VEILWAY_STATE_DIR;
    const auth = createAuthManager(publicSettings(env));
    try {
      const { config: deviceConfig } = await auth.context();
      const session = await requestSession(deviceConfig, {});
      for (const [name, settings, reason] of [
        ["Idle budget", { idle_timeout_seconds: 2 }, "idle_timeout"],
        ["Lifetime budget", { session_timeout_seconds: 2 }, "session_lifetime_reached"],
      ]) {
        const limited = (await create(name, { ...config, tls_ca_pem: caPem, max_connections: 1, ...settings })).body;
        await request(prefix + `/applications/${limited.id}/check`, { ...account, method: "POST", body: {} });
        await withTunnel(limited.id, async (port, clientConfig) => {
          const client = child(process.execPath, [join(root, "tools/agent-dpop-client/test/fixtures/mysql-drivers/hold.mjs"), port], { PATH: process.env.PATH, VEILWAY_TEST_TUNNEL_PASSWORD: await localPassword(clientConfig) }, 7000);
          await until(() => client.output.includes("connected"));
          let rejection;
          assert.equal(await upgradeStatus(endpoint(limited.id), deviceConfig, session.session_token,
            { inspect: body => { rejection = body; } }), 429);
          assert.match(JSON.stringify(rejection), /"scope":"application"/);
          let reported;
          let listed;
          await until(async () => {
            const { body } = await request(prefix + `/audit-events?application_id=${limited.id}`, account);
            listed = body.events.map(event => event.tool_name);
            reported = body.events.find(event => event.tool_name === "mysql.connection.rejected");
            return reported;
          }, 5000).catch(error => {
            const db = fixtureDatabase(storage, { readOnly: true });
            try {
              const stored = db.prepare("SELECT tool_name, status, snapshot_application_id FROM audit_events WHERE status='denied'").all();
              throw new Error(`Budget audit unavailable (listed ${JSON.stringify(listed)}, stored ${JSON.stringify(stored)})`, { cause: error });
            } finally { db.close(); }
          });
          assert.equal(reported.status, "denied");
          assert.equal(reported.error_code, "RATE_LIMITED");
          assert.equal(reported.context.connection.budget_scope, "application");
          assert.equal(await client.done, 0, client.output);
          await until(async () => (await request(prefix + `/connection-sessions?application_id=${limited.id}`, account)).body
            .some(item => item.close_reason === reason));
          assert.equal(await upgradeStatus(endpoint(limited.id), deviceConfig, session.session_token), 101);
        });
      }
      console.log("PASS: concurrent limit, idle timeout, maximum lifetime and permit release over the real MySQL tunnel");
    } finally {
      auth.close();
      if (previousDir === undefined) delete process.env.VEILWAY_STATE_DIR;
      else process.env.VEILWAY_STATE_DIR = previousDir;
    }
  }
  if (process.env.VEILWAY_REDIS_BASEDIR) {
    const redisBin = resolve(process.env.VEILWAY_REDIS_BASEDIR);
    const redisPort = await port();
    const redisPlainPort = await port();
    const password = rand();
    const aclPassword = rand();
    const redisConf = join(dir, "redis.conf");
    await writeFile(redisConf, [
      "bind 127.0.0.1", `port ${redisPlainPort}`, `tls-port ${redisPort}`, "tls-auth-clients no", 'save ""', "appendonly no",
      `tls-ca-cert-file "${ca}"`, `tls-cert-file "${cert}"`, `tls-key-file "${certKey}"`,
      `requirepass ${password}`,
      `user fixture_acl on >${aclPassword} ~* +@all`,
    ].join("\n") + "\n", { mode: 0o600 });
    const redisServer = child(join(redisBin, "redis-server"), [redisConf]);
    await until(() => redisServer.output.toLowerCase().includes("ready to accept connections"));
    if (process.env.VEILWAY_TEST_REDIS_GUARD === "1") {
      try {
        const { verifyRedisGuard } = await import("./fixtures/redis-guard.mjs");
        await verifyRedisGuard({ redisBin, redisPort, password, caPem, request, prefix, account, withTunnel, redisPassword, child });
      } finally { await stop(redisServer); }
      return;
    }
    async function redisApp(name, material, expected, { username, roots = caPem, config = {}, bindings = {}, expectedError } = {}) {
      const bound = (await request(prefix + "/credentials", {
        ...account, method: "POST", code: 201, body: { name, kind: "password", data: { password: material, username } },
      })).body;
      const app = (await request(prefix + "/applications", {
        ...account, method: "POST", code: 201, body: {
          name, type_id: "redis-tunnel",
          config: { host: "127.0.0.1", port: redisPort, tls: true, access_policy: { kind: "transparent" }, ...(roots && { tls_ca_pem: roots }), ...config },
          credential_bindings: { primary: `cred_${bound.id}`, ...bindings }, policy: { enabled: true, max_duration_seconds: 30 },
        },
      })).body;
      const check = await request(prefix + `/applications/${app.id}/check`, { ...account, method: "POST", code: expected, body: {} });
      if (expectedError) assert.match(check.body.error.message, expectedError);
      return { id: app.id, credentialId: bound.id };
    }
    await redisApp("Redis wrong password", rand(), 502);
    await redisApp("Redis wrong ACL user", aclPassword, 502, { username: "missing_user" });
    await redisApp("Redis untrusted TLS", aclPassword, 502, { username: "fixture_acl", roots: null });
    await redisApp("Redis requires TLS on the plain port", aclPassword, 502, {
      username: "fixture_acl", config: { port: redisPlainPort, connect_timeout_seconds: 2 },
    });
    const plain = await redisApp("Redis without TLS", aclPassword, 200, {
      username: "fixture_acl", roots: null, config: { port: redisPlainPort, tls: false },
    });
    await withTunnel(plain.id, async (port, clientConfig) => {
      const client = child(join(redisBin, "redis-cli"), ["-3", "-h", "127.0.0.1", "-p", port, "PING"], { PATH: process.env.PATH, LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH, REDISCLI_AUTH: await redisPassword(clientConfig) }, 5000);
      assert.equal(await client.done, 0, client.output);
      assert.equal(client.output.trim(), "PONG");
    });
    const redis = await redisApp("Native Redis", password, 200);
    await withTunnel(redis.id, async (port, clientConfig) => {
      async function cli(mode, ...args) {
        const client = child(join(redisBin, "redis-cli"), [mode, "-h", "127.0.0.1", "-p", port, "--raw", ...args],
          { PATH: process.env.PATH, LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH, REDISCLI_AUTH: await redisPassword(clientConfig) }, 12000);
        assert.equal(await client.done, 0, client.output);
        return client.output.trim();
      }
      assert.equal(await cli("-2", "-n", "4", "SET", "fixture", "reserved"), "OK");
      assert.equal(await cli("-3", "-n", "4", "GET", "fixture"), "reserved");
      assert.equal(await cli("-2", "EXISTS", "fixture"), "0");
      assert.equal(await cli("-3", "PING"), "PONG");
      async function pipeline(commands, expectedPrefix, expectedEnd) {
        const socket = connect(Number(port), "127.0.0.1");
        socket.setTimeout(6000, () => socket.destroy(new Error("Redis fixture timed out")));
        let answer = "";
        socket.write(commands.map(args => `*${args.length}\r\n` +
          args.map(arg => `$${Buffer.byteLength(arg)}\r\n${arg}\r\n`).join("")).join(""));
        try {
          for await (const chunk of socket) {
            answer += chunk.toString("utf8");
            if (answer.endsWith(expectedEnd)) break;
            assert.ok(answer.length < 1500000);
          }
          assert.ok(answer.startsWith(expectedPrefix), answer.slice(0, 100));
          assert.ok(answer.endsWith(expectedEnd));
          return answer;
        } finally { socket.destroy(); }
      }
      await pipeline([["AUTH", await redisPassword(clientConfig)], ["PING"], ["PING"]], "+OK\r\n", "+PONG\r\n+PONG\r\n");
      await pipeline([["HELLO", "2", "AUTH", "default", await redisPassword(clientConfig)], ["PING"]], "*", "+PONG\r\n");
      await pipeline([["HELLO", "3", "AUTH", "default", await redisPassword(clientConfig)], ["PING"]], "%", "+PONG\r\n");
      const output = await pipeline([["AUTH", await redisPassword(clientConfig)], ["EVAL", "return string.rep('y',1048576)", "0"], ["PING"]], "+OK\r\n$1048576\r\n", "+PONG\r\n");
      assert.ok(output.includes("y".repeat(1048576)));
      if (process.env.VEILWAY_TEST_REDIS_BOUNDARIES === "1") {
        const socket = connect(Number(port), "127.0.0.1");
        socket.setTimeout(3000, () => socket.destroy(new Error("Malformed handshake did not finish")));
        socket.write("*0\r\n");
        let reply = "";
        for await (const chunk of socket) reply += chunk.toString();
        assert.match(reply, /^-ERR Veilway: Tunnel client authentication failed/);
      }
    });
    if (process.env.VEILWAY_TEST_REDIS_BOUNDARIES === "1") {
      const sockets = new Set();
      const ignore = socket => {
        sockets.add(socket);
        socket.on("error", () => {});
        socket.once("close", () => sockets.delete(socket));
        socket.resume();
      };
      let receivedAuth = false;
      const tlsOptions = { key: await readFile(certKey), cert: await readFile(cert) };
      const stalledTls = createServer(ignore);
      const stalledAuth = createTlsServer(tlsOptions, socket => {
        socket.once("data", () => { receivedAuth = true; });
        ignore(socket);
      });
      try {
        for (const [name, server] of [["TLS", stalledTls], ["AUTH", stalledAuth]]) {
          server.listen(0, "127.0.0.1");
          await once(server, "listening");
          await redisApp(`Redis ${name} deadline`, aclPassword, 502, { username: "fixture_acl",
            config: { port: server.address().port, connect_timeout_seconds: 1 }, expectedError: /timed out/i });
        }
        assert.equal(receivedAuth, true);
        await until(() => sockets.size === 0, 5000);
      } finally {
        for (const socket of sockets) socket.destroy();
        for (const server of [stalledTls, stalledAuth]) server.close();
      }
      const proxy = (await request(prefix + "/credentials", {
        ...account, method: "POST", code: 201, body: {
          name: "Redis proxy login", kind: "password", data: { username: "proxy-user", password: aclPassword },
        },
      })).body;
      await withProxy({ kind: "http", credentials: `proxy-user:${aclPassword}`, targetPort: redisPort }, async port => {
        const routed = await redisApp("Redis via CONNECT", aclPassword, 200, { username: "fixture_acl",
          config: { route: JSON.stringify({ proxy: { url: `http://127.0.0.1:${port}` } }), max_connections: 1 },
          bindings: { route_proxy: `cred_${proxy.id}` } });
        await withTunnel(routed.id, async (localPort, clientConfig) => {
          const client = child(join(redisBin, "redis-cli"), ["-3", "-h", "127.0.0.1", "-p", localPort, "PING"], { PATH: process.env.PATH, LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH, REDISCLI_AUTH: await redisPassword(clientConfig) }, 5000);
          assert.equal(await client.done, 0, client.output);
          assert.equal(client.output.trim(), "PONG");
        });
      });
      console.log("PASS: Redis rejects a malformed local handshake, closes stalled upstream TLS/AUTH, and connects through HTTP CONNECT");
    }
    const acl = await redisApp("Named Redis ACL user", aclPassword, 200, { username: "fixture_acl" });
    await withTunnel(acl.id, async (port, clientConfig) => {
      const socket = connect(Number(port), "127.0.0.1");
      let answer = "";
      socket.on("data", chunk => { answer += chunk.toString(); });
      socket.on("error", () => {});
      const closed = new Promise(resolve => socket.once("close", () => resolve(true)));
      try {
        socket.write(redisAuth(await redisPassword(clientConfig)) + "*1\r\n$4\r\nPING\r\n");
        await until(() => answer === "+OK\r\n+PONG\r\n");
        await request(prefix + `/credentials/${acl.credentialId}`, {
          ...account, method: "PUT", body: { data: { username: "fixture_acl", password: aclPassword } },
        });
        assert.equal(await Promise.race([closed, delay(5000, false)]), true);
      } finally { socket.destroy(); }
    });
    if (process.env.VEILWAY_TEST_REDIS_SHARED_REVOKE === "1") {
      const { member, memberEnv } = await registerMember("qa_redis_member");
      const scope = "/workspaces/qa-redis-shared";
      await request("/workspaces", { ...account, method: "POST", code: 201,
        body: { slug: "qa-redis-shared", display_name: "QA Redis shared" } });
      const invite = (await request(scope + "/invite-code", { ...account, method: "POST", body: {} })).body;
      await request(scope + "/join", { ...member, method: "POST", body: { code: invite.invite_code } });
      const personal = (await request("/workspaces", member)).body.find(workspace => workspace.role === "owner").slug;
      const devices = (await request(`/workspaces/${personal}/installations`, member)).body;
      assert.equal(devices.length, 1);
      const shares = scope + `/applications/${acl.id}/shares`;
      async function revokeLink(change) {
        const share = (await request(shares, { ...account, method: "POST", code: 201, body: {} })).body;
        await withTunnel(acl.id, async (port, clientConfig) => {
          const socket = connect(Number(port), "127.0.0.1");
          let reply = "";
          socket.on("data", chunk => { reply += chunk.toString(); });
          socket.on("error", () => {});
          const closed = new Promise(resolve => socket.once("close", () => resolve(true)));
          try {
            socket.write(redisAuth(await redisPassword(clientConfig)) + "*1\r\n$4\r\nPING\r\n");
            await until(() => reply === "+OK\r\n+PONG\r\n", 5000);
            await change(share.id);
            assert.equal(await Promise.race([closed, delay(5000, false)]), true);
          } finally { socket.destroy(); }
        }, { agentEnv: memberEnv, share: share.id });
      }
      await revokeLink(share => request(shares + "/" + share, { ...account, method: "DELETE", code: 204 }));
      await revokeLink(() => request(`/workspaces/${personal}/installations/${devices[0].id}/revoke`,
        { ...member, method: "POST", body: {} }));
      console.log("PASS: live Redis closes after selected share withdrawal or device revocation");
    }
    assert.ok(!gateway.output.includes(password) && !gateway.output.includes(aclPassword));
    console.log("PASS: Redis verified TLS and explicit plaintext, RESP2/RESP3, named ACL, AUTH, HELLO AUTH, SELECT, pipeline, 1 MiB response and active credential revocation");
  }
  if (process.env.VEILWAY_POSTGRES_BASEDIR) {
    const bin = join(resolve(process.env.VEILWAY_POSTGRES_BASEDIR), "bin");
    const pgPort = await port();
    const data = join(dir, "postgres");
    const pgSocket = await mkdtemp("/tmp/veilway-pg-");
    const system = { PATH: process.env.PATH, LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH, LANG: "C", LC_ALL: "C" };
    let server;
    try {
      execFileSync(join(bin, "initdb"), ["-D", data, "-U", "fixture_admin", "--auth-local=trust", "--auth-host=scram-sha-256", "--no-locale", "--encoding=UTF8"], { env: system, timeout: 35000 });
      server = child(join(bin, "postgres"), ["-D", data, "-h", "127.0.0.1", "-p", String(pgPort), "-k", pgSocket,
        "-c", "cluster_name=fixture-a", "-c", "ssl=on", "-c", `ssl_cert_file=${cert}`, "-c", `ssl_key_file=${certKey}`], system);
      await until(() => server.output.includes("database system is ready to accept connections"));
      const password = rand();
      const directArgs = ["-h", pgSocket, "-p", String(pgPort), "-U", "fixture_admin", "-d", "postgres", "-XAqt"];
      execFileSync(join(bin, "psql"), directArgs, { env: system, input: `CREATE USER veilway_fixture WITH PASSWORD '${password}';`, timeout: 10000 });
      const credential = (await request(prefix + "/credentials", {
        ...account, method: "POST", code: 201, body: { name: "PG fixture", kind: "password",
          data: { username: "veilway_fixture", password },
        },
      })).body;
      const pg = (await request(prefix + "/applications", {
        ...account, method: "POST", code: 201, body: {
          name: "Native PostgreSQL", type_id: "postgres-tunnel",
          config: { host: "127.0.0.1", port: pgPort, database: "postgres", tls_ca_pem: caPem, access_policy: { kind: "transparent" } },
          credential_bindings: { primary: `cred_${credential.id}` }, policy: { enabled: true, max_duration_seconds: 30 },
        },
      })).body;
      await request(prefix + `/applications/${pg.id}/check`, { ...account, method: "POST", body: {} });
      if (process.env.VEILWAY_TEST_POSTGRES_CUTOVER === "1") {
        const { verifyPgCutover } = await import("./fixtures/mysql-drivers/pg-route.mjs");
        const replacementPort = await port();
        const replacementData = join(dir, "postgres-replacement");
        execFileSync(join(bin, "initdb"), ["-D", replacementData, "-U", "fixture_admin", "--auth-local=trust",
          "--auth-host=scram-sha-256", "--no-locale", "--encoding=UTF8"], { env: system, timeout: 35000 });
        const replacement = child(join(bin, "postgres"), ["-D", replacementData, "-h", "127.0.0.1", "-p", String(replacementPort), "-k", pgSocket,
          "-c", "cluster_name=fixture-b", "-c", "ssl=on", "-c", `ssl_cert_file=${cert}`, "-c", `ssl_key_file=${certKey}`], system);
        try {
          await until(() => replacement.output.includes("database system is ready to accept connections"));
          execFileSync(join(bin, "psql"), ["-h", pgSocket, "-p", String(replacementPort), "-U", "fixture_admin", "-d", "postgres", "-XAqt"],
            { env: system, input: `CREATE USER veilway_fixture WITH PASSWORD '${password}';`, timeout: 10000 });
          const replacementConfig = { host: "127.0.0.1", port: replacementPort, database: "postgres", tls_ca_pem: caPem, access_policy: { kind: "transparent" } };
          const second = (await request(prefix + "/applications", { ...account, method: "POST", code: 201, body: {
            name: "PostgreSQL replacement cluster", type_id: "postgres-tunnel",
            config: replacementConfig, credential_bindings: { primary: `cred_${credential.id}` },
            policy: { enabled: true, max_duration_seconds: 30 },
          } })).body;
          await request(prefix + `/applications/${second.id}/check`, { ...account, method: "POST", body: {} });
          const previousDir = process.env.VEILWAY_STATE_DIR;
          process.env.VEILWAY_STATE_DIR = env.VEILWAY_STATE_DIR;
          const pgAuth = createAuthManager(publicSettings(env));
          let firstTunnel;
          let secondTunnel;
          try {
            firstTunnel = await openTunnel(pgAuth, pg.id);
            secondTunnel = await openTunnel(pgAuth, second.id);
            await verifyPgCutover(firstTunnel.describe(), secondTunnel.describe(), {
              async changeTarget() {
                await request(prefix + `/applications/${pg.id}`, { ...account, method: "PATCH", body: {
                  config: replacementConfig, expected_config_version: 1,
                } });
                await request(prefix + `/applications/${pg.id}/check`, { ...account, method: "POST", body: {} });
              },
              async queriesRunning() {
                const active = "SELECT count(*) FROM pg_stat_activity WHERE state='active' AND usename='veilway_fixture' AND query LIKE 'SELECT 52%'";
                await until(() => [pgPort, replacementPort].every(port => execFileSync(join(bin, "psql"),
                  ["-h", pgSocket, "-p", String(port), "-U", "fixture_admin", "-d", "postgres", "-XAqt", "-c", active],
                  { env: system, encoding: "utf8", timeout: 1000 }).trim() === "1"), 1500);
              },
            });
          } finally {
            await Promise.all([firstTunnel?.close(), secondTunnel?.close()]);
            pgAuth.close();
            if (previousDir === undefined) delete process.env.VEILWAY_STATE_DIR;
            else process.env.VEILWAY_STATE_DIR = previousDir;
          }
          console.log("PASS: PostgreSQL concurrent cancellation stays isolated across two real clusters and rejects an old key after target cutover");
        } finally { await stop(replacement); }
      } else {
        const untrustedPg = (await request(prefix + "/applications", {
          ...account, method: "POST", code: 201, body: {
            name: "PostgreSQL without private CA", type_id: "postgres-tunnel",
            config: { host: "127.0.0.1", port: pgPort, database: "postgres", access_policy: { kind: "transparent" } },
            credential_bindings: { primary: `cred_${credential.id}` },
          },
        })).body;
        await request(prefix + `/applications/${untrustedPg.id}/check`, { ...account, method: "POST", code: 502, body: {} });
        await withTunnel(pg.id, async (port, clientConfig) => {
          const driver = child(process.execPath, [join(root, "tools/agent-dpop-client/test/fixtures/mysql-drivers/pg.mjs"), port], { ...system, PGPASSFILE: clientConfig }, 20000);
          assert.equal(await driver.done, 0, driver.output);
          const payload = Buffer.from("user\0veilway\0database\0ignored\0\0");
          const startup = Buffer.alloc(8 + payload.length);
          startup.writeUInt32BE(startup.length);
          startup.writeUInt32BE(196608, 4);
          payload.copy(startup, 8);
          const requests = Buffer.alloc(16);
          requests.writeUInt32BE(8);
          requests.writeUInt32BE(80877104, 4);
          requests.writeUInt32BE(8, 8);
          requests.writeUInt32BE(80877103, 12);
          const socket = connect(Number(port), "127.0.0.1");
          let reply = Buffer.alloc(0);
          socket.on("data", data => { reply = Buffer.concat([reply, data]); });
          socket.on("error", () => {});
          try {
            socket.write(Buffer.concat([requests, startup.subarray(0, 2)]));
            await delay(15);
            socket.write(startup.subarray(2));
            await until(() => reply.includes(Buffer.from([82, 0, 0, 0, 8, 0, 0, 0, 3])));
            const password = Buffer.from((await readFile(clientConfig, "utf8")).trim().split(":").at(-1) + "\0");
            const passwordPacket = Buffer.alloc(5 + password.length);
            passwordPacket[0] = 112;
            passwordPacket.writeUInt32BE(4 + password.length, 1);
            password.copy(passwordPacket, 5);
            socket.write(passwordPacket);
            await until(() => reply.includes(Buffer.from([90, 0, 0, 0, 5, 73])), 5000);
            assert.equal(reply.subarray(0, 2).toString(), "NN");
          } finally { socket.destroy(); }
        });
        for (const tls of [true, false]) {
          const limited = (await request(prefix + "/applications", {
            ...account, method: "POST", code: 201, body: {
              name: `Native PostgreSQL with one connection (TLS ${tls})`, type_id: "postgres-tunnel",
              config: { host: "127.0.0.1", port: pgPort, database: "postgres", tls, access_policy: { kind: "transparent" }, ...(tls && { tls_ca_pem: caPem }), max_connections: 1 },
              credential_bindings: { primary: `cred_${credential.id}` }, policy: { enabled: true, max_duration_seconds: 30 },
            },
          })).body;
          await request(prefix + `/applications/${limited.id}/check`, { ...account, method: "POST", body: {} });
          await withTunnel(limited.id, async (port, clientConfig) => {
            const args = [`host=127.0.0.1 port=${port} user=veilway dbname=local sslmode=disable gssencmode=disable`, "-XAqt"];
            const clientEnv = { ...system, PGPASSFILE: clientConfig };
            const copy = child(join(bin, "psql"), [...args, "-c", "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
              "-c", "COPY (SELECT generate_series(1,3)) TO STDOUT"], clientEnv, 12000);
            assert.equal(await copy.done, 0, copy.output);
            assert.equal(copy.output.trim(), `${tls ? "t" : "f"}\n1\n2\n3`);
            const live = child(join(bin, "psql"), args, clientEnv, 25000, "pipe");
            try {
              live.proc.stdin.write("SELECT pg_backend_pid();\nSELECT pg_sleep(12);\n");
              const waiting = "SELECT count(*) FROM pg_stat_activity WHERE state='active' AND query='SELECT pg_sleep(12);'";
              await until(() => execFileSync(join(bin, "psql"), [...directArgs, "-c", waiting],
                { env: system, encoding: "utf8", timeout: 2500 }).trim() === "1", 10000);
              const extra = child(join(bin, "psql"), [...args, "-c", "SELECT 1"], clientEnv, 5000);
              assert.notEqual(await extra.done, 0);
              assert.match(extra.output, /connection budget reached/);
              live.proc.kill("SIGINT");
              await until(() => live.output.includes("canceling statement due to user request"), 5000);
              assert.equal(await live.done, 3, live.output);
            } finally { await stop(live); }
          });
        }
        console.log("PASS: PostgreSQL verified TLS and explicit plaintext with SCRAM, fragmented startup and SSL/GSS negotiation, prepared statements, COPY and cancellation at limit 1");
      }
      assert.ok(!gateway.output.includes(password));
    } finally {
      if (server) await stop(server);
      await rm(pgSocket, { force: true, recursive: true });
    }
  }
  const httpNative = process.env.VEILWAY_TEST_HTTP_NATIVE === "1";
  const httpRouted = process.env.VEILWAY_TEST_HTTP_ROUTED === "1";
  if (httpNative || httpRouted) {
    const token = `direct token + ${rand()}`;
    const basicUser = "native";
    const basicPassword = rand();
    const basic = "Basic " + Buffer.from(`${basicUser}:${basicPassword}`).toString("base64");
    const large = Buffer.alloc(1_048_576, 0xa3);
    const clientKey = join(dir, "http-client.key");
    const clientCsr = join(dir, "http-client.csr");
    const clientCert = join(dir, "http-client.pem");
    const clientExtensions = join(dir, "http-client-ext");
    await writeFile(clientExtensions, "extendedKeyUsage=clientAuth\nbasicConstraints=critical,CA:FALSE\nauthorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n");
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", clientKey, "-out", clientCsr, "-subj", "/CN=fixture-native-http");
    openssl("x509", "-req", "-in", clientCsr, "-CA", ca, "-CAkey", caKey, "-CAcreateserial", "-out", clientCert,
      "-extfile", clientExtensions, "-days", "1");
    const tls = { key: await readFile(certKey), cert: await readFile(cert), ca: caPem };
    let calls = 0;
    let waitingForHeaders;
    const handler = async (req, res) => {
      try {
        calls++;
        const url = new URL(req.url, "https://127.0.0.1");
        const requestToken = req.headers["x-service-token"] || url.searchParams.get("access_token")
          || req.headers.authorization?.replace(/^Bearer /, "");
        const authorized = requestToken === token ||
          (req.headers.authorization === basic && req.socket.authorized);
        if (!authorized) { res.writeHead(401); res.end("denied"); return; }
        if (url.pathname.endsWith("/large")) {
          res.writeHead(200, { "content-type": "application/octet-stream" });
          res.write(large.subarray(0, 50));
          await delay(15);
          res.end(large.subarray(50));
        } else if (url.pathname.endsWith("/upload")) {
          let length = 0;
          for await (const fragment of req) length += fragment.length;
          res.end(String(length));
        } else if (url.pathname.endsWith("/reflection")) {
          res.writeHead(200, { "content-type": "text/plain" });
          res.write("prefix " + token.slice(0, 9));
          await delay(15);
          res.end(token.slice(9));
        } else if (url.pathname.endsWith("/lingering")) {
          waitingForHeaders = { closed: false };
          res.once("close", () => { waitingForHeaders.closed = true; });
        } else if (url.pathname.endsWith("/encoded")) {
          res.writeHead(200, { "content-encoding": "gzip" });
          res.end("fixture compressed encoding unavailable");
        } else if (url.pathname.endsWith("/redirect")) {
          res.writeHead(302, { location: "/allowed/ok" });
          res.end();
        } else if (url.pathname.endsWith("/status")) {
          res.writeHead(Number(url.searchParams.get("value")));
          res.end();
        } else if (url.pathname.endsWith("/short")) {
          res.writeHead(200, { "content-length": 10000 });
          res.write("short");
          await delay(15);
          res.socket.destroy();
        } else {
          res.end("ok");
        }
      } catch { res.destroy(); }
    };
    const upstream = createHttpsServer(tls, handler);
    const mutual = createHttpsServer({ ...tls, requestCert: true, rejectUnauthorized: true }, handler);
    try {
      for (const server of [upstream, mutual]) {
        server.listen(0, "127.0.0.1");
        await once(server, "listening");
      }
      async function store(name, kind, data) {
        return (await request(prefix + "/credentials", {
          ...account, method: "POST", code: 201, body: { name, kind, data },
        })).body.id;
      }
      const tokenId = await store("HTTP native token", "token", { secret: token });
      const basicId = await store("HTTP basic password", "password", { username: basicUser, password: basicPassword });
      const identityId = await store("HTTP client TLS", "certificate", {
        client_cert: await readFile(clientCert, "utf8"), private_key: await readFile(clientKey, "utf8"),
        ca_cert: caPem,
      });
      async function httpApp(authentication, id, client, expected = 200, outbound = {}) {
        const port = (authentication === "basic" ? mutual : upstream).address().port;
        const name = "Native HTTP " + authentication + (client ? " mTLS" : "") + (outbound.route ? " via proxy" : "");
        const app = (await request(prefix + "/applications", {
          ...account, method: "POST", code: 201, body: {
            name, type_id: "http-tunnel",
            config: { host: "127.0.0.1", port, scheme: "https", tls_ca_pem: caPem, authentication,
              access_policy: { kind: "transparent" },
              injection_name: authentication === "query" ? "access_token" : "x-service-token",
              allowed_methods: "GET,POST", allowed_headers: "content-type,authorization", allowed_path_prefix: "/allowed",
              ...(outbound.route ? { route: outbound.route } : {}) },
            credential_bindings: { primary: `cred_${id}`, ...(client ? { tls_client: `cred_${client}` } : {}), ...outbound.bindings },
            policy: { enabled: true, max_duration_seconds: 30 },
          },
        })).body;
        await request(prefix + `/applications/${app.id}/check`, { ...account, method: "POST", code: expected, body: {} });
        return app;
      }
      if (httpNative) {
        for (const authentication of ["header", "bearer", "query"]) {
          const app = await httpApp(authentication, tokenId);
          await withTunnel(app.id, async (port, clientConfig) => {
            const url = `http://127.0.0.1:${port}`;
            const authorization = await localAuthorization(clientConfig);
            const get = (path, options = {}) => fetch(url + path,
              { redirect: "manual", signal: AbortSignal.timeout(8000), ...options, headers: { ...options.headers, authorization } });
            assert.equal(await (await get("/allowed/ok", { headers: { authorization: "Bearer caller-token", "x-service-token": "caller-token" } })).text(), "ok");
            assert.equal((await get("/elsewhere")).status, 403);
            if (authentication === "header") {
              const body = await (await get("/allowed/large")).arrayBuffer();
              assert.deepEqual(Buffer.from(body), large);
              assert.equal(await (await get("/allowed/upload", { method: "POST", body: large })).text(), String(large.length));
              const before = calls;
              const redirect = await get("/allowed/redirect");
              assert.equal(redirect.status, 302);
              assert.equal(calls - before, 1);
              assert.equal((await get("/allowed/encoded")).status, 502);
              for (const code of [401, 403, 429, 500]) assert.equal((await get(`/allowed/status?value=${code}`)).status, code);
              for (const path of ["/allowed/reflection", "/allowed/short"]) {
                await assert.rejects(async () => (await get(path)).text());
              }
              const interrupted = assert.rejects(get("/allowed/lingering"));
              await until(() => waitingForHeaders);
              await request(prefix + `/applications/${app.id}/policy`, {
                ...account, method: "PUT", code: 204, body: { enabled: false, max_duration_seconds: 30 },
              });
              await interrupted;
              await until(() => waitingForHeaders.closed, 5000);
            }
          });
        }
        await httpApp("basic", basicId, null, 502);
        const secured = await httpApp("basic", basicId, identityId);
        await withTunnel(secured.id, async (port, clientConfig) => {
          const reply = await fetch(`http://127.0.0.1:${port}/allowed/ok`, { headers: { authorization: await localAuthorization(clientConfig) }, signal: AbortSignal.timeout(8000) });
          assert.equal(await reply.text(), "ok");
        });
        await until(async () => {
          const sessions = (await request(`${prefix}/connection-sessions?protocol=http&limit=50`, account)).body;
          const allRequests = [];
          for (const session of sessions) {
            if (!session.activity_count) continue;
            const page = (await request(`${prefix}/connection-sessions/${session.context.connection.id}/activities?limit=200`, account)).body;
            for (const event of page.events || []) {
              if (event.kind === "http_request") allRequests.push(event);
            }
          }
          return allRequests.some(row => row.status === 200 && row.outcome === "completed" && row.bytes_out === large.length) &&
            allRequests.some(row => row.outcome === "credential_echo_blocked") &&
            allRequests.some(row => row.outcome === "response_incomplete") &&
            allRequests.some(row => row.outcome === "request_interrupted");
        });
        console.log("PASS: HTTP streaming with header, bearer and query, Basic mTLS, limits, status, revocation and request audit");
      }
      if (httpRouted) {
        const proxyPassword = rand();
        const proxyPasswordId = await store("HTTPS CONNECT password", "password", { username: "proxy-user", password: proxyPassword });
        const proxyCaId = await store("HTTPS CONNECT CA", "token", { secret: caPem });
        await withProxy({ kind: "http", tls, credentials: `proxy-user:${proxyPassword}`, targetPort: mutual.address().port }, async port => {
          const routed = await httpApp("basic", basicId, identityId, 200, {
            route: JSON.stringify({ proxy: { url: `https://127.0.0.1:${port}` } }),
            bindings: { route_proxy: `cred_${proxyPasswordId}`, route_proxy_ca: `cred_${proxyCaId}` },
          });
          await withTunnel(routed.id, async (port, clientConfig) => {
            const response = await fetch(`http://127.0.0.1:${port}/allowed/ok`, { headers: { authorization: await localAuthorization(clientConfig) }, signal: AbortSignal.timeout(8000) });
            assert.equal(await response.text(), "ok");
          });
        });
        console.log("PASS: Basic with mTLS over credential-bound HTTPS CONNECT");
      }
      assert.ok(!gateway.output.includes(token) && !gateway.output.includes(basicPassword));
    } finally {
      for (const server of [upstream, mutual]) {
        server.closeAllConnections();
        await new Promise(resolve => server.close(resolve));
      }
    }
  }
  if (process.env.VEILWAY_TEST_NATIVE_SSH === "1") {
    const { withJump } = await import("./fixtures/mysql-drivers/jump.mjs");
    const keyPath = join(dir, "fixture-exec-ssh-key");
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", keyPath], { timeout: 5000 });
    const key = await readFile(keyPath);
    const loginKeyPath = join(dir, "fixture-exec-login-key");
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", loginKeyPath], { timeout: 5000 });
    const publicKey = await readFile(loginKeyPath + ".pub", "utf8");
    const password = rand();
    const login = "fixture-exec";
    let active, remoteTerm;
    const loginCredential = (await request(prefix + "/credentials", {
      ...account, method: "POST", code: 201, body: { name: "SSH exec credential", kind: "password", data: { username: login, password } },
    })).body;
    const keyCredential = (await request(prefix + "/credentials", {
      ...account, method: "POST", code: 201, body: { name: "SSH exec key", kind: "keypair",
        data: { public_key: publicKey, private_key: await readFile(loginKeyPath, "utf8") } },
    })).body;
    const exec = (command, accept, reject, client) => {
      if (!["fixture-output", "fixture-wait", "fixture-redaction", "fixture-limit", "fixture-close", "fixture-drop", "fixture-long-idle"].includes(command)) return reject();
      const channel = accept();
      channel.on("error", () => {});
      channel.stderr.on("error", () => {});
      if (command === "fixture-output") {
        let input = "";
        channel.on("data", chunk => { input += chunk; });
        channel.once("end", () => {
          if (!channel.writable || !channel.stderr.writable) return;
          channel.write(input === "native input" ? "output" : "invalid input");
          channel.stderr.write("warning");
          channel.exit(7);
          channel.end();
        });
        channel.resume();
      } else if (command === "fixture-redaction") {
        channel.write(password.slice(0, 17));
        channel.stderr.write(password.slice(0, 13));
        channel.write(password.slice(17));
        channel.stderr.write(password.slice(13));
        channel.exit(0);
        channel.end();
      } else if (command === "fixture-limit") {
        channel.end(Buffer.alloc(65537, 0x78));
      } else if (command === "fixture-close") {
        channel.write("closed output");
        channel.stderr.write("closed warning");
        channel.close();
      } else if (command === "fixture-drop") {
        client.end();
      } else if (command === "fixture-long-idle") {
        const timer = setTimeout(() => {
          channel.write("after 121 seconds");
          channel.exit(0);
          channel.end();
        }, 121000);
        channel.once("close", () => clearTimeout(timer));
      } else {
        active = channel;
        const closed = () => { if (active === channel) active = null; };
        channel.once("close", closed);
        client.once("close", closed);
      }
    };
    const debug = line => {
      if (/Inbound: CHANNEL_REQUEST .*signal: TERM/.test(line)) remoteTerm = "TERM";
    };
    const shell = channel => {
      channel.on("error", () => {});
      channel.write("terminal ready\n");
      channel.once("data", chunk => {
        channel.write(`received: ${chunk}`);
        channel.exit(0);
        channel.end();
      });
    };
    await withJump({ key, login, password, publicKey, targetPort: dbPort, exec, debug }, async hop => {
      async function application(name, fingerprint, code, mode = "password", credential = loginCredential, outbound = {}) {
        const { jumps = [], proxy, expectedError, expectedConnection, target = hop.endpoint, user = login,
          limits = {}, policySeconds = 30 } = outbound;
        const description = "Preserved SSH connection notes";
        const route = jumps.length || proxy ? JSON.stringify({
          jump_hosts: jumps.map(jump => ({ ...jump, credential_ref: `cred_${loginCredential.id}` })), proxy,
        }) : undefined;
        const result = (await request(prefix + "/applications", {
          ...account, method: "POST", code: 201, body: {
            name, type_id: "ssh-tunnel",
            config: { ...target, user, host_key_sha256: fingerprint, authentication: mode, description,
              access_policy: { kind: "transparent" },
              ...limits, ...(route && { route }) },
            credential_bindings: { primary: `cred_${credential.id}`,
              ...Object.fromEntries(jumps.map((_, i) => [`route_jump_${i}`, `cred_${loginCredential.id}`])),
              ...(proxy && { route_proxy: `cred_${loginCredential.id}` }) },
            policy: { enabled: true, max_duration_seconds: policySeconds },
          },
        })).body;
        assert.equal(result.config.description, description);
        const check = await request(prefix + `/applications/${result.id}/check`, { ...account, method: "POST", code, body: {} });
        if (expectedError) assert.match(check.body.error.message, expectedError);
        if (expectedConnection) assert.deepEqual(check.body.error.details.connection, expectedConnection);
        return result;
      }
      await application("SSH wrong fingerprint", "SHA256:" + "A".repeat(43), 502);
      const app = await application("SSH native", hop.host_key_sha256, 200, "password", loginCredential, {
        limits: { max_connections: 1 },
      });
      const keyApp = await application("SSH private key", hop.host_key_sha256, 200, "private_key", keyCredential);
      const alternateHostKey = join(dir, "fixture-ssh-alternate-host");
      execFileSync("ssh-keygen", ["-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", alternateHostKey], { timeout: 5000 });
      let alternateLogins = 0;
      const countAlternateLogins = context => {
        if (context.method === "password") alternateLogins++;
        return false;
      };
      await withJump({ key: await readFile(alternateHostKey), alternateHostKeys: [key], login, password,
        targetPort: dbPort, interceptAuthentication: countAlternateLogins },
        async alternate => {
          await application("SSH with a pinned alternate host key", alternate.host_key_sha256, 200,
            "password", loginCredential, { target: alternate.endpoint });
          assert.equal(alternateLogins, 1);
          await application("SSH with neither host key pinned", "SHA256:" + "A".repeat(43), 502,
            "password", loginCredential, { target: alternate.endpoint });
          assert.equal(alternateLogins, 1, "untrusted host keys must be rejected before password authentication");
        });
      const previousDir = process.env.VEILWAY_STATE_DIR;
      process.env.VEILWAY_STATE_DIR = env.VEILWAY_STATE_DIR;
      const auth = createAuthManager(publicSettings(env));
      const invokeSsh = async ({ port: localPort, parameters }, command, options = [], timeout = 12000) => {
        const ssh = child("ssh", [
          "-F", parameters.ssh_config_path, "-T", "-p", String(localPort), ...options,
          "veilway@127.0.0.1", command,
        ], { PATH: process.env.PATH }, timeout, "pipe");
        const stdout = [], stderr = [];
        ssh.proc.stdout.on("data", chunk => stdout.push(chunk));
        ssh.proc.stderr.on("data", chunk => stderr.push(chunk));
        ssh.proc.stdin.on("error", () => {});
        ssh.proc.stdin.end("native input");
        const exitCode = await ssh.done;
        return { stdout: stdout.join(""), stderr: stderr.join(""), exitCode };
      };
      const runSsh = async (application, command = "fixture-output", expectedFailure, timeout) => {
        const tunnel = await openTunnel(auth, application.id);
        try {
          const opened = tunnel.describe();
          assert.equal(opened.protocol, "ssh");
          const result = await invokeSsh(opened, command, [], timeout);
          if (expectedFailure) {
            const failure = await until(() => tunnel.describe().last_failure, 5000);
            assert.equal(failure.code, expectedFailure);
            assert.match(failure.connection_id, /^[a-f\d-]{36}$/);
          }
          return result;
        } finally {
          await tunnel.close();
        }
      };
      try {
        const result = { stdout: "output", stderr: "warning", exitCode: 7 };
        assert.deepEqual(await runSsh(app), result);
        assert.deepEqual(await runSsh(keyApp), result);
        await withJump({ key, login, password, targetPort: dbPort, exec, shell }, async shellTarget => {
          const shortExec = await application("SSH with short command limit", shellTarget.host_key_sha256, 200,
            "password", loginCredential, { target: shellTarget.endpoint, policySeconds: 1, limits: { max_connections: 1 } });
          assert.equal((await runSsh(shortExec, "fixture-wait", "ssh_exec_timeout")).exitCode, 255);
          await until(() => active === null, 5000);
          const terminal = await openTunnel(auth, shortExec.id);
          try {
            const opened = terminal.describe();
            const control = join(dir, "ssh-control");
            const master = child("ssh", [
              "-F", opened.parameters.ssh_config_path, "-M", "-S", control, "-tt",
              "-p", String(opened.port), "veilway@127.0.0.1",
            ], { PATH: process.env.PATH }, sshRenewal ? 85000 : 12000, "pipe");
            try {
              await until(() => master.output.includes("terminal ready"), 5000);
              const sibling = invokeSsh(opened, "fixture-wait", ["-S", control]);
              await until(() => active, 5000);
              assert.equal((await sibling).exitCode, 255);
              if (sshRenewal) {
                const sessionPath = prefix + `/connection-sessions?application_id=${shortExec.id}`;
                const connection = await until(async () => (await request(sessionPath, account)).body
                  .find(item => item.established_at && !item.ended_at), 5000);
                const otherRuntime = { ...(await auth.context()).config, runtimeSessionId: undefined };
                const otherSession = await requestSession(otherRuntime, {});
                try {
                  await assert.rejects(requestWithDpop(otherRuntime, {
                    method: "POST",
                    path: `/api/v1/applications/${shortExec.id}/tunnel/${connection.context.connection.id}/renew`,
                    accessToken: otherSession.session_token,
                  }), error => error.status === 404);
                } finally {
                  await requestWithDpop(otherRuntime, {
                    method: "POST",
                    path: `/api/v1/runtime-sessions/${otherSession.runtime_session_id}/end`,
                    accessToken: otherSession.session_token,
                  });
                }
                await delay(62000); // Cross the original one-minute grant without unrelated traffic.
              }
              master.proc.stdin.end("after sibling command timeout\n");
              assert.equal(await master.done, 0, master.output);
              assert.match(master.output, /received: after sibling command timeout/);
              if (sshRenewal) console.log("PASS: the same SSH shell survived grant expiry and rejected renewal from a different runtime");
            } finally {
              await stop(master);
            }
          } finally {
            await terminal.close();
          }
          await until(() => active === null, 5000);
        });
        assert.deepEqual(await runSsh(app, "fixture-redaction"), {
          stdout: "[REDACTED]", stderr: "[REDACTED]", exitCode: 0,
        });
        const limited = await runSsh(keyApp, "fixture-limit");
        assert.equal(limited.exitCode, 255);
        assert.match(limited.stdout, /^x*$/);
        assert.doesNotMatch(limited.stderr, /output_limit|Gateway/);
        await until(() => gateway.output.includes('"reason":"output_limit"'), 5000);
        const closed = await runSsh(app, "fixture-close", "ssh_exit_unknown");
        assert.deepEqual(closed, { stdout: "closed output", stderr: "closed warning", exitCode: 255 });
        assert.deepEqual(await runSsh(app), result, "protocol close must release the sole application permit");
        const dropped = await runSsh(app, "fixture-drop", "upstream_transport_error");
        assert.equal(dropped.exitCode, 255);
        assert.equal(dropped.stdout, "");
        assert.doesNotMatch(dropped.stderr, /upstream_transport_error|Upstream SSH transport/);
        assert.deepEqual(await runSsh(app), result, "transport failure must release the sole application permit");
        await until(async () => {
          const { body: records } = await request(prefix + `/connection-sessions?application_id=${app.id}`, account);
          return ["ssh_exit_unknown", "upstream_transport_error"].every(reason =>
            records.some(record => record.close_reason === reason && record.ended_at));
        }, 5000);

        const { member, memberEnv } = await registerMember("qa_ssh_member");
        const sharedScope = "/workspaces/qa-ssh-space";
        await request("/workspaces", { ...account, method: "POST", code: 201,
          body: { slug: "qa-ssh-space", display_name: "SSH access" } });
        const invite = (await request(sharedScope + "/invite-code", { ...account, method: "POST", body: {} })).body;
        await request(sharedScope + "/join", { ...member, method: "POST", body: { code: invite.invite_code } });
        const shares = sharedScope + `/applications/${app.id}/shares`;
        const share = (await request(shares, { ...account, method: "POST", code: 201, body: {} })).body;
        const adapter = await openMcp(memberEnv);
        try {
          const tools = (await adapter.call("tools/list")).tools;
          assert.ok(tools.some(tool => tool.name === "veilway_tunnel_open"));
          assert.ok(!tools.some(tool => tool.name === "veilway.ssh.exec" || tool.name === "veilway_ssh_exec"));
          const denied = await adapter.tool("veilway_tunnel_open", { application_id: app.id });
          assert.equal(denied.isError, true);
          const args = { application_id: app.id, share_id: share.id };
          const opened = await adapter.tool("veilway_tunnel_open", args);
          const other = await adapter.tool("veilway_tunnel_open", args);
          assert.equal(opened.source.share_id, share.id);
          assert.equal(opened.protocol, "ssh");
          assert.deepEqual(await invokeSsh(opened, "fixture-output"), result);
          const wrongIdentity = await invokeSsh({
            ...opened, parameters: other.parameters,
          }, "fixture-output");
          assert.equal(wrongIdentity.exitCode, 255);
          assert.match(wrongIdentity.stderr, /Permission denied/);
          const wrongHost = await invokeSsh(opened, "fixture-output", [
            "-o", `UserKnownHostsFile=${join(dir, "unknown_ssh_host")}`,
          ]);
          assert.equal(wrongHost.exitCode, 255);
          assert.match(wrongHost.stderr, /Host key verification failed/);
          const pty = await invokeSsh(opened, "fixture-output", ["-tt"]);
          assert.match(pty.stderr, /PTY allocation request failed/i);
          await until(async () => {
            const { body: records } = await request(
              `${sharedScope}/connection-sessions?application_id=${app.id}&source=shared`, member,
            );
            return records.length && records.every(record => record.ended_at);
          }, 5000);
          const subsystem = await invokeSsh(opened, "sftp", ["-s"]);
          assert.equal(subsystem.exitCode, 255);
          assert.match(subsystem.stderr, /subsystem request failed/i);
          const forwarding = await invokeSsh(opened, "fixture-output", [
            "-R", "0:127.0.0.1:1", "-o", "ClearAllForwardings=no", "-o", "ExitOnForwardFailure=yes",
          ]);
          assert.equal(forwarding.exitCode, 255);
          assert.match(forwarding.stderr, /remote port forwarding failed/i, adapter.host.output);
          const sharedCommand = invokeSsh(opened, "fixture-wait");
          await until(() => active, 5000);
          assert.equal((await invokeSsh(other, "fixture-output")).exitCode, 255);
          await request(shares + "/" + share.id, { ...account, method: "DELETE", code: 204 });
          assert.equal((await sharedCommand).exitCode, 255);
          await until(() => active === null, 5000);
          const revoked = await adapter.tool("veilway_tunnel_open", args);
          assert.equal(revoked.isError, true);
          assert.equal((await adapter.tool("veilway_tunnel_close", { handle: opened.handle })).closed, true);
          await assert.rejects(readFile(opened.parameters.ssh_config_path), { code: "ENOENT" });
          assert.equal((await adapter.tool("veilway_tunnel_close", { handle: other.handle })).closed, true);
        } finally {
          await stop(adapter.host);
        }
        if (process.env.VEILWAY_TEST_SSHD) {
          const user = execFileSync("id", ["-un"], { encoding: "utf8" }).trim();
          assert.match(user, /^[a-zA-Z0-9_-]+$/);
          const upstreamPort = Number(await port());
          const sshdConfig = join(dir, "fixture_sshd_config");
          await writeFile(sshdConfig, [
            "ListenAddress 127.0.0.1", `Port ${upstreamPort}`,
            `HostKey "${keyPath}"`, `PidFile "${join(dir, "sshd.pid")}"`,
            `AuthorizedKeysFile "${loginKeyPath}.pub"`, `AllowUsers ${user}`,
            "StrictModes no", "UsePAM no", "PasswordAuthentication no",
            "KbdInteractiveAuthentication no", "AuthenticationMethods publickey",
            "PermitTTY no", "DisableForwarding yes", "",
          ].join("\n"));
          const sshd = child(process.env.VEILWAY_TEST_SSHD, ["-D", "-e", "-f", sshdConfig]);
          try {
            await until(async () => {
              if (sshd.proc.exitCode !== null) throw new Error(sshd.output);
              const socket = connect(upstreamPort, "127.0.0.1");
              try { await once(socket, "connect"); return true; } catch { return false; }
              finally { socket.destroy(); }
            }, 5000);
            const native = await application("OpenSSH target", hop.host_key_sha256, 200, "private_key", keyCredential, {
              target: { host: "127.0.0.1", port: upstreamPort }, user,
            });
            assert.deepEqual(await runSsh(native, 'cat; printf warn >&2; exit 7'), {
              stdout: "native input", stderr: "warn", exitCode: 7,
            });
          } finally {
            await stop(sshd);
          }
        }
        await withJump({ key, login, password, targetPort: hop.endpoint.port }, async jump => {
          const routed = await application("SSH exec through a jump", hop.host_key_sha256, 200, "private_key", keyCredential, { jumps: [jump] });
          assert.deepEqual(await runSsh(routed), result);
          await withJump({ key, login, password, targetPort: jump.endpoint.port }, async first => {
            const routeThrough = proxyPort => ({ url: `http://127.0.0.1:${proxyPort}` });
            const longIdle = process.env.VEILWAY_TEST_LONG_IDLE_SSH === "1";
            await withProxy({ kind: "http", credentials: `${login}:${password}`, targetPort: first.endpoint.port,
              ...(longIdle && { socketTimeout: 150000, expectedConnections: 4 }),
            }, async proxyPort => {
              const chain = await application("SSH exec through CONNECT and two jumps", hop.host_key_sha256,
                200, "private_key", keyCredential, { jumps: [first, jump], proxy: routeThrough(proxyPort) });
              assert.deepEqual(await runSsh(chain), result);
              if (longIdle) {
                const quiet = await application("SSH long idle through two jumps", hop.host_key_sha256,
                  200, "private_key", keyCredential, {
                    jumps: [first, jump], proxy: routeThrough(proxyPort),
                    limits: { connect_timeout_seconds: 45 },
                    policySeconds: 600,
                  });
                assert.deepEqual(await runSsh(quiet, "fixture-long-idle", undefined, 145000), {
                  stdout: "after 121 seconds", stderr: "", exitCode: 0,
                });
                console.log("PASS: SSH session stayed usable for 121 silent seconds through CONNECT and two jumps");
              }
            });
            await withProxy({ kind: "http", credentials: `${login}:${password}`, targetPort: first.endpoint.port, refuse: true }, async proxyPort => {
              await application("SSH exec rejected by CONNECT", hop.host_key_sha256, 502, "private_key", keyCredential,
                { jumps: [first, jump], proxy: routeThrough(proxyPort), expectedError: /CONNECT/i });
            });
            await application("SSH exec rejected by jump 2", hop.host_key_sha256, 502, "private_key", keyCredential,
              {
                jumps: [first, { ...jump, host_key_sha256: "SHA256:" + "A".repeat(43) }],
                expectedConnection: { stage: "host_key", jump: 2 },
              });
          });
        });
        const short = await application("SSH with short lifetime", hop.host_key_sha256, 200, "password", loginCredential, {
          limits: { session_timeout_seconds: 1 },
        });
        assert.equal((await runSsh(short, "fixture-wait", "session_lifetime_reached")).exitCode, 255);
        await until(() => gateway.output.includes('"reason":"session_lifetime_reached"'), 5000);
        await until(() => active === null, 5000);
        remoteTerm = undefined;
        const waiting = runSsh(app, "fixture-wait");
        await until(() => active);
        await request(prefix + `/applications/${app.id}/policy`, {
          ...account, method: "PUT", code: 204, body: { enabled: false, max_duration_seconds: 30 },
        });
        const revoked = await waiting;
        assert.equal(revoked.exitCode, 255);
        assert.equal(revoked.stdout, "");
        assert.doesNotMatch(revoked.stderr, /policy_changed|access_revoked|Gateway/);
        await until(() => active === null, 5000);
        assert.equal(remoteTerm, "TERM");
        assert.ok(!gateway.output.includes(password) && !gateway.output.includes("fixture-output"));
        if (process.env.VEILWAY_TEST_GATEWAY_SHUTDOWN === "1" && process.platform !== "win32") {
          verifySshShutdown = () => withJump({ key, login, password, targetPort: dbPort, shell }, async target => {
            const app = await application("SSH during gateway shutdown", target.host_key_sha256, 200, "password", loginCredential, {
              target: target.endpoint, limits: { allow_tcp_forwarding: true },
            });
            const previousDir = process.env.VEILWAY_STATE_DIR;
            process.env.VEILWAY_STATE_DIR = env.VEILWAY_STATE_DIR;
            const auth = createAuthManager(publicSettings(env));
            if (previousDir === undefined) delete process.env.VEILWAY_STATE_DIR;
            else process.env.VEILWAY_STATE_DIR = previousDir;
            const tunnel = await openTunnel(auth, app.id);
            const opened = tunnel.describe();
            const forward = await port();
            const terminal = child("ssh", [
              "-F", opened.parameters.ssh_config_path, "-tt", "-p", String(opened.port),
              "-o", "ExitOnForwardFailure=yes", "-L", `127.0.0.1:${forward}:127.0.0.1:${dbPort}`,
              "veilway@127.0.0.1",
            ], { PATH: process.env.PATH }, 20000, "pipe");
            let forwarded;
            try {
              await until(() => terminal.output.includes("terminal ready"), 5000);
              forwarded = connect(forward, "127.0.0.1");
              forwarded.on("error", () => {});
              await once(forwarded, "data");
              const forwardClosed = once(forwarded, "close");
              gateway.proc.kill("SIGTERM");
              const [exit, sshExit] = await Promise.race([
                Promise.all([gateway.done, terminal.done, forwardClosed]), delay(7000, [], { ref: false }),
              ]);
              assert.equal(exit, 0, "gateway must exit within the shutdown budget");
              assert.equal(sshExit, 255, terminal.output);
              const failure = await until(() => tunnel.describe().last_failure, 5000);
              assert.equal(failure.code, "gateway_shutdown");
              const database = fixtureDatabase(storage, { readOnly: true });
              try {
                const ends = database.prepare(`SELECT close_reason AS reason
                  FROM connection_sessions WHERE id = ? AND ended_at IS NOT NULL`).all(failure.connection_id);
                assert.deepEqual(ends.map(({ reason }) => reason), ["gateway_shutdown"]);
              } finally { database.close(); }
            } finally {
              forwarded?.destroy();
              await stop(terminal);
              await tunnel.close();
              auth.close();
            }
            console.log("PASS: SIGTERM drained an OpenSSH shell and its active TCP forwarding channel");
          });
        }
      } finally {
        auth.close();
        if (previousDir === undefined) delete process.env.VEILWAY_STATE_DIR;
        else process.env.VEILWAY_STATE_DIR = previousDir;
      }
    });
    console.log("PASS: pinned SSH password and private key, alternate host key, CONNECT with two jumps, proxy and jump errors, EOF, output, status and TERM on revoke");
  }
  if (driverMatrix) {
    const key = await readFile(certKey);
    const certPem = await readFile(cert);
    const fixtureDir = join(root, "tools/agent-dpop-client/test/fixtures/mysql-drivers");
    for (const scenario of ["fast", "full", "switch", "unknown"]) {
      await withHandshakeFixture({ scenario, key, cert: certPem, password: secret }, async port => {
        const upstream = (await create(`QA handshake ${scenario}`, { ...config, port, tls_ca_pem: caPem })).body;
        const result = await fetch(origin + "/api/v1" + prefix + `/applications/${upstream.id}/check`, {
          method: "POST", signal: AbortSignal.timeout(15000),
          headers: { origin, cookie: account.cookie, "x-csrf-token": account.csrf },
        });
        const body = await result.json();
        assert.equal(result.status, scenario === "unknown" ? 502 : 200, scenario);
        if (scenario === "unknown") assert.equal(body.error.code, "UPSTREAM_UNAVAILABLE");
        if (scenario === "switch") {
          await withTunnel(upstream.id, async (port, clientConfig) => {
            const ping = child(process.execPath, [join(fixtureDir, "ping.mjs"), port], { PATH: process.env.PATH, VEILWAY_TEST_TUNNEL_PASSWORD: await localPassword(clientConfig) }, 10000);
            assert.equal(await ping.done, 0, ping.output);
          });
        }
      });
    }
    console.log("PASS: fragmented greeting and TLS auth packets, coalesced fast-auth reply, auth switch through a native client, unknown plugin and upstream compression flags");
    await withTunnel(app.id, async (port, clientConfig) => {
      const args = [String(dbPort), port, ca];
      const testEnv = { PATH: process.env.PATH, VEILWAY_TEST_MYSQL_PASSWORD: secret, VEILWAY_TEST_TUNNEL_PASSWORD: await localPassword(clientConfig) };
      const node = child(process.execPath, [join(fixtureDir, "node.mjs"), ...args], testEnv, 60000);
      const python = child(process.env.VEILWAY_TEST_PYTHON || "python3",
        [join(fixtureDir, "python.py"), ...args], testEnv, 60000);
      const codes = await Promise.all([node.done, python.done]);
      for (const [index, check] of [node, python].entries()) {
        assert.equal(codes[index], 0, check.output);
        process.stdout.write(check.output);
      }
    });
  }
  await verifySshShutdown?.();
  assert.ok(!gateway.output.includes(secret));
  console.log("PASS: MySQL 8.4 over authenticated WSS, upstream TLS, real pairing, independent CLI sessions, handshake failure, early disconnect, and metadata without secrets");
}

try {
  await runFixture();
} catch (error) {
  console.error(error);
  if (gateway) console.error(gateway.output.replaceAll(secret, "[test secret]"));
  process.exitCode = 1;
} finally {
  edge?.close();
  for (const socket of sockets) socket.destroy();
  await Promise.allSettled([...children].map(([proc, done]) => stop({ proc, done })));
  await rm(dir, { force: true, recursive: true });
}
