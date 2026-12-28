import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtemp, readFile, readdir, rm, stat } from "node:fs/promises";
import { once } from "node:events";
import { createServer } from "node:http";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { WebSocketServer } from "ws";
import { manageTunnels } from "../tunnel.mjs";

const sshHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";
const interactiveSsh = {
  protocol: "ssh",
  parameters: {
    host_key: sshHostKey, exec_only: true,
    interactive_auth: "require_input", interactive_timeout_seconds: 150,
  },
};

async function fixture(t, upgrade, application = { protocol: "redis", parameters: { password_required: true } }, asset) {
  const id = randomUUID();
  const installationId = randomUUID();
  const sessionId = randomUUID();
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const server = createServer((request, response) => {
    request.resume();
    response.setHeader("content-type", "application/json");
    if (request.url === "/api/v1/auth/token") {
      response.end(JSON.stringify({
        installation_id: installationId, runtime_session_id: sessionId, token_type: "DPoP",
        session_token: "fixture.session.token", audience: "fixture",
      }));
    } else if (request.url.split("?")[0].endsWith("/connection")) {
      const metadata = typeof application === "function" ? application(request) : application;
      response.end(JSON.stringify({ application_id: id, source: { kind: "personal" }, ...metadata }));
    } else {
      response.end("{}");
    }
  });
  server.on("upgrade", upgrade);
  const sockets = new Set();
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const tunnels = manageTunnels({
    context: async () => ({
      config: { publicOrigin: `http://127.0.0.1:${server.address().port}`, installationId, privateKey },
    }),
  });
  t.after(async () => {
    await tunnels.closeAll();
    for (const socket of sockets) socket.destroy();
    await new Promise(resolve => server.close(resolve));
  });
  const stderr = t.mock.method(process.stderr, "write", () => true);
  const listener = await tunnels.open(id, undefined, asset);
  return { tunnels, stderr, listener, origin: `http://127.0.0.1:${server.address().port}` };
}

function rejectUpgrade(socket, status, envelope, headers = []) {
  const body = JSON.stringify(envelope);
  socket.end([
    `HTTP/1.1 ${status}`, "Content-Type: application/json",
    `Content-Length: ${Buffer.byteLength(body)}`, "Connection: close",
    ...headers, "", body,
  ].join("\r\n"));
}

async function collect(listener) {
  const socket = connect(listener.port, listener.host);
  const chunks = [];
  socket.on("data", chunk => chunks.push(chunk));
  await once(socket, "close", { signal: AbortSignal.timeout(4000) });
  return Buffer.concat(chunks);
}

async function observedFailure(tunnels, code) {
  // The local socket can see native EOF before the WS close frame arrives.
  for (let attempt = 0; attempt < 40; attempt++) {
    const failure = tunnels.list()[0].last_failure;
    if (failure?.code === code) return failure;
    await delay(25);
  }
  assert.fail(`Tunnel did not report ${code}`);
}

test("tunnel retries the nonce challenge once and reports only safe admission diagnostics", async (t) => {
  const requestId = randomUUID();
  let attempts = 0;
  const { tunnels, stderr, listener } = await fixture(t, (_request, socket) => {
    if (++attempts === 1) {
      rejectUpgrade(socket, "401 Unauthorized", { error: "use_dpop_nonce" }, [
        'WWW-Authenticate: DPoP error="use_dpop_nonce"', `DPoP-Nonce: ${"a".repeat(43)}`,
      ]);
      return;
    }
    rejectUpgrade(socket, "429 Too Many Requests", {
      error: { code: "RATE_LIMITED", request_id: requestId, message: "fixture-secret\nforged log" },
    });
  });
  assert.equal((await collect(listener)).length, 0);
  assert.equal(attempts, 2);
  assert.deepEqual(await observedFailure(tunnels, "RATE_LIMITED"), {
    code: "RATE_LIMITED", status: 429, request_id: requestId,
    message: `Connection limit reached (HTTP 429, RATE_LIMITED, request ${requestId}).`,
  });
  const logs = stderr.mock.calls.map(call => call.arguments.join("")).join("");
  assert.ok(logs.includes(requestId));
  assert.doesNotMatch(logs, /fixture-secret|forged log/);
});

test("MySQL listeners retain gateway limits and give safe policy-specific client instructions", async (t) => {
  const summary = {
    kind: "mysql_query_only", enforced_by: "gateway", policy_revision: 7,
    max_rows: 42, response_bytes: 8192, timeout_ms: 3000, allow_catalog: true,
  };
  const parameters = { password_required: true, access_summary: summary };
  const { listener, tunnels } = await fixture(t, () => {}, { protocol: "mysql", parameters });
  assert.deepEqual(listener.parameters.access_summary, summary);
  assert.deepEqual(tunnels.list()[0].parameters.access_summary, summary);
  assert.match(listener.usage, /--default-character-set=utf8mb4 --batch --skip-column-names --execute/);
  assert.match(listener.usage, /read-only access \(revision 7, 42 rows, 8192 bytes, 3000 ms\)/);
  assert.match(listener.usage, /SHOW TABLES/);
  assert.match(listener.usage, /do not read or print/i);
  await tunnels.close(listener.handle);

  parameters.access_summary = { ...summary, allow_catalog: false, max_rows: "bad\nforged log" };
  const limited = await tunnels.open(listener.application_id);
  assert.match(limited.usage, /read-only/);
  assert.doesNotMatch(limited.usage, /SHOW TABLES|forged log/);
  await tunnels.close(limited.handle);

  delete parameters.access_summary;
  const legacy = await tunnels.open(listener.application_id);
  assert.doesNotMatch(legacy.usage, /read-only|--batch|--execute/);
});

for (const [protocol, policy, guidance] of [
  ["postgres", { kind: "postgres_query_only", schema: "public", max_rows: 20 }, /-X -c '<single-table SELECT in public>'/],
  ["redis", { kind: "redis_query_only", database: 2, commands: ["GET"], key_prefixes: ["orders:"], limits: { rows: 10 } }, /10 items/],
  ["http", { kind: "http_routes", routes: [{ method: "GET", path: "/health", query: [], body_fields: [] }] }, /parameters.access_summary.routes/],
  ["ssh", { kind: "ssh_restricted", exec: "controlled", allow_shell: true, allow_pty: true, commands: [], controlled: {template:"diagnostic",services:[],approve:[],deny:[],ai:false} }, /Controlled shell/],
  ["ssh", { kind: "ssh_restricted", exec: "fixed", allow_shell: false, allow_pty: false, commands: ["id", "uname -a"] }, /No stdin/],
  ["ssh", { kind: "ssh_restricted", exec: "disabled", allow_shell: false, allow_pty: false, commands: [] }, /No shell or command execution/],
]) {
  test(`${protocol} listener preserves the operation policy and guides authorized clients (${policy.exec ?? policy.kind})`, async (t) => {
    const parameters = protocol === "http" ? { authentication: "bearer" }
      : protocol === "ssh" ? { host_key: sshHostKey } : { password_required: true };
    const access_summary = { ...policy, enforced_by: "gateway", policy_revision: 4 };
    const { listener, tunnels } = await fixture(t, () => {}, { protocol, parameters: { ...parameters, access_summary } });
    assert.deepEqual(listener.parameters.access_summary, access_summary);
    assert.deepEqual(tunnels.list()[0].parameters.access_summary, access_summary);
    assert.match(listener.usage, guidance);
    if (protocol === "ssh") {
      assert.equal(listener.parameters.tty_config_path, undefined);
      assert.equal(listener.parameters.exec_only, policy.exec === "fixed");
      assert.doesNotMatch(listener.usage, /sudo|uname -a/);
    }
  });
}

test("tunnel passes only a verifier and removes the private client config on close", async (t) => {
  const verifiers = [];
  const { tunnels, listener } = await fixture(t, (request, socket) => {
    verifiers.push(request.headers["veilway-tunnel-verifier"]);
    rejectUpgrade(socket, "400 Bad Request", { error: { code: "VALIDATION_FAILED" } });
  });
  const path = listener.parameters.client_config_path;
  const secret = (await readFile(path, "utf8")).trim();
  const hash = createHash("sha256").update(secret).digest();
  const verifier = createHash("sha256").update(hash).digest("base64url");
  if (process.platform !== "win32") assert.equal((await stat(path)).mode & 0o777, 0o600);
  assert.ok(!JSON.stringify(listener).includes(secret));
  await collect(listener);
  await collect(listener);
  assert.deepEqual(verifiers, [verifier, verifier]);
  await tunnels.close(listener.handle);
  await assert.rejects(readFile(path), { code: "ENOENT" });
});

test("an incomplete rejection body falls back to the HTTP status and request ID", async (t) => {
  const requestId = randomUUID();
  const { tunnels, listener } = await fixture(t, (_request, socket) => {
    socket.write([
      "HTTP/1.1 502 Bad Gateway", "Content-Type: application/json",
      "Content-Length: 1024", `X-Request-Id: ${requestId}`, "", '{"error":',
    ].join("\r\n"));
  });
  assert.equal((await collect(listener)).length, 0);
  assert.deepEqual(tunnels.list()[0].last_failure, {
    status: 502, request_id: requestId,
    message: `Gateway request failed (HTTP 502, request ${requestId}).`,
  });
});

test("tunnel close diagnostics are visible on stderr and list without becoming TCP bytes", async (t) => {
  const connectionId = randomUUID();
  const wss = new WebSocketServer({ noServer: true });
  wss.on("headers", (headers) => headers.push(`Veilway-Connection-Id: ${connectionId}`));
  let attempts = 0;
  const { tunnels, stderr, listener } = await fixture(t, (request, socket, head) => {
    wss.handleUpgrade(request, socket, head, (ws) => {
      ws.send(Buffer.concat([Buffer.of(0), Buffer.from("native")]));
      ws.send(Buffer.of(1));
      const reason = ++attempts === 1 ? "credentials_changed" : "fixture-secret\nforged log";
      setTimeout(() => ws.close(1011, reason), 50);
    });
  });
  assert.equal((await collect(listener)).toString(), "native");
  assert.deepEqual(await observedFailure(tunnels, "credentials_changed"), {
    code: "credentials_changed", message: "Application credentials changed", connection_id: connectionId,
  });
  assert.equal((await collect(listener)).toString(), "native");
  await observedFailure(tunnels, "connection_interrupted");
  const logs = stderr.mock.calls.map(call => call.arguments.join("")).join("");
  assert.ok(logs.includes(connectionId));
  assert.doesNotMatch(logs, /fixture-secret|forged log/);
});

test("SSH verification stays on the trusted gateway and out of TCP and MCP payloads", async (t) => {
  const previous = process.env.VEILWAY_OPEN_BROWSER;
  process.env.VEILWAY_OPEN_BROWSER = "0";
  t.after(() => {
    if (previous === undefined) delete process.env.VEILWAY_OPEN_BROWSER;
    else process.env.VEILWAY_OPEN_BROWSER = previous;
  });
  const connection = randomUUID();
  const wss = new WebSocketServer({ noServer: true });
  let headersToSend = [];
  wss.on("headers", headers => headers.push(...headersToSend));
  const { tunnels, stderr, listener, origin } = await fixture(t, (req, socket, head) => {
    wss.handleUpgrade(req, socket, head, ws => {
      ws.send(Buffer.concat([Buffer.of(0), Buffer.from("SSH-2.0-test")]));
      ws.send(Buffer.of(1));
      ws.close(1011, "ssh_interaction_timeout");
    });
  }, interactiveSsh);
  const { parameters, usage } = listener;
  assert.equal(parameters.interactive_auth, "require_input");
  assert.equal(parameters.interactive_timeout_seconds, 150);
  assert.equal(parameters.exec_only, true);
  assert.equal(parameters.ssh_reuse, false);
  assert.equal(parameters.tty_config_path, undefined);
  assert.equal(parameters.tty_cli_entry, undefined);
  assert.doesNotMatch(usage, /tty exec|sudo/i);
  assert.match(usage, /non-PTY commands/);
  assert.match(usage, /verification again/);
  const config = await readFile(parameters.ssh_config_path, "utf8");
  assert.match(config, /ControlMaster no/);
  assert.doesNotMatch(config, /ControlPath|ControlPersist/);
  assert.equal(stderr.mock.calls.length, 0, "listening alone does not initiate SSH verification");
  const logs = () => stderr.mock.calls.map(call => call.arguments.join("")).join("");
  for (const [flag, id] of [["0", connection], ["1", "https://invalid.test/"], ["1", undefined]]) {
    headersToSend = [`Veilway-SSH-Interactive: ${flag}`];
    if (id) headersToSend.push(`Veilway-Connection-Id: ${id}`);
    assert.equal((await collect(listener)).toString(), "SSH-2.0-test");
  }
  assert.doesNotMatch(logs(), /ssh-verification|invalid\.test/);
  headersToSend = [
    "Veilway-SSH-Interactive: 1", `Veilway-Connection-Id: ${connection}`,
    "Location: https://invalid.test/never-open",
  ];
  assert.equal((await collect(listener)).toString(), "SSH-2.0-test");
  assert.ok(logs().includes(`${origin}/ssh-verification#connection=${connection}`));
  assert.doesNotMatch(logs(), /invalid\.test/);
  await observedFailure(tunnels, "ssh_interaction_timeout");
  assert.doesNotMatch(JSON.stringify(tunnels.list()), /ssh-verification|invalid\.test/);
});

test("malformed SSH capability metadata is rejected before opening a listener", async t => {
  for (const extra of [
    { interactive_auth: "unknown" }, { interactive_timeout_seconds: 14 },
    { interactive_timeout_seconds: 301 }, { exec_only: "false" }, { ssh_reuse: 1 },
  ]) {
    await assert.rejects(fixture(t, () => assert.fail("not reached"), {
      protocol: "ssh", parameters: { ...interactiveSsh.parameters, ...extra },
    }), /Unexpected SSH settings/);
  }
});

test("inventory listeners bind every upgrade to the confirmed local asset and isolate SSH reuse", async t => {
  const first = randomUUID(), second = randomUUID();
  const folder = { org_name: "研发", node_paths: ["/默认/生产/华东", "/默认/订单"] };
  const upgrades = [];
  const { listener, tunnels } = await fixture(t, (req, socket) => {
    upgrades.push(req.url);
    rejectUpgrade(socket, "403 Forbidden", { error: { code: "CAPABILITY_DENIED" } });
  }, req => {
    const id = new URL(req.url, "http://localhost").searchParams.get("asset");
    return {
      protocol: "ssh",
      parameters: {
        ...interactiveSsh.parameters, ssh_reuse: true,
        asset: { id: id === second ? second : first, name: "same-name", account: "deploy", group: "",
          ...(id === first && folder), credential: "gateway-secret" },
      },
    };
  }, first);
  const id = listener.application_id;
  const other = await tunnels.open(id, undefined, second);
  assert.notEqual(dirname(listener.parameters.ssh_config_path), dirname(other.parameters.ssh_config_path));
  assert.deepEqual(tunnels.list().map(t => t.parameters.asset.id), [first, second]);
  assert.equal(tunnels.list()[0].parameters.asset.org_name, folder.org_name);
  assert.deepEqual(tunnels.list()[0].parameters.asset.node_paths, folder.node_paths);
  assert.equal(tunnels.list()[1].parameters.asset.node_paths, undefined);
  assert.doesNotMatch(JSON.stringify(tunnels.list()), /gateway-secret/);
  await assert.rejects(tunnels.open(id, undefined, randomUUID()), /did not confirm/);
  await assert.rejects(tunnels.open(id), /did not confirm/);
  await assert.rejects(tunnels.open(id, randomUUID(), first), /at most one/);
  assert.equal(tunnels.list().length, 2);
  for (const current of [listener, other, listener]) await collect(current);
  assert.deepEqual(upgrades, [first, second, first].map(asset =>
    `/api/v1/applications/${id}/tunnel?asset=${asset}`));
});

test("SSH reuse is opt-in, scoped to a listener and falls back for long socket paths", async t => {
  const requested = { protocol: "ssh", parameters: { ...interactiveSsh.parameters, ssh_reuse: true } };
  const { listener, tunnels } = await fixture(t, () => assert.fail("no connection expected"), requested);
  const second = await tunnels.open(listener.application_id);
  assert.notEqual(dirname(listener.parameters.ssh_config_path), dirname(second.parameters.ssh_config_path));
  for (const current of [listener, second]) {
    const dir = dirname(current.parameters.ssh_config_path);
    const config = await readFile(current.parameters.ssh_config_path, "utf8");
    if (current.parameters.ssh_reuse) {
      assert.equal((await stat(dir)).mode & 0o077, 0);
      assert.ok(config.includes(`ControlPath "${dir}/cm-%C"`));
      assert.match(config, /ControlMaster auto/);
      assert.match(config, /ControlPersist 30/);
    } else {
      assert.match(config, /ControlMaster no/);
      assert.match(current.usage, /verification again/);
    }
    await tunnels.close(current.handle);
    await assert.rejects(stat(dir), { code: "ENOENT" });
  }
  if (process.platform === "win32") return;
  const previous = process.env.TMPDIR;
  const long = await mkdtemp(join(tmpdir(), "long".repeat(20)));
  try {
    process.env.TMPDIR = long;
    const fallback = await tunnels.open(listener.application_id);
    assert.equal(fallback.parameters.ssh_reuse, false);
    assert.match(fallback.usage, /verification again/);
    assert.doesNotMatch(await readFile(fallback.parameters.ssh_config_path, "utf8"), /ControlPath/);
    await tunnels.close(fallback.handle);
  } finally {
    if (previous === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = previous;
    await rm(long, { recursive: true, force: true });
  }
});

test("OpenSSH reuses one local TCP connection for concurrent commands and cleans up the master", {
  skip: process.env.VEILWAY_TEST_SSH_REUSE !== "1" || process.platform === "win32",
  timeout: 15000,
}, async t => {
  const { withJump } = await import("./fixtures/mysql-drivers/jump.mjs");
  const base = await mkdtemp(join(tmpdir(), "vw-ssh-test-"));
  t.after(() => rm(base, { recursive: true, force: true }));
  const host = join(base, "host");
  execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", host]);
  const hostKey = (await readFile(host + ".pub", "utf8")).trim();
  const wss = new WebSocketServer({ noServer: true });
  let port, connections = 0;
  const { tunnels, listener } = await fixture(t, (request, socket, head) => {
    wss.handleUpgrade(request, socket, head, ws => {
      connections++;
      const tcp = connect(port, "127.0.0.1");
      ws.on("message", data => data[0] === 0 ? tcp.write(data.subarray(1)) : tcp.end());
      tcp.on("data", data => ws.send(Buffer.concat([Buffer.of(0), data])));
      tcp.on("error", () => ws.terminate());
      tcp.on("close", () => ws.close());
      ws.on("close", () => tcp.destroy());
    });
  }, { protocol: "ssh", parameters: { ...interactiveSsh.parameters, host_key: hostKey, ssh_reuse: true } });
  assert.equal(listener.parameters.ssh_reuse, true, "Use a short TMPDIR and OpenSSH with ControlPersist");
  const config = listener.parameters.ssh_config_path;
  const directory = dirname(config);
  const command = async name => {
    const child = spawn("ssh", [
      "-F", config, "-T", "-p", String(listener.port), "veilway@127.0.0.1", name,
    ], { stdio: ["ignore", "pipe", "ignore"], timeout: 6000 });
    let output = "";
    child.stdout.on("data", chunk => { output += chunk; });
    const [status] = await once(child, "close");
    return { status, output };
  };
  const reply = (channel, value, code) => {
    channel.write(value);
    channel.exit(code);
    channel.end();
  };
  const waiting = new Map();
  await withJump({
    key: await readFile(host), login: "veilway",
    publicKey: await readFile(join(directory, "identity.pub")),
    exec(name, accept) {
      if (name === "first") return reply(accept(), name, 0);
      waiting.set(name, accept());
      if (waiting.size === 2) {
        reply(waiting.get("b"), "b", 8);
        reply(waiting.get("a"), "a", 7);
      }
    },
  }, async ({ endpoint }) => {
    port = endpoint.port;
    try {
      assert.deepEqual(await command("first"), { output: "first", status: 0 });
      assert.ok((await readdir(directory)).some(name => name.startsWith("cm-")));
      assert.deepEqual(await Promise.all([command("a"), command("b")]), [
        { output: "a", status: 7 }, { output: "b", status: 8 },
      ]);
      assert.equal(connections, 1);
    } finally {
      await tunnels.close(listener.handle);
    }
    await assert.rejects(stat(directory), { code: "ENOENT" });
  });
});

test("open tunnels include protocol-specific secretless usage guidance without exposing temporary secrets", async (t) => {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const installationId = randomUUID();
  const sessionId = randomUUID();
  const apps = new Map([
    [randomUUID(), { protocol: "postgres", parameters: { password_required: true } }],
    [randomUUID(), { protocol: "mysql", parameters: { password_required: true } }],
    [randomUUID(), { protocol: "redis", parameters: { password_required: true } }],
    [randomUUID(), { protocol: "http", parameters: { authentication: "bearer" } }],
    [randomUUID(), { protocol: "ssh", parameters: { host_key: sshHostKey } }],
  ]);

  const server = createServer((request, response) => {
    request.resume();
    response.setHeader("content-type", "application/json");
    if (request.url === "/api/v1/auth/token") {
      response.end(JSON.stringify({
        installation_id: installationId,
        runtime_session_id: sessionId,
        token_type: "DPoP",
        session_token: "fixture.session.token",
        audience: "fixture",
      }));
      return;
    }
    const match = /^\/api\/v1\/applications\/([^/]+)\/connection$/.exec(request.url ?? "");
    if (match && apps.has(match[1])) {
      const spec = apps.get(match[1]);
      response.end(JSON.stringify({
        application_id: match[1],
        protocol: spec.protocol,
        source: { kind: "personal" },
        parameters: spec.parameters,
      }));
      return;
    }
    response.end("{}");
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const tunnels = manageTunnels({
    context: async () => ({
      config: { publicOrigin: `http://127.0.0.1:${server.address().port}`, installationId, privateKey },
    }),
  });
  t.after(async () => {
    await tunnels.closeAll();
    await new Promise((resolve) => server.close(resolve));
  });

  for (const [appId, spec] of apps.entries()) {
    const opened = await tunnels.open(appId);
    assert.equal(typeof opened.usage, "string", `${spec.protocol} tunnel must expose usage guidance`);
    if (spec.protocol === "ssh") {
      assert.ok(opened.usage.includes(opened.parameters.ssh_config_path));
      assert.ok(opened.usage.includes(String(opened.port)));
      assert.ok(opened.usage.includes("tty exec"));
      assert.match(opened.usage, /do not read or print/i);
    } else {
      const configPath = opened.parameters.client_config_path;
      const rawConfig = await readFile(configPath, "utf8");
      assert.ok(opened.usage.includes(configPath));
      if (spec.protocol !== "mysql") {
        assert.ok(opened.usage.includes(String(opened.port)));
      }
      assert.match(opened.usage, /do not read or print/i);
      const secretMatch = /(?:password=|Bearer |:veilway:)([A-Za-z0-9_-]{20,})/.exec(rawConfig);
      const extractedSecret = secretMatch ? secretMatch[1] : rawConfig.trim();
      assert.ok(extractedSecret.length >= 20);
      assert.ok(!opened.usage.includes(extractedSecret), `${spec.protocol} usage must never leak local secret`);
    }
  }
});
