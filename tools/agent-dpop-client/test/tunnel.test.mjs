import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import { once } from "node:events";
import http, { createServer } from "node:http";
import { Socket, connect } from "node:net";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { WebSocketServer } from "ws";
import { manageTunnels } from "../tunnel.mjs";

async function fixture(t, upgrade) {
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
    } else if (request.url.endsWith("/connection")) {
      response.end(JSON.stringify({ application_id: id, protocol: "redis", source: { kind: "personal" },
        parameters: { password_required: true } }));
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
  const listener = await tunnels.open(id);
  return { tunnels, stderr, listener };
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

test("open tunnels include protocol-specific secretless usage guidance without exposing temporary secrets", async (t) => {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const installationId = randomUUID();
  const sessionId = randomUUID();
  const sshHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";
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
      if (spec.protocol === "http") {
        const awsCredsPath = opened.parameters.aws_credentials_path;
        assert.equal(typeof awsCredsPath, "string");
        assert.ok(opened.usage.includes(awsCredsPath));
        const rawAwsCreds = await readFile(awsCredsPath, "utf8");
        if (process.platform !== "win32") {
          assert.equal((await stat(awsCredsPath)).mode & 0o777, 0o600);
        }
        assert.match(rawAwsCreds, /^\[default\]\n/);
        assert.ok(rawAwsCreds.includes(`aws_access_key_id = ${extractedSecret}\n`));
        assert.ok(rawAwsCreds.includes("aws_secret_access_key = veilway-local-tunnel\n"));
        assert.ok(!JSON.stringify(opened).includes(extractedSecret));
        await tunnels.close(opened.handle);
        await assert.rejects(readFile(configPath), { code: "ENOENT" });
        await assert.rejects(readFile(awsCredsPath), { code: "ENOENT" });
      }
    }
  }
});

test("revocation closes the local TCP socket before emitting stderr diagnostics or signing runtime-end HTTP requests", async (t) => {
  const connectionId = randomUUID();
  const wss = new WebSocketServer({ noServer: true });
  wss.on("headers", (headers) => headers.push(`Veilway-Connection-Id: ${connectionId}`));
  let serverWs;
  const { stderr, listener } = await fixture(t, (request, socket, head) => {
    wss.handleUpgrade(request, socket, head, (ws) => {
      serverWs = ws;
      ws.send(Buffer.concat([Buffer.of(0), Buffer.from("ready")]));
    });
  });

  const events = [];
  const origDestroy = Socket.prototype.destroy;
  t.mock.method(Socket.prototype, "destroy", function (...args) {
    if (this.localPort === listener.port && !events.includes("local_socket_destroy")) {
      events.push("local_socket_destroy");
    }
    return origDestroy.apply(this, args);
  });
  const origStderr = stderr.mock.original;
  stderr.mock.mockImplementation((chunk, ...rest) => {
    if (String(chunk).includes("Application access revoked")) {
      events.push("stderr_diagnostic");
    }
    return true;
  });
  void origStderr;
  const origRequest = http.request;
  let endResolve;
  const endReceived = new Promise((resolve) => { endResolve = resolve; });
  t.mock.method(http, "request", function (...args) {
    const req = origRequest.apply(this, args);
    if (typeof req.path === "string" && req.path.endsWith("/end")) {
      events.push("runtime_end_request");
      req.once("response", () => endResolve());
    }
    return req;
  });

  const peer = connect(listener.port, listener.host);
  const firstChunk = await once(peer, "data", { signal: AbortSignal.timeout(4000) });
  assert.equal(firstChunk[0].toString("utf8"), "ready");

  const peerClosed = once(peer, "close", { signal: AbortSignal.timeout(4000) });
  // Even after upstream EOF ([1]) on a half-open local socket, a 1011 revocation
  // must destroy the local socket immediately before diagnostics or /end signing.
  serverWs.send(Buffer.of(1));
  await once(peer, "end", { signal: AbortSignal.timeout(4000) });
  serverWs.close(1011, "access_revoked");
  await peerClosed;
  await endReceived;

  assert.deepEqual(events, [
    "local_socket_destroy",
    "stderr_diagnostic",
    "runtime_end_request",
  ]);
});

test("interactive SSH tunnels configure private-dir ControlMaster reuse and print browser verification hint", async (t) => {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const installationId = randomUUID();
  const sessionId = randomUUID();
  const connectionId = randomUUID();
  const interactiveAppId = randomUUID();
  const plainAppId = randomUUID();
  const sshHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";

  const wss = new WebSocketServer({ noServer: true });
  wss.on("headers", (headers) => {
    headers.push(`Veilway-Connection-Id: ${connectionId}`);
    headers.push("Veilway-SSH-Interactive: 1");
  });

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
    if (request.url === `/api/v1/applications/${interactiveAppId}/connection`) {
      response.end(JSON.stringify({
        application_id: interactiveAppId,
        protocol: "ssh",
        source: { kind: "personal" },
        parameters: {
          host_key: sshHostKey,
          interactive_auth: "require_input",
          interactive_timeout_seconds: 90,
          ssh_reuse: true,
        },
      }));
      return;
    }
    if (request.url === `/api/v1/applications/${plainAppId}/connection`) {
      response.end(JSON.stringify({
        application_id: plainAppId,
        protocol: "ssh",
        source: { kind: "personal" },
        parameters: {
          host_key: sshHostKey,
          interactive_auth: "off",
          interactive_timeout_seconds: 120,
          ssh_reuse: false,
        },
      }));
      return;
    }
    response.end("{}");
  });
  server.on("upgrade", (request, socket, head) => {
    wss.handleUpgrade(request, socket, head, (ws) => {
      ws.send(Buffer.of(1));
      setTimeout(() => ws.close(1011, "ssh_interaction_cancelled"), 40);
    });
  });
  const sockets = new Set();
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const origin = `http://127.0.0.1:${server.address().port}`;

  const tunnels = manageTunnels({
    context: async () => ({
      config: { publicOrigin: origin, installationId, privateKey },
    }),
  });
  t.after(async () => {
    await tunnels.closeAll();
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
  });

  const stderr = t.mock.method(process.stderr, "write", () => true);
  const interactive = await tunnels.open(interactiveAppId);
  const interactiveConfig = await readFile(interactive.parameters.ssh_config_path, "utf8");

  if (process.platform !== "win32") {
    assert.equal(interactive.parameters.ssh_reuse, true);
    assert.match(interactiveConfig, /ControlMaster auto/);
    assert.match(interactiveConfig, /ControlPersist 30/);
    const cmMatch = /ControlPath "([^"]+)\/cm-%C"/.exec(interactiveConfig);
    assert.ok(cmMatch, "expected private ControlPath in ssh_config");
    assert.equal((await stat(cmMatch[1])).mode & 0o777, 0o700);

    const plain = await tunnels.open(plainAppId);
    const plainConfig = await readFile(plain.parameters.ssh_config_path, "utf8");
    assert.match(plainConfig, /ControlMaster no/);
    await tunnels.close(plain.handle);

    // Closing the interactive tunnel removes any short ControlMaster directory too.
    await collect(interactive);
    await observedFailure(tunnels, "ssh_interaction_cancelled");
    const logs = stderr.mock.calls.map((c) => c.arguments.join("")).join("");
    assert.ok(
      logs.includes(`${origin}/ssh-verification#connection=${connectionId}`),
      `expected browser verification notice in stderr, got: ${logs}`,
    );
    await tunnels.close(interactive.handle);
    await assert.rejects(stat(cmMatch[1]), { code: "ENOENT" });
  }
});
