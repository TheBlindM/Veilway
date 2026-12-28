import test from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import { spawn } from "node:child_process";
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  verify,
} from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";
import { publicJwk, jwkThumbprint } from "../client.mjs";
import { identityStore } from "../local-identity.mjs";

const fixture = fileURLToPath(new URL("./fixtures/", import.meta.url));
const agentCli = fileURLToPath(new URL("../agent.mjs", import.meta.url));

async function seedActiveInstallation(homeDir, origin, workspace, installationId) {
  const { privateKey } = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const jwk = publicJwk(privateKey);
  const store = identityStore(origin, workspace, join(homeDir, "veilway"));
  await store.locked(async ({ write }) => {
    const profile = store.fresh();
    profile.private_key = privateKey.export({ format: "pem", type: "pkcs8" });
    profile.phase = "active";
    profile.installation = {
      id: installationId,
      workspace_slug: workspace,
      status: "active",
      jkt: jwkThumbprint(jwk),
    };
    delete profile.device_code;
    await write(profile);
  });
  return jwk;
}

async function exerciseHost(t, { expireFirst = false, denyCall = false } = {}) {
  const directory = await mkdtemp(join(tmpdir(), "veilway-stdio-"));
  const directoryResult = {
    applications: [{ id: "fixture", access_summary: { kind: "mysql_query_only", policy_revision: 2 } }],
  };
  const cert = await readFile(join(fixture, "localhost.crt"));
  const key = await readFile(join(fixture, "localhost.key"));
  const installationId = "01900000-0000-7000-8000-000000000010";
  let origin,
    exchangeCount = 0,
    violation;
  const proofs = new Set();
  const received = [];
  const server = https.createServer({ cert, key }, async (req, res) => {
    try {
      let body = "";
      for await (const chunk of req) body += chunk;
      const [h, p, s] = req.headers.dpop.split(".");
      const header = JSON.parse(Buffer.from(h, "base64url"));
      const proof = JSON.parse(Buffer.from(p, "base64url"));
      assert.ok(
        verify(
          "sha256",
          Buffer.from(`${h}.${p}`),
          {
            key: createPublicKey({ key: header.jwk, format: "jwk" }),
            dsaEncoding: "ieee-p1363",
          },
          Buffer.from(s, "base64url"),
        ),
      );
      assert.equal(proof.htu, origin + req.url);
      assert.equal(proof.htm, "POST");
      assert.ok(!proofs.has(proof.jti));
      proofs.add(proof.jti);
      if (req.url === "/api/v1/auth/token") {
        assert.equal(req.headers.authorization, undefined);
        exchangeCount++;
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            installation_id: installationId,
            runtime_session_id: `runtime-${exchangeCount}`,
            session_id: "test-agent-session",
            session_token: "test.jwt.secret",
            token_type: "DPoP",
            audience: "https://test/agent",
            expires_at: new Date(
              Date.now() + (expireFirst && exchangeCount === 1 ? 14000 : 300000),
            ).toISOString(),
          }),
        );
        return;
      }
      if (req.url.startsWith("/api/v1/runtime-sessions/")) {
        res.writeHead(204);
        res.end();
        return;
      }
      assert.equal(req.headers.authorization, "DPoP test.jwt.secret");
      assert.equal(
        proof.ath,
        createHash("sha256").update("test.jwt.secret").digest("base64url"),
      );
      const message = JSON.parse(body);
      received.push(message.method);
      let result;
      if (message.method === "initialize") {
        res.setHeader("Mcp-Session-Id", "protocol-session");
        result = {
          protocolVersion: "2025-06-18",
          capabilities: { tools: { listChanged: true } },
          serverInfo: { name: "fixture", version: "1" },
        };
      } else {
        assert.equal(req.headers["mcp-session-id"], "protocol-session");
        assert.equal(req.headers["mcp-protocol-version"], "2025-06-18");
        if (!Object.hasOwn(message, "id")) {
          res.writeHead(202);
          res.end();
          return;
        }
        if (message.method === "tools/list") {
          result = {
            tools: [
              {
                name: "applications.list",
                description: "List applications",
                inputSchema: { type: "object" },
              },
              {
                name: "applications.list",
                description: "Duplicate entry",
                inputSchema: { type: "object" },
              },
            ],
          };
        } else if (denyCall) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: { code: "CAPABILITY_DENIED" } }));
          return;
        } else {
          assert.equal(message.params.name, "applications.list");
          result = {
            content: [{ type: "text", text: JSON.stringify(directoryResult) }],
            isError: false,
          };
        }
      }
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ jsonrpc: "2.0", id: message.id, result }));
    } catch (error) {
      violation = error;
      res.writeHead(500);
      res.end();
    }
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  origin = `https://127.0.0.1:${server.address().port}`;
  await seedActiveInstallation(directory, origin, "test", installationId);
  const child = spawn(process.execPath, [agentCli, "connect"], {
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      PATH: process.env.PATH,
      HOME: directory,
      XDG_CONFIG_HOME: directory,
      VEILWAY_STATE_DIR: join(directory, "veilway"),
      VEILWAY_URL: origin,
      VEILWAY_WORKSPACE: "test",
      VEILWAY_CA_CERT: cert.toString("utf8"),
      VEILWAY_OPEN_BROWSER: "0",
    },
  });
  t.after(async () => {
    child.kill();
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
    await rm(directory, { recursive: true, force: true });
  });
  let stdout = "",
    stderr = "";
  child.stdout.on("data", (chunk) => {
    stdout += chunk;
  });
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const completed = new Promise((done) => child.once("close", done));
  const messages = [
    {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-06-18",
        capabilities: {},
        clientInfo: { name: "test-host", version: "1" },
      },
    },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "applications_list", arguments: {} },
    },
  ];
  child.stdin.end(
    messages.map((message) => JSON.stringify(message)).join("\n") + "\n",
  );
  assert.equal(await completed, 0, stderr);
  assert.equal(violation, undefined);
  const replies = stdout
    .trim()
    .split("\n")
    .map(JSON.parse)
    .filter((m) => Object.hasOwn(m, "id"));
  assert.deepEqual(
    replies.map((reply) => reply.id),
    [1, 2, 3],
  );
  assert.equal(replies[0].result.serverInfo.version, "0.1.1");
  assert.match(replies[0].result.instructions, /mysql_query_only/);
  assert.match(
    replies[1].result.tools.find(tool => tool.name === "veilway_tunnel_open").description,
    /parameters\.access_summary/,
  );
  assert.ok(
    replies[1].result.tools.some((tool) => tool.name === "applications_list"),
  );
  assert.equal(
    replies[1].result.tools.filter((tool) => tool.name === "applications_list")
      .length,
    1,
  );
  if (denyCall) assert.equal(replies[2].error.code, -32001);
  else assert.deepEqual(JSON.parse(replies[2].result.content[0].text), directoryResult);
  assert.equal(exchangeCount, expireFirst ? 2 : 1);
  assert.equal(
    received.filter((method) => method === "tools/call").length,
    1,
    "business requests must never be replayed",
  );
  assert.ok(!/test\.jwt\.secret|PRIVATE KEY/.test(stdout + stderr));
}

test(
  "an MCP host initializes and calls through automatically signed HTTPS without seeing credentials",
  { timeout: 15000 },
  (t) => exerciseHost(t),
);
test(
  "a host transparently gets a new short-lived device and MCP session before expiry",
  { timeout: 15000 },
  (t) => exerciseHost(t, { expireFirst: true }),
);
test(
  "authorization failure never triggers a new session or business retry",
  { timeout: 15000 },
  (t) => exerciseHost(t, { denyCall: true }),
);

async function exerciseSharedIdentity(t, { expireFirstTwo = false } = {}) {
  const directory = await mkdtemp(join(tmpdir(), "veilway-stdio-shared-"));
  const children = [];
  let server;
  t.after(async () => {
    for (const child of children)
      if (child.process.exitCode === null) child.process.kill();
    await Promise.all(children.map((child) => child.completed));
    server?.closeAllConnections();
    if (server?.listening) await new Promise((done) => server.close(done));
    await rm(directory, { recursive: true, force: true });
  });
  const sessions = new Map(),
    protocols = new Map(),
    proofs = new Set(),
    calls = [],
    challenges = new Map();
  const installationId = "01900000-0000-7000-8000-000000000020";
  let origin,
    violation,
    boundJwk,
    exchanges = 0;
  const cert = await readFile(join(fixture, "localhost.crt"));
  const key = await readFile(join(fixture, "localhost.key"));
  server = https.createServer(
    {
      cert,
      key,
    },
    async (req, res) => {
      try {
        let body = "";
        for await (const chunk of req) body += chunk;
        const [h, p, s] = req.headers.dpop.split(".");
        const header = JSON.parse(Buffer.from(h, "base64url"));
        const proof = JSON.parse(Buffer.from(p, "base64url"));
        assert.deepEqual(
          header.jwk,
          boundJwk,
          "every process and restart must reuse the bound sender identity",
        );
        assert.ok(
          verify(
            "sha256",
            Buffer.from(`${h}.${p}`),
            {
              key: createPublicKey({ key: header.jwk, format: "jwk" }),
              dsaEncoding: "ieee-p1363",
            },
            Buffer.from(s, "base64url"),
          ),
        );
        assert.equal(proof.htu, origin + req.url);
        assert.equal(proof.htm, "POST");
        assert.ok(!proofs.has(proof.jti));
        proofs.add(proof.jti);
        if (req.url === "/api/v1/auth/token") {
          const token = `isolated.jwt.${++exchanges}`;
          sessions.set(token, `session-${exchanges}-nonce`.padEnd(43, "n"));
          res.writeHead(201, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              installation_id: installationId,
              runtime_session_id: `runtime-${exchanges}`,
              session_id: `session-${exchanges}`,
              session_token: token,
              token_type: "DPoP",
              audience: "https://test/agent",
              expires_at: new Date(
                Date.now() +
                  (expireFirstTwo && exchanges <= 2 ? 14000 : 300000),
              ).toISOString(),
            }),
          );
          return;
        }
        if (req.url.startsWith("/api/v1/runtime-sessions/")) {
          res.writeHead(204);
          res.end();
          return;
        }
        assert.equal(req.url, "/mcp");
        const token = req.headers.authorization?.replace(/^DPoP /, "");
        assert.ok(sessions.has(token));
        assert.equal(
          proof.ath,
          createHash("sha256").update(token).digest("base64url"),
        );
        if (proof.nonce !== sessions.get(token)) {
          challenges.set(token, (challenges.get(token) ?? 0) + 1);
          res.writeHead(401, {
            "DPoP-Nonce": sessions.get(token),
            "WWW-Authenticate": 'DPoP error="use_dpop_nonce"',
          });
          res.end();
          return;
        }
        const message = JSON.parse(body);
        let result;
        if (message.method === "initialize") {
          const id = `protocol-${protocols.size + 1}`;
          protocols.set(id, token);
          res.setHeader("Mcp-Session-Id", id);
          result = {
            protocolVersion: "2025-06-18",
            capabilities: { tools: {} },
            serverInfo: { name: "fixture", version: "1" },
          };
        } else {
          if (protocols.get(req.headers["mcp-session-id"]) !== token) {
            res.writeHead(404);
            res.end();
            return;
          }
          if (!Object.hasOwn(message, "id")) {
            res.writeHead(202);
            res.end();
            return;
          }
          assert.equal(message.method, "tools/call");
          calls.push(message.params.arguments.value);
          result = {
            content: [{ type: "text", text: message.params.arguments.value }],
          };
        }
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ jsonrpc: "2.0", id: message.id, result }));
      } catch (error) {
        violation = error;
        res.writeHead(500);
        res.end();
      }
    },
  );
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  origin = `https://127.0.0.1:${server.address().port}`;
  boundJwk = await seedActiveInstallation(
    directory,
    origin,
    "test",
    installationId,
  );

  function startHost() {
    const proc = spawn(process.execPath, [agentCli, "connect"], {
      stdio: ["pipe", "pipe", "pipe"],
      env: {
        PATH: process.env.PATH,
        HOME: directory,
        XDG_CONFIG_HOME: directory,
        VEILWAY_STATE_DIR: join(directory, "veilway"),
        VEILWAY_URL: origin,
        VEILWAY_WORKSPACE: "test",
        VEILWAY_CA_CERT: cert.toString("utf8"),
        VEILWAY_OPEN_BROWSER: "0",
      },
    });
    const lines = createInterface({ input: proc.stdout })[
      Symbol.asyncIterator
    ]();
    const child = {
      process: proc,
      completed: new Promise((done) => proc.once("close", done)),
      output: "",
    };
    children.push(child);
    proc.stdout.on("data", (chunk) => {
      child.output += chunk;
    });
    proc.stderr.on("data", (chunk) => {
      child.output += chunk;
    });
    return {
      async request(message) {
        proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...message }) + "\n");
        while (true) {
          const line = await lines.next();
          assert.equal(line.done, false, "MCP adapter exited before replying");
          const reply = JSON.parse(line.value);
          if (!Object.hasOwn(reply, "id")) continue;
          assert.equal(reply.id, message.id);
          assert.equal(
            reply.error,
            undefined,
            "MCP request must succeed with a shared identity",
          );
          return reply.result;
        }
      },
      notifyInitialized() {
        proc.stdin.write(
          '{"jsonrpc":"2.0","method":"notifications/initialized"}\n',
        );
      },
      async close() {
        proc.stdin.end();
        assert.equal(await child.completed, 0);
      },
      async crash() {
        proc.kill("SIGKILL");
        await child.completed;
      },
    };
  }
  const initialize = {
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "test-host", version: "1" },
    },
  };
  const first = startHost(),
    second = startHost();
  await first.request(initialize);
  await second.request(initialize);
  first.notifyInitialized();
  second.notifyInitialized();
  const call = async (host, id, value) => {
    const result = await host.request({
      id,
      method: "tools/call",
      params: { name: "applications.describe", arguments: { value } },
    });
    assert.equal(result.content[0].text, value);
  };
  await call(first, 2, "first-window");
  await call(second, 2, "second-window");
  await call(first, 3, "first-window-again");
  await first.crash();
  await call(second, 3, "surviving-window");
  const restarted = startHost();
  await restarted.request(initialize);
  restarted.notifyInitialized();
  await call(restarted, 2, "restarted-window");
  await call(second, 4, "surviving-window-again");
  await restarted.close();
  await second.close();
  assert.equal(violation, undefined);
  assert.equal(exchanges, expireFirstTwo ? 5 : 3);
  assert.deepEqual(calls, [
    "first-window",
    "second-window",
    "first-window-again",
    "surviving-window",
    "restarted-window",
    "surviving-window-again",
  ]);
  assert.equal(challenges.size, exchanges);
  for (const count of challenges.values())
    assert.equal(count, 1, "each runtime must reuse the correct session nonce");
  for (const child of children)
    assert.doesNotMatch(child.output, /isolated\.jwt\.|PRIVATE KEY/);
}

test(
  "two MCP hosts share one enrolled identity without replacing each other’s sessions",
  { timeout: 15000 },
  (t) => exerciseSharedIdentity(t),
);
test(
  "shared MCP hosts renew independently and survive another process crashing and restarting",
  { timeout: 15000 },
  (t) => exerciseSharedIdentity(t, { expireFirstTwo: true }),
);
