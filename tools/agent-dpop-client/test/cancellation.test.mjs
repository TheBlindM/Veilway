// Isolated HTTP failure/cancellation boundary; real Rust SSH cancellation is
// covered by the gateway contracts. This checks the actual packaged CLI pipe.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { identityStore } from "../local-identity.mjs";

async function cancellationContract(t, duringExchange = false) {
  const root = await mkdtemp(join(tmpdir(), "veilway-cancel-"));
  let origin, callResponse, cancellation, releaseToken;
  const forwarded = [];
  let started;
  const callStarted = new Promise((done) => (started = done));
  let canceled;
  const callCanceled = new Promise((done) => (canceled = done));
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const message = chunks.length ? JSON.parse(Buffer.concat(chunks)) : {};
    res.setHeader("content-type", "application/json");
    if (req.url === "/api/v1/auth/token") {
      const respond = () =>
        res.end(
          JSON.stringify({
            installation_id: "device",
            runtime_session_id: "runtime",
            token_type: "DPoP",
            session_token: "test.jwt.secret",
            audience: origin,
            expires_at: new Date(Date.now() + 300000).toISOString(),
          }),
        );
      if (duringExchange) {
        releaseToken = respond;
        started();
      } else respond();
      return;
    }
    if (req.url.endsWith("/end")) {
      res.end("{}");
      return;
    }
    if (message.method === "initialize") {
      res.setHeader("mcp-session-id", "protocol");
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: message.id,
          result: { protocolVersion: "2025-06-18" },
        }),
      );
    } else if (message.method === "notifications/cancelled") {
      cancellation = {
        message,
        session: req.headers["mcp-session-id"],
        authorization: req.headers.authorization,
      };
      res.writeHead(202);
      res.end();
      // The actual gateway completes a canceled invocation without a JSON
      // response. The bridge still needs to tell the Host it was canceled.
      callResponse.writeHead(202);
      callResponse.end();
      canceled();
    } else if (message.method === "tools/call") {
      forwarded.push(message.id);
      callResponse = res;
      started();
    } else {
      res.writeHead(202);
      res.end();
    }
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  origin = `http://127.0.0.1:${server.address().port}`;
  const store = identityStore(origin, "ops", root);
  await store.locked(async ({ write }) => {
    const profile = store.fresh();
    profile.phase = "active";
    profile.installation = {
      id: "device",
      workspace_slug: "ops",
      status: "active",
    };
    await write(profile);
  });
  const child = spawn(
    process.execPath,
    [resolve("tools/agent-dpop-client/agent.mjs"), "connect"],
    {
      env: {
        ...process.env,
        VEILWAY_URL: origin,
        VEILWAY_WORKSPACE: "ops",
        VEILWAY_STATE_DIR: root,
        VEILWAY_CONNECTION_CONFIG: "",
      },
      stdio: ["pipe", "pipe", "pipe"],
    },
  );
  const completed = new Promise((done) => child.on("close", done));
  let stdout = "",
    stderr = "";
  child.stdout.on("data", (b) => (stdout += b));
  child.stderr.on("data", (b) => (stderr += b));
  t.after(async () => {
    if (child.exitCode === null) child.kill();
    server.closeAllConnections();
    await completed;
    await new Promise((done) => server.close(done));
    await rm(root, { recursive: true, force: true });
  });
  const send = (m) =>
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...m }) + "\n");
  send({
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-06-18" },
  });
  send({
    id: 3,
    method: "tools/call",
    params: { name: "fixture.slow", arguments: {} },
  });
  await callStarted;
  send({
    id: 4,
    method: "tools/call",
    params: { name: "fixture.queued", arguments: {} },
  });
  send({ method: "notifications/cancelled", params: { requestId: 4 } });
  send({
    method: "notifications/cancelled",
    params: { requestId: 3, reason: "test user canceled" },
  });
  for (let id = 5; id < 80; id++) send({ id, method: "ping" });
  if (duringExchange) {
    await new Promise((done) => setTimeout(done, 30));
    releaseToken();
  }
  if (!duringExchange)
    await Promise.race([
      callCanceled,
      new Promise((_, reject) => {
        const timer = setTimeout(
          () =>
            reject(
              new Error("running call blocked its cancellation notification"),
            ),
          2000,
        );
        timer.unref();
      }),
    ]);
  if (!duringExchange) {
    assert.equal(cancellation.message.params.requestId, 3);
    assert.equal(cancellation.session, "protocol");
    assert.equal(cancellation.authorization, "DPoP test.jwt.secret");
  }
  child.stdin.end();
  assert.equal(await completed, 0, stderr);
  const replies = stdout.trim().split("\n").map(JSON.parse);
  assert.equal(replies.find((m) => m.id === 3).error.code, -32800);
  assert.equal(replies.find((m) => m.id === 4).error.code, -32800);
  assert.ok(
    replies.some((reply) => reply.error?.code === -32000),
    "a busy call cannot create an unbounded input queue",
  );
  assert.deepEqual(
    forwarded,
    duringExchange ? [] : [3],
    "canceled queued calls must never reach execution",
  );
  assert.ok(!/PRIVATE KEY|vwd_|test.jwt.secret/.test(stdout + stderr));
}

test(
  "cancellation reaches a running call and skips queued calls",
  { timeout: 10000 },
  (t) => cancellationContract(t),
);
test(
  "cancellation during token exchange prevents a prepared business call",
  { timeout: 10000 },
  (t) => cancellationContract(t, true),
);
